//! Regression tests for worker boot overhead optimizations (P1–P4, Refs #194):
//! - P1: Gate `tracer.begin_boot_capture()` OFF on non-tracing one-shot cold runs while keeping
//!   it strictly ON for `--trace`/`--cache` cold runs and warm `--daemon` workers, failing closed
//!   with `dynamic:daemon_untraced_imports` if an untraced-boot worker ever receives `trace=true`,
//!   plus `_audit_hook` `.pyc` skip, path-first filtering, and `_caller_filename_cache`.
//! - P3: In-repo `.venv` bytecode paths are revalidated on every `cache_from_source()` call so
//!   mutating + `importlib.reload()`ing a `.venv` module never overwrites `.venv/**/__pycache__`.
//! - P4: Parallel `prune_racy_external_pycs` via `rayon` (`>= 16` candidates) preserving
//!   `.pyrn-worker-pyc/` and parallel `cmd.spawn()` for pools of `>= 4` workers.

use pyrn_runner::daemon::{
    DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon, serve_daemon,
};
use pyrn_runner::isolation::{
    CacheLayout, generate_auth_token, invalidate_stale_pycache, prepare_pycache_prefix,
    short_sandbox_root,
};
use pyrn_runner::protocol::{
    CoverageFilterOptions, DaemonResponse, ResourceLane, SlotRole, WorkerCommand, WorkerEvent,
};
use pyrn_runner::supervisor::{
    RunConfig, WorkerSpawnSpec, execute_cold_run, spawn_worker, spawn_worker_pool,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

fn test_python() -> Option<String> {
    if let Ok(python) = std::env::var("PYRN_TEST_PYTHON")
        && !python.trim().is_empty()
    {
        return Some(python);
    }
    ["python", "python3"]
        .into_iter()
        .find(|python| {
            std::process::Command::new(python)
                .args(["-c", "import pytest"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        })
        .map(str::to_owned)
}

pub(super) fn write_external_pluggy_asset_reader(python: &str, override_dir: &Path, asset: &str) {
    let output = std::process::Command::new(python)
        .env_remove("PYTHONPATH")
        .args([
            "-B",
            "-c",
            r#"from pathlib import Path
import shutil
import sys

import pluggy

package = Path(sys.argv[1]) / "pluggy"
shutil.copytree(
    Path(pluggy.__file__).parent,
    package,
    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
)
with (package / "__init__.py").open("a", encoding="utf-8") as init:
    init.write(f'''
from pathlib import Path as _FixturePath
import sys as _fixture_sys
try:
    _fixture_sys.pyrn_early_pytest_setting = _FixturePath({sys.argv[2]!r}).read_text()
except FileNotFoundError:
    _fixture_sys.pyrn_early_pytest_setting = "before"
''')
"#,
        ])
        .arg(override_dir)
        .arg(asset)
        .output()
        .expect("copy and instrument the external Pluggy package");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write_timestamp_pyc(path: &Path, embedded_src_mtime: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create pyc parent");
    }
    let mut bytes = Vec::with_capacity(20);
    bytes.extend_from_slice(&[0xCB, 0x0D, 0x0D, 0x0A]); // synthetic magic
    bytes.extend_from_slice(&0u32.to_le_bytes()); // timestamp-based PEP 552
    bytes.extend_from_slice(&embedded_src_mtime.to_le_bytes());
    bytes.extend_from_slice(&42u32.to_le_bytes()); // source size
    bytes.extend_from_slice(b"body");
    fs::write(path, bytes).expect("write synthetic pyc");
}

#[tokio::test]
async fn cold_run_gates_boot_capture_off_when_untraced_and_on_when_traced() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let ext_secret = tmp.path().join("outside_secret.txt");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("boot_asset.txt"), "hello\n").unwrap();
    fs::write(&ext_secret, "secret\n").unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        format!(
            concat!(
                "import os, pathlib\n",
                "_ROOT = pathlib.Path(__file__).resolve().parent.parent\n",
                "_ = os.environ.get('PYRN_BOOT_PROBE_ENV', 'default')\n",
                "_ = (_ROOT / 'boot_asset.txt').read_text(encoding='utf-8')\n",
                "if os.environ.get('PYRN_BOOT_READ_EXT') == '1':\n",
                "    _ = pathlib.Path({ext:?}).read_text(encoding='utf-8')\n",
            ),
            ext = ext_secret.to_string_lossy().as_ref()
        ),
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_gate.py"),
        concat!(
            "import os, sys\n",
            "def test_check_hooks():\n",
            "    main_mod = sys.modules['__main__']\n",
            "    expect = os.environ.get('PYRN_EXPECT_BOOT_HOOK') == '1'\n",
            "    assert ('trace' in main_mod._WORKER_MODULES) is expect\n",
            "    trace = main_mod._TRACE\n",
            "    assert trace._AUDIT_HOOK_INSTALLED is expect\n",
            "    assert getattr(trace, '_ENVIRON_HOOK_INSTALLED', False) is expect\n",
            "    if expect:\n",
            "        tracer = trace._ACTIVE_TRACER\n",
            "        assert tracer is not None\n",
            "        assert len(tracer._caller_filename_cache) > 0\n",
        ),
    )
    .unwrap();

    // 1. Plain cold run (`trace = false`): boot audit + environ hooks stay uninstalled.
    let mut untraced_env = BTreeMap::new();
    untraced_env.insert("PYRN_EXPECT_BOOT_HOOK".to_owned(), "0".to_owned());
    let untraced_cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        cache_dir: Some(cache.clone()),
        workers: Some(1),
        trace: false,
        env_overrides: untraced_env,
        ..RunConfig::default()
    };
    let untraced_rep = execute_cold_run(&untraced_cfg).await.expect("untraced run");
    assert_eq!(untraced_rep.exit_code, 0, "{:?}", untraced_rep.results);
    assert_eq!(untraced_rep.passed, 1);

    // 2. Traced cold run (`trace = true`): boot audit + environ hooks capture conftest reads.
    let mut traced_env = BTreeMap::new();
    traced_env.insert("PYRN_EXPECT_BOOT_HOOK".to_owned(), "1".to_owned());
    traced_env.insert("PYRN_BOOT_PROBE_ENV".to_owned(), "val".to_owned());
    traced_env.insert("PYRN_BOOT_READ_EXT".to_owned(), "1".to_owned());
    let traced_cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python,
        cache_dir: Some(cache),
        workers: Some(1),
        trace: true,
        env_overrides: traced_env,
        ..RunConfig::default()
    };
    let traced_rep = execute_cold_run(&traced_cfg).await.expect("traced run");
    assert_eq!(traced_rep.exit_code, 0, "{:?}", traced_rep.results);
    assert_eq!(traced_rep.passed, 1);
    let trace = traced_rep
        .traces
        .iter()
        .find(|t| t.nodeid.ends_with("::test_check_hooks"))
        .expect("captured test trace");
    assert!(
        trace
            .env_vars_read
            .iter()
            .any(|k| k == "PYRN_BOOT_PROBE_ENV"),
        "expected boot env var read: {:?}",
        trace.env_vars_read
    );
    assert!(
        trace.read_assets.iter().any(|a| a == "boot_asset.txt"),
        "expected boot asset read: {:?}",
        trace.read_assets
    );
    assert!(
        trace.read_assets.iter().all(|a| !a.ends_with(".pyc")),
        "unexpected .pyc in read_assets: {:?}",
        trace.read_assets
    );
    assert!(
        trace
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:external_file_read"),
        "expected boot external file taint: {:?}",
        trace.taint_reasons
    );
    assert!(
        trace
            .taint_reasons
            .iter()
            .all(|r| r != "dynamic:daemon_untraced_imports"),
        "traced cold boot must not taint as untraced: {:?}",
        trace.taint_reasons
    );
}

#[tokio::test]
async fn untraced_boot_fails_closed_if_later_sent_traced_unit() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_simple.py"),
        "def test_ok():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();

    let layout = CacheLayout::prepare(Some(&cache), SlotRole::Agent, &repo, &python, "")
        .expect("cache layout");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let listener = Arc::new(Mutex::new(listener));
    let spec = WorkerSpawnSpec {
        project_root: repo.clone(),
        python_exe: python,
        worker_script: layout.worker_script,
        config_file: None,
        conftest_seed_dir: None,
        extra_conftest_seeds: Vec::new(),
        markers: None,
        sqlite_template_path: None,
        sandbox_parent: short_sandbox_root(),
        cov_shard_dir: None,
        cov_sysmon: false,
        cov_branch: false,
        cov_source: Vec::new(),
        cov_include: Vec::new(),
        cov_omit: Vec::new(),
        cov_config: None,
        pure_autouse_guards: Vec::new(),
        pure_collection_hooks: Vec::new(),
        pure_static_collection_files: Vec::new(),
        tainted_markers: Vec::new(),
        tainted_fixtures: Vec::new(),
        extra_pytest_args: Vec::new(),
        env_addopts_forwarded: false,
        xdist_worker_id: false,
        follow_python_children: false,
        capture_boot_trace: false,
        metadata_root_watch: false,
        reflect_symbol_lines: None,
        env_overrides: BTreeMap::new(),
        passthrough_stdout: false,
        host: "127.0.0.1".to_owned(),
        port,
        auth_token: generate_auth_token(),
    };

    let mut worker = spawn_worker(&spec, &listener, 0, ResourceLane::Hermetic, 0)
        .await
        .expect("spawn worker");
    let cmd = WorkerCommand::RunUnit {
        unit_id: "u0001".to_owned(),
        paths: vec!["tests/test_simple.py".to_owned()],
        markers: None,
        keyword: None,
        shard_index: 0,
        shard_total: 1,
        shard_positions: Vec::new(),
        explicit_nodeids: None,
        exclude_nodeids: None,
        fast_path: false,
        changed_paths: Vec::new(),
        trace: true,
        trace_granularity: "file".to_owned(),
        trace_symbols: false,
        reflect_symbol_lines: None,
        cov_data_file: None,
        cov_filters: Box::new(CoverageFilterOptions::default()),
        maxfail: None,
        collect_only: false,
        speculative_custom_paths: None,
        explicit_init_paths: None,
    };
    let line = serde_json::to_string(&cmd).unwrap() + "\n";
    worker.writer.write_all(line.as_bytes()).await.unwrap();
    worker.writer.flush().await.unwrap();

    let mut saw_taint = false;
    let mut buf = String::new();
    loop {
        buf.clear();
        let n = worker.reader.read_line(&mut buf).await.unwrap();
        assert!(n > 0, "worker closed before unit_done");
        let ev: WorkerEvent = serde_json::from_str(buf.trim()).unwrap();
        match ev {
            WorkerEvent::TestResult { trace, .. } => {
                let tr = trace.expect("expected trace on traced RunUnit");
                if tr
                    .taint_reasons
                    .iter()
                    .any(|r| r == "dynamic:daemon_untraced_imports")
                {
                    saw_taint = true;
                }
            }
            WorkerEvent::UnitDone { .. } => break,
            _ => {}
        }
    }
    let shut = serde_json::to_string(&WorkerCommand::Shutdown).unwrap() + "\n";
    let _ = worker.writer.write_all(shut.as_bytes()).await;
    let _ = worker.writer.flush().await;
    let _ = worker.child.wait().await;
    assert!(
        saw_taint,
        "worker booted with capture_boot_trace=false must fail closed on trace=true"
    );
}

#[test]
fn parallel_external_pyc_prune_handles_large_batch_and_skips_worker_pyc_cache() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let prefix = tmp.path().join("pycache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(&prefix).unwrap();
    fs::write(repo.join("tests/test_a.py"), "def test_a(): pass\n").unwrap();

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let old_src_mtime = now_secs.saturating_sub(3600);
    let racy_src_mtime = now_secs;

    // Keep checked hashes. Neither old nor recent timestamps establish that a
    // replacement package with the same size and mtime has identical source.
    let ext_dir = prefix.join("ext/lib/site-packages");
    let mut kept_paths = Vec::new();
    let mut racy_paths = Vec::new();
    for i in 0..12 {
        let kp = ext_dir.join(format!("safe_{i}.cpython-312.pyc"));
        write_timestamp_pyc(&kp, old_src_mtime);
        let mut checked = fs::read(&kp).unwrap();
        checked[4..8].copy_from_slice(&3u32.to_le_bytes());
        fs::write(&kp, checked).unwrap();
        kept_paths.push(kp);

        let rp = ext_dir.join(format!("racy_{i}.cpython-312.pyc"));
        write_timestamp_pyc(
            &rp,
            if i % 2 == 0 {
                old_src_mtime
            } else {
                racy_src_mtime
            },
        );
        racy_paths.push(rp);
    }
    let stdlib = prefix.join("python312/lib/tokenize.cpython-312.pyc");
    write_timestamp_pyc(&stdlib, old_src_mtime);
    kept_paths.push(stdlib);

    // Worker bytecode cache under `.pyrn-worker-pyc` must never be pruned by external scan.
    let worker_pyc = prefix.join(".pyrn-worker-pyc/pyrn_worker_0123456789abcdef.magic.opt-0.pyc");
    write_timestamp_pyc(&worker_pyc, racy_src_mtime);

    let unlinked_first = invalidate_stale_pycache(&prefix, &repo);
    assert_eq!(unlinked_first, 12, "expected exactly 12 racy pycs unlinked");
    for kp in &kept_paths {
        assert!(kp.is_file(), "safe pyc unexpectedly removed: {kp:?}");
    }
    for rp in &racy_paths {
        assert!(!rp.exists(), "racy pyc was not removed: {rp:?}");
    }
    assert!(
        worker_pyc.is_file(),
        ".pyrn-worker-pyc entry must be preserved"
    );

    // Second pass hits the new manifest's stat fast path.
    let unlinked_second = invalidate_stale_pycache(&prefix, &repo);
    assert_eq!(unlinked_second, 0);
    let manifest_raw = fs::read_to_string(prefix.join(".pyrn-manifests/ext_safe_v2.json"))
        .expect("ext_safe_v2.json written");
    let manifest: BTreeMap<String, (u64, u32)> = serde_json::from_str(&manifest_raw).unwrap();
    assert_eq!(manifest.len(), kept_paths.len());
}

#[tokio::test]
async fn parallel_worker_spawn_launches_four_workers_cleanly_and_caches_worker_pyc() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    for i in 0..4 {
        fs::write(
            repo.join(format!("tests/test_p{i}.py")),
            format!("def test_ok_{i}():\n    assert {i} >= 0\n"),
        )
        .unwrap();
    }

    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        cache_dir: Some(cache.clone()),
        workers: Some(4),
        trace: false,
        ..RunConfig::default()
    };
    // Run 1 (populates worker .pyc) and Run 2 (exercises cached worker .pyc load across 4 workers).
    for attempt in 1..=2 {
        let rep = execute_cold_run(&cfg).await.expect("4-worker cold run");
        assert_eq!(rep.exit_code, 0, "attempt {attempt}: {:?}", rep.results);
        assert_eq!(rep.passed, 4, "attempt {attempt}");
        assert_eq!(rep.worker_restarts, 0, "attempt {attempt}");
    }

    // Repo must stay completely free of `.pyc` files.
    let repo_has_pyc = walkdir::WalkDir::new(&repo)
        .into_iter()
        .flatten()
        .any(|e| e.path().extension().is_some_and(|x| x == "pyc"));
    assert!(!repo_has_pyc, "no .pyc allowed inside repo");

    // Verify no stale `.tmp.*` worker bytecode files were left behind in cache dir.
    let _ = prepare_pycache_prefix(&python, &repo);
    let cache_has_tmp_pyc = walkdir::WalkDir::new(&cache)
        .into_iter()
        .flatten()
        .any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.contains(".pyc.tmp."))
        });
    assert!(!cache_has_tmp_pyc, "leaked worker .pyc.tmp.* in cache");
}

#[tokio::test]
async fn warm_daemon_keeps_boot_capture_active_for_traced_runs() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("daemon_boot.txt"), "seed\n").unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        "import os, pathlib\n\
         _ = os.environ.get('PYRN_DAEMON_BOOT_KEY', 'fallback')\n\
         _ = (pathlib.Path(__file__).resolve().parent.parent / 'daemon_boot.txt').read_text(encoding='utf-8')\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_d.py"),
        "def test_daemon_ok():\n    assert True\n",
    )
    .unwrap();

    let serve_cfg = DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        config_file: None,
        markers: None,
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move { serve_daemon(serve_cfg).await });

    let mut ready = false;
    for _ in 0..120 {
        if matches!(
            daemon_status(&repo, &python, SlotRole::Agent, Some(&cache)).await,
            Ok(DaemonResponse::Status { .. })
        ) {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "warm daemon failed to start");

    let run_cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        workers: Some(1),
        trace: true,
        ..RunConfig::default()
    };
    let rep = execute_via_daemon(&run_cfg).await;
    let _ = daemon_stop(&repo, &python, SlotRole::Agent, Some(&cache)).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;

    let rep = rep.expect("traced daemon run");
    assert_eq!(rep.exit_code, 0, "{:?}", rep.results);
    let trace = rep
        .traces
        .iter()
        .find(|t| t.nodeid.ends_with("::test_daemon_ok"))
        .expect("daemon trace");
    assert!(
        trace
            .env_vars_read
            .iter()
            .any(|k| k == "PYRN_DAEMON_BOOT_KEY"),
        "expected warm daemon boot env read: {:?}",
        trace.env_vars_read
    );
    assert!(
        trace.read_assets.iter().any(|a| a == "daemon_boot.txt"),
        "expected warm daemon boot asset read: {:?}",
        trace.read_assets
    );
    assert!(
        trace
            .taint_reasons
            .iter()
            .all(|r| r != "dynamic:daemon_untraced_imports"),
        "warm daemon must capture boot trace: {:?}",
        trace.taint_reasons
    );
}

#[tokio::test]
async fn daemon_recycles_when_an_ignored_optional_plugin_input_appears() {
    assert_daemon_plugin_asset_change(
        None,
        Some(
            r#"import sys
from pathlib import Path

try:
    sys.optional_settings_value = Path(".coverage.optional_settings.txt").read_text()
except FileNotFoundError:
    sys.optional_settings_value = "default"
"#,
        ),
    )
    .await;
}

#[tokio::test]
async fn daemon_recycles_after_an_excluded_collection_asset_read() {
    assert_daemon_plugin_asset_change(
        Some("default"),
        Some(
            r#"import sys
from pathlib import Path

setting = None

def pytest_collection_modifyitems():
    global setting
    if setting is None:
        setting = Path(".coverage.optional_settings.txt").read_text()
    sys.optional_settings_value = setting
"#,
        ),
    )
    .await;
}

#[tokio::test]
async fn daemon_recycles_after_an_early_pytest_asset_read() {
    assert_daemon_plugin_asset_change(Some("default"), None).await;
}

#[tokio::test]
async fn daemon_recycles_after_directory_listing_in_pytest_configure() {
    assert_daemon_plugin_directory_listing("pytest_configure").await;
}

#[tokio::test]
async fn daemon_recycles_after_directory_listing_in_pytest_collection_modifyitems() {
    assert_daemon_plugin_directory_listing("pytest_collection_modifyitems").await;
}

async fn assert_daemon_plugin_directory_listing(hook: &str) {
    // Retain the first result so a second collection on the same worker cannot
    // accidentally refresh the value. The plugin never opens the ignored file.
    let source = format!(
        r#"import os
import sys

setting = None

def {hook}():
    global setting
    if setting is None:
        present = ".coverage.optional_settings.txt" in os.listdir(".")
        setting = "created" if present else "default"
    sys.optional_settings_value = setting
"#
    );
    assert_daemon_plugin_asset_change(None, Some(&source)).await;
}

async fn assert_daemon_plugin_asset_change(initial: Option<&str>, plugin_source: Option<&str>) {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let plugin = tmp.path().join("plugin");
    let cache = tmp.path().join("cache");
    // The daemon core fingerprint skips coverage sidecar names.
    let asset = ".coverage.optional_settings.txt";
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(&plugin).unwrap();
    fs::write(repo.join(".gitignore"), format!("/{asset}\n")).unwrap();
    if let Some(contents) = initial {
        fs::write(repo.join(asset), contents).unwrap();
    }
    let status = std::process::Command::new("git")
        .args(["init", "--quiet"])
        .current_dir(&repo)
        .status()
        .expect("initialize fixture repository");
    assert!(status.success());
    let (setting_attr, extra_pytest_args) = if let Some(source) = plugin_source {
        fs::write(plugin.join("optional_settings_plugin.py"), source).unwrap();
        (
            "optional_settings_value",
            vec!["-p".to_owned(), "optional_settings_plugin".to_owned()],
        )
    } else {
        write_external_pluggy_asset_reader(&python, &plugin, asset);
        ("pyrn_early_pytest_setting", Vec::new())
    };
    fs::write(
        repo.join("tests/test_optional.py"),
        format!("import sys\n\ndef test_setting():\n    assert sys.{setting_attr} == 'default'\n"),
    )
    .unwrap();

    let role = SlotRole::Agent;
    let serve_cfg = DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role,
        cache_dir: Some(cache.clone()),
        config_file: None,
        markers: None,
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move { serve_daemon(serve_cfg).await });
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            if let Ok(DaemonResponse::Status { .. }) =
                daemon_status(&repo, &python, role, Some(&cache)).await
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("warm daemon failed to start");

    // The daemon must observe the dependency even when the first request returns no traces.
    let mut run_cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        role,
        cache_dir: Some(cache.clone()),
        workers: Some(1),
        trace: false,
        trace_granularity: "symbol".to_owned(),
        extra_pytest_args,
        env_overrides: BTreeMap::from([
            (
                "PYTHONPATH".to_owned(),
                plugin.to_string_lossy().into_owned(),
            ),
            ("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned()),
            ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned()),
            (
                "PYTEST_ADDOPTS".to_owned(),
                pyrn_runner::ENV_REMOVE_SENTINEL.to_owned(),
            ),
            (
                "PYTEST_PLUGINS".to_owned(),
                pyrn_runner::ENV_REMOVE_SENTINEL.to_owned(),
            ),
        ]),
        ..RunConfig::default()
    };
    let unchanged = execute_via_daemon(&run_cfg).await;
    fs::write(repo.join(asset), "created").unwrap();
    run_cfg.trace = true;
    let changed = execute_via_daemon(&run_cfg).await;
    let _ = daemon_stop(&repo, &python, role, Some(&cache)).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;

    let unchanged = unchanged.expect("daemon run before the settings change");
    assert_eq!(unchanged.exit_code, 0, "{:?}", unchanged.results);
    assert_eq!(unchanged.passed, 1, "{:?}", unchanged.results);
    assert!(unchanged.traces.is_empty(), "{:?}", unchanged.traces);
    let changed = changed.expect("traced daemon run after the settings change");
    assert_eq!(changed.exit_code, 1, "{:?}", changed.results);
    assert!(
        changed.results.iter().any(|row| {
            row.nodeid == "tests/test_optional.py::test_setting"
                && row.outcome == pyrn_runner::protocol::TestOutcome::Failed
        }),
        "{:?}",
        changed.results
    );
}

#[tokio::test]
async fn in_repo_venv_reload_never_overwrites_classic_pyc() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let venv_dir = repo.join(".venv");
    fs::create_dir_all(repo.join("tests")).unwrap();

    let status = std::process::Command::new(&python)
        .args(["-m", "venv", "--without-pip"])
        .arg(&venv_dir)
        .status()
        .expect("create lightweight in-repo venv");
    assert!(status.success(), "python -m venv --without-pip failed");

    let venv_py = if cfg!(windows) {
        venv_dir.join("Scripts").join("python.exe")
    } else {
        venv_dir.join("bin").join("python")
    };

    let host_sites_out = std::process::Command::new(&python)
        .args([
            "-c",
            concat!(
                "import sysconfig; ",
                "seen = []; ",
                "[seen.append(p) for p in (sysconfig.get_path('purelib'), sysconfig.get_path('platlib')) if p and p not in seen]; ",
                "print('\\n'.join(seen))",
            ),
        ])
        .output()
        .expect("query host site-packages");
    assert!(host_sites_out.status.success(), "host site query failed");
    let host_sites = String::from_utf8_lossy(&host_sites_out.stdout)
        .trim()
        .to_owned();

    let venv_site_out = std::process::Command::new(&venv_py)
        .args([
            "-c",
            "import sysconfig; print(sysconfig.get_path('purelib'))",
        ])
        .output()
        .expect("query venv purelib");
    assert!(venv_site_out.status.success(), "venv purelib query failed");
    let venv_site = Path::new(String::from_utf8_lossy(&venv_site_out.stdout).trim()).to_path_buf();
    fs::write(
        venv_site.join("_pyrn_test_host.pth"),
        format!("{host_sites}\n"),
    )
    .unwrap();

    let ts_mod = venv_site.join("pyrn_e2e_reload_ts.py");
    let hash_mod = venv_site.join("pyrn_e2e_reload_hash.py");
    fs::write(&ts_mod, "VAL = 'v1'\n").unwrap();
    fs::write(&hash_mod, "VAL = 'h1'\n").unwrap();

    let precompile = std::process::Command::new(&venv_py)
        .env_remove("PYTHONPYCACHEPREFIX")
        .env_remove("PYTHONDONTWRITEBYTECODE")
        .args([
            "-c",
            concat!(
                "import os, py_compile, sys; ",
                "ts_p, h_p = sys.argv[1], sys.argv[2]; ",
                "ts_pyc = py_compile.compile(ts_p, doraise=True, invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP); ",
                "st = os.stat(ts_p); os.utime(ts_pyc, (st.st_mtime + 10, st.st_mtime + 10)); ",
                "py_compile.compile(h_p, doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)",
            ),
        ])
        .arg(&ts_mod)
        .arg(&hash_mod)
        .output()
        .expect("precompile in-repo venv modules");
    assert!(
        precompile.status.success(),
        "precompile failed: {}",
        String::from_utf8_lossy(&precompile.stderr)
    );

    fs::write(
        repo.join("tests/test_venv_reload.py"),
        concat!(
            "import importlib, importlib.util, os, pathlib, sys\n",
            "def test_reload_in_repo_venv_preserves_classic_pyc():\n",
            "    prefix = os.path.normcase(os.path.abspath(sys.pycache_prefix))\n",
            "    import pyrn_e2e_reload_ts as m_ts\n",
            "    import pyrn_e2e_reload_hash as m_hash\n",
            "    assert m_ts.VAL == 'v1'\n",
            "    assert m_hash.VAL == 'h1'\n",
            "    ts_pyc = pathlib.Path(importlib.util.cache_from_source(m_ts.__file__))\n",
            "    hash_pyc = pathlib.Path(importlib.util.cache_from_source(m_hash.__file__))\n",
            "    assert ts_pyc.parent.name == '__pycache__' and ts_pyc.is_file()\n",
            "    assert hash_pyc.parent.name == '__pycache__' and hash_pyc.is_file()\n",
            "    ts_before = (ts_pyc.read_bytes(), os.stat(ts_pyc).st_mtime_ns)\n",
            "    hash_before = (hash_pyc.read_bytes(), os.stat(hash_pyc).st_mtime_ns)\n",
            "    ts_src = pathlib.Path(m_ts.__file__)\n",
            "    ts_st = os.stat(ts_src)\n",
            "    ts_src.write_text(\"VAL = 'v2_changed'\\n\", encoding='utf-8')\n",
            "    os.utime(ts_src, (ts_st.st_mtime + 20, ts_st.st_mtime + 20))\n",
            "    hash_src = pathlib.Path(m_hash.__file__)\n",
            "    h_st = os.stat(hash_src)\n",
            "    hash_src.write_text(\"VAL = 'h2'\\n\", encoding='utf-8')\n",
            "    os.utime(hash_src, ns=(h_st.st_atime_ns, h_st.st_mtime_ns))\n",
            "    importlib.invalidate_caches()\n",
            "    m_ts = importlib.reload(m_ts)\n",
            "    m_hash = importlib.reload(m_hash)\n",
            "    assert m_ts.VAL == 'v2_changed'\n",
            "    assert m_hash.VAL == 'h2'\n",
            "    assert (ts_pyc.read_bytes(), os.stat(ts_pyc).st_mtime_ns) == ts_before\n",
            "    assert (hash_pyc.read_bytes(), os.stat(hash_pyc).st_mtime_ns) == hash_before\n",
            "    ts_redir = pathlib.Path(importlib.util.cache_from_source(m_ts.__file__))\n",
            "    hash_redir = pathlib.Path(importlib.util.cache_from_source(m_hash.__file__))\n",
            "    assert os.path.normcase(os.path.abspath(str(ts_redir))).startswith(prefix)\n",
            "    assert os.path.normcase(os.path.abspath(str(hash_redir))).startswith(prefix)\n",
            "    assert ts_redir.is_file() and hash_redir.is_file()\n",
        ),
    )
    .unwrap();

    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: venv_py.to_string_lossy().into_owned(),
        role: SlotRole::Agent,
        cache_dir: Some(cache),
        workers: Some(1),
        ..RunConfig::default()
    };
    let rep = execute_cold_run(&cfg)
        .await
        .expect("cold run with in-repo venv");
    assert_eq!(rep.exit_code, 0, "{:?}", rep.results);
}

fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        let pid_s = pid.to_string();
        std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .stdin(std::process::Stdio::null())
            .output()
            .ok()
            .is_some_and(|out| {
                String::from_utf8_lossy(&out.stdout)
                    .split_whitespace()
                    .any(|tok| tok == pid_s)
            })
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

fn force_kill_pid(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

struct TestPidGuard(Vec<u32>);

impl Drop for TestPidGuard {
    fn drop(&mut self) {
        for &pid in &self.0 {
            if pid_is_alive(pid) {
                force_kill_pid(pid);
            }
        }
    }
}

#[tokio::test]
async fn spawn_worker_pool_failure_kills_grandchild_and_cleans_sandboxes() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let worker_dir = tmp.path().join("worker_dir");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&worker_dir).unwrap();

    let listener = Arc::new(Mutex::new(
        TcpListener::bind("127.0.0.1:0").await.expect("bind"),
    ));
    let port = listener.lock().await.local_addr().unwrap().port();
    let missing_py = tmp.path().join("nonexistent-pyrn-python-exe");

    // 1. Failing spawn cleans up created sandboxes in both sequential (2) and parallel (4) pools.
    for (name, count) in [("seq", 2usize), ("par", 4usize)] {
        let sb_parent = tmp.path().join(format!("sb_missing_{name}"));
        let spec = WorkerSpawnSpec {
            project_root: repo.clone(),
            python_exe: missing_py.to_string_lossy().into_owned(),
            worker_script: worker_dir.join("noop.py"),
            config_file: None,
            conftest_seed_dir: None,
            extra_conftest_seeds: Vec::new(),
            markers: None,
            sqlite_template_path: None,
            sandbox_parent: sb_parent.clone(),
            cov_shard_dir: None,
            cov_sysmon: false,
            cov_branch: false,
            cov_source: Vec::new(),
            cov_include: Vec::new(),
            cov_omit: Vec::new(),
            cov_config: None,
            pure_autouse_guards: Vec::new(),
            pure_collection_hooks: Vec::new(),
            pure_static_collection_files: Vec::new(),
            tainted_markers: Vec::new(),
            tainted_fixtures: Vec::new(),
            extra_pytest_args: Vec::new(),
            env_addopts_forwarded: false,
            xdist_worker_id: false,
            follow_python_children: false,
            capture_boot_trace: false,
            metadata_root_watch: false,
            reflect_symbol_lines: None,
            env_overrides: BTreeMap::new(),
            passthrough_stdout: false,
            host: "127.0.0.1".to_owned(),
            port,
            auth_token: generate_auth_token(),
        };
        let lanes = vec![ResourceLane::Hermetic; count];
        let err = spawn_worker_pool(&spec, &listener, &lanes).await;
        assert!(err.is_err(), "{name}: expected spawn error");
        let leftovers: Vec<_> = fs::read_dir(&sb_parent)
            .map(|rd| rd.filter_map(Result::ok).map(|e| e.path()).collect())
            .unwrap_or_default();
        assert!(
            leftovers.is_empty(),
            "{name}: leaked sandboxes on spawn error: {leftovers:?}"
        );
    }

    // 2. Parallel pool (4 workers) kills earlier worker + grandchild when a sibling fails boot.
    let pid_file = tmp.path().join("slot0_gc.pid");
    let script = worker_dir.join("pool_fail_worker.py");
    fs::write(
        &script,
        concat!(
            "import json, os, pathlib, subprocess, sys, time\n",
            "wid = json.loads(sys.argv[1])['worker_id']\n",
            "pf = pathlib.Path(os.environ['PYRN_POOL_GC_PID'])\n",
            "if wid.startswith('w0-'):\n",
            "    gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n",
            "    tmp_pf = pf.with_suffix('.tmp')\n",
            "    tmp_pf.write_text(f'{os.getpid()},{gc.pid}', encoding='utf-8')\n",
            "    os.replace(tmp_pf, pf)\n",
            "    time.sleep(60)\n",
            "elif wid.startswith('w1-'):\n",
            "    deadline = time.monotonic() + 15.0\n",
            "    while not pf.is_file() and time.monotonic() < deadline:\n",
            "        time.sleep(0.025)\n",
            "    sys.exit(17)\n",
            "else:\n",
            "    time.sleep(60)\n",
        ),
    )
    .unwrap();

    let sb_parent = tmp.path().join("sb_pool_fail");
    let mut env_overrides = BTreeMap::new();
    env_overrides.insert(
        "PYRN_POOL_GC_PID".to_owned(),
        pid_file.to_string_lossy().into_owned(),
    );
    let spec = WorkerSpawnSpec {
        project_root: repo,
        python_exe: python,
        worker_script: script,
        config_file: None,
        conftest_seed_dir: None,
        extra_conftest_seeds: Vec::new(),
        markers: None,
        sqlite_template_path: None,
        sandbox_parent: sb_parent.clone(),
        cov_shard_dir: None,
        cov_sysmon: false,
        cov_branch: false,
        cov_source: Vec::new(),
        cov_include: Vec::new(),
        cov_omit: Vec::new(),
        cov_config: None,
        pure_autouse_guards: Vec::new(),
        pure_collection_hooks: Vec::new(),
        pure_static_collection_files: Vec::new(),
        tainted_markers: Vec::new(),
        tainted_fixtures: Vec::new(),
        extra_pytest_args: Vec::new(),
        env_addopts_forwarded: false,
        xdist_worker_id: false,
        follow_python_children: false,
        capture_boot_trace: false,
        metadata_root_watch: false,
        reflect_symbol_lines: None,
        env_overrides,
        passthrough_stdout: false,
        host: "127.0.0.1".to_owned(),
        port,
        auth_token: generate_auth_token(),
    };
    let lanes = vec![ResourceLane::Hermetic; 4];
    let res = spawn_worker_pool(&spec, &listener, &lanes).await;
    let raw = fs::read_to_string(&pid_file).expect("slot 0 should have written grandchild pid");
    let mut parts = raw.trim().split(',');
    let worker_pid: u32 = parts.next().unwrap().parse().expect("worker pid");
    let grandchild_pid: u32 = parts.next().unwrap().parse().expect("grandchild pid");
    let _guard = TestPidGuard(vec![grandchild_pid, worker_pid]);
    assert!(res.is_err(), "expected pool failure when w1 exits early");

    let mut both_dead = false;
    for _ in 0..80 {
        if !pid_is_alive(worker_pid) && !pid_is_alive(grandchild_pid) {
            both_dead = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        both_dead,
        "worker ({worker_pid}, alive={}) and grandchild ({grandchild_pid}, alive={}) must die",
        pid_is_alive(worker_pid),
        pid_is_alive(grandchild_pid),
    );
    let leftovers: Vec<_> = fs::read_dir(&sb_parent)
        .map(|rd| rd.filter_map(Result::ok).map(|e| e.path()).collect())
        .unwrap_or_default();
    assert!(
        leftovers.is_empty(),
        "leaked sandboxes on parallel pool failure: {leftovers:?}"
    );
}
