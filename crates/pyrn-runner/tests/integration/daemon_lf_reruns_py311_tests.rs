use pyrn_runner::{
    CacheLayout, ConfidenceTier, DaemonResponse, DaemonServeConfig, ENV_REMOVE_SENTINEL,
    ExecVerdict, LastFailedNoFailures, LastFailedStore, ResourceLane, RunConfig, SlotRole,
    TestOutcome, TimingHistory, UnifiedRunOptions, WorkerSandbox, WorkerSpawnSpec, daemon_status,
    daemon_stop, execute_cold_run, execute_on_pool, execute_unified_run,
    execute_unified_run_with_env, execute_via_daemon, serve_daemon, spawn_worker_pool,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

fn test_python() -> Option<String> {
    if let Ok(python) = std::env::var("PYRN_TEST_PYTHON") {
        assert!(
            std::process::Command::new(&python)
                .args(["-c", "import pytest"])
                .status()
                .expect("configured Python")
                .success()
        );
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
                .is_ok_and(|status| status.success())
        })
        .map(str::to_owned)
}

fn python_has_coverage(python: &str) -> bool {
    std::process::Command::new(python)
        .args(["-c", "import coverage"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

async fn start_daemon_with_cfg(
    cfg: DaemonServeConfig,
) -> (tokio::task::JoinHandle<()>, DaemonResponse) {
    let repo = cfg.project_root.clone();
    let python = cfg.python_exe.clone();
    let role = cfg.role;
    let cache_dir = cfg.cache_dir.clone();
    let handle = tokio::spawn(async move {
        serve_daemon(cfg).await.expect("serve daemon");
    });
    for _ in 0..120 {
        if let Ok(resp @ DaemonResponse::Status { workers_total, .. }) =
            daemon_status(&repo, &python, role, cache_dir.as_deref()).await
            && workers_total > 0
        {
            return (handle, resp);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon did not become ready");
}

async fn stop_daemon(
    repo: &Path,
    cache: &Path,
    python: &str,
    role: SlotRole,
    handle: tokio::task::JoinHandle<()>,
) {
    daemon_stop(repo, python, role, Some(cache))
        .await
        .expect("stop daemon");
    tokio::time::timeout(Duration::from_secs(20), handle)
        .await
        .expect("daemon stopped")
        .unwrap();
}

#[tokio::test]
async fn warm_daemon_checks_shared_conftest_and_keeps_warning_details_per_request() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    let tests = repo.join("tests");
    fs::create_dir_all(&tests).unwrap();
    fs::write(tests.join("__init__.py"), "").unwrap();
    fs::write(
        tests.join("conftest.py"),
        "def value(): return 1\nINDEX = value()\n",
    )
    .unwrap();
    for name in ["a", "b"] {
        fs::write(
            tests.join(format!("test_{name}.py")),
            "import warnings\ndef test_warn(): warnings.warn('old api', DeprecationWarning)\n",
        )
        .unwrap();
    }
    let role = SlotRole::Verify;
    let (handle, _) = start_daemon_with_cfg(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(2),
        role,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    })
    .await;
    let mut run = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(2),
        role,
        cache_dir: Some(cache.clone()),
        targets: vec!["tests".to_owned()],
        ..RunConfig::default()
    };
    let mut runs = Vec::new();
    for hidden in [false, true, false] {
        run.extra_pytest_args = if hidden {
            vec!["--disable-warnings".to_owned()]
        } else {
            vec![]
        };
        runs.push((hidden, execute_via_daemon(&run).await));
    }
    stop_daemon(&repo, &cache, &python, role, handle).await;
    for (hidden, result) in runs {
        let report = result.unwrap();
        assert_eq!(report.passed, 2, "{:?}", report.results);
        let schedule = report.schedule_diagnostics.unwrap();
        assert_eq!(schedule.scheduled_units, 2, "{schedule:?}");
        assert_eq!(schedule.package_grouped_files, 0);
        assert_eq!(report.warnings_suppressed, hidden);
        assert_eq!(
            report
                .warnings
                .iter()
                .filter(|w| w.message == "old api")
                .map(|w| w.count)
                .sum::<usize>(),
            2
        );
    }
}

#[tokio::test]
async fn warm_daemon_module_sharding_uses_request_environment() {
    const CHILD: &str = "PYRN_TEST_DAEMON_MODULE_SHARDING_CHILD";
    const OPT_IN: &str = "PYRN_SHARD_MODULE_FIXTURES";
    let Some(python) = test_python() else {
        return;
    };
    if std::env::var_os(CHILD).is_none() {
        // Give the daemon its own startup value without changing the integration test process.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "daemon_lf_reruns_py311_tests::warm_daemon_module_sharding_uses_request_environment",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(OPT_IN, "0")
            .env("PYRN_TEST_PYTHON", python)
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .env_remove("PYTEST_ADDOPTS")
            .env_remove("PYTEST_PLUGINS")
            .env_remove("PYTHONPATH")
            .output()
            .expect("run isolated module sharding fixture");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("running 1 test"),
            "isolated module sharding fixture failed: stdout={stdout}\nstderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\npythonpath = .\n").unwrap();
    let module = "tests/test_module.py";
    let mut source = String::from(
        "import pytest\nfrom config_value import VALUE\n\n@pytest.fixture(scope='module')\ndef shared_value():\n    return 7\n\ndef test_dependent(shared_value):\n    assert VALUE == shared_value\n",
    );
    let dependency = repo.join("config_value.py");
    fs::write(&dependency, "VALUE = 7\n").unwrap();
    let mut history = TimingHistory::default();
    // Make the file a sharding candidate without sleeps or host timing assumptions.
    history.file_ms.insert(module.to_owned(), 24_000.0);
    history
        .test_ms
        .insert(format!("{module}::test_dependent"), 1_000.0);
    for index in 1..24 {
        let name = format!("test_value_{index:02}");
        source.push_str(&format!(
            "\ndef {name}(shared_value):\n    assert shared_value == 7\n"
        ));
        history.test_ms.insert(format!("{module}::{name}"), 1_000.0);
    }
    fs::write(repo.join(module), source).unwrap();
    let role = SlotRole::Verify;
    let layout =
        CacheLayout::prepare(Some(&cache), role, &repo, &python, "no-django-sqlite").unwrap();
    fs::write(&layout.timings_path, serde_json::to_vec(&history).unwrap()).unwrap();

    let (handle, _) = start_daemon_with_cfg(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(2),
        role,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    })
    .await;
    let mut run = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(2),
        role,
        tier: ConfidenceTier::StrictImpacted,
        cache_dir: Some(cache.clone()),
        targets: vec![module.to_owned()],
        trace: true,
        shard_heavy: true,
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let inherited = execute_via_daemon(&run).await.unwrap();
    run.env_overrides.insert(OPT_IN.to_owned(), "1".to_owned());
    let enabled = execute_via_daemon(&run).await.unwrap();
    run.env_overrides
        .insert(OPT_IN.to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let removed = execute_via_daemon(&run).await.unwrap();

    let supports_cache_trace = std::process::Command::new(&python)
        .args(["-c", "import sys; assert hasattr(sys, 'monitoring')"])
        .output()
        .expect("check symbol tracing support")
        .status
        .success();
    let cache_reports = if supports_cache_trace {
        fs::write(
            repo.join("tests/test_independent.py"),
            "def test_independent():\n    assert True\n",
        )
        .unwrap();
        run.targets = vec![module.to_owned(), "tests/test_independent.py".to_owned()];
        run.env_overrides.insert(OPT_IN.to_owned(), "1".to_owned());
        let mut opts = UnifiedRunOptions {
            run,
            daemon: true,
            cache: true,
            ..UnifiedRunOptions::default()
        };
        let cold = execute_unified_run(&opts)
            .await
            .expect("seed the cache under an unchanged sharding setting");
        let warm = execute_unified_run(&opts)
            .await
            .expect("warm repeat under the same sharding setting");
        opts.run
            .env_overrides
            .insert(OPT_IN.to_owned(), "0".to_owned());
        let unsharded = execute_unified_run(&opts)
            .await
            .expect("run with sharding disabled");
        opts.run
            .env_overrides
            .insert(OPT_IN.to_owned(), "true".to_owned());
        fs::write(&dependency, "VALUE = 11\n").unwrap();
        let changed = execute_unified_run(&opts)
            .await
            .expect("edit a dependency under the same sharding setting");
        Some((cold, warm, unsharded, changed))
    } else {
        None
    };
    stop_daemon(&repo, &cache, &python, role, handle).await;

    for (phase, report, expected_units) in [
        ("inherited off", inherited, 1),
        ("opt-in", enabled, 2),
        ("removed", removed, 1),
    ] {
        assert_eq!(report.passed, 24, "{phase}: {:?}", report.results);
        let units = report
            .worker_stats
            .iter()
            .map(|worker| worker.units_run)
            .sum::<usize>();
        assert_eq!(units, expected_units, "{phase}: {:?}", report.worker_stats);
    }
    if let Some((cold, warm, unsharded, changed)) = cache_reports {
        assert_eq!(cold.report.passed, 25);
        assert_eq!(warm.report.tests_cached, 25);
        assert_eq!(unsharded.report.passed, 25);
        assert_eq!(unsharded.report.tests_cached, 0);
        assert_eq!(changed.report.failed, 1, "{:?}", changed.report.results);
        assert_eq!(
            changed.report.tests_cached, 1,
            "{:?}",
            changed.report.results
        );
        assert!(changed.report.results.iter().any(|row| {
            row.nodeid == "tests/test_module.py::test_dependent"
                && row.outcome == TestOutcome::Failed
        }));
        assert!(changed.report.results.iter().any(|row| {
            row.nodeid == "tests/test_independent.py::test_independent"
                && row.outcome == TestOutcome::Cached
        }));
    }
}

#[tokio::test]
async fn warm_daemon_startup_audit_state_change_reruns_reader() {
    const FIXTURE_ROOT: &str = "PYRN_TEST_STARTUP_AUDIT_FIXTURE_ROOT";
    let Some(root) = std::env::var_os(FIXTURE_ROOT).map(PathBuf::from) else {
        let Some(python) = test_python() else {
            return;
        };
        if !std::process::Command::new(&python)
            .args(["-c", "import sys; assert hasattr(sys, 'monitoring')"])
            .output()
            .expect("check symbol tracing support")
            .status
            .success()
        {
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        let startup = temp.path().join("startup");
        fs::create_dir(&startup).unwrap();
        fs::write(
            startup.join("sitecustomize.py"),
            r#"import sys

changed = False

def listen(event, args):
    global changed
    if event == "example.startup_audit_update":
        changed = True
    elif event == "example.startup_audit_read":
        args[0].append(changed)

sys.addaudithook(listen)
"#,
        )
        .unwrap();

        // Keep Python's startup environment local to this test's daemon and workers.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "daemon_lf_reruns_py311_tests::warm_daemon_startup_audit_state_change_reruns_reader",
                "--nocapture",
            ])
            .env(FIXTURE_ROOT, temp.path())
            .env("PYRN_TEST_PYTHON", python)
            .env("PYTHONPATH", startup)
            .env("PYTHONHASHSEED", "0")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .env_remove("PYTEST_ADDOPTS")
            .env_remove("PYTEST_PLUGINS")
            .output()
            .expect("run the isolated startup audit fixture");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("running 1 test"),
            "isolated audit fixture failed: stdout={stdout}\nstderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    };

    let python = std::env::var("PYRN_TEST_PYTHON").expect("fixture Python");
    let repo = root.join("repo");
    let cache = root.join("cache");
    fs::create_dir(&repo).unwrap();
    fs::write(
        repo.join("test_listener.py"),
        r#"import sys

def test_read():
    observed = []
    sys.audit("example.startup_audit_read", observed)
    assert observed == [False]
"#,
    )
    .unwrap();
    fs::write(
        repo.join("test_update.py"),
        r#"import sys

def test_update():
    sys.audit("example.startup_audit_update")
    observed = []
    sys.audit("example.startup_audit_read", observed)
    assert observed == [True]
"#,
    )
    .unwrap();

    let (handle, _) = start_daemon_with_cfg(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        config_file: None,
        markers: None,
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    })
    .await;
    let opts = |target: &str| UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            targets: vec![target.to_owned()],
            trace_granularity: "symbol".to_owned(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let reader = "test_listener.py::test_read";
    let read = execute_unified_run(&opts(reader)).await.unwrap();
    let repeat = execute_unified_run(&opts(reader)).await.unwrap();
    let update = execute_unified_run(&opts("test_update.py::test_update"))
        .await
        .unwrap();
    let changed = execute_unified_run(&opts(reader)).await;
    stop_daemon(&repo, &cache, &python, SlotRole::Verify, handle).await;
    let changed = changed.unwrap();
    assert_eq!(changed.report.failed, 1, "{:?}", changed.report.results);

    for (phase, output, nodeid, expected) in [
        ("read", read, reader, TestOutcome::Passed),
        ("repeat", repeat, reader, TestOutcome::Passed),
        (
            "update",
            update,
            "test_update.py::test_update",
            TestOutcome::Passed,
        ),
        ("changed state", changed, reader, TestOutcome::Failed),
    ] {
        assert_eq!(output.report.mode, "warm-daemon", "{phase}");
        assert_eq!(output.report.tests_cached, 0, "{phase}");
        assert_eq!(output.report.worker_restarts, 0, "{phase}");
        let [result] = output.report.results.as_slice() else {
            panic!(
                "{phase}: expected one result, got {:?}",
                output.report.results
            );
        };
        assert_eq!(result.nodeid, nodeid, "{phase}");
        assert_eq!(result.outcome, expected, "{phase}");
    }
}

#[tokio::test]
async fn warm_daemon_audit_callback_registration_invalidates_prior_pass() {
    run_daemon_audit_callback_registration(false).await;
}

#[tokio::test]
async fn warm_daemon_idle_audit_callback_registration_invalidates_prior_pass() {
    run_daemon_audit_callback_registration(true).await;
}

async fn run_daemon_audit_callback_registration(register_while_idle: bool) {
    let Some(python) = test_python() else {
        return;
    };
    if !std::process::Command::new(&python)
        .args(["-c", "import sys; assert hasattr(sys, 'monitoring')"])
        .output()
        .expect("check symbol tracing support")
        .status
        .success()
    {
        return;
    }

    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    // The handshake happens outside the checkout so it cannot invalidate a result key.
    let sync_dir = temp.path().join("audit-sync");
    fs::create_dir(&repo).unwrap();
    fs::create_dir(&sync_dir).unwrap();
    fs::write(
        repo.join("test_listener.py"),
        r#"import sys

def test_listener():
    markers = []
    sys.audit("example.run_audit_listener", markers)
    assert markers == []
"#,
    )
    .unwrap();
    let registration = r#"import sys

def listen(event, args):
    if event == "example.run_audit_listener":
        args[0].append(True)
"#;
    let register_test = if register_while_idle {
        r#"
from pathlib import Path
import threading
import time

def register_on_signal():
    sync_dir = Path(__file__).resolve().parent.parent / "audit-sync"
    signal = sync_dir / "register"
    deadline = time.monotonic() + 30
    while not signal.is_file():
        if time.monotonic() > deadline:
            return
        time.sleep(0.01)
    sys.addaudithook(listen)
    received = []
    sys.audit("example.run_audit_listener", received)
    if received == [True]:
        (sync_dir / "registered").touch()

def test_register():
    threading.Thread(target=register_on_signal, daemon=True).start()
"#
    } else {
        r#"

def test_register():
    sys.addaudithook(listen)
"#
    };
    fs::write(
        repo.join("test_registration.py"),
        format!("{registration}{register_test}"),
    )
    .unwrap();

    let (handle, _) = start_daemon_with_cfg(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        config_file: None,
        markers: None,
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    })
    .await;
    let opts = |target: &str| UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            targets: vec![target.to_owned()],
            trace_granularity: "symbol".to_owned(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let wait_for_clean_idle_worker = || async {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if matches!(
                    daemon_status(&repo, &python, SlotRole::Verify, Some(&cache)).await,
                    Ok(DaemonResponse::Status {
                        daemon_runtime_env_fp: Some(_),
                        ..
                    })
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("daemon finished resetting the clean worker");
    };

    let listener = "test_listener.py::test_listener";
    let first = execute_unified_run(&opts(listener)).await.unwrap();
    wait_for_clean_idle_worker().await;
    let repeat = execute_unified_run(&opts(listener)).await.unwrap();
    let registered = execute_unified_run(&opts("test_registration.py::test_register"))
        .await
        .unwrap();
    if register_while_idle {
        // Release the thread after both the unit and the post-run reset acknowledgment.
        wait_for_clean_idle_worker().await;
        fs::write(sync_dir.join("register"), b"").unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while !sync_dir.join("registered").is_file() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("idle worker registered and verified the audit callback");
    }
    let after = execute_unified_run(&opts(listener)).await;
    stop_daemon(&repo, &cache, &python, SlotRole::Verify, handle).await;
    let after = after.unwrap();

    assert_eq!(first.report.mode, "warm-daemon");
    assert_eq!(first.report.passed, 1, "{:?}", first.report.results);
    assert_eq!(first.cache_seeded, 1);
    assert!(first.report.trace_symbols_verified);
    assert_eq!(repeat.report.mode, "warm-daemon+cas");
    assert_eq!(repeat.report.tests_cached, 1, "{:?}", repeat.report.results);
    assert_eq!(registered.report.mode, "warm-daemon");
    assert_eq!(
        registered.report.passed, 1,
        "{:?}",
        registered.report.results
    );
    assert_eq!(
        after.report.mode, "warm-daemon",
        "{:?}",
        after.report.results
    );
    assert_eq!(after.report.tests_cached, 0);
    let [outcome] = after.report.results.as_slice() else {
        panic!("expected just the listener: {:?}", after.report.results);
    };
    assert_eq!(outcome.nodeid, listener);
    assert_eq!(outcome.outcome, TestOutcome::Failed);
    for (output, expect_opaque) in [(&registered, !register_while_idle), (&after, true)] {
        assert_eq!(output.report.worker_restarts, 0);
        if expect_opaque {
            assert_eq!(output.cache_seeded, 0);
        }
        assert_eq!(output.report.traces.len(), 1);
        assert_eq!(
            output.report.traces[0]
                .taint_reasons
                .iter()
                .any(|reason| reason == "dynamic:unverified_audit_callback"),
            expect_opaque,
            "{:?}",
            output.report.traces
        );
    }
}

#[tokio::test]
async fn daemon_status_config_and_extra_args_guard_cas_and_merge_client_args() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("strict_pytest.ini"),
        "[pytest]\ntestpaths = tests\nfilterwarnings =\n    error\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_warn.py"),
        concat!(
            "import warnings\n\n",
            "def test_emits_deprecation_warning():\n",
            "    warnings.warn('legacy api', DeprecationWarning)\n",
            "    assert True\n",
        ),
    )
    .unwrap();

    let base_opts = |daemon: bool, extra_args: Vec<String>| UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            extra_pytest_args: extra_args,
            ..RunConfig::default()
        },
        daemon,
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // 1. Cold `--cache` run passes under default warning filters and seeds CAS.
    let cold_seed = execute_unified_run(&base_opts(false, Vec::new()))
        .await
        .unwrap();
    assert_eq!(
        (
            cold_seed.report.exit_code,
            cold_seed.report.passed,
            cold_seed.cache_seeded
        ),
        (0, 1, 1),
        "{cold_seed:?}"
    );

    // 2. Start warm daemon with `-- --strict-markers -W error` and verify `Status` advertises it.
    let (handle, status_resp) = start_daemon_with_cfg(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: vec![
            "--strict-markers".to_owned(),
            "-W".to_owned(),
            "error".to_owned(),
        ],
    })
    .await;

    let DaemonResponse::Status {
        config_file,
        extra_pytest_args,
        daemon_runtime_env_fp,
        startup_contract: Some(contract),
        ..
    } = status_resp
    else {
        panic!("expected attested Status fields");
    };
    assert_eq!(config_file, None);
    assert_eq!(
        *extra_pytest_args,
        vec![
            "--strict-markers".to_owned(),
            "-W".to_owned(),
            "error".to_owned(),
        ]
    );
    assert!(daemon_runtime_env_fp.is_some());
    assert_eq!(contract.extra_pytest_args, *extra_pytest_args);

    // 3. `--daemon --cache` with no client extra args MUST NOT serve the cold CAS pass:
    //    it must fold daemon `-W error` into `cas_env_fp` and fail on `DeprecationWarning`!
    let warm_strict = execute_unified_run(&base_opts(true, Vec::new()))
        .await
        .unwrap();
    assert_eq!(
        (
            warm_strict.report.exit_code,
            warm_strict.report.failed,
            warm_strict.report.tests_cached,
            warm_strict.cache_seeded
        ),
        (1, 1, 0, 0),
        "{warm_strict:?}"
    );

    // 4. Passing client `-- -vv` MUST merge with daemon startup `--strict-markers -W error`
    //    rather than overwriting daemon startup args!
    let warm_merged = execute_unified_run(&base_opts(true, vec!["-vv".to_owned()]))
        .await
        .unwrap();
    assert_eq!(
        (
            warm_merged.report.exit_code,
            warm_merged.report.failed,
            warm_merged.report.tests_cached
        ),
        (1, 1, 0),
        "client `-- -vv` must not drop daemon startup `-W error`: {warm_merged:?}"
    );
    stop_daemon(&repo, &cache, &python, SlotRole::Verify, handle).await;

    // 5. Start warm daemon with `-c strict_pytest.ini`: `--daemon --cache` must ALSO miss the
    //    cold default-config CAS entry and fail under `filterwarnings = error`!
    let (cfg_handle, cfg_status) = start_daemon_with_cfg(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: Some(PathBuf::from("strict_pytest.ini")),
        markers: None,
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    })
    .await;
    if let DaemonResponse::Status { config_file, .. } = cfg_status {
        assert_eq!(config_file.as_deref(), Some("strict_pytest.ini"));
    } else {
        panic!("expected Status");
    }

    let warm_cfg = execute_unified_run(&base_opts(true, Vec::new()))
        .await
        .unwrap();
    assert_eq!(
        (
            warm_cfg.report.exit_code,
            warm_cfg.report.failed,
            warm_cfg.report.tests_cached,
            warm_cfg.cache_seeded
        ),
        (1, 1, 0, 0),
        "daemon `-c strict_pytest.ini` must not hit default-config CAS entry: {warm_cfg:?}"
    );
    stop_daemon(&repo, &cache, &python, SlotRole::Verify, cfg_handle).await;
}

#[tokio::test]
async fn lf_persists_collection_errors_clears_on_cas_hit_and_ignores_synthetic_teardown() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_ok.py"),
        "def test_ok():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_broken.py"),
        "import nonexistent_module_for_158\n\ndef test_never_reached():\n    assert True\n",
    )
    .unwrap();

    let layout = CacheLayout::prepare(Some(&cache), SlotRole::Verify, &repo, &python, "").unwrap();

    // 1. Cold run: `test_ok.py` passes while `test_broken.py` fails collection (`ImportError`).
    let cold_err = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .unwrap();
    assert_ne!(cold_err.exit_code, 0, "{cold_err:?}");
    assert!(!cold_err.collection_errors.is_empty(), "{cold_err:?}");
    let lf_after_cold = LastFailedStore::load(&layout.last_failed_path);
    assert!(
        lf_after_cold
            .failed_files()
            .contains("tests/test_broken.py"),
        "cold run must persist broken collection file in last_failed.json: {lf_after_cold:?}"
    );

    // Subsequent `--lf --lfnf=none` via unified pipeline must re-run `tests/test_broken.py` and exit `2` (never `0`!).
    let cold_lf = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache.clone()),
            last_failed: true,
            last_failed_no_failures: LastFailedNoFailures::None,
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: false,
        cache: false,
        ..UnifiedRunOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(cold_lf.report.exit_code, 2, "{cold_lf:?}");

    // 2. Same verification on warm daemon (`--daemon`)!
    let _ = fs::remove_file(&layout.last_failed_path);
    let (handle, _) = start_daemon_with_cfg(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    })
    .await;

    let warm_err = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        cache: false,
        ..UnifiedRunOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(warm_err.report.exit_code, 2, "{warm_err:?}");
    let lf_after_warm = LastFailedStore::load(&layout.last_failed_path);
    assert!(
        lf_after_warm
            .failed_files()
            .contains("tests/test_broken.py"),
        "daemon run must persist broken collection file in last_failed.json: {lf_after_warm:?}"
    );

    let warm_lf_broken = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache.clone()),
            last_failed: true,
            last_failed_no_failures: LastFailedNoFailures::None,
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        cache: false,
        ..UnifiedRunOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(warm_lf_broken.report.exit_code, 2, "{warm_lf_broken:?}");

    // Fix `tests/test_broken.py` and run `--lf --lfnf=none`: must run the fixed file and clear `last_failed.json`!
    fs::write(
        repo.join("tests/test_broken.py"),
        "def test_recovered():\n    assert True\n",
    )
    .unwrap();
    let warm_lf_fixed = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache.clone()),
            last_failed: true,
            last_failed_no_failures: LastFailedNoFailures::None,
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        cache: false,
        ..UnifiedRunOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(
        (warm_lf_fixed.report.exit_code, warm_lf_fixed.report.passed),
        (0, 1),
        "{warm_lf_fixed:?}"
    );
    assert!(LastFailedStore::load(&layout.last_failed_path).is_empty());

    // 2b. Regression for PRRT_kwDOV9gUg87AR54E: when a broken file is fixed to collect ZERO tests,
    // `--lf --lfnf=none` (both warm daemon and cold) must clear its whole-file failure marker so
    // subsequent `--lf --lfnf=none` calls do not re-select the file indefinitely; meanwhile `-k`
    // deselection of real tests must NOT prematurely clear a whole-file failure marker.
    fs::write(repo.join("tests/test_broken.py"), "def broken(:\n").unwrap();
    let warm_broken_again = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        cache: false,
        ..UnifiedRunOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(warm_broken_again.report.exit_code, 2);
    assert!(
        LastFailedStore::load(&layout.last_failed_path)
            .failed_files()
            .contains("tests/test_broken.py")
    );

    // Fix syntax with a test that is deselected by `-k` -> marker must remain until tests run or
    // the file genuinely collects zero tests.
    fs::write(
        repo.join("tests/test_broken.py"),
        "def test_unselected():\n    assert False\n",
    )
    .unwrap();
    let warm_deselected = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache.clone()),
            last_failed: true,
            last_failed_no_failures: LastFailedNoFailures::None,
            keyword: Some("definitely_unmatched_keyword".to_owned()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        cache: false,
        ..UnifiedRunOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(warm_deselected.report.deselected, 1, "{warm_deselected:?}");
    assert!(
        LastFailedStore::load(&layout.last_failed_path)
            .failed_files()
            .contains("tests/test_broken.py"),
        "deselected tests must not clear whole-file collection-error marker"
    );

    // Fix `tests/test_broken.py` to a valid helper module with zero tests -> warm `--lf --lfnf=none`
    // must clear `"tests/test_broken.py"` and the next `--lf --lfnf=none` must select nothing!
    fs::write(repo.join("tests/test_broken.py"), "HELPER_CONSTANT = 42\n").unwrap();
    let warm_lf_zero = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache.clone()),
            last_failed: true,
            last_failed_no_failures: LastFailedNoFailures::None,
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        cache: false,
        ..UnifiedRunOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(
        (
            warm_lf_zero.report.exit_code,
            warm_lf_zero.report.total_collected
        ),
        (0, 0),
        "{warm_lf_zero:?}"
    );
    assert!(
        LastFailedStore::load(&layout.last_failed_path).is_empty(),
        "warm --lf on zero-test fixed file must clear whole-file collection-error marker"
    );
    let warm_lf_after_zero = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache.clone()),
            last_failed: true,
            last_failed_no_failures: LastFailedNoFailures::None,
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        cache: false,
        ..UnifiedRunOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(
        (
            warm_lf_after_zero.report.exit_code,
            warm_lf_after_zero.report.total_collected,
            warm_lf_after_zero.report.worker_stats.len(),
        ),
        (0, 0, 0),
        "subsequent warm --lf --lfnf=none must short-circuit without dispatching workers: {warm_lf_after_zero:?}"
    );
    stop_daemon(&repo, &cache, &python, SlotRole::Verify, handle).await;

    // Verify unified `--cache --lf --lfnf=none` also clears a zero-test fixed file and short-circuits!
    let cas_zero_cache = temp.path().join("cas_zero_cache");
    let cas_zero_layout =
        CacheLayout::prepare(Some(&cas_zero_cache), SlotRole::Verify, &repo, &python, "").unwrap();
    fs::write(repo.join("tests/test_broken.py"), "def broken_cas(:\n").unwrap();
    let cas_broken_zero = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cas_zero_cache.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: false,
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(cas_broken_zero.report.exit_code, 2);
    assert!(
        LastFailedStore::load(&cas_zero_layout.last_failed_path)
            .failed_files()
            .contains("tests/test_broken.py")
    );
    fs::write(repo.join("tests/test_broken.py"), "HELPER_CONSTANT = 42\n").unwrap();
    let cas_lf_zero = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cas_zero_cache.clone()),
            last_failed: true,
            last_failed_no_failures: LastFailedNoFailures::None,
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: false,
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(
        (
            cas_lf_zero.report.exit_code,
            cas_lf_zero.report.total_collected
        ),
        (0, 0)
    );
    assert!(LastFailedStore::load(&cas_zero_layout.last_failed_path).is_empty());
    let cas_lf_after_zero = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cas_zero_cache.clone()),
            last_failed: true,
            last_failed_no_failures: LastFailedNoFailures::None,
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: false,
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(
        cas_lf_after_zero.report.worker_limit_reason,
        "last_failed_none"
    );

    // Verify cold `execute_cold_run` `--lf --lfnf=none` also clears a zero-test fixed file!
    fs::write(repo.join("tests/test_broken.py"), "def broken_cold(:\n").unwrap();
    let cold_broken_zero = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .unwrap();
    assert_eq!(cold_broken_zero.exit_code, 1);
    assert!(
        LastFailedStore::load(&layout.last_failed_path)
            .failed_files()
            .contains("tests/test_broken.py")
    );
    fs::write(repo.join("tests/test_broken.py"), "HELPER_CONSTANT = 42\n").unwrap();
    let cold_lf_zero = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        last_failed: true,
        last_failed_no_failures: LastFailedNoFailures::None,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .unwrap();
    assert_eq!(
        (cold_lf_zero.exit_code, cold_lf_zero.total_collected),
        (0, 0)
    );
    assert!(
        LastFailedStore::load(&layout.last_failed_path).is_empty(),
        "cold --lf on zero-test fixed file must clear whole-file collection-error marker"
    );
    fs::write(
        repo.join("tests/test_broken.py"),
        "def test_recovered():\n    assert True\n",
    )
    .unwrap();

    // 3. 100% CAS hit (`cold+cas`) must clear stale `last_failed.json` entries!
    let cas_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: false,
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let seeded = execute_unified_run(&cas_opts).await.unwrap();
    assert_eq!((seeded.report.exit_code, seeded.cache_seeded), (0, 2));

    // Break `test_broken.py` on an uncached cold run -> recorded in `last_failed.json`.
    fs::write(
        repo.join("tests/test_broken.py"),
        "def test_recovered():\n    assert False\n",
    )
    .unwrap();
    let failed_cold = execute_unified_run(&UnifiedRunOptions {
        cache: false,
        ..cas_opts.clone()
    })
    .await
    .unwrap();
    assert_eq!(failed_cold.report.exit_code, 1);
    assert!(!LastFailedStore::load(&layout.last_failed_path).is_empty());

    // Revert `test_broken.py` to the cached passing version -> 100% zero-worker CAS hit (`cold+cas`)
    // must clear `last_failed.json`!
    fs::write(
        repo.join("tests/test_broken.py"),
        "def test_recovered():\n    assert True\n",
    )
    .unwrap();
    let all_cached_run = execute_unified_run(&cas_opts).await.unwrap();
    assert_eq!(all_cached_run.report.mode, "cold+cas");
    assert_eq!(all_cached_run.report.workers_requested, 0);
    assert_eq!(all_cached_run.report.tests_cached, 2);
    assert!(
        LastFailedStore::load(&layout.last_failed_path).is_empty(),
        "100% CAS hit must clear last_failed.json"
    );

    // 4. Synthetic `<session teardown:...>` errors must never pollute `last_failed.json` or `timings.json`!
    let td_repo = temp.path().join("td_repo");
    let td_cache = temp.path().join("td_cache");
    fs::create_dir_all(td_repo.join("tests")).unwrap();
    fs::write(td_repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        td_repo.join("tests/conftest.py"),
        concat!(
            "import pytest\n\n",
            "def pytest_sessionfinish(session, exitstatus):\n",
            "    pass\n\n",
            "@pytest.fixture(scope='session', autouse=True)\n",
            "def broken_session_teardown():\n",
            "    yield\n",
            "    raise RuntimeError('boom in session teardown')\n",
        ),
    )
    .unwrap();
    fs::write(
        td_repo.join("tests/test_td.py"),
        "def test_body_passes():\n    assert True\n",
    )
    .unwrap();

    let (td_handle, _) = start_daemon_with_cfg(DaemonServeConfig {
        project_root: td_repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(td_cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    })
    .await;
    let td_out = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: td_repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(td_cache.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        cache: false,
        ..UnifiedRunOptions::default()
    })
    .await
    .unwrap();
    assert_ne!(td_out.report.exit_code, 0);
    assert!(
        td_out
            .report
            .results
            .iter()
            .any(|r| r.nodeid.starts_with("<session teardown:"))
    );
    let td_layout =
        CacheLayout::prepare(Some(&td_cache), SlotRole::Verify, &td_repo, &python, "").unwrap();
    let td_lf = LastFailedStore::load(&td_layout.last_failed_path);
    assert!(
        td_lf.failed_by_file.keys().all(|k| !k.starts_with('<')),
        "synthetic teardown pseudo-path leaked into last_failed.json: {td_lf:?}"
    );
    let td_timings = TimingHistory::load(&td_layout.timings_path);
    assert!(
        td_timings.file_ms.keys().all(|k| !k.starts_with('<'))
            && td_timings.test_ms.keys().all(|k| !k.starts_with('<')),
        "synthetic teardown pseudo-path leaked into timings.json: {td_timings:?}"
    );
    stop_daemon(&td_repo, &td_cache, &python, SlotRole::Verify, td_handle).await;
}

#[tokio::test]
async fn reruns_preserves_daemon_coverage_skips_timeouts_and_breaks_on_worker_error() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();

    // 1. `--daemon --cov --reruns 1 --cov-fail-under=95`: passing flake rerun must retain coverage!
    if python_has_coverage(&python) {
        let cov_repo = temp.path().join("cov_repo");
        let cov_cache = temp.path().join("cov_cache");
        let marker_dir = temp.path().join("markers");
        fs::create_dir_all(cov_repo.join("pkg")).unwrap();
        fs::create_dir_all(cov_repo.join("tests")).unwrap();
        fs::create_dir_all(&marker_dir).unwrap();
        fs::write(cov_repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
        fs::write(cov_repo.join("pkg/__init__.py"), "").unwrap();
        fs::write(
            cov_repo.join("pkg/calc.py"),
            concat!(
                "def compute(ok: bool) -> int:\n",
                "    if not ok:\n",
                "        raise ValueError('transient failure')\n",
                "    a = 10\n",
                "    b = 20\n",
                "    c = a + b\n",
                "    d = c * 2\n",
                "    e = d - 5\n",
                "    return e\n",
            ),
        )
        .unwrap();
        let attempt_flag = marker_dir.join("attempt_once.flag");
        fs::write(
            cov_repo.join("tests/test_flaky_cov.py"),
            format!(
                concat!(
                    "from pathlib import Path\n",
                    "from pkg.calc import compute\n\n",
                    "FLAG = Path(r'''{}''')\n\n",
                    "def test_flaky_covers_all_lines_on_rerun():\n",
                    "    if not FLAG.exists():\n",
                    "        FLAG.write_text('1', encoding='utf-8')\n",
                    "        compute(False)\n",
                    "    assert compute(True) == 55\n",
                ),
                attempt_flag.display()
            ),
        )
        .unwrap();

        let (handle, _) = start_daemon_with_cfg(DaemonServeConfig {
            project_root: cov_repo.clone(),
            python_exe: python.clone(),
            config_file: None,
            markers: None,
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cov_cache.clone()),
            sqlite_template: false,
            extra_pytest_args: Vec::new(),
        })
        .await;

        let out = execute_unified_run(&UnifiedRunOptions {
            run: RunConfig {
                project_root: cov_repo.clone(),
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                cache_dir: Some(cov_cache.clone()),
                reruns: 1,
                cov_sysmon: true,
                cov_source: vec!["pkg".to_owned()],
                cov_report: vec!["term".to_owned()],
                cov_fail_under: Some(95.0),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            daemon: true,
            cache: false,
            ..UnifiedRunOptions::default()
        })
        .await
        .unwrap();

        assert_eq!(out.report.verdict, ExecVerdict::Flaky, "{out:?}");
        assert_eq!(out.report.exit_code, 0, "{out:?}");
        assert_eq!(out.report.coverage_threshold_error, None, "{out:?}");
        stop_daemon(&cov_repo, &cov_cache, &python, SlotRole::Verify, handle).await;
    }

    // 2. Pool `--reruns 3`: a test that fails on Attempt 1 and times out on Rerun 1 must NOT rerun again!
    let to_repo = temp.path().join("to_repo");
    let to_cache = temp.path().join("to_cache");
    let to_markers = temp.path().join("to_markers");
    fs::create_dir_all(to_repo.join("tests")).unwrap();
    fs::create_dir_all(&to_markers).unwrap();
    fs::write(to_repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    let to_flag = to_markers.join("hang_on_rerun.flag");
    fs::write(
        to_repo.join("tests/test_timeout_rerun.py"),
        format!(
            concat!(
                "import time\n",
                "from pathlib import Path\n\n",
                "FLAG = Path(r'''{}''')\n\n",
                "def test_fails_then_times_out():\n",
                "    if not FLAG.exists():\n",
                "        FLAG.write_text('1', encoding='utf-8')\n",
                "        assert False, 'attempt 1 fast fail'\n",
                "    time.sleep(30)\n",
            ),
            to_flag.display()
        ),
    )
    .unwrap();

    let to_rep = execute_cold_run(&RunConfig {
        project_root: to_repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(to_cache.clone()),
        // The collection watchdog gets twice this budget. Allow pytest to initialize on
        // busy CI workers before checking the timeout on the deliberately slow rerun.
        test_timeout_secs: 5,
        reruns: 3,
        ..RunConfig::default()
    })
    .await
    .unwrap();
    assert!(to_rep.collection_errors.is_empty(), "{to_rep:?}");
    assert_eq!(to_rep.timed_out, 1, "{to_rep:?}");
    let rec = to_rep
        .results
        .iter()
        .find(|r| r.nodeid.ends_with("test_fails_then_times_out"))
        .expect("timed out test record");
    assert_eq!(rec.outcome, TestOutcome::TimedOut);
    assert_eq!(
        rec.attempts, 2,
        "TimedOut on rerun 1 must stop further reruns (expected 2 attempts, got {}): {to_rep:?}",
        rec.attempts
    );

    // 3. `WorkerError` during flake rerun must break immediately instead of hanging until `test_timeout_secs`!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let listener = Arc::new(Mutex::new(listener));
    let auth_token = "test-worker-error-token".to_owned();

    // Spawn a lightweight mock worker task speaking the NDJSON protocol:
    // - Unit 1: collects & fails `tests/test_we.py::test_err`
    // - Unit 2 (`flake-r1-s1`): emits `worker_error` without `unit_done`!
    let mock_repo = temp.path().join("mock_repo");
    fs::create_dir_all(mock_repo.join("tests")).unwrap();
    fs::write(
        mock_repo.join("tests/test_we.py"),
        "def test_err():\n    assert False\n",
    )
    .unwrap();

    let tok_clone = auth_token.clone();
    let mock_client = tokio::spawn(async move {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let hello = serde_json::json!({
            "event": "hello",
            "auth_token": tok_clone,
            "worker_id": "w0-hermetic",
            "pid": std::process::id(),
            "lane": "hermetic",
            "boot_ms": 1.0,
        });
        stream
            .write_all(format!("{hello}\n").as_bytes())
            .await
            .unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();

        // Command 1: initial unit -> fail `tests/test_we.py::test_err`
        reader.read_line(&mut line).await.unwrap();
        let cmd1: serde_json::Value = serde_json::from_str(&line).unwrap();
        let uid1 = cmd1["unit_id"].as_str().unwrap().to_owned();
        for ev in [
            serde_json::json!({
                "event": "unit_collected",
                "unit_id": uid1,
                "nodeids": ["tests/test_we.py::test_err"],
                "deselected": 0,
                "collect_ms": 0.1,
            }),
            serde_json::json!({
                "event": "test_start",
                "unit_id": uid1,
                "nodeid": "tests/test_we.py::test_err",
            }),
            serde_json::json!({
                "event": "test_result",
                "unit_id": uid1,
                "nodeid": "tests/test_we.py::test_err",
                "outcome": "failed",
                "setup_ms": 0.1,
                "call_ms": 0.1,
                "teardown_ms": 0.1,
                "fast_path": false,
                "longrepr": "AssertionError",
            }),
            serde_json::json!({
                "event": "unit_done",
                "unit_id": uid1,
                "db_setup_ms": 0.0,
                "db_template_hit": false,
                "db_template_hits": 0,
            }),
        ] {
            w.write_all(format!("{ev}\n").as_bytes()).await.unwrap();
        }

        // Command 2: flake rerun -> emit `worker_error` and keep socket open (just like `pyrn_worker.py` `continue`!)
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let err_ev = serde_json::json!({
            "event": "worker_error",
            "message": "simulated coverage initialization failed on rerun",
        });
        w.write_all(format!("{err_ev}\n").as_bytes()).await.unwrap();

        // Wait for shutdown or drop so socket does NOT EOF early.
        line.clear();
        let _ = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line)).await;
    });

    // Build a LiveWorker connected to our mock worker via `listener`.
    let sandbox_root = temp.path().join("sandboxes");
    fs::create_dir_all(&sandbox_root).unwrap();
    let sandbox = WorkerSandbox::create(&sandbox_root, 0, "w0-hermetic", None).unwrap();
    let dummy_child = tokio::process::Command::new(&python)
        .args(["-c", "import time; time.sleep(10)"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (accepted_stream, _) = listener.lock().await.accept().await.unwrap();
    let (rh, wh) = accepted_stream.into_split();
    let mut br = BufReader::new(rh);
    let mut hello_line = String::new();
    br.read_line(&mut hello_line).await.unwrap();
    let live_worker = pyrn_runner::LiveWorker {
        worker_id: "w0-hermetic".to_owned(),
        slot_index: 0,
        lane: ResourceLane::Hermetic,
        pid: dummy_child.id().unwrap_or(0),
        boot_ms: 1.0,
        child: dummy_child,
        reader: br,
        writer: wh,
        sandbox,
        stderr_buf: Arc::new(Mutex::new(String::new())),
        restarts: 0,
        generation: 0,
        warm_files: std::collections::HashSet::new(),
        loaded_subdir_conftests: std::collections::BTreeSet::new(),
        tainted_dynamic_plugin: false,
        reflect_lines_loaded: false,
        boot_absent_assets: Some(Vec::new()),
        independent_conftests: None,
        unverified_audit_callback: Some(false),
    };

    let disc =
        pyrn_runner::discover_test_files(&mock_repo, &[], None, &pyrn_core::PyrnConfig::default())
            .unwrap();
    let history = TimingHistory::default();
    let (queue, _, _) =
        pyrn_runner::AffinityWorkQueue::build(&disc, &history, 1, false, None, None);
    let spec = WorkerSpawnSpec {
        project_root: mock_repo.clone(),
        python_exe: python.clone(),
        worker_script: temp.path().join("unused_worker.py"),
        config_file: None,
        conftest_seed_dir: None,
        extra_conftest_seeds: Vec::new(),
        markers: None,
        sqlite_template_path: None,
        sandbox_parent: sandbox_root,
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
        capture_boot_trace: true,
        metadata_root_watch: false,
        reflect_symbol_lines: None,
        env_overrides: BTreeMap::new(),
        passthrough_stdout: false,
        host: "127.0.0.1".to_owned(),
        port,
        auth_token,
    };
    let run_cfg = RunConfig {
        project_root: mock_repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        test_timeout_secs: 30, // Would take 30s if `WorkerError` hung!
        reruns: 1,
        ..RunConfig::default()
    };

    let t0 = Instant::now();
    let (we_report, mut surviving) = execute_on_pool(
        vec![live_worker],
        queue,
        &spec,
        &listener,
        &run_cfg,
        &[],
        "warm-daemon",
        "explicit",
        0,
        0,
        t0,
        None,
    )
    .await
    .unwrap();
    let elapsed = t0.elapsed();
    for w in surviving.drain(..) {
        w.graceful_shutdown().await;
    }
    let _ = mock_client.await;
    assert!(
        elapsed < Duration::from_secs(5),
        "WorkerError in flake rerun hung for {elapsed:?} instead of breaking immediately!"
    );
    assert!(
        we_report
            .collection_errors
            .iter()
            .any(|e| e.contains("simulated coverage initialization failed on rerun")),
        "expected WorkerError message in collection_errors: {:?}",
        we_report.collection_errors
    );
}

#[tokio::test]
async fn live_cold_ndjson_reconciles_flaky_crashed_and_timed_out_events() {
    if std::env::var("PYRN_INNER_NDJSON_158_REPO").is_ok() {
        let repo = PathBuf::from(std::env::var("PYRN_INNER_NDJSON_158_REPO").unwrap());
        let cache = PathBuf::from(std::env::var("PYRN_INNER_NDJSON_158_CACHE").unwrap());
        let python = std::env::var("PYRN_INNER_NDJSON_158_PYTHON").unwrap();
        let _ = execute_unified_run(&UnifiedRunOptions {
            run: RunConfig {
                project_root: repo,
                python_exe: python,
                workers: Some(1),
                role: SlotRole::Verify,
                cache_dir: Some(cache),
                test_timeout_secs: 1,
                reruns: 1,
                ndjson: true,
                ..RunConfig::default()
            },
            daemon: false,
            cache: false,
            ..UnifiedRunOptions::default()
        })
        .await
        .unwrap();
        return;
    }

    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    let flags = temp.path().join("flags");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(&flags).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    let flake_flag = flags.join("flake.flag");
    fs::write(
        repo.join("tests/test_stream_events.py"),
        format!(
            concat!(
                "import os\n",
                "import time\n",
                "from pathlib import Path\n\n",
                "FLAKE_FLAG = Path(r'''{}''')\n\n",
                "def test_pass():\n",
                "    assert True\n\n",
                "def test_flaky():\n",
                "    if not FLAKE_FLAG.exists():\n",
                "        FLAKE_FLAG.write_text('1', encoding='utf-8')\n",
                "        assert False, 'attempt 1 fail'\n",
                "    assert True\n\n",
                "def test_crash():\n",
                "    os._exit(42)\n\n",
                "def test_timeout():\n",
                "    time.sleep(10)\n",
            ),
            flake_flag.display()
        ),
    )
    .unwrap();

    let current_exe = std::env::current_exe().unwrap();
    let out = std::process::Command::new(current_exe)
        .args([
            "--exact",
            "daemon_lf_reruns_py311_tests::live_cold_ndjson_reconciles_flaky_crashed_and_timed_out_events",
            "--nocapture",
        ])
        .env("PYRN_INNER_NDJSON_158_REPO", &repo)
        .env("PYRN_INNER_NDJSON_158_CACHE", &cache)
        .env("PYRN_INNER_NDJSON_158_PYTHON", &python)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "inner test failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let events: Vec<serde_json::Value> = stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line.trim()).ok())
        .filter(|v| v.get("type").is_some())
        .collect();
    assert!(
        events.len() >= 6,
        "expected NDJSON stream events, got: {stdout}"
    );
    assert_eq!(events.first().unwrap()["type"], "run_started");
    assert_eq!(events.last().unwrap()["type"], "run_finished");

    let mut finished_by_nodeid: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for ev in &events {
        if ev["type"] == "test_finished" {
            let nid = ev["nodeid"].as_str().unwrap().to_owned();
            let outcome = ev["outcome"].as_str().unwrap().to_owned();
            finished_by_nodeid.entry(nid).or_default().push(outcome);
        }
    }

    assert_eq!(
        finished_by_nodeid.get("tests/test_stream_events.py::test_pass"),
        Some(&vec!["passed".to_owned()]),
        "{finished_by_nodeid:?}"
    );
    assert_eq!(
        finished_by_nodeid.get("tests/test_stream_events.py::test_flaky"),
        Some(&vec!["flaky".to_owned()]),
        "flaky test must emit a single reconciled `flaky` test_finished event: {finished_by_nodeid:?}"
    );
    assert_eq!(
        finished_by_nodeid.get("tests/test_stream_events.py::test_crash"),
        Some(&vec!["crashed".to_owned()]),
        "crashed test must emit `crashed` test_finished in live NDJSON: {finished_by_nodeid:?}"
    );
    assert_eq!(
        finished_by_nodeid.get("tests/test_stream_events.py::test_timeout"),
        Some(&vec!["timed_out".to_owned()]),
        "timed_out test must emit `timed_out` test_finished in live NDJSON: {finished_by_nodeid:?}"
    );

    let run_fin = events.last().unwrap();
    assert_eq!(run_fin["passed"], 1);
    assert_eq!(run_fin["flaky"], 1);
    assert_eq!(run_fin["crashed"], 1);
    assert_eq!(run_fin["timed_out"], 1);
    assert_eq!(run_fin["failed"], 0);
}

#[tokio::test]
async fn boot_listener_isolates_stalled_invalid_and_oversized_pre_auth_probes() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    let sandbox_parent = temp.path().join("sb");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(&sandbox_parent).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_hello.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    let layout = CacheLayout::prepare(Some(&cache), SlotRole::Verify, &repo, &python, "").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let listener = Arc::new(Mutex::new(listener));

    // Fire 5 hostile/stray pre-auth connections BEFORE & DURING `spawn_worker_pool`:
    let probe_task = tokio::spawn(async move {
        // 1. Stalled slowloris socket sending 0 bytes for 10s
        let _stalled = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        // 2. Invalid UTF-8 line
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)).await {
            let _ = s.write_all(b"\xff\xfe\xfd\n").await;
        }
        // 3. HTTP plaintext non-JSON probe
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)).await {
            let _ = s
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await;
        }
        // 4. Unauthenticated Hello with wrong token
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)).await {
            let bad = serde_json::json!({
                "event": "hello",
                "auth_token": "wrong-token",
                "worker_id": "w0-hermetic",
                "pid": 99999,
                "lane": "hermetic",
                "boot_ms": 0.1,
            });
            let _ = s.write_all(format!("{bad}\n").as_bytes()).await;
        }
        // 5. Oversized > 64 KiB frame without newline
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)).await {
            let huge = vec![b'X'; 128 * 1024];
            let _ = s.write_all(&huge).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let spec = WorkerSpawnSpec {
        project_root: repo.clone(),
        python_exe: python.clone(),
        worker_script: layout.worker_script.clone(),
        config_file: None,
        conftest_seed_dir: None,
        extra_conftest_seeds: Vec::new(),
        markers: None,
        sqlite_template_path: None,
        sandbox_parent,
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
        capture_boot_trace: true,
        metadata_root_watch: false,
        reflect_symbol_lines: None,
        env_overrides: BTreeMap::new(),
        passthrough_stdout: false,
        host: "127.0.0.1".to_owned(),
        port,
        auth_token: "real-secret-token".to_owned(),
    };

    let t0 = Instant::now();
    let mut workers = spawn_worker_pool(
        &spec,
        &listener,
        &[ResourceLane::Hermetic, ResourceLane::Hermetic],
    )
    .await
    .expect("worker pool must ignore unauthenticated probes and boot cleanly");
    assert_eq!(workers.len(), 2);
    assert!(
        t0.elapsed() < Duration::from_secs(20),
        "stalled probe blocked worker startup: {:?}",
        t0.elapsed()
    );
    for w in workers.drain(..) {
        w.graceful_shutdown().await;
    }
    probe_task.abort();
}

#[tokio::test]
async fn python_311_guards_default_and_explicit_coverage_core() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();

    // 1. Verify `WorkerSandbox::apply_env_with_cov_branch` against 3.11 vs 3.12 `pyvenv.cfg`!
    let sb = WorkerSandbox::create(temp.path(), 0, "w0-hermetic", None).unwrap();
    let make_fake_venv = |name: &str, ver: &str| -> PathBuf {
        let vdir = temp.path().join(name);
        let bin_dir = if cfg!(windows) {
            vdir.join("Scripts")
        } else {
            vdir.join("bin")
        };
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(
            vdir.join("pyvenv.cfg"),
            format!("home = /usr/bin\nversion_info = {ver}\n"),
        )
        .unwrap();
        let py_bin = bin_dir.join(if cfg!(windows) {
            "python.exe"
        } else {
            "python"
        });
        fs::write(&py_bin, b"stub").unwrap();
        py_bin
    };

    let py311 = make_fake_venv("venv311", "3.11.9");
    let py312 = make_fake_venv("venv312", "3.12.8");

    let get_cov_core = |cmd: &tokio::process::Command| -> Option<String> {
        cmd.as_std()
            .get_envs()
            .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("COVERAGE_CORE"))
            .and_then(|(_, v)| v.map(|s| s.to_string_lossy().into_owned()))
    };

    let mut cmd311 = tokio::process::Command::new(&py311);
    cmd311.current_dir(temp.path());
    cmd311.env_remove("COVERAGE_CORE");
    sb.apply_env_with_cov_branch(&mut cmd311, true, false);
    assert_eq!(
        get_cov_core(&cmd311),
        None,
        "Python 3.11 must NOT receive default COVERAGE_CORE=sysmon"
    );

    let mut cmd311_explicit = tokio::process::Command::new(&py311);
    cmd311_explicit.current_dir(temp.path());
    cmd311_explicit.env("COVERAGE_CORE", "ctrace");
    sb.apply_env_with_cov_branch(&mut cmd311_explicit, true, false);
    assert_eq!(
        get_cov_core(&cmd311_explicit).as_deref(),
        Some("ctrace"),
        "explicit COVERAGE_CORE override must be preserved"
    );

    let mut cmd312 = tokio::process::Command::new(&py312);
    cmd312.current_dir(temp.path());
    cmd312.env_remove("COVERAGE_CORE");
    sb.apply_env_with_cov_branch(&mut cmd312, true, false);
    assert_eq!(
        get_cov_core(&cmd312).as_deref(),
        Some("sysmon"),
        "Python 3.12 must receive COVERAGE_CORE=sysmon when cov_branch is false"
    );

    let mut cmd312_branch = tokio::process::Command::new(&py312);
    cmd312_branch.current_dir(temp.path());
    cmd312_branch.env_remove("COVERAGE_CORE");
    sb.apply_env_with_cov_branch(&mut cmd312_branch, true, true);
    assert_eq!(
        get_cov_core(&cmd312_branch),
        None,
        "cov_branch=true must leave COVERAGE_CORE unset"
    );

    // A warm daemon still honors an explicit per-run core without sys.monitoring.
    if python_has_coverage(&python) {
        let cov_core_repo = temp.path().join("repo_daemon_cov_core");
        let cov_core_cache = temp.path().join("cache_daemon_cov_core");
        fs::create_dir_all(cov_core_repo.join("tests")).unwrap();
        fs::write(
            cov_core_repo.join("pytest.ini"),
            "[pytest]\ntestpaths = tests\n",
        )
        .unwrap();
        fs::write(
            cov_core_repo.join("tests/test_cov_core.py"),
            "import os\n\ndef test_explicit_cov_core_forwarded():\n    assert os.environ.get('COVERAGE_CORE') == 'pytrace'\n",
        )
        .unwrap();

        let (d_handle, _) = start_daemon_with_cfg(DaemonServeConfig {
            project_root: cov_core_repo.clone(),
            python_exe: python.clone(),
            config_file: None,
            markers: None,
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cov_core_cache.clone()),
            sqlite_template: false,
            extra_pytest_args: Vec::new(),
        })
        .await;

        let mut cov_env = without_monitoring(temp.path(), "");
        cov_env.insert("COVERAGE_CORE".to_owned(), "pytrace".to_owned());
        let daemon_cov_out = execute_unified_run_with_env(
            &UnifiedRunOptions {
                run: RunConfig {
                    project_root: cov_core_repo.clone(),
                    python_exe: python.clone(),
                    workers: Some(1),
                    role: SlotRole::Verify,
                    cache_dir: Some(cov_core_cache.clone()),
                    cov_sysmon: true,
                    test_timeout_secs: 20,
                    env_overrides: cov_env.clone(),
                    ..RunConfig::default()
                },
                daemon: true,
                cache: false,
                ..UnifiedRunOptions::default()
            },
            Some(&cov_env),
        )
        .await
        .unwrap();
        assert_eq!(daemon_cov_out.report.exit_code, 0, "{daemon_cov_out:?}");
        assert_eq!(daemon_cov_out.report.passed, 1);
        stop_daemon(
            &cov_core_repo,
            &cov_core_cache,
            &python,
            SlotRole::Verify,
            d_handle,
        )
        .await;
    }
}

// Use the same profile backend on 3.11 and on newer Pythons without sys.monitoring.
fn without_monitoring(temp: &Path, profiler: &str) -> BTreeMap<String, String> {
    let shim = temp.join("shim_site");
    fs::create_dir_all(&shim).unwrap();
    fs::write(
        shim.join("sitecustomize.py"),
        format!("import sys\nif hasattr(sys, 'monitoring'):\n    del sys.monitoring\n{profiler}"),
    )
    .unwrap();
    BTreeMap::from([
        ("PYTHONPATH".into(), shim.to_string_lossy().into_owned()),
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into()),
        ("PYTEST_PLUGINS".into(), ENV_REMOVE_SENTINEL.into()),
        ("PYTEST_ADDOPTS".into(), ENV_REMOVE_SENTINEL.into()),
    ])
}

fn profile_run(temp: &Path, python: String, profiler: &str, test: &str) -> UnifiedRunOptions {
    let repo = temp.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\npythonpath = .\n").unwrap();
    fs::write(repo.join("test_profile.py"), test).unwrap();
    UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(temp.join("cache")),
            trace_granularity: "symbol".into(),
            env_overrides: without_monitoring(temp, profiler),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    }
}

#[tokio::test]
async fn python_311_profile_fallback_captures_calls_and_invalidates_changed_inputs() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let opts = profile_run(
        temp.path(),
        python,
        "",
        r#"import sys
from helper import answer

def test_profile():
    assert not hasattr(sys, "monitoring")
    assert sys.getprofile() is not None
    assert answer() == 42
"#,
    );
    let helper = opts.run.project_root.join("helper.py");
    fs::write(&helper, "def answer():\n    return 42\n").unwrap();
    let cold = execute_unified_run(&opts).await.unwrap();
    assert_eq!(cold.report.passed, 1, "{:?}", cold.report.results);
    assert!(!cold.cas_reads_bypassed, "{cold:?}");
    let trace = &cold.report.traces[0];
    assert!(
        trace.executed_py_files.iter().any(|p| p == "helper.py"),
        "{trace:?}"
    );
    assert!(
        trace
            .executed_symbols
            .iter()
            .any(|s| s == "helper.py::answer"),
        "{trace:?}"
    );
    assert_eq!(cold.cache_seeded, 1, "{trace:?}");
    let warm = execute_unified_run(&opts).await.unwrap();
    assert_eq!(warm.report.tests_cached, 1, "{warm:?}");
    fs::write(&helper, "def answer():\n    return 999\n").unwrap();
    let changed = execute_unified_run(&opts).await.unwrap();
    assert_eq!(changed.report.failed, 1, "{:?}", changed.report.results);
    assert_eq!(changed.report.tests_cached, 0);
}

#[tokio::test]
async fn python_311_profile_fallback_respects_existing_profiler_and_does_not_cache() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let opts = profile_run(
        temp.path(),
        python,
        "def app_profiler(frame, event, arg):\n    pass\nsys.setprofile(app_profiler)\n",
        r#"import sys
import sitecustomize

def test_profiler_owner():
    assert not hasattr(sys, "monitoring")
    assert sys.getprofile() is sitecustomize.app_profiler
"#,
    );
    for _ in 0..2 {
        let run = execute_unified_run(&opts).await.unwrap();
        assert_eq!(run.report.passed, 1, "{:?}", run.report.results);
        assert_eq!((run.cache_seeded, run.report.tests_cached), (0, 0));
        let trace = &run.report.traces[0];
        assert!(
            trace
                .taint_reasons
                .iter()
                .any(|r| r == "dynamic:sys_monitoring_unavailable"),
            "{trace:?}"
        );
    }
}
