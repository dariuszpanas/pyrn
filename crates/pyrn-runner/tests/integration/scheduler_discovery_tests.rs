//! Unit and end-to-end integration tests for scheduler sharding, smooth adaptive batching,
//! workload-aware worker sizing, and discovery encoding/config parity.

use pyrn_core::config::PyrnConfig;
use pyrn_core::tree::{InMemoryTree, TreeSource};
use pyrn_runner::discovery::{
    DiscoveredFile, DiscoveryOptions, apply_pytest_cli_overrides_with_env_addopts,
    diff_changed_test_files, discover_test_files, discover_test_files_with_options,
    effective_worker_pytest_args, has_strict_module_hook, parse_pyrn_run_cli_discovery_args,
    scan_repo_fingerprint,
};
use pyrn_runner::protocol::{DaemonResponse, ResourceLane, SlotRole};
use pyrn_runner::resources::{
    DEFAULT_WORKER_MEM_MB, HostConstraints, WorkloadEstimate, WorkloadProfile,
    resolve_worker_budget, resolve_worker_budget_for_workload,
};
use pyrn_runner::scheduler::{AffinityWorkQueue, TimingHistory, WorkUnit, recommend_worker_count};
use pyrn_runner::supervisor::{RunConfig, execute_cold_run};
use pyrn_runner::{
    DaemonServeConfig, UnifiedRunOptions, daemon_status, daemon_stop, execute_unified_run,
    execute_via_daemon, serve_daemon,
};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn init_git_repo(root: &Path) {
    let status = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["init", "-q"])
        .status()
        .expect("git init");
    assert!(status.success(), "git init failed in {}", root.display());
}

fn drain_lane(q: &mut AffinityWorkQueue, lane: ResourceLane) -> Vec<WorkUnit> {
    let mut out = Vec::new();
    let empty = HashSet::new();
    while let Some(u) = q.pop_for_sticky(lane, &empty) {
        if u.lane == lane {
            out.push(u);
        }
    }
    out
}

fn synthetic_file(
    rel: &str,
    lane: ResourceLane,
    estimated_tests: usize,
    line_count: usize,
    has_module_fixture: bool,
) -> DiscoveredFile {
    DiscoveredFile {
        rel_path: rel.to_owned(),
        abs_path: PathBuf::from(rel),
        lane,
        estimated_tests,
        line_count,
        has_module_fixture,
        has_transactional_django_db: false,
        likely_mixed_django_db: false,
        package_fixture_roots: Vec::new(),
        speculative_custom_file: false,
    }
}

fn test_python() -> String {
    if let Ok(py) = std::env::var("PYRN_TEST_PYTHON")
        && !py.trim().is_empty()
    {
        return py;
    }
    if cfg!(windows) {
        "python".to_owned()
    } else {
        "python3".to_owned()
    }
}

#[test]
fn session_fixture_indicator_does_not_mark_module_fixture_or_block_sharding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tests_dir = dir.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();

    let mut heavy_body = String::from(
        "import pytest\n\n@pytest.fixture(scope=\"session\")\ndef sess_a():\n    return 1\n\n\
         @pytest.fixture(scope='session')\ndef sess_b():\n    return 2\n\n",
    );
    for i in 0..24 {
        heavy_body.push_str(&format!(
            "def test_heavy_{i:02}(sess_a, sess_b):\n    assert sess_a + sess_b == 3\n\n"
        ));
    }
    fs::write(tests_dir.join("test_session_heavy.py"), heavy_body).unwrap();

    let cfg = PyrnConfig::default();
    let discovered = discover_test_files(dir.path(), &["tests".to_owned()], None, &cfg).unwrap();
    assert_eq!(discovered.len(), 1);
    assert!(
        !discovered[0].has_module_fixture,
        "scope=\"session\" must not set has_module_fixture"
    );

    let mut history = TimingHistory::default();
    history
        .file_ms
        .insert("tests/test_session_heavy.py".to_owned(), 2400.0);
    let (_q, h_units, _) = AffinityWorkQueue::build(&discovered, &history, 8, true, None, None);
    assert!(
        h_units >= 4,
        "session-fixture heavy file should shard cleanly, got {h_units}"
    );
}

fn dynamic_fixture_registration_source() -> String {
    let mut source = String::from(
        r#"from pytest import register_fixture as attach

LIFETIME = "module"

def stamp():
    with open("events.txt", "a") as events:
        events.write("setup\n")
    yield
    with open("events.txt", "a") as events:
        events.write("teardown\n")

def pytest_generate_tests(metafunc):
    if metafunc.function.__name__ == "test_first":
        attach(name="stamp", func=stamp, node=metafunc.definition.parent,
               scope=LIFETIME, autouse=True)

def test_first():
    pass
"#,
    );
    // Pytest has built the first function's fixture closure by the time its
    // hook runs. The remaining functions all acquire the new autouse fixture.
    for i in 0..32 {
        source.push_str(&format!("\ndef test_consumer_{i:02}():\n    pass\n"));
    }
    source
}

#[test]
fn literal_pytest_django_plugin_preserves_parallel_files_and_shared_overrides() {
    use pyrn_runner::discovery::{ExplicitDiscoveryEnv, discover_test_files_with_cache_report};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let venv = tmp.path().join("venv");
    let site = venv.join("Lib/site-packages");
    let python = venv.join(if cfg!(windows) {
        "Scripts/python.exe"
    } else {
        "bin/python"
    });
    fs::create_dir_all(python.parent().unwrap()).unwrap();
    fs::write(&python, "").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&python, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(
        venv.join("pyvenv.cfg"),
        "version = 3.12.0\ninclude-system-site-packages = false\n",
    )
    .unwrap();
    // Resolve pytest capabilities from source without invoking the synthetic interpreter.
    fs::create_dir_all(site.join("_pytest/config")).unwrap();
    fs::write(site.join("_pytest/config/__init__.py"), "").unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("tests/__init__.py"), "").unwrap();
    fs::write(
        root.join("conftest.py"),
        "pytest_plugins = ['pytest_django.plugin']\n",
    )
    .unwrap();
    for name in ["a", "b"] {
        fs::write(
            root.join(format!("tests/test_{name}.py")),
            "import pytest\n@pytest.mark.django_db\ndef test_query(db): pass\n",
        )
        .unwrap();
    }
    let cache = tmp.path().join("cache");
    let check = |grouped: bool| {
        for disabled in [false, true] {
            for addopts in [None, Some("-p pytest_django.plugin")] {
                let files = discover_test_files_with_cache_report(
                    &root,
                    &["tests".to_owned()],
                    None,
                    &PyrnConfig::default(),
                    &DiscoveryOptions::default(),
                    &ExplicitDiscoveryEnv {
                        python_exe: python.to_str(),
                        cache_dir: Some(&cache),
                        disable_plugin_autoload: true,
                        disable_plugin_cache: disabled,
                        disable_shared_discovery_cache: disabled,
                        addopts,
                        ..ExplicitDiscoveryEnv::default()
                    },
                )
                .unwrap()
                .files;
                assert_eq!(files.len(), 2);
                let (_, _, sqlite) = AffinityWorkQueue::build(
                    &files,
                    &TimingHistory::default(),
                    2,
                    true,
                    None,
                    None,
                );
                assert_eq!(
                    sqlite,
                    if grouped { 1 } else { 2 },
                    "{addopts:?}, {files:?}"
                );
            }
        }
    };
    check(true); // Missing plugin.
    fs::create_dir_all(site.join("pytest_django")).unwrap();
    fs::write(site.join("pytest_django/__init__.py"), "").unwrap();
    fs::write(site.join("pytest_django/plugin.py"), "").unwrap();
    check(false);
    fs::write(
        root.join("tests/conftest.py"),
        "import pytest\n@pytest.fixture(scope='package')\ndef django_db_setup(): yield\n",
    )
    .unwrap();
    check(true); // db depends on the overridden django_db_setup.
    fs::write(root.join("tests/conftest.py"), "").unwrap();
    fs::create_dir_all(root.join("pytest_django")).unwrap();
    fs::write(root.join("pytest_django/__init__.py"), "").unwrap();
    check(true); // A local package shadows the installed plugin.
}

#[test]
fn aliased_register_fixture_pins_only_shared_or_uncertain_scopes() {
    use pyrn_runner::discovery::{ExplicitDiscoveryEnv, discover_test_files_with_cache_report};

    let root = tempfile::tempdir().unwrap();
    let source = dynamic_fixture_registration_source();
    let binding = "from pytest import register_fixture as attach";
    let body = source.strip_prefix(binding).unwrap();
    fs::write(root.path().join("test_shared.py"), &source).unwrap();
    for (file, late_binding) in [
        ("test_late_import.py", binding),
        (
            "test_late_assignment.py",
            "from pytest import register_fixture\nattach = register_fixture",
        ),
        (
            "test_late_spaced.py",
            "import pytest as pt\nregister = (pt . register_fixture)\nattach = register",
        ),
        (
            "test_type_only.py",
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING: from pytest import register_fixture as attach\ndef attach(**kwargs): pass",
        ),
    ] {
        fs::write(root.path().join(file), format!("{body}\n{late_binding}\n")).unwrap();
    }
    fs::write(
        root.path().join("test_rebound.py"),
        source.replace(
            binding,
            "import pytest as pt\nregister = pt.register_fixture\nattach = register",
        ),
    )
    .unwrap();
    fs::write(
        root.path().join("test_packed.py"),
        source.replace("scope=LIFETIME", "**{'scope': LIFETIME}"),
    )
    .unwrap();
    fs::write(
        root.path().join("test_independent.py"),
        source.replace("scope=LIFETIME", "scope='function'"),
    )
    .unwrap();
    let discovery = discover_test_files_with_cache_report(
        root.path(),
        &[".".to_owned()],
        None,
        &PyrnConfig::default(),
        &DiscoveryOptions::default(),
        &ExplicitDiscoveryEnv {
            disable_plugin_autoload: true,
            ..ExplicitDiscoveryEnv::default()
        },
    )
    .unwrap();
    assert_eq!(discovery.files.len(), 8);
    for file in &discovery.files {
        let shared = !matches!(
            file.rel_path.as_str(),
            "test_independent.py" | "test_type_only.py"
        );
        assert_eq!(file.has_module_fixture, shared, "{}", file.rel_path);
        let (_, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(file),
            &TimingHistory::default(),
            2,
            true,
            None,
            None,
        );
        assert_eq!(units, if shared { 1 } else { 2 }, "{}", file.rel_path);
    }
}

#[tokio::test]
async fn aliased_register_fixture_matches_pytest_single_module_lifecycle() {
    let python = test_python();
    // The public imperative registration API was added in pytest 9.1.
    let probe = Command::new(&python)
        .args([
            "-c",
            "import pytest; print(hasattr(pytest, 'register_fixture'))",
        ])
        .output()
        .unwrap();
    assert!(probe.status.success());
    if String::from_utf8_lossy(&probe.stdout).trim() == "False" {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    fs::create_dir(&root).unwrap();
    let file = "test_shared.py";
    fs::write(root.join(file), dynamic_fixture_registration_source()).unwrap();
    let events = root.join("events.txt");
    let reference = Command::new(&python)
        .current_dir(&root)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .env_remove("PYTEST_PLUGINS")
        .env_remove("PYTEST_ADDOPTS")
        .args(["-m", "pytest", "-q", file])
        .output()
        .unwrap();
    assert!(reference.status.success(), "{reference:?}");
    let expected = fs::read_to_string(&events).unwrap();
    assert_eq!(expected.lines().collect::<Vec<_>>(), ["setup", "teardown"]);
    fs::remove_file(&events).unwrap();

    let report = execute_cold_run(&RunConfig {
        project_root: root,
        python_exe: python,
        targets: vec![file.to_owned()],
        workers: Some(2),
        shard_heavy: true,
        cache_dir: Some(temp.path().join("cache")),
        env_overrides: [
            ("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1"),
            ("PYTEST_PLUGINS", pyrn_runner::ENV_REMOVE_SENTINEL),
            ("PYTEST_ADDOPTS", pyrn_runner::ENV_REMOVE_SENTINEL),
            (
                "PYRN_SHARD_MODULE_FIXTURES",
                pyrn_runner::ENV_REMOVE_SENTINEL,
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect(),
        ..RunConfig::default()
    })
    .await
    .unwrap();
    assert_eq!(report.passed, 33, "{report:?}");
    assert_eq!(fs::read_to_string(events).unwrap(), expected);
}

#[test]
fn camel_case_setup_module_and_teardown_module_never_shard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tests_dir = dir.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();

    let mut ut_src = String::from(
        "import unittest\n\ndef setUpModule():\n    pass\n\ndef tearDownModule():\n    pass\n\n\
         class BigCase(unittest.TestCase):\n",
    );
    for i in 0..32 {
        ut_src.push_str(&format!(
            "    def test_{i:02}(self):\n        self.assertTrue(True)\n"
        ));
    }
    for i in 0..1900 {
        ut_src.push_str(&format!("# padding line {i}\n"));
    }
    let ut_path = tests_dir.join("test_big_ut.py");
    fs::write(&ut_path, ut_src).unwrap();

    for i in 0..30 {
        fs::write(
            tests_dir.join(format!("test_light_{i:02}.py")),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();
    }

    let cfg = PyrnConfig::default();
    let files = discover_test_files(dir.path(), &["tests".to_owned()], None, &cfg).unwrap();
    let big = files
        .iter()
        .find(|f| f.rel_path == "tests/test_big_ut.py")
        .expect("discover test_big_ut.py");
    assert!(
        big.has_module_fixture,
        "camelCase setUpModule/tearDownModule must set has_module_fixture"
    );
    assert!(
        has_strict_module_hook(&big.abs_path),
        "camelCase setUpModule/tearDownModule must be flagged as strict module hook"
    );

    // Cold run must not shard `test_big_ut.py`.
    let (mut q_cold, _, _) =
        AffinityWorkQueue::build(&files, &TimingHistory::default(), 16, true, None, None);
    let cold_units = drain_lane(&mut q_cold, big.lane);
    let big_cold: Vec<_> = cold_units
        .iter()
        .filter(|u| u.paths.iter().any(|p| p == "tests/test_big_ut.py"))
        .collect();
    assert_eq!(big_cold.len(), 1);
    assert_eq!(big_cold[0].shard_total, 1);

    // Warm run with heavy 6.4 s history STILL must not shard imperative `setUpModule`.
    let mut history = TimingHistory::default();
    history
        .file_ms
        .insert("tests/test_big_ut.py".to_owned(), 6400.0);
    for i in 0..32 {
        history
            .test_ms
            .insert(format!("tests/test_big_ut.py::BigCase::test_{i:02}"), 200.0);
    }
    let (mut q_warm, _, _) = AffinityWorkQueue::build(&files, &history, 16, true, None, None);
    let warm_units = drain_lane(&mut q_warm, big.lane);
    let big_warm: Vec<_> = warm_units
        .iter()
        .filter(|u| u.paths.iter().any(|p| p == "tests/test_big_ut.py"))
        .collect();
    assert_eq!(big_warm.len(), 1);
    assert_eq!(big_warm[0].shard_total, 1);
}

#[test]
fn warm_heavy_tail_shards_above_4x_workers_and_scales_above_8_shards() {
    // M7 shape: 70 files >= 4 * 16 workers, 2 heavy files at 2,000 ms + 68 light files at 20 ms.
    let mut files = Vec::new();
    let mut history = TimingHistory::default();
    for h in 0..2 {
        let rel = format!("tests/test_heavy_{h:02}.py");
        files.push(synthetic_file(&rel, ResourceLane::Hermetic, 20, 65, false));
        history.file_ms.insert(rel.clone(), 2000.0);
        for t in 0..20 {
            history
                .test_ms
                .insert(format!("{rel}::test_heavy_{h}_{t:02}"), 100.0);
        }
    }
    for i in 0..68 {
        let rel = format!("tests/test_light_{i:02}.py");
        files.push(synthetic_file(&rel, ResourceLane::Hermetic, 5, 25, false));
        history.file_ms.insert(rel, 20.0);
    }

    let (mut q, _, _) = AffinityWorkQueue::build(&files, &history, 16, true, None, None);
    let units = drain_lane(&mut q, ResourceLane::Hermetic);
    let h0_shards = units
        .iter()
        .filter(|u| u.paths == vec!["tests/test_heavy_00.py".to_owned()])
        .count();
    let h1_shards = units
        .iter()
        .filter(|u| u.paths == vec!["tests/test_heavy_01.py".to_owned()])
        .count();
    assert!(
        h0_shards >= 4 && h1_shards >= 4,
        "2s heavy files in 70-file 16w suite must shard without 3000ms floor, got {h0_shards} and {h1_shards}"
    );

    // High-core saturation: single 16s file with 64 tests on 32 workers exceeds old cap of 8 shards.
    let giant = vec![synthetic_file(
        "tests/test_giant.py",
        ResourceLane::Hermetic,
        64,
        300,
        false,
    )];
    let mut giant_hist = TimingHistory::default();
    giant_hist
        .file_ms
        .insert("tests/test_giant.py".to_owned(), 16_000.0);
    let (_qg, giant_units, _) = AffinityWorkQueue::build(&giant, &giant_hist, 32, true, None, None);
    assert!(
        giant_units > 8 && giant_units <= 32,
        "single giant file on 32w should exceed old 8-shard cap, got {giant_units}"
    );
}

#[test]
fn cold_skewed_suite_shards_outlier_file_without_history() {
    let mut files = vec![synthetic_file(
        "tests/test_big_outlier.py",
        ResourceLane::Hermetic,
        32,
        140,
        false,
    )];
    for i in 0..30 {
        files.push(synthetic_file(
            &format!("tests/test_tiny_{i:02}.py"),
            ResourceLane::Hermetic,
            1,
            5,
            false,
        ));
    }

    let (mut q, _, _) =
        AffinityWorkQueue::build(&files, &TimingHistory::default(), 16, true, None, None);
    let units = drain_lane(&mut q, ResourceLane::Hermetic);
    let outlier_shards = units
        .iter()
        .filter(|u| u.paths == vec!["tests/test_big_outlier.py".to_owned()])
        .count();
    assert!(
        outlier_shards >= 4,
        "cold 32-test outlier alongside 30 1-test files should shard proactively, got {outlier_shards}"
    );

    // M7 cold shape: 2 x 20-test files + 68 x 5-test files on 16w must shard cold AND even
    // with `shard_heavy = false` must never glue both heavy files into a single multi-file batch.
    let mut m7_files = Vec::new();
    for h in 0..2 {
        m7_files.push(synthetic_file(
            &format!("tests/test_heavy_{h:02}.py"),
            ResourceLane::Hermetic,
            20,
            65,
            false,
        ));
    }
    for i in 0..68 {
        m7_files.push(synthetic_file(
            &format!("tests/test_light_{i:02}.py"),
            ResourceLane::Hermetic,
            5,
            25,
            false,
        ));
    }
    let (mut q_m7_shard, _, _) =
        AffinityWorkQueue::build(&m7_files, &TimingHistory::default(), 16, true, None, None);
    let m7_units = drain_lane(&mut q_m7_shard, ResourceLane::Hermetic);
    let m7_h0 = m7_units
        .iter()
        .filter(|u| u.paths == vec!["tests/test_heavy_00.py".to_owned()])
        .count();
    assert!(
        m7_h0 >= 4,
        "M7 cold 20-test heavy files should shard proactively, got {m7_h0}"
    );

    let (mut q_m7_noshard, _, _) =
        AffinityWorkQueue::build(&m7_files, &TimingHistory::default(), 16, false, None, None);
    let m7_ns_units = drain_lane(&mut q_m7_noshard, ResourceLane::Hermetic);
    assert!(
        !m7_ns_units.iter().any(|u| {
            u.paths.iter().any(|p| p == "tests/test_heavy_00.py")
                && u.paths.iter().any(|p| p == "tests/test_heavy_01.py")
        }),
        "cold outlier heavy files must never be batched together into one WorkUnit"
    );
}

#[test]
fn module_fixture_heavy_tail_shards_only_when_body_work_dominates() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tests_dir = dir.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();

    // M8a shape: 2 heavy files with @pytest.fixture(scope="module") + 32 tests each + 30 fast 1-test files.
    for h in 0..2 {
        let mut src = String::from(
            "import pytest\n\n@pytest.fixture(scope=\"module\")\ndef mod_ctx():\n    return {}\n\n",
        );
        for t in 0..32 {
            src.push_str(&format!(
                "def test_slow_{h}_{t:02}(mod_ctx):\n    assert mod_ctx is not None\n\n"
            ));
        }
        fs::write(tests_dir.join(format!("test_heavy_{h:02}.py")), src).unwrap();
    }
    for i in 0..30 {
        fs::write(
            tests_dir.join(format!("test_fast_{i:02}.py")),
            "def test_f():\n    assert True\n",
        )
        .unwrap();
    }

    let cfg = PyrnConfig::default();
    let files = discover_test_files(dir.path(), &["tests".to_owned()], None, &cfg).unwrap();

    // Sound default (R2-15): files using `@pytest.fixture(scope="module")` stay unsharded by
    // default on both cold and warm runs so stateful module fixtures execute exactly once per file.
    let (mut q_cold, _, _) =
        AffinityWorkQueue::build(&files, &TimingHistory::default(), 16, true, None, None);
    let cold_units = drain_lane(&mut q_cold, ResourceLane::Hermetic);
    let h0_cold = cold_units
        .iter()
        .filter(|u| u.paths.iter().any(|p| p == "tests/test_heavy_00.py"))
        .count();
    assert_eq!(
        h0_cold, 1,
        "cold module-fixture file must stay unsharded by default (R2-15), got {h0_cold}"
    );

    // Warm M8a: 32 x 200ms bodies, ~0ms fixture -> still unsharded by default so stateful
    // `scope="module"` fixtures are never duplicated across parallel shards.
    let mut warm_m8a = TimingHistory::default();
    for h in 0..2 {
        let rel = format!("tests/test_heavy_{h:02}.py");
        warm_m8a.file_ms.insert(rel.clone(), 6400.0);
        for t in 0..32 {
            warm_m8a
                .test_ms
                .insert(format!("{rel}::test_slow_{h}_{t:02}"), 200.0);
        }
    }
    for i in 0..30 {
        warm_m8a
            .file_ms
            .insert(format!("tests/test_fast_{i:02}.py"), 2.0);
    }
    let (mut q_warm, _, _) = AffinityWorkQueue::build(&files, &warm_m8a, 16, true, None, None);
    let warm_units = drain_lane(&mut q_warm, ResourceLane::Hermetic);
    let h0_warm = warm_units
        .iter()
        .filter(|u| u.paths.iter().any(|p| p == "tests/test_heavy_00.py"))
        .count();
    assert_eq!(
        h0_warm, 1,
        "warm module-fixture file must stay unsharded by default (R2-15), got {h0_warm}"
    );

    // Expensive module fixture dominating runtime (2000ms setup in test 0 + 31 x 1ms tests):
    // must NOT duplicate fixture across shards.
    let mut expensive_fix_hist = TimingHistory::default();
    expensive_fix_hist
        .file_ms
        .insert("tests/test_heavy_00.py".to_owned(), 2031.0);
    expensive_fix_hist
        .test_ms
        .insert("tests/test_heavy_00.py::test_slow_0_00".to_owned(), 2001.0);
    for t in 1..32 {
        expensive_fix_hist
            .test_ms
            .insert(format!("tests/test_heavy_00.py::test_slow_0_{t:02}"), 1.0);
    }
    let (mut q_exp, _, _) =
        AffinityWorkQueue::build(&files, &expensive_fix_hist, 16, true, None, None);
    let exp_units = drain_lane(&mut q_exp, ResourceLane::Hermetic);
    let h0_exp = exp_units
        .iter()
        .filter(|u| u.paths.iter().any(|p| p == "tests/test_heavy_00.py"))
        .count();
    assert_eq!(
        h0_exp, 1,
        "fixture-dominated module-fixture file must not shard, got {h0_exp}"
    );
}

#[test]
fn adaptive_batching_removes_workers_times_6_cliff_and_balances_cold_8w() {
    let make_files = |n: usize| -> Vec<DiscoveredFile> {
        (0..n)
            .map(|i| {
                synthetic_file(
                    &format!("tests/test_f_{i:03}.py"),
                    ResourceLane::Hermetic,
                    4,
                    20,
                    false,
                )
            })
            .collect()
    };

    // M2 cliff check: 95 vs 97 files at 16 workers must behave smoothly (no 95 -> 17 cliff!).
    let (_, u95, _) = AffinityWorkQueue::build(
        &make_files(95),
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    let (_, u97, _) = AffinityWorkQueue::build(
        &make_files(97),
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert_eq!(
        u95, u97,
        "95 vs 97 files at 16w should batch smoothly without discontinuity (got {u95} vs {u97})"
    );
    assert!(
        (32..=64).contains(&u95),
        "expected ~2-4x workers units at 16w, got {u95}"
    );

    // Suite D -w 32 cliff check: 100 files at 32 workers should batch smoothly instead of 100 units.
    let (_, u100_w32, _) = AffinityWorkQueue::build(
        &make_files(100),
        &TimingHistory::default(),
        32,
        true,
        None,
        None,
    );
    assert!(
        (32..70).contains(&u100_w32),
        "100 files at 32w should batch smoothly, got {u100_w32}"
    );

    // M8c -w 8 cold check: 64 files on 8 workers must produce 24 balanced 2-3 file batches
    // giving optimal 8.0s LPT makespan for 1s/file (instead of 11 coarse 6-file batches = 12s!).
    let (mut q64, u64_w8, _) = AffinityWorkQueue::build(
        &make_files(64),
        &TimingHistory::default(),
        8,
        true,
        None,
        None,
    );
    assert_eq!(
        u64_w8, 24,
        "64 cold files on 8w should form 24 balanced units"
    );
    let units = drain_lane(&mut q64, ResourceLane::Hermetic);
    let max_files_in_unit = units.iter().map(|u| u.paths.len()).max().unwrap_or(0);
    assert!(
        max_files_in_unit <= 3,
        "cold 64-file 8w batches must not clump 6 files together, got max {max_files_in_unit}"
    );
    // Simulate LPT assignment across 8 workers assuming 1,000 ms/file.
    let mut worker_loads = [0usize; 8];
    for u in &units {
        let min_slot = worker_loads
            .iter()
            .enumerate()
            .min_by_key(|&(_, load)| load)
            .map(|(idx, _)| idx)
            .unwrap();
        worker_loads[min_slot] += u.paths.len();
    }
    let makespan_files = *worker_loads.iter().max().unwrap();
    assert_eq!(
        makespan_files, 8,
        "LPT makespan on 64 uniform cold files over 8 workers must be optimal 8 files/worker, got {worker_loads:?}"
    );
}

#[tokio::test]
async fn tiny_cold_suite_uses_one_worker_without_overriding_explicit_requests() {
    let python = test_python();
    for (workers, expected) in [(None, 1), (Some(2), 2)] {
        let repo = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        for name in ["a", "b"] {
            // A blocking I/O hint previously caused both interpreters to start.
            fs::write(
                repo.path().join(format!("test_{name}.py")),
                format!("import time\ndef test_{name}(): time.sleep(0.001)\n"),
            )
            .unwrap();
        }
        let outcome = execute_unified_run(&UnifiedRunOptions {
            run: RunConfig {
                project_root: repo.path().to_owned(),
                python_exe: python.clone(),
                cache_dir: Some(cache.path().to_owned()),
                workers,
                env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())]
                    .into_iter()
                    .collect(),
                ..RunConfig::default()
            },
            ..UnifiedRunOptions::default()
        })
        .await
        .unwrap();
        let report = outcome.report;
        assert_eq!((report.exit_code, report.passed), (0, 2), "{report:?}");
        assert_eq!(report.workers_requested, expected, "{report:?}");
        assert_eq!(outcome.resource_budget.selected_workers, expected);
        assert_eq!(
            outcome.resource_budget.limiting_factor,
            report.worker_limit_reason
        );
        let schedule = report.schedule_diagnostics.unwrap();
        assert_eq!(schedule.files_scheduled, 2);
        assert_eq!(
            schedule.auto_recommended_workers,
            workers.is_none().then_some(1)
        );
        assert_eq!(
            outcome.resource_budget.scheduled_units,
            Some(schedule.scheduled_units)
        );
        if workers.is_some() {
            assert_eq!(schedule.scheduled_units, 2);
            assert_eq!(report.worker_limit_reason, "explicit_cli");
        }
    }
}

#[test]
fn tiny_cold_suite_limit_preserves_large_single_file_sharding() {
    let repo = tempfile::tempdir().unwrap();
    let tests = (0..96)
        .map(|i| format!("def test_{i}(): pass\n"))
        .collect::<String>();
    fs::write(repo.path().join("test_heavy.py"), tests).unwrap();
    let files = discover_test_files(repo.path(), &[], None, &PyrnConfig::default()).unwrap();
    let _host = pyrn_runner::detect_worker_budget(Some(repo.path()), None, None);
    let (queue, _, _) =
        AffinityWorkQueue::build(&files, &TimingHistory::default(), 8, true, None, None);
    let schedule = queue.schedule_diagnostics();
    assert_eq!(schedule.files_scheduled, 1);
    assert!(schedule.scheduled_units > 2, "{schedule:?}");
    assert!(
        schedule.auto_recommended_workers.is_some_and(|n| n > 2),
        "{schedule:?}"
    );
}

#[test]
fn small_suite_worker_sizing_and_anti_smt_workload_profiles() {
    let base = HostConstraints {
        physical_cpus: 16,
        logical_cpus: 32,
        available_parallelism: 32,
        cgroup_cpu_limit: None,
        cpuset_limit: None,
        cgroup_mem_limit_mb: None,
        env_max_workers: None,
        config_max_workers: None,
        explicit_workers: None,
        worker_mem_mb: DEFAULT_WORKER_MEM_MB,
        scheduled_units: Some(100),
    };

    // Default CPU-balanced retains anti-SMT (16 physical cores).
    let b_cpu = resolve_worker_budget(&base);
    assert_eq!(b_cpu.selected_workers, 16);
    assert_eq!(b_cpu.limiting_factor, "physical_cpus");

    // I/O-heavy profile scales to logical cores (32) when unconstrained.
    let b_io = resolve_worker_budget_for_workload(&base, WorkloadProfile::IoHeavy, None);
    assert_eq!(b_io.selected_workers, 32);
    assert_eq!(b_io.limiting_factor, "logical_cpus_io");

    // I/O-heavy profile STILL obeys cgroup CPU & memory OOM limits.
    let constrained = HostConstraints {
        cgroup_cpu_limit: Some(6),
        cgroup_mem_limit_mb: Some(2048), // 2048 * 0.75 / 300 = 5
        ..base.clone()
    };
    let b_io_capped =
        resolve_worker_budget_for_workload(&constrained, WorkloadProfile::IoHeavy, None);
    assert_eq!(b_io_capped.selected_workers, 5);
    assert_eq!(b_io_capped.limiting_factor, "cgroup_memory_oom_guard");

    // Small fast suite estimate scales auto workers down instead of over-spawning 16 interpreters.
    let small_est = WorkloadEstimate {
        total_estimated_ms: 700.0,
        has_measured_history: false,
        io_heavy_files: 0,
        file_count: 40,
        total_tests: 240,
    };
    let b_small =
        resolve_worker_budget_for_workload(&base, WorkloadProfile::CpuBalanced, Some(&small_est));
    assert_eq!(b_small.selected_workers, 4);
    assert_eq!(b_small.limiting_factor, "small_suite_budget");

    // Explicit `-w N` is NEVER overridden by small-suite heuristics.
    let explicit = HostConstraints {
        explicit_workers: Some(16),
        ..base
    };
    let b_exp = resolve_worker_budget_for_workload(
        &explicit,
        WorkloadProfile::CpuBalanced,
        Some(&small_est),
    );
    assert_eq!(b_exp.selected_workers, 16);
    assert_eq!(b_exp.limiting_factor, "explicit_cli");

    // Pure `recommend_worker_count`: Suite B shape -> 4w, heavy warm CPU -> full 16w.
    let suite_b_files: Vec<DiscoveredFile> = (0..40)
        .map(|i| {
            synthetic_file(
                &format!("tests/test_flask_{i:02}.py"),
                ResourceLane::Hermetic,
                6,
                45,
                false,
            )
        })
        .collect();
    let rec_cold_b = recommend_worker_count(&suite_b_files, &TimingHistory::default(), 16);
    assert!(
        rec_cold_b <= 6,
        "40 fast Flask files should not over-spawn 16 cold workers, got {rec_cold_b}"
    );

    let mut heavy_cpu_hist = TimingHistory::default();
    for f in &suite_b_files {
        heavy_cpu_hist.file_ms.insert(f.rel_path.clone(), 500.0);
    }
    let rec_warm_heavy = recommend_worker_count(&suite_b_files, &heavy_cpu_hist, 16);
    assert_eq!(
        rec_warm_heavy, 16,
        "20s warm CPU suite must saturate all 16 physical cores"
    );
}

#[test]
fn discovers_pep263_latin1_test_file_without_utf8_crash() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tests_dir = dir.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();

    // Valid PEP 263 Latin-1 Python file containing raw 0xE9 byte ('é' in ISO-8859-1).
    let raw_latin1: &[u8] = b"# -*- coding: latin-1 -*-\n# label_\xe9 comment\ndef test_latin1_ok():\n    assert len(\"val_\xe9\") == 5\n";
    fs::write(tests_dir.join("test_latin1.py"), raw_latin1).unwrap();

    let cfg = PyrnConfig::default();
    let files = discover_test_files(dir.path(), &["tests".to_owned()], None, &cfg)
        .expect("PEP 263 Latin-1 file must not fail discovery");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].rel_path, "tests/test_latin1.py");
    assert_eq!(files[0].estimated_tests, 1);
}

#[test]
fn discovery_fallbacks_for_missing_tests_dir_doctest_modules_and_cli_overrides() {
    // 1. Missing `tests/` dir falls back to repo root `.` (finding root & package tests).
    let dir_no_tests = tempfile::tempdir().expect("tempdir");
    fs::write(
        dir_no_tests.path().join("test_root.py"),
        "def test_at_root(): assert True\n",
    )
    .unwrap();
    fs::create_dir_all(dir_no_tests.path().join("mypkg")).unwrap();
    fs::write(dir_no_tests.path().join("mypkg/__init__.py"), "").unwrap();
    fs::write(
        dir_no_tests.path().join("mypkg/test_inside_pkg.py"),
        "def test_in_pkg(): assert True\n",
    )
    .unwrap();

    let cfg_default = PyrnConfig::load_from_dir(dir_no_tests.path());
    let root_files = discover_test_files(dir_no_tests.path(), &[], None, &cfg_default).unwrap();
    let root_rels: Vec<&str> = root_files.iter().map(|f| f.rel_path.as_str()).collect();
    assert_eq!(root_rels, vec!["mypkg/test_inside_pkg.py", "test_root.py"]);

    // pytest falls back to the invocation root when no configured testpaths exist.
    let dir_explicit_missing = tempfile::tempdir().expect("tempdir");
    fs::write(
        dir_explicit_missing.path().join("pytest.ini"),
        "[pytest]\ntestpaths = missing_dir\n",
    )
    .unwrap();
    fs::write(
        dir_explicit_missing.path().join("test_root.py"),
        "def test_a(): assert True\n",
    )
    .unwrap();
    let cfg_expl = PyrnConfig::load_from_dir(dir_explicit_missing.path());
    let expl_files =
        discover_test_files(dir_explicit_missing.path(), &[], None, &cfg_expl).unwrap();
    assert_eq!(expl_files.len(), 1);
    assert_eq!(expl_files[0].rel_path, "test_root.py");

    // 2. `--doctest-modules` in `pyproject.toml` addopts AND via explicit CLI extra args.
    let dir_doc = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(dir_doc.path().join("src")).unwrap();
    fs::create_dir_all(dir_doc.path().join("tests")).unwrap();
    fs::write(
        dir_doc.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\naddopts = \"--doctest-modules\"\n",
    )
    .unwrap();
    fs::write(
        dir_doc.path().join("src/calc.py"),
        "def add(a, b):\n    \"\"\"\n    >>> add(2, 3)\n    5\n    \"\"\"\n    return a + b\n",
    )
    .unwrap();
    fs::write(dir_doc.path().join("tests/conftest.py"), "").unwrap();
    fs::write(
        dir_doc.path().join("tests/test_dummy.py"),
        "def test_ok(): assert True\n",
    )
    .unwrap();

    let cfg_doc = PyrnConfig::load_from_dir(dir_doc.path());
    let doc_files = discover_test_files(dir_doc.path(), &[], None, &cfg_doc).unwrap();
    let doc_rels: Vec<&str> = doc_files.iter().map(|f| f.rel_path.as_str()).collect();
    assert_eq!(
        doc_rels,
        vec!["src/calc.py", "tests/conftest.py", "tests/test_dummy.py"]
    );

    // Explicit `--doctest-modules` in extra_pytest_args targeting `src/` even without addopts.
    let dir_doc_cli = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(dir_doc_cli.path().join("src")).unwrap();
    fs::write(
        dir_doc_cli.path().join("src/calc.py"),
        "def inc(x):\n    return x + 1\n",
    )
    .unwrap();
    let cfg_plain = PyrnConfig::load_from_dir(dir_doc_cli.path());
    let extra = vec!["--doctest-modules".to_owned()];
    let (cli_doc_files, _) = discover_test_files_with_options(
        dir_doc_cli.path(),
        &["src".to_owned()],
        None,
        &cfg_plain,
        &DiscoveryOptions {
            config_file: None,
            extra_pytest_args: &extra,
            doctest_modules: false,
        },
    )
    .unwrap();
    assert_eq!(
        cli_doc_files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["src/calc.py"]
    );

    // 3. `-c custom.ini`, `-o python_files=spec_*.py`, and pytest 9 native `pytest.toml` / `[tool.pytest]`.
    let dir_co = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(dir_co.path().join("my_specs")).unwrap();
    fs::create_dir_all(dir_co.path().join("tests")).unwrap();
    fs::write(
        dir_co.path().join("custom.ini"),
        "[pytest]\ntestpaths = my_specs\npython_files = spec_*.py\n",
    )
    .unwrap();
    fs::write(
        dir_co.path().join("my_specs/spec_alpha.py"),
        "def check_one(): assert True\n",
    )
    .unwrap();
    fs::write(
        dir_co.path().join("tests/spec_beta.py"),
        "def check_two(): assert True\n",
    )
    .unwrap();
    let base_co = PyrnConfig::load_from_dir(dir_co.path());
    let custom_ini = dir_co.path().join("custom.ini");
    let (c_files, _) = discover_test_files_with_options(
        dir_co.path(),
        &[],
        None,
        &base_co,
        &DiscoveryOptions {
            config_file: Some(&custom_ini),
            extra_pytest_args: &[],
            doctest_modules: false,
        },
    )
    .unwrap();
    assert_eq!(
        c_files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["my_specs/spec_alpha.py"]
    );

    let o_args = vec!["-o".to_owned(), "python_files=spec_*.py".to_owned()];
    let (o_files, _) = discover_test_files_with_options(
        dir_co.path(),
        &["tests".to_owned()],
        None,
        &base_co,
        &DiscoveryOptions {
            config_file: None,
            extra_pytest_args: &o_args,
            doctest_modules: false,
        },
    )
    .unwrap();
    assert_eq!(
        o_files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["tests/spec_beta.py"]
    );

    // Pytest 9 native `pytest.toml`
    let dir_p9 = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(dir_p9.path().join("specs")).unwrap();
    fs::write(
        dir_p9.path().join("pytest.toml"),
        "[pytest]\ntestpaths = [\"specs\"]\npython_files = [\"check_*.py\"]\n",
    )
    .unwrap();
    fs::write(
        dir_p9.path().join("specs/check_native.py"),
        "def verify_ok(): assert True\n",
    )
    .unwrap();
    let cfg_p9 = PyrnConfig::load_from_dir(dir_p9.path());
    let p9_files = discover_test_files(dir_p9.path(), &[], None, &cfg_p9).unwrap();
    assert_eq!(
        p9_files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["specs/check_native.py"]
    );

    // Pytest 9 native `pyproject.toml` `[tool.pytest]`
    let dir_tp = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(dir_tp.path().join("specs")).unwrap();
    fs::write(
        dir_tp.path().join("pyproject.toml"),
        "[tool.pytest]\ntestpaths = [\"specs\"]\npython_files = [\"check_*.py\"]\n",
    )
    .unwrap();
    fs::write(
        dir_tp.path().join("specs/check_table.py"),
        "def verify_ok(): assert True\n",
    )
    .unwrap();
    let cfg_tp = PyrnConfig::load_from_dir(dir_tp.path());
    let tp_files = discover_test_files(dir_tp.path(), &[], None, &cfg_tp).unwrap();
    assert_eq!(
        tp_files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["specs/check_table.py"]
    );
}

#[tokio::test]
async fn end_to_end_latin1_test_and_unittest_setup_module_single_execution() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_dir = tempfile::tempdir().expect("cache_dir");
    let tests_dir = dir.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::write(
        dir.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();

    // 1. PEP 263 Latin-1 test file executes cleanly without Rust UTF-8 discovery crash.
    let latin1_bytes: &[u8] = b"# -*- coding: latin-1 -*-\n# label_\xe9\ndef test_latin1_exec():\n    assert len(\"val_\xe9\") == 5\n";
    fs::write(tests_dir.join("test_latin1_exec.py"), latin1_bytes).unwrap();

    // 2. Heavy unittest file with camelCase `def setUpModule()` must run `setUpModule` ONCE under `-w 4`.
    let log_file = dir.path().join("setup_module.log");
    let mut ut_src = format!(
        "import unittest\nfrom pathlib import Path\n\nLOG = Path(r\"{}\")\n\n\
         def setUpModule():\n    with LOG.open('a', encoding='utf-8') as fh:\n        fh.write('SETUP\\n')\n\n\
         class BigUnitCase(unittest.TestCase):\n",
        log_file.display()
    );
    for i in 0..20 {
        ut_src.push_str(&format!(
            "    def test_case_{i:02}(self):\n        self.assertTrue(True)\n"
        ));
    }
    for i in 0..1900 {
        ut_src.push_str(&format!("# padding {i}\n"));
    }
    fs::write(tests_dir.join("test_big_ut.py"), ut_src).unwrap();

    let cfg = RunConfig {
        project_root: dir.path().to_path_buf(),
        python_exe: py,
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        explicit_nodeids_by_file: None,
        ..RunConfig::default()
    };

    let report = execute_cold_run(&cfg).await.expect("execute_cold_run");
    assert_eq!(report.exit_code, 0, "expected exit 0, got {report:?}");
    assert_eq!(report.passed, 21, "expected 1 latin1 + 20 unittest passed");
    assert_eq!(report.failed, 0);

    let log_lines: Vec<String> = fs::read_to_string(&log_file)
        .expect("setup_module.log created")
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(
        log_lines.len(),
        1,
        "setUpModule() must execute exactly once under -w 4, got {} calls",
        log_lines.len()
    );
}

#[test]
fn discovery_includes_gitignored_tests_without_widening_repository_index() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    // A real git repository activates index exclusions, including .git/info/exclude.
    init_git_repo(root);
    fs::create_dir_all(root.join(".git/info")).unwrap();
    fs::write(root.join(".git/info/exclude"), "tests/excluded_by_info/\n").unwrap();
    fs::write(
        root.join(".gitignore"),
        "# ignore scratch and generated tests\n\
         tests/ignored_scratch/\n\
         build/\n\
         node_modules/\n\
         tests/glob_dir/*\n\
         !tests/glob_dir/test_kept.py\n\
         **/auto_gen/\n",
    )
    .unwrap();

    let write = |rel: &str, body: &str| {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
    };

    write("tests/test_real.py", "def test_real(): assert True\n");
    write(
        "tests/ignored_scratch/test_junk.py",
        "def test_junk(): assert False\n",
    );
    write(
        "tests/excluded_by_info/test_excl.py",
        "def test_excl(): assert False\n",
    );
    write(
        "tests/glob_dir/test_drop.py",
        "def test_drop(): assert False\n",
    );
    write(
        "tests/glob_dir/test_kept.py",
        "def test_kept(): assert True\n",
    );
    write(
        "tests/deep/auto_gen/test_gen.py",
        "def test_gen(): assert False\n",
    );
    write("tests/sub/.gitignore", "local_tmp/\n");
    write(
        "tests/sub/test_nested_ok.py",
        "def test_ok(): assert True\n",
    );
    write(
        "tests/sub/local_tmp/test_local_drop.py",
        "def test_drop(): assert False\n",
    );
    write("build/test_build.py", "def test_build(): assert False\n");
    write(
        "node_modules/pkg/test_nm.py",
        "def test_nm(): assert False\n",
    );

    let cfg = PyrnConfig::default();
    let discovered = discover_test_files(root, &[], None, &cfg).expect("discover");
    let disc_rels: Vec<&str> = discovered.iter().map(|f| f.rel_path.as_str()).collect();
    assert_eq!(
        disc_rels,
        vec![
            "tests/deep/auto_gen/test_gen.py",
            "tests/excluded_by_info/test_excl.py",
            "tests/glob_dir/test_drop.py",
            "tests/glob_dir/test_kept.py",
            "tests/ignored_scratch/test_junk.py",
            "tests/sub/local_tmp/test_local_drop.py",
            "tests/sub/test_nested_ok.py",
            "tests/test_real.py",
        ]
    );

    // Repository indexing retains its existing Git exclusion policy.
    let tree = InMemoryTree::load_from_fs(root).expect("load_from_fs");
    let mut tree_tests: Vec<&str> = tree
        .paths()
        .iter()
        .map(String::as_str)
        .filter(|p| p.starts_with("tests/") && cfg.matches_test_filename(p))
        .collect();
    tree_tests.sort_unstable();
    assert_eq!(
        tree_tests,
        vec![
            "tests/glob_dir/test_kept.py",
            "tests/sub/test_nested_ok.py",
            "tests/test_real.py",
        ]
    );

    // Explicit file targeting still discovers gitignored test files, and `scan_repo_fingerprint`
    // retains them in `test_files` so warm daemon invalidation detects edits (while root build /
    // node_modules directories stay skipped).
    let explicit_ignored = discover_test_files(
        root,
        &["tests/ignored_scratch/test_junk.py".to_owned()],
        None,
        &cfg,
    )
    .expect("explicit ignored target");
    assert_eq!(
        explicit_ignored
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["tests/ignored_scratch/test_junk.py"]
    );
    let fp = scan_repo_fingerprint(root, &cfg);
    assert!(fp.test_files.contains_key("tests/test_real.py"));
    assert!(fp.test_files.contains_key("tests/glob_dir/test_kept.py"));
    assert!(
        fp.test_files
            .contains_key("tests/ignored_scratch/test_junk.py")
    );
    assert!(!fp.test_files.contains_key("build/test_build.py"));
    assert!(!fp.test_files.contains_key("node_modules/pkg/test_nm.py"));
}

#[test]
fn parse_pyrn_run_cli_discovery_args_extracts_c_o_and_passthrough_safely() {
    // Non-pyrn binaries (e.g. test harnesses) return None.
    assert!(
        parse_pyrn_run_cli_discovery_args(&[
            "scheduler_discovery_tests.exe".to_owned(),
            "run".to_owned(),
            "-c".to_owned(),
            "custom.ini".to_owned(),
        ])
        .is_none()
    );

    // `pyrn --plain run` extracts `-c`, `-o`, and post-`--` passthrough while ignoring flag values.
    let argv: Vec<String> = [
        "pyrn.exe",
        "--plain",
        "run",
        "--repo",
        "demo",
        "-k",
        "-c",
        "-c",
        "custom.ini",
        "-o",
        "python_files=spec_*.py",
        "--cov",
        "--json",
        "src",
        "--",
        "--doctest-modules",
        "-o",
        "python_functions=check_*",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();
    let (cfg, extra) = parse_pyrn_run_cli_discovery_args(&argv).expect("parsed overrides");
    assert_eq!(cfg, Some(PathBuf::from("custom.ini")));
    assert_eq!(
        extra,
        vec![
            "-o".to_owned(),
            "python_files=spec_*.py".to_owned(),
            "--doctest-modules".to_owned(),
            "-o".to_owned(),
            "python_functions=check_*".to_owned(),
        ]
    );
}

#[test]
fn daemon_fingerprint_tracks_gitignored_runtime_modules_and_discovered_tests() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    init_git_repo(root);
    fs::write(
        root.join(".gitignore"),
        "src/generated/\ntests/ignored_scratch/\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("src/generated")).unwrap();
    fs::create_dir_all(root.join("tests/ignored_scratch")).unwrap();

    fs::write(root.join("src/generated/__init__.py"), "").unwrap();
    fs::write(root.join("src/generated/runtime_mod.py"), "VALUE = 1\n").unwrap();
    fs::write(
        root.join("tests/test_app.py"),
        "from src.generated.runtime_mod import VALUE\n\ndef test_val():\n    assert VALUE == 1\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/ignored_scratch/test_junk.py"),
        "def test_junk():\n    assert False\n",
    )
    .unwrap();

    let cfg = PyrnConfig::default();
    let discovered = discover_test_files(root, &[], None, &cfg).expect("discover");
    let disc_rels: Vec<&str> = discovered.iter().map(|f| f.rel_path.as_str()).collect();
    assert_eq!(
        disc_rels,
        vec!["tests/ignored_scratch/test_junk.py", "tests/test_app.py"]
    );

    let fp1 = scan_repo_fingerprint(root, &cfg);
    assert!(fp1.test_files.contains_key("tests/test_app.py"));
    assert!(
        fp1.test_files
            .contains_key("tests/ignored_scratch/test_junk.py"),
        "explicitly runnable gitignored test files must remain in daemon test_files fingerprint"
    );

    // Same-size edit to a gitignored generated runtime module MUST change `core_epoch` so
    // warm daemon workers recycle instead of serving stale `sys.modules` code.
    fs::write(root.join("src/generated/runtime_mod.py"), "VALUE = 2\n").unwrap();
    let fp2 = scan_repo_fingerprint(root, &cfg);
    assert_ne!(
        fp1.core_epoch, fp2.core_epoch,
        "editing a gitignored runtime module must invalidate daemon core_epoch"
    );

    // Same-size edit to an explicitly runnable gitignored test file MUST be reported by
    // `diff_changed_test_files` so warm daemon invalidates its cached module.
    fs::write(
        root.join("tests/ignored_scratch/test_junk.py"),
        "def test_junk():\n    assert True \n",
    )
    .unwrap();
    let fp3 = scan_repo_fingerprint(root, &cfg);
    assert_eq!(
        diff_changed_test_files(&fp2, &fp3),
        vec!["tests/ignored_scratch/test_junk.py".to_owned()],
        "editing a gitignored test file must trigger daemon test invalidation"
    );
}

#[tokio::test]
async fn config_addopts_doctest_modules_executes_and_reports_doctests_end_to_end() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_dir = tempfile::tempdir().expect("cache_dir");
    let root = dir.path();

    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\naddopts = \"--doctest-modules\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/calc.py"),
        "def add(a, b):\n    \"\"\"\n    >>> add(2, 3)\n    5\n    \"\"\"\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_dummy.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    let pyrn_cfg = PyrnConfig::load_from_dir(root);
    let worker_args = effective_worker_pytest_args(root, &pyrn_cfg, None, &[]);
    assert!(
        worker_args.iter().any(|a| a == "--doctest-modules"),
        "config addopts --doctest-modules must propagate to workers: {worker_args:?}"
    );
    // Explicit `-o addopts=` clears config addopts and must not force `--doctest-modules`.
    let cleared = effective_worker_pytest_args(
        root,
        &pyrn_cfg,
        None,
        &["-o".to_owned(), "addopts=".to_owned()],
    );
    assert!(
        !cleared.iter().any(|a| a == "--doctest-modules"),
        "explicit -o addopts= must suppress config-derived --doctest-modules: {cleared:?}"
    );

    // Passing doctest + passing pytest test: both execute with empty CLI `extra_pytest_args`.
    let cfg = RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py,
        workers: Some(1),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        ..RunConfig::default()
    };
    let pass_report = execute_cold_run(&cfg).await.expect("pass cold run");
    assert_eq!(pass_report.exit_code, 0, "expected exit 0: {pass_report:?}");
    assert_eq!(
        pass_report.passed, 2,
        "expected 1 doctest + 1 unit test passed: {pass_report:?}"
    );
    assert_eq!(pass_report.failed, 0);

    // Failing doctest in `src/calc.py` must be executed and fail (not silently pass 0 doctests!).
    fs::write(
        root.join("src/calc.py"),
        "def add(a, b):\n    \"\"\"\n    >>> add(2, 2)\n    999\n    \"\"\"\n    return a + b\n",
    )
    .unwrap();
    let fail_report = execute_cold_run(&cfg).await.expect("fail cold run");
    assert_eq!(
        fail_report.exit_code, 1,
        "failing doctest under config addopts='--doctest-modules' must fail: {fail_report:?}"
    );
    assert_eq!(fail_report.passed, 1);
    assert_eq!(fail_report.failed, 1);
}

#[test]
fn pyrn_toml_and_tool_pyrn_overrides_take_precedence_over_native_pytest_toml() {
    // 1. `pytest.toml` + `.pyrn.toml`: `.pyrn.toml` `testpaths` & `[runner].norecursedirs` win
    //    while non-overridden `python_files` still inherits from `pytest.toml`.
    let dir_a = tempfile::tempdir().expect("tempdir");
    let root_a = dir_a.path();
    fs::create_dir_all(root_a.join("tests")).unwrap();
    fs::create_dir_all(root_a.join("integration/pyrn_skip")).unwrap();
    fs::write(
        root_a.join("pytest.toml"),
        "[pytest]\ntestpaths = [\"tests\"]\npython_files = [\"spec_*.py\"]\nnorecursedirs = [\"pytest_skip\"]\n",
    )
    .unwrap();
    fs::write(
        root_a.join(".pyrn.toml"),
        "testpaths = [\"integration\"]\n\n[runner]\nnorecursedirs = [\"pyrn_skip\"]\n",
    )
    .unwrap();
    fs::write(
        root_a.join("tests/spec_unit.py"),
        "def test_unit(): assert True\n",
    )
    .unwrap();
    fs::write(
        root_a.join("integration/spec_int.py"),
        "def test_int(): assert True\n",
    )
    .unwrap();
    fs::write(
        root_a.join("integration/pyrn_skip/spec_bad.py"),
        "def test_bad(): assert False\n",
    )
    .unwrap();

    let cfg_a = PyrnConfig::load_from_dir(root_a);
    let files_a = discover_test_files(root_a, &[], None, &cfg_a).expect("discover a");
    let rels_a: Vec<&str> = files_a.iter().map(|f| f.rel_path.as_str()).collect();
    assert_eq!(
        rels_a,
        vec!["integration/spec_int.py"],
        ".pyrn.toml testpaths & norecursedirs must take precedence over pytest.toml while inheriting python_files"
    );

    // 2. `pyproject.toml` `[tool.pytest]` + `[tool.pyrn]`: `[tool.pyrn]` `testpaths` wins over `[tool.pytest]`.
    let dir_b = tempfile::tempdir().expect("tempdir");
    let root_b = dir_b.path();
    fs::create_dir_all(root_b.join("tests")).unwrap();
    fs::create_dir_all(root_b.join("integration")).unwrap();
    fs::write(
        root_b.join("pyproject.toml"),
        "[tool.pytest]\ntestpaths = [\"tests\"]\npython_files = [\"check_*.py\"]\n\n\
         [tool.pyrn]\ntestpaths = [\"integration\"]\n",
    )
    .unwrap();
    fs::write(
        root_b.join("tests/check_unit.py"),
        "def test_unit(): assert True\n",
    )
    .unwrap();
    fs::write(
        root_b.join("integration/check_int.py"),
        "def test_int(): assert True\n",
    )
    .unwrap();

    let cfg_b = PyrnConfig::load_from_dir(root_b);
    let files_b = discover_test_files(root_b, &[], None, &cfg_b).expect("discover b");
    let rels_b: Vec<&str> = files_b.iter().map(|f| f.rel_path.as_str()).collect();
    assert_eq!(
        rels_b,
        vec!["integration/check_int.py"],
        "[tool.pyrn] testpaths must take precedence over native [tool.pytest]"
    );
}

#[test]
fn explicit_cli_config_file_overrides_pytest_addopts_config_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    fs::write(
        root.join("env.ini"),
        "[pytest]\ntestpaths = env_specs\npython_files = env_*.py\naddopts = --doctest-modules\n",
    )
    .unwrap();
    fs::write(
        root.join("cli.ini"),
        "[pytest]\ntestpaths = cli_specs\npython_files = cli_*.py\n",
    )
    .unwrap();

    let base = PyrnConfig::load_from_dir(root);

    // Without explicit CLI `-c`, `PYTEST_ADDOPTS="-c env.ini"` applies `env.ini`.
    let (env_cfg, env_doctest) =
        apply_pytest_cli_overrides_with_env_addopts(root, &base, None, &[], Some("-c env.ini"));
    assert_eq!(env_cfg.testpaths, vec!["env_specs".to_owned()]);
    assert_eq!(env_cfg.python_files, vec!["env_*.py".to_owned()]);
    assert!(env_doctest);

    // With explicit CLI `-c cli.ini`, CLI takes precedence over `PYTEST_ADDOPTS="-c env.ini"`.
    let cli_path = root.join("cli.ini");
    let (cli_cfg, cli_doctest) = apply_pytest_cli_overrides_with_env_addopts(
        root,
        &base,
        Some(&cli_path),
        &[],
        Some("-c env.ini"),
    );
    assert_eq!(cli_cfg.testpaths, vec!["cli_specs".to_owned()]);
    assert_eq!(cli_cfg.python_files, vec!["cli_*.py".to_owned()]);
    assert!(
        !cli_doctest,
        "cli.ini must replace env.ini addopts when CLI -c overrides PYTEST_ADDOPTS"
    );
}

#[test]
fn addopts_only_reads_from_active_pytest_config_source_when_pytest_ini_and_pytest_toml_coexist() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(root.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        root.join("pytest.toml"),
        "[pytest]\naddopts = [\"--doctest-modules\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("src/calc.py"),
        "def add(a, b):\n    \"\"\"\n    >>> add(1, 2)\n    3\n    \"\"\"\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_ok.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    // When `pytest.ini` is the active config source, `pytest.toml`'s `--doctest-modules` must
    // NOT leak into discovery or worker args.
    let ini_active = PyrnConfig {
        pytest_config_source: Some("pytest.ini".to_owned()),
        ..PyrnConfig::default()
    };
    let ini_args = effective_worker_pytest_args(root, &ini_active, None, &[]);
    assert!(
        !ini_args.iter().any(|a| a == "--doctest-modules"),
        "inactive pytest.toml addopts must not activate --doctest-modules when pytest.ini is active: {ini_args:?}"
    );
    let ini_files = discover_test_files(root, &[], None, &ini_active).expect("discover ini");
    assert_eq!(
        ini_files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["tests/test_ok.py"]
    );

    // When `pytest.toml` is the active config source, its `--doctest-modules` applies cleanly.
    let toml_active = PyrnConfig {
        pytest_config_source: Some("pytest.toml".to_owned()),
        ..PyrnConfig::default()
    };
    let toml_args = effective_worker_pytest_args(root, &toml_active, None, &[]);
    assert!(
        toml_args.iter().any(|a| a == "--doctest-modules"),
        "active pytest.toml addopts must propagate --doctest-modules: {toml_args:?}"
    );
    let toml_files = discover_test_files(root, &[], None, &toml_active).expect("discover toml");
    assert_eq!(
        toml_files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["src/calc.py", "tests/test_ok.py"]
    );

    // Verify `PyrnConfig::load_from_dir` stays strictly consistent with its own `pytest_config_source`.
    let loaded = PyrnConfig::load_from_dir(root);
    let loaded_args = effective_worker_pytest_args(root, &loaded, None, &[]);
    let expect_doctest = loaded.pytest_config_source.is_none()
        || loaded.pytest_config_source.as_deref() == Some("pytest.toml");
    assert_eq!(
        loaded_args.iter().any(|a| a == "--doctest-modules"),
        expect_doctest,
        "worker args must match loaded active config source {:?}",
        loaded.pytest_config_source
    );
}

#[test]
fn empty_override_ini_clears_testpaths_and_norecursedirs_to_match_pytest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("tests/skip_dir")).unwrap();
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\nnorecursedirs = skip_dir\n",
    )
    .unwrap();
    fs::write(
        root.join("test_root_level.py"),
        "def test_root():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_inside.py"),
        "def test_in():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/skip_dir/test_skipped.py"),
        "def test_skip():\n    assert True\n",
    )
    .unwrap();

    let base = PyrnConfig::load_from_dir(root);

    // Baseline respects `testpaths = tests` and `norecursedirs = skip_dir`.
    let baseline = discover_test_files(root, &[], None, &base).expect("baseline");
    assert_eq!(
        baseline
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["tests/test_inside.py"]
    );

    // `-o testpaths=` clears `testpaths` and collects from project root `.`.
    let clear_tp = vec!["-o".to_owned(), "testpaths=".to_owned()];
    let (tp_cleared, _) = discover_test_files_with_options(
        root,
        &[],
        None,
        &base,
        &DiscoveryOptions {
            config_file: None,
            extra_pytest_args: &clear_tp,
            doctest_modules: false,
        },
    )
    .expect("discover with -o testpaths=");
    assert_eq!(
        tp_cleared
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["test_root_level.py", "tests/test_inside.py"]
    );

    // `-o norecursedirs=` clears `norecursedirs` and discovers tests inside `skip_dir`.
    let clear_both = vec![
        "-o".to_owned(),
        "testpaths=".to_owned(),
        "-o".to_owned(),
        "norecursedirs=".to_owned(),
    ];
    let (both_cleared, _) = discover_test_files_with_options(
        root,
        &[],
        None,
        &base,
        &DiscoveryOptions {
            config_file: None,
            extra_pytest_args: &clear_both,
            doctest_modules: false,
        },
    )
    .expect("discover with -o testpaths= -o norecursedirs=");
    assert_eq!(
        both_cleared
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec![
            "test_root_level.py",
            "tests/skip_dir/test_skipped.py",
            "tests/test_inside.py",
        ]
    );
}

#[tokio::test]
async fn cached_unified_run_discovers_and_executes_config_addopts_doctest_modules() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_dir = tempfile::tempdir().expect("cache_dir");
    let root = dir.path();

    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\naddopts = \"--doctest-modules\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/calc.py"),
        "def add(a, b):\n    \"\"\"\n    >>> add(2, 3)\n    5\n    \"\"\"\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_dummy.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py,
            workers: Some(1),
            cache_dir: Some(cache_dir.path().to_path_buf()),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1: both `src/calc.py` doctest and `tests/test_dummy.py` must be discovered & executed.
    let run1 = execute_unified_run(&opts).await.expect("cached run 1");
    assert_eq!(
        run1.report.exit_code, 0,
        "expected exit 0 on cached run 1: {:?}",
        run1.report
    );
    assert_eq!(
        run1.report.passed, 2,
        "expected 1 doctest + 1 unit test executed on cached run 1: {:?}",
        run1.report
    );
    assert_eq!(run1.report.failed, 0);

    // Run 2: static unit test hits CAS while `src/calc.py` doctest still runs & passes.
    let run2 = execute_unified_run(&opts).await.expect("cached run 2");
    assert_eq!(
        run2.report.exit_code, 0,
        "expected exit 0 on cached run 2: {:?}",
        run2.report
    );
    assert_eq!(
        run2.report.tests_cached, 1,
        "expected tests/test_dummy.py cached on run 2: {:?}",
        run2.report
    );
    assert_eq!(
        run2.report.passed, 1,
        "expected src/calc.py doctest still executed on run 2: {:?}",
        run2.report
    );
    assert_eq!(run2.report.failed, 0);

    // Run 3: breaking the doctest in `src/calc.py` must fail even with `--cache` enabled.
    fs::write(
        root.join("src/calc.py"),
        "def add(a, b):\n    \"\"\"\n    >>> add(2, 2)\n    999\n    \"\"\"\n    return a + b\n",
    )
    .unwrap();
    let run3 = execute_unified_run(&opts).await.expect("cached run 3");
    assert_eq!(
        run3.report.exit_code, 1,
        "failing doctest must fail under --cache: {:?}",
        run3.report
    );
    assert_eq!(run3.report.tests_cached, 1);
    assert_eq!(run3.report.failed, 1);
}

#[tokio::test]
async fn cached_unified_run_honors_override_ini_testpaths_custom_config_and_pytest_toml() {
    let py = test_python();

    // 1. `-o testpaths=` under `--cache` clears `pytest.ini` `testpaths = tests` while keeping
    //    `norecursedirs = skip_dir`, discovering root-level and `tests/` suites and caching both.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_dir = tempfile::tempdir().expect("cache_dir");
        let root = dir.path();

        fs::create_dir_all(root.join("tests/skip_dir")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\ntestpaths = tests\nnorecursedirs = skip_dir\n",
        )
        .unwrap();
        fs::write(
            root.join("test_root_level.py"),
            "def test_root():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_inside.py"),
            "def test_in():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/skip_dir/test_skipped.py"),
            "def test_skip():\n    assert False\n",
        )
        .unwrap();

        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: root.to_path_buf(),
                python_exe: py.clone(),
                workers: Some(1),
                cache_dir: Some(cache_dir.path().to_path_buf()),
                extra_pytest_args: vec!["-o".to_owned(), "testpaths=".to_owned()],
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };

        let run1 = execute_unified_run(&opts).await.expect("override run 1");
        assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report);
        assert_eq!(
            run1.report.passed, 2,
            "expected root + tests/ specs to run (excluding skip_dir): {:?}",
            run1.report
        );
        assert_eq!(run1.report.failed, 0);

        let run2 = execute_unified_run(&opts).await.expect("override run 2");
        assert_eq!(run2.report.exit_code, 0, "{:?}", run2.report);
        assert_eq!(
            run2.report.tests_cached, 2,
            "expected both root and tests/ specs cached on run 2: {:?}",
            run2.report
        );
        assert_eq!(run2.report.passed, 0);
    }

    // 2. `-c custom.ini` under `--cache` must select only `custom.ini`'s suite (even when
    //    `custom.ini` uses default `testpaths = tests` while root `pytest.ini` points elsewhere).
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_dir = tempfile::tempdir().expect("cache_dir");
        let root = dir.path();

        fs::create_dir_all(root.join("other_tests")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\ntestpaths = other_tests\npython_files = check_*.py\n",
        )
        .unwrap();
        fs::write(root.join("custom.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
        fs::write(
            root.join("other_tests/check_other.py"),
            "def test_other():\n    assert False\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_custom.py"),
            "def test_custom():\n    assert True\n",
        )
        .unwrap();

        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: root.to_path_buf(),
                python_exe: py.clone(),
                workers: Some(1),
                cache_dir: Some(cache_dir.path().to_path_buf()),
                config_file: Some(root.join("custom.ini")),
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };

        let run1 = execute_unified_run(&opts).await.expect("custom.ini run 1");
        assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report);
        assert_eq!(
            run1.report.passed, 1,
            "expected only tests/test_custom.py to execute under -c custom.ini: {:?}",
            run1.report
        );
        assert_eq!(run1.report.failed, 0);

        let run2 = execute_unified_run(&opts).await.expect("custom.ini run 2");
        assert_eq!(run2.report.exit_code, 0, "{:?}", run2.report);
        assert_eq!(
            run2.report.tests_cached, 1,
            "expected tests/test_custom.py cached on run 2 under -c custom.ini: {:?}",
            run2.report
        );
        assert_eq!(run2.report.passed, 0);
    }

    // 3. Native pytest 9 `pytest.toml` suite discovery under `--cache`.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_dir = tempfile::tempdir().expect("cache_dir");
        let root = dir.path();

        fs::create_dir_all(root.join("specs")).unwrap();
        fs::write(
            root.join("pytest.toml"),
            "[pytest]\ntestpaths = [\"specs\"]\npython_files = [\"spec_*.py\"]\n",
        )
        .unwrap();
        fs::write(
            root.join("specs/spec_one.py"),
            "def test_spec():\n    assert True\n",
        )
        .unwrap();

        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: root.to_path_buf(),
                python_exe: py,
                workers: Some(1),
                cache_dir: Some(cache_dir.path().to_path_buf()),
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };

        let run1 = execute_unified_run(&opts).await.expect("pytest.toml run 1");
        assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report);
        assert_eq!(
            run1.report.passed, 1,
            "expected specs/spec_one.py discovered & executed via pytest.toml under --cache: {:?}",
            run1.report
        );
        assert_eq!(run1.report.failed, 0);
    }
}

#[tokio::test]
async fn programmatic_cold_and_daemon_runs_honor_explicit_doctest_and_config_options() {
    let py = test_python();

    // 1. Programmatic `execute_cold_run` with explicit `extra_pytest_args = ["--doctest-modules"]`
    //    (and NO config `addopts`) must discover and execute `src/calc.py` doctests.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_dir = tempfile::tempdir().expect("cache_dir");
        let root = dir.path();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("src/calc.py"),
            "def add(a, b):\n    \"\"\"\n    >>> add(2, 3)\n    5\n    \"\"\"\n    return a + b\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_dummy.py"),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();

        let cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            workers: Some(1),
            cache_dir: Some(cache_dir.path().to_path_buf()),
            extra_pytest_args: vec!["--doctest-modules".to_owned()],
            ..RunConfig::default()
        };

        let pass_rep = execute_cold_run(&cfg).await.expect("programmatic cold run");
        assert_eq!(pass_rep.exit_code, 0, "{pass_rep:?}");
        assert_eq!(
            pass_rep.passed, 2,
            "programmatic cold run with --doctest-modules must run src/calc.py doctest + unit test: {pass_rep:?}"
        );
        assert_eq!(pass_rep.failed, 0);

        fs::write(
            root.join("src/calc.py"),
            "def add(a, b):\n    \"\"\"\n    >>> add(2, 2)\n    999\n    \"\"\"\n    return a + b\n",
        )
        .unwrap();
        let fail_rep = execute_cold_run(&cfg)
            .await
            .expect("programmatic cold fail run");
        assert_eq!(fail_rep.exit_code, 1, "{fail_rep:?}");
        assert_eq!(fail_rep.passed, 1);
        assert_eq!(fail_rep.failed, 1);
    }

    // 2. Programmatic `execute_cold_run` with explicit `config_file = Some(custom.ini)` must
    //    discover and execute `custom.ini`'s suite without CLI argv parsing.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_dir = tempfile::tempdir().expect("cache_dir");
        let root = dir.path();

        fs::create_dir_all(root.join("my_specs")).unwrap();
        fs::write(
            root.join("custom.ini"),
            "[pytest]\ntestpaths = my_specs\npython_files = spec_*.py\n",
        )
        .unwrap();
        fs::write(
            root.join("my_specs/spec_one.py"),
            "def test_spec():\n    assert True\n",
        )
        .unwrap();

        let cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            workers: Some(1),
            cache_dir: Some(cache_dir.path().to_path_buf()),
            config_file: Some(root.join("custom.ini")),
            ..RunConfig::default()
        };
        let rep = execute_cold_run(&cfg).await.expect("custom.ini cold run");
        assert_eq!(rep.exit_code, 0, "{rep:?}");
        assert_eq!(
            rep.passed, 1,
            "programmatic cold run with config_file must discover my_specs/spec_one.py: {rep:?}"
        );
        assert_eq!(rep.failed, 0);
    }

    // 3. Programmatic `serve_daemon` + `execute_via_daemon` with
    //    `DaemonServeConfig.extra_pytest_args = ["--doctest-modules"]` (and NO config `addopts`)
    //    must discover and execute `src/calc.py` doctests across warm and recycled runs.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_dir = tempfile::tempdir().expect("cache_dir");
        let root = dir.path().to_path_buf();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("src/calc.py"),
            "def mul(a, b):\n    \"\"\"\n    >>> mul(3, 4)\n    12\n    \"\"\"\n    return a * b\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_dummy.py"),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();

        let daemon_cfg = DaemonServeConfig {
            project_root: root.clone(),
            python_exe: py.clone(),
            config_file: None,
            markers: None,
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            sqlite_template: false,
            extra_pytest_args: vec!["--doctest-modules".to_owned()],
        };
        let server_handle = tokio::spawn(async move {
            let _ = serve_daemon(daemon_cfg).await;
        });

        let mut ready = false;
        for _ in 0..60 {
            if let Ok(DaemonResponse::Status { workers_total, .. }) =
                daemon_status(&root, &py, SlotRole::Agent, Some(cache_dir.path())).await
                && workers_total == 1
            {
                ready = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        assert!(ready, "warm daemon failed to start");

        let run_cfg = RunConfig {
            project_root: root.clone(),
            python_exe: py.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        };

        let pass_rep = execute_via_daemon(&run_cfg)
            .await
            .expect("daemon doctest pass run");
        assert_eq!(pass_rep.exit_code, 0, "{pass_rep:?}");
        assert_eq!(
            pass_rep.passed, 2,
            "daemon run with --doctest-modules must run src/calc.py doctest + unit test: {pass_rep:?}"
        );
        assert_eq!(pass_rep.failed, 0);

        fs::write(
            root.join("src/calc.py"),
            "def mul(a, b):\n    \"\"\"\n    >>> mul(3, 4)\n    999\n    \"\"\"\n    return a * b\n",
        )
        .unwrap();
        let fail_rep = execute_via_daemon(&run_cfg)
            .await
            .expect("daemon doctest fail run");
        assert_eq!(fail_rep.exit_code, 1, "{fail_rep:?}");
        assert_eq!(fail_rep.passed, 1);
        assert_eq!(fail_rep.failed, 1);

        let _ = daemon_stop(&root, &py, SlotRole::Agent, Some(cache_dir.path())).await;
        let _ = server_handle.await;
    }
}

#[tokio::test]
async fn doctest_modules_discovers_and_executes_conftest_doctests_uncached_and_cached() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_dir = tempfile::tempdir().expect("cache_dir");
    let root = dir.path();

    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("tests/__init__.py"), "").unwrap();
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\naddopts = \"--doctest-modules\"\n",
    )
    .unwrap();
    fs::write(
        root.join("conftest.py"),
        "def root_helper(a, b):\n    \"\"\"\n    >>> root_helper(2, 3)\n    5\n    \"\"\"\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/conftest.py"),
        "def sub_helper(x):\n    \"\"\"\n    >>> sub_helper(10)\n    11\n    \"\"\"\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_dummy.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    // Uncached cold run must discover & execute root `conftest.py`, `tests/conftest.py`, and unit test.
    let cold_cfg = RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        workers: Some(1),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        ..RunConfig::default()
    };
    let cold_rep = execute_cold_run(&cold_cfg)
        .await
        .expect("uncached conftest doctest run");
    assert_eq!(cold_rep.exit_code, 0, "{cold_rep:?}");
    assert_eq!(
        cold_rep.passed, 3,
        "expected root conftest + tests/conftest doctests + unit test to pass: {cold_rep:?}"
    );
    assert_eq!(cold_rep.failed, 0);

    // Cached unified run must also discover & execute both `conftest.py` doctests.
    let unified_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py,
            workers: Some(1),
            cache_dir: Some(cache_dir.path().to_path_buf()),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run1 = execute_unified_run(&unified_opts)
        .await
        .expect("cached conftest doctest run 1");
    assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report);
    assert_eq!(run1.report.passed, 3, "{:?}", run1.report);
    assert_eq!(run1.report.failed, 0);

    // Run 2 (unchanged): `tests/test_dummy.py` hits CAS while both `conftest.py` doctests still execute.
    let run2 = execute_unified_run(&unified_opts)
        .await
        .expect("cached conftest doctest run 2");
    assert_eq!(run2.report.exit_code, 0, "{:?}", run2.report);
    assert_eq!(run2.report.tests_cached, 1, "{:?}", run2.report);
    assert_eq!(run2.report.passed, 2, "{:?}", run2.report);
    assert_eq!(run2.report.failed, 0);

    // Breaking a doctest in `conftest.py` must fail in both uncached and `--cache` runs.
    fs::write(
        root.join("conftest.py"),
        "def root_helper(a, b):\n    \"\"\"\n    >>> root_helper(2, 3)\n    999\n    \"\"\"\n    return a + b\n",
    )
    .unwrap();
    let cold_fail = execute_cold_run(&cold_cfg)
        .await
        .expect("uncached conftest doctest fail");
    assert_eq!(cold_fail.exit_code, 1, "{cold_fail:?}");
    assert_eq!(cold_fail.failed, 1);
    assert_eq!(cold_fail.passed, 2);

    let cached_fail = execute_unified_run(&unified_opts)
        .await
        .expect("cached conftest doctest fail");
    assert_eq!(cached_fail.report.exit_code, 1, "{:?}", cached_fail.report);
    assert_eq!(cached_fail.report.failed, 1);
    assert_eq!(
        cached_fail.report.passed + cached_fail.report.tests_cached,
        2
    );
}

#[tokio::test]
async fn cached_unified_run_executes_gitignored_tests_in_directories_and_explicitly() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_dir = tempfile::tempdir().expect("cache_dir");
    let root = dir.path();

    init_git_repo(root);
    fs::create_dir_all(root.join("tests/ignored_dir")).unwrap();
    fs::write(
        root.join(".gitignore"),
        "tests/test_ignored_fail.py\ntests/ignored_dir/\ntests/test_explicit_ignored.py\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_tracked.py"),
        "def test_tracked():\n    assert True\n",
    )
    .unwrap();
    // These gitignored files fail if executed; directory discovery must run them in both
    // uncached and `--cache` runs.
    fs::write(
        root.join("tests/test_ignored_fail.py"),
        "def test_ignored_file():\n    assert False\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/ignored_dir/test_bad.py"),
        "def test_ignored_directory():\n    assert False\n",
    )
    .unwrap();
    // Explicit gitignored file target must still execute when requested directly.
    fs::write(
        root.join("tests/test_explicit_ignored.py"),
        "def test_explicit_ok():\n    assert True\n",
    )
    .unwrap();

    let cold_cfg = RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        workers: Some(1),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        ..RunConfig::default()
    };
    let cold_rep = execute_cold_run(&cold_cfg)
        .await
        .expect("uncached gitignore run");
    assert_eq!(cold_rep.exit_code, 1, "{cold_rep:?}");
    assert_eq!(cold_rep.passed, 2, "{cold_rep:?}");
    assert_eq!(cold_rep.failed, 2);

    let cached_dir_opts = UnifiedRunOptions {
        run: cold_cfg.clone(),
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run1 = execute_unified_run(&cached_dir_opts)
        .await
        .expect("cached gitignore dir run 1");
    assert_eq!(run1.report.exit_code, 1, "{:?}", run1.report);
    assert_eq!(run1.report.passed, 2, "{:?}", run1.report);
    assert_eq!(run1.report.failed, 2);

    let run2 = execute_unified_run(&cached_dir_opts)
        .await
        .expect("cached gitignore dir run 2");
    assert_eq!(run2.report.exit_code, 1, "{:?}", run2.report);
    assert_eq!(run2.report.failed, 2);
    assert_eq!(run2.report.passed + run2.report.tests_cached, 2);

    let explicit_opts = UnifiedRunOptions {
        run: RunConfig {
            targets: vec!["tests/test_explicit_ignored.py".to_owned()],
            ..cold_cfg
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let explicit_rep = execute_unified_run(&explicit_opts)
        .await
        .expect("cached explicit gitignored target run");
    assert_eq!(
        explicit_rep.report.exit_code, 0,
        "{:?}",
        explicit_rep.report
    );
    assert_eq!(
        explicit_rep.report.passed + explicit_rep.report.tests_cached,
        1,
        "explicitly requested gitignored test file must still execute under --cache: {:?}",
        explicit_rep.report
    );
    assert_eq!(explicit_rep.report.failed, 0);
}

#[tokio::test]
async fn gitignore_edit_cannot_suppress_git_tracked_tests_in_uncached_or_cached_runs() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_dir = tempfile::tempdir().expect("cache_dir");
    let root = dir.path();

    init_git_repo(root);
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("tests/test_guard.py"),
        "def test_security_guard():\n    assert True\n",
    )
    .unwrap();

    let add_status = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["add", "tests/test_guard.py"])
        .status()
        .expect("git add");
    assert!(add_status.success(), "git add failed");
    let commit_status = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "user.name=Test Runner",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "commit tracked guard test",
        ])
        .status()
        .expect("git commit");
    assert!(commit_status.success(), "git commit failed");

    // Simulate an untrusted PR adding both `tests/` and the tracked guard test to `.gitignore`
    // without removing it from Git, alongside an untracked generated test.
    fs::write(
        root.join(".gitignore"),
        "tests/\ntests/test_guard.py\ntests/test_untracked_gen.py\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_untracked_gen.py"),
        "def test_untracked():\n    assert True\n",
    )
    .unwrap();

    let cfg = PyrnConfig::default();
    let discovered = discover_test_files(root, &[], None, &cfg).expect("discover");
    assert_eq!(
        discovered
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["tests/test_guard.py", "tests/test_untracked_gen.py"],
        "both tracked and untracked tests must stay discoverable"
    );

    let cold_cfg = RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py,
        workers: Some(1),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        ..RunConfig::default()
    };
    let cold_pass = execute_cold_run(&cold_cfg)
        .await
        .expect("uncached tracked guard run");
    assert_eq!(cold_pass.exit_code, 0, "{cold_pass:?}");
    assert_eq!(cold_pass.passed, 2, "{cold_pass:?}");
    assert_eq!(cold_pass.failed, 0);

    let cached_opts = UnifiedRunOptions {
        run: cold_cfg.clone(),
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let cached_pass = execute_unified_run(&cached_opts)
        .await
        .expect("cached tracked guard run");
    assert_eq!(cached_pass.report.exit_code, 0, "{:?}", cached_pass.report);
    assert_eq!(cached_pass.report.passed, 2, "{:?}", cached_pass.report);
    assert_eq!(cached_pass.report.failed, 0);

    // If the tracked guard fails, a `.gitignore` edit must NEVER silence the failure in either
    // uncached or `--cache` runs.
    fs::write(
        root.join("tests/test_guard.py"),
        "def test_security_guard():\n    assert False\n",
    )
    .unwrap();
    let cold_fail = execute_cold_run(&cold_cfg)
        .await
        .expect("uncached tracked guard fail");
    assert_eq!(cold_fail.exit_code, 1, "{cold_fail:?}");
    assert_eq!(cold_fail.failed, 1);

    let cached_fail = execute_unified_run(&cached_opts)
        .await
        .expect("cached tracked guard fail");
    assert_eq!(cached_fail.report.exit_code, 1, "{:?}", cached_fail.report);
    assert_eq!(cached_fail.report.failed, 1);

    // Fail-closed check: a broken `.git` directory where `git ls-files` cannot verify tracked
    // files must disable `.gitignore` suppression rather than hiding tests.
    let broken = tempfile::tempdir().expect("broken git tempdir");
    fs::create_dir_all(broken.path().join(".git")).unwrap();
    fs::create_dir_all(broken.path().join("tests")).unwrap();
    fs::write(broken.path().join(".gitignore"), "tests/\n").unwrap();
    fs::write(
        broken.path().join("tests/test_fail_closed.py"),
        "def test_fc():\n    assert True\n",
    )
    .unwrap();
    let broken_disc =
        discover_test_files(broken.path(), &[], None, &cfg).expect("broken git discover");
    assert_eq!(
        broken_disc
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["tests/test_fail_closed.py"],
        "unverifiable git index must fail closed and not suppress tests via .gitignore"
    );
}

#[test]
fn gitignore_wildcards_do_not_filter_pytest_collection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    init_git_repo(root);
    fs::create_dir_all(root.join("tests/test_group")).unwrap();
    fs::create_dir_all(root.join("tests/deep/nested")).unwrap();
    fs::create_dir_all(root.join("tests/sub_all/inner")).unwrap();
    fs::create_dir_all(root.join("tests/triple/a/b")).unwrap();

    fs::write(
        root.join(".gitignore"),
        "tests/test**.py\ntests/**/test_recursive_ignored.py\ntests/sub_all/**\ntests/triple/***/test_t.py\n",
    )
    .unwrap();

    // `tests/test**.py` must match single-segment `tests/test_direct.py`, NOT cross `/` to
    // `tests/test_group/test_failure.py`.
    fs::write(
        root.join("tests/test_direct.py"),
        "def test_direct(): assert False\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_group/test_failure.py"),
        "def test_group_failure(): assert True\n",
    )
    .unwrap();
    // Standalone `/**/` must still match across arbitrary directory depth.
    fs::write(
        root.join("tests/deep/nested/test_recursive_ignored.py"),
        "def test_rec(): assert False\n",
    )
    .unwrap();
    // Standalone trailing `/**` must ignore everything inside `tests/sub_all/`.
    fs::write(
        root.join("tests/sub_all/inner/test_in_sub.py"),
        "def test_sub(): assert False\n",
    )
    .unwrap();
    // Triple star `***` is ordinary `*` (single component only), so `tests/triple/a/b/test_t.py`
    // stays discovered while `tests/triple/a/test_t.py` is ignored.
    fs::write(
        root.join("tests/triple/a/test_t.py"),
        "def test_t1(): assert False\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/triple/a/b/test_t.py"),
        "def test_t2(): assert True\n",
    )
    .unwrap();

    let cfg = PyrnConfig::default();
    let discovered = discover_test_files(root, &[], None, &cfg).expect("discover");
    let rels: Vec<&str> = discovered.iter().map(|f| f.rel_path.as_str()).collect();
    assert_eq!(
        rels,
        vec![
            "tests/deep/nested/test_recursive_ignored.py",
            "tests/sub_all/inner/test_in_sub.py",
            "tests/test_direct.py",
            "tests/test_group/test_failure.py",
            "tests/triple/a/b/test_t.py",
            "tests/triple/a/test_t.py",
        ]
    );
}

#[test]
fn inline_and_indented_pytest_configure_bodies_preserve_sharding_when_benign_and_pin_when_dynamic()
{
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    fs::create_dir_all(root.join("tests/benign")).unwrap();
    fs::create_dir_all(root.join("tests/benign_doc")).unwrap();
    fs::create_dir_all(root.join("tests/inline_dyn")).unwrap();
    fs::create_dir_all(root.join("tests/inline_exec")).unwrap();
    fs::create_dir_all(root.join("tests/helper_delegation")).unwrap();
    fs::create_dir_all(root.join("tests/usefixtures_ini")).unwrap();
    fs::create_dir_all(root.join("tests/getini_mutate")).unwrap();
    fs::create_dir_all(root.join("tests/inicache_mutate")).unwrap();
    fs::create_dir_all(root.join("tests/if_header_mutate")).unwrap();
    fs::create_dir_all(root.join("tests/fstring_mutate")).unwrap();
    fs::create_dir_all(root.join("tests/fstring_arg")).unwrap();
    fs::create_dir_all(root.join("tests/default_arg_mutate")).unwrap();
    fs::create_dir_all(root.join("tests/decorated_hook")).unwrap();

    let sync_32: String = (0..32)
        .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
        .collect();

    // Benign single-line and multi-line pytest_configure hooks stay shardable.
    fs::write(
        root.join("tests/benign/conftest.py"),
        "def pytest_configure(config): config.addinivalue_line('markers', 'fast: fast')\n",
    )
    .unwrap();
    fs::write(root.join("tests/benign/test_ok.py"), &sync_32).unwrap();

    fs::write(
        root.join("tests/benign_doc/conftest.py"),
        "def pytest_configure(config: object) -> None:\n    \"\"\"Register custom markers.\"\"\"\n    config.addinivalue_line('markers', 'slow: ' 'marks slow tests')\n    config.addinivalue_line(name='filterwarnings', value='ignore::DeprecationWarning')\n",
    )
    .unwrap();
    fs::write(root.join("tests/benign_doc/test_ok.py"), &sync_32).unwrap();

    // Single-line pytest_configure aliasing config.pluginmanager MUST fail closed and pin!
    fs::write(
        root.join("tests/inline_dyn/conftest.py"),
        "def pytest_configure(config): pm = config.pluginmanager; pm.import_plugin('extra')\n",
    )
    .unwrap();
    fs::write(root.join("tests/inline_dyn/test_pinned.py"), &sync_32).unwrap();

    // Single-line pytest_configure mutating module globals MUST fail closed and pin!
    fs::write(
        root.join("tests/inline_exec/conftest.py"),
        "def pytest_configure(config): globals()['x'] = 1\n",
    )
    .unwrap();
    fs::write(root.join("tests/inline_exec/test_pinned.py"), &sync_32).unwrap();

    // pytest_configure delegating to an uninspected helper function MUST fail closed and pin!
    fs::write(
        root.join("tests/helper_delegation/conftest.py"),
        "from ext_setup import install_extra\n\ndef pytest_configure(config):\n    install_extra(config)\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/helper_delegation/test_pinned.py"),
        &sync_32,
    )
    .unwrap();

    // pytest_configure adding `usefixtures` via addinivalue_line MUST fail closed and pin!
    fs::write(
        root.join("tests/usefixtures_ini/conftest.py"),
        "def pytest_configure(config):\n    config.addinivalue_line('usefixtures', 'shared')\n",
    )
    .unwrap();
    fs::write(root.join("tests/usefixtures_ini/test_pinned.py"), &sync_32).unwrap();

    // pytest_configure mutating mutable values returned by `config.getini(...)` MUST fail closed!
    fs::write(
        root.join("tests/getini_mutate/conftest.py"),
        "def pytest_configure(config):\n    config.getini('usefixtures')[:] = ['shared']\n",
    )
    .unwrap();
    fs::write(root.join("tests/getini_mutate/test_pinned.py"), &sync_32).unwrap();

    // pytest_configure mutating `config._inicache[...]` directly MUST fail closed!
    fs::write(
        root.join("tests/inicache_mutate/conftest.py"),
        "def pytest_configure(config):\n    config._inicache['usefixtures'] = ['shared']\n",
    )
    .unwrap();
    fs::write(root.join("tests/inicache_mutate/test_pinned.py"), &sync_32).unwrap();

    // pytest_configure mutating `config` inside a control-flow header expression MUST fail closed!
    fs::write(
        root.join("tests/if_header_mutate/conftest.py"),
        "def pytest_configure(config):\n    if config.getini('usefixtures').append('shared'):\n        pass\n",
    )
    .unwrap();
    fs::write(root.join("tests/if_header_mutate/test_pinned.py"), &sync_32).unwrap();

    // pytest_configure evaluating expressions inside f-strings MUST fail closed!
    fs::write(
        root.join("tests/fstring_mutate/conftest.py"),
        "def pytest_configure(config):\n    description = f\"enabled: {config.getini('usefixtures').append('shared')}\"\n",
    )
    .unwrap();
    fs::write(root.join("tests/fstring_mutate/test_pinned.py"), &sync_32).unwrap();

    fs::write(
        root.join("tests/fstring_arg/conftest.py"),
        "def pytest_configure(config):\n    config.addinivalue_line('markers', f\"x: {config.getini('usefixtures').append('shared')}\")\n",
    )
    .unwrap();
    fs::write(root.join("tests/fstring_arg/test_pinned.py"), &sync_32).unwrap();

    fs::write(
        root.join("tests/default_arg_mutate/conftest.py"),
        "def pytest_configure(config=evil()):\n    pass\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/default_arg_mutate/test_pinned.py"),
        &sync_32,
    )
    .unwrap();

    fs::write(
        root.join("tests/decorated_hook/conftest.py"),
        "@wrap\ndef pytest_configure(config):\n    pass\n",
    )
    .unwrap();
    fs::write(root.join("tests/decorated_hook/test_pinned.py"), &sync_32).unwrap();

    let cfg = PyrnConfig::default();
    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).expect("discover");
    let find = |rel: &str| {
        files
            .iter()
            .find(|f| f.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel} in {files:?}"))
    };

    assert!(
        !find("tests/benign/test_ok.py").has_module_fixture,
        "benign inline pytest_configure must preserve sharding"
    );
    assert!(
        !find("tests/benign_doc/test_ok.py").has_module_fixture,
        "benign typed pytest_configure with docstring and literal addinivalue_line must preserve sharding"
    );
    assert!(
        find("tests/inline_dyn/test_pinned.py").has_module_fixture,
        "single-line pytest_configure aliasing config.pluginmanager must pin sharding"
    );
    assert!(
        find("tests/inline_exec/test_pinned.py").has_module_fixture,
        "single-line pytest_configure mutating globals() must pin sharding"
    );
    assert!(
        find("tests/helper_delegation/test_pinned.py").has_module_fixture,
        "pytest_configure calling an uninspected helper must fail closed and pin sharding"
    );
    assert!(
        find("tests/usefixtures_ini/test_pinned.py").has_module_fixture,
        "pytest_configure calling addinivalue_line('usefixtures', ...) must fail closed and pin sharding"
    );
    assert!(
        find("tests/getini_mutate/test_pinned.py").has_module_fixture,
        "pytest_configure mutating config.getini('usefixtures') must fail closed and pin sharding"
    );
    assert!(
        find("tests/inicache_mutate/test_pinned.py").has_module_fixture,
        "pytest_configure mutating config._inicache must fail closed and pin sharding"
    );
    assert!(
        find("tests/if_header_mutate/test_pinned.py").has_module_fixture,
        "pytest_configure calling config.getini in an if-header must fail closed and pin sharding"
    );
    assert!(
        find("tests/fstring_mutate/test_pinned.py").has_module_fixture,
        "pytest_configure evaluating f-string assignment must fail closed and pin sharding"
    );
    assert!(
        find("tests/fstring_arg/test_pinned.py").has_module_fixture,
        "pytest_configure passing f-string to addinivalue_line must fail closed and pin sharding"
    );
    assert!(
        find("tests/default_arg_mutate/test_pinned.py").has_module_fixture,
        "pytest_configure with default arg expression must fail closed and pin sharding"
    );
    assert!(
        find("tests/decorated_hook/test_pinned.py").has_module_fixture,
        "decorated pytest_configure must fail closed and pin sharding"
    );
}

#[test]
fn async_conftest_fixture_loop_scopes_pin_synchronous_callers_while_pure_sync_shards() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    fs::create_dir_all(root.join("tests/default_loop_scope")).unwrap();
    fs::create_dir_all(root.join("tests/explicit_loop_scope")).unwrap();
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\nasyncio_default_fixture_loop_scope = \"module\"\n",
    )
    .unwrap();

    let sync_with_async_fx: String = (0..32)
        .map(|i| {
            format!("def test_case_{i:02}(shared_async):\n    assert shared_async == {i} or True\n")
        })
        .collect();
    let sync_with_wrapper_fx: String = (0..32)
        .map(|i| {
            format!("def test_wrap_{i:02}(sync_wrapper):\n    assert sync_wrapper == {i} or True\n")
        })
        .collect();
    let sync_pure: String = (0..32)
        .map(|i| format!("def test_plain_{i:02}():\n    assert {i} >= 0\n"))
        .collect();

    // 1. Function-scoped async fixture in conftest.py under `asyncio_default_fixture_loop_scope = "module"`
    //    (plus a synchronous wrapper fixture requesting it) MUST pin synchronous callers.
    fs::write(
        root.join("tests/default_loop_scope/conftest.py"),
        concat!(
            "import pytest_asyncio\n\n",
            "@pytest_asyncio.fixture\n",
            "async def shared_async():\n",
            "    return 1\n\n",
            "import pytest\n\n",
            "@pytest.fixture\n",
            "def sync_wrapper(shared_async):\n",
            "    return shared_async\n",
        ),
    )
    .unwrap();
    fs::write(
        root.join("tests/default_loop_scope/test_sync_caller.py"),
        &sync_with_async_fx,
    )
    .unwrap();
    fs::write(
        root.join("tests/default_loop_scope/test_sync_transitive.py"),
        &sync_with_wrapper_fx,
    )
    .unwrap();
    fs::write(
        root.join("tests/default_loop_scope/test_pure_sync.py"),
        &sync_pure,
    )
    .unwrap();

    // 2. Explicit `loop_scope="module"` on a fixture decorator MUST pin synchronous callers even
    //    without `asyncio_default_fixture_loop_scope`.
    let dir2 = tempfile::tempdir().expect("tempdir2");
    let root2 = dir2.path();
    fs::create_dir_all(root2.join("tests")).unwrap();
    fs::write(
        root2.join("tests/conftest.py"),
        "import pytest_asyncio\n@pytest_asyncio.fixture(loop_scope='module')\nasync def shared_async():\n    return 1\n",
    )
    .unwrap();
    fs::write(
        root2.join("tests/test_explicit_loop_scope.py"),
        &sync_with_async_fx,
    )
    .unwrap();
    fs::write(root2.join("tests/test_plain.py"), &sync_pure).unwrap();

    let cfg = PyrnConfig::default();
    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).expect("discover");
    let find = |rel: &str| {
        files
            .iter()
            .find(|f| f.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel}"))
    };
    assert!(
        find("tests/default_loop_scope/test_sync_caller.py").has_module_fixture,
        "synchronous caller requesting conftest async fixture under module loop_scope must pin"
    );
    assert!(
        find("tests/default_loop_scope/test_sync_transitive.py").has_module_fixture,
        "synchronous caller requesting sync fixture wrapping async fixture must pin transitively"
    );
    assert!(
        !find("tests/default_loop_scope/test_pure_sync.py").has_module_fixture,
        "pure synchronous test not requesting async fixtures must remain shardable"
    );

    let files2 = discover_test_files(root2, &["tests".to_owned()], None, &cfg).expect("discover2");
    let find2 = |rel: &str| {
        files2
            .iter()
            .find(|f| f.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel}"))
    };
    assert!(
        find2("tests/test_explicit_loop_scope.py").has_module_fixture,
        "explicit loop_scope='module' on conftest fixture must pin synchronous caller"
    );
    assert!(
        !find2("tests/test_plain.py").has_module_fixture,
        "plain test without loop_scope fixture must stay shardable"
    );
}
