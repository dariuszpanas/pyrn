//! A package marker changes possible fixture ownership, not the identity
//! of a conftest shared by the full selection and a targeted member.

use std::fs;
use std::path::Path;
use std::time::Duration;

use pyrn_runner::daemon::{
    DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon, serve_daemon,
};
use pyrn_runner::protocol::{DaemonResponse, SlotRole};
use pyrn_runner::{RunConfig, UnifiedRunOptions, execute_unified_run};

const REGISTRY: &str =
    "import hashlib\nKEY = hashlib.sha256(b'input').hexdigest()\ndef lookup(): return KEY\n";
const UNVERIFIED: &str = "import hashlib\nmake = hashlib.sha256\nKEY = make(b'input').hexdigest()\ndef lookup(): return KEY\n";
const CONFTEST: &str = "import pytest\nfrom registry import lookup\n@pytest.fixture(autouse=True)\ndef check(): assert lookup()\n";

fn config(tmp: &Path) -> RunConfig {
    let project_root = tmp.join("repo");
    fs::create_dir_all(project_root.join("tests")).unwrap();
    fs::write(project_root.join("tests/__init__.py"), "").unwrap();
    fs::write(
        project_root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\n",
    )
    .unwrap();
    RunConfig {
        project_root,
        python_exe: std::env::var("PYRN_TEST_PYTHON")
            .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into()),
        cache_dir: Some(tmp.join("cache")),
        role: SlotRole::Agent,
        ..RunConfig::default()
    }
}

async fn start(cfg: &RunConfig) -> (tokio::task::JoinHandle<()>, usize) {
    let server = DaemonServeConfig {
        project_root: cfg.project_root.clone(),
        python_exe: cfg.python_exe.clone(),
        config_file: None,
        markers: None,
        workers: cfg.workers,
        role: cfg.role,
        cache_dir: cfg.cache_dir.clone(),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move { serve_daemon(server).await.unwrap() });
    for _ in 0..200 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) = daemon_status(
            &cfg.project_root,
            &cfg.python_exe,
            cfg.role,
            cfg.cache_dir.as_deref(),
        )
        .await
        {
            return (handle, workers_total);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon did not start");
}

async fn stop(cfg: &RunConfig, handle: tokio::task::JoinHandle<()>) {
    daemon_stop(
        &cfg.project_root,
        &cfg.python_exe,
        cfg.role,
        cfg.cache_dir.as_deref(),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(20), handle)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn auto_daemon_uses_the_checkouts_test_file_count_without_capping_explicit_pools() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = config(tmp.path());
    fs::write(
        cfg.project_root.join("tests/test_a.py"),
        "def test_ok(): pass\n",
    )
    .unwrap();
    for (workers, expected) in [(None, 1), (Some(2), 2)] {
        cfg.workers = workers;
        let (handle, count) = start(&cfg).await;
        let result = execute_via_daemon(&cfg).await;
        stop(&cfg, handle).await;
        assert_eq!(count, expected);
        assert_eq!(result.unwrap().passed, 1);
    }
}

#[tokio::test]
async fn targeting_a_member_of_an_unverified_package_keeps_the_common_seed() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = config(tmp.path());
    cfg.workers = Some(2);
    let root = &cfg.project_root;
    fs::write(root.join("registry.py"), UNVERIFIED).unwrap();
    fs::write(root.join("tests/conftest.py"), CONFTEST).unwrap();
    for name in ["a", "b", "c"] {
        fs::write(
            root.join(format!("tests/test_{name}.py")),
            "def test_ok(): pass\n",
        )
        .unwrap();
    }
    fs::write(
        root.join("test_other.py"),
        "import sys\ndef test_other(): assert 'tests.conftest' not in sys.modules\n",
    )
    .unwrap();
    let (handle, _) = start(&cfg).await;
    let full = execute_via_daemon(&cfg).await;
    cfg.targets = vec!["tests/test_a.py".to_owned()];
    let one = execute_via_daemon(&cfg).await;
    cfg.targets.clear();
    let back = execute_via_daemon(&cfg).await;
    cfg.targets = vec!["test_other.py".to_owned()];
    let other = execute_via_daemon(&cfg).await;
    stop(&cfg, handle).await;
    assert_eq!(full.unwrap().passed, 3);
    for (report, expected) in [(one.unwrap(), 1), (back.unwrap(), 3)] {
        assert_eq!(report.passed, expected, "{report:?}");
        assert_eq!(report.pool_ready_ms, 0, "unexpected recycle: {report:?}");
    }
    assert_eq!(other.unwrap().passed, 1);
}

#[tokio::test]
async fn an_empty_package_keeps_independent_hits_only_for_known_fixture_lifetimes() {
    let tmp = tempfile::tempdir().unwrap();
    let mut run = config(tmp.path());
    run.workers = Some(2);
    run.env_overrides
        .insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into());
    let root = run.project_root.clone();
    fs::write(root.join("tests/conftest.py"), CONFTEST).unwrap();
    fs::write(root.join("tests/test_a.py"), "def test_plain(): pass\n").unwrap();
    let opts = UnifiedRunOptions {
        run,
        cache: true,
        ..UnifiedRunOptions::default()
    };
    // A complete hit for a tentative group needs no worker at all.
    fs::write(root.join("registry.py"), UNVERIFIED).unwrap();
    fs::write(root.join("tests/test_b.py"), "def test_plain(): pass\n").unwrap();
    for expected in [0, 2] {
        let out = execute_unified_run(&opts).await.unwrap().report;
        assert_eq!((out.exit_code, out.tests_cached), (0, expected), "{out:?}");
    }
    fs::write(
        root.join("tests/test_b.py"),
        "def test_dynamic(): assert eval('True')\n",
    )
    .unwrap();
    // Both the literal and the digest of a known constructor are independent.
    // An indirect factory still needs the whole selection, even if startup
    // then clears the way for parallelism.
    for (source, hits) in [
        ("def lookup(): return True\n", 1),
        (REGISTRY, 1),
        (UNVERIFIED, 0),
    ] {
        fs::write(root.join("registry.py"), source).unwrap();
        for expected in [0, hits] {
            let out = execute_unified_run(&opts).await.unwrap().report;
            assert_eq!((out.exit_code, out.tests_cached), (0, expected), "{out:?}");
        }
    }
}
