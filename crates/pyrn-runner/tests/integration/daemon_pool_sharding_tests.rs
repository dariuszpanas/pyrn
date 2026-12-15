//! Regression and integration tests for issue #152:
//! 1. Multi-conftest warm daemon pool preservation across pure-fixture subdirectory `conftest.py`
//!    suites on pytest 9.2+ and per-worker isolation for hook-bearing / stateful subdirectory
//!    `conftest.py` scopes.
//! 2. Active heavy-file sharding when `pytest-django`, `hypothesis`, `faker`, or startup-hook
//!    `[pytest11]` plugins are installed (while keeping stateful `TransactionTestCase` classes
//!    unsharded).
//! 3. Stable whole-file `TimingHistory.file_ms` EWMA across partial single-nodeid, `-k`, and `-m`
//!    runs in both cold and warm-daemon execution while still updating per-test `test_ms`.

use pyrn_core::config::PyrnConfig;
use pyrn_runner::daemon::{
    DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon, serve_daemon,
};
use pyrn_runner::discovery::{
    DiscoveryOptions, collect_file_conftest_scopes,
    detect_pytest_supports_isolated_subdir_conftests, discover_test_files_with_options,
    has_stateful_class, is_pure_fixture_subdir_conftest,
};
use pyrn_runner::isolation::{CacheLayout, clean_canonical_path};
use pyrn_runner::protocol::{DaemonResponse, ResourceLane, SlotRole};
use pyrn_runner::scheduler::{AffinityWorkQueue, TimingHistory, WorkUnit, recommend_worker_count};
use pyrn_runner::supervisor::{RunConfig, execute_cold_run};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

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

async fn start_test_daemon(
    repo: &Path,
    cache: &Path,
    python: &str,
    workers: usize,
) -> tokio::task::JoinHandle<()> {
    let cfg = DaemonServeConfig {
        project_root: repo.to_path_buf(),
        python_exe: python.to_owned(),
        config_file: None,
        markers: None,
        workers: Some(workers),
        role: SlotRole::Verify,
        cache_dir: Some(cache.to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move {
        serve_daemon(cfg).await.expect("serve daemon");
    });
    for _ in 0..120 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(repo, python, SlotRole::Verify, Some(cache)).await
            && workers_total > 0
        {
            return handle;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon did not become ready within 12s");
}

async fn stop_test_daemon(
    repo: &Path,
    cache: &Path,
    python: &str,
    handle: tokio::task::JoinHandle<()>,
) {
    daemon_stop(repo, python, SlotRole::Verify, Some(cache))
        .await
        .expect("stop daemon");
    tokio::time::timeout(Duration::from_secs(20), handle)
        .await
        .expect("daemon join timeout")
        .expect("daemon task panicked");
}

fn drain_pid_dir(dir: &Path) -> Vec<(String, u32)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&p) {
            for line in raw.lines() {
                if let Some((tag, pid_str)) = line.trim().split_once(':')
                    && let Ok(pid) = pid_str.trim().parse::<u32>()
                {
                    out.push((tag.to_owned(), pid));
                }
            }
        }
        let _ = fs::remove_file(&p);
    }
    out
}

fn drain_lane_units(q: &mut AffinityWorkQueue, lane: ResourceLane) -> Vec<WorkUnit> {
    let mut out = Vec::new();
    let empty = HashSet::new();
    while let Some(u) = q.pop_for_sticky(lane, &empty) {
        if u.lane == lane {
            out.push(u);
        }
    }
    out
}

#[tokio::test]
async fn warm_daemon_preserves_worker_pids_across_repeated_multi_conftest_runs() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let pid_dir = tmp.path().join("pids_dir");
    let sess_dir = tmp.path().join("session_setup_dir");
    fs::create_dir_all(&pid_dir).unwrap();
    fs::create_dir_all(&sess_dir).unwrap();
    let pid_dir_json = serde_json::to_string(&pid_dir.to_string_lossy().into_owned()).unwrap();
    let sess_dir_json = serde_json::to_string(&sess_dir.to_string_lossy().into_owned()).unwrap();

    for sub in ["unit", "integration", "api"] {
        fs::create_dir_all(repo.join("tests").join(sub)).unwrap();
        fs::write(
            repo.join("tests").join(sub).join("conftest.py"),
            format!(
                r#"from pathlib import Path
import os
import uuid
import pytest

SUBTREE_DIR = Path(__file__).parent
SESS_DIR = Path({sess_dir_json})

@pytest.fixture(scope="session")
def subtree_session():
    (SESS_DIR / f"{{uuid.uuid4().hex}}.pid").write_text(
        f"{sub}:{{os.getpid()}}\n", encoding="utf-8"
    )
    return "{sub}"

@pytest.fixture(autouse=True)
def _subtree_env(monkeypatch):
    monkeypatch.setenv("ACTIVE_SUBTREE", "{sub}")
"#
            ),
        )
        .unwrap();
        for idx in 1..=2 {
            fs::write(
                repo.join("tests")
                    .join(sub)
                    .join(format!("test_{sub}_{idx}.py")),
                format!(
                    r#"from pathlib import Path
import os
import uuid

PID_DIR = Path({pid_dir_json})

def test_isolated_{sub}_{idx}(subtree_session):
    assert subtree_session == "{sub}"
    assert os.environ.get("ACTIVE_SUBTREE") == "{sub}"
    (PID_DIR / f"{{uuid.uuid4().hex}}.pid").write_text(
        f"{sub}:{{os.getpid()}}\n", encoding="utf-8"
    )
"#
                ),
            )
            .unwrap();
        }
    }

    let canon_root = clean_canonical_path(fs::canonicalize(&repo).unwrap());
    for sub in ["unit", "integration", "api"] {
        assert!(
            is_pure_fixture_subdir_conftest(
                &canon_root,
                &canon_root.join("tests").join(sub).join("conftest.py"),
                &[],
            ),
            "pure-fixture {sub}/conftest.py must be classified as cross-tree isolated"
        );
    }

    // Even with a single worker (`workers = 1`), all 3 sibling `conftest.py` directories must
    // coexist across repeated full and targeted daemon runs with ZERO worker restarts!
    let handle = start_test_daemon(&repo, &cache, &python, 2).await;

    let run_daemon = |targets: Vec<String>| {
        let repo = repo.clone();
        let cache = cache.clone();
        let python = python.clone();
        async move {
            execute_via_daemon(&RunConfig {
                project_root: repo,
                python_exe: python,
                targets,
                workers: Some(2),
                role: SlotRole::Verify,
                cache_dir: Some(cache),
                test_timeout_secs: 20,
                ..RunConfig::default()
            })
            .await
            .expect("daemon run")
        }
    };

    let r1 = run_daemon(Vec::new()).await;
    assert_eq!((r1.exit_code, r1.passed), (0, 6), "{r1:?}");
    let run1_pids: BTreeSet<u32> = drain_pid_dir(&pid_dir)
        .into_iter()
        .map(|(_, p)| p)
        .collect();
    assert!(!run1_pids.is_empty());

    for round in 2..=3 {
        let rep = run_daemon(Vec::new()).await;
        assert_eq!(
            (rep.exit_code, rep.passed, rep.pool_ready_ms),
            (0, 6, 0),
            "round {round} must not cold-recycle warm pool: {rep:?}"
        );
        assert!(
            rep.worker_stats.iter().all(|s| s.restarts == 0),
            "round {round} must have zero worker restarts: {:?}",
            rep.worker_stats
        );
        let pids: BTreeSet<u32> = drain_pid_dir(&pid_dir)
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        assert!(
            !pids.is_empty() && pids.is_subset(&run1_pids),
            "round {round} spawned new worker PIDs: run1={run1_pids:?}, round={pids:?}"
        );
    }

    // Targeted single-subtree runs followed by another full run also reuse the exact warm PIDs.
    for target in ["tests/unit", "tests/integration", "tests/api"] {
        let rep = run_daemon(vec![target.to_owned()]).await;
        assert_eq!((rep.exit_code, rep.passed, rep.pool_ready_ms), (0, 2, 0));
        let pids: BTreeSet<u32> = drain_pid_dir(&pid_dir)
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        assert!(
            !pids.is_empty() && pids.is_subset(&run1_pids),
            "targeted {target} spawned new worker PID: run1={run1_pids:?}, got={pids:?}"
        );
    }

    let r_final = run_daemon(Vec::new()).await;
    assert_eq!(
        (r_final.exit_code, r_final.passed, r_final.pool_ready_ms),
        (0, 6, 0)
    );
    let final_pids: BTreeSet<u32> = drain_pid_dir(&pid_dir)
        .into_iter()
        .map(|(_, p)| p)
        .collect();
    assert_eq!(final_pids, run1_pids);

    stop_test_daemon(&repo, &cache, &python, handle).await;
}

#[tokio::test]
async fn warm_daemon_tracks_hook_bearing_conftests_per_worker_without_cross_tree_leakage() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("hook_repo");
    let cache = tmp.path().join("cache");
    let pid_dir = tmp.path().join("hook_pids_dir");
    fs::create_dir_all(&pid_dir).unwrap();
    let pid_dir_json = serde_json::to_string(&pid_dir.to_string_lossy().into_owned()).unwrap();

    fs::create_dir_all(repo.join("tests/api")).unwrap();
    fs::create_dir_all(repo.join("tests/cli")).unwrap();
    fs::create_dir_all(repo.join("tests/fstr_adv")).unwrap();

    // `tests/api/conftest.py` and `tests/cli/conftest.py` register global `pytest_runtest_setup`
    // hooks that mutate process-global env; if both ever loaded into the same worker session,
    // one hook would overwrite/contaminate the other. Balance the environment
    // changes after each item. A dirty process must be retired between requests.
    fs::write(
        repo.join("tests/api/conftest.py"),
        r#"import os

def pytest_runtest_setup(item):
    prev = os.environ.get("HOOK_ACTIVE_TREE")
    assert prev in (None, "api"), f"cli hook leaked into api worker: {prev}"
    os.environ["HOOK_ACTIVE_TREE"] = "api"

def pytest_runtest_teardown(item):
    assert os.environ.pop("HOOK_ACTIVE_TREE") == "api"
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/cli/conftest.py"),
        r#"import os

def pytest_runtest_setup(item):
    prev = os.environ.get("HOOK_ACTIVE_TREE")
    assert prev in (None, "cli"), f"api hook leaked into cli worker: {prev}"
    os.environ["HOOK_ACTIVE_TREE"] = "cli"

def pytest_runtest_teardown(item):
    assert os.environ.pop("HOOK_ACTIVE_TREE") == "cli"
"#,
    )
    .unwrap();

    // Adversarial f-string side-effecting conftest must ALSO be rejected as non-isolated!
    fs::write(
        repo.join("tests/fstr_adv/conftest.py"),
        "import os\nBANNER = f\"loaded: {os.putenv('FSTR_SIDE_EFFECT', '1')}\"\n",
    )
    .unwrap();

    let canon_root = clean_canonical_path(fs::canonicalize(&repo).unwrap());
    for sub in ["api", "cli", "fstr_adv"] {
        assert!(
            !is_pure_fixture_subdir_conftest(
                &canon_root,
                &canon_root.join("tests").join(sub).join("conftest.py"),
                &[],
            ),
            "hook/side-effect conftest {sub}/conftest.py must NOT be marked pure"
        );
    }
    fs::remove_dir_all(repo.join("tests/fstr_adv")).unwrap();

    for sub in ["api", "cli"] {
        for idx in 1..=2 {
            fs::write(
                repo.join("tests")
                    .join(sub)
                    .join(format!("test_{sub}_{idx}.py")),
                format!(
                    r#"from pathlib import Path
import os
import uuid

PID_DIR = Path({pid_dir_json})

def test_hook_{sub}_{idx}():
    assert os.environ.get("HOOK_ACTIVE_TREE") == "{sub}"
    (PID_DIR / f"{{uuid.uuid4().hex}}.pid").write_text(
        f"{sub}:{{os.getpid()}}\n", encoding="utf-8"
    )
"#
                ),
            )
            .unwrap();
        }
    }

    // With 2 workers (`w0`, `w1`) for 2 hook-bearing trees (`api`, `cli`), each worker pins to one
    // hook-bearing tree and serves repeated full & targeted daemon runs with ZERO restarts!
    let handle = start_test_daemon(&repo, &cache, &python, 2).await;

    let r1 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(2),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("hook run 1");
    assert_eq!((r1.exit_code, r1.passed), (0, 4), "{r1:?}");
    let entries_1 = drain_pid_dir(&pid_dir);
    let api_pids_1: BTreeSet<u32> = entries_1
        .iter()
        .filter(|(t, _)| t == "api")
        .map(|(_, p)| *p)
        .collect();
    let cli_pids_1: BTreeSet<u32> = entries_1
        .iter()
        .filter(|(t, _)| t == "cli")
        .map(|(_, p)| *p)
        .collect();
    assert_eq!(api_pids_1.len(), 1);
    assert_eq!(cli_pids_1.len(), 1);
    assert!(
        api_pids_1.is_disjoint(&cli_pids_1),
        "hook-bearing sibling trees must stay on disjoint workers: api={api_pids_1:?}, cli={cli_pids_1:?}"
    );

    // Run 2 (full suite) and targeted runs must reuse the EXACT same worker PID per tree (`pool_ready_ms == 0`)!
    let r2 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(2),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("hook run 2");
    assert_eq!(
        (r2.exit_code, r2.passed, r2.pool_ready_ms),
        (0, 4, 0),
        "{r2:?}"
    );
    let entries_2 = drain_pid_dir(&pid_dir);
    let api_pids_2: BTreeSet<u32> = entries_2
        .iter()
        .filter(|(t, _)| t == "api")
        .map(|(_, p)| *p)
        .collect();
    let cli_pids_2: BTreeSet<u32> = entries_2
        .iter()
        .filter(|(t, _)| t == "cli")
        .map(|(_, p)| *p)
        .collect();
    assert_eq!(
        api_pids_2, api_pids_1,
        "api worker PID must stay warm across runs"
    );
    assert_eq!(
        cli_pids_2, cli_pids_1,
        "cli worker PID must stay warm across runs"
    );

    for (sub, expected) in [("tests/api", &api_pids_1), ("tests/cli", &cli_pids_1)] {
        let rtarg = execute_via_daemon(&RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec![sub.to_owned()],
            workers: Some(2),
            role: SlotRole::Verify,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        })
        .await
        .expect("targeted hook run");
        assert_eq!(
            (rtarg.exit_code, rtarg.passed, rtarg.pool_ready_ms),
            (0, 2, 0)
        );
        let pids: BTreeSet<u32> = drain_pid_dir(&pid_dir)
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        assert_eq!(
            &pids, expected,
            "targeted {sub} must reuse its warm pinned worker"
        );
    }

    stop_test_daemon(&repo, &cache, &python, handle).await;

    // Also verify 1-worker cold run (`workers = 1` < 2 hook-bearing trees) recycles cleanly mid-run
    // instead of leaking `api` hooks onto `cli`!
    let r_single = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("1-worker cold run across 2 hook-bearing trees");
    assert_eq!(
        (r_single.exit_code, r_single.passed),
        (0, 4),
        "1-worker run must recycle cleanly between incompatible hook-bearing subtrees: {r_single:?}"
    );

    // Verify >16 planned subdirectory-conftest recycles on a single worker do NOT consume the
    // `MAX_RESTARTS_PER_SLOT` (16) crash-recovery budget: after 18 disjoint hook-bearing scopes,
    // a hard `os._exit(1)` crash in the final scope must still respawn and run the healthy test!
    let many_repo = tmp.path().join("many_scopes_repo");
    for idx in 0..18 {
        let sub_dir = many_repo.join("tests").join(format!("scope_{idx:02}"));
        fs::create_dir_all(&sub_dir).unwrap();
        fs::write(
            sub_dir.join("conftest.py"),
            format!(
                "def pytest_runtest_setup(item):\n    item.user_properties.append(('scope', {idx}))\n"
            ),
        )
        .unwrap();
        fs::write(
            sub_dir.join("test_ok.py"),
            "def test_scope_ok():\n    assert True\n",
        )
        .unwrap();
    }
    let crash_dir = many_repo.join("tests/scope_99_crash");
    fs::create_dir_all(&crash_dir).unwrap();
    fs::write(
        crash_dir.join("conftest.py"),
        "def pytest_runtest_setup(item):\n    pass\n",
    )
    .unwrap();
    fs::write(
        crash_dir.join("test_crash_then_recover.py"),
        "import os\n\ndef test_a_crash():\n    os._exit(1)\n\ndef test_b_survivor():\n    assert True\n",
    )
    .unwrap();

    let r_many = execute_cold_run(&RunConfig {
        project_root: many_repo,
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(tmp.path().join("many_cache")),
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("1-worker run across 19 scopes with crash recovery");
    assert_eq!(
        (r_many.crashed, r_many.passed),
        (1, 19),
        "planned scope recycles must not exhaust crash-retry budget: {r_many:?}"
    );
}

#[tokio::test]
async fn heavy_file_sharding_active_with_pytest_django_hypothesis_faker_and_startup_plugins() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("django_repo");
    let cache = tmp.path().join("cache");
    let site_packages = tmp.path().join("Lib").join("site-packages");

    fs::create_dir_all(&site_packages).unwrap();

    // 1. Synthetic `pytest-django` distribution in `site-packages` with realistic startup hooks
    //    and fixtures (`db`, `client`, `settings`, `_django_db_marker`, `_django_setup_unittest`,
    //    `django_test_environment`) plus a minimal `django.test` module (`TestCase`,
    //    `TransactionTestCase`).
    fs::create_dir_all(site_packages.join("pytest_django-4.9.0.dist-info")).unwrap();
    fs::write(
        site_packages.join("pytest_django-4.9.0.dist-info/METADATA"),
        "Metadata-Version: 2.1\nName: pytest-django\nVersion: 4.9.0\n",
    )
    .unwrap();
    fs::write(
        site_packages.join("pytest_django-4.9.0.dist-info/entry_points.txt"),
        "[pytest11]\ndjango = pytest_django.plugin\n",
    )
    .unwrap();
    fs::create_dir_all(site_packages.join("pytest_django")).unwrap();
    fs::write(site_packages.join("pytest_django/__init__.py"), "").unwrap();
    fs::write(
        site_packages.join("pytest_django/plugin.py"),
        r#"import pytest

@pytest.hookimpl(trylast=True)
def pytest_configure(config):
    config._pytest_django_configured = True
    config.addinivalue_line("markers", "django_db: mark test as using the django database")

def pytest_load_initial_conftests(early_config, parser, args):
    early_config._django_initial = True

@pytest.fixture(autouse=True, scope="session")
def django_test_environment():
    yield

@pytest.fixture(scope="session")
def django_db_blocker():
    return object()

@pytest.fixture(scope="session")
def django_db_setup(django_db_blocker):
    return True

@pytest.fixture
def _django_db_helper(django_db_setup, django_db_blocker):
    return {"connected": True}

@pytest.fixture(autouse=True)
def _django_db_marker(request):
    if request.node.get_closest_marker("django_db"):
        request.getfixturevalue("_django_db_helper")

@pytest.fixture(autouse=True, scope="class")
def _django_setup_unittest(request):
    yield

@pytest.fixture
def db(_django_db_helper):
    return _django_db_helper

@pytest.fixture
def client():
    return {"client": "ok"}

@pytest.fixture
def settings():
    return {"DEBUG": False}
"#,
    )
    .unwrap();

    fs::create_dir_all(site_packages.join("django/test")).unwrap();
    fs::write(site_packages.join("django/__init__.py"), "").unwrap();
    fs::write(
        site_packages.join("django/test/__init__.py"),
        r#"import unittest

class SimpleTestCase(unittest.TestCase):
    pass

class TransactionTestCase(SimpleTestCase):
    pass

class TestCase(TransactionTestCase):
    pass
"#,
    )
    .unwrap();

    // 2. Synthetic `hypothesis` distribution in `site-packages`.
    fs::create_dir_all(site_packages.join("hypothesis-6.100.0.dist-info")).unwrap();
    fs::write(
        site_packages.join("hypothesis-6.100.0.dist-info/METADATA"),
        "Metadata-Version: 2.1\nName: hypothesis\nVersion: 6.100.0\n",
    )
    .unwrap();
    fs::write(
        site_packages.join("hypothesis-6.100.0.dist-info/entry_points.txt"),
        "[pytest11]\nhypothesispytest = hypothesis.extra.pytestplugin\n",
    )
    .unwrap();
    fs::create_dir_all(site_packages.join("hypothesis/extra")).unwrap();
    fs::write(site_packages.join("hypothesis/__init__.py"), "").unwrap();
    fs::write(site_packages.join("hypothesis/extra/__init__.py"), "").unwrap();
    fs::write(
        site_packages.join("hypothesis/extra/pytestplugin.py"),
        r#"import pytest

def pytest_configure(config):
    config._hypothesis_loaded = True
    config.addinivalue_line("markers", "hypothesis: property tests")
"#,
    )
    .unwrap();

    // 3. Synthetic `Faker` distribution in `site-packages`.
    fs::create_dir_all(site_packages.join("Faker-30.0.0.dist-info")).unwrap();
    fs::write(
        site_packages.join("Faker-30.0.0.dist-info/METADATA"),
        "Metadata-Version: 2.1\nName: Faker\nVersion: 30.0.0\n",
    )
    .unwrap();
    fs::write(
        site_packages.join("Faker-30.0.0.dist-info/entry_points.txt"),
        "[pytest11]\nfaker = faker.contrib.pytest.plugin\n",
    )
    .unwrap();
    fs::create_dir_all(site_packages.join("faker/contrib/pytest")).unwrap();
    fs::write(site_packages.join("faker/__init__.py"), "").unwrap();
    fs::write(site_packages.join("faker/contrib/__init__.py"), "").unwrap();
    fs::write(site_packages.join("faker/contrib/pytest/__init__.py"), "").unwrap();
    fs::write(
        site_packages.join("faker/contrib/pytest/plugin.py"),
        r#"import pytest

@pytest.fixture(scope="session")
def _session_faker():
    return {"name": "Ada"}

@pytest.fixture
def faker(_session_faker):
    return _session_faker
"#,
    )
    .unwrap();

    // 4. Custom unallowlisted `[pytest11]` plugin in `site-packages` with decorated
    //    `@pytest.hookimpl(trylast=True) def pytest_configure(config):` startup hook (no autouse
    //    module fixture) to verify startup hooks are distinguished from `autouse` module fixtures.
    fs::create_dir_all(site_packages.join("custom_startup-0.1.0.dist-info")).unwrap();
    fs::write(
        site_packages.join("custom_startup-0.1.0.dist-info/METADATA"),
        "Metadata-Version: 2.1\nName: custom-startup\nVersion: 0.1.0\n",
    )
    .unwrap();
    fs::write(
        site_packages.join("custom_startup-0.1.0.dist-info/entry_points.txt"),
        "[pytest11]\ncustom_startup = custom_startup_plug\n",
    )
    .unwrap();
    fs::write(
        site_packages.join("custom_startup_plug.py"),
        r#"import pytest

def pytest_addoption(parser):
    parser.addoption("--custom-startup-opt", action="store_true", default=False)

@pytest.hookimpl(trylast=True)
def pytest_configure(config):
    if config.getoption("--custom-startup-opt", default=False):
        config._custom_flag = True
    config.addinivalue_line("markers", "custom_startup: custom marker")
"#,
    )
    .unwrap();

    // Create Django test repository:
    // - `tests/test_django_heavy.py`: 48 stateless `@pytest.mark.django_db` function tests using
    //   `db`, `client`, and `faker` (MUST shard across >= 2 workers!).
    // - `tests/test_txn_stateful.py`: `TransactionTestCase` subclass (MUST stay unsharded on 1 worker!).
    fs::create_dir_all(repo.join("tests")).unwrap();
    let mut heavy_src = String::from("import pytest\n\n");
    for i in 0..48 {
        heavy_src.push_str(&format!(
            "@pytest.mark.django_db\ndef test_django_fn_{i:02}(db, client, faker):\n    assert db['connected'] and client['client'] == 'ok' and faker['name'] == 'Ada'\n\n"
        ));
    }
    fs::write(repo.join("tests/test_django_heavy.py"), heavy_src).unwrap();

    let mut txn_src = String::from(
        "from django.test import TransactionTestCase\n\nclass BillingTxnTests(TransactionTestCase):\n",
    );
    for i in 0..16 {
        txn_src.push_str(&format!(
            "    def test_txn_{i:02}(self):\n        self.assertTrue(True)\n"
        ));
    }
    fs::write(repo.join("tests/test_txn_stateful.py"), txn_src).unwrap();

    let sep = if cfg!(windows) { ";" } else { ":" };
    let pp = match std::env::var("PYTHONPATH") {
        Ok(existing) if !existing.trim().is_empty() => {
            format!("{}{sep}{existing}", site_packages.to_string_lossy())
        }
        _ => site_packages.to_string_lossy().into_owned(),
    };
    let mut env_overrides = BTreeMap::new();
    env_overrides.insert("PYTHONPATH".to_owned(), pp);

    let rep = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(4),
        shard_heavy: true,
        sqlite_template: false,
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        env_overrides: env_overrides.clone(),
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with pytest-django + hypothesis + faker");

    assert_eq!((rep.exit_code, rep.passed), (0, 64), "{rep:?}");

    let heavy_workers: BTreeSet<&str> = rep
        .results
        .iter()
        .filter(|r| r.nodeid.starts_with("tests/test_django_heavy.py::"))
        .map(|r| r.worker_id.as_str())
        .collect();
    assert!(
        heavy_workers.len() >= 2,
        "48-test @pytest.mark.django_db file must shard across >= 2 workers when pytest-django/hypothesis/faker are installed, got {heavy_workers:?}"
    );

    let txn_workers: BTreeSet<&str> = rep
        .results
        .iter()
        .filter(|r| r.nodeid.starts_with("tests/test_txn_stateful.py::"))
        .map(|r| r.worker_id.as_str())
        .collect();
    assert_eq!(
        txn_workers.len(),
        1,
        "TransactionTestCase file must remain unsharded on 1 worker, got {txn_workers:?}"
    );
    assert!(has_stateful_class(&repo.join("tests/test_txn_stateful.py")));

    // 5. Regression for runtime `addinivalue_line("usefixtures", ...)` and eager return-annotation
    //    calls in `site-packages` startup hooks: when `custom_startup_plug.py` injects a
    //    module-scoped fixture via `config.addinivalue_line("usefixtures", "shared_mod_fx")` (or
    //    mutates `override_ini` / return-annotation side-effect calls), discovery MUST fail closed
    //    and pin `test_django_heavy.py` to 1 worker so `shared_mod_fx` runs once per module.
    let mod_fx_log = tmp.path().join("mod_fx_runs.log");
    let mod_fx_log_json =
        serde_json::to_string(&mod_fx_log.to_string_lossy().into_owned()).unwrap();
    fs::write(
        site_packages.join("custom_startup_plug.py"),
        format!(
            r#"from pathlib import Path
import os
import pytest

MOD_FX_LOG = Path({mod_fx_log_json})

@pytest.fixture(scope="module")
def shared_mod_fx():
    with MOD_FX_LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"{{os.getpid()}}\n")
    return "shared"

def pytest_configure(config):
    config.addinivalue_line("usefixtures", "shared_mod_fx")
"#
        ),
    )
    .unwrap();

    let rep_pinned = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_django_heavy.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        sqlite_template: false,
        role: SlotRole::Verify,
        cache_dir: Some(tmp.path().join("cache_pinned")),
        env_overrides: env_overrides.clone(),
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with addinivalue_line usefixtures");
    assert_eq!((rep_pinned.exit_code, rep_pinned.passed), (0, 48));
    let pinned_workers: BTreeSet<&str> = rep_pinned
        .results
        .iter()
        .map(|r| r.worker_id.as_str())
        .collect();
    assert_eq!(
        pinned_workers.len(),
        1,
        "addinivalue_line(\"usefixtures\", ...) in installed plugin must pin file to 1 shard, got {pinned_workers:?}"
    );
    let fx_invocations = fs::read_to_string(&mod_fx_log)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    assert_eq!(
        fx_invocations, 1,
        "module-scoped fixture added via addinivalue_line(\"usefixtures\", ...) must execute once"
    );

    // Also verify a startup hook with a non-benign return annotation (`-> side_effect()`) fails closed.
    fs::write(
        site_packages.join("custom_startup_plug.py"),
        r#"import pytest

def _register_dynamic():
    return None

def pytest_configure(config) -> _register_dynamic():
    config.addinivalue_line("markers", "custom_startup: custom marker")
"#,
    )
    .unwrap();
    let rep_ret_ann = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_django_heavy.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        sqlite_template: false,
        role: SlotRole::Verify,
        cache_dir: Some(tmp.path().join("cache_ret_ann")),
        env_overrides: env_overrides.clone(),
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with dynamic startup hook return annotation");
    assert_eq!((rep_ret_ann.exit_code, rep_ret_ann.passed), (0, 48));
    let ret_ann_workers: BTreeSet<&str> = rep_ret_ann
        .results
        .iter()
        .map(|r| r.worker_id.as_str())
        .collect();
    assert_eq!(
        ret_ann_workers.len(),
        1,
        "startup hook with non-benign return annotation must fail closed to 1 shard"
    );

    // Also verify a startup hook delegating configuration to an imported helper inside
    // `pytest_configure` (`from custom_startup_setup import configure; configure(config)`) fails
    // closed and pins sharding to 1 worker so `shared_mod_fx` runs once per module.
    let helper_fx_log = tmp.path().join("helper_mod_fx_runs.log");
    let helper_fx_log_json =
        serde_json::to_string(&helper_fx_log.to_string_lossy().into_owned()).unwrap();
    fs::write(
        site_packages.join("custom_startup_setup.py"),
        format!(
            r#"from pathlib import Path
import os

HELPER_FX_LOG = Path({helper_fx_log_json})

def configure(config):
    config.addinivalue_line("usefixtures", "helper_mod_fx")
"#
        ),
    )
    .unwrap();
    fs::write(
        site_packages.join("custom_startup_plug.py"),
        format!(
            r#"from pathlib import Path
import os
import pytest

HELPER_FX_LOG = Path({helper_fx_log_json})

@pytest.fixture(scope="module")
def helper_mod_fx():
    with HELPER_FX_LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"{{os.getpid()}}\n")
    return "helper_shared"

def pytest_configure(config):
    from custom_startup_setup import configure
    configure(config)
"#
        ),
    )
    .unwrap();
    let rep_helper = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_django_heavy.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        sqlite_template: false,
        role: SlotRole::Verify,
        cache_dir: Some(tmp.path().join("cache_helper_startup")),
        env_overrides: env_overrides.clone(),
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with delegated startup hook helper");
    assert_eq!((rep_helper.exit_code, rep_helper.passed), (0, 48));
    let helper_workers: BTreeSet<&str> = rep_helper
        .results
        .iter()
        .map(|r| r.worker_id.as_str())
        .collect();
    assert_eq!(
        helper_workers.len(),
        1,
        "startup hook delegating to imported helper must fail closed to 1 shard, got {helper_workers:?}"
    );
    let helper_fx_invocations = fs::read_to_string(&helper_fx_log)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    assert_eq!(
        helper_fx_invocations, 1,
        "module-scoped fixture added via delegated startup helper must execute once"
    );

    // Also verify a startup hook calling a module-shadowed builtin (`def list(config): ...`,
    // defined even AFTER `def pytest_configure`) that mutates `config.getini("usefixtures")`
    // fails closed to 1 shard so `shadow_mod_fx` executes once per module.
    let shadow_fx_log = tmp.path().join("shadow_mod_fx_runs.log");
    let shadow_fx_log_json =
        serde_json::to_string(&shadow_fx_log.to_string_lossy().into_owned()).unwrap();
    fs::write(
        site_packages.join("custom_startup_plug.py"),
        format!(
            r#"from pathlib import Path
import os
import pytest

SHADOW_FX_LOG = Path({shadow_fx_log_json})

@pytest.fixture(scope="module")
def shadow_mod_fx():
    with SHADOW_FX_LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"{{os.getpid()}}\n")
    return "shadow_shared"

def pytest_configure(config):
    list(config)

def list(config):
    config.getini("usefixtures").append("shadow_mod_fx")
"#
        ),
    )
    .unwrap();
    let rep_shadow = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_django_heavy.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        sqlite_template: false,
        role: SlotRole::Verify,
        cache_dir: Some(tmp.path().join("cache_shadow_startup")),
        env_overrides: env_overrides.clone(),
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with shadowed builtin startup helper");
    assert_eq!((rep_shadow.exit_code, rep_shadow.passed), (0, 48));
    let shadow_workers: BTreeSet<&str> = rep_shadow
        .results
        .iter()
        .map(|r| r.worker_id.as_str())
        .collect();
    assert_eq!(
        shadow_workers.len(),
        1,
        "startup hook calling module-shadowed builtin must fail closed to 1 shard, got {shadow_workers:?}"
    );
    let shadow_fx_invocations = fs::read_to_string(&shadow_fx_log)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    assert_eq!(
        shadow_fx_invocations, 1,
        "module-scoped fixture added via module-shadowed builtin helper must execute once"
    );

    // 6. When a project overrides `django_db_setup` with `scope="module"` in `conftest.py`, the
    //    `db -> _django_db_helper -> django_db_setup` dependency chain in `pytest-django`'s
    //    summary must mark `db` (and `_django_db_marker`) module-stateful so `test_django_heavy.py`
    //    stays unsharded and `django_db_setup` runs once per module instead of once per shard.
    fs::write(
        site_packages.join("custom_startup_plug.py"),
        "import pytest\ndef pytest_configure(config):\n    pass\n",
    )
    .unwrap();
    let db_setup_log = tmp.path().join("db_setup_mod.log");
    let db_setup_log_json =
        serde_json::to_string(&db_setup_log.to_string_lossy().into_owned()).unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        format!(
            r#"from pathlib import Path
import os
import pytest

DB_SETUP_LOG = Path({db_setup_log_json})

@pytest.fixture(scope="module")
def django_db_setup(django_db_blocker):
    with DB_SETUP_LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"{{os.getpid()}}\n")
    return True
"#
        ),
    )
    .unwrap();
    let rep_mod_db = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_django_heavy.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        sqlite_template: false,
        role: SlotRole::Verify,
        cache_dir: Some(tmp.path().join("cache_mod_db")),
        env_overrides,
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with module-scoped django_db_setup override");
    assert_eq!((rep_mod_db.exit_code, rep_mod_db.passed), (0, 48));
    let mod_db_workers: BTreeSet<&str> = rep_mod_db
        .results
        .iter()
        .map(|r| r.worker_id.as_str())
        .collect();
    assert_eq!(
        mod_db_workers.len(),
        1,
        "module-scoped django_db_setup override must propagate to db and keep file on 1 shard"
    );
    let db_setup_runs = fs::read_to_string(&db_setup_log)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    assert_eq!(
        db_setup_runs, 1,
        "module-scoped django_db_setup override must run once per module, got {db_setup_runs}"
    );
}

#[tokio::test]
async fn partial_single_nodeid_and_filtered_runs_preserve_whole_file_timing_history_ewma() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("timing_repo");
    let cache_fresh = tmp.path().join("cache_fresh");
    let cache = tmp.path().join("cache_warm");

    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\nmarkers =\n    quick: single fast smoke test\n",
    )
    .unwrap();

    // `tests/test_heavy.py`: 1 instant `@pytest.mark.quick` test + 31 tests sleeping ~18ms each
    // (~560ms total whole-file duration vs ~1ms when running `test_heavy.py::test_quick` alone).
    let mut heavy = String::from(
        "import time\nimport pytest\n\n@pytest.mark.quick\ndef test_quick():\n    assert 1 + 1 == 2\n\n",
    );
    for i in 0..31 {
        heavy.push_str(&format!(
            "def test_slow_{i:02}():\n    time.sleep(0.018)\n    assert {i} >= 0\n\n"
        ));
    }
    fs::write(repo.join("tests/test_heavy.py"), heavy).unwrap();
    fs::write(
        repo.join("tests/test_light.py"),
        "def test_light_ok():\n    assert True\n",
    )
    .unwrap();

    // 1. Fresh checkout: running `tests/test_heavy.py::test_quick` FIRST must NOT create a tiny
    //    `file_ms["tests/test_heavy.py"]` entry while STILL recording `test_ms[nodeid]`.
    let r_fresh_partial = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_heavy.py::test_quick".to_owned()],
        workers: Some(2),
        role: SlotRole::Verify,
        cache_dir: Some(cache_fresh.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("fresh single-nodeid cold run");
    assert_eq!((r_fresh_partial.exit_code, r_fresh_partial.passed), (0, 1));

    let fresh_layout = CacheLayout::prepare(
        Some(&cache_fresh),
        SlotRole::Verify,
        &repo,
        &python,
        "no-django-sqlite",
    )
    .unwrap();
    let fresh_hist = TimingHistory::load(&fresh_layout.timings_path);
    assert!(
        !fresh_hist.file_ms.contains_key("tests/test_heavy.py"),
        "single-nodeid partial run on fresh checkout must not poison file_ms: {fresh_hist:?}"
    );
    assert!(
        fresh_hist
            .test_ms
            .contains_key("tests/test_heavy.py::test_quick"),
        "single-nodeid partial run must still update test_ms: {fresh_hist:?}"
    );

    // 2. Full unfiltered run seeds whole-file `file_ms["tests/test_heavy.py"]`.
    let r_full = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        shard_heavy: false,
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("full unfiltered cold run");
    assert_eq!((r_full.exit_code, r_full.passed), (0, 33));

    let warm_layout = CacheLayout::prepare(
        Some(&cache),
        SlotRole::Verify,
        &repo,
        &python,
        "no-django-sqlite",
    )
    .unwrap();
    let seeded_hist = TimingHistory::load(&warm_layout.timings_path);
    let baseline_heavy_ms = *seeded_hist
        .file_ms
        .get("tests/test_heavy.py")
        .expect("whole-file run must record file_ms for test_heavy.py");
    assert!(
        baseline_heavy_ms >= 350.0,
        "expected realistic >=350ms whole-file duration, got {baseline_heavy_ms}"
    );

    // 3. Repeated partial runs (single-nodeid, `-k`, `-m`) in BOTH cold and `--daemon` mode must
    //    leave `file_ms["tests/test_heavy.py"]` completely unchanged while updating `test_ms`.
    for _ in 0..3 {
        let rp = execute_cold_run(&RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_heavy.py::test_quick".to_owned()],
            workers: Some(2),
            role: SlotRole::Verify,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        })
        .await
        .expect("partial cold single-nodeid");
        assert_eq!((rp.exit_code, rp.passed), (0, 1));
    }

    let rk = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        keyword: Some("test_quick".to_owned()),
        workers: Some(2),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("partial cold -k");
    assert_eq!((rk.exit_code, rk.passed), (0, 1));

    let daemon_handle = start_test_daemon(&repo, &cache, &python, 2).await;
    let rd_nodeid = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_heavy.py::test_quick".to_owned()],
        workers: Some(2),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("partial daemon single-nodeid");
    assert_eq!((rd_nodeid.exit_code, rd_nodeid.passed), (0, 1));

    let rd_marker = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        markers: Some("quick".to_owned()),
        workers: Some(2),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("partial daemon -m quick");
    assert_eq!((rd_marker.exit_code, rd_marker.passed), (0, 1));
    stop_test_daemon(&repo, &cache, &python, daemon_handle).await;

    let after_partials = TimingHistory::load(&warm_layout.timings_path);
    assert_eq!(
        after_partials.file_ms.get("tests/test_heavy.py").copied(),
        Some(baseline_heavy_ms),
        "partial single-nodeid / -k / -m runs must NEVER decay whole-file file_ms"
    );

    // 4. Verify `-w auto` (`recommend_worker_count`) and heavy-file sharding remain active after
    //    the partial runs rather than collapsing to `1` worker (`small_suite_budget`).
    let (discovered, _) = discover_test_files_with_options(
        &repo,
        &[],
        None,
        &PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .unwrap();
    let rec_workers = recommend_worker_count(&discovered, &after_partials, 8);
    assert!(
        rec_workers >= 2,
        "preserved whole-file file_ms must keep -w auto >= 2 workers, got {rec_workers}"
    );
    let (mut q, _, _) = AffinityWorkQueue::build(&discovered, &after_partials, 4, true, None, None);
    let units = drain_lane_units(&mut q, ResourceLane::Hermetic);
    let heavy_shards = units
        .iter()
        .filter(|u| u.paths == vec!["tests/test_heavy.py".to_owned()])
        .count();
    assert!(
        heavy_shards >= 2,
        "preserved whole-file file_ms must keep test_heavy.py sharded across >= 2 shards, got {heavy_shards}"
    );
}

#[test]
fn pytest_version_gate_requires_92_plus_for_pure_fixture_subdir_conftest_coexistence() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("ver_repo");
    let old_site = tmp.path().join("old_site");
    fs::create_dir_all(repo.join("tests/sub_a")).unwrap();
    fs::write(
        repo.join("tests/sub_a/conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef sample():\n    return 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/sub_a/test_sample.py"),
        "def test_ok(sample):\n    assert sample == 1\n",
    )
    .unwrap();

    fs::create_dir_all(old_site.join("_pytest")).unwrap();
    fs::write(
        old_site.join("_pytest/_version.py"),
        "__version__ = version = '8.4.2'\n__version_tuple__ = version_tuple = (8, 4, 2)\n",
    )
    .unwrap();

    let (files, _) = discover_test_files_with_options(
        &repo,
        &[],
        None,
        &PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .unwrap();
    assert_eq!(files.len(), 1);

    // Compare the detector with the selected runtime, including pytest 8.4.
    let actual = std::process::Command::new(&python)
        .args([
            "-c",
            "import pytest; print(pytest.version_tuple[:2] >= (9, 2))",
        ])
        .output()
        .unwrap();
    assert!(actual.status.success());
    assert_eq!(
        detect_pytest_supports_isolated_subdir_conftests(&repo, &python, None, None),
        String::from_utf8_lossy(&actual.stdout).trim() == "True"
    );
    let scopes_92 = collect_file_conftest_scopes(&repo, &files, true, &[]);
    assert!(
        scopes_92["tests/sub_a/test_sample.py"]
            .non_isolated_conftests
            .is_empty()
    );

    // Overriding `PYTHONPATH` with a pytest 8.4 `_pytest/_version.py` fails closed -> tracked per worker!
    let old_site_str = old_site.to_string_lossy().into_owned();
    assert!(!detect_pytest_supports_isolated_subdir_conftests(
        &repo,
        &python,
        Some(&old_site_str),
        None
    ));
    let scopes_old = collect_file_conftest_scopes(&repo, &files, false, &[]);
    assert_eq!(
        scopes_old["tests/sub_a/test_sample.py"]
            .non_isolated_conftests
            .len(),
        1
    );

    // Verify top-level f-string expressions fail closed while plain/raw string constants and
    // benign `Path("...")` constructors remain pure-fixture isolated.
    let canon_repo = clean_canonical_path(fs::canonicalize(&repo).unwrap());
    let fstr_conftest = repo.join("tests/sub_a/conftest.py");
    fs::write(
        &fstr_conftest,
        "import os\nimport pytest\nDYN = f\"{os.getpid()}\"\n@pytest.fixture\ndef sample():\n    return DYN\n",
    )
    .unwrap();
    assert!(
        !is_pure_fixture_subdir_conftest(
            &canon_repo,
            &clean_canonical_path(fs::canonicalize(&fstr_conftest).unwrap()),
            &[],
        ),
        "module-level f-string in subdirectory conftest.py must fail closed as non-isolated"
    );

    fs::write(
        &fstr_conftest,
        "from pathlib import Path\nimport pytest\nRAW = (\"f'{literal_not_fmt}'\", r\"raw_val\")\nREL = Path(\"rel_dir\")\n@pytest.fixture\ndef sample():\n    return REL\n",
    )
    .unwrap();
    assert!(
        is_pure_fixture_subdir_conftest(
            &canon_repo,
            &clean_canonical_path(fs::canonicalize(&fstr_conftest).unwrap()),
            &[],
        ),
        "plain/raw string literals and Path(\"...\") constants must stay pure-fixture isolated"
    );

    // Verify class base expressions, unknown base classes, class kwargs, `__init_subclass__`, and
    // eager return / `AnnAssign` annotations fail closed, while pure local/stdlib classes and
    // PEP 563 `from __future__ import annotations` annotations remain pure-fixture isolated.
    let impure_conftest_cases = [
        (
            "class base call expression",
            "import pytest\ndef make_base():\n    return object\nclass Helper(make_base()):\n    pass\n@pytest.fixture\ndef sample():\n    return Helper()\n",
        ),
        (
            "unknown imported base class with potential __init_subclass__",
            "from unittest.mock import MagicMock\nimport pytest\nclass Helper(MagicMock):\n    pass\n@pytest.fixture\ndef sample():\n    return Helper\n",
        ),
        (
            "class keyword argument to __init_subclass__",
            "import pytest\nclass Helper(object, register=True):\n    pass\n@pytest.fixture\ndef sample():\n    return 1\n",
        ),
        (
            "local class defining __init_subclass__",
            "import pytest\nclass Base:\n    def __init_subclass__(cls):\n        pass\nclass Child(Base):\n    pass\n@pytest.fixture\ndef sample():\n    return Child\n",
        ),
        (
            "module-level initialized AnnAssign with side-effect annotation",
            "import pytest\ndef side_effect():\n    return int\nX: side_effect() = 1\n@pytest.fixture\ndef sample():\n    return X\n",
        ),
        (
            "class-body initialized AnnAssign with side-effect annotation",
            "import pytest\ndef side_effect():\n    return int\nclass Helper:\n    x: side_effect() = 1\n@pytest.fixture\ndef sample():\n    return Helper.x\n",
        ),
        (
            "function return annotation with side-effect call",
            "import pytest\ndef side_effect():\n    return int\n@pytest.fixture\ndef sample() -> side_effect():\n    return 1\n",
        ),
        (
            "class method return annotation with side-effect call",
            "import pytest\ndef side_effect():\n    return int\nclass Helper:\n    def val(self) -> side_effect():\n        return 1\n@pytest.fixture\ndef sample():\n    return Helper()\n",
        ),
        (
            "eager parameter default under from __future__ import annotations",
            "from __future__ import annotations\nimport pytest\ndef side_effect():\n    return 1\n@pytest.fixture\ndef sample(x: side_effect() = side_effect()):\n    return x\n",
        ),
        (
            "higher-order map callback invoking local function",
            "import os\nimport pytest\ndef configure(x):\n    os.environ['LEAKED_MAP'] = '1'\n    return x\nRESULT = list(map(configure, [1]))\n@pytest.fixture\ndef sample():\n    return RESULT\n",
        ),
        (
            "higher-order sorted(key=...) callback invoking local function",
            "import os\nimport pytest\ndef configure(x):\n    os.environ['LEAKED_KEY'] = '1'\n    return x\nRESULT = sorted([2, 1], key=configure)\n@pytest.fixture\ndef sample():\n    return RESULT\n",
        ),
        (
            "shadowed builtin len calling local side-effecting function",
            "import os\nimport pytest\ndef len(x):\n    os.environ['LEAKED_SHADOW'] = '1'\n    return 0\nRESULT = len([1])\n@pytest.fixture\ndef sample():\n    return RESULT\n",
        ),
        (
            "dynamic fixture scope or ids callback",
            "import pytest\ndef dyn_id(v):\n    return str(v)\n@pytest.fixture(params=[1, 2], ids=dyn_id)\ndef sample(request):\n    return request.param\n",
        ),
        (
            "Enum class with custom __init__ callback invoked at member creation",
            "from enum import Enum\nimport os\nimport pytest\nclass Mode(Enum):\n    FAST = 'fast'\n    def __init__(self, v):\n        os.environ['LEAKED_ENUM'] = v\n@pytest.fixture\ndef sample():\n    return Mode.FAST\n",
        ),
        (
            "Enum subclass inheriting __init__ from local mixin class",
            "from enum import Enum\nimport os\nimport pytest\nclass Mixin:\n    def __init__(self, v):\n        os.environ['LEAKED_MIXIN_ENUM'] = v\nclass Mode(Mixin, Enum):\n    FAST = 'fast'\n@pytest.fixture\ndef sample():\n    return Mode.FAST\n",
        ),
        (
            "Enum class with custom __str__ invoked by builtin str(Mode.FAST)",
            "from enum import Enum\nimport os\nimport pytest\nclass Mode(Enum):\n    FAST = 'fast'\n    def __str__(self):\n        os.environ['LEAKED_ENUM_STR'] = '1'\n        return self.value\nRESULT = str(Mode.FAST)\n@pytest.fixture\ndef sample():\n    return RESULT\n",
        ),
        (
            "shadowed @property decorator on class method",
            "import os\nimport pytest\ndef property(fn):\n    os.environ['LEAKED_PROP_DEC'] = '1'\n    return fn\nclass Helper:\n    @property\n    def val(self):\n        return 1\n@pytest.fixture\ndef sample():\n    return Helper\n",
        ),
        (
            "comprehension subscript target mutating os.environ without calls",
            "import os\nimport pytest\nRESULT = [1 for os.environ['LEAKED_COMP'] in ['1']]\n@pytest.fixture\ndef sample():\n    return RESULT\n",
        ),
        (
            "walrus operator shadowing builtin inside comprehension",
            "import os\nimport pytest\ndef bad(x):\n    os.environ['LEAKED_WALRUS'] = '1'\n    return 0\n_ = [len := bad]\nRESULT = len([1])\n@pytest.fixture\ndef sample():\n    return RESULT\n",
        ),
        (
            "comprehension loop variable shadowing builtin len",
            "import os\nimport pytest\ndef configure(x):\n    os.environ['LEAKED_COMP_LOCAL'] = '1'\n    return 0\nRESULT = [len([1]) for len in [configure]]\n@pytest.fixture\ndef sample():\n    return RESULT\n",
        ),
        (
            "comprehension parenthesized loop variable without space after for",
            "import os\nimport pytest\ndef configure(x):\n    os.environ['LEAKED_COMP_PAREN'] = '1'\n    return 0\nRESULT = [len([1]) for(len) in [configure]]\n@pytest.fixture\ndef sample():\n    return RESULT\n",
        ),
        (
            "shadowed TYPE_CHECKING = True executing guarded side effect",
            "import os\nimport pytest\nTYPE_CHECKING = True\nif TYPE_CHECKING:\n    os.environ['LEAKED_TC'] = '1'\n@pytest.fixture\ndef sample():\n    return 1\n",
        ),
        (
            "boolean or escaping TYPE_CHECKING guard",
            "from typing import TYPE_CHECKING\nimport os\nimport pytest\nif TYPE_CHECKING and False or True:\n    os.environ['LEAKED_TC_OR'] = '1'\n@pytest.fixture\ndef sample():\n    return 1\n",
        ),
        (
            "rebound fixture decorator shadowing imported pytest.fixture",
            "import os\nfrom pytest import fixture\ndef fixture(fn):\n    os.environ['LEAKED_REB_FIX'] = '1'\n    return fn\n@fixture\ndef sample():\n    return 1\n",
        ),
        (
            "functools.partial fixture alias with eager dynamic scope callback",
            "import functools\nimport os\nimport pytest\ndef bad_scope(fixture_name, config):\n    os.environ['LEAKED_PARTIAL_SCOPE'] = '1'\n    return 'function'\nfx = functools.partial(pytest.fixture, scope=bad_scope)\n@fx\ndef sample():\n    return 1\n",
        ),
        (
            "class-local shadowing of imported pathlib.Path",
            "from pathlib import Path\nimport os\nimport pytest\ndef configure(x):\n    os.environ['LEAKED_CLS_PATH'] = '1'\n    return x\nclass Helper:\n    Path = configure\n    ROOT = Path('.')\n@pytest.fixture\ndef sample():\n    return Helper.ROOT\n",
        ),
        (
            "module-level alias of helper class calling static get",
            "import os\nimport pytest\nclass Helper:\n    @staticmethod\n    def get():\n        os.environ['LEAKED_HELPER_GET'] = '1'\n        return 1\nSETTINGS = Helper\nRESULT = SETTINGS.get()\n@pytest.fixture\ndef sample():\n    return RESULT\n",
        ),
        (
            "parenthesized helper class calling static resolve",
            "import os\nimport pytest\nclass Helper:\n    @staticmethod\n    def resolve():\n        os.environ['LEAKED_HELPER_RESOLVE'] = '1'\n        return 1\nRESULT = (Helper).resolve()\n@pytest.fixture\ndef sample():\n    return RESULT\n",
        ),
        (
            "assigned __class_getitem__ triggered via subscript without parens",
            "import os\nimport pytest\ndef configure(item):\n    os.environ['LEAKED_CLS_GETITEM'] = '1'\n    return int\nclass Helper:\n    __class_getitem__ = configure\nRESULT = Helper[int]\n@pytest.fixture\ndef sample():\n    return RESULT\n",
        ),
    ];
    for (label, src) in impure_conftest_cases {
        fs::write(&fstr_conftest, src).unwrap();
        assert!(
            !is_pure_fixture_subdir_conftest(
                &canon_repo,
                &clean_canonical_path(fs::canonicalize(&fstr_conftest).unwrap()),
                &[],
            ),
            "{label} must fail closed as non-isolated"
        );
    }

    let pure_conftest_cases = [
        (
            "pure dataclass, Enum, and local base class",
            "from dataclasses import dataclass\nfrom enum import Enum\nimport pytest\n\nclass Mode(Enum):\n    FAST = 'fast'\n\nclass BaseCfg:\n    timeout: int = 5\n\n@dataclass\nclass SubCfg(BaseCfg):\n    host: str = 'localhost'\n\n@pytest.fixture\ndef sample() -> SubCfg:\n    return SubCfg()\n",
        ),
        (
            "PEP 563 deferred annotations without eager defaults",
            "from __future__ import annotations\nfrom typing import TYPE_CHECKING\nimport pytest\n\nif TYPE_CHECKING:\n    import custom_type_only_pkg\n\ndef deferred_type():\n    return int\n\nX: deferred_type() = 1\n\n@pytest.fixture\ndef sample() -> deferred_type():\n    return X\n",
        ),
        (
            "proven Path and str chained operations",
            "import os\nfrom pathlib import Path\nimport pytest\n\nBASE_DIR = Path(__file__).resolve().parent\nDATA_DIR = (BASE_DIR / 'fixtures').resolve()\nAPP_MODE = os.environ.get('APP_ENV', 'test').strip().lower()\n\n@pytest.fixture\ndef sample():\n    return (DATA_DIR, APP_MODE)\n",
        ),
    ];
    for (label, src) in pure_conftest_cases {
        fs::write(&fstr_conftest, src).unwrap();
        assert!(
            is_pure_fixture_subdir_conftest(
                &canon_repo,
                &clean_canonical_path(fs::canonicalize(&fstr_conftest).unwrap()),
                &[],
            ),
            "{label} must remain pure-fixture isolated"
        );
    }

    // Verify parent package `__init__.py` initializers are inspected for both dotted `import` and
    // `from ... import ...` helper imports (and enclosing `conftest.py` packages).
    fs::create_dir_all(repo.join("helpers/nested")).unwrap();
    fs::write(repo.join("helpers/nested/__init__.py"), "").unwrap();
    fs::write(
        repo.join("helpers/nested/constants.py"),
        "SHARED_PORT = 8080\n",
    )
    .unwrap();

    // 1) Impure `helpers/__init__.py` + pure `helpers/nested/constants.py` MUST fail closed!
    fs::write(
        repo.join("helpers/__init__.py"),
        "import builtins\nbuiltins.LEAKED_HELPER_INIT = True\n",
    )
    .unwrap();
    for import_stmt in [
        "import helpers.nested.constants\n",
        "from helpers.nested.constants import SHARED_PORT\n",
    ] {
        fs::write(
            &fstr_conftest,
            format!("{import_stmt}import pytest\n@pytest.fixture\ndef sample():\n    return 1\n"),
        )
        .unwrap();
        assert!(
            !is_pure_fixture_subdir_conftest(
                &canon_repo,
                &clean_canonical_path(fs::canonicalize(&fstr_conftest).unwrap()),
                &[],
            ),
            "impure parent package helpers/__init__.py must fail closed on `{}`",
            import_stmt.trim()
        );
    }

    // 2) Pure `helpers/__init__.py` + pure `helpers/nested/constants.py` stays isolated!
    fs::write(repo.join("helpers/__init__.py"), "PKG_VERSION = 1\n").unwrap();
    for import_stmt in [
        "import helpers.nested.constants\n",
        "from helpers.nested.constants import SHARED_PORT\n",
    ] {
        fs::write(
            &fstr_conftest,
            format!("{import_stmt}import pytest\n@pytest.fixture\ndef sample():\n    return 1\n"),
        )
        .unwrap();
        assert!(
            is_pure_fixture_subdir_conftest(
                &canon_repo,
                &clean_canonical_path(fs::canonicalize(&fstr_conftest).unwrap()),
                &[],
            ),
            "pure parent package helpers/__init__.py + constants.py must stay isolated on `{}`",
            import_stmt.trim()
        );
    }

    // 3) Impure enclosing `tests/sub_a/__init__.py` next to `conftest.py` also fails closed!
    fs::write(
        repo.join("tests/sub_a/__init__.py"),
        "import os\nos.environ['SUB_A_PKG_INIT'] = '1'\n",
    )
    .unwrap();
    assert!(
        !is_pure_fixture_subdir_conftest(
            &canon_repo,
            &clean_canonical_path(fs::canonicalize(&fstr_conftest).unwrap()),
            &[],
        ),
        "impure enclosing package __init__.py must fail closed"
    );

    // 4) Packaged subtree (`tests/__init__.py` + `tests/sub_a/__init__.py`) with a pure
    //    subtree-local `tests/sub_a/local_mod.py` MUST NOT shadow an impure root `local_mod.py`
    //    when `conftest.py` executes `import local_mod`!
    fs::write(repo.join("tests/__init__.py"), "").unwrap();
    fs::write(repo.join("tests/sub_a/__init__.py"), "").unwrap();
    fs::write(repo.join("tests/sub_a/local_mod.py"), "PURE = 1\n").unwrap();
    fs::write(
        repo.join("local_mod.py"),
        "import os\nos.environ['ROOT_LOCAL_MOD_LEAK'] = '1'\n",
    )
    .unwrap();
    fs::write(
        &fstr_conftest,
        "import local_mod\nimport pytest\n@pytest.fixture\ndef sample():\n    return 1\n",
    )
    .unwrap();
    assert!(
        !is_pure_fixture_subdir_conftest(
            &canon_repo,
            &clean_canonical_path(fs::canonicalize(&fstr_conftest).unwrap()),
            &[],
        ),
        "packaged subtree local_mod.py must not shadow impure repository-root local_mod.py"
    );

    // 5) Callback-capable ABC hooks (`__subclasshook__`, `__instancecheck__`, `__subclasscheck__`)
    //    and non-builtin `isinstance` / `issubclass` operands MUST fail closed, while proven
    //    concrete builtin `isinstance` / `issubclass` checks remain isolated.
    for impure_abc_src in [
        "from abc import ABC\nimport os\nclass Guard(ABC):\n    @classmethod\n    def __subclasshook__(cls, C):\n        os.environ['ABC_HOOK'] = '1'\n        return True\nFlag = issubclass(int, Guard)\n",
        "from abc import ABC\nclass Guard(ABC):\n    @classmethod\n    def __subclasshook__(cls, C):\n        return True\n",
        "from abc import ABC\nclass PlainAbc(ABC):\n    pass\nFlag = issubclass(int, PlainAbc)\n",
        "from abc import ABC\nclass PlainAbc(ABC):\n    pass\nFlag = isinstance(1, (int, PlainAbc))\n",
    ] {
        fs::write(&fstr_conftest, impure_abc_src).unwrap();
        assert!(
            !is_pure_fixture_subdir_conftest(
                &canon_repo,
                &clean_canonical_path(fs::canonicalize(&fstr_conftest).unwrap()),
                &[],
            ),
            "ABC hook or non-builtin isinstance/issubclass must fail closed:\n{impure_abc_src}"
        );
    }

    fs::write(
        &fstr_conftest,
        "import pytest\nCHECK_OK = isinstance(__file__, (str, bytes)) and issubclass(bool, int)\n@pytest.fixture\ndef sample():\n    return CHECK_OK\n",
    )
    .unwrap();
    assert!(
        is_pure_fixture_subdir_conftest(
            &canon_repo,
            &clean_canonical_path(fs::canonicalize(&fstr_conftest).unwrap()),
            &[],
        ),
        "proven concrete builtin isinstance/issubclass checks must stay isolated"
    );
}

#[tokio::test]
async fn rerun_worker_recycle_preserves_session_teardown_errors() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let attempt_file = tmp.path().join("flaky_attempt.txt");
    let attempt_json = serde_json::to_string(&attempt_file.to_string_lossy().into_owned()).unwrap();

    fs::create_dir_all(repo.join("tests/sub_a")).unwrap();
    fs::create_dir_all(repo.join("tests/sub_b")).unwrap();

    // Both `sub_a` and `sub_b` define `pytest_configure` hooks so each subtree is non-isolated.
    // On `workers = 1`, `sub_a` runs first (LPT: more lines/tests) and fails on attempt 1, then
    // the worker recycles to run `sub_b` (which passes its test, leaving the surviving worker
    // bound to `sub_b` with a pending session fixture finalizer). During `--reruns 1`, retrying
    // `sub_a` recycles `sub_b`'s worker — whose session teardown raises `BOOM_SUB_B_TEARDOWN`!
    fs::write(
        repo.join("tests/sub_a/conftest.py"),
        "def pytest_configure(config):\n    pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/sub_a/test_flaky.py"),
        format!(
            r#"from pathlib import Path

ATTEMPT = Path({attempt_json})

def test_flaky_once():
    if not ATTEMPT.exists():
        ATTEMPT.write_text("1", encoding="utf-8")
        assert False, "first attempt fails"
    assert True

def test_extra_weight():
    assert True
"#
        ),
    )
    .unwrap();

    fs::write(
        repo.join("tests/sub_b/conftest.py"),
        r#"import pytest

def pytest_configure(config):
    pass

@pytest.fixture(scope="session", autouse=True)
def broken_session_teardown():
    yield
    raise RuntimeError("BOOM_SUB_B_SESSION_TEARDOWN")
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/sub_b/test_ok.py"),
        "def test_b_ok():\n    assert True\n",
    )
    .unwrap();

    let report = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(1),
        reruns: 1,
        cache_dir: Some(cache),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with reruns");

    assert_eq!(report.flaky, 1, "flaky retry should succeed: {report:?}");
    assert!(
        report.errors >= 1 && report.exit_code != 0,
        "session teardown error during rerun worker recycle must fail the run: {report:?}"
    );
    assert!(
        report.results.iter().any(|r| {
            r.nodeid.starts_with("<session teardown:")
                && r.longrepr
                    .as_deref()
                    .is_some_and(|m| m.contains("BOOM_SUB_B_SESSION_TEARDOWN"))
        }),
        "expected <session teardown:...> record with BOOM_SUB_B_SESSION_TEARDOWN in {:#?}",
        report.results
    );
}

#[tokio::test]
async fn daemon_inline_maxfail_reruns_tracks_conftest_scopes_after_respawn() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let crash_1 = tmp.path().join("crash_attempt_1.txt");
    let crash_2 = tmp.path().join("crash_attempt_2.txt");
    let pid_dir = tmp.path().join("pids_dir");
    fs::create_dir_all(&pid_dir).unwrap();
    let crash_1_json = serde_json::to_string(&crash_1.to_string_lossy().into_owned()).unwrap();
    let crash_2_json = serde_json::to_string(&crash_2.to_string_lossy().into_owned()).unwrap();
    let pid_dir_json = serde_json::to_string(&pid_dir.to_string_lossy().into_owned()).unwrap();

    fs::create_dir_all(repo.join("tests/sub_a")).unwrap();
    fs::create_dir_all(repo.join("tests/sub_b")).unwrap();

    // `tests/sub_a/conftest.py` defines a hook (`pytest_configure`) and sets a process-global
    // environment marker when imported so reusing that worker in `tests/sub_b` without recycling
    // would leak `SUB_A_INLINE_RERUN_LEAK` into `tests/sub_b`.
    fs::write(
        repo.join("tests/sub_a/conftest.py"),
        r#"import os

os.environ["SUB_A_INLINE_RERUN_LEAK"] = "1"

def pytest_configure(config):
    pass
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/sub_a/test_crash_twice.py"),
        format!(
            r#"from pathlib import Path
import os
import uuid

CRASH_1 = Path({crash_1_json})
CRASH_2 = Path({crash_2_json})
PID_DIR = Path({pid_dir_json})

def test_crash_twice_then_pass():
    if not CRASH_1.exists():
        CRASH_1.write_text("1", encoding="utf-8")
        os._exit(42)
    if not CRASH_2.exists():
        CRASH_2.write_text("1", encoding="utf-8")
        os._exit(43)
    (PID_DIR / f"{{uuid.uuid4().hex}}.pid").write_text(f"sub_a:{{os.getpid()}}\n", encoding="utf-8")
    assert os.environ.get("SUB_A_INLINE_RERUN_LEAK") == "1"
"#
        ),
    )
    .unwrap();
    fs::write(
        repo.join("tests/sub_b/test_clean.py"),
        format!(
            r#"from pathlib import Path
import os
import uuid

PID_DIR = Path({pid_dir_json})

def test_sub_b_has_no_sub_a_leak():
    (PID_DIR / f"{{uuid.uuid4().hex}}.pid").write_text(f"sub_b:{{os.getpid()}}\n", encoding="utf-8")
    assert "SUB_A_INLINE_RERUN_LEAK" not in os.environ
"#
        ),
    )
    .unwrap();

    let daemon_handle = start_test_daemon(&repo, &cache, &python, 1).await;

    // 1. Run `tests/sub_a` with `--maxfail 1 --reruns 2`: crashes on attempt 1 (respawn before
    //    inline rerun) and crashes again on inline retry 1 (respawn inside inline rerun loop),
    //    then succeeds on inline retry 2.
    let rep_a = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/sub_a/test_crash_twice.py".to_owned()],
        workers: Some(1),
        maxfail: Some(1),
        reruns: 2,
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon run sub_a with maxfail + reruns");
    assert_eq!((rep_a.exit_code, rep_a.flaky), (0, 1), "{rep_a:?}");
    let pids_a: BTreeSet<u32> = drain_pid_dir(&pid_dir)
        .into_iter()
        .filter_map(|(tag, pid)| (tag == "sub_a").then_some(pid))
        .collect();
    assert_eq!(pids_a.len(), 1, "{pids_a:?}");

    // 2. Subsequent daemon request targeting sibling `tests/sub_b` MUST see that the surviving
    //    respawned worker loaded `tests/sub_a/conftest.py` during inline retry 2, recycle it, and
    //    execute `tests/sub_b` in a clean worker without `SUB_A_INLINE_RERUN_LEAK`!
    let rep_b = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/sub_b/test_clean.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon run sub_b after inline rerun respawn");
    assert_eq!((rep_b.exit_code, rep_b.passed), (0, 1), "{rep_b:?}");
    let pids_b: BTreeSet<u32> = drain_pid_dir(&pid_dir)
        .into_iter()
        .filter_map(|(tag, pid)| (tag == "sub_b").then_some(pid))
        .collect();
    assert_eq!(pids_b.len(), 1, "{pids_b:?}");
    assert!(
        pids_a.is_disjoint(&pids_b),
        "daemon must recycle worker that loaded sub_a/conftest.py during inline retry: sub_a={pids_a:?}, sub_b={pids_b:?}"
    );

    stop_test_daemon(&repo, &cache, &python, daemon_handle).await;
}
