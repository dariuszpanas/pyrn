//! Regression tests for warm-daemon initial `conftest.py` seeding (#190):
//! - Subdirectory `conftest.py` files declaring `pytest_plugins` or pre-collection startup hooks
//!   (such as `pytest_addoption`) must be seeded during `_prepareconfig` (before
//!   `pluginmanager._configured` becomes `True`), matching regular `pytest` anchor rules.
//! - Multi-branch targets seed all required `conftest.py` files deterministically via
//!   `extra_conftest_seeds`.
//! - Genuine non-top-level `pytest_plugins` violations remain rejected and preserve the underlying
//!   pytest `CollectReport` error instead of hiding it behind `UsageError: found no collectors`.
//! - Switching to an unrelated sibling target recycles back to the root anchor with no plugin leak,
//!   and broken subdirectory `conftest.py` files never block `daemon start` or unrelated runs.

use pyrn_runner::daemon::{
    DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon, serve_daemon,
};
use pyrn_runner::protocol::{DaemonResponse, SlotRole};
use pyrn_runner::supervisor::{RunConfig, execute_cold_run};
use std::collections::BTreeSet;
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

fn write_rel(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(p, content).expect("write test fixture file");
}

async fn start_daemon(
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
        role: SlotRole::Agent,
        cache_dir: Some(cache.to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move {
        serve_daemon(cfg).await.expect("serve daemon");
    });
    for _ in 0..120 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(repo, python, SlotRole::Agent, Some(cache)).await
            && workers_total > 0
        {
            return handle;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon did not become ready within 12s");
}

async fn stop_daemon(repo: &Path, cache: &Path, python: &str, handle: tokio::task::JoinHandle<()>) {
    daemon_stop(repo, python, SlotRole::Agent, Some(cache))
        .await
        .expect("stop daemon");
    tokio::time::timeout(Duration::from_secs(20), handle)
        .await
        .expect("daemon join timeout")
        .expect("daemon task panicked");
}

fn read_pid_set(dir: &Path) -> BTreeSet<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return BTreeSet::new();
    };
    let mut out = BTreeSet::new();
    for entry in entries.flatten() {
        if let Ok(raw) = fs::read_to_string(entry.path()) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                out.insert(trimmed.to_owned());
            }
        }
        let _ = fs::remove_file(entry.path());
    }
    out
}

#[tokio::test]
async fn cold_and_warm_requests_seed_only_initial_conftest_hooks() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    write_rel(
        &repo,
        "tests/conftest.py",
        "def pytest_addoption(parser): parser.addoption('--fruit', default='pear')\n",
    );
    write_rel(
        &repo,
        "tests_other/conftest.py",
        "def pytest_sessionstart(session): session.started = True\n",
    );
    let checks = "def test_startup(request):\n    assert request.session.started\n    assert request.config.getoption('fruit') == 'apple'\n";
    for file in ["test_root.py", "tests/test_a.py", "tests_other/test_b.py"] {
        write_rel(&repo, file, checks);
    }
    write_rel(
        &repo,
        "other.py",
        "def test_unrelated(request):\n    assert not hasattr(request.session, 'started')\n    assert request.config.getoption('fruit', None) is None\n",
    );
    let mut cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        cache_dir: Some(cache.clone()),
        extra_pytest_args: vec!["--fruit=apple".into()],
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
        ..RunConfig::default()
    };
    let cold = execute_cold_run(&cfg).await.unwrap();
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    let warm = execute_via_daemon(&cfg).await.unwrap();
    // Cache hits can narrow an originally untargeted run to one file.
    cfg.explicit_init_paths = Some(BTreeSet::new());
    cfg.targets = vec!["test_root.py".into()];
    let filtered_warm = execute_via_daemon(&cfg).await.unwrap();
    let filtered_cold = execute_cold_run(&cfg).await.unwrap();
    cfg.explicit_init_paths = None;
    cfg.targets = vec!["other.py".into()];
    cfg.extra_pytest_args.clear();
    let isolated = execute_via_daemon(&cfg).await.unwrap();
    stop_daemon(&repo, &cache, &python, handle).await;
    let targeted = execute_cold_run(&cfg).await.unwrap();
    for report in [cold, warm] {
        assert_eq!((report.exit_code, report.passed), (0, 3), "{report:?}");
        assert_eq!(report.worker_restarts, 0, "{report:?}");
    }
    for report in [filtered_cold, filtered_warm, isolated, targeted] {
        assert_eq!((report.exit_code, report.passed), (0, 1), "{report:?}");
    }
}

#[tokio::test]
async fn generated_indirect_scope_keeps_package_setup_once_after_worker_startup() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    write_rel(&repo, "tests/__init__.py", "");
    write_rel(
        &repo,
        "tests/conftest.py",
        r#"from pathlib import Path
import pytest

events = []

@pytest.fixture
def shared(request):
    assert request.scope == "package"
    events.append(request.param)
    assert events == [42]
    with (Path(__file__).resolve().parents[2] / "events").open("a") as log:
        print("setup", file=log)
    yield request.param
    with (Path(__file__).resolve().parents[2] / "events").open("a") as log:
        print("teardown", file=log)

def pytest_generate_tests(metafunc):
    if "shared" in metafunc.fixturenames:
        metafunc.parametrize("shared", [42], indirect=True, scope="package")
"#,
    );
    for file in ["tests/test_a.py", "tests/test_b.py"] {
        write_rel(
            &repo,
            file,
            "def test_shared(shared): assert shared == 42\n",
        );
    }
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(2),
        cache_dir: Some(cache.clone()),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
        ..RunConfig::default()
    };
    let cold = execute_cold_run(&cfg).await.unwrap();
    let handle = start_daemon(&repo, &cache, &python, 2).await;
    let warm = execute_via_daemon(&cfg).await.unwrap();
    let repeat = execute_via_daemon(&cfg).await.unwrap();
    stop_daemon(&repo, &cache, &python, handle).await;
    for report in [cold, warm, repeat] {
        assert_eq!((report.exit_code, report.passed), (0, 2), "{report:?}");
        let schedule = report.schedule_diagnostics.as_ref().unwrap();
        assert_eq!(schedule.package_grouped_files, 2, "{schedule:?}");
    }
    let log = fs::read_to_string(tmp.path().join("events")).unwrap();
    assert_eq!(
        log.lines().collect::<Vec<_>>(),
        [
            "setup", "teardown", "setup", "teardown", "setup", "teardown"
        ]
    );
}

#[tokio::test]
async fn generated_scopes_reuse_only_instances_that_survive_session_teardown_boundaries() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    // No __init__.py. Pytest makes the session the owner of both promotions.
    write_rel(
        &repo,
        "tests/conftest.py",
        r#"from pathlib import Path
import pytest

def resource(request):
    with (Path(__file__).resolve().parents[2] / "events").open("a") as log:
        print(request.scope, file=log)
    return request.param

per_session = pytest.fixture(resource)
per_package = pytest.fixture(resource)
per_function = pytest.fixture(resource)

def pytest_generate_tests(metafunc):
    for scope in ("session", "package", "function"):
        metafunc.parametrize("per_" + scope, [42], indirect=True, scope=scope)
"#,
    );
    for file in ["tests/test_a.py", "tests/test_b.py"] {
        write_rel(
            &repo,
            file,
            "def test_read(per_session, per_package, per_function):\n    assert per_session == per_package == per_function == 42\n",
        );
    }
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        cache_dir: Some(cache.clone()),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
        ..RunConfig::default()
    };
    let cold = execute_cold_run(&cfg).await.unwrap();
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    let warm = execute_via_daemon(&cfg).await.unwrap();
    stop_daemon(&repo, &cache, &python, handle).await;
    for report in [cold, warm] {
        assert_eq!((report.exit_code, report.passed), (0, 2), "{report:?}");
        assert_eq!(report.schedule_diagnostics.unwrap().scheduled_units, 2);
    }
    let log = fs::read_to_string(tmp.path().join("events")).unwrap();
    for (scope, expected) in [("session", 2), ("package", 2), ("function", 4)] {
        assert_eq!(
            log.lines().filter(|s| *s == scope).count(),
            expected,
            "{log}"
        );
    }
}

#[tokio::test]
async fn session_fixture_cwd_survives_units_but_test_local_chdir_does_not() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    write_rel(&repo, "work/input", "session");
    write_rel(
        &repo,
        "conftest.py",
        r#"import os
from pathlib import Path
import pytest

@pytest.fixture(scope="session", autouse=True)
def live_cwd():
    original = Path.cwd()
    assert original == Path(__file__).resolve().parent
    os.chdir("work")
    try:
        yield
        assert Path.cwd() == original / "work"
    finally:
        os.chdir(original)
"#,
    );
    for file in ["test_a.py", "test_b.py"] {
        write_rel(
            &repo,
            file,
            r#"import os
from pathlib import Path

# Pytest normally collects both modules before running any fixture.
assert Path.cwd() == Path(__file__).resolve().parent

def test_read(tmp_path):
    assert Path("input").read_text() == "session"
    os.chdir(tmp_path)
"#,
        );
    }
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        cache_dir: Some(cache.clone()),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
        ..RunConfig::default()
    };
    let cold = execute_cold_run(&cfg).await.unwrap();
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    let warm = execute_via_daemon(&cfg).await.unwrap();
    stop_daemon(&repo, &cache, &python, handle).await;
    for report in [cold, warm] {
        assert_eq!((report.exit_code, report.passed), (0, 2), "{report:?}");
    }
}

#[tokio::test]
async fn daemon_replaces_damaged_output_streams_and_reuses_healthy_workers() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let pids = tmp.path().join("pids");
    fs::create_dir(&pids).unwrap();
    write_rel(
        &repo,
        "conftest.py",
        r#"import os
from pathlib import Path
import pytest

@pytest.fixture(autouse=True)
def record_worker():
    (Path(__file__).parent.parent / "pids" / "pid").write_text(str(os.getpid()))
"#,
    );
    write_rel(
        &repo,
        "test_close.py",
        "import sys\n\ndef test_stdout(): sys.stdout.close()\ndef test_stderr(): sys.stderr.close()\n",
    );
    write_rel(
        &repo,
        "test_clean.py",
        "import sys\n\ndef test_clean():\n    print('ok')\n    print('ok', file=sys.stderr)\n",
    );
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    let mut cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        cache_dir: Some(cache.clone()),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
        ..RunConfig::default()
    };
    for (capture, stream) in [("sys", "stdout"), ("fd", "stdout"), ("no", "stderr")] {
        cfg.extra_pytest_args = vec![format!("--capture={capture}")];
        cfg.targets = vec![format!("test_close.py::test_{stream}")];
        let damaged = execute_via_daemon(&cfg).await.unwrap();
        let old_pid = read_pid_set(&pids);
        cfg.targets = vec!["test_clean.py".into()];
        let clean = execute_via_daemon(&cfg).await.unwrap();
        let new_pid = read_pid_set(&pids);
        let repeat = execute_via_daemon(&cfg).await.unwrap();
        let repeat_pid = read_pid_set(&pids);
        assert_eq!(damaged.exit_code, 1, "{capture}: {damaged:?}");
        assert_eq!(damaged.passed, 0, "{capture}: {damaged:?}");
        assert_eq!(damaged.errors + damaged.failed, 1, "{capture}: {damaged:?}");
        for report in [clean, repeat] {
            assert_eq!(
                (report.exit_code, report.passed),
                (0, 1),
                "{capture}: {report:?}"
            );
        }
        assert_eq!(old_pid.len(), 1);
        assert_eq!(new_pid.len(), 1);
        assert_ne!(old_pid, new_pid, "{capture} retained damaged worker");
        assert_eq!(new_pid, repeat_pid, "{capture} replaced healthy worker");
    }
    stop_daemon(&repo, &cache, &python, handle).await;
}

#[tokio::test]
async fn warm_daemon_does_not_inherit_environment_writes_from_another_request() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let pids = tmp.path().join("pids");
    fs::create_dir(&pids).unwrap();
    write_rel(
        &repo,
        "conftest.py",
        r#"import os
import pytest
from pathlib import Path

os.environ["BOOT_DEFAULT"] = "configured"

@pytest.fixture(scope="session")
def worker():
    return os.getpid()

@pytest.fixture(autouse=True)
def record_worker(worker):
    (Path(__file__).parent.parent / "pids" / "pid").write_text(str(worker))
"#,
    );
    write_rel(
        &repo,
        "test_write.py",
        r#"import os

def test_write():
    os.environ["REQUEST_CREATED"] = "leaked"
    os.environ["REQUEST_DEFAULT"] = "changed"
    del os.environ["BOOT_DEFAULT"]

def test_same_request():
    assert os.environ["REQUEST_CREATED"] == "leaked"
"#,
    );
    write_rel(
        &repo,
        "test_read.py",
        r#"import os

def test_must_fail():
    assert os.getenv("REQUEST_CREATED") == "leaked"

def test_defaults(monkeypatch):
    assert os.environ["REQUEST_DEFAULT"] == "original"
    assert os.environ["BOOT_DEFAULT"] == "configured"
    monkeypatch.setenv("REQUEST_DEFAULT", "temporary")
"#,
    );
    write_rel(
        &repo,
        "test_native.py",
        r#"import os, subprocess, sys

def test_write():
    os.putenv("REQUEST_CREATED", "native-only")
    os.unsetenv("REQUEST_DEFAULT")

def test_read():
    subprocess.check_call([sys.executable, "-c",
        "import os; assert 'REQUEST_CREATED' not in os.environ and os.environ['REQUEST_DEFAULT'] == 'original'"])
"#,
    );
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    let mut cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["test_write.py".into()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        env_overrides: [
            ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into()),
            (
                "REQUEST_CREATED".into(),
                pyrn_runner::ENV_REMOVE_SENTINEL.into(),
            ),
            ("REQUEST_DEFAULT".into(), "original".into()),
        ]
        .into(),
        ..RunConfig::default()
    };
    let write = execute_via_daemon(&cfg).await.unwrap();
    cfg.targets = vec!["test_read.py".into()];
    cfg.trace = true;
    let read = execute_via_daemon(&cfg).await.unwrap();
    let read_pids = read_pid_set(&pids);
    let again = execute_via_daemon(&cfg).await.unwrap();
    let again_pids = read_pid_set(&pids);
    cfg.targets = vec!["test_native.py::test_write".into()];
    let native_write = execute_via_daemon(&cfg).await.unwrap();
    cfg.targets = vec!["test_native.py::test_read".into()];
    let native_read = execute_via_daemon(&cfg).await.unwrap();
    stop_daemon(&repo, &cache, &python, handle).await;
    assert_eq!(write.passed, 2, "{write:?}");
    assert_eq!(read_pids.len(), 1);
    assert_eq!(again_pids, read_pids, "restored patches stay warm");
    assert_eq!(native_write.passed, 1, "{native_write:?}");
    assert_eq!(native_read.passed, 1, "{native_read:?}");
    for report in [read, again] {
        assert_eq!(report.exit_code, 1, "{report:?}");
        assert_eq!(report.passed, 1, "{report:?}");
        assert_eq!(report.failed, 1, "{report:?}");
        assert!(
            report
                .results
                .iter()
                .any(|r| r.nodeid.ends_with("::test_must_fail")
                    && r.outcome == pyrn_runner::TestOutcome::Failed),
            "{report:?}"
        );
        let startup = report.daemon_startup_env.as_ref().unwrap();
        assert_eq!(startup["REQUEST_CREATED"], None);
        assert_eq!(startup["REQUEST_DEFAULT"].as_deref(), Some("original"));
        assert!(
            report.traces.iter().all(|t| {
                !t.taint_reasons
                    .iter()
                    .any(|reason| reason == "dynamic:environ_iter")
            }),
            "{:?}",
            report.traces
        );
    }
}

#[tokio::test]
async fn explicit_build_target_cannot_retain_an_unindexed_import() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    write_rel(&repo, "pytest.ini", "[pytest]\n");
    write_rel(&repo, "build/support.py", "VALUE = 1\n");
    write_rel(
        &repo,
        "build/test_generated.py",
        "from support import VALUE\ndef test_generated(): assert VALUE == 1\n",
    );
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        cache_dir: Some(cache.clone()),
        targets: vec!["build".into()],
        ..RunConfig::default()
    };
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    let first = execute_via_daemon(&cfg).await.unwrap();
    write_rel(&repo, "build/support.py", "VALUE = 222\n");
    let edited = execute_via_daemon(&cfg).await.unwrap();
    stop_daemon(&repo, &cache, &python, handle).await;
    assert_eq!((first.exit_code, first.passed), (0, 1));
    assert_eq!((edited.exit_code, edited.failed), (1, 1));
}

#[test]
fn retained_data_checks_skip_opaque_hooks_and_bound_buffer_copies() {
    let Some(python) = test_python() else {
        return;
    };
    let result = std::process::Command::new(python)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("python"))
        .args([
            "-B",
            "-c",
            r#"
from types import ModuleType
from pyrn_worker_state import _conftest_state as snapshot, _matches_conftest_state as matches

plugin = ModuleType('conftest')
exec('''
def make_reader():
    history = []
    def reader(*, flags={}):
        return history, flags
    return reader
reader = make_reader()
''', vars(plugin))
before = snapshot(plugin)
assert before is not None and snapshot(plugin) == before
history, flags = plugin.reader()
history.append(1)
assert snapshot(plugin) != before
history.clear()
assert snapshot(plugin) == before
flags['changed'] = True
assert snapshot(plugin) != before

class Payload:
    def hook(self, *args):
        raise SystemExit("unexpected user callback")
    __getattribute__ = __eq__ = __iter__ = __copy__ = hook

plugin.payload = Payload()
assert snapshot(plugin) is None
plugin.payload = [bytearray(40000), bytearray(40000)]
assert snapshot(plugin) is None
plugin.payload = bytearray(32)
assert snapshot(plugin) is not None
exec('''
class Hidden:
    @property
    def __dict__(self):
        raise SystemExit("unexpected property access")
payload = Hidden()
''', vars(plugin))
assert snapshot(plugin) is None

import logging
from enum import Enum
from importlib.util import find_spec
from io import BytesIO

class Mode(Enum):
    TEST = "test"

resources = ModuleType('conftest')
resources.log = logging.getLogger("app")
before = snapshot(resources)
assert before is not None
logging.getLogger("ephemeral")
assert matches(resources, before)
assert "ephemeral" not in resources.log.manager.loggerDict
dependency = ModuleType("dependency")
dependency.log = logging.getLogger("retained")
assert not matches(resources, before)
assert logging.getLogger("retained") is dependency.log
del dependency.log
assert matches(resources, before)
resources.log.getChild("worker.http").disabled = True
assert snapshot(resources) != before
resources.root = logging.getLogger()
before = snapshot(resources)
resources.log.info("read")
assert before is not None and snapshot(resources) == before
resources.log.getChild("worker.http").setLevel(logging.INFO)
assert snapshot(resources) != before
before = snapshot(resources)
assert before is not None
logging.disable(logging.CRITICAL)
assert snapshot(resources) != before
logging.disable(logging.NOTSET)
resources.Mode = Mode
before = snapshot(resources)
assert before is not None
resources.Mode.TEST.dirty = True
assert snapshot(resources) != before
resources.opaque = BytesIO(b"hidden mutable cursor")
assert snapshot(resources) is None
del resources.opaque

if find_spec("sqlalchemy"):
    from sqlalchemy import create_engine
    resources.engine = create_engine("sqlite://")
    before = snapshot(resources)
    assert before is not None
    resources.engine.hide_parameters = True
    assert snapshot(resources) != before
    with resources.engine.connect() as conn:
        assert snapshot(resources) is None

if find_spec("starlette") and (find_spec("httpx") or find_spec("httpx2")):
    from starlette.applications import Starlette
    from starlette.testclient import TestClient
    resources = ModuleType('conftest')
    resources.client = TestClient(Starlette())
    before = snapshot(resources)
    assert before is not None
    resources.client.headers["changed"] = "yes"
    assert snapshot(resources) != before
"#,
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[tokio::test]
async fn retained_conftest_metadata_and_imports_match_fresh_pytest() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    write_rel(&repo, "pkg/__init__.py", "");
    write_rel(
        &repo,
        "shared.py",
        "class Box:\n    items = []\nlog = []\ndef history(): return log\n",
    );
    write_rel(
        &repo,
        "pkg/helpers.py",
        "from functools import lru_cache\n@lru_cache\ndef twice(n): return 2 * n\n",
    );
    write_rel(
        &repo,
        "conftest.py",
        r#"import functools, json, logging, os, pytest
from pathlib import Path
import pkg.helpers
from shared import Box, history

log = logging.getLogger("service")
def make():
    history = []
    @functools.wraps(json.dumps)
    def wrapped(): return history
    return wrapped
wrapped = make()

def helper():
    "original"
method = staticmethod(helper)

@pytest.fixture
def state():
    (Path(__file__).parent.parent / "pid").write_text(str(os.getpid()))
    return globals()
"#,
    );
    write_rel(
        &repo,
        "test_state.py",
        r#"import logging

def test_clean(state):
    assert not state["wrapped"]()
    assert state["helper"].__doc__ == "original"
    assert not state["helper"].__annotations__
    assert not hasattr(state["method"], "changed")
    assert not state["Box"].items
    assert not state["history"]()
    assert not state["pkg"].helpers.twice.cache_info().currsize
    assert "unrelated" not in state["log"].manager.loggerDict
    logging.getLogger("unrelated").info("unrelated")

def test_wrapper(state): state["wrapped"]().append(1)
def test_doc(state): state["helper"].__doc__ = "changed"
def test_annotations(state): state["helper"].__annotations__["changed"] = str
def test_method(state): state["method"].changed = True
def test_class(state): state["Box"].items.append(1)
def test_import(state): state["history"]().append(1)
def test_cached(state): assert state["pkg"].helpers.twice(3) == 6
def test_logger(state): logging.getLogger("unrelated").disabled = True
"#,
    );
    check_daemon_isolation(
        &repo,
        &cache,
        &python,
        &[
            "wrapper",
            "doc",
            "annotations",
            "method",
            "class",
            "import",
            "cached",
            "logger",
        ],
    )
    .await;
}

#[tokio::test]
async fn warm_daemon_reuses_stateless_app_and_schema_but_retires_connections() {
    let Some(python) = test_python() else {
        return;
    };
    let packages = std::process::Command::new(&python)
        .args([
            "-c",
            "from importlib.util import find_spec as has\n\
             if has('fastapi') and (has('httpx') or has('httpx2')): print('web')\n\
             if has('sqlalchemy'): print('db')",
        ])
        .output()
        .unwrap();
    assert!(packages.status.success(), "{packages:?}");
    let mut changes = Vec::new();
    for package in String::from_utf8(packages.stdout).unwrap().lines() {
        match package {
            "web" => changes.extend(["header", "cookie", "application", "endpoint"]),
            "db" => changes.extend(["schema", "pool"]),
            _ => {}
        }
    }
    if changes.is_empty() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    // Only the app crosses the import boundary. The retained route still
    // reads its defining module's mutable records on every request.
    write_rel(
        &repo,
        "service.py",
        r#"from fastapi import FastAPI
app = FastAPI()
records = []
@app.get("/ping")
def ping(): return {"ok": True}
@app.get("/items")
def items(): return records
@app.post("/items")
def add(): records.append("dirty")
"#,
    );
    write_rel(
        &repo,
        "conftest.py",
        r#"import os, pytest
from pathlib import Path
from importlib.util import find_spec

client = engine = None
if find_spec("fastapi") and (find_spec("httpx") or find_spec("httpx2")):
    from service import app
    from starlette.testclient import TestClient
    client = TestClient(app)
    unopened = client._state

if find_spec("sqlalchemy"):
    from sqlalchemy import Column, Integer, MetaData, Table, create_engine
    from sqlalchemy.pool import NullPool
    engine = create_engine("sqlite://", poolclass=NullPool)
    metadata = MetaData()
    table = Table("items", metadata, Column("id", Integer, primary_key=True))
    with engine.begin() as conn:
        metadata.create_all(conn)
    del conn
    pooled = create_engine("sqlite://")

@pytest.fixture
def state():
    (Path(__file__).parent.parent / "pid").write_text(str(os.getpid()))
    return globals()
"#,
    );
    write_rel(
        &repo,
        "test_state.py",
        r#"def test_clean(state):
    client = state["client"]
    if client is not None:
        assert client._state is state["unopened"]
        assert client.app.middleware_stack is None
        assert not hasattr(client.app.state, "changed")
        assert "dirty" not in client.headers and "dirty" not in client.cookies
        assert client.get("/ping").json() == {"ok": True}
        assert client.get("/items").json() == []
    if state["engine"] is not None:
        assert "dirty" not in state["metadata"].tables
        assert not state["pooled"].pool._all_conns
        with state["engine"].begin() as conn:
            state["metadata"].create_all(conn)
            conn.exec_driver_sql("insert into items values (123)")
            assert conn.exec_driver_sql("select id from items").scalar() == 123

def test_header(state): state["client"].headers["dirty"] = "yes"
def test_cookie(state): state["client"].cookies.set("dirty", "yes")
def test_application(state): state["client"].app.state.changed = True
def test_endpoint(state): assert state["client"].post("/items").status_code == 200
def test_schema(state): state["Table"]("dirty", state["metadata"])
def test_pool(state):
    with state["pooled"].begin() as conn:
        conn.exec_driver_sql("create table dirty (id integer)")
"#,
    );
    check_daemon_isolation(&repo, &cache, &python, &changes).await;
}

async fn check_daemon_isolation(repo: &Path, cache: &Path, python: &str, changes: &[&str]) {
    let fresh = std::process::Command::new(python)
        .current_dir(repo)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args(["-m", "pytest", "-q", "test_state.py::test_clean"])
        .output()
        .unwrap();
    assert!(fresh.status.success(), "{fresh:?}");
    let mut cfg = RunConfig {
        project_root: repo.to_owned(),
        python_exe: python.to_owned(),
        workers: Some(1),
        cache_dir: Some(cache.to_owned()),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
        ..RunConfig::default()
    };
    let handle = start_daemon(repo, cache, python, 1).await;
    let mut runs = Vec::new();
    let pid = repo.parent().unwrap().join("pid");
    for name in ["clean", "clean"]
        .into_iter()
        .chain(changes.iter().flat_map(|&change| [change, "clean"]))
    {
        cfg.targets = vec![format!("test_state.py::test_{name}")];
        let report = execute_via_daemon(&cfg).await;
        runs.push((name, report, fs::read_to_string(&pid)));
    }
    stop_daemon(repo, cache, python, handle).await;
    let mut previous = None;
    for (name, report, pid) in runs {
        let report = report.unwrap();
        assert_eq!(
            (report.exit_code, report.passed),
            (0, 1),
            "{name}: {report:?}"
        );
        let pid = pid.unwrap();
        if let Some((prior, old_pid)) = previous {
            assert_eq!(pid == old_pid, prior == "clean", "{prior} -> {name}");
        }
        previous = Some((name, pid));
    }
}

#[tokio::test]
async fn warm_daemon_reuses_unchanged_conftest_resources_and_discards_mutations() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    write_rel(
        &repo,
        "states.py",
        r#"from enum import Enum, nonmember

class State(Enum):
    READY = 1
    labels = nonmember([])
"#,
    );
    write_rel(
        &repo,
        "conftest.py",
        r#"import logging, os, re, pytest
from datetime import timezone
from decimal import Decimal
from enum import Enum
from importlib.util import find_spec
from pathlib import Path
from uuid import UUID
from states import State

class Mode(Enum):
    NORMAL = 1

LOG = logging.getLogger(__name__)
LOG.getChild("payments")
LOG.addHandler(logging.NullHandler())
CONSTANTS = (re.compile("abc"), timezone.utc, Decimal("1.5"), UUID(int=1))
RESOURCES = {"logger": LOG, "mode": Mode.NORMAL, "state": State}
if find_spec("sqlalchemy"):
    from sqlalchemy import create_engine
    RESOURCES["engine"] = create_engine("sqlite:///unused.db")
if find_spec("starlette") and (find_spec("httpx") or find_spec("httpx2")):
    from starlette.applications import Starlette
    from starlette.testclient import TestClient
    RESOURCES["client"] = TestClient(Starlette())

@pytest.fixture
def resources():
    (Path(__file__).parent.parent / "pid").write_text(str(os.getpid()))
    LOG.info("read")
    return RESOURCES
"#,
    );
    write_rel(
        &repo,
        "test_resources.py",
        r#"def test_clean(resources):
    assert not resources["logger"].disabled
    assert not resources["logger"].getChild("payments").disabled
    assert resources["logger"].handlers[0].level == 0
    assert not resources["state"].labels
    assert not hasattr(resources["mode"], "dirty")
    if "engine" in resources:
        assert not resources["engine"].hide_parameters
    if "client" in resources:
        assert "changed" not in resources["client"].headers

def test_change(resources):
    resources["logger"].disabled = True

def test_child(resources):
    resources["logger"].getChild("payments").disabled = True

def test_handler(resources):
    resources["logger"].handlers[0].setLevel(40)

def test_enum(resources):
    resources["state"].labels.append("dirty")
"#,
    );
    let mut cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        cache_dir: Some(cache.clone()),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned())].into(),
        ..RunConfig::default()
    };
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    let mut checks = Vec::new();
    for name in [
        "clean", "clean", "change", "clean", "child", "clean", "enum", "clean", "handler", "clean",
    ] {
        cfg.targets = vec![format!("test_resources.py::test_{name}")];
        let report = execute_via_daemon(&cfg).await.unwrap();
        checks.push((report, fs::read_to_string(tmp.path().join("pid")).unwrap()));
    }
    stop_daemon(&repo, &cache, &python, handle).await;
    for (report, _) in &checks {
        assert_eq!((report.exit_code, report.passed), (0, 1), "{report:?}");
    }
    assert_eq!(checks[0].1, checks[1].1);
    for change in [2, 4, 6, 8] {
        assert_eq!(checks[change - 1].1, checks[change].1);
        assert_ne!(checks[change].1, checks[change + 1].1);
    }
}

#[tokio::test]
async fn initialized_resources_reuse_only_verified_stateless_requests() {
    let Some(python) = test_python() else {
        return;
    };
    if !std::process::Command::new(&python)
        .args([
            "-c",
            "from importlib.util import find_spec as find\n\
             web = find('starlette') and (find('httpx') or find('httpx2'))\n\
             raise SystemExit(not (find('sqlalchemy') or web))",
        ])
        .output()
        .is_ok_and(|out| out.status.success())
    {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    write_rel(
        &repo,
        "conftest.py",
        r#"import os, pytest
from importlib.util import find_spec
from pathlib import Path

client = engine = None
if find_spec("starlette") and (find_spec("httpx") or find_spec("httpx2")):
    from starlette.testclient import TestClient
    if find_spec("fastapi"):
        from fastapi import FastAPI as App
    else:
        from starlette.applications import Starlette as App
    client = TestClient(App())
    assert client.get("/").status_code == 404
    original = client.cookies.jar._now, client.cookies.jar._policy._now

if find_spec("sqlalchemy"):
    from sqlalchemy import create_engine
    from sqlalchemy.pool import NullPool
    engine = create_engine("sqlite://", poolclass=NullPool)
    with engine.connect() as connection:
        connection.exec_driver_sql("SELECT 1")
    del connection

@pytest.fixture
def resources():
    (Path(__file__).parent.parent / "pid").write_text(str(os.getpid()))
    if client is not None:
        jar = client.cookies.jar
        assert jar._now is original[0] and jar._policy._now is original[1]
        assert "dirty" not in client.cookies
    return client, engine
"#,
    );
    write_rel(
        &repo,
        "test_app.py",
        r#"def test_stateless(resources):
    client, engine = resources
    if client is not None:
        assert client.get("/").status_code == 404
        # Even intentional edits cannot escape into the next request.
        client.cookies.jar._now = -55
    if engine is not None:
        with engine.connect() as conn:
            assert conn.exec_driver_sql("SELECT 1").scalar() == 1

def test_dirty(resources):
    client, engine = resources
    if client is not None:
        client.cookies.set("dirty", "yes")
    if engine is not None:
        engine.dispose()
"#,
    );
    let mut cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        cache_dir: Some(cache.clone()),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
        ..RunConfig::default()
    };
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    let mut runs = Vec::new();
    for name in ["stateless", "stateless", "dirty", "stateless"] {
        cfg.targets = vec![format!("test_app.py::test_{name}")];
        let report = execute_via_daemon(&cfg).await;
        runs.push((report, fs::read_to_string(tmp.path().join("pid"))));
    }
    stop_daemon(&repo, &cache, &python, handle).await;
    let mut pids = Vec::new();
    for (report, pid) in runs {
        let report = report.unwrap();
        assert_eq!((report.exit_code, report.passed), (0, 1), "{report:?}");
        pids.push(pid.unwrap());
    }
    assert_eq!(pids[0], pids[1]);
    assert_eq!(pids[1], pids[2]);
    assert_ne!(pids[2], pids[3]);
}

#[tokio::test]
async fn retired_application_workers_serve_queued_and_idle_runs_once() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let events = tmp.path().join("events");
    write_rel(
        &repo,
        "conftest.py",
        r#"import os, pytest
from pathlib import Path
from importlib.util import find_spec

def record(phase):
    with (Path(__file__).parent.parent / "events").open("a") as log:
        print(phase, os.getpid(), file=log)

record("boot")
clients = []
if find_spec("starlette") and (find_spec("httpx") or find_spec("httpx2")):
    from starlette.applications import Starlette
    from starlette.routing import Route
    from starlette.responses import JSONResponse
    from starlette.testclient import TestClient

    async def echo(request):
        return JSONResponse(await request.json())

    clients.append(TestClient(Starlette(routes=[Route("/", echo, methods=["POST"])])))
    if find_spec("fastapi"):
        from fastapi import FastAPI
        from pydantic import BaseModel

        class Body(BaseModel):
            count: int
        app = FastAPI()
        @app.post("/")
        async def validated(body: Body):
            return body
        clients.append(TestClient(app))

for client in clients:
    client.headers["authorization"] = os.getenv("ORDERS_TEST_TOKEN", "initial")

engine = None
if find_spec("sqlalchemy"):
    from sqlalchemy import create_engine
    engine = create_engine("sqlite://")

@pytest.fixture
def resources():
    record("use")
    return clients, engine
"#,
    );
    write_rel(
        &repo,
        "test_app.py",
        r#"import os

def test_request(resources):
    clients, engine = resources
    for client in clients:
        assert client.headers["authorization"] == os.environ["ORDERS_TEST_TOKEN"]
        assert client.post("/", json={"count": 3}).json() == {"count": 3}
        if hasattr(client.app, "openapi"):
            assert client.post("/", json={"count": "bad"}).status_code == 422
        client.headers["authorization"] = "previous request"
    if engine is not None:
        with engine.begin() as conn:
            conn.exec_driver_sql("create table per_request (id integer)")
            conn.exec_driver_sql("insert into per_request values (42)")
            assert conn.exec_driver_sql("select id from per_request").scalar() == 42
        engine.dispose()
    if not clients and engine is None:
        clients.append("dirty")
"#,
    );
    let mut cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        targets: vec!["test_app.py".to_owned()],
        cache_dir: Some(cache.clone()),
        env_overrides: [
            ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned()),
            (
                "ORDERS_TEST_TOKEN".to_owned(),
                std::process::id().to_string(),
            ),
        ]
        .into(),
        ..RunConfig::default()
    };
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    // Queue identical requests before either can finish. The second one
    // must claim a fresh pool, without also booting an idle replacement.
    let (a, b) = tokio::join!(execute_via_daemon(&cfg), execute_via_daemon(&cfg));
    for _ in 0..200 {
        if let Ok(DaemonResponse::Status {
            workers_total: 1, ..
        }) = daemon_status(&repo, &python, SlotRole::Agent, Some(&cache)).await
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let idle = execute_via_daemon(&cfg).await;
    cfg.trace = true;
    let traced = execute_via_daemon(&cfg).await;
    stop_daemon(&repo, &cache, &python, handle).await;

    let [a, b, idle, traced] = [a, b, idle, traced].map(Result::unwrap);
    for report in [&a, &b, &idle, &traced] {
        assert_eq!((report.exit_code, report.passed), (0, 1), "{report:?}");
        let queued = report.daemon_queue_ms.expect("daemon queue duration");
        assert!(
            report.wall_ms >= queued + report.pool_ready_ms,
            "{report:?}"
        );
    }
    assert!(a.daemon_queue_ms.max(b.daemon_queue_ms).unwrap() > 0);
    // Both requests start workers: the first changes the boot environment,
    // the second claims the retired pool. No wall-clock speed threshold.
    assert!(a.pool_ready_ms > 0 && b.pool_ready_ms > 0);
    assert_eq!(idle.pool_ready_ms, 0);
    assert!(!traced.traces.is_empty());
    let log = fs::read_to_string(events).unwrap();
    // The first run can change daemon startup flags. Count boots between
    // actual executions, ignoring initial startup and post-reply refill.
    let mut pids = BTreeSet::new();
    let mut boots = 0;
    for line in log.lines() {
        let (phase, pid) = line.split_once(' ').unwrap();
        if phase == "boot" {
            boots += 1;
        } else {
            if !pids.is_empty() {
                assert_eq!(boots, 1, "{log}");
            }
            assert!(pids.insert(pid), "{log}");
            boots = 0;
        }
    }
    assert_eq!(pids.len(), 4, "{log}");
}

#[tokio::test]
async fn queued_one_shot_reports_session_fixture_teardown_before_reply() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    write_rel(
        &repo,
        "conftest.py",
        r#"from pathlib import Path
import pytest, warnings

seen = []
@pytest.fixture(scope="session")
def resource():
    path = Path(__file__).parent.parent / "used"
    second = path.exists()
    path.touch()
    yield seen
    if second:
        warnings.warn("second session warning")
        raise RuntimeError("second session failure")
"#,
    );
    write_rel(
        &repo,
        "test_use.py",
        "def test_use(resource):\n    assert not resource\n    resource.append(1)\n",
    );
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        targets: vec!["test_use.py".into()],
        cache_dir: Some(cache.clone()),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
        ..RunConfig::default()
    };
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    let (a, b) = tokio::join!(execute_via_daemon(&cfg), execute_via_daemon(&cfg));
    stop_daemon(&repo, &cache, &python, handle).await;
    let mut reports = [a.unwrap(), b.unwrap()];
    reports.sort_by_key(|r| r.exit_code);
    let [first, second] = reports;
    assert_eq!((first.exit_code, first.passed), (0, 1), "{first:?}");
    assert_eq!((second.exit_code, second.errors), (1, 1), "{second:?}");
    assert_eq!(second.session_finalization_required, Some(true));
    assert!(second.results.iter().any(|r| {
        r.longrepr
            .as_deref()
            .is_some_and(|s| s.contains("second session failure"))
    }));
    assert!(
        second
            .warnings
            .iter()
            .any(|w| w.message == "second session warning")
    );
}

#[tokio::test]
async fn rejected_request_cannot_refill_a_retired_nested_conftest_as_root() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    write_rel(
        &repo,
        "nested/conftest.py",
        r#"import pytest

def pytest_addoption(parser):
    parser.addoption("--nested-only", default="nested")

state = []
@pytest.fixture
def dirty():
    state.append(1)
"#,
    );
    write_rel(
        &repo,
        "nested/test_dirty.py",
        "def test_dirty(dirty, request): assert request.config.getoption('nested_only') == 'nested'\n",
    );
    write_rel(
        &repo,
        "test_root.py",
        "def test_root(request): assert request.config.getoption('nested_only', None) is None\n",
    );
    let mut cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        targets: vec!["nested/test_dirty.py".into()],
        cache_dir: Some(cache.clone()),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
        ..RunConfig::default()
    };
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    let nested = execute_via_daemon(&cfg).await;
    cfg.targets = vec!["missing.py".into()];
    let rejected = execute_via_daemon(&cfg).await;
    // Allow the old idle refill to wake before requesting the root file.
    tokio::time::sleep(Duration::from_millis(100)).await;
    cfg.targets = vec!["test_root.py".into()];
    let root = execute_via_daemon(&cfg).await;
    stop_daemon(&repo, &cache, &python, handle).await;
    assert!(rejected.is_err(), "{rejected:?}");
    for report in [nested.unwrap(), root.unwrap()] {
        assert_eq!((report.exit_code, report.passed), (0, 1), "{report:?}");
    }
}

#[tokio::test]
async fn warm_daemon_discards_imports_from_patched_env_and_mutated_conftest_instances() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let pids = tmp.path().join("pids");
    fs::create_dir(&pids).unwrap();
    write_rel(
        &repo,
        "conftest.py",
        r#"import os
from pathlib import Path
import pytest

class Holder:
    enabled = False
STATE = Holder()

class Slotted:
    __slots__ = ("enabled",)
SLOTTED = Slotted()
NESTED = {"x": {"enabled": False}}
NESTED["self"] = NESTED
BUFFER = {"data": bytearray(b"n")}
__state = {"enabled": False}

def current(cache={}):
    return cache

@pytest.fixture
def config():
    return STATE

@pytest.fixture
def slotted():
    return SLOTTED

@pytest.fixture
def nested():
    return NESTED

@pytest.fixture
def buffer_state(request: pytest.FixtureRequest) -> dict[str, bytearray]:
    return BUFFER

@pytest.fixture
def private_state():
    return __state

@pytest.fixture
def defaults():
    return current()

@pytest.fixture(autouse=True)
def record_worker():
    (Path(__file__).parent.parent / "pids" / "pid").write_text(str(os.getpid()))
"#,
    );
    for file in ["settings.py", "alt_settings.py"] {
        write_rel(
            &repo,
            file,
            "import os\nMODE = os.getenv('PYRN_TEST_TEMPORARY_MODE')\n",
        );
    }
    write_rel(
        &repo,
        "test_mutate.py",
        r#"def test_patch(monkeypatch):
    monkeypatch.setenv("PYRN_TEST_TEMPORARY_MODE", "temporary")
    import settings
    assert settings.MODE == "temporary"

def test_mutate(config):
    config.enabled = True

def test_replace(monkeypatch):
    import os
    temporary = dict(os.environ, PYRN_TEST_TEMPORARY_MODE="temporary")
    monkeypatch.setattr(os, "environ", temporary)
    import alt_settings
    assert alt_settings.MODE == "temporary"

def test_mutate_slot(slotted):
    slotted.enabled = True

def test_mutate_nested(nested):
    nested["self"]["x"]["enabled"] = True

def test_mutate_buffer(buffer_state):
    buffer_state["data"][0] = ord("y")

def test_mutate_private(private_state):
    private_state["enabled"] = True

def test_mutate_default(defaults):
    defaults["enabled"] = True

def test_env():
    import settings, os
    assert "PYRN_TEST_TEMPORARY_MODE" not in os.environ
    assert settings.MODE == "temporary"

def test_object(config):
    assert config.enabled

def test_alt_env():
    import alt_settings
    assert alt_settings.MODE == "temporary"

def test_slot(slotted):
    assert getattr(slotted, "enabled", False)

def test_nested(nested):
    assert nested["x"]["enabled"]

def test_buffer(buffer_state):
    assert buffer_state["data"] == b"y"

def test_private(private_state):
    assert private_state["enabled"]

def test_default(defaults):
    assert defaults.get("enabled")
"#,
    );
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    let mut cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        env_overrides: [
            ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into()),
            (
                "PYRN_TEST_TEMPORARY_MODE".into(),
                pyrn_runner::ENV_REMOVE_SENTINEL.into(),
            ),
        ]
        .into(),
        ..RunConfig::default()
    };
    let mut checks = Vec::new();
    for (mutate, read) in [
        ("test_patch", "test_env"),
        ("test_replace", "test_alt_env"),
        ("test_mutate", "test_object"),
        ("test_mutate_slot", "test_slot"),
        ("test_mutate_nested", "test_nested"),
        ("test_mutate_buffer", "test_buffer"),
        ("test_mutate_private", "test_private"),
        ("test_mutate_default", "test_default"),
    ] {
        let read = format!("test_mutate.py::{read}");
        // The second case sees the first case's change inside one invocation.
        cfg.targets = vec![format!("test_mutate.py::{mutate}"), read.clone()];
        let same = execute_via_daemon(&cfg).await.unwrap();
        let dirty = read_pid_set(&pids);
        cfg.targets = vec![read];
        let next = execute_via_daemon(&cfg).await.unwrap();
        let fresh = read_pid_set(&pids);
        let repeat = execute_via_daemon(&cfg).await.unwrap();
        let warm = read_pid_set(&pids);
        checks.push((mutate, same, dirty, next, fresh, repeat, warm));
    }
    stop_daemon(&repo, &cache, &python, handle).await;
    for (mutate, same, dirty, next, fresh, repeat, warm) in checks {
        assert_eq!(same.passed, 2, "{same:?}");
        assert_eq!(dirty.len(), 1);
        assert_eq!(fresh.len(), 1);
        assert_ne!(fresh, dirty, "dirty worker was reused after {mutate}");
        assert_eq!(warm, fresh, "unchanged request replaced a healthy worker");
        for report in [next, repeat] {
            assert_eq!((report.exit_code, report.failed), (1, 1), "{report:?}");
        }
    }
}

#[tokio::test]
async fn warm_daemon_sets_xdist_worker_id_before_conftest_import_and_reloads_opt_out() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let pid_dir = tmp.path().join("pids");
    fs::create_dir_all(&pid_dir).expect("pid dir");
    write_rel(&repo, ".pyrn.toml", "[runner]\nxdist_worker_id = true\n");
    write_rel(
        &repo,
        "conftest.py",
        r#"import os
from pathlib import Path
import pytest

WORKER = os.environ["PYRN_WORKER_ID"]
XDIST = os.environ.get("PYTEST_XDIST_WORKER")
assert "PYTEST_XDIST_WORKER_COUNT" not in os.environ
assert "PYTEST_XDIST_TESTRUNUID" not in os.environ

@pytest.fixture
def worker_identity():
    assert WORKER == os.environ["PYRN_WORKER_ID"]
    assert XDIST == os.environ.get("PYTEST_XDIST_WORKER")
    (Path(__file__).parent.parent / "pids" / "worker.pid").write_text(str(os.getpid()))
    return WORKER, XDIST
"#,
    );
    write_rel(
        &repo,
        "test_worker.py",
        r#"def test_enabled(worker_identity):
    worker, xdist = worker_identity
    assert worker.startswith("w0-")
    assert xdist == "gw0"

def test_disabled(worker_identity):
    worker, xdist = worker_identity
    assert worker.startswith("w0-")
    assert xdist is None
"#,
    );
    let handle = start_daemon(&repo, &cache, &python, 1).await;
    let mut cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["test_worker.py::test_enabled".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        env_overrides: [
            ("PYTEST_XDIST_WORKER".to_owned(), "gw99".to_owned()),
            ("PYTEST_XDIST_WORKER_COUNT".to_owned(), "100".to_owned()),
            ("PYTEST_XDIST_TESTRUNUID".to_owned(), "outer".to_owned()),
        ]
        .into(),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    let first = execute_via_daemon(&cfg).await.expect("first run");
    let first_pids = read_pid_set(&pid_dir);
    let warm = execute_via_daemon(&cfg).await.expect("warm run");
    let warm_pids = read_pid_set(&pid_dir);
    write_rel(&repo, ".pyrn.toml", "[runner]\nxdist_worker_id = false\n");
    cfg.targets = vec!["test_worker.py::test_disabled".to_owned()];
    let disabled = execute_via_daemon(&cfg).await.expect("run after opt-out");
    let disabled_pids = read_pid_set(&pid_dir);
    stop_daemon(&repo, &cache, &python, handle).await;

    for report in [first, warm, disabled] {
        assert_eq!(report.exit_code, 0, "{report:?}");
        assert_eq!(report.passed, 1, "{report:?}");
    }
    assert_eq!(first_pids.len(), 1);
    assert_eq!(warm_pids, first_pids, "same configuration stays warm");
    assert_eq!(disabled_pids.len(), 1);
    assert_ne!(disabled_pids, warm_pids, "opt-out must recycle the worker");
}

#[tokio::test]
async fn warm_daemon_seeds_subdir_conftest_with_pytest_plugins_and_addoption() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let pid_dir = tmp.path().join("pids");
    fs::create_dir_all(&pid_dir).expect("pid dir");

    write_rel(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_rel(&repo, "scripts/__init__.py", "");
    write_rel(
        &repo,
        "scripts/local_plug.py",
        r#"def pytest_addoption(parser):
    parser.addoption("--demo-flag", action="store_true", default=False)

def pytest_configure(config):
    # Must succeed: pytest_addoption had to run during _prepareconfig.
    config._demo_flag_value = bool(config.getoption("demo_flag"))
"#,
    );
    write_rel(&repo, "tests/__init__.py", "");
    write_rel(&repo, "tests/unit/__init__.py", "");
    write_rel(
        &repo,
        "tests/conftest.py",
        r#"import sys
from pathlib import Path
import pytest

ROOT = Path(__file__).parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

pytest_plugins = ("scripts.local_plug",)

@pytest.fixture(scope="package", autouse=True)
def _pkg_guard():
    return "shared-pkg"
"#,
    );
    let pid_dir_lit = pid_dir.to_string_lossy().replace('\\', "\\\\");
    write_rel(
        &repo,
        "tests/unit/test_first.py",
        &format!(
            r#"import os
from pathlib import Path

def test_first_sees_plugin(request):
    assert hasattr(request.config, "_demo_flag_value")
    assert request.config.pluginmanager.has_plugin("scripts.local_plug")
    Path("{pid_dir_lit}").joinpath("first.pid").write_text(str(os.getpid()), encoding="utf-8")
"#
        ),
    );
    write_rel(
        &repo,
        "tests/unit/test_second.py",
        r#"def test_second_sees_plugin(request):
    assert hasattr(request.config, "_demo_flag_value")
    assert request.config.pluginmanager.has_plugin("scripts.local_plug")
"#,
    );
    write_rel(
        &repo,
        "tests/unit/test_flag.py",
        r#"def test_flag_enabled(request):
    assert request.config._demo_flag_value is True
"#,
    );
    write_rel(
        &repo,
        "other/test_other.py",
        r#"def test_other_isolated(request):
    assert not request.config.pluginmanager.has_plugin("scripts.local_plug")
"#,
    );

    let handle = start_daemon(&repo, &cache, &python, 1).await;

    // 1. Two explicit files inside a package grouped into a single WorkUnit.
    let rep1 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec![
            "tests/unit/test_first.py".to_owned(),
            "tests/unit/test_second.py".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("run 1");
    assert_eq!(rep1.exit_code, 0, "{rep1:?}");
    assert_eq!(rep1.passed, 2, "{rep1:?}");
    assert_eq!(
        rep1.pool_ready_ms, 0,
        "expected default tests/conftest.py pre-seeded at daemon boot: {rep1:?}"
    );
    assert!(rep1.collection_errors.is_empty(), "{rep1:?}");
    let pids1 = read_pid_set(&pid_dir);
    assert_eq!(pids1.len(), 1);

    // 2. Subsequent run under the same seeded `tests/conftest.py` stays warm (no pool recycle).
    let rep2 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/unit/test_first.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("run 2");
    assert_eq!(rep2.exit_code, 0, "{rep2:?}");
    assert_eq!(rep2.pool_ready_ms, 0, "expected warm pool reuse: {rep2:?}");
    assert_eq!(read_pid_set(&pid_dir), pids1, "worker PID must stay warm");

    // 3. Default discovery (`targets = []`, `testpaths = ["tests"]`) also reuses the warm seed.
    let rep3 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: Vec::new(),
        keyword: Some("test_first_sees_plugin or test_second_sees_plugin".to_owned()),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("run 3");
    assert_eq!(rep3.exit_code, 0, "{rep3:?}");
    assert_eq!(rep3.passed, 2, "{rep3:?}");
    assert_eq!(rep3.pool_ready_ms, 0, "expected warm pool reuse: {rep3:?}");
    assert_eq!(read_pid_set(&pid_dir), pids1, "worker PID must stay warm");

    // 4. Custom CLI flag registered by `scripts.local_plug.pytest_addoption` works via `--daemon`.
    let rep4 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/unit/test_flag.py".to_owned()],
        extra_pytest_args: vec!["--demo-flag".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("run 4");
    assert_eq!(rep4.exit_code, 0, "{rep4:?}");
    assert_eq!(rep4.passed, 1, "{rep4:?}");

    // 5. Mixed targets (`tests/` + `other/`) on a single worker succeed without recycle loops.
    write_rel(
        &repo,
        "other/test_mixed.py",
        "def test_mixed_ok():\n    assert True\n",
    );
    let rep5 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec![
            "tests/unit/test_first.py".to_owned(),
            "other/test_mixed.py".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("run 5");
    assert_eq!(rep5.exit_code, 0, "{rep5:?}");
    assert_eq!(rep5.passed, 2, "{rep5:?}");
    assert_eq!(rep5.worker_restarts, 0, "{rep5:?}");

    // 6. Switching exclusively to `other/test_other.py` recycles back to root anchor (no leak).
    let rep6 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["other/test_other.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("run 6");
    assert_eq!(rep6.exit_code, 0, "{rep6:?}");
    assert_eq!(rep6.passed, 1, "{rep6:?}");

    stop_daemon(&repo, &cache, &python, handle).await;
}

#[tokio::test]
async fn warm_daemon_seeds_multi_branch_pytest_plugins_and_preserves_non_top_level_error() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");

    write_rel(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_rel(&repo, "plugs/__init__.py", "");
    write_rel(
        &repo,
        "plugs/plug_a.py",
        r#"def pytest_addoption(parser):
    parser.addoption("--opt-a", default="va")

def pytest_configure(config):
    config._opt_a = config.getoption("opt_a")
"#,
    );
    write_rel(
        &repo,
        "plugs/plug_b.py",
        r#"def pytest_addoption(parser):
    parser.addoption("--opt-b", default="vb")

def pytest_configure(config):
    config._opt_b = config.getoption("opt_b")
"#,
    );
    write_rel(
        &repo,
        "pkg_a/conftest.py",
        r#"import sys
from pathlib import Path
ROOT = Path(__file__).parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
pytest_plugins = ("plugs.plug_a",)
"#,
    );
    write_rel(
        &repo,
        "pkg_a/test_a.py",
        "def test_a(request):\n    assert request.config._opt_a == 'va'\n",
    );
    write_rel(
        &repo,
        "pkg_b/conftest.py",
        r#"import sys
from pathlib import Path
ROOT = Path(__file__).parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
pytest_plugins = ("plugs.plug_b",)
"#,
    );
    write_rel(
        &repo,
        "pkg_b/test_b.py",
        "def test_b(request):\n    assert request.config._opt_b == 'vb'\n",
    );
    // `sub` does NOT start with `test*`, so pytest itself rejects `pytest_plugins` when running
    // `pytest tests`, while allowing explicit `pytest tests/sub/test_s.py`.
    write_rel(
        &repo,
        "tests/sub/conftest.py",
        r#"import sys
from pathlib import Path
ROOT = Path(__file__).parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
pytest_plugins = ("plugs.plug_a",)
"#,
    );
    write_rel(
        &repo,
        "tests/sub/test_s.py",
        "def test_s(request):\n    assert request.config._opt_a == 'va'\n",
    );
    write_rel(
        &repo,
        "tests/sub/test_plain.py",
        "def test_plain():\n    assert True\n",
    );

    let handle = start_daemon(&repo, &cache, &python, 2).await;

    // 1. Multi-branch explicit targets seed both `pkg_a/conftest.py` and `pkg_b/conftest.py`.
    let rep_multi = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["pkg_a/test_a.py".to_owned(), "pkg_b/test_b.py".to_owned()],
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("multi-branch run");
    assert_eq!(rep_multi.exit_code, 0, "{rep_multi:?}");
    assert_eq!(rep_multi.passed, 2, "{rep_multi:?}");

    // 2. Reversing target order produces the identical sorted seed set -> warm reuse.
    let rep_rev = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["pkg_b/test_b.py".to_owned(), "pkg_a/test_a.py".to_owned()],
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("reversed multi-branch run");
    assert_eq!(rep_rev.exit_code, 0, "{rep_rev:?}");
    assert_eq!(rep_rev.pool_ready_ms, 0, "{rep_rev:?}");

    // 3. Targeting `tests` directory still rejects non-top-level `tests/sub/conftest.py`
    //    AND surfaces the real pytest error message rather than only `found no collectors`.
    let rep_bad = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("non-top-level run");
    assert_ne!(rep_bad.exit_code, 0, "{rep_bad:?}");
    let joined_errs = rep_bad.collection_errors.join("\n");
    assert!(
        joined_errs.contains("non-top-level conftest"),
        "expected underlying pytest_plugins error in collection_errors, got: {joined_errs}"
    );

    // 4. Targeting `tests/sub/test_s.py` explicitly seeds `tests/sub/conftest.py` and passes.
    let rep_explicit = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/sub/test_s.py".to_owned()],
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("explicit sub target run");
    assert_eq!(rep_explicit.exit_code, 0, "{rep_explicit:?}");
    assert_eq!(rep_explicit.passed, 1, "{rep_explicit:?}");

    // 5. `--noconftest` bypasses initial conftest seeding cleanly.
    let rep_no_cf = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/sub/test_plain.py".to_owned()],
        extra_pytest_args: vec!["--noconftest".to_owned()],
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("noconftest run");
    assert_eq!(rep_no_cf.exit_code, 0, "{rep_no_cf:?}");
    assert_eq!(rep_no_cf.passed, 1, "{rep_no_cf:?}");

    stop_daemon(&repo, &cache, &python, handle).await;
}

#[tokio::test]
async fn warm_daemon_boots_when_broken_subdir_conftest_declares_pytest_plugins() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");

    write_rel(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_rel(
        &repo,
        "tests/conftest.py",
        "pytest_plugins = ('missing_plugin_must_not_load_at_boot',)\nraise RuntimeError('broken')\n",
    );
    write_rel(
        &repo,
        "other/test_ok.py",
        "def test_ok():\n    assert True\n",
    );

    let handle = start_daemon(&repo, &cache, &python, 1).await;

    let rep = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["other/test_ok.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("unrelated run");
    assert_eq!(rep.exit_code, 0, "{rep:?}");
    assert_eq!(rep.passed, 1, "{rep:?}");
    assert_eq!(rep.pool_ready_ms, 0, "{rep:?}");

    stop_daemon(&repo, &cache, &python, handle).await;
}

#[tokio::test]
async fn warm_daemon_reuses_pool_across_addoption_boot_and_hypothesis_storage_writes() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let pid_dir = tmp.path().join("pids");
    fs::create_dir_all(&pid_dir).expect("pid dir");

    write_rel(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_rel(
        &repo,
        "tests/conftest.py",
        r#"def pytest_addoption(parser):
    parser.addoption("--custom-opt", action="store_true", default=False)
"#,
    );
    write_rel(&repo, "data/marker.txt", "v1\n");
    let pid_dir_lit = pid_dir.to_string_lossy().replace('\\', "\\\\");
    write_rel(
        &repo,
        "tests/test_hyp_churn.py",
        &format!(
            r#"import os
import secrets
from pathlib import Path

def test_writes_hypothesis_runtime_artifacts(request):
    assert request.config.getoption("custom_opt") is False
    tmp_dir = Path(".hypothesis") / "tmp"
    const_dir = Path(".hypothesis") / "constants"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    const_dir.mkdir(parents=True, exist_ok=True)
    # Mirror Hypothesis charmap/constants cache churn on every run.
    (tmp_dir / f"tmp_{{secrets.token_hex(4)}}").write_bytes(b"codec-interval")
    (const_dir / f"c_{{secrets.token_hex(4)}}").write_bytes(b"ast-constants")
    Path("{pid_dir_lit}").joinpath("worker.pid").write_text(str(os.getpid()), encoding="utf-8")
"#
        ),
    );

    let handle = start_daemon(&repo, &cache, &python, 1).await;

    let mut first_pids = BTreeSet::new();
    for run_idx in 1..=3 {
        let rep = execute_via_daemon(&RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: Vec::new(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        })
        .await
        .expect("daemon run");
        assert_eq!(rep.exit_code, 0, "run {run_idx}: {rep:?}");
        assert_eq!(rep.passed, 1, "run {run_idx}: {rep:?}");
        assert_eq!(
            rep.pool_ready_ms, 0,
            "run {run_idx} unexpectedly recycled warm pool: {rep:?}"
        );
        let pids = read_pid_set(&pid_dir);
        assert_eq!(pids.len(), 1, "run {run_idx}: expected 1 worker PID");
        if run_idx == 1 {
            first_pids = pids;
        } else {
            assert_eq!(
                pids, first_pids,
                "run {run_idx} must reuse the same warm worker PID across .hypothesis writes"
            );
        }
    }

    // Editing a real repository file still triggers a full pool recycle (new worker PID).
    write_rel(&repo, "data/marker.txt", "v2-updated\n");
    let rep_after_edit = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: Vec::new(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon run after repo edit");
    assert_eq!(rep_after_edit.exit_code, 0, "{rep_after_edit:?}");
    let pids_after_edit = read_pid_set(&pid_dir);
    assert_eq!(pids_after_edit.len(), 1);
    assert_ne!(
        pids_after_edit, first_pids,
        "editing a real repo file must still recycle the warm worker pool"
    );

    stop_daemon(&repo, &cache, &python, handle).await;
}
