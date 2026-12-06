//! Worker protocol, parity, soundness, and tracing regression tests for `pyrn_worker.py`.

use pyrn_runner::{ExecVerdict, RunConfig, SlotRole, TestOutcome, execute_cold_run};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn find_test_python() -> Option<String> {
    if let Ok(p) = std::env::var("PYRN_TEST_PYTHON")
        && !p.is_empty()
    {
        return Some(p);
    }
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(venv) = std::env::var("VIRTUAL_ENV") {
        let base = PathBuf::from(venv);
        for rel in [
            Path::new("Scripts").join("python.exe"),
            Path::new("bin").join("python"),
        ] {
            let cand = base.join(rel);
            if cand.is_file() {
                candidates.push(cand.to_string_lossy().into_owned());
            }
        }
    }
    candidates.push("python".to_owned());
    candidates.push("python3".to_owned());
    for cand in candidates {
        if (cand.contains('\\') || cand.contains('/')) && !Path::new(&cand).is_file() {
            continue;
        }
        let ok = Command::new(&cand)
            .args(["-c", "import pytest"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Some(cand);
        }
    }
    None
}

#[tokio::test]
async fn subtests_unittest_and_pytest9_fixture_fail_with_tracebacks() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_subtests.py"),
        r#"import unittest

class SubTestCase(unittest.TestCase):
    def test_unittest_subtest_failure(self):
        for i in range(3):
            with self.subTest(i=i):
                self.assertNotEqual(i, 1, "subtest i=1 must fail")

def test_pytest_subtests_fixture(subtests):
    for i in range(3):
        with subtests.test(msg="check", i=i):
            assert i != 2, "native subtest 2 must fail"
"#,
    )
    .unwrap();

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cfg = RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_subtests.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    let rep = execute_cold_run(&cfg).await.expect("subtest run");
    assert_ne!(rep.exit_code, 0, "subtest failures must fail the run");

    let ut = rep
        .results
        .iter()
        .find(|r| r.nodeid.ends_with("test_unittest_subtest_failure"))
        .expect("unittest subtest result");
    assert_eq!(
        ut.outcome,
        TestOutcome::Failed,
        "unittest.TestCase.subTest failure must not silently pass: {:?}",
        ut
    );
    let ut_lr = ut.longrepr.as_deref().unwrap_or("");
    assert!(
        ut_lr.contains("subtest i=1 must fail"),
        "expected unittest subtest traceback, got:\n{ut_lr}"
    );

    let pt = rep
        .results
        .iter()
        .find(|r| r.nodeid.ends_with("test_pytest_subtests_fixture"))
        .expect("pytest subtests result");
    assert_eq!(pt.outcome, TestOutcome::Failed);
    let pt_lr = pt.longrepr.as_deref().unwrap_or("");
    assert!(
        pt_lr.contains("native subtest 2 must fail"),
        "expected pytest 9 subtests assertion traceback, got:\n{pt_lr}"
    );
}

#[tokio::test]
async fn project_addopts_preserved_while_stripping_conflicting_worker_flags() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests/pkg_a")).unwrap();
    fs::create_dir_all(repo.join("tests/pkg_b")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        r#"[tool.pytest.ini_options]
addopts = "-n auto --cov=pkg --junitxml=shared_report.xml --junit-xml shared_report_2.xml --strict-markers -m 'not slow' --import-mode=importlib"
markers = [
    "slow: slow tests",
]
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/pkg_a/test_views.py"),
        r#"import pytest

def test_fast_a():
    assert 1 + 1 == 2

@pytest.mark.slow
def test_slow_must_be_deselected():
    assert False, "addopts -m 'not slow' was ignored!"
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/pkg_b/test_views.py"),
        r#"def test_fast_b():
    assert 2 + 2 == 4
"#,
    )
    .unwrap();

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec![
            "tests/pkg_a/test_views.py".to_owned(),
            "tests/pkg_b/test_views.py".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    let rep = execute_cold_run(&cfg).await.expect("addopts run");
    assert_eq!(
        rep.exit_code, 0,
        "expected pass with addopts preserved: results={:?}, collect_errors={:?}",
        rep.results, rep.collection_errors
    );
    assert_eq!(rep.passed, 2);
    assert_eq!(rep.deselected, 1);
    assert!(
        !repo.join("shared_report.xml").exists() && !repo.join("shared_report_2.xml").exists(),
        "workers must strip --junitxml / --junit-xml from addopts rather than clobbering shared output files"
    );

    // Verify --strict-markers from addopts rejects unregistered markers during collection.
    fs::write(
        repo.join("tests/test_bad_marker.py"),
        r#"import pytest

@pytest.mark.unregistered_custom_marker
def test_bad():
    assert True
"#,
    )
    .unwrap();
    let cfg_bad = RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_bad_marker.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let rep_bad = execute_cold_run(&cfg_bad)
        .await
        .expect("strict markers run");
    assert_ne!(
        rep_bad.exit_code, 0,
        "--strict-markers in addopts must fail collection on unknown marker"
    );
    assert!(
        !rep_bad.collection_errors.is_empty(),
        "expected collection error for unknown marker: {:?}",
        rep_bad
    );
}

#[tokio::test]
async fn fast_path_parity_class_autouse_static_classmethod_env_and_hooks() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_fp_parity.py"),
        r#"import os
import pytest

def test_sees_pytest_current_test():
    val = os.environ.get("PYTEST_CURRENT_TEST")
    assert val is not None
    assert "test_sees_pytest_current_test" in val
    assert "(call)" in val

class TestClassAutouse:
    flag = False

    @pytest.fixture(autouse=True)
    def _set_flag(self):
        self.flag = True

    def test_uses_self_flag(self):
        assert self.flag is True

class TestStaticAndClassMethod:
    @staticmethod
    def test_static():
        assert 1 + 1 == 2

    @classmethod
    def test_classmethod(cls):
        assert cls is TestStaticAndClassMethod
"#,
    )
    .unwrap();

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cfg = RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_fp_parity.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        fast_path: true,
        ..RunConfig::default()
    };
    let rep = execute_cold_run(&cfg).await.expect("fast-path parity run");
    assert_eq!(
        rep.exit_code, 0,
        "all fast-path parity tests must pass: {:?}",
        rep.results
    );
    assert_eq!(rep.passed, 4);
}

#[tokio::test]
async fn pytest_exit_aborts_remaining_tests_in_fast_and_full_path() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    let marker_file = tmp.path().join("second_ran.flag");
    let marker_repr = serde_json::to_string(&marker_file.to_string_lossy().into_owned()).unwrap();
    fs::write(
        repo.join("tests/test_exit_abort.py"),
        format!(
            r#"from pathlib import Path
import pytest

FLAG = Path({marker_repr})

def test_1_exit():
    pytest.exit("fatal stop")

def test_2_must_never_run():
    FLAG.write_text("ran", encoding="utf-8")
    assert True
"#
        ),
    )
    .unwrap();

    for fast_path in [true, false] {
        let _ = fs::remove_file(&marker_file);
        let cache_dir = tempfile::tempdir().expect("cache dir");
        let cfg = RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_exit_abort.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            fast_path,
            ..RunConfig::default()
        };
        let rep = execute_cold_run(&cfg).await.expect("pytest.exit run");
        assert_ne!(
            rep.exit_code, 0,
            "fast_path={fast_path}: pytest.exit must fail"
        );
        assert!(
            !marker_file.exists(),
            "fast_path={fast_path}: test_2_must_never_run executed after pytest.exit()!"
        );
        assert!(
            !rep.results
                .iter()
                .any(|r| r.nodeid.ends_with("test_2_must_never_run")),
            "fast_path={fast_path}: test_2_must_never_run should not appear in results: {:?}",
            rep.results
        );
    }
}

#[tokio::test]
async fn surrogates_chdir_reset_and_sessionfinish_exitstatus() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("data.txt"), "hello-from-root\n").unwrap();

    // 1. Surrogate characters in exception & stdout must not crash the worker.
    fs::write(
        repo.join("tests/test_surrogate.py"),
        r#"def test_lone_surrogate_failure():
    print("bad\udcffstdout")
    raise AssertionError("surrogate\ud800msg")
"#,
    )
    .unwrap();
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep_surrogate = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_surrogate.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("surrogate run");
    assert_eq!(
        rep_surrogate.crashed, 0,
        "worker must not crash on surrogates"
    );
    assert_eq!(rep_surrogate.failed, 1);
    assert!(
        rep_surrogate.results[0]
            .longrepr
            .as_deref()
            .unwrap_or("")
            .contains("surrogate"),
        "expected traceback preserved: {:?}",
        rep_surrogate.results
    );

    // 2. os.chdir() in Unit 1 must be reset before Unit 2 collection/execution.
    fs::write(
        repo.join("tests/test_1_chdir.py"),
        r#"import os

def test_chdir_away(tmp_path):
    os.chdir(tmp_path)
    assert os.getcwd() == str(tmp_path)
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_2_relative.py"),
        r#"from pathlib import Path

DATA = Path("data.txt").read_text(encoding="utf-8").strip()

def test_sees_root_data():
    assert DATA == "hello-from-root"
"#,
    )
    .unwrap();
    let rep_cwd = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec![
            "tests/test_1_chdir.py".to_owned(),
            "tests/test_2_relative.py".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("chdir reset run");
    assert_eq!(
        rep_cwd.exit_code, 0,
        "chdir must reset between units: results={:?}, collect_errors={:?}",
        rep_cwd.results, rep_cwd.collection_errors
    );
    assert_eq!(rep_cwd.passed, 2);

    // 3. pytest_sessionfinish receives actual exitstatus (0 on pass, 1 on fail).
    let status_log = tmp.path().join("sessionfinish_status.txt");
    let status_repr = serde_json::to_string(&status_log.to_string_lossy().into_owned()).unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        format!(
            r#"from pathlib import Path

def pytest_sessionfinish(session, exitstatus):
    Path({status_repr}).write_text(str(int(exitstatus)), encoding="utf-8")
"#
        ),
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_sf_pass.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_sf_fail.py"),
        "def test_bad():\n    assert False\n",
    )
    .unwrap();

    let rep_pass = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_sf_pass.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("sf pass");
    assert_eq!(rep_pass.verdict, ExecVerdict::Pass);
    assert_eq!(fs::read_to_string(&status_log).unwrap().trim(), "0");

    let rep_fail = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_sf_fail.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("sf fail");
    assert_ne!(rep_fail.exit_code, 0);
    assert_eq!(fs::read_to_string(&status_log).unwrap().trim(), "1");
}

#[tokio::test]
async fn tracing_symbol_granularity_listdir_root_pycache_and_m11_soundness() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::create_dir_all(repo.join("tests/fixtures")).unwrap();

    let ext_file = tmp.path().join("outside_secret.txt");
    fs::write(&ext_file, "external-v1\n").unwrap();
    let ext_repr = serde_json::to_string(&ext_file.to_string_lossy().into_owned()).unwrap();

    fs::write(repo.join("pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.join("pkg/cfg.py"),
        "import os\nIMPORT_FLAG = os.getenv('PYRN_IMPORT_ENV_PROBE', 'default')\n",
    )
    .unwrap();
    fs::write(repo.join("tests/fixtures/seed.txt"), "seed-v1\n").unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        r#"import os

def pytest_generate_tests(metafunc):
    if "gen_val" in metafunc.fixturenames:
        raw = os.getenv("PYRN_GEN_ENV_PROBE", "1")
        metafunc.parametrize("gen_val", [int(raw)])
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_trace_all.py"),
        format!(
            r#"import os
from pathlib import Path
from pkg.cfg import IMPORT_FLAG

IMPORT_SEED = Path("tests/fixtures/seed.txt").read_text(encoding="utf-8").strip()
EXT_PATH = Path({ext_repr})

def helper_symbol():
    return IMPORT_FLAG + ":" + IMPORT_SEED

def test_first_symbol_and_root_listdir(gen_val):
    _ = os.environ.get("PYTHONPYCACHEPREFIX")
    _ = os.listdir(".")
    assert gen_val == 1
    assert helper_symbol().endswith(":seed-v1")

def test_second_symbol_not_dropped():
    assert helper_symbol().endswith(":seed-v1")

def test_reads_external_file():
    assert EXT_PATH.read_text(encoding="utf-8").strip() == "external-v1"
"#
        ),
    )
    .unwrap();

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_trace_all.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        trace: true,
        trace_granularity: "symbol".to_owned(),
        trace_symbols: false,
        ..RunConfig::default()
    })
    .await
    .expect("trace run");
    assert_eq!(rep.exit_code, 0, "unexpected failures: {:?}", rep.results);

    let t1 = rep
        .traces
        .iter()
        .find(|t| t.nodeid.contains("test_first_symbol_and_root_listdir"))
        .expect("trace 1");
    let t2 = rep
        .traces
        .iter()
        .find(|t| t.nodeid.ends_with("test_second_symbol_not_dropped"))
        .expect("trace 2");
    let t3 = rep
        .traces
        .iter()
        .find(|t| t.nodeid.ends_with("test_reads_external_file"))
        .expect("trace 3");

    // M-29p2: --trace-granularity symbol populates executed_symbols AND keeps executed_py_files on test 2
    assert!(
        t1.executed_symbols
            .iter()
            .any(|s| s.contains("helper_symbol")),
        "expected executed_symbols populated on test 1: {:?}",
        t1.executed_symbols
    );
    assert!(
        t2.executed_py_files
            .iter()
            .any(|f| f.ends_with("test_trace_all.py")),
        "expected executed_py_files NOT dropped on test 2 under symbol granularity: {:?}",
        t2.executed_py_files
    );
    assert!(
        t2.executed_symbols
            .iter()
            .any(|s| s.contains("helper_symbol")),
        "expected executed_symbols populated on test 2: {:?}",
        t2.executed_symbols
    );

    // M-50p1: os.listdir(".") recorded as "."
    assert!(
        t1.listed_dirs.iter().any(|d| d == "."),
        "expected '.' in listed_dirs: {:?}",
        t1.listed_dirs
    );

    // M-31: PYTHONPYCACHEPREFIX excluded from env_vars_read
    assert!(
        !t1.env_vars_read.contains("PYTHONPYCACHEPREFIX"),
        "PYTHONPYCACHEPREFIX must be ignored: {:?}",
        t1.env_vars_read
    );

    // M-11: import-time & collection-time env vars and repo file reads captured
    assert!(
        t1.env_vars_read.contains("PYRN_IMPORT_ENV_PROBE"),
        "expected import-time env var captured: {:?}",
        t1.env_vars_read
    );
    assert!(
        t1.env_vars_read.contains("PYRN_GEN_ENV_PROBE"),
        "expected pytest_generate_tests env var captured: {:?}",
        t1.env_vars_read
    );
    assert!(
        t1.read_assets
            .iter()
            .any(|a| a == "tests/fixtures/seed.txt"),
        "expected import-time repo file read captured: {:?}",
        t1.read_assets
    );
    assert!(
        !t1.taint_reasons
            .iter()
            .any(|r| r == "dynamic:external_file_read"),
        "pure repo test must NOT be falsely tainted as external_file_read: {:?}",
        t1.taint_reasons
    );

    // M-11: external file read outside repo root taints the test
    assert!(
        t3.taint_reasons
            .iter()
            .any(|r| r == "dynamic:external_file_read"),
        "external file read must taint test: {:?}",
        t3.taint_reasons
    );
}

#[test]
fn worker_shutdown_surfaces_session_teardown_error_and_exits_nonzero() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        r#"import pytest

@pytest.fixture(scope="session")
def failing_session_resource():
    yield "ok"
    raise RuntimeError("SESSION FINALIZER FAILURE!")
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_sess.py"),
        r#"def test_uses_session(failing_session_resource):
    assert failing_session_resource == "ok"
"#,
    )
    .unwrap();

    let worker_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("python")
        .join("pyrn_worker.py");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    let cfg_json = serde_json::json!({
        "host": "127.0.0.1",
        "port": port,
        "auth_token": "tok-m03",
        "worker_id": "w0",
        "lane": "hermetic",
        "project_root": repo.to_string_lossy(),
    })
    .to_string();

    let mut child = Command::new(&python)
        .arg(&worker_script)
        .arg(&cfg_json)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pyrn_worker.py");

    let (stream, _) = listener.accept().expect("accept worker");
    let mut writer = stream.try_clone().expect("clone stream");
    let mut reader = BufReader::new(stream);

    // 1. Read hello
    let mut line = String::new();
    reader.read_line(&mut line).expect("read hello");
    assert!(line.contains("\"event\":\"hello\""), "got: {line}");

    // 2. Run unit that activates the session fixture
    let run_cmd = serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u0",
        "paths": ["tests/test_sess.py"],
    });
    writeln!(writer, "{run_cmd}").unwrap();
    writer.flush().unwrap();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read event");
        assert!(n > 0, "unexpected EOF before unit_done");
        if line.contains("\"event\":\"unit_done\"") {
            break;
        }
    }

    // 3. Send shutdown and drain events until EOF
    writeln!(writer, "{{\"cmd\":\"shutdown\"}}").unwrap();
    writer.flush().unwrap();

    let mut saw_teardown_error = false;
    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read shutdown event");
        if n == 0 {
            break;
        }
        if line.contains("\"event\":\"worker_error\"")
            && line.contains("session teardown error")
            && line.contains("SESSION FINALIZER FAILURE!")
        {
            saw_teardown_error = true;
        }
    }

    let status = child.wait().expect("wait worker");
    assert!(
        saw_teardown_error,
        "worker must emit worker_error on session fixture teardown failure"
    );
    assert!(
        !status.success(),
        "worker must exit non-zero when session fixture teardown fails, got: {status}"
    );
}

#[tokio::test]
async fn session_fixture_in_tests_conftest_runs_once_per_worker_across_units() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    let log_path = tmp.path().join("fixture_lifecycle.log");
    let log_repr = serde_json::to_string(&log_path.to_string_lossy().into_owned()).unwrap();

    fs::write(
        repo.join("tests/conftest.py"),
        format!(
            r#"from pathlib import Path
import pytest

LOG = Path({log_repr})

def _rec(event: str) -> None:
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(event + "\n")

@pytest.fixture(scope="session", autouse=True)
def autouse_sess():
    _rec("autouse_sess:setup")
    yield "auto"
    _rec("autouse_sess:teardown")

@pytest.fixture(scope="session")
def shared_sess():
    _rec("shared_sess:setup")
    yield {{"token": "singleton"}}
    _rec("shared_sess:teardown")

@pytest.fixture(scope="function")
def per_func():
    _rec("per_func:setup")
    yield 1
    _rec("per_func:teardown")
"#
        ),
    )
    .unwrap();

    let mut targets = Vec::new();
    for idx in 1..=5 {
        let rel = format!("tests/test_unit_{idx}.py");
        fs::write(
            repo.join(&rel),
            format!(
                r#"def test_u{idx}(shared_sess, per_func):
    assert shared_sess["token"] == "singleton"
    assert per_func == 1
"#
            ),
        )
        .unwrap();
        targets.push(rel);
    }

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("session fixture run");

    assert_eq!(rep.exit_code, 0, "unexpected failures: {:?}", rep.results);
    assert_eq!(rep.passed, 5);

    let lines: Vec<String> = fs::read_to_string(&log_path)
        .expect("lifecycle log")
        .lines()
        .map(str::to_owned)
        .collect();
    let count = |ev: &str| lines.iter().filter(|l| l.as_str() == ev).count();

    assert_eq!(
        count("shared_sess:setup"),
        1,
        "tests/conftest.py session fixture must setup once per worker, got: {lines:?}"
    );
    assert_eq!(
        count("shared_sess:teardown"),
        1,
        "tests/conftest.py session fixture must teardown once per worker, got: {lines:?}"
    );
    assert_eq!(
        count("autouse_sess:setup"),
        1,
        "tests/conftest.py autouse session fixture must setup once per worker, got: {lines:?}"
    );
    assert_eq!(
        count("autouse_sess:teardown"),
        1,
        "tests/conftest.py autouse session fixture must teardown once per worker, got: {lines:?}"
    );
    assert_eq!(
        count("per_func:setup"),
        5,
        "function-scoped fixture must still run per test, got: {lines:?}"
    );
}

#[tokio::test]
async fn sibling_subdirectory_conftest_isolation_preserved_with_session_caching() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests/sub_a")).unwrap();
    fs::create_dir_all(repo.join("tests/sub_b")).unwrap();
    let log_path = tmp.path().join("sibling_sess.log");
    let log_repr = serde_json::to_string(&log_path.to_string_lossy().into_owned()).unwrap();

    fs::write(
        repo.join("tests/sub_a/conftest.py"),
        format!(
            r#"from pathlib import Path
import pytest

LOG = Path({log_repr})

@pytest.fixture(scope="session")
def scope_owner():
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write("sub_a\n")
    return "sub_a"

@pytest.fixture(autouse=True)
def _marker_a(monkeypatch):
    monkeypatch.setenv("SIBLING_ACTIVE", "A")
"#
        ),
    )
    .unwrap();
    fs::write(
        repo.join("tests/sub_b/conftest.py"),
        format!(
            r#"from pathlib import Path
import pytest

LOG = Path({log_repr})

@pytest.fixture(scope="session")
def scope_owner():
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write("sub_b\n")
    return "sub_b"

@pytest.fixture(autouse=True)
def _marker_b(monkeypatch):
    monkeypatch.setenv("SIBLING_ACTIVE", "B")
"#
        ),
    )
    .unwrap();

    for idx in 1..=2 {
        fs::write(
            repo.join(format!("tests/sub_a/test_a{idx}.py")),
            r#"import os

def test_a(scope_owner):
    assert scope_owner == "sub_a"
    assert os.environ.get("SIBLING_ACTIVE") == "A"
"#,
        )
        .unwrap();
        fs::write(
            repo.join(format!("tests/sub_b/test_b{idx}.py")),
            r#"import os

def test_b(scope_owner):
    assert scope_owner == "sub_b"
    assert os.environ.get("SIBLING_ACTIVE") == "B"
"#,
        )
        .unwrap();
    }

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec![
            "tests/sub_a/test_a1.py".to_owned(),
            "tests/sub_b/test_b1.py".to_owned(),
            "tests/sub_a/test_a2.py".to_owned(),
            "tests/sub_b/test_b2.py".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("sibling conftest run");

    assert_eq!(rep.exit_code, 0, "unexpected failures: {:?}", rep.results);
    assert_eq!(rep.passed, 4);

    let lines: Vec<String> = fs::read_to_string(&log_path)
        .expect("sibling log")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines.iter().filter(|l| l.as_str() == "sub_a").count(),
        1,
        "sub_a session fixture must run once across test_a1/test_a2: {lines:?}"
    );
    assert_eq!(
        lines.iter().filter(|l| l.as_str() == "sub_b").count(),
        1,
        "sub_b session fixture must run once across test_b1/test_b2: {lines:?}"
    );
}

#[tokio::test]
async fn targeted_collection_filter_preserves_packages_nested_conftests_and_nodeids() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests/nested")).unwrap();
    fs::write(repo.join("tests/__init__.py"), "").unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef base_val():\n    return 10\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/nested/conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef nested_val():\n    return 5\n",
    )
    .unwrap();

    let mut targets = Vec::new();
    for i in 0..30 {
        let rel = format!("tests/test_s{i:02}.py");
        fs::write(
            repo.join(&rel),
            format!(
                "def test_val(base_val):\n    assert base_val + {i} == {}\n",
                10 + i
            ),
        )
        .unwrap();
        targets.push(rel);
    }
    fs::write(
        repo.join("tests/nested/test_n.py"),
        "def test_nested(base_val, nested_val):\n    assert base_val + nested_val == 15\n",
    )
    .unwrap();
    targets.push("tests/nested/test_n.py".to_owned());

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("targeted collect run");
    assert_eq!(rep.exit_code, 0, "unexpected failures: {:?}", rep.results);
    assert_eq!(rep.passed, 31);

    // Single nodeid selector still works cleanly through pytest_ignore_collect.
    let rep_one = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_s07.py::test_val".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("single nodeid run");
    assert_eq!(rep_one.exit_code, 0);
    assert_eq!(rep_one.passed, 1);
    assert_eq!(rep_one.results.len(), 1);
}

#[tokio::test]
async fn addopts_maxfail_counts_each_failure_once_on_full_and_fast_path() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\naddopts = \"--maxfail=3\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_maxfail_count.py"),
        r#"def test_fail_1():
    assert False, "f1"

def test_fail_2():
    assert False, "f2"

def test_fail_3():
    assert False, "f3"

def test_fail_4():
    assert False, "f4"

def test_fail_5():
    assert False, "f5"
"#,
    )
    .unwrap();

    for fast_path in [false, true] {
        let cache_dir = tempfile::tempdir().expect("cache dir");
        let rep = execute_cold_run(&RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_maxfail_count.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            fast_path,
            ..RunConfig::default()
        })
        .await
        .expect("addopts maxfail run");

        assert_ne!(rep.exit_code, 0);
        assert_eq!(
            rep.failed, 3,
            "fast_path={fast_path}: addopts --maxfail=3 must stop after exactly 3 failures, not double-count: {:?}",
            rep.results
        );
        assert_eq!(
            rep.results.len(),
            3,
            "fast_path={fast_path}: tests 4 and 5 must not execute after 3 failures: {:?}",
            rep.results
        );
    }
}

#[tokio::test]
async fn aliased_project_root_preserves_session_fixture_and_package_collect() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp dir");
    let real_repo = tmp.path().join("real_package_repo_directory");
    let alias_repo = tmp.path().join("alias_repo");
    fs::create_dir_all(real_repo.join("tests/nested")).unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_repo, &alias_repo).expect("create symlink");
    #[cfg(windows)]
    {
        let st = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &alias_repo.to_string_lossy(),
                &real_repo.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("create junction");
        assert!(st.success(), "mklink /J failed");
    }

    let log_path = tmp.path().join("aliased_sess.log");
    let log_repr = serde_json::to_string(&log_path.to_string_lossy().into_owned()).unwrap();
    fs::write(real_repo.join("tests/__init__.py"), "").unwrap();
    fs::write(
        real_repo.join("tests/conftest.py"),
        format!(
            r#"from pathlib import Path
import pytest

LOG = Path({log_repr})

@pytest.fixture(scope="session")
def shared_pkg_sess():
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write("setup\n")
    yield "pkg-ok"
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write("teardown\n")
"#
        ),
    )
    .unwrap();
    fs::write(
        real_repo.join("tests/nested/conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef nested_val():\n    return 7\n",
    )
    .unwrap();
    fs::write(
        real_repo.join("tests/test_p1.py"),
        "def test_p1(shared_pkg_sess):\n    assert shared_pkg_sess == 'pkg-ok'\n",
    )
    .unwrap();
    fs::write(
        real_repo.join("tests/test_p2.py"),
        "def test_p2(shared_pkg_sess):\n    assert shared_pkg_sess == 'pkg-ok'\n",
    )
    .unwrap();
    fs::write(
        real_repo.join("tests/nested/test_n.py"),
        "def test_n(shared_pkg_sess, nested_val):\n    assert shared_pkg_sess == 'pkg-ok' and nested_val == 7\n",
    )
    .unwrap();

    // 1. End-to-end execute_cold_run through the unresolved alias_repo path.
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: alias_repo.clone(),
        python_exe: python.clone(),
        targets: vec![
            "tests/test_p1.py".to_owned(),
            "tests/test_p2.py".to_owned(),
            "tests/nested/test_n.py".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("aliased root run");
    assert_eq!(
        rep.exit_code, 0,
        "aliased root run failed: results={:?}, collect_errors={:?}",
        rep.results, rep.collection_errors
    );
    assert_eq!(rep.passed, 3);
    let lines: Vec<String> = fs::read_to_string(&log_path)
        .expect("aliased log")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines.iter().filter(|l| l.as_str() == "setup").count(),
        1,
        "session fixture must setup once through aliased root: {lines:?}"
    );
    assert_eq!(
        lines.iter().filter(|l| l.as_str() == "teardown").count(),
        1,
        "session fixture must teardown once through aliased root: {lines:?}"
    );

    // 2. Direct multi-unit worker check passing unresolved alias_repo + alias_repo/tests seed dir.
    let _ = fs::remove_file(&log_path);
    let worker_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("python")
        .join("pyrn_worker.py");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    let cfg_json = serde_json::json!({
        "host": "127.0.0.1",
        "port": port,
        "auth_token": "tok-alias",
        "worker_id": "w0",
        "lane": "hermetic",
        "project_root": alias_repo.to_string_lossy(),
        "conftest_seed_dir": alias_repo.join("tests").to_string_lossy(),
    })
    .to_string();

    let mut child = Command::new(&python)
        .arg(&worker_script)
        .arg(&cfg_json)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn worker");
    let (stream, _) = listener.accept().expect("accept worker");
    let mut writer = stream.try_clone().expect("clone stream");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read hello");

    for (uid, paths) in [
        ("u1", vec!["tests/test_p1.py"]),
        ("u2", vec!["tests/test_p2.py", "tests/nested/test_n.py"]),
    ] {
        let cmd = serde_json::json!({
            "cmd": "run_unit",
            "unit_id": uid,
            "paths": paths,
        });
        writeln!(writer, "{cmd}").unwrap();
        writer.flush().unwrap();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).expect("read event");
            assert!(n > 0, "unexpected EOF on {uid}");
            assert!(
                !line.contains("\"event\":\"unit_collect_error\""),
                "unexpected collect error on {uid}: {line}"
            );
            if line.contains("\"event\":\"unit_done\"") {
                break;
            }
        }
    }
    writeln!(writer, "{{\"cmd\":\"shutdown\"}}").unwrap();
    writer.flush().unwrap();
    let st = child.wait().expect("wait worker");
    assert!(st.success(), "worker exited non-zero: {st}");

    let multi_lines: Vec<String> = fs::read_to_string(&log_path)
        .expect("multi-unit log")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        multi_lines.iter().filter(|l| l.as_str() == "setup").count(),
        1,
        "multi-unit aliased root must setup session fixture exactly once: {multi_lines:?}"
    );
    assert_eq!(
        multi_lines
            .iter()
            .filter(|l| l.as_str() == "teardown")
            .count(),
        1,
        "multi-unit aliased root must teardown session fixture exactly once: {multi_lines:?}"
    );
}

#[tokio::test]
async fn warm_daemon_resets_pytest_exit_and_addopts_maxfail_between_runs() {
    use pyrn_runner::{
        DaemonResponse, DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon,
        serve_daemon,
    };

    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\naddopts = \"--maxfail=2\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_daemon_exit.py"),
        r#"import pytest

def test_1_exit():
    pytest.exit("fatal daemon stop")

def test_2_never():
    assert True
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_daemon_maxfail.py"),
        r#"def test_f1():
    assert False, "f1"

def test_f2():
    assert False, "f2"

def test_f3():
    assert False, "f3"

def test_f4():
    assert False, "f4"
"#,
    )
    .unwrap();

    let daemon_cfg = DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let server_handle = tokio::spawn(async move {
        let _ = serve_daemon(daemon_cfg).await;
    });

    let mut ready = false;
    for _ in 0..60 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(&repo, &python, SlotRole::Agent, Some(cache_dir.path())).await
            && workers_total == 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(ready, "warm daemon failed to start");

    let exit_cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_daemon_exit.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        fast_path: false,
        ..RunConfig::default()
    };

    // Run 1 & Run 2 (unchanged): pytest.exit() must abort AND fail on BOTH runs.
    for attempt in 1..=2 {
        let rep = execute_via_daemon(&exit_cfg)
            .await
            .expect("daemon pytest.exit run");
        assert_ne!(
            rep.exit_code, 0,
            "daemon pytest.exit attempt {attempt} must fail: {:?}",
            rep
        );
        assert_eq!(
            rep.results.len(),
            1,
            "daemon pytest.exit attempt {attempt} must run only test_1_exit: {:?}",
            rep.results
        );
    }

    let maxfail_cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_daemon_maxfail.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        fast_path: false,
        ..RunConfig::default()
    };

    // Run 3 & Run 4 (unchanged): addopts --maxfail=2 must stop at 2 failures on BOTH runs.
    for attempt in 1..=2 {
        let rep = execute_via_daemon(&maxfail_cfg)
            .await
            .expect("daemon maxfail run");
        assert_ne!(
            rep.exit_code, 0,
            "daemon maxfail attempt {attempt} must fail: {:?}",
            rep
        );
        assert_eq!(
            rep.failed, 2,
            "daemon maxfail attempt {attempt} must fail exactly 2 tests: {:?}",
            rep.results
        );
        assert_eq!(
            rep.results.len(),
            2,
            "daemon maxfail attempt {attempt} must stop after 2 failures: {:?}",
            rep.results
        );
    }

    let stop = daemon_stop(&repo, &python, SlotRole::Agent, Some(cache_dir.path()))
        .await
        .expect("daemon stop");
    assert!(matches!(stop, DaemonResponse::Stopped));
    let _ = server_handle.await;
}

#[tokio::test]
async fn xdist_group_marker_registered_under_strict_markers_only_when_xdist_suppressed() {
    let Some(python) = find_test_python() else {
        return;
    };
    let has_real_xdist = Command::new(&python)
        .args([
            "-c",
            "import importlib.metadata as im, importlib.util as iu, sys; \
             ok = iu.find_spec('xdist') is not None and any(ep.name == 'xdist' for ep in im.entry_points(group='pytest11')); \
             sys.exit(0 if ok else 1)",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("xdist_markers_repo");
    fs::create_dir_all(repo.join("tests")).expect("create tests dir");
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\naddopts = \"-n auto --strict-markers -W error\"\n",
    )
    .expect("write pyproject.toml");
    fs::write(
        repo.join("tests/test_xdist_group.py"),
        concat!(
            "import sys\n",
            "import pytest\n",
            "\n",
            "@pytest.mark.xdist_group('g1')\n",
            "def test_positional_group():\n",
            "    assert 'xdist' not in sys.modules\n",
            "\n",
            "@pytest.mark.xdist_group(name='g2')\n",
            "def test_keyword_group():\n",
            "    assert 'xdist' not in sys.modules\n",
            "\n",
            "@pytest.mark.xdist_group\n",
            "def test_bare_group(request):\n",
            "    markers = request.config.getini('markers')\n",
            "    xdist_lines = [\n",
            "        m for m in markers\n",
            "        if m.split(':', 1)[0].split('(', 1)[0].strip() == 'xdist_group'\n",
            "    ]\n",
            "    assert len(xdist_lines) == 1\n",
        ),
    )
    .expect("write test_xdist_group.py");
    fs::write(
        repo.join("tests/test_unknown_marker.py"),
        concat!(
            "import pytest\n",
            "\n",
            "@pytest.mark.unregistered_custom_marker\n",
            "def test_unknown():\n",
            "    assert True\n",
        ),
    )
    .expect("write test_unknown_marker.py");

    let mut active_env = std::collections::BTreeMap::new();
    if !has_real_xdist {
        // Without pytest-xdist installed, `--strict-markers` must still reject `xdist_group`.
        let cache_absent = tmp.path().join("cache_absent");
        let rep_absent = execute_cold_run(&RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_xdist_group.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_absent),
            test_timeout_secs: 20,
            ..RunConfig::default()
        })
        .await
        .expect("run without xdist");
        assert_ne!(
            rep_absent.exit_code, 0,
            "xdist_group must fail --strict-markers when pytest-xdist is absent"
        );
        assert!(
            !rep_absent.collection_errors.is_empty(),
            "expected collection error when pytest-xdist is absent: {:?}",
            rep_absent
        );

        // An unrelated bare `xdist` package with no `pytest11` entry point must NOT register it.
        let bare_site = tmp.path().join("bare_xdist_site");
        fs::create_dir_all(bare_site.join("xdist")).expect("create bare xdist dir");
        fs::write(
            bare_site.join("xdist/__init__.py"),
            "raise AssertionError('bare xdist must not be imported')\n",
        )
        .expect("write bare xdist __init__");
        let mut bare_env = std::collections::BTreeMap::new();
        bare_env.insert(
            "PYTHONPATH".to_owned(),
            bare_site.to_string_lossy().into_owned(),
        );
        let cache_bare = tmp.path().join("cache_bare");
        let rep_bare = execute_cold_run(&RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_xdist_group.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_bare),
            test_timeout_secs: 20,
            env_overrides: bare_env,
            ..RunConfig::default()
        })
        .await
        .expect("run with bare xdist package");
        assert_ne!(
            rep_bare.exit_code, 0,
            "unrelated xdist package without pytest11 entry point must not register xdist_group"
        );
        assert!(!rep_bare.collection_errors.is_empty());

        // Install a synthetic `pytest-xdist` distribution on PYTHONPATH whose module raises if
        // imported, verifying discovery via `pytest11` metadata with zero plugin import.
        let fake_site = tmp.path().join("fake_xdist_site");
        fs::create_dir_all(fake_site.join("xdist")).expect("create fake xdist pkg");
        fs::create_dir_all(fake_site.join("pytest_xdist-3.8.0.dist-info"))
            .expect("create fake dist-info");
        fs::write(
            fake_site.join("xdist/__init__.py"),
            "raise AssertionError('xdist must stay disabled and not be imported')\n",
        )
        .expect("write fake xdist __init__");
        fs::write(
            fake_site.join("xdist/plugin.py"),
            "raise AssertionError('xdist.plugin must stay disabled')\n",
        )
        .expect("write fake xdist plugin");
        fs::write(
            fake_site.join("pytest_xdist-3.8.0.dist-info/METADATA"),
            "Metadata-Version: 2.1\nName: pytest-xdist\nVersion: 3.8.0\n",
        )
        .expect("write fake METADATA");
        fs::write(
            fake_site.join("pytest_xdist-3.8.0.dist-info/entry_points.txt"),
            "[pytest11]\nxdist = xdist.plugin\n",
        )
        .expect("write fake entry_points.txt");
        active_env.insert(
            "PYTHONPATH".to_owned(),
            fake_site.to_string_lossy().into_owned(),
        );
    }

    // 1. With pytest-xdist installed and suppressed by pyrn, `xdist_group` passes `--strict-markers`
    //    and `-W error` with zero collection errors or warnings.
    let rep_ok = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_xdist_group.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_ok")),
        test_timeout_secs: 20,
        env_overrides: active_env.clone(),
        ..RunConfig::default()
    })
    .await
    .expect("run with suppressed xdist");
    assert_eq!(
        rep_ok.exit_code, 0,
        "xdist_group must pass --strict-markers when pyrn disables installed pytest-xdist: results={:?}, errors={:?}",
        rep_ok.results, rep_ok.collection_errors
    );
    assert_eq!(rep_ok.passed, 3);
    assert!(rep_ok.collection_errors.is_empty());

    // 2. Unrelated unknown markers must STILL fail `--strict-markers`.
    let rep_unknown = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_unknown_marker.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_unknown")),
        test_timeout_secs: 20,
        env_overrides: active_env.clone(),
        ..RunConfig::default()
    })
    .await
    .expect("run with unknown marker");
    assert_ne!(
        rep_unknown.exit_code, 0,
        "unrelated unknown marker must still fail --strict-markers"
    );
    assert!(!rep_unknown.collection_errors.is_empty());

    // 3. Explicit user `-p no:xdist` must NOT auto-register `xdist_group`.
    let rep_user_disabled = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_xdist_group.py".to_owned()],
        extra_pytest_args: vec!["-p".to_owned(), "no:xdist".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_user_disabled")),
        test_timeout_secs: 20,
        env_overrides: active_env.clone(),
        ..RunConfig::default()
    })
    .await
    .expect("run with explicit user -p no:xdist");
    assert_ne!(
        rep_user_disabled.exit_code, 0,
        "explicit user -p no:xdist must fail --strict-markers on xdist_group"
    );
    assert!(!rep_user_disabled.collection_errors.is_empty());

    // 4. `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` without explicit `PYTEST_PLUGINS=xdist` matches pytest
    //    by leaving `xdist_group` unregistered.
    let mut no_autoload_env = active_env.clone();
    no_autoload_env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    let rep_no_autoload = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_xdist_group.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_no_autoload")),
        test_timeout_secs: 20,
        env_overrides: no_autoload_env.clone(),
        ..RunConfig::default()
    })
    .await
    .expect("run with PYTEST_DISABLE_PLUGIN_AUTOLOAD=1");
    assert_ne!(
        rep_no_autoload.exit_code, 0,
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 must not auto-register xdist_group"
    );
    assert!(!rep_no_autoload.collection_errors.is_empty());

    // 5. `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` WITH explicit `PYTEST_PLUGINS=xdist` or CLI `-p xdist`
    //    registers it.
    let mut explicit_plugin_env = no_autoload_env.clone();
    explicit_plugin_env.insert("PYTEST_PLUGINS".to_owned(), "xdist".to_owned());
    let rep_explicit = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_xdist_group.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_explicit_plugin")),
        test_timeout_secs: 20,
        env_overrides: explicit_plugin_env,
        ..RunConfig::default()
    })
    .await
    .expect("run with PYTEST_PLUGINS=xdist");
    assert_eq!(
        rep_explicit.exit_code, 0,
        "PYTEST_PLUGINS=xdist under disabled autoload must register xdist_group: results={:?}, errors={:?}",
        rep_explicit.results, rep_explicit.collection_errors
    );
    assert_eq!(rep_explicit.passed, 3);

    let mut explicit_addopts_env = no_autoload_env.clone();
    explicit_addopts_env.insert("PYTEST_ADDOPTS".to_owned(), "-p xdist".to_owned());
    let rep_explicit_addopts = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_xdist_group.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_explicit_addopts_plugin")),
        test_timeout_secs: 20,
        env_overrides: explicit_addopts_env,
        ..RunConfig::default()
    })
    .await
    .expect("run with PYTEST_ADDOPTS=-p xdist under disabled autoload");
    assert_eq!(
        rep_explicit_addopts.exit_code, 0,
        "PYTEST_ADDOPTS=-p xdist under disabled autoload must register xdist_group without importing xdist: results={:?}, errors={:?}",
        rep_explicit_addopts.results, rep_explicit_addopts.collection_errors
    );
    assert_eq!(rep_explicit_addopts.passed, 3);

    if has_real_xdist {
        // Explicit CLI `-p xdist` appears after `-p no:xdist`, so pytest unblocks and loads xdist
        // directly; verify `xdist_group` passes `--strict-markers` without duplicate registration.
        let rep_explicit_cli = execute_cold_run(&RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_xdist_group.py::test_bare_group".to_owned()],
            extra_pytest_args: vec!["-p".to_owned(), "xdist".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(tmp.path().join("cache_explicit_cli_plugin")),
            test_timeout_secs: 20,
            env_overrides: no_autoload_env,
            ..RunConfig::default()
        })
        .await
        .expect("run with CLI -p xdist under disabled autoload");
        assert_eq!(
            rep_explicit_cli.exit_code, 0,
            "CLI -p xdist under disabled autoload must register xdist_group once: results={:?}, errors={:?}",
            rep_explicit_cli.results, rep_explicit_cli.collection_errors
        );
        assert_eq!(rep_explicit_cli.passed, 1);

        // Explicit `-p xdist.plugin` loads the module directly (only `xdist` is blocked); verify
        // we skip our stub so `xdist_group` is not registered twice.
        let rep_direct_plugin = execute_cold_run(&RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_xdist_group.py::test_bare_group".to_owned()],
            extra_pytest_args: vec!["-p".to_owned(), "xdist.plugin".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(tmp.path().join("cache_direct_xdist_plugin")),
            test_timeout_secs: 20,
            env_overrides: active_env.clone(),
            ..RunConfig::default()
        })
        .await
        .expect("run with explicit -p xdist.plugin");
        assert_eq!(
            rep_direct_plugin.exit_code, 0,
            "explicit -p xdist.plugin must not duplicate xdist_group: results={:?}, errors={:?}",
            rep_direct_plugin.results, rep_direct_plugin.collection_errors
        );
        assert_eq!(rep_direct_plugin.passed, 1);
    }

    // 6. `conftest.py::pytest_configure` sees auto-registered `xdist_group` before collection starts.
    fs::write(
        repo.join("tests/conftest.py"),
        "import pytest\ndef pytest_configure(config):\n    _ = pytest.mark.xdist_group('cfg')\n",
    )
    .expect("write conftest.py");
    let rep_conftest = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_xdist_group.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_conftest")),
        test_timeout_secs: 20,
        env_overrides: active_env.clone(),
        ..RunConfig::default()
    })
    .await
    .expect("run with conftest pytest_configure using xdist_group");
    assert_eq!(
        rep_conftest.exit_code, 0,
        "conftest pytest_configure using auto-registered xdist_group failed: results={:?}, errors={:?}",
        rep_conftest.results, rep_conftest.collection_errors
    );
    assert_eq!(rep_conftest.passed, 3);

    // 7. Existing project-defined `xdist_group` marker is preserved without duplication.
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\naddopts = \"--strict-markers -W error\"\nmarkers = [\"xdist_group(name): custom project marker\"]\n",
    )
    .expect("update pyproject.toml");
    let rep_dedup = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_xdist_group.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_dedup")),
        test_timeout_secs: 20,
        env_overrides: active_env,
        ..RunConfig::default()
    })
    .await
    .expect("run with custom xdist_group marker");
    assert_eq!(
        rep_dedup.exit_code, 0,
        "custom xdist_group marker failed: results={:?}, errors={:?}",
        rep_dedup.results, rep_dedup.collection_errors
    );
    assert_eq!(rep_dedup.passed, 3);
}
