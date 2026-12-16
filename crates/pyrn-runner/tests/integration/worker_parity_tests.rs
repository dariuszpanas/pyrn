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

#[tokio::test]
async fn warm_daemon_unwinds_orphaned_monkeypatch_without_disturbing_session_fixture() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let pid_file = tmp.path().join("pid.txt");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .expect("write pyproject");
    fs::write(
        repo.join("app_state.py"),
        "SETTINGS = 'default'\nSESSION_FLAG = 'unset'\nEXTRA = {'k': 'orig'}\n",
    )
    .expect("write app_state");
    fs::write(
        repo.join("conftest.py"),
        r#"import sys
from pathlib import Path
import pytest

ROOT = str(Path(__file__).parent)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import app_state

@pytest.fixture(scope="session", autouse=True)
def _session_patch():
    mp = pytest.MonkeyPatch()
    mp.setattr(app_state, "SESSION_FLAG", "active")
    yield mp
    mp.undo()
"#,
    )
    .expect("write conftest");
    let pid_lit = serde_json::to_string(&pid_file.to_string_lossy()).unwrap();
    fs::write(
        repo.join("tests/test_leaked_mp.py"),
        format!(
            r#"import os
import sys
import unittest
from pathlib import Path
from _pytest.monkeypatch import MonkeyPatch
import app_state


class TestLeakedMonkeyPatch(unittest.TestCase):
    def setUp(self):
        self.mp = MonkeyPatch()

    def test_1_sees_clean_defaults_and_live_session_flag(self):
        Path({pid_lit}).write_text(str(os.getpid()), encoding="utf-8")
        assert app_state.SETTINGS == "default"
        assert app_state.SESSION_FLAG == "active"
        assert app_state.EXTRA == {{"k": "orig"}}
        assert not hasattr(app_state, "NEW_LEAKED_ATTR")
        assert "LEAKED_ENV_VAR" not in os.environ
        assert "/nonexistent-leaked-entry" not in sys.path

    def test_2_stacked_and_interleaved_leaks_without_undo(self):
        mp_a = MonkeyPatch()
        mp_b = MonkeyPatch()
        mp_a.setattr(app_state, "SETTINGS", "v1")
        mp_b.setattr(app_state, "SETTINGS", "v2")
        mp_a.setattr(app_state, "SETTINGS", "v3")
        self.mp.setattr(app_state, "SESSION_FLAG", "overridden-by-test")
        self.mp.setattr(app_state, "NEW_LEAKED_ATTR", 99, raising=False)
        self.mp.setitem(app_state.EXTRA, "k", "mutated")
        self.mp.setenv("LEAKED_ENV_VAR", "1")
        self.mp.syspath_prepend("/nonexistent-leaked-entry")
        # raising=False no-op must not leave dangling undo errors
        self.mp.delattr(app_state, "MISSING_ATTR", raising=False)
        self.mp.delitem(app_state.EXTRA, "missing", raising=False)
        assert app_state.SETTINGS == "v3"
        assert app_state.SESSION_FLAG == "overridden-by-test"

    def test_3_last_item_also_leaks(self):
        # Self-referential patch on the MonkeyPatch owner must not pin a finalizer cycle.
        self.mp.setattr(self, "self_flag", "leaked", raising=False)
        self.mp.setitem(self.__dict__, "self_dict_key", 1)
        self.mp.setattr(app_state, "SETTINGS", "v4-last")
        assert app_state.SETTINGS == "v4-last"
"#
        ),
    )
    .expect("write test_leaked_mp");

    let cfg = pyrn_runner::daemon::DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move {
        pyrn_runner::daemon::serve_daemon(cfg)
            .await
            .expect("serve daemon");
    });
    let mut ready = false;
    for _ in 0..120 {
        if let Ok(pyrn_runner::protocol::DaemonResponse::Status { workers_total, .. }) =
            pyrn_runner::daemon::daemon_status(&repo, &python, SlotRole::Agent, Some(&cache)).await
            && workers_total > 0
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(ready, "daemon did not become ready");

    let mut first_pid = String::new();
    for run_idx in 1..=3 {
        let rep = pyrn_runner::daemon::execute_via_daemon(&RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_leaked_mp.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        })
        .await
        .expect("daemon run");
        assert_eq!(rep.exit_code, 0, "run {run_idx} failed: {rep:?}");
        assert_eq!(rep.passed, 3, "run {run_idx}: {rep:?}");
        assert_eq!(
            rep.pool_ready_ms, 0,
            "run {run_idx} must stay warm: {rep:?}"
        );
        let pid = fs::read_to_string(&pid_file).unwrap().trim().to_owned();
        if run_idx == 1 {
            first_pid = pid;
        } else {
            assert_eq!(pid, first_pid, "run {run_idx} must reuse same warm worker");
        }
    }

    pyrn_runner::daemon::daemon_stop(&repo, &python, SlotRole::Agent, Some(&cache))
        .await
        .expect("stop daemon");
    tokio::time::timeout(std::time::Duration::from_secs(20), handle)
        .await
        .expect("daemon join")
        .expect("daemon task");

    // Verify self-referential `self.mp.setattr(self, ...)` cycle collection, disarm+reuse after
    // `.undo()`, live session retention, and lowercase `notset` (pytest <= 9.0.x) compatibility.
    let worker_script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python/pyrn_worker.py");
    let cycle_probe = r#"
import gc, importlib.util, os, sys, tempfile, types, weakref
from types import SimpleNamespace
from _pytest.monkeypatch import MonkeyPatch

spec = importlib.util.spec_from_file_location("pyrn_worker_mp_probe", sys.argv[1])
pw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pw)

tracker = pw._state._MonkeyPatchLeakTracker()
tracker.install()
assert tracker._installed is True, "tracker must install on active pytest version"

owner = types.ModuleType('conftest')
owner.flag = "before"
baseline = pw._state._conftest_state(owner)
mp = MonkeyPatch()
mp.setattr(owner, "flag", "session")
patches = {1: pw._state._fixture_patches(mp, MonkeyPatch)}
assert pw._state._matches_conftest_state(owner, baseline, patches=patches)
assert owner.flag == "session"
owner.flag = "from a test"
assert not pw._state._matches_conftest_state(owner, baseline, patches=patches)
mp.undo()
assert pw._state._matches_conftest_state(owner, baseline)

ext = SimpleNamespace(val="orig")
live_mp = MonkeyPatch()
live_mp.setattr(ext, "session_val", "keep", raising=False)

class _SelfPatcher:
    def __init__(self):
        self.flag = "orig"
        self.mp = MonkeyPatch()
        self.mp.setattr(ext, "val", "leaked")
        self.mp.setattr(ext, "added", 123, raising=False)
        self.mp.setattr(self, "flag", "mutated")
        self.mp.setitem(self.__dict__, "dyn_key", "v")

class _SelfPatcherWithDel(_SelfPatcher):
    def __del__(self):
        pass

h1 = _SelfPatcher()
h2 = _SelfPatcherWithDel()
refs = [weakref.ref(h1), weakref.ref(h1.mp), weakref.ref(h2), weakref.ref(h2.mp)]
del h1, h2
tracker.undo_orphaned()
assert ext.val == "orig", f"got {ext.val!r}"
assert not hasattr(ext, "added"), "new attribute must be removed using active NOTSET/notset sentinel"
assert ext.session_val == "keep", "live session MonkeyPatch must stay intact"
assert all(r() is None for r in refs), f"self-referential cycle leaked: {[r() for r in refs]}"
assert not gc.garbage, f"uncollectable garbage: {gc.garbage}"

# Explicit undo disarms guard cleanly; subsequent reuse still tracks and unwinds.
reused = MonkeyPatch()
reused.setattr(ext, "val", "temp")
reused.undo()
assert tracker._unundone_count == 1  # only live_mp remains dirty
reused.setattr(ext, "val", "reused-leak")
del reused
tracker.undo_orphaned()
assert ext.val == "orig"
assert ext.session_val == "keep"

# Explicit undo reconciliation (overlapping outer fixture vs leaked inner MonkeyPatch):
# Case A: inner leak dies BEFORE outer fixture undo.
bag = {"k": "orig"}
orig_path = list(sys.path)
ext.other = "orig_other"
outer_a = MonkeyPatch()
outer_a.setattr(ext, "val", "fixture_a")
outer_a.setitem(bag, "k", "fixture_a")
outer_a.syspath_prepend("/tmp-fixture-a")
def _inner_leak_a():
    inner = MonkeyPatch()
    inner.setattr(ext, "val", "leak_a")
    inner.setattr(ext, "other", "leak_other")
    inner.setitem(bag, "k", "leak_a")
    inner.syspath_prepend("/tmp-leak-a")
_inner_leak_a()
outer_a.undo()
assert ext.val == "orig" and bag["k"] == "orig" and sys.path == orig_path
tracker.undo_orphaned()
assert ext.val == "orig", f"superseded orphan overwrote outer undo: {ext.val!r}"
assert bag["k"] == "orig", f"superseded setitem orphan overwrote outer undo: {bag!r}"
assert sys.path == orig_path, "superseded syspath_prepend orphan overwrote outer undo"
assert ext.other == "orig_other", "non-overlapping slot on leaked mp must still unwind"

# Case B: outer fixture undo runs BEFORE inner leak dies (plus delattr sharing `sa` slot).
outer_b = MonkeyPatch()
outer_b.setattr(ext, "val", "fixture_b")
inner_b = MonkeyPatch()
inner_b.delattr(ext, "val")
outer_b.undo()
del inner_b
tracker.undo_orphaned()
assert ext.val == "orig", f"superseded delattr orphan overwrote outer undo: {ext.val!r}"

# Case C: sequential leak AFTER outer fixture undo MUST still unwind.
outer_c = MonkeyPatch()
outer_c.setattr(ext, "val", "fixture_c")
outer_c.undo()
def _seq_leak():
    inner = MonkeyPatch()
    inner.setattr(ext, "val", "leak_after_undo")
_seq_leak()
tracker.undo_orphaned()
assert ext.val == "orig", f"post-undo leak must unwind: {ext.val!r}"

# Case D: outer leak + inner fixture undo -> outer leak MUST still unwind.
def _outer_leak_with_inner_undo():
    outer = MonkeyPatch()
    outer.setattr(ext, "val", "outer_leak")
    inner = MonkeyPatch()
    inner.setattr(ext, "val", "inner_fix")
    inner.undo()
    assert ext.val == "outer_leak"
_outer_leak_with_inner_undo()
tracker.undo_orphaned()
assert ext.val == "orig", f"outer leak beneath inner undo must unwind: {ext.val!r}"

# Case E: 3-way interleaving (outer leak, middle undo, inner leak) -> skip inner, replay outer.
def _three_way():
    m1 = MonkeyPatch()
    m1.setattr(ext, "val", "v1")
    m2 = MonkeyPatch()
    m2.setattr(ext, "val", "v2")
    m3 = MonkeyPatch()
    m3.setattr(ext, "val", "v3")
    m2.undo()
    assert ext.val == "v1"
_three_way()
tracker.undo_orphaned()
assert ext.val == "orig", f"3-way interleaved unwind failed: {ext.val!r}"

# Case F: Windows os.environ case-insensitive key reconciliation (setenv/delenv mixed case).
if os.name == "nt":
    os.environ["PYRN_TEST_CASE_KEY"] = "orig_env"
    try:
        outer_env = MonkeyPatch()
        outer_env.setenv("pyrn_test_case_key", "fixture_env")
        def _inner_env_leak():
            inner_env = MonkeyPatch()
            inner_env.setenv("PYRN_TEST_CASE_KEY", "leak_env")
        _inner_env_leak()
        outer_env.undo()
        assert os.environ["PYRN_TEST_CASE_KEY"] == "orig_env"
        tracker.undo_orphaned()
        assert os.environ["PYRN_TEST_CASE_KEY"] == "orig_env", (
            f"mixed-case env orphan overwrote outer undo: {os.environ.get('PYRN_TEST_CASE_KEY')!r}"
        )
    finally:
        os.environ.pop("PYRN_TEST_CASE_KEY", None)

# Case G: second syspath_prepend / chdir on still-live inner MP AFTER outer.undo() must unwind.
orig_cwd = os.getcwd()
with tempfile.TemporaryDirectory() as _td1, tempfile.TemporaryDirectory() as _td2, tempfile.TemporaryDirectory() as _td3:
    outer_sc = MonkeyPatch()
    outer_sc.syspath_prepend("/tmp-sc-a")
    outer_sc.chdir(_td1)
    inner_sc = MonkeyPatch()
    inner_sc.syspath_prepend("/tmp-sc-b")
    inner_sc.chdir(_td2)
    outer_sc.undo()
    assert sys.path == orig_path and os.path.realpath(os.getcwd()) == os.path.realpath(orig_cwd)
    inner_sc.syspath_prepend("/tmp-sc-c")
    inner_sc.chdir(_td3)
    del inner_sc
    tracker.undo_orphaned()
    assert sys.path == orig_path, f"post-undo syspath_prepend leaked: {sys.path[:3]!r}"
    assert os.path.realpath(os.getcwd()) == os.path.realpath(orig_cwd), (
        f"post-undo chdir leaked: {os.getcwd()!r}"
    )

# Case H: dependent orphan batch — older orphan A retains owner B holding newer patch B.
class _DepOwner:
    def __init__(self):
        self.tag = "init"
        self.mp = MonkeyPatch()

dep_shared = SimpleNamespace(flag="orig")
owner_b = _DepOwner()
ref_owner_b = weakref.ref(owner_b)
mp_dep_a = MonkeyPatch()
mp_dep_a.setattr(dep_shared, "flag", "a")
mp_dep_a.syspath_prepend("/tmp-dep-a")
mp_dep_a.setattr(owner_b, "tag", "patched-by-a")
owner_b.mp.setattr(dep_shared, "flag", "b")
owner_b.mp.syspath_prepend("/tmp-dep-b")
del mp_dep_a, owner_b
tracker.undo_orphaned()
assert dep_shared.flag == "orig", f"dependent newer orphan overwrote older restore: {dep_shared.flag!r}"
assert sys.path == orig_path, f"dependent newer syspath orphan overwrote older restore: {sys.path[:3]!r}"
assert ref_owner_b() is None, "dependent owner_b must be collected"

# Case I: dependent orphan batch — newer orphan A retains owner C holding OLDER patch C.
dep_shared2 = SimpleNamespace(flag="root")
owner_c = _DepOwner()
owner_c.mp.setattr(dep_shared2, "flag", "c")
mp_dep_a2 = MonkeyPatch()
mp_dep_a2.setattr(dep_shared2, "flag", "a")
mp_dep_a2.setattr(owner_c, "tag", "patched-by-a2")
del mp_dep_a2, owner_c
tracker.undo_orphaned()
assert dep_shared2.flag == "root", f"older dependent orphan must still unwind: {dep_shared2.flag!r}"

# Case J: cross-call delayed orphan — A unwound in call 1, B dropped before call 2.
dep_shared3 = SimpleNamespace(flag="orig")
owner_b3 = _DepOwner()
mp_dep_a3 = MonkeyPatch()
mp_dep_a3.setattr(dep_shared3, "flag", "a")
owner_b3.mp.setattr(dep_shared3, "flag", "b")
del mp_dep_a3
tracker.undo_orphaned()
assert dep_shared3.flag == "orig"
del owner_b3
tracker.undo_orphaned()
assert dep_shared3.flag == "orig", f"delayed newer orphan overwrote prior restore: {dep_shared3.flag!r}"

# Case K: disjoint multi-pass intervals when a __del__ during Pass 1 gc spawns new dependent patches.
dep_shared4 = SimpleNamespace(flag="orig")
class _SpawningDel:
    def __del__(self):
        b = _DepOwner()
        a = MonkeyPatch()
        a.setattr(dep_shared4, "flag", "del_a")
        a.setattr(b, "tag", "held")
        b.mp.setattr(dep_shared4, "flag", "del_b")

spawner = _SpawningDel()
mp_k = MonkeyPatch()
mp_k.setattr(dep_shared4, "flag", "k1")
mp_k.setattr(spawner, "tag", "hold", raising=False)
del spawner, mp_k
tracker.undo_orphaned()
assert dep_shared4.flag == "orig", f"disjoint multi-pass interval dropped: {dep_shared4.flag!r}"

# Guard disarm returns bool and avoids double decrement if __del__ ran before mp.undo().
raced = MonkeyPatch()
raced.setattr(ext, "val", "raced")
assert tracker._unundone_count == 2  # live_mp + raced
guard = raced.__dict__["_pyrn_mp_guard"]
guard.__del__()
assert tracker._unundone_count == 1
assert guard.disarm() is False
raced.undo()
assert tracker._unundone_count == 1, "must not double-decrement when guard already finalized"
assert not tracker.orphaned_ops, "explicit undo after guard.__del__ must drop own queued ops"
assert ext.val == "orig"

# Per-slot undo-interval pruning while session-scoped MonkeyPatch instances remain alive:
# (a) 100 leak-and-invalidate cycles on an unrelated slot (2 ops/cycle so `undo_seq > min_seq + 1`
#     exercises real interval recording + pruning rather than adjacent-seq short-circuiting).
prune_other = SimpleNamespace(val="orig")
for i in range(100):
    def _leak_unrelated(idx=i):
        m = MonkeyPatch()
        m.setattr(prune_other, "val", f"a-{idx}")
        m.setattr(prune_other, "val", f"b-{idx}")
    _leak_unrelated()
    tracker.undo_orphaned()
    assert prune_other.val == "orig"
    assert len(tracker._undo_intervals) == 0, f"retained unrelated intervals at {i}: {tracker._undo_intervals}"
assert tracker._unundone_count == 1 and len(tracker._live_guards) == 1

# (b) 100 leak-and-invalidate cycles on the SAME slot as an older live session patch (`op_seq`
#     precedes every leak's `(min_seq, unwind_seq)` interval).
prune_same = SimpleNamespace(val="orig")
same_sess = MonkeyPatch()
same_sess.setattr(prune_same, "val", "sess")
for i in range(100):
    def _leak_same(idx=i):
        m = MonkeyPatch()
        m.setattr(prune_same, "val", f"x-{idx}")
        m.setattr(prune_same, "val", f"y-{idx}")
    _leak_same()
    tracker.undo_orphaned()
    assert prune_same.val == "sess"
    assert len(tracker._undo_intervals) == 0, f"retained obsolete same-slot intervals at {i}: {tracker._undo_intervals}"

# (c) 100 interleaved explicit undo pairs within a single run (no `undo_orphaned` call yet) must
#     not retain stale intervals mid-run while unrelated/older session patches remain alive.
for i in range(100):
    m1 = MonkeyPatch()
    m2 = MonkeyPatch()
    m1.setattr(prune_other, "val", f"e1-{i}")
    m2.setattr(prune_other, "val", f"e2-{i}")
    m1.undo()
    assert len(tracker._undo_intervals.get(("sa", id(prune_other), "val"), ())) == 1
    m2.undo()
    assert len(tracker._undo_intervals) == 0, f"explicit undo leaked interval at {i}: {tracker._undo_intervals}"
assert prune_other.val == "e1-99"  # expected LIFO semantics when m1 undoes before m2
prune_other.val = "orig"

# (d) Newer same-slot live patch (`min_seq < op_seq < unwind_seq`) retains ONLY its single
#     superseding interval across 100 subsequent leak cycles and drops it cleanly once undone
#     (even while unrelated `live_mp` and `same_sess` stay alive!).
cov_box = SimpleNamespace(val="orig")
cov_skey = ("sa", id(cov_box), "val")
outer_mp = MonkeyPatch()
outer_mp.setattr(cov_box, "val", "outer")
inner_live = MonkeyPatch()
inner_live.setattr(cov_box, "val", "inner")
outer_mp.undo()
assert cov_box.val == "orig"
assert len(tracker._undo_intervals.get(cov_skey, ())) == 1
for i in range(100):
    def _leak_after_cov(idx=i):
        m = MonkeyPatch()
        m.setattr(cov_box, "val", f"c1-{idx}")
        m.setattr(cov_box, "val", f"c2-{idx}")
    _leak_after_cov()
    tracker.undo_orphaned()
    assert cov_box.val == "orig"
    assert len(tracker._undo_intervals) == 1 and len(tracker._undo_intervals[cov_skey]) == 1, (
        f"expected single retained superseding interval at {i}, got {tracker._undo_intervals}"
    )
# Explicit undo of `inner_live` releases the interval immediately even before `undo_orphaned()`.
inner_live.undo()
assert len(tracker._undo_intervals) == 0, f"interval survived inner_live.undo(): {tracker._undo_intervals}"
cov_box.val = "orig"

# (e) Two live ops inside one merged interval: undoing the first keeps the interval for the second;
#     leaking the second marks it superseded (does not overwrite `cov_box.val`) and clears history.
o1 = MonkeyPatch()
o1.setattr(cov_box, "val", "o1")
i1 = MonkeyPatch()
i1.setattr(cov_box, "val", "i1")
o2 = MonkeyPatch()
o2.setattr(cov_box, "val", "o2")
i2 = MonkeyPatch()
i2.setattr(cov_box, "val", "i2")
o1.undo()
o2.undo()  # strictly overlaps o1's interval -> merged into 1 interval
cov_box.val = "orig"
assert len(tracker._undo_intervals.get(cov_skey, ())) == 1
i1.undo()
assert len(tracker._undo_intervals.get(cov_skey, ())) == 1, "must retain interval while i2 still live"
cov_box.val = "orig"
del i2
tracker.undo_orphaned()
assert cov_box.val == "orig", "superseded i2 must not clobber restored value"
assert len(tracker._undo_intervals) == 0

# (f) Self-referential dict-key cycle is GC-collected (weak guard tracking holds zero strong
#     refs to dict keys), AND an external dict key used in a leaked patch is released once
#     `_prune_undo_intervals()` drops its `skey` from `_undo_intervals`.
class _KeyCycle:
    def __init__(self):
        self.bag = {}
        self.mp = MonkeyPatch()
        self.mp.setitem(self.bag, self, "v1")
        self.mp.setitem(self.bag, self, "v2")
kc = _KeyCycle()
rkc = weakref.ref(kc)
del kc
tracker.undo_orphaned()
assert rkc() is None, "self-referential dict-key MonkeyPatch cycle leaked"
assert len(tracker._undo_intervals) == 0

ext_bag = {}
class _ExtKey:
    pass
ek = _ExtKey()
rek = weakref.ref(ek)
mp_ek = MonkeyPatch()
mp_ek.setitem(ext_bag, ek, "v1")
mp_ek.setitem(ext_bag, ek, "v2")
del mp_ek, ek
tracker.undo_orphaned()
assert ext_bag == {} and rek() is None, "dict key stayed pinned in _undo_intervals"
assert len(tracker._undo_intervals) == 0

# (g) Cyclic GC mid-finalization guard (both allocation orders): a peer `__del__` calling
#     `.undo()` on the same slot after weakrefs clear and before `guard.__del__` runs must
#     NOT drop a superseding interval.
for peer_first in (False, True):
    mid_gc_box = SimpleNamespace(val="orig")
    def _setup_mid_gc_race(pf=peer_first):
        m_outer = MonkeyPatch()
        m_outer.setattr(mid_gc_box, "val", "outer")
        m_peer_holder = []
        class _PeerDel:
            def __del__(self):
                if m_peer_holder:
                    m_peer_holder[0].undo()
        class _CyclicLeaker:
            def __init__(self):
                self.mp = MonkeyPatch()
                self.mp.setattr(mid_gc_box, "val", "stale_inner")
                self.mp.setattr(self, "pin", 1, raising=False)
        if pf:
            p = _PeerDel()
            pb = [p]
            pb.append(pb)
            leaker = _CyclicLeaker()
        else:
            leaker = _CyclicLeaker()
            p = _PeerDel()
            pb = [p]
            pb.append(pb)
        m_outer.undo()
        assert mid_gc_box.val == "orig"
        m_peer = MonkeyPatch()
        m_peer.setattr(mid_gc_box, "val", "peer_tmp")
        m_peer_holder.append(m_peer)
        del leaker, p, pb, m_peer
    _setup_mid_gc_race()
    tracker.undo_orphaned()
    assert mid_gc_box.val == "orig", (
        f"mid-GC undo (peer_first={peer_first}) dropped superseding interval: {mid_gc_box.val!r}"
    )
    assert len(tracker._undo_intervals) == 0

same_sess.undo()
assert prune_same.val == "orig"
live_mp.undo()
assert tracker._unundone_count == 0 and len(tracker._live_guards) == 0
assert not tracker._undo_intervals, "undo intervals must clear once no dirty instances remain"
tracker.undo_orphaned()
assert not tracker._undo_intervals
print("CYCLE_OK")
"#;
    let cycle_out = Command::new(&python)
        .args(["-c", cycle_probe])
        .arg(&worker_script)
        .output()
        .expect("run cycle probe");
    assert!(
        cycle_out.status.success()
            && String::from_utf8_lossy(&cycle_out.stdout).contains("CYCLE_OK"),
        "cycle probe failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&cycle_out.stdout),
        String::from_utf8_lossy(&cycle_out.stderr)
    );

    let notset_probe = r#"
import importlib.util, sys, types
from types import SimpleNamespace

mock_notset = object()
class _FakeMP:
    def __init__(self):
        self._setattr = []
        self._setitem = []
        self._savesyspath = None
        self._cwd = None
    def setattr(self, obj, name, val, raising=True):
        old = getattr(obj, name, mock_notset)
        self._setattr.append((obj, name, old))
        setattr(obj, name, val)
    def delattr(self, obj, name, raising=True):
        pass
    def setitem(self, mapping, key, val):
        old = mapping.get(key, mock_notset)
        self._setitem.append((mapping, key, old))
        mapping[key] = val
    def delitem(self, mapping, key, raising=True):
        pass
    def syspath_prepend(self, path):
        pass
    def chdir(self, path):
        pass
    def undo(self):
        self._setattr.clear()
        self._setitem.clear()

fake_pkg = types.ModuleType("_pytest")
fake_mp_mod = types.ModuleType("_pytest.monkeypatch")
fake_mp_mod.notset = mock_notset
fake_mp_mod.MonkeyPatch = _FakeMP
sys.modules["_pytest"] = fake_pkg
sys.modules["_pytest.monkeypatch"] = fake_mp_mod

spec = importlib.util.spec_from_file_location("pyrn_worker_notset_probe", sys.argv[1])
pw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pw)

tracker = pw._state._MonkeyPatchLeakTracker()
tracker.install()
assert tracker._installed is True, "tracker must accept lowercase _pytest.monkeypatch.notset"
assert tracker._notset is mock_notset
box = SimpleNamespace(existing="orig")
bag = {"a": 1}
def _leak():
    mp = _FakeMP()
    mp.setattr(box, "existing", "changed")
    mp.setattr(box, "fresh", "added", raising=False)
    mp.setitem(bag, "a", 2)
    mp.setitem(bag, "b", 3)
_leak()
tracker.undo_orphaned()
assert box.existing == "orig" and not hasattr(box, "fresh")
assert bag == {"a": 1}
print("NOTSET_OK")
"#;
    let notset_out = Command::new(&python)
        .args(["-c", notset_probe])
        .arg(&worker_script)
        .output()
        .expect("run notset probe");
    assert!(
        notset_out.status.success()
            && String::from_utf8_lossy(&notset_out.stdout).contains("NOTSET_OK"),
        "notset probe failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&notset_out.stdout),
        String::from_utf8_lossy(&notset_out.stderr)
    );
}

#[tokio::test]
async fn warm_daemon_resets_django_locmem_urls_signals_and_test_modules_preserving_external_cache()
{
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let worker_script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python/pyrn_worker.py");

    // 1. Always-on unit probe covering `_reset_django_runtime_state` with synthetic Django modules
    //    so CI without `django` installed still verifies LocMemCache-only clearing, external cache
    //    safety, URL/ContentType/Site/mail/translation/template resets, model & signal pruning,
    //    and conftest-referenced module protection.
    let probe_repo = tmp.path().join("probe_repo");
    fs::create_dir_all(probe_repo.join("tests")).unwrap();
    let probe_test_a = probe_repo.join("tests/test_alpha.py");
    let probe_test_protected = probe_repo.join("tests/test_protected.py");
    let probe_test_nomodel = probe_repo.join("tests/test_nomodel.py");
    fs::write(&probe_test_a, "FLAG = False\n").unwrap();
    fs::write(&probe_test_protected, "SHARED = 1\n").unwrap();
    fs::write(&probe_test_nomodel, "X = 1\n").unwrap();

    let probe_py = r#"
import functools, importlib.util, os, sys, threading, types, weakref
from types import SimpleNamespace
from unittest.mock import MagicMock
from _pytest.monkeypatch import MonkeyPatch

worker_path, repo_dir, test_a_path, test_prot_path, test_nomodel_path = sys.argv[1:6]
spec = importlib.util.spec_from_file_location("pyrn_worker_dj_probe", worker_path)
pw = importlib.util.module_from_spec(spec)
before_django = {name for name in sys.modules if name == "django" or name.startswith("django.")}
spec.loader.exec_module(pw)
assert pw._DJANGO_SUPPORT is None
assert not pw._django_is_configured()
support = pw._django_support()
assert support is pw._django_support()
assert support._reset_django_runtime_state.__globals__ is vars(support)
assert {name for name in sys.modules if name == "django" or name.startswith("django.")} == before_django

events = []

class LocMemCache:
    def __init__(self, name):
        self.name = name
        self.data = {"k": "v"}
    def clear(self):
        self.data.clear()
        events.append(f"clear:{self.name}")

class FakeRedisCache:
    def __init__(self):
        self.cleared = False
    def clear(self):
        self.cleared = True
        events.append("clear:redis")

loc = LocMemCache("default")
ext = FakeRedisCache()

dj = types.ModuleType("django")
dj_conf = types.ModuleType("django.conf")
dj_conf.settings = SimpleNamespace(configured=True)
dj_cache = types.ModuleType("django.core.cache")
class _Caches:
    def all(self, initialized_only=False):
        assert initialized_only is True
        return [loc, ext]
dj_cache.caches = _Caches()
dj_locmem = types.ModuleType("django.core.cache.backends.locmem")
dj_locmem.LocMemCache = LocMemCache
dj_urls = types.ModuleType("django.urls")
dj_urls.clear_url_caches = lambda: events.append("clear_url_caches")
dj_urls.set_urlconf = lambda v: events.append(f"set_urlconf:{v}")
dj_urls.set_script_prefix = lambda v: events.append(f"set_script_prefix:{v}")
dj_ct = types.ModuleType("django.contrib.contenttypes.models")
dj_ct.ContentType = SimpleNamespace(objects=SimpleNamespace(clear_cache=lambda: events.append("ct_clear")))
dj_sites = types.ModuleType("django.contrib.sites.models")
dj_sites.Site = SimpleNamespace(objects=SimpleNamespace(clear_cache=lambda: events.append("site_clear")))
dj_mail = types.ModuleType("django.core.mail")
dj_mail.outbox = ["msg1"]
dj_trans = types.ModuleType("django.utils.translation")
dj_trans.deactivate = lambda: events.append("trans_deactivate")
dj_trans.deactivate_all = lambda: events.append("trans_deactivate_all")
dj_tpl = types.ModuleType("django.template")
dj_tpl.engines = SimpleNamespace(
    _engines={"django": SimpleNamespace(engine=SimpleNamespace(template_loaders=[SimpleNamespace(reset=lambda: events.append("tpl_reset"))]))}
)

class _ModelA:
    __module__ = "tests.test_alpha"
class _ThroughA:
    __module__ = "tests.other"
    _meta = SimpleNamespace(auto_created=_ModelA)
class _KeepModel:
    __module__ = "app.models"

def _wrap_apply_next(fn):
    def apply_next_model(model):
        return fn(model)
    apply_next_model.__module__ = "django.apps.registry"
    apply_next_model.func = fn
    return apply_next_model

def _resolve_related(model, related, field=None):
    pass
_resolve_related.__module__ = "django.db.models.fields.related"

def _cb_nomodel(model):
    pass
_cb_nomodel.__module__ = "tests.test_nomodel"

op_fk_arg = _wrap_apply_next(
    functools.partial(functools.partial(_resolve_related, field=SimpleNamespace(model=_ModelA)), _ModelA)
)
op_fk_kw_only = _wrap_apply_next(
    functools.partial(_resolve_related, field=SimpleNamespace(model=_ModelA))
)
op_keep = _wrap_apply_next(
    functools.partial(_resolve_related, _KeepModel, field=SimpleNamespace(model=_KeepModel))
)
op_nomodel = _wrap_apply_next(_cb_nomodel)

dj_apps = types.ModuleType("django.apps")
dj_apps.apps = SimpleNamespace(
    ready=True,
    all_models={"tests": {"modela": _ModelA, "througha": _ThroughA, "keep": _KeepModel}},
    _pending_operations={
        ("other", "missing"): [op_fk_arg, op_fk_kw_only, op_keep],
        ("other", "nomodel_target"): [op_nomodel],
    },
    clear_cache=lambda: events.append("apps_clear_cache"),
)
dj_admin = types.ModuleType("django.contrib.admin")
dj_admin.site = SimpleNamespace(_registry={_ModelA: object(), _KeepModel: object()})

class _SynthSignal:
    def __init__(self, use_caching=False):
        self.receivers = []
        self.sender_receivers_cache = weakref.WeakKeyDictionary() if use_caching else {}
        self.lock = threading.Lock()

class _SynthSubSignal(_SynthSignal):
    pass

dj_dispatch = types.ModuleType("django.dispatch")
dj_dispatch.Signal = _SynthSignal

class _LazyTrap:
    def __getattribute__(self, name):
        raise AssertionError(f"must not call __getattribute__({name!r}) on lazy proxy")

class _SlottedLazyTrap:
    __slots__ = ("_wrapped",)
    def __getattribute__(self, name):
        raise AssertionError(f"must not call __getattribute__({name!r}) on slotted lazy proxy")

class _FakeAsyncToSync:
    def __init__(self, awaitable):
        self.awaitable = awaitable
        self.force_new_loop = False

class _SlottedWrapped:
    __slots__ = ("__wrapped__",)
    def __init__(self, fn):
        self.__wrapped__ = fn

class _SlottedFunc:
    __slots__ = ("func",)
    def __init__(self, fn):
        self.func = fn

class _SlottedAwaitable:
    __slots__ = ("awaitable",)
    def __init__(self, fn):
        self.awaitable = fn

class _SlottedShadowedProp(_SlottedFunc):
    __slots__ = ()
    def __init__(self, fn):
        _SlottedFunc.func.__set__(self, fn)
    @property
    def func(self):
        raise AssertionError("must not invoke property shadowing a __slots__ attribute")

del_lock_results = []
class _DelRelockReceiver:
    __module__ = "tests.test_alpha"
    def __init__(self, lock):
        self._lock = lock
    def __del__(self):
        acquired = self._lock.acquire(blocking=False)
        del_lock_results.append(acquired)
        if acquired:
            self._lock.release()

def _recv_alpha(): pass
_recv_alpha.__module__ = "tests.test_alpha"
def _recv_keep(): pass
_recv_keep.__module__ = "app.signals"
def _wrap_unwrapped(fn):
    def _inner(*args, **kwargs):
        return fn(*args, **kwargs)
    _inner.__module__ = "app.decorators"
    return _inner

class _AlphaHandler:
    __module__ = "tests.test_alpha"
    def on_event(self): pass
    def __call__(self): pass
_AlphaHandler.on_event.__module__ = "tests.test_alpha"
_AlphaHandler.__call__.__module__ = "tests.test_alpha"

class _AlphaSender:
    __module__ = "tests.test_alpha"
_alpha_sender_inst = _AlphaSender()

class _Dj6Sender:
    __module__ = "tests.test_alpha"
_dj6_sender_obj = _Dj6Sender()

retained_mock = MagicMock()
retained_mock_keys_before = set(retained_mock._mock_children.keys())
retained_lazy = _LazyTrap()
retained_slotted_lazy = _SlottedLazyTrap()
retained_shadowed_prop = _SlottedShadowedProp(_recv_keep)
mock_side_effect_alpha = MagicMock(side_effect=_recv_alpha)
mock_wraps_alpha = MagicMock(wraps=_recv_alpha)
fake_a2s_alpha = _FakeAsyncToSync(_recv_alpha)
slotted_wrapped_alpha = _SlottedWrapped(_recv_alpha)
slotted_func_alpha = _SlottedFunc(_recv_alpha)
slotted_awaitable_alpha = _SlottedAwaitable(_recv_alpha)

sig_cache = weakref.WeakKeyDictionary()
sig_cache[_KeepModel] = ([_recv_alpha, _recv_keep], [])
assert not isinstance(sig_cache, dict)
dj_sigs = types.ModuleType("django.db.models.signals")
dj_sigs.post_save = SimpleNamespace(
    receivers=[((1, id(_ModelA)), _recv_keep, False), ((2, id(_KeepModel)), _recv_alpha, False), ((3, 0), _recv_keep, False)],
    sender_receivers_cache=sig_cache,
    lock=None,
)
dj_sigs.post_migrate = _SynthSignal(use_caching=True)
dj_sigs.post_migrate.receivers = [
    ((10, 0), _recv_alpha, False),
    ((11, 0), _recv_keep, False),
    ((12, 0), retained_mock, False),
    ((13, 0), retained_lazy, False),
    ((14, 0), retained_slotted_lazy, False),
    ((15, 0), retained_shadowed_prop, False),
    ((16, 0), mock_side_effect_alpha, False),
    ((17, 0), mock_wraps_alpha, False),
    ((18, 0), fake_a2s_alpha, False),
    ((19, 0), slotted_wrapped_alpha, False),
    ((191, 0), slotted_func_alpha, False),
    ((192, 0), slotted_awaitable_alpha, False),
]
dj_sigs.post_migrate.sender_receivers_cache[_KeepModel] = ([_recv_alpha, _recv_keep], [])
dj_sigs.pre_migrate = _SynthSignal()
dj_sigs.pre_migrate.receivers = [
    ((20, 0), functools.partial(_recv_alpha, *(object() for _ in range(70))), False),
    ((21, 0), _recv_keep, False),
]
dj_core_sigs = types.ModuleType("django.core.signals")
dj_core_sigs.got_request_exception = _SynthSignal()
dj_core_sigs.got_request_exception.receivers = [
    ((30, 0), _wrap_unwrapped(_recv_alpha), False),
    ((31, 0), _recv_keep, False),
]
dj_backend_sigs = types.ModuleType("django.db.backends.signals")
dj_backend_sigs.connection_created = _SynthSignal()
_alpha_handler = _AlphaHandler()
dj_backend_sigs.connection_created.receivers = [
    ((40, 0), _alpha_handler.on_event, False),
    ((41, 0), _recv_keep, False),
]
# Standalone custom Signal subclass NOT attached to any built-in Django signal module (discovered via gc.get_referrers).
standalone_custom_sig = _SynthSubSignal(use_caching=True)
standalone_custom_sig.receivers = [
    ((50, 0), _alpha_handler, weakref.ref(_KeepModel), False),
    ((51, id(_AlphaSender)), _recv_keep, False),
    ((52, id(_alpha_sender_inst)), _recv_keep, False),
    ((53, 999999999), _recv_keep, weakref.ref(_dj6_sender_obj), False),
    ((54, 0), _recv_keep, weakref.ref(_KeepModel), False),
    ((55, 0), _DelRelockReceiver(standalone_custom_sig.lock), False),
]
standalone_custom_sig.sender_receivers_cache[_KeepModel] = ([_alpha_handler, _recv_keep], [])
# Ensure lazy proxy attached directly to a built-in signal module is never triggered during fallback scan.
dj_cache.cache = _LazyTrap()

# Verify interleaved local mp1 + class-stored cls.mp2 unwind in strict global LIFO once evicted.
tracker = pw._state._MonkeyPatchLeakTracker()
tracker.install()
assert tracker._installed is True
shared_box = SimpleNamespace(val="orig")
def _leak_local_mp():
    mp1 = MonkeyPatch()
    mp1.setattr(shared_box, "val", "v1")
_leak_local_mp()

pkg_tests = types.ModuleType("tests")
mod_a = types.ModuleType("tests.test_alpha")
mod_a.__file__ = test_a_path
class _HolderA:
    pass
_HolderA.__module__ = "tests.test_alpha"
_HolderA.mp = MonkeyPatch()
_HolderA.mp.setattr(shared_box, "val", "v2")
mod_a._HolderA = _HolderA
mod_a._AlphaSender = _AlphaSender
mod_a._alpha_sender_inst = _alpha_sender_inst
holder_a_inst = _HolderA()
ref_mod_a = weakref.ref(mod_a)
ref_holder_a = weakref.ref(_HolderA)
mod_p = types.ModuleType("tests.test_protected")
mod_p.__file__ = test_prot_path
mod_nm = types.ModuleType("tests.test_nomodel")
mod_nm.__file__ = test_nomodel_path
pkg_tests.test_alpha = mod_a
pkg_tests.test_protected = mod_p
pkg_tests.test_nomodel = mod_nm
conftest_mod = types.ModuleType("tests.conftest")
conftest_mod.ref = mod_p
holder_seen = {mod_a, _HolderA, holder_a_inst, mod_p, conftest_mod}
del _HolderA, holder_a_inst

for name, m in [
    ("django", dj),
    ("django.conf", dj_conf),
    ("django.core.cache", dj_cache),
    ("django.core.cache.backends.locmem", dj_locmem),
    ("django.urls", dj_urls),
    ("django.contrib.contenttypes.models", dj_ct),
    ("django.contrib.sites.models", dj_sites),
    ("django.core.mail", dj_mail),
    ("django.utils.translation", dj_trans),
    ("django.template", dj_tpl),
    ("django.apps", dj_apps),
    ("django.contrib.admin", dj_admin),
    ("django.dispatch", dj_dispatch),
    ("django.db.models.signals", dj_sigs),
    ("django.core.signals", dj_core_sigs),
    ("django.db.backends.signals", dj_backend_sigs),
    ("tests", pkg_tests),
    ("tests.test_alpha", mod_a),
    ("tests.test_protected", mod_p),
    ("tests.test_nomodel", mod_nm),
]:
    sys.modules[name] = m
del mod_a, mod_nm, m

pm = SimpleNamespace(_conftest_plugins={conftest_mod}, get_plugins=lambda: [conftest_mod])
fm = SimpleNamespace(_holderobjseen=holder_seen)
sess = SimpleNamespace(
    config=SimpleNamespace(pluginmanager=pm),
    _fixturemanager=fm,
    _setupstate=SimpleNamespace(stack={}),
    _collection_cache={"k": "v"},
)
root_s = os.path.realpath(repo_dir)
if not root_s.endswith(os.sep):
    root_s += os.sep
evicted_1 = support._reset_django_runtime_state(
    {"tests.test_alpha", "tests.test_protected"},
    frozenset(),
    sess,
    {},
    root_s,
    root_s.lower(),
    mp_tracker=tracker,
)
assert evicted_1 is True, f"expected eviction for {test_a_path!r} under {root_s!r}"
assert holder_seen == {mod_p, conftest_mod}, f"evicted holders leaked in _holderobjseen: {holder_seen}"
assert ref_mod_a() is None and ref_holder_a() is None, "evicted module/class must be GC-collected"
assert shared_box.val == "orig", f"expected global LIFO unwind to 'orig', got {shared_box.val!r}"
assert "tests.test_alpha" not in sys.modules
assert not hasattr(pkg_tests, "test_alpha")
assert "tests.test_protected" in sys.modules, "conftest-referenced module must not be evicted"
assert list(dj_apps.apps.all_models["tests"].keys()) == ["keep"]
assert _ModelA not in dj_admin.site._registry and _KeepModel in dj_admin.site._registry
assert dj_apps.apps._pending_operations == {
    ("other", "missing"): [op_keep],
    ("other", "nomodel_target"): [op_nomodel],
}, f"unexpected pending_ops: {dj_apps.apps._pending_operations}"
assert len(dj_sigs.post_save.receivers) == 1 and dj_sigs.post_save.receivers[0][0] == (3, 0)
assert len(dj_sigs.post_save.sender_receivers_cache) == 0, "WeakKeyDictionary receiver cache must be cleared"
assert [e[0] for e in dj_sigs.post_migrate.receivers] == [(11, 0), (12, 0), (13, 0), (14, 0), (15, 0)], dj_sigs.post_migrate.receivers
assert len(dj_sigs.post_migrate.sender_receivers_cache) == 0
assert set(retained_mock._mock_children.keys()) == retained_mock_keys_before, (
    f"MagicMock receiver attrs were lazily touched: {retained_mock._mock_children}"
)
assert del_lock_results == [True], f"receiver __del__ ran while sig.lock was held: {del_lock_results}"
assert [e[0] for e in dj_sigs.pre_migrate.receivers] == [(21, 0)], dj_sigs.pre_migrate.receivers
assert [e[0] for e in dj_core_sigs.got_request_exception.receivers] == [(31, 0)], dj_core_sigs.got_request_exception.receivers
assert [e[0] for e in dj_backend_sigs.connection_created.receivers] == [(41, 0)], dj_backend_sigs.connection_created.receivers
assert [e[0] for e in standalone_custom_sig.receivers] == [(54, 0)], standalone_custom_sig.receivers
assert len(standalone_custom_sig.sender_receivers_cache) == 0
assert loc.data == {}
assert ext.cleared is False, "non-LocMemCache backend must never be cleared"
assert dj_mail.outbox == []
assert sess._collection_cache == {}
for expected in (
    "apps_clear_cache",
    "clear:default",
    "clear_url_caches",
    "set_urlconf:None",
    "set_script_prefix:/",
    "ct_clear",
    "site_clear",
    "trans_deactivate",
    "tpl_reset",
):
    assert expected in events, f"missing {expected} in {events}"
assert "trans_deactivate_all" not in events, "must call deactivate(), not deactivate_all()"

# Model-less evicted module still prunes its lazy_model_operation callback even with removed_models empty,
# and FORCE_SCRIPT_NAME is preserved instead of hardcoded "/".
events.clear()
dj_conf.settings.FORCE_SCRIPT_NAME = "/subapp"
evicted_2 = support._reset_django_runtime_state(
    {"tests.test_nomodel"},
    frozenset(),
    sess,
    {},
    root_s,
    root_s.lower(),
)
assert evicted_2 is True
assert "set_script_prefix:/subapp" in events, f"expected FORCE_SCRIPT_NAME in {events}"
assert dj_apps.apps._pending_operations == {("other", "missing"): [op_keep]}

# Empty-string FORCE_SCRIPT_NAME matches django.setup() (`"/" if None else FORCE_SCRIPT_NAME`).
events.clear()
dj_conf.settings.FORCE_SCRIPT_NAME = ""
assert support._reset_django_runtime_state(
    {"tests.test_protected"},
    frozenset(),
    sess,
    {},
    root_s,
    root_s.lower(),
) is False
assert "set_script_prefix:" in events, f"expected empty FORCE_SCRIPT_NAME in {events}"

# Unconfigured LazySettings (where getattr raises ImproperlyConfigured) still resets prefix to "/".
class _UnconfiguredSettings:
    configured = False
    def __getattr__(self, name):
        raise RuntimeError("ImproperlyConfigured")

events.clear()
dj_conf.settings = _UnconfiguredSettings()
support._clear_django_in_memory_state()
assert "set_script_prefix:/" in events, f"expected '/' fallback for unconfigured settings: {events}"
print("DJ_PROBE_OK")
"#;
    let probe_out = Command::new(&python)
        .args(["-c", probe_py])
        .arg(&worker_script)
        .arg(&probe_repo)
        .arg(&probe_test_a)
        .arg(&probe_test_protected)
        .arg(&probe_test_nomodel)
        .output()
        .expect("run django probe");
    assert!(
        probe_out.status.success(),
        "probe failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&probe_out.stdout),
        String::from_utf8_lossy(&probe_out.stderr)
    );
    assert!(String::from_utf8_lossy(&probe_out.stdout).contains("DJ_PROBE_OK"));

    // 1b. Always-on real pytest `FixtureManager` probe (runs with or without `django` installed)
    //     verifying `_holderobjseen` (pytest 8.x/9.0.x) and `_arg2node2fixturedefs` (pytest 9.2+)
    //     release evicted test modules and `setUpClass` / module-global `MonkeyPatch` leaks.
    let fm_repo = tmp.path().join("fm_repo");
    fs::create_dir_all(fm_repo.join("tests")).unwrap();
    fs::write(fm_repo.join("tests/__init__.py"), "").unwrap();
    fs::write(
        fm_repo.join("shared_fm.py"),
        "MOD = 'orig'\nCLS = 'orig'\nSESS_SETUPS = 0\nCONFTEST_FX = 0\nOVERRIDE_FX = 0\nSHARED_FX = 0\nSEEN = {}\n",
    )
    .unwrap();
    fs::write(
        fm_repo.join("shared_fm_fx.py"),
        r#"import pytest
import shared_fm

@pytest.fixture(scope="session")
def shared_imported_fx():
    shared_fm.SHARED_FX += 1
    return shared_fm.SHARED_FX

@pytest.fixture(scope="session")
def shared_cls_fx(self):
    shared_fm.SHARED_FX += 1
    return shared_fm.SHARED_FX
"#,
    )
    .unwrap();
    fs::write(
        fm_repo.join("tests/conftest.py"),
        r#"import pytest
import shared_fm

@pytest.fixture(scope="session")
def override_fx():
    shared_fm.CONFTEST_FX += 1
    return "conftest"
"#,
    )
    .unwrap();
    fs::write(
        fm_repo.join("tests/test_session_fx.py"),
        r#"import pytest
import shared_fm
from shared_fm_fx import shared_cls_fx, shared_imported_fx  # noqa: F401

@pytest.fixture(scope="session")
def mod_sess_fx():
    shared_fm.SESS_SETUPS += 1
    yield "alive"

@pytest.fixture(scope="session")
def override_fx():
    shared_fm.OVERRIDE_FX += 1
    return "module-override"

class TestA:
    fx = shared_cls_fx
    def test_a(self, fx):
        shared_fm.SEEN.setdefault("cls_a", fx)
        assert fx == shared_fm.SEEN["cls_a"]

class TestB:
    fx = shared_cls_fx
    def test_b(self, fx):
        shared_fm.SEEN.setdefault("cls_b", fx)
        assert fx == shared_fm.SEEN["cls_b"]

def test_uses_sess(mod_sess_fx, override_fx, shared_imported_fx):
    assert mod_sess_fx == "alive"
    assert override_fx == "module-override"
    shared_fm.SEEN.setdefault("mod_a", shared_imported_fx)
    assert shared_imported_fx == shared_fm.SEEN["mod_a"]
"#,
    )
    .unwrap();
    fs::write(
        fm_repo.join("tests/test_session_fx_sibling.py"),
        r#"import shared_fm
from shared_fm_fx import shared_imported_fx  # noqa: F401

def test_sibling_gets_own_fixturedef(shared_imported_fx, override_fx):
    assert override_fx == "conftest"
    shared_fm.SEEN.setdefault("mod_b", shared_imported_fx)
    assert shared_imported_fx == shared_fm.SEEN["mod_b"]
"#,
    )
    .unwrap();
    fs::write(
        fm_repo.join("tests/test_unused_sess_fx.py"),
        r#"import pytest

@pytest.fixture(scope="session")
def unused_sess_fx():
    return 1

def test_plain():
    assert True
"#,
    )
    .unwrap();
    fs::write(
        fm_repo.join("tests/test_fm_holder.py"),
        r#"import unittest
from _pytest.monkeypatch import MonkeyPatch
import shared_fm

MOD_MP = MonkeyPatch()
MOD_MP.setattr(shared_fm, "MOD", "leaked")

class TestHolder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mp = MonkeyPatch()
        cls.mp.setattr(shared_fm, "CLS", "leaked")

    def test_ok(self):
        assert shared_fm.MOD == "leaked"
        assert shared_fm.CLS == "leaked"
"#,
    )
    .unwrap();
    let fm_probe = r#"
import importlib.util, os, sys, types, weakref
from types import SimpleNamespace
import _pytest.config, _pytest.main

worker_path, repo_dir = sys.argv[1:3]
sys.path.insert(0, repo_dir)
import shared_fm

dj = types.ModuleType("django")
dj_conf = types.ModuleType("django.conf")
dj_conf.settings = SimpleNamespace(configured=True)
sys.modules["django"] = dj
sys.modules["django.conf"] = dj_conf

spec = importlib.util.spec_from_file_location("pyrn_worker_fm_probe", worker_path)
pw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pw)
assert pw._django_is_configured() and pw._DJANGO_SUPPORT is None
support = pw._django_support()

tracker = pw._state._MonkeyPatchLeakTracker()
tracker.install()
assert tracker._installed is True

test_file = os.path.join(repo_dir, "tests", "test_fm_holder.py")
sess_file = os.path.join(repo_dir, "tests", "test_session_fx.py")
sib_file = os.path.join(repo_dir, "tests", "test_session_fx_sibling.py")
unused_file = os.path.join(repo_dir, "tests", "test_unused_sess_fx.py")
cfg = _pytest.config._prepareconfig(["-p", "no:django", "--rootdir", repo_dir, test_file, sess_file, sib_file, unused_file])
cfg._do_configure()
sess = _pytest.main.Session.from_config(cfg)
cfg.hook.pytest_sessionstart(session=sess)
saved_sfdefs = {}
pw._session._install_session_fixture_preserver(sess, saved_sfdefs)
sentinel = type("_Keep", (), {"listchain": lambda self: [sess]})()
items = sess.perform_collect(args=[test_file, sess_file, sib_file, unused_file], genitems=True)
for idx, it in enumerate(items):
    nxt = items[idx + 1] if idx + 1 < len(items) else sentinel
    it.ihook.pytest_runtest_protocol(item=it, nextitem=nxt)
sess._setupstate.teardown_exact(sentinel)
del it, nxt
items.clear()
sess.items.clear()
mod = sys.modules["tests.test_fm_holder"]
rmod = weakref.ref(mod)
rcls = weakref.ref(mod.TestHolder)
del mod
assert shared_fm.SESS_SETUPS == 1
assert shared_fm.OVERRIDE_FX == 1 and shared_fm.CONFTEST_FX == 1
assert len(set(shared_fm.SEEN.values())) == 4, (
    f"sibling modules/classes must get distinct FixtureDefs: {shared_fm.SEEN}"
)
shared_after_run1 = shared_fm.SHARED_FX
assert shared_after_run1 == 4, f"expected 4 distinct FixtureDefs, got {shared_after_run1}"

root_s = os.path.realpath(repo_dir)
if not root_s.endswith(os.sep):
    root_s += os.sep
evicted = support._reset_django_runtime_state(
    {"tests.test_fm_holder", "tests.test_session_fx", "tests.test_session_fx_sibling", "tests.test_unused_sess_fx"},
    frozenset(),
    sess,
    saved_sfdefs,
    root_s,
    root_s.lower(),
    mp_tracker=tracker,
)
assert evicted is True, f"expected fm eviction for {test_file!r} under {root_s!r}"
assert "tests.test_session_fx" in sys.modules, "module owning active session fixture must stay protected"
assert "tests.test_session_fx_sibling" in sys.modules, "sibling owning active session fixture must stay protected"
assert "tests.test_unused_sess_fx" not in sys.modules, "module with only unused session fixture should evict"
holder_seen = getattr(sess._fixturemanager, "_holderobjseen", None)
if isinstance(holder_seen, set):
    assert not any(
        getattr(h, "__name__", None) == "tests.test_fm_holder"
        or getattr(h, "__module__", None) == "tests.test_fm_holder"
        for h in holder_seen
    ), f"stale entries in _holderobjseen: {holder_seen}"
assert rmod() is None and rcls() is None, "evicted test module/class stayed strongly referenced"
assert shared_fm.MOD == "orig" and shared_fm.CLS == "orig"

# Direct merge check: Dir("tests") saving same (dir_key, argname) must never wipe Module override.
dir_key_shared = os.path.normcase(os.path.realpath(os.path.join(repo_dir, "tests")))
fake_dir_fd = SimpleNamespace(baseid="tests", cached_result=None, _finalizers=[])
fake_mod_fd = SimpleNamespace(baseid="tests/test_session_fx.py", cached_result=("ok", 0, None), _finalizers=[])
merge_probe = {}
pw._session._merge_saved_session_fdefs(merge_probe, dir_key_shared, "override_fx", "tests/test_session_fx.py", [fake_mod_fd], replace_inactive_same_node=False)
pw._session._merge_saved_session_fdefs(merge_probe, dir_key_shared, "override_fx", "tests", [fake_dir_fd], replace_inactive_same_node=True)
assert fake_mod_fd in merge_probe[(dir_key_shared, "override_fx")], "Dir save must not wipe Module override"
assert fake_dir_fd in merge_probe[(dir_key_shared, "override_fx")]

# Re-collecting sibling first, then test_session_fx, must preserve distinct FixtureDefs & override!
pw._session._prepare_fixturemanager_for_unit(sess, cfg, saved_sfdefs)
items2 = sess.perform_collect(args=[sib_file, sess_file], genitems=True)
for idx, it in enumerate(items2):
    nxt = items2[idx + 1] if idx + 1 < len(items2) else sentinel
    it.ihook.pytest_runtest_protocol(item=it, nextitem=nxt)
sess._setupstate.teardown_exact(sentinel)
assert shared_fm.SESS_SETUPS == 1, f"session fixture ran {shared_fm.SESS_SETUPS} times across warm runs"
assert shared_fm.OVERRIDE_FX == 1, f"module override fixture ran {shared_fm.OVERRIDE_FX} times"
assert shared_fm.CONFTEST_FX == 1, f"conftest fixture ran {shared_fm.CONFTEST_FX} times"
assert shared_fm.SHARED_FX == shared_after_run1, (
    f"imported session fixtures re-ran or hijacked: {shared_fm.SHARED_FX} != {shared_after_run1}"
)
sess._setupstate.teardown_exact(None)
cfg._ensure_unconfigure()
print("FM_PROBE_OK")
"#;
    let fm_out = Command::new(&python)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args(["-c", fm_probe])
        .arg(&worker_script)
        .arg(&fm_repo)
        .output()
        .expect("run fm probe");
    assert!(
        fm_out.status.success() && String::from_utf8_lossy(&fm_out.stdout).contains("FM_PROBE_OK"),
        "fm probe failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&fm_out.stdout),
        String::from_utf8_lossy(&fm_out.stderr)
    );

    // 2. End-to-end live warm worker run when real `django` is installed: covers mutated module
    //    global, exhausted module-level generator, mutated class attr, LocMemCache leak, and
    //    re-importing a test-local `models.Model` under `-W error::RuntimeWarning`.
    let has_django = Command::new(&python)
        .args(["-c", "import django"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !has_django {
        return;
    }

    let dj_repo = tmp.path().join("dj_repo");
    fs::create_dir_all(dj_repo.join("tests")).unwrap();
    fs::write(dj_repo.join("tests/__init__.py"), "").unwrap();
    fs::write(
        dj_repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nfilterwarnings = [\"error::RuntimeWarning\"]\n",
    )
    .unwrap();
    fs::write(
        dj_repo.join("shared_state.py"),
        "VAL = 'orig'\nCLS_VAL = 'orig'\nMOD_VAL = 'orig'\nSIGNAL_HITS = 0\nEXTRA_SIG_HITS = 0\nRETAINED_SIG_HITS = 0\nSESS_FX_RUNS = 0\nIMPORTED_SESS_FX_RUNS = 0\n",
    )
    .unwrap();
    fs::write(
        dj_repo.join("shared_fx.py"),
        r#"import pytest
import shared_state

@pytest.fixture(scope="session")
def imported_sess_fx():
    shared_state.IMPORTED_SESS_FX_RUNS += 1
    yield "imp"
"#,
    )
    .unwrap();
    fs::write(
        dj_repo.join("tests/test_django_session_fx.py"),
        r#"import functools
import pytest
import shared_state
from shared_fx import imported_sess_fx  # noqa: F401

def _wrap(fn):
    @functools.wraps(fn)
    def _inner():
        return fn()
    return _inner

@pytest.fixture(scope="session")
@_wrap
def local_sess_fx():
    shared_state.SESS_FX_RUNS += 1
    return "loc"

def test_module_session_fixtures_run_once(local_sess_fx, imported_sess_fx):
    assert local_sess_fx == "loc"
    assert imported_sess_fx == "imp"
    assert shared_state.SESS_FX_RUNS == 1
    assert shared_state.IMPORTED_SESS_FX_RUNS == 1
"#,
    )
    .unwrap();
    fs::write(
        dj_repo.join("tests/conftest.py"),
        r#"import sys
from pathlib import Path
import django
from django.apps import apps
from django.conf import settings

ROOT = str(Path(__file__).parent.parent)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

def _retained_lazy_cb(model):
    pass

def _retained_conftest_signal_receiver(sender, **kwargs):
    import shared_state
    shared_state.RETAINED_SIG_HITS += 1

def _unwrapped_decorator(fn):
    def _wrapper(*args, **kwargs):
        return fn(*args, **kwargs)
    return _wrapper

class _SlottedWrapper:
    __slots__ = ("__wrapped__",)
    def __init__(self, fn):
        self.__wrapped__ = fn
    def __call__(self, *args, **kwargs):
        return self.__wrapped__(*args, **kwargs)

CUSTOM_SIGNAL = None
LAZY_SIGNAL = None
LAZY_INITIALIZED = False
RETAINED_MOCK = None
RETAINED_MOCK_CHILDREN = set()

def pytest_configure(config):
    global CUSTOM_SIGNAL, LAZY_SIGNAL, RETAINED_MOCK, RETAINED_MOCK_CHILDREN
    if not settings.configured:
        settings.configure(
            SECRET_KEY="test-only",
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
            CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
            INSTALLED_APPS=["django.contrib.contenttypes", "tests"],
            ROOT_URLCONF="tests.urls",
            FORCE_SCRIPT_NAME="/subapp",
            LANGUAGE_CODE="fr",
            USE_I18N=True,
        )
        django.setup()
        import functools
        from unittest.mock import MagicMock
        from django.db.models.signals import post_migrate
        from django.dispatch import Signal
        from django.utils.functional import SimpleLazyObject
        def _init_lazy():
            global LAZY_INITIALIZED
            LAZY_INITIALIZED = True
            return object()
        CUSTOM_SIGNAL = Signal(use_caching=True)
        LAZY_SIGNAL = Signal()
        RETAINED_MOCK = MagicMock()
        post_migrate.connect(_retained_conftest_signal_receiver, weak=False)
        CUSTOM_SIGNAL.connect(_retained_conftest_signal_receiver, weak=False)
        LAZY_SIGNAL.connect(
            functools.partial(_retained_conftest_signal_receiver, ctx=SimpleLazyObject(_init_lazy)),
            weak=False,
        )
        LAZY_SIGNAL.connect(RETAINED_MOCK, weak=False)
        RETAINED_MOCK_CHILDREN = set(RETAINED_MOCK._mock_children.keys())
        assert LAZY_INITIALIZED is False
        apps.lazy_model_operation(_retained_lazy_cb, ("missing_app", "ghost"))
"#,
    )
    .unwrap();
    fs::write(dj_repo.join("tests/urls.py"), "urlpatterns = []\n").unwrap();
    fs::write(
        dj_repo.join("tests/test_repeat_state.py"),
        r#"import functools
import unittest
from unittest.mock import MagicMock
from asgiref.sync import async_to_sync
from _pytest.monkeypatch import MonkeyPatch
from django.apps import apps
from django.contrib.contenttypes.models import ContentType
from django.core.cache import cache
from django.core.signals import got_request_exception
from django.db import models
from django.db.backends.signals import connection_created
from django.db.models.signals import post_migrate, post_save, pre_migrate
from django.urls import get_script_prefix, set_script_prefix
from django.utils import translation
import shared_state
import tests.conftest as dj_conftest

assert shared_state.MOD_VAL == "orig", f"leaked MOD_VAL={shared_state.MOD_VAL!r}"
MOD_MP = MonkeyPatch()
MOD_MP.setattr(shared_state, "MOD_VAL", "mutated-by-module")

STR_CALLED = False
GEN_ITEMS = [(x for x in (1, 2, 3))]

class LocalThrottle:
    pass

class RepeatModel(models.Model):
    name = models.CharField(max_length=20)
    ghost = models.ForeignKey("missing_app.Ghost", on_delete=models.CASCADE, null=True)
    class Meta:
        app_label = "tests"

def _test_lazy_cb(model):
    pass

apps.lazy_model_operation(_test_lazy_cb, ("missing_app", "ghost"))

def _leaked_nonweak_receiver(sender, **kwargs):
    shared_state.SIGNAL_HITS += 1

def _extra_sig_receiver(sender, tag=None, **kwargs):
    shared_state.EXTRA_SIG_HITS += 1

async def _async_sig_receiver(sender, **kwargs):
    pass

async def _async_counted_receiver(sender, **kwargs):
    shared_state.EXTRA_SIG_HITS += 1

class _LocalReceiverObj:
    def on_event(self, sender, **kwargs):
        shared_state.EXTRA_SIG_HITS += 1
    def __call__(self, sender, **kwargs):
        shared_state.EXTRA_SIG_HITS += 1

def test_module_global_generator_class_attr_signals_lazy_ops_and_locmem():
    global STR_CALLED
    assert STR_CALLED is False
    STR_CALLED = True
    assert list(GEN_ITEMS[0]) == [1, 2, 3]
    assert not hasattr(LocalThrottle, "called")
    LocalThrottle.called = True
    assert cache.get("throttle_key") is None
    cache.set("throttle_key", 1, timeout=60)

    # Configured FORCE_SCRIPT_NAME and LANGUAGE_CODE baselines must survive warm invalidation.
    assert get_script_prefix() == "/subapp/", f"got script prefix {get_script_prefix()!r}"
    set_script_prefix("/override/")
    assert translation.get_language() == "fr", f"got language {translation.get_language()!r}"
    if shared_state.SIGNAL_HITS == 0:
        translation.activate("de")
    else:
        translation.deactivate_all()

    # Real ModelSignal.sender_receivers_cache (WeakKeyDictionary) must drop prior non-weak receiver.
    live_before = post_save._live_receivers(ContentType)
    sync_before = live_before[0] if isinstance(live_before, tuple) else live_before
    assert not any(
        getattr(fn, "__name__", None) == "_leaked_nonweak_receiver" for fn in sync_before
    ), f"stale cached receiver: {live_before}"
    hits_before = shared_state.SIGNAL_HITS
    post_save.connect(_leaked_nonweak_receiver, sender=ContentType, weak=False)
    live_after = post_save._live_receivers(ContentType)
    sync_after = live_after[0] if isinstance(live_after, tuple) else live_after
    assert any(
        getattr(fn, "__name__", None) == "_leaked_nonweak_receiver" for fn in sync_after
    )
    post_save.send(sender=ContentType, instance=None, created=False)
    assert shared_state.SIGNAL_HITS == hits_before + 1, (
        f"expected exactly 1 signal hit, got {shared_state.SIGNAL_HITS - hits_before}"
    )

    # All built-in and custom django.dispatch.Signal instances must prune evicted weak=False
    # receivers (plain, partial, bound method, callable instance, unwrapped closure, async,
    # async_to_sync, MagicMock side_effect/wraps, slotted wrapper) while leaving built-in
    # Django and conftest-owned receivers (including SimpleLazyObject & plain MagicMock) intact.
    extra_before = shared_state.EXTRA_SIG_HITS
    retained_before = shared_state.RETAINED_SIG_HITS
    handler = _LocalReceiverObj()
    post_migrate.connect(_extra_sig_receiver, weak=False)
    post_migrate.connect(async_to_sync(_async_counted_receiver), weak=False)
    pre_migrate.connect(functools.partial(_extra_sig_receiver, tag="pre"), weak=False)
    pre_migrate.connect(MagicMock(side_effect=_extra_sig_receiver), weak=False)
    connection_created.connect(handler.on_event, weak=False)
    connection_created.connect(MagicMock(wraps=_extra_sig_receiver), weak=False)
    got_request_exception.connect(dj_conftest._unwrapped_decorator(_extra_sig_receiver), weak=False)
    got_request_exception.connect(dj_conftest._SlottedWrapper(_extra_sig_receiver), weak=False)
    dj_conftest.CUSTOM_SIGNAL.connect(handler, weak=False)
    dj_conftest.CUSTOM_SIGNAL.connect(_async_sig_receiver, weak=False)
    # Warm cached receiver list on custom Signal(use_caching=True) and send all 5 signals
    # (`send_robust` on built-ins avoids TypeError from Django's own `create_contenttypes` receiver,
    # which we also assert stays connected across warm runs).
    pm_live = post_migrate._live_receivers(None)
    pm_sync = pm_live[0] if isinstance(pm_live, tuple) else pm_live
    assert any(getattr(fn, "__name__", None) == "create_contenttypes" for fn in pm_sync), (
        f"built-in Django post_migrate receiver was unexpectedly pruned: {pm_sync}"
    )
    post_migrate.send_robust(sender=None)
    pre_migrate.send_robust(sender=None)
    connection_created.send_robust(sender=None)
    got_request_exception.send_robust(sender=None)
    dj_conftest.CUSTOM_SIGNAL.send(sender=ContentType)
    assert shared_state.EXTRA_SIG_HITS == extra_before + 9, (
        f"stale extra signal receiver fired: delta={shared_state.EXTRA_SIG_HITS - extra_before}"
    )
    assert shared_state.RETAINED_SIG_HITS == retained_before + 2, (
        f"retained conftest receiver lost: delta={shared_state.RETAINED_SIG_HITS - retained_before}"
    )
    assert dj_conftest.LAZY_INITIALIZED is False, "SimpleLazyObject receiver was eagerly initialized"
    assert len(dj_conftest.LAZY_SIGNAL.receivers) == 2
    assert set(dj_conftest.RETAINED_MOCK._mock_children.keys()) == dj_conftest.RETAINED_MOCK_CHILDREN
    custom_live = dj_conftest.CUSTOM_SIGNAL._live_receivers(ContentType)
    if isinstance(custom_live, tuple):
        assert len(custom_live[1]) == 1, f"stale async receiver accumulated: {custom_live[1]}"

    # Real Apps.lazy_model_operation + ForeignKey lazy ops must not accumulate across runs,
    # while the conftest-registered op stays intact (1 conftest + 1 RepeatModel FK + 1 _test_lazy_cb).
    pending = apps._pending_operations.get(("missing_app", "ghost"), [])
    assert len(pending) == 3, f"expected 3 pending ops (no stale accumulation), got {len(pending)}"

    # Interleaved local MonkeyPatch followed by setUpClass-stored MonkeyPatch below.
    assert shared_state.VAL == "orig", f"leaked VAL={shared_state.VAL!r}"
    mp_local = MonkeyPatch()
    mp_local.setattr(shared_state, "VAL", "v1-local")


class TestSetUpClassMonkeyPatchLeak(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        assert shared_state.CLS_VAL == "orig", f"leaked CLS_VAL={shared_state.CLS_VAL!r}"
        cls.mp = MonkeyPatch()
        cls.mp.setattr(shared_state, "CLS_VAL", "mutated-by-setupclass")
        cls.mp.setattr(shared_state, "VAL", "v2-setupclass")

    def test_class_leak_active_during_run(self):
        assert shared_state.CLS_VAL == "mutated-by-setupclass"
        assert shared_state.VAL == "v2-setupclass"
"#,
    )
    .unwrap();

    let dj_cache = tmp.path().join("dj_cache");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let cfg_json = serde_json::json!({
        "host": "127.0.0.1",
        "port": port,
        "auth_token": "tok-dj",
        "worker_id": "w0-sqlite_django",
        "lane": "sqlite_django",
        "project_root": dj_repo.to_string_lossy(),
        "config_file": dj_repo.join("pyproject.toml").to_string_lossy(),
        "conftest_seed_dir": dj_repo.join("tests/conftest.py").to_string_lossy(),
        "extra_pytest_args": ["-p", "no:django"],
    })
    .to_string();
    let mut child = Command::new(&python)
        .arg(&worker_script)
        .arg(&cfg_json)
        .env("PYRN_CACHE_DIR", &dj_cache)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn django worker");
    let (stream, _) = listener.accept().expect("accept");
    let mut writer = stream.try_clone().expect("clone");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("hello");

    for run_idx in 1..=3 {
        let cmd = serde_json::json!({
            "cmd": "run_unit",
            "unit_id": format!("r{run_idx}"),
            "paths": ["tests/test_repeat_state.py", "tests/test_django_session_fx.py"],
        });
        writeln!(writer, "{cmd}").unwrap();
        writer.flush().unwrap();
        let mut passed = 0usize;
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "worker exited early on run {run_idx}");
            let ev: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
            match ev["event"].as_str() {
                Some("test_result") => {
                    assert_eq!(
                        ev["outcome"].as_str(),
                        Some("passed"),
                        "run {run_idx} failed: {ev}"
                    );
                    passed += 1;
                }
                Some("unit_collect_error") => panic!("run {run_idx} collect error: {ev}"),
                Some("unit_done") => break,
                _ => {}
            }
        }
        assert_eq!(passed, 3, "run {run_idx}");
        writeln!(
            writer,
            "{}",
            serde_json::json!({"cmd": "invalidate", "changed_paths": []})
        )
        .unwrap();
        writer.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("\"invalidated\""), "got: {line}");
    }
    writeln!(writer, "{}", serde_json::json!({"cmd": "shutdown"})).unwrap();
    writer.flush().unwrap();
    let status = child.wait().expect("wait worker");
    assert!(status.success(), "worker exited with {status:?}");
}
