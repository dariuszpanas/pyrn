//! Round 2 worker regression, soundness, parity, coverage, and performance tests
//! for `pyrn_worker.py` and `pytest_pyrn_trace.py`.

use pyrn_runner::{RunConfig, SlotRole, TestOutcome, execute_cold_run};
use serde_json::Value;
use std::collections::HashSet;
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

fn python_has_module(python: &str, module: &str) -> bool {
    Command::new(python)
        .args(["-c", &format!("import {module}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn worker_script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("python")
        .join("pyrn_worker.py")
}

#[tokio::test]
async fn symbol_tracers_preserve_application_getframe_fallbacks() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    fs::write(
        repo.join("test_frame.py"),
        r#"import os, sys
from functools import lru_cache

@lru_cache(None)
def caller(key):
    os.getenv(key)
    try:
        return sys._getframe(1).f_code.co_name
    except AttributeError:
        return "unavailable"
    except ValueError:
        return "module"

def test_missing(monkeypatch):
    with monkeypatch.context() as patch:
        patch.delattr(sys, "_getframe")
        result = caller("FRAME_MISSING")
    assert result == "unavailable"

def test_raising(monkeypatch):
    calls = []
    def no_caller(depth):
        calls.append(depth)
        raise ValueError("call stack is not deep enough")
    with monkeypatch.context() as patch:
        patch.setattr(sys, "_getframe", no_caller)
        result = caller("FRAME_RAISING")
    assert result == "module"
    assert calls == [1]
"#,
    )
    .unwrap();
    let report = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        cache_dir: Some(tmp.path().join("cache")),
        trace: true,
        trace_granularity: "symbol".into(),
        ..RunConfig::default()
    })
    .await
    .unwrap();
    assert_eq!((report.exit_code, report.passed), (0, 2), "{report:?}");

    fs::write(
        tmp.path().join("pytest_pyrn_trace.py"),
        pyrn_runner::EMBEDDED_TRACE_PLUGIN_PY,
    )
    .unwrap();
    let path = tmp.path().join("standalone.json");
    let output = Command::new(python)
        .current_dir(&repo)
        .env("PYTHONPATH", tmp.path())
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-granularity=symbol",
            "--pyrn-trace-out",
        ])
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let plugin = pyrn_core::DynamicTraceIndex::load_json(&path).unwrap();
    for (case, key) in [("missing", "FRAME_MISSING"), ("raising", "FRAME_RAISING")] {
        let node = format!("test_frame.py::test_{case}");
        let worker = report.traces.iter().find(|t| t.nodeid == node).unwrap();
        for trace in [worker, &plugin.by_nodeid[&node]] {
            assert!(trace.env_vars_read.contains(key), "{trace:?}");
            assert!(
                trace
                    .executed_symbols
                    .iter()
                    .any(|s| s == "test_frame.py::caller"),
                "{trace:?}"
            );
        }
    }
}

struct WorkerHarness {
    child: std::process::Child,
    writer: std::net::TcpStream,
    reader: BufReader<std::net::TcpStream>,
}

impl WorkerHarness {
    fn spawn(python: &str, mut cfg: Value) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let obj = cfg.as_object_mut().expect("cfg must be object");
        obj.insert("host".to_owned(), Value::String("127.0.0.1".to_owned()));
        obj.insert("port".to_owned(), Value::Number(port.into()));
        obj.entry("auth_token".to_owned())
            .or_insert_with(|| Value::String("tok-r2".to_owned()));
        obj.entry("worker_id".to_owned())
            .or_insert_with(|| Value::String("w0".to_owned()));
        obj.entry("lane".to_owned())
            .or_insert_with(|| Value::String("hermetic".to_owned()));

        let child = Command::new(python)
            .arg(worker_script_path())
            .arg(cfg.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn worker");
        let (stream, _) = listener.accept().expect("accept worker");
        let writer = stream.try_clone().expect("clone stream");
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read hello");
        let hello: Value = serde_json::from_str(&line).expect("parse hello");
        assert_eq!(hello["event"], "hello");
        Self {
            child,
            writer,
            reader,
        }
    }

    fn send_cmd(&mut self, cmd: Value) {
        writeln!(self.writer, "{cmd}").expect("write cmd");
        self.writer.flush().expect("flush cmd");
    }

    fn read_event(&mut self) -> Option<Value> {
        let mut line = String::new();
        match self.reader.read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(serde_json::from_str(&line).expect("parse event")),
        }
    }

    fn run_unit(&mut self, cmd: Value) -> Vec<Value> {
        self.send_cmd(cmd);
        let mut events = Vec::new();
        while let Some(ev) = self.read_event() {
            let kind = ev["event"].as_str().unwrap_or("").to_owned();
            events.push(ev);
            if matches!(
                kind.as_str(),
                "unit_done" | "unit_collect_error" | "worker_error"
            ) {
                break;
            }
        }
        events
    }

    fn invalidate(&mut self, changed_paths: &[&str]) {
        self.send_cmd(serde_json::json!({
            "cmd": "invalidate",
            "changed_paths": changed_paths,
        }));
        let ev = self.read_event().expect("invalidated event");
        assert_eq!(ev["event"], "invalidated", "unexpected event: {ev}");
    }

    fn shutdown(mut self) -> (std::process::ExitStatus, Vec<Value>) {
        self.send_cmd(serde_json::json!({"cmd": "shutdown"}));
        let mut trailing = Vec::new();
        while let Some(ev) = self.read_event() {
            trailing.push(ev);
        }
        let status = self.child.wait().expect("wait worker");
        (status, trailing)
    }
}

#[tokio::test]
async fn r2_16_collection_error_does_not_crash_terminal_reporter_sessionfinish() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_broken_import.py"),
        "import nonexistent_module_r2_16_xyz\n\ndef test_never():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pytest_exit.py"),
        "import pytest\n\ndef test_exit_default():\n    pytest.exit('stop now')\n",
    )
    .unwrap();

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_broken_import.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("broken import run");

    assert_ne!(rep.exit_code, 0);
    assert!(
        !rep.collection_errors.is_empty(),
        "expected real collection error"
    );
    let col_err = &rep.collection_errors[0];
    assert!(
        col_err.contains("nonexistent_module_r2_16_xyz"),
        "expected real ModuleNotFoundError in collection_errors, got: {col_err}"
    );
    for r in &rep.results {
        let lr = r.longrepr.as_deref().unwrap_or("");
        assert!(
            !lr.contains("pytest_sessionfinish") && !lr.contains("_report_keyboardinterrupt"),
            "TerminalReporter.pytest_sessionfinish must NOT crash on collection error: {r:?}"
        );
    }

    // Also verify pytest.exit() without explicit returncode does not crash TerminalReporter.
    let rep_exit = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_pytest_exit.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("pytest.exit run");
    assert_ne!(rep_exit.exit_code, 0);
    for r in &rep_exit.results {
        let lr = r.longrepr.as_deref().unwrap_or("");
        assert!(
            !lr.contains("AssertionError") && !lr.contains("_report_keyboardinterrupt"),
            "pytest.exit() must not crash TerminalReporter.pytest_sessionfinish: {r:?}"
        );
    }
}

#[tokio::test]
async fn r2_09_teardown_error_promoted_on_skip_and_xfail() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_skip_teardown.py"),
        r#"import pytest

@pytest.fixture
def bad_teardown():
    yield "ok"
    raise RuntimeError("teardown boom r2_09")

def test_skip_then_teardown_error(bad_teardown):
    pytest.skip("skipping body")

def test_imperative_xfail_then_teardown_error(bad_teardown):
    pytest.xfail("imperative xfail")

@pytest.mark.xfail(raises=ValueError, reason="xpass body then runtime teardown")
def test_xpass_then_teardown_error(bad_teardown):
    assert True
"#,
    )
    .unwrap();

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_skip_teardown.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("skip+teardown run");

    assert_ne!(rep.exit_code, 0, "teardown errors must fail the run");
    for name in [
        "test_skip_then_teardown_error",
        "test_imperative_xfail_then_teardown_error",
        "test_xpass_then_teardown_error",
    ] {
        let r = rep
            .results
            .iter()
            .find(|res| res.nodeid.ends_with(name))
            .unwrap_or_else(|| panic!("missing result for {name}"));
        assert_eq!(
            r.outcome,
            TestOutcome::Error,
            "{name} must be promoted to Error on teardown failure: {r:?}"
        );
        assert!(
            r.longrepr
                .as_deref()
                .unwrap_or("")
                .contains("teardown boom r2_09"),
            "{name} missing teardown traceback: {r:?}"
        );
    }
}

#[test]
fn r2_02_daemon_untraced_imports_taints_subsequent_traced_run() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_imp.py"),
        "import os\nVAL = os.environ.get('R2_02_SECRET', 'default')\n\ndef test_ok():\n    assert VAL == 'default'\n",
    )
    .unwrap();

    // Worker 1: untraced unit first, then traced unit -> MUST taint!
    let mut w1 = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    let _ = w1.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u1",
        "paths": ["tests/test_imp.py"],
        "trace": false,
    }));
    let u2 = w1.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u2",
        "paths": ["tests/test_imp.py"],
        "trace": true,
    }));
    let tr2 = u2
        .iter()
        .find(|e| e["event"] == "test_result")
        .expect("u2 test_result");
    let taints2: Vec<&str> = tr2["trace"]["taint_reasons"]
        .as_array()
        .expect("taint_reasons array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        taints2.contains(&"dynamic:daemon_untraced_imports"),
        "traced unit after untraced unit must be tainted, got: {taints2:?}"
    );
    let (st1, _) = w1.shutdown();
    assert!(st1.success());

    // Worker 2 (control): traced from Unit 1 -> NO daemon_untraced_imports taint.
    let mut w2 = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    let u1_clean = w2.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u1",
        "paths": ["tests/test_imp.py"],
        "trace": true,
    }));
    let tr_clean = u1_clean
        .iter()
        .find(|e| e["event"] == "test_result")
        .expect("clean test_result");
    let taints_clean: Vec<&str> = tr_clean["trace"]["taint_reasons"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !taints_clean.contains(&"dynamic:daemon_untraced_imports"),
        "traced-from-start worker must not emit daemon_untraced_imports: {taints_clean:?}"
    );
    let (st2, _) = w2.shutdown();
    assert!(st2.success());
}

#[test]
fn r2_06_venv_src_editable_data_read_taints_external_file_read() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(repo.join(".venv/src/edep")).unwrap();
    fs::write(repo.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    fs::write(repo.join(".venv/src/edep/data.json"), "{\"v\": 1}\n").unwrap();
    fs::write(
        repo.join("tests/test_venv_src.py"),
        r#"from pathlib import Path

def test_reads_venv_src_data():
    p = Path(".venv/src/edep/data.json")
    assert '"v": 1' in p.read_text(encoding="utf-8")

def test_reads_pyvenv_cfg():
    p = Path(".venv/pyvenv.cfg")
    assert "home" in p.read_text(encoding="utf-8")
"#,
    )
    .unwrap();

    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    let evs = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u1",
        "paths": ["tests/test_venv_src.py"],
        "trace": true,
        "trace_granularity": "test",
    }));
    let results: Vec<&Value> = evs.iter().filter(|e| e["event"] == "test_result").collect();
    let src_res = results
        .iter()
        .find(|e| {
            e["nodeid"]
                .as_str()
                .unwrap_or("")
                .ends_with("test_reads_venv_src_data")
        })
        .expect("src_res");
    let src_taints: Vec<&str> = src_res["trace"]["taint_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        src_taints.contains(&"dynamic:external_file_read"),
        "<venv>/src/ data read must trigger dynamic:external_file_read, got: {src_taints:?}"
    );

    let cfg_res = results
        .iter()
        .find(|e| {
            e["nodeid"]
                .as_str()
                .unwrap_or("")
                .ends_with("test_reads_pyvenv_cfg")
        })
        .expect("cfg_res");
    let cfg_taints: Vec<&str> = cfg_res["trace"]["taint_reasons"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !cfg_taints.contains(&"dynamic:external_file_read"),
        "pyvenv.cfg read should remain benign, got: {cfg_taints:?}"
    );
    let (st, _) = w.shutdown();
    assert!(st.success());
}

#[test]
fn r2_08_worker_allows_custom_pytest_collect_file_non_py_targets() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests/specs")).unwrap();
    fs::write(
        repo.join("conftest.py"),
        r#"import json
import pytest

class JsonSpecItem(pytest.Item):
    def __init__(self, name, parent, expected):
        super().__init__(name, parent)
        self.expected = expected

    def runtest(self):
        assert self.expected is True

class JsonSpecFile(pytest.File):
    def collect(self):
        data = json.loads(self.path.read_text(encoding="utf-8"))
        for case in data:
            yield JsonSpecItem.from_parent(self, name=case["name"], expected=case["ok"])

def pytest_collect_file(file_path, parent):
    if file_path.name.endswith(".spec.json"):
        return JsonSpecFile.from_parent(parent, path=file_path)
    return None
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/specs/math.spec.json"),
        r#"[{"name": "pass_case", "ok": true}, {"name": "fail_case", "ok": false}]"#,
    )
    .unwrap();

    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    // 1. Explicit non-.py target file.
    let evs_file = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u_file",
        "paths": ["tests/specs/math.spec.json"],
    }));
    let file_results: Vec<&Value> = evs_file
        .iter()
        .filter(|e| e["event"] == "test_result")
        .collect();
    assert_eq!(
        file_results.len(),
        2,
        "expected 2 custom spec items: {evs_file:?}"
    );
    assert_eq!(file_results[0]["outcome"], "passed");
    assert_eq!(file_results[1]["outcome"], "failed");

    // 2. Directory target subtree containing non-.py spec file.
    let evs_dir = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u_dir",
        "paths": ["tests/specs"],
    }));
    let dir_results: Vec<&Value> = evs_dir
        .iter()
        .filter(|e| e["event"] == "test_result")
        .collect();
    assert_eq!(
        dir_results.len(),
        2,
        "expected 2 custom spec items via dir target: {evs_dir:?}"
    );

    let (st, _) = w.shutdown();
    assert!(st.success());
}

#[test]
fn r2_17_asyncio_socketpair_not_tainted_while_user_socket_connect_is_tainted() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_async_vs_socket.py"),
        r#"import asyncio
import socket
import unittest

async def _add(a, b):
    await asyncio.sleep(0)
    return a + b

def test_pure_asyncio_run():
    assert asyncio.run(_add(2, 3)) == 5

class TestIsolatedAsync(unittest.IsolatedAsyncioTestCase):
    async def test_isolated_case(self):
        assert await _add(10, 20) == 30

def test_stdlib_socketpair():
    s1, s2 = socket.socketpair()
    try:
        s1.sendall(b"hi")
        assert s2.recv(2) == b"hi"
    finally:
        s1.close()
        s2.close()

def test_real_user_loopback_connect():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        cli.connect(("127.0.0.1", port))
        conn, _ = srv.accept()
        conn.close()
    finally:
        cli.close()
        srv.close()
"#,
    )
    .unwrap();

    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    let evs = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u1",
        "paths": ["tests/test_async_vs_socket.py"],
        "trace": true,
        "trace_granularity": "test",
    }));
    let results: Vec<&Value> = evs.iter().filter(|e| e["event"] == "test_result").collect();
    assert_eq!(results.len(), 4);

    for clean_name in [
        "test_pure_asyncio_run",
        "test_isolated_case",
        "test_stdlib_socketpair",
    ] {
        let r = results
            .iter()
            .find(|e| e["nodeid"].as_str().unwrap_or("").ends_with(clean_name))
            .unwrap_or_else(|| panic!("missing {clean_name}"));
        assert_eq!(r["outcome"], "passed", "{clean_name} failed: {r}");
        let taints: Vec<&str> = r["trace"]["taint_reasons"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            !taints.contains(&"dynamic:socket.connect"),
            "{clean_name} must NOT be tainted with dynamic:socket.connect, got: {taints:?}"
        );
    }

    let real_sock = results
        .iter()
        .find(|e| {
            e["nodeid"]
                .as_str()
                .unwrap_or("")
                .ends_with("test_real_user_loopback_connect")
        })
        .expect("real_sock");
    assert_eq!(real_sock["outcome"], "passed");
    let sock_taints: Vec<&str> = real_sock["trace"]["taint_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        sock_taints.contains(&"dynamic:socket.connect"),
        "real user socket.connect MUST remain tainted, got: {sock_taints:?}"
    );
    let (st, _) = w.shutdown();
    assert!(st.success());
}

#[tokio::test]
async fn r2_21_fast_path_preserves_module_class_fixtures_and_reports_unit_teardown_error() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_scope_preserve.py"),
        r#"import pytest

MOD_SETUPS = 0
CLS_SETUPS = 0

@pytest.fixture(scope="module")
def mod_fix():
    global MOD_SETUPS
    MOD_SETUPS += 1
    return MOD_SETUPS

@pytest.fixture(scope="class")
def cls_fix():
    global CLS_SETUPS
    CLS_SETUPS += 1
    return CLS_SETUPS

def test_1_uses_mod(mod_fix):
    assert mod_fix == 1

def test_2_zero_fixtures_fast_path():
    assert 1 + 1 == 2

def test_3_still_same_mod(mod_fix):
    assert mod_fix == 1

class TestClassScope:
    def test_a_uses_cls(self, cls_fix):
        assert cls_fix == 1

    def test_b_zero_fixtures(self):
        assert 2 + 2 == 4

    def test_c_still_same_cls(self, cls_fix):
        assert cls_fix == 1
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_unit_teardown_err.py"),
        r#"import pytest

@pytest.fixture(scope="module")
def exploding_mod():
    yield "ok"
    raise RuntimeError("unit end module teardown boom")

def test_1_fail(exploding_mod):
    assert False, "first failure triggers maxfail"

def test_2_skipped_by_maxfail(exploding_mod):
    assert True
"#,
    )
    .unwrap();

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_scope_preserve.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        fast_path: true,
        // Even with background exception plugins disabled, pytest must run every item.
        extra_pytest_args: vec![
            "-p".to_owned(),
            "no:threadexception".to_owned(),
            "-p".to_owned(),
            "no:unraisableexception".to_owned(),
        ],
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("scope preserve run");
    assert_eq!(
        rep.exit_code, 0,
        "running an item must preserve enclosing module/class fixtures: {:?}",
        rep.results
    );
    assert_eq!(rep.passed, 6);
    assert!(
        rep.results
            .iter()
            .find(|r| r.nodeid.ends_with("test_2_zero_fixtures_fast_path"))
            .is_some_and(|r| !r.fast_path),
        "test_2_zero_fixtures_fast_path must execute through pytest: {:?}",
        rep.results
    );

    // Part B: maxfail breaks early before test_2, so exploding_mod tears down at unit end.
    let rep_td = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_unit_teardown_err.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        maxfail: Some(1),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("unit teardown err run");
    assert_ne!(rep_td.exit_code, 0);
    assert!(
        rep_td.results.iter().any(|r| {
            r.outcome == TestOutcome::Error
                && r.longrepr
                    .as_deref()
                    .unwrap_or("")
                    .contains("unit end module teardown boom")
        }),
        "unit-end teardown error must be surfaced, got: {:?}",
        rep_td.results
    );
}

#[test]
fn r2_23_daemon_invalidate_evicts_transitive_importers_and_parent_attrs() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pkg/__init__.py"), "").unwrap();
    fs::write(repo.join("pkg/leaf.py"), "VAL = 1\n").unwrap();
    fs::write(repo.join("pkg/mid.py"), "from pkg.leaf import VAL\n").unwrap();
    fs::write(
        repo.join("tests/test_chain.py"),
        "from pkg import mid\n\ndef test_val():\n    assert mid.VAL == 1\n",
    )
    .unwrap();

    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    let ev1 = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u1",
        "paths": ["tests/test_chain.py"],
    }));
    let r1 = ev1
        .iter()
        .find(|e| e["event"] == "test_result")
        .expect("r1");
    assert_eq!(r1["outcome"], "passed");

    // Edit ONLY pkg/leaf.py and tests/test_chain.py with the exact same byte size and
    // pinned mtime (simulating same-second Linux CI edits) — pkg/mid.py is untouched!
    let leaf_path = repo.join("pkg/leaf.py");
    let test_path = repo.join("tests/test_chain.py");
    let leaf_mtime = fs::metadata(&leaf_path).unwrap().modified().unwrap();
    let test_mtime = fs::metadata(&test_path).unwrap().modified().unwrap();
    fs::write(&leaf_path, "VAL = 2\n").unwrap();
    fs::write(
        &test_path,
        "from pkg import mid\n\ndef test_val():\n    assert mid.VAL == 2\n",
    )
    .unwrap();
    let _ = fs::File::options()
        .write(true)
        .open(&leaf_path)
        .and_then(|f| f.set_modified(leaf_mtime));
    let _ = fs::File::options()
        .write(true)
        .open(&test_path)
        .and_then(|f| f.set_modified(test_mtime));
    w.invalidate(&["pkg/leaf.py", "tests/test_chain.py"]);

    let ev2 = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u2",
        "paths": ["tests/test_chain.py"],
    }));
    let r2 = ev2
        .iter()
        .find(|e| e["event"] == "test_result")
        .expect("r2");
    assert_eq!(
        r2["outcome"], "passed",
        "transitive importer pkg.mid must be evicted on invalidate: {r2}"
    );
    let (st, _) = w.shutdown();
    assert!(st.success());
}

#[test]
fn r2_23_daemon_invalidate_evicts_children_of_transitively_evicted_package() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("demo")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("demo/__init__.py"), "from . import changed\n").unwrap();
    fs::write(repo.join("demo/changed.py"), "X = 1\n").unwrap();
    fs::write(repo.join("demo/sibling.py"), "Y = 10\n").unwrap();
    fs::write(
        repo.join("tests/test_load.py"),
        "import demo.sibling\n\ndef test_initial():\n    assert demo.changed.X == 1 and demo.sibling.Y == 10\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_after.py"),
        "def test_import_sibling_after_invalidation():\n    import demo.sibling\n    assert demo.sibling.Y == 10\n    assert demo.changed.X == 2\n",
    )
    .unwrap();

    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    let ev1 = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u1",
        "paths": ["tests/test_load.py"],
    }));
    let r1 = ev1
        .iter()
        .find(|e| e["event"] == "test_result")
        .expect("r1");
    assert_eq!(r1["outcome"], "passed");

    // Edit and invalidate ONLY demo/changed.py (with same size + pinned mtime). Because
    // demo/__init__.py imports changed, `demo` is transitively evicted and its loaded child
    // `demo.sibling` must be evicted too.
    let changed_path = repo.join("demo/changed.py");
    let changed_mtime = fs::metadata(&changed_path).unwrap().modified().unwrap();
    fs::write(&changed_path, "X = 2\n").unwrap();
    let _ = fs::File::options()
        .write(true)
        .open(&changed_path)
        .and_then(|f| f.set_modified(changed_mtime));
    w.invalidate(&["demo/changed.py"]);

    let ev2 = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u2",
        "paths": ["tests/test_after.py"],
    }));
    let r2 = ev2
        .iter()
        .find(|e| e["event"] == "test_result")
        .expect("r2");
    assert_eq!(
        r2["outcome"], "passed",
        "importing demo.sibling after transitive eviction of demo must not fail with AttributeError: {r2}"
    );
    let (st, _) = w.shutdown();
    assert!(st.success());
}

#[test]
fn r2_25_and_r2_30_cov_cleanup_and_malformed_config_errors() {
    let Some(python) = find_test_python() else {
        return;
    };
    if !python_has_module(&python, "coverage") {
        return;
    }
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("bad.coveragerc"), "[run\nbroken_syntax\n").unwrap();
    fs::write(
        repo.join("tests/test_broken.py"),
        "import nonexistent_mod_r2_25\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_check_mon.py"),
        r#"import sys

def test_cov_tool_not_leaked():
    assert sys.monitoring.get_tool(sys.monitoring.COVERAGE_ID) is None
"#,
    )
    .unwrap();

    // 1. R2-30 cold boot with malformed --cov-config must fail fast with exit 2 and stderr error.
    let bad_cfg = serde_json::json!({
        "host": "127.0.0.1",
        "port": 1,
        "auth_token": "tok",
        "worker_id": "w0",
        "lane": "hermetic",
        "project_root": repo.to_string_lossy(),
        "cov_data_file": repo.join(".coverage.bad").to_string_lossy(),
        "cov_config": repo.join("bad.coveragerc").to_string_lossy(),
    });
    let out = Command::new(&python)
        .arg(worker_script_path())
        .arg(bad_cfg.to_string())
        .output()
        .expect("run malformed cov worker");
    assert_eq!(
        out.status.code(),
        Some(2),
        "malformed cov-config must exit 2, got: {:?}",
        out.status
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("coverage initialization failed"),
        "expected coverage initialization error on stderr, got: {stderr}"
    );

    // 2. R2-25 daemon collect error during --cov stops coverage cleanly before next non-cov unit,
    // and R2-30 daemon malformed --cov-config emits worker_error.
    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    let ev_col = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u_cov_err",
        "paths": ["tests/test_broken.py"],
        "cov_data_file": repo.join(".coverage.u1").to_string_lossy(),
    }));
    assert!(
        ev_col.iter().any(|e| e["event"] == "unit_collect_error"),
        "expected unit_collect_error: {ev_col:?}"
    );

    let ev_non_cov = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u_non_cov",
        "paths": ["tests/test_check_mon.py"],
    }));
    let r_nc = ev_non_cov
        .iter()
        .find(|e| e["event"] == "test_result")
        .expect("non-cov test_result");
    assert_eq!(
        r_nc["outcome"], "passed",
        "coverage must not leak onto subsequent non-cov unit after collect error: {r_nc}"
    );

    let ev_bad = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u_bad_cfg",
        "paths": ["tests/test_check_mon.py"],
        "cov_data_file": repo.join(".coverage.u3").to_string_lossy(),
        "cov_config": repo.join("bad.coveragerc").to_string_lossy(),
    }));
    assert!(
        ev_bad.iter().any(|e| {
            e["event"] == "worker_error"
                && e["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("coverage initialization failed")
        }),
        "expected worker_error on malformed daemon cov_config: {ev_bad:?}"
    );
    let (st, _) = w.shutdown();
    assert!(st.success());
}

#[test]
fn r2_27_cold_cov_incremental_save_survives_hard_exit() {
    let Some(python) = find_test_python() else {
        return;
    };
    if !python_has_module(&python, "coverage") {
        return;
    }
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pkg/__init__.py"), "").unwrap();
    fs::write(repo.join("pkg/alpha.py"), "def ok_a():\n    return 1\n").unwrap();
    fs::write(repo.join("pkg/beta.py"), "def ok_b():\n    return 2\n").unwrap();
    fs::write(
        repo.join("tests/test_1_alpha.py"),
        "from pkg.alpha import ok_a\n\ndef test_a():\n    assert ok_a() == 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_2_crash.py"),
        "import os\nfrom pkg.beta import ok_b\n\ndef test_b_before_crash():\n    assert ok_b() == 2\n\ndef test_c_hard_exit():\n    os._exit(1)\n",
    )
    .unwrap();

    let cov_file = repo.join(".coverage.w0");
    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({
            "project_root": repo.to_string_lossy(),
            "cov_data_file": cov_file.to_string_lossy(),
            "cov_source": ["pkg"],
        }),
    );
    // Run batched unit containing both files (alpha passes, beta passes, then os._exit(1)).
    w.send_cmd(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u1",
        "paths": ["tests/test_1_alpha.py", "tests/test_2_crash.py"],
    }));
    // Drain until EOF caused by os._exit(1).
    while w.read_event().is_some() {}
    let st = w.child.wait().expect("wait crashed worker");
    assert!(!st.success(), "worker must exit non-zero via os._exit(1)");
    assert!(
        cov_file.is_file(),
        "coverage shard file must exist after hard exit"
    );

    // Inspect recorded lines via coverage.CoverageData.
    let inspect = Command::new(&python)
        .args([
            "-c",
            "import coverage, json, pathlib, sys; d = coverage.CoverageData(basename=sys.argv[1]); d.read(); print(json.dumps({pathlib.Path(f).name: sorted(d.lines(f) or []) for f in d.measured_files()}))",
            &cov_file.to_string_lossy(),
        ])
        .output()
        .expect("inspect cov shard");
    assert!(inspect.status.success());
    let data: Value = serde_json::from_slice(&inspect.stdout).expect("parse cov inspection JSON");
    assert!(
        data["alpha.py"]
            .as_array()
            .is_some_and(|a| a.contains(&serde_json::json!(2))),
        "alpha.py covered lines must survive hard exit: {data}"
    );
    assert!(
        data["beta.py"]
            .as_array()
            .is_some_and(|a| a.contains(&serde_json::json!(2))),
        "beta.py covered lines before hard exit must survive: {data}"
    );
}

#[test]
fn r2_34_parametrized_session_fixture_and_linked_conftest_across_units() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let log_path = tmp.path().join("sess_param.log");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        format!(
            r#"import pytest
from pathlib import Path

LOG = Path({:?})
ACTIVE_RESOURCE = [None]

@pytest.fixture(scope="session", params=["alpha", "beta"])
def shared_param(request):
    assert ACTIVE_RESOURCE[0] is None, f"previous param {{ACTIVE_RESOURCE[0]}} was not finalized before {{request.param}}"
    ACTIVE_RESOURCE[0] = request.param
    with LOG.open("a", encoding="utf-8") as f:
        f.write(f"setup:{{request.param}}\n")
    yield request.param
    assert ACTIVE_RESOURCE[0] == request.param, f"active resource mismatch: {{ACTIVE_RESOURCE[0]}} != {{request.param}}"
    ACTIVE_RESOURCE[0] = None
    with LOG.open("a", encoding="utf-8") as f:
        f.write(f"teardown:{{request.param}}\n")
"#,
            log_path.to_string_lossy()
        ),
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_u1.py"),
        "def test_1(shared_param):\n    assert shared_param in ('alpha', 'beta')\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_u2.py"),
        "def test_2(shared_param):\n    assert shared_param in ('alpha', 'beta')\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_u3.py"),
        "def test_3(shared_param):\n    assert shared_param in ('alpha', 'beta')\n",
    )
    .unwrap();

    // Also create a symlinked / junctioned test subdirectory with its own conftest.py.
    let ext_sub = tmp.path().join("ext_sub");
    fs::create_dir_all(&ext_sub).unwrap();
    fs::write(
        ext_sub.join("conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef jfix():\n    return 'from-linked'\n",
    )
    .unwrap();
    fs::write(
        ext_sub.join("test_ja.py"),
        "def test_ja(jfix):\n    assert jfix == 'from-linked'\n",
    )
    .unwrap();
    fs::write(
        ext_sub.join("test_jb.py"),
        "def test_jb(jfix):\n    assert jfix == 'from-linked'\n",
    )
    .unwrap();

    let link_dir = repo.join("tests/linked_sub");
    let link_created = create_dir_link(&link_dir, &ext_sub);

    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({
            "project_root": repo.to_string_lossy(),
            "conftest_seed_dir": repo.join("tests").to_string_lossy(),
        }),
    );
    // Unit 1 runs alpha (setup + teardown) then beta (setup, stays active at unit end).
    let evs1 = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u1",
        "paths": ["tests/test_u1.py"],
    }));
    let res1: Vec<&Value> = evs1
        .iter()
        .filter(|e| e["event"] == "test_result")
        .collect();
    assert_eq!(res1.len(), 2, "u1 expected 2 param tests: {evs1:?}");
    assert!(
        res1.iter().all(|r| r["outcome"] == "passed"),
        "u1: {res1:?}"
    );

    // Unit 2 runs the SAME active parameter (`beta`) -> reuses active instance without re-setup.
    let evs2 = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u2",
        "paths": ["tests/test_u2.py"],
        "explicit_nodeids": ["tests/test_u2.py::test_2[beta]"],
    }));
    let res2: Vec<&Value> = evs2
        .iter()
        .filter(|e| e["event"] == "test_result")
        .collect();
    assert_eq!(res2.len(), 1, "u2 expected 1 param test: {evs2:?}");
    assert_eq!(res2[0]["outcome"], "passed", "u2: {res2:?}");

    // Unit 3 switches back to `alpha` -> finalizes `beta` first, then sets up `alpha`.
    let evs3 = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u3",
        "paths": ["tests/test_u3.py"],
        "explicit_nodeids": ["tests/test_u3.py::test_3[alpha]"],
    }));
    let res3: Vec<&Value> = evs3
        .iter()
        .filter(|e| e["event"] == "test_result")
        .collect();
    assert_eq!(res3.len(), 1, "u3 expected 1 param test: {evs3:?}");
    assert_eq!(res3[0]["outcome"], "passed", "u3: {res3:?}");

    if link_created {
        for (uid, path) in [
            ("uj1", "tests/linked_sub/test_ja.py"),
            ("uj2", "tests/linked_sub/test_jb.py"),
        ] {
            let evs = w.run_unit(serde_json::json!({
                "cmd": "run_unit",
                "unit_id": uid,
                "paths": [path],
            }));
            let r = evs
                .iter()
                .find(|e| e["event"] == "test_result")
                .unwrap_or_else(|| panic!("missing result for {uid}: {evs:?}"));
            assert_eq!(
                r["outcome"], "passed",
                "linked conftest fixture must survive into {uid}: {r}"
            );
        }
    }

    let (st, _) = w.shutdown();
    assert!(st.success());

    let log_lines: Vec<String> = fs::read_to_string(&log_path)
        .expect("read log")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        log_lines,
        vec![
            "setup:alpha",
            "teardown:alpha",
            "setup:beta",
            "teardown:beta",
            "setup:alpha",
            "teardown:alpha",
        ],
        "parametrized session fixture must finalize prior param before switching while reusing active same-param across units"
    );
    if link_created {
        let _ = remove_dir_link(&link_dir);
    }
}

#[tokio::test]
async fn r2_35_fast_path_respects_pyfunc_call_exception_interact_and_return_warning() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let hook_log = tmp.path().join("hooks.log");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\nfilterwarnings = [\"error\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        format!(
            r#"from pathlib import Path

LOG = Path({:?})

def pytest_pyfunc_call(pyfuncitem):
    with LOG.open("a", encoding="utf-8") as f:
        f.write(f"pyfunc_call:{{pyfuncitem.name}}\n")
    return None

def pytest_exception_interact(node, call, report):
    with LOG.open("a", encoding="utf-8") as f:
        f.write(f"exception_interact:{{node.name}}\n")
"#,
            hook_log.to_string_lossy()
        ),
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_hooks.py"),
        "def test_ok():\n    assert 1 == 1\n\ndef test_boom():\n    assert False\n",
    )
    .unwrap();

    // Part A: custom pytest_pyfunc_call & pytest_exception_interact must fire with fast_path=true.
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_hooks.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        fast_path: true,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("hooks run");
    assert_ne!(rep.exit_code, 0);
    let logged = fs::read_to_string(&hook_log).expect("hook log");
    assert!(
        logged.contains("pyfunc_call:test_ok"),
        "pytest_pyfunc_call was bypassed by fast-path: {logged}"
    );
    assert!(
        logged.contains("exception_interact:test_boom"),
        "pytest_exception_interact was bypassed by fast-path: {logged}"
    );

    // Part B: in a standalone repo with no custom hooks, returning non-None
    // under filterwarnings=["error"] MUST fail with PytestReturnNotNoneWarning!
    let tmp_ret = tempfile::tempdir().expect("temp ret repo");
    let repo_ret = tmp_ret.path().to_path_buf();
    fs::create_dir_all(repo_ret.join("tests")).unwrap();
    fs::write(
        repo_ret.join("pyproject.toml"),
        "[tool.pytest.ini_options]\nfilterwarnings = [\"error\"]\n",
    )
    .unwrap();
    fs::write(
        repo_ret.join("tests/test_ret.py"),
        "def test_returns_value():\n    return 42\n",
    )
    .unwrap();
    let rep_ret = execute_cold_run(&RunConfig {
        project_root: repo_ret,
        python_exe: python,
        targets: vec!["tests/test_ret.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        fast_path: true,
        // Even with background exception plugins disabled, pytest must run every item.
        extra_pytest_args: vec![
            "-p".to_owned(),
            "no:threadexception".to_owned(),
            "-p".to_owned(),
            "no:unraisableexception".to_owned(),
        ],
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("return non-none run");
    assert_ne!(
        rep_ret.exit_code, 0,
        "non-None return under filterwarnings=error must fail: {:?}",
        rep_ret.results
    );
    let r = &rep_ret.results[0];
    assert!(
        !r.fast_path,
        "test_returns_value must execute through pytest: {r:?}"
    );
    assert_eq!(r.outcome, TestOutcome::Failed);
    assert!(
        r.longrepr
            .as_deref()
            .unwrap_or("")
            .contains("PytestReturnNotNoneWarning"),
        "expected PytestReturnNotNoneWarning, got: {r:?}"
    );
}

#[tokio::test]
async fn r2_36_multi_attempt_protocol_preserves_genuine_non_rerun_failure() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        r#"from _pytest.runner import runtestprotocol

def pytest_runtest_protocol(item, nextitem):
    # Attempt 1 logs a genuine non-rerun failure; attempt 2 passes.
    runtestprotocol(item, nextitem=nextitem)
    runtestprotocol(item, nextitem=nextitem)
    return True
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_double.py"),
        "COUNT = 0\n\ndef test_fail_then_pass():\n    global COUNT\n    COUNT += 1\n    assert COUNT >= 2, 'attempt 1 genuine failure'\n",
    )
    .unwrap();

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_double.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("multi-attempt run");
    assert_ne!(
        rep.exit_code, 0,
        "genuine non-rerun failure on attempt 1 must not be hidden by attempt 2 pass: {:?}",
        rep.results
    );
    assert_eq!(rep.results[0].outcome, TestOutcome::Failed);
}

#[tokio::test]
async fn r2_37_strip_xdist3_maxschedchunk_and_testrunuid_addopts() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        r#"[tool.pytest.ini_options]
addopts = "-n auto --maxschedchunk 2 --maxschedchunk=4 --testrunuid=uid123 --testrunuid uid456 -m 'not slow'"
markers = ["slow: slow test"]
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_xdist3.py"),
        "import pytest\n\ndef test_fast():\n    assert True\n\n@pytest.mark.slow\ndef test_slow():\n    assert False\n",
    )
    .unwrap();

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_xdist3.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("xdist3 addopts run");
    assert_eq!(
        rep.exit_code, 0,
        "xdist 3.x addopts must be stripped cleanly: results={:?}, collect_errors={:?}",
        rep.results, rep.collection_errors
    );
    assert_eq!(rep.passed, 1);
    assert_eq!(rep.deselected, 1);
}

#[tokio::test]
async fn r2_43_clean_skip_and_xfail_reason_formatting() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_reasons.py"),
        r#"import pytest

def test_skip_msg():
    pytest.skip("clean skip message r2_43")

@pytest.mark.xfail(reason="clean xfail reason r2_43")
def test_xfail_msg():
    assert 1 == 2
"#,
    )
    .unwrap();

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_reasons.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        fast_path: false,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("reasons run");
    assert_eq!(rep.exit_code, 0);

    let sk = rep
        .results
        .iter()
        .find(|r| r.nodeid.ends_with("test_skip_msg"))
        .expect("skip result");
    let sk_lr = sk.longrepr.as_deref().unwrap_or("");
    assert_eq!(
        sk_lr, "clean skip message r2_43",
        "skip reason must not leak raw Python 3-tuple repr"
    );

    let xf = rep
        .results
        .iter()
        .find(|r| r.nodeid.ends_with("test_xfail_msg"))
        .expect("xfail result");
    let xf_lr = xf.longrepr.as_deref().unwrap_or("");
    assert!(
        xf_lr.contains("clean xfail reason r2_43"),
        "xfail reason must preserve wasxfail message, got: {xf_lr}"
    );
}

#[test]
fn timed_function_shards_use_positions_even_with_different_parameter_ids() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    fs::write(
        tmp.path().join("test_work.py"),
        r#"
import os
import pytest

@pytest.mark.parametrize("n", range(8), ids=lambda n: f"{n}-{os.getpid()}")
def test_work(n):
    pass
"#,
    )
    .unwrap();
    // Change the local function metadata without changing the collected order.
    fs::write(
        tmp.path().join("conftest.py"),
        r#"
import pytest
class CustomFunction(pytest.Function):
    pass

def pytest_collection_modifyitems(items):
    items[0].__class__ = CustomFunction
    items[0].originalname = "altered"
"#,
    )
    .unwrap();
    for shard in 0..2 {
        let mut worker =
            WorkerHarness::spawn(&python, serde_json::json!({"project_root": tmp.path()}));
        let mut collect = |positions: &[usize], explicit: Option<Vec<String>>| {
            let events = worker.run_unit(serde_json::json!({
                "cmd": "run_unit", "unit_id": format!("shard_{shard}"),
                "paths": ["test_work.py"], "shard_index": shard, "shard_total": 2,
                "shard_positions": positions, "collect_only": true,
                "explicit_nodeids": explicit,
            }));
            let event = events
                .iter()
                .find(|e| e["event"] == "unit_collected")
                .unwrap();
            serde_json::from_value::<Vec<String>>(event["nodeids"].clone()).unwrap()
        };
        let positions = [1, 0, 0, 1, 1, 0, 0, 1];
        let selected = collect(&positions, None);
        let indices = |ids: &[String]| {
            ids.iter()
                .map(|id| {
                    id.split_once('[')
                        .unwrap()
                        .1
                        .split_once('-')
                        .unwrap()
                        .0
                        .parse::<usize>()
                        .unwrap()
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(indices(&selected), [[1, 2, 5, 6], [0, 3, 4, 7]][shard]);
        // Changed row count keeps modulo coverage. Recovery uses explicit IDs directly.
        assert_eq!(
            indices(&collect(&positions[..6], None)),
            [[0, 2, 4, 6], [1, 3, 5, 7]][shard]
        );
        let remaining = selected[1..].to_vec();
        assert_eq!(collect(&positions, Some(remaining.clone())), remaining);
        let (status, _) = worker.shutdown();
        assert!(status.success());
    }
}

#[test]
fn opt_2_select_shard_splits_oversized_stateless_class_and_keeps_stateful_class_intact() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();

    // Mixed file: TestHuge (24 stateless tests) + 4 TestTiny classes (1 test each).
    let mut mixed = String::from("class TestHuge:\n");
    for i in 0..24 {
        mixed.push_str(&format!("    def test_h_{i}(self):\n        assert True\n"));
    }
    for i in 0..4 {
        mixed.push_str(&format!(
            "\nclass TestTiny{i}:\n    def test_t(self):\n        assert True\n"
        ));
    }
    fs::write(repo.join("tests/test_mixed.py"), mixed).unwrap();

    // Stateful class-fixture file: TestStateful (8 tests sharing scope="class" fixture).
    let mut stateful = String::from(
        "import pytest\n\n@pytest.fixture(scope='class')\ndef cls_state():\n    return []\n\nclass TestStateful:\n",
    );
    for i in 0..8 {
        stateful.push_str(&format!(
            "    def test_s_{i}(self, cls_state):\n        cls_state.append({i})\n        assert len(cls_state) == {n}\n",
            n = i + 1
        ));
    }
    stateful.push_str("\nclass TestOther:\n    def test_o(self):\n        assert True\n");
    fs::write(repo.join("tests/test_stateful.py"), stateful).unwrap();

    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    let mut seen_mixed: HashSet<String> = HashSet::new();
    let mut shard_sizes: Vec<usize> = Vec::new();
    for shard_idx in 0..4 {
        let evs = w.run_unit(serde_json::json!({
            "cmd": "run_unit",
            "unit_id": format!("mix_{shard_idx}"),
            "paths": ["tests/test_mixed.py"],
            "shard_index": shard_idx,
            "shard_total": 4,
            "collect_only": true,
        }));
        let col = evs
            .iter()
            .find(|e| e["event"] == "unit_collected")
            .expect("unit_collected");
        let nids: Vec<String> = col["nodeids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        shard_sizes.push(nids.len());
        for nid in nids {
            assert!(
                seen_mixed.insert(nid.clone()),
                "duplicate sharded nodeid: {nid}"
            );
        }
    }
    assert_eq!(seen_mixed.len(), 28, "all 28 mixed tests must be covered");
    let max_shard = *shard_sizes.iter().max().unwrap();
    assert!(
        max_shard <= 9,
        "TestHuge (24 items) must be split across shards, got shard sizes: {shard_sizes:?}"
    );

    // Stateful class must NOT be split across shards.
    let mut stateful_shards_with_cls = 0usize;
    for shard_idx in 0..2 {
        let evs = w.run_unit(serde_json::json!({
            "cmd": "run_unit",
            "unit_id": format!("st_{shard_idx}"),
            "paths": ["tests/test_stateful.py"],
            "shard_index": shard_idx,
            "shard_total": 2,
        }));
        let col = evs
            .iter()
            .find(|e| e["event"] == "unit_collected")
            .expect("unit_collected");
        let nids: Vec<&str> = col["nodeids"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        if nids.iter().any(|n| n.contains("TestStateful")) {
            stateful_shards_with_cls += 1;
        }
        for r in evs.iter().filter(|e| e["event"] == "test_result") {
            assert_eq!(r["outcome"], "passed", "stateful class test failed: {r}");
        }
    }
    assert_eq!(
        stateful_shards_with_cls, 1,
        "stateful scope='class' fixture class must remain in a single shard"
    );

    let (st, _) = w.shutdown();
    assert!(st.success());
}

#[test]
fn opt_12_two_tool_id_monitoring_captures_repo_code_per_test() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.join("pkg/util.py"),
        "def shared_helper(x):\n    return x * 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_mon.py"),
        r#"from pkg.util import shared_helper

def test_one():
    assert shared_helper(1) == 2

def test_two():
    assert shared_helper(2) == 4

def test_three():
    assert shared_helper(3) == 6
"#,
    )
    .unwrap();

    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    let evs = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u1",
        "paths": ["tests/test_mon.py"],
        "trace": true,
        "trace_granularity": "test",
        "trace_symbols": true,
    }));
    let results: Vec<&Value> = evs.iter().filter(|e| e["event"] == "test_result").collect();
    assert_eq!(results.len(), 3);
    for r in results {
        assert_eq!(r["outcome"], "passed");
        let files: Vec<&str> = r["trace"]["executed_py_files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let syms: Vec<&str> = r["trace"]["executed_symbols"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            files.contains(&"pkg/util.py"),
            "every test must capture pkg/util.py under two-tool-id monitoring: {r}"
        );
        assert!(
            syms.contains(&"pkg/util.py::shared_helper"),
            "every test must capture pkg/util.py::shared_helper symbol: {r}"
        );
    }
    let (st, _) = w.shutdown();
    assert!(st.success());
}

fn create_dir_link(link: &Path, target: &Path) -> bool {
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

#[test]
fn r2_05_in_repo_editable_symlink_canonicalizes_while_out_of_repo_link_stays_lexical() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp workspace");
    let repo = tmp.path().join("repo");
    let ext_linked = tmp.path().join("ext_linked");
    fs::create_dir_all(repo.join("src/strict_app")).unwrap();
    fs::create_dir_all(repo.join("build/__editable__.strict_app-0.1.0")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(&ext_linked).unwrap();

    fs::write(repo.join(".gitignore"), "build/\n").unwrap();
    fs::write(
        repo.join("src/strict_app/__init__.py"),
        r#"from pathlib import Path

def get_value():
    return Path(__file__).with_name("data.json").read_text(encoding="utf-8").strip()
"#,
    )
    .unwrap();
    fs::write(repo.join("src/strict_app/data.json"), "{\"v\": 42}\n").unwrap();

    fs::write(ext_linked.join("__init__.py"), "").unwrap();
    fs::write(
        ext_linked.join("helper.py"),
        r#"from pathlib import Path

def get_ext():
    return Path(__file__).with_name("ext.json").read_text(encoding="utf-8").strip()
"#,
    )
    .unwrap();
    fs::write(ext_linked.join("ext.json"), "{\"ext\": 1}\n").unwrap();

    let in_repo_link = repo.join("build/__editable__.strict_app-0.1.0/strict_app");
    let out_repo_link = repo.join("linked_pkg");
    if !create_dir_link(&in_repo_link, &repo.join("src/strict_app"))
        || !create_dir_link(&out_repo_link, &ext_linked)
    {
        return;
    }

    fs::write(
        repo.join("tests/test_links.py"),
        r#"import sys
from pathlib import Path

BUILD_EDITABLE = str(Path(__file__).resolve().parent.parent / "build" / "__editable__.strict_app-0.1.0")
if BUILD_EDITABLE not in sys.path:
    sys.path.insert(0, BUILD_EDITABLE)

import strict_app
import linked_pkg.helper

def test_in_repo_editable_symlink():
    assert "42" in strict_app.get_value()

def test_out_of_repo_linked_pkg():
    assert "1" in linked_pkg.helper.get_ext()
"#,
    )
    .unwrap();

    // 1. Verify pyrn_worker.py tracer preserves lexical paths and fails closed with symlink taint
    // for BOTH in-repo `__editable__.*` symlinks AND out-of-repo symlinks (never allowing an
    // arbitrary `__editable__.*` symlink to bypass CAS invalidation).
    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    let evs = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u_links",
        "paths": ["tests/test_links.py"],
        "trace": true,
        "trace_granularity": "test",
    }));
    let results: Vec<&Value> = evs.iter().filter(|e| e["event"] == "test_result").collect();
    assert_eq!(results.len(), 2, "expected 2 test results: {evs:?}");

    let in_res = results
        .iter()
        .find(|r| {
            r["nodeid"]
                .as_str()
                .unwrap_or("")
                .ends_with("test_in_repo_editable_symlink")
        })
        .expect("in_res");
    assert_eq!(in_res["outcome"], "passed");
    let in_files: Vec<&str> = in_res["trace"]["executed_py_files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let in_assets: Vec<&str> = in_res["trace"]["read_assets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let in_taints: Vec<&str> = in_res["trace"]["taint_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        in_files.contains(&"build/__editable__.strict_app-0.1.0/strict_app/__init__.py"),
        "in-repo __editable__ symlink must preserve lexical path, got: {in_files:?}"
    );
    assert!(
        in_assets.contains(&"build/__editable__.strict_app-0.1.0/strict_app/data.json"),
        "asset opened via in-repo __editable__ symlink must preserve lexical path, got: {in_assets:?}"
    );
    assert!(
        in_taints.contains(&"dynamic:symlink_code") && in_taints.contains(&"dynamic:symlink_read"),
        "in-repo __editable__ symlink must fail closed with symlink taints, got: {in_taints:?}"
    );

    let out_res = results
        .iter()
        .find(|r| {
            r["nodeid"]
                .as_str()
                .unwrap_or("")
                .ends_with("test_out_of_repo_linked_pkg")
        })
        .expect("out_res");
    assert_eq!(out_res["outcome"], "passed");
    let out_files: Vec<&str> = out_res["trace"]["executed_py_files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let out_assets: Vec<&str> = out_res["trace"]["read_assets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let out_taints: Vec<&str> = out_res["trace"]["taint_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        out_files.contains(&"linked_pkg/helper.py"),
        "out-of-repo link must preserve lexical linked_pkg/helper.py for R2-05 tainting, got: {out_files:?}"
    );
    assert!(
        out_assets.contains(&"linked_pkg/ext.json"),
        "asset under out-of-repo link must preserve lexical linked_pkg/ext.json, got: {out_assets:?}"
    );
    assert!(
        out_taints.contains(&"dynamic:symlink_code")
            && out_taints.contains(&"dynamic:symlink_read"),
        "out-of-repo link must emit symlink taints, got: {out_taints:?}"
    );
    let (st, _) = w.shutdown();
    assert!(st.success());

    // 2. Verify standalone pytest_pyrn_trace.py plugin matches the exact same invariant.
    let trace_out = tmp.path().join("standalone_trace.json");
    let py_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python");
    let out = Command::new(&python)
        .current_dir(&repo)
        .env("PYTHONPATH", &py_dir)
        .args([
            "-m",
            "pytest",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            &trace_out.to_string_lossy(),
            "--pyrn-granularity",
            "test",
            "tests/test_links.py",
        ])
        .output()
        .expect("run standalone pytest_pyrn_trace");
    assert!(
        out.status.success(),
        "standalone pytest_pyrn_trace failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let trace_raw = fs::read_to_string(&trace_out).expect("read trace json");
    let trace_idx = pyrn_core::DynamicTraceIndex::from_json_str(&trace_raw)
        .expect("parse schema v2 standalone trace");
    let st_in = trace_idx
        .by_nodeid
        .values()
        .find(|t| t.nodeid.ends_with("test_in_repo_editable_symlink"))
        .expect("standalone in_res");
    assert!(
        st_in
            .executed_py_files
            .iter()
            .any(|p| p == "build/__editable__.strict_app-0.1.0/strict_app/__init__.py"),
        "standalone tracer must preserve lexical __editable__ symlink path: {:?}",
        st_in.executed_py_files
    );
    assert!(
        st_in
            .read_assets
            .iter()
            .any(|p| p == "build/__editable__.strict_app-0.1.0/strict_app/data.json"),
        "standalone tracer must preserve lexical __editable__ symlink asset: {:?}",
        st_in.read_assets
    );
    assert!(
        st_in
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:symlink_code")
            && st_in
                .taint_reasons
                .iter()
                .any(|r| r == "dynamic:symlink_read"),
        "standalone tracer must taint __editable__ symlink fail-closed: {:?}",
        st_in.taint_reasons
    );

    let st_out = trace_idx
        .by_nodeid
        .values()
        .find(|t| t.nodeid.ends_with("test_out_of_repo_linked_pkg"))
        .expect("standalone out_res");
    assert!(
        st_out
            .executed_py_files
            .iter()
            .any(|p| p == "linked_pkg/helper.py"),
        "standalone tracer must keep out-of-repo lexical path: {:?}",
        st_out.executed_py_files
    );
    assert!(
        st_out
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:symlink_code")
            && st_out
                .taint_reasons
                .iter()
                .any(|r| r == "dynamic:symlink_read"),
        "standalone tracer must taint out-of-repo symlink: {:?}",
        st_out.taint_reasons
    );

    let _ = remove_dir_link(&in_repo_link);
    let _ = remove_dir_link(&out_repo_link);
}

#[test]
fn opt_12_identical_code_objects_in_distinct_files_trace_by_identity() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pkg/__init__.py"), "").unwrap();
    let identical_src = "def f():\n    return 1\n";
    fs::write(repo.join("pkg/a.py"), identical_src).unwrap();
    fs::write(repo.join("pkg/b.py"), identical_src).unwrap();
    fs::write(
        repo.join("tests/test_ident.py"),
        r#"from pkg import a, b

def test_1_both():
    assert a.f.__code__ == b.f.__code__
    assert a.f() == 1 and b.f() == 1

def test_2_only_a():
    assert a.f() == 1

def test_3_only_b():
    assert b.f() == 1
"#,
    )
    .unwrap();

    let assert_trace_separation = |label: &str, records: &[Value]| {
        let find_rec = |suffix: &str| -> &Value {
            records
                .iter()
                .find(|r| r["nodeid"].as_str().unwrap_or("").ends_with(suffix))
                .unwrap_or_else(|| panic!("{label}: missing {suffix}"))
        };
        let get_list = |rec: &Value, key: &str| -> Vec<String> {
            let obj = rec.get("trace").unwrap_or(rec);
            obj[key]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        };

        let r_both = find_rec("test_1_both");
        let both_files = get_list(r_both, "executed_py_files");
        let both_syms = get_list(r_both, "executed_symbols");
        assert!(
            both_files.iter().any(|f| f == "pkg/a.py")
                && both_files.iter().any(|f| f == "pkg/b.py"),
            "{label} test_1_both must capture both pkg/a.py and pkg/b.py: {both_files:?}"
        );
        assert!(
            both_syms.iter().any(|s| s == "pkg/a.py::f")
                && both_syms.iter().any(|s| s == "pkg/b.py::f"),
            "{label} test_1_both must capture both symbols: {both_syms:?}"
        );

        let r_a = find_rec("test_2_only_a");
        let a_files = get_list(r_a, "executed_py_files");
        let a_syms = get_list(r_a, "executed_symbols");
        assert!(
            a_files.iter().any(|f| f == "pkg/a.py") && !a_files.iter().any(|f| f == "pkg/b.py"),
            "{label} test_2_only_a must trace pkg/a.py and NOT pkg/b.py: {a_files:?}"
        );
        assert!(
            a_syms.iter().any(|s| s == "pkg/a.py::f") && !a_syms.iter().any(|s| s == "pkg/b.py::f"),
            "{label} test_2_only_a must trace pkg/a.py::f and NOT pkg/b.py::f: {a_syms:?}"
        );

        let r_b = find_rec("test_3_only_b");
        let b_files = get_list(r_b, "executed_py_files");
        let b_syms = get_list(r_b, "executed_symbols");
        assert!(
            b_files.iter().any(|f| f == "pkg/b.py") && !b_files.iter().any(|f| f == "pkg/a.py"),
            "{label} test_3_only_b must trace pkg/b.py and NOT pkg/a.py: {b_files:?}"
        );
        assert!(
            b_syms.iter().any(|s| s == "pkg/b.py::f") && !b_syms.iter().any(|s| s == "pkg/a.py::f"),
            "{label} test_3_only_b must trace pkg/b.py::f and NOT pkg/a.py::f: {b_syms:?}"
        );
    };

    // 1. Worker tracer (`pyrn_worker.py`).
    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    let evs = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u_ident",
        "paths": ["tests/test_ident.py"],
        "trace": true,
        "trace_granularity": "symbol",
        "trace_symbols": true,
    }));
    let worker_results: Vec<Value> = evs
        .into_iter()
        .filter(|e| e["event"] == "test_result")
        .collect();
    assert_eq!(worker_results.len(), 3);
    assert!(worker_results.iter().all(|r| r["outcome"] == "passed"));
    assert_trace_separation("pyrn_worker", &worker_results);
    let (st, _) = w.shutdown();
    assert!(st.success());

    // 2. Standalone plugin (`pytest_pyrn_trace.py`).
    let trace_out = tmp.path().join("ident_trace.json");
    let py_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python");
    let out = Command::new(&python)
        .current_dir(&repo)
        .env("PYTHONPATH", &py_dir)
        .args([
            "-m",
            "pytest",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            &trace_out.to_string_lossy(),
            "--pyrn-granularity",
            "symbol",
            "tests/test_ident.py",
        ])
        .output()
        .expect("run standalone pytest_pyrn_trace");
    assert!(
        out.status.success(),
        "standalone pytest_pyrn_trace failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let trace_doc: Value =
        serde_json::from_str(&fs::read_to_string(&trace_out).expect("read trace json"))
            .expect("parse trace json");
    let standalone_tests = trace_doc["tests"].as_array().expect("tests array");
    assert_trace_separation("pytest_pyrn_trace", standalone_tests);
}

fn remove_dir_link(link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        fs::remove_file(link)
    }
    #[cfg(windows)]
    {
        fs::remove_dir(link)
    }
}

fn create_file_symlink(link: &Path, target: &Path) -> bool {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

#[tokio::test]
async fn r2_05_in_repo_non_editable_symlink_preserves_lexical_dep_and_taints() {
    use pyrn_runner::{UnifiedRunOptions, execute_unified_run};

    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("dir_a")).unwrap();
    fs::create_dir_all(repo.join("dir_b")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();

    fs::write(repo.join("a.json"), "{\"v\": \"a\"}\n").unwrap();
    fs::write(repo.join("b.json"), "{\"v\": \"b\"}\n").unwrap();
    fs::write(repo.join("dir_a/__init__.py"), "").unwrap();
    fs::write(repo.join("dir_a/mod.py"), "def val():\n    return 'a'\n").unwrap();
    fs::write(repo.join("dir_a/cfg.json"), "{\"v\": \"a\"}\n").unwrap();
    fs::write(repo.join("dir_b/__init__.py"), "").unwrap();
    fs::write(repo.join("dir_b/mod.py"), "def val():\n    return 'b'\n").unwrap();
    fs::write(repo.join("dir_b/cfg.json"), "{\"v\": \"b\"}\n").unwrap();

    let active_json = repo.join("active.json");
    let active_dir = repo.join("active_dir");
    let file_link_ok = create_file_symlink(&active_json, &repo.join("a.json"));
    let dir_link_ok = create_dir_link(&active_dir, &repo.join("dir_a"));
    if !dir_link_ok {
        return;
    }

    let mut test_src = String::from(
        r#"import json
import os
from pathlib import Path
import active_dir.mod

def test_dir_symlink_read():
    data = json.loads(Path("active_dir/cfg.json").read_text(encoding="utf-8"))
    assert data["v"] == "a"

def test_dir_symlink_list():
    names = sorted(os.listdir("active_dir"))
    assert "cfg.json" in names

def test_dir_symlink_code():
    assert active_dir.mod.val() == "a"
"#,
    );
    if file_link_ok {
        test_src.push_str(
            r#"
def test_file_symlink_read():
    data = json.loads(Path("active.json").read_text(encoding="utf-8"))
    assert data["v"] == "a"
"#,
        );
    }
    fs::write(repo.join("tests/test_symlinks.py"), test_src).unwrap();

    let assert_symlink_traces = |label: &str, records: &[Value]| {
        let find_rec = |suffix: &str| -> &Value {
            records
                .iter()
                .find(|r| r["nodeid"].as_str().unwrap_or("").ends_with(suffix))
                .unwrap_or_else(|| panic!("{label}: missing {suffix}"))
        };
        let get_list = |rec: &Value, key: &str| -> Vec<String> {
            let obj = rec.get("trace").unwrap_or(rec);
            obj[key]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        };

        let r_read = find_rec("test_dir_symlink_read");
        let assets = get_list(r_read, "read_assets");
        let taints = get_list(r_read, "taint_reasons");
        assert!(
            assets.iter().any(|a| a == "active_dir/cfg.json"),
            "{label} must preserve lexical active_dir/cfg.json, got: {assets:?}"
        );
        assert!(
            taints.iter().any(|t| t == "dynamic:symlink_read"),
            "{label} dir symlink read must be tainted dynamic:symlink_read, got: {taints:?}"
        );

        let r_list = find_rec("test_dir_symlink_list");
        let dirs = get_list(r_list, "listed_dirs");
        let list_taints = get_list(r_list, "taint_reasons");
        assert!(
            dirs.iter().any(|d| d == "active_dir"),
            "{label} must preserve lexical active_dir in listed_dirs, got: {dirs:?}"
        );
        assert!(
            list_taints.iter().any(|t| t == "dynamic:symlink_read"),
            "{label} dir symlink list must be tainted dynamic:symlink_read, got: {list_taints:?}"
        );

        let r_code = find_rec("test_dir_symlink_code");
        let py_files = get_list(r_code, "executed_py_files");
        let code_taints = get_list(r_code, "taint_reasons");
        assert!(
            py_files.iter().any(|f| f == "active_dir/mod.py")
                && !py_files.iter().any(|f| f == "dir_a/mod.py"),
            "{label} non-editable symlinked module must preserve lexical active_dir/mod.py, got: {py_files:?}"
        );
        assert!(
            code_taints.iter().any(|t| t == "dynamic:symlink_code"),
            "{label} non-editable symlinked module must be tainted dynamic:symlink_code, got: {code_taints:?}"
        );

        if file_link_ok {
            let r_file = find_rec("test_file_symlink_read");
            let f_assets = get_list(r_file, "read_assets");
            let f_taints = get_list(r_file, "taint_reasons");
            assert!(
                f_assets.iter().any(|a| a == "active.json")
                    && !f_assets.iter().any(|a| a == "a.json"),
                "{label} file symlink must preserve lexical active.json instead of only a.json, got: {f_assets:?}"
            );
            assert!(
                f_taints.iter().any(|t| t == "dynamic:symlink_read"),
                "{label} file symlink read must be tainted dynamic:symlink_read, got: {f_taints:?}"
            );
        }
    };

    // 1. Worker tracer (`pyrn_worker.py`).
    let mut w = WorkerHarness::spawn(
        &python,
        serde_json::json!({ "project_root": repo.to_string_lossy() }),
    );
    let evs = w.run_unit(serde_json::json!({
        "cmd": "run_unit",
        "unit_id": "u_sym",
        "paths": ["tests/test_symlinks.py"],
        "trace": true,
        "trace_granularity": "test",
    }));
    let worker_results: Vec<Value> = evs
        .into_iter()
        .filter(|e| e["event"] == "test_result")
        .collect();
    assert!(worker_results.iter().all(|r| r["outcome"] == "passed"));
    assert_symlink_traces("pyrn_worker", &worker_results);
    let (st, _) = w.shutdown();
    assert!(st.success());

    // 2. Standalone plugin (`pytest_pyrn_trace.py`).
    let trace_out = tmp.path().join("sym_trace.json");
    let py_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python");
    let out = Command::new(&python)
        .current_dir(&repo)
        .env("PYTHONPATH", &py_dir)
        .args([
            "-m",
            "pytest",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            &trace_out.to_string_lossy(),
            "--pyrn-granularity",
            "test",
            "tests/test_symlinks.py",
        ])
        .output()
        .expect("run standalone pytest_pyrn_trace");
    assert!(
        out.status.success(),
        "standalone pytest_pyrn_trace failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let trace_doc: pyrn_core::DynamicTraceFile =
        serde_json::from_str(&fs::read_to_string(&trace_out).expect("read trace json"))
            .expect("parse trace json");
    let expanded_doc = trace_doc.into_expanded();
    let standalone_tests: Vec<Value> = expanded_doc
        .tests
        .iter()
        .map(|t| serde_json::to_value(t).expect("serialize expanded trace"))
        .collect();
    assert_symlink_traces("pytest_pyrn_trace", &standalone_tests);

    // 3. E2E CAS cache soundness: retargeting active.json -> b.json and active_dir -> dir_b
    // without modifying a.json or dir_a/* MUST NOT serve stale passing CAS hits!
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_symlinks.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run1 = execute_unified_run(&opts).await.expect("run1");
    assert_eq!(
        run1.report.exit_code, 0,
        "run1 must pass: {:?}",
        run1.report
    );
    assert_eq!(
        run1.cache_seeded, 0,
        "symlink-reading tests must not seed CAS entries"
    );

    // Retarget symlinks to dir_b / b.json while leaving dir_a / a.json untouched.
    remove_dir_link(&active_dir).unwrap();
    assert!(create_dir_link(&active_dir, &repo.join("dir_b")));
    if file_link_ok {
        fs::remove_file(&active_json).unwrap();
        assert!(create_file_symlink(&active_json, &repo.join("b.json")));
    }

    let run2 = execute_unified_run(&opts).await.expect("run2");
    assert_ne!(
        run2.report.exit_code, 0,
        "retargeting symlinks to b.json/dir_b must fail instead of returning stale CAS hit: {:?}",
        run2.report
    );
    assert_eq!(run2.report.tests_cached, 0, "must have zero stale CAS hits");

    let _ = remove_dir_link(&active_dir);
    if file_link_ok {
        let _ = fs::remove_file(&active_json);
    }
}

#[tokio::test]
async fn r2_23_conftest_dependency_eviction_restarts_worker_and_preserves_exception_identity() {
    use pyrn_runner::{
        DaemonResponse, DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon,
        serve_daemon,
    };

    let Some(python) = find_test_python() else {
        return;
    };

    // Part 1: Direct worker protocol check reproducing `pkg/__init__.py` importing `leaf`,
    // `pkg/errors.py` defining `AppError`, and `tests/conftest.py` + `tests/test_err.py`
    // both importing `AppError` from `pkg.errors`. Invalidating `pkg/leaf.py` evicts `pkg`
    // and its child `pkg.errors`, so the worker must request restart instead of leaving a
    // stale `AppError` reference bound in `conftest.py`.
    {
        let tmp = tempfile::tempdir().expect("temp repo");
        let repo = tmp.path().to_path_buf();
        fs::create_dir_all(repo.join("pkg")).unwrap();
        fs::create_dir_all(repo.join("tests")).unwrap();
        fs::write(repo.join("pkg/__init__.py"), "from . import leaf\n").unwrap();
        fs::write(repo.join("pkg/leaf.py"), "VAL = 1\n").unwrap();
        fs::write(
            repo.join("pkg/errors.py"),
            "class AppError(Exception):\n    pass\n",
        )
        .unwrap();
        fs::write(
            repo.join("tests/conftest.py"),
            r#"import pytest
from pkg.errors import AppError

@pytest.fixture
def raise_app_error():
    def _boom():
        raise AppError("boom")
    return _boom
"#,
        )
        .unwrap();
        fs::write(
            repo.join("tests/test_err.py"),
            r#"import pytest
from pkg import leaf
from pkg.errors import AppError

def test_raises_same_error_class(raise_app_error):
    assert leaf.VAL == 1
    with pytest.raises(AppError):
        raise_app_error()
"#,
        )
        .unwrap();

        let mut w1 = WorkerHarness::spawn(
            &python,
            serde_json::json!({ "project_root": repo.to_string_lossy() }),
        );
        let ev1 = w1.run_unit(serde_json::json!({
            "cmd": "run_unit",
            "unit_id": "u1",
            "paths": ["tests/test_err.py"],
        }));
        let r1 = ev1
            .iter()
            .find(|e| e["event"] == "test_result")
            .expect("r1");
        assert_eq!(r1["outcome"], "passed", "initial run failed: {r1}");

        // Same-size edit with pinned mtime to `pkg/leaf.py` and `tests/test_err.py`.
        let leaf_path = repo.join("pkg/leaf.py");
        let test_path = repo.join("tests/test_err.py");
        let leaf_mtime = fs::metadata(&leaf_path).unwrap().modified().unwrap();
        let test_mtime = fs::metadata(&test_path).unwrap().modified().unwrap();
        fs::write(&leaf_path, "VAL = 2\n").unwrap();
        fs::write(
            &test_path,
            r#"import pytest
from pkg import leaf
from pkg.errors import AppError

def test_raises_same_error_class(raise_app_error):
    assert leaf.VAL == 2
    with pytest.raises(AppError):
        raise_app_error()
"#,
        )
        .unwrap();
        let _ = fs::File::options()
            .write(true)
            .open(&leaf_path)
            .and_then(|f| f.set_modified(leaf_mtime));
        let _ = fs::File::options()
            .write(true)
            .open(&test_path)
            .and_then(|f| f.set_modified(test_mtime));

        w1.send_cmd(serde_json::json!({
            "cmd": "invalidate",
            "changed_paths": ["pkg/leaf.py"],
        }));
        let inv_ev = w1.read_event().expect("restart signal event");
        assert_eq!(
            inv_ev["event"], "worker_error",
            "evicting a conftest dependency must trigger restart instead of invalidated: {inv_ev}"
        );
        assert!(
            inv_ev["message"]
                .as_str()
                .unwrap_or("")
                .contains("conftest"),
            "restart reason should mention conftest: {inv_ev}"
        );
        let st1 = w1.child.wait().expect("wait recycled worker");
        assert!(
            st1.success(),
            "recycled worker must exit cleanly after teardown: {st1}"
        );

        // Respawned worker loads fresh `pkg.errors.AppError` in both conftest and test.
        let mut w2 = WorkerHarness::spawn(
            &python,
            serde_json::json!({ "project_root": repo.to_string_lossy() }),
        );
        let ev2 = w2.run_unit(serde_json::json!({
            "cmd": "run_unit",
            "unit_id": "u2",
            "paths": ["tests/test_err.py"],
        }));
        let r2 = ev2
            .iter()
            .find(|e| e["event"] == "test_result")
            .expect("r2");
        assert_eq!(
            r2["outcome"], "passed",
            "respawned worker must pass pytest.raises(AppError) with updated leaf.VAL: {r2}"
        );
        let (st2, _) = w2.shutdown();
        assert!(st2.success());
    }

    // Part 2: Negative check — unrelated conftest stays warm without restart on plain test edit.
    {
        let tmp = tempfile::tempdir().expect("temp repo");
        let repo = tmp.path().to_path_buf();
        fs::create_dir_all(repo.join("tests")).unwrap();
        fs::write(
            repo.join("tests/conftest.py"),
            "import pytest\n\n@pytest.fixture\ndef answer():\n    return 42\n",
        )
        .unwrap();
        fs::write(
            repo.join("tests/test_plain.py"),
            "def test_ok(answer):\n    assert answer == 42\n",
        )
        .unwrap();

        let mut w = WorkerHarness::spawn(
            &python,
            serde_json::json!({ "project_root": repo.to_string_lossy() }),
        );
        let ev1 = w.run_unit(serde_json::json!({
            "cmd": "run_unit",
            "unit_id": "u1",
            "paths": ["tests/test_plain.py"],
        }));
        assert_eq!(
            ev1.iter().find(|e| e["event"] == "test_result").unwrap()["outcome"],
            "passed"
        );
        fs::write(
            repo.join("tests/test_plain.py"),
            "def test_ok(answer):\n    assert answer == 40 + 2\n",
        )
        .unwrap();
        w.invalidate(&["tests/test_plain.py"]);
        let ev2 = w.run_unit(serde_json::json!({
            "cmd": "run_unit",
            "unit_id": "u2",
            "paths": ["tests/test_plain.py"],
        }));
        assert_eq!(
            ev2.iter().find(|e| e["event"] == "test_result").unwrap()["outcome"],
            "passed"
        );
        let (st, _) = w.shutdown();
        assert!(st.success());
    }

    // Part 3: Live warm-daemon E2E — editing `tests/pkg/test_leaf.py` (which lives in
    // `test_files`, keeping `core_epoch` unchanged so daemon uses `broadcast_invalidate_all`)
    // transitively evicts `tests.pkg` and `tests.pkg.errors` referenced by `tests/conftest.py`.
    // The daemon must transparently recycle the worker and pass `pytest.raises(AppError)`.
    {
        let tmp = tempfile::tempdir().expect("temp repo");
        let repo = tmp.path().to_path_buf();
        let cache_dir = tempfile::tempdir().expect("cache dir");
        fs::create_dir_all(repo.join("tests/pkg")).unwrap();
        fs::write(
            repo.join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npython_files = [\"test_*.py\"]\n",
        )
        .unwrap();
        fs::write(repo.join("tests/__init__.py"), "").unwrap();
        fs::write(
            repo.join("tests/pkg/__init__.py"),
            "from . import test_leaf\n",
        )
        .unwrap();
        fs::write(repo.join("tests/pkg/test_leaf.py"), "VAL = 1\n").unwrap();
        fs::write(
            repo.join("tests/pkg/errors.py"),
            "class AppError(Exception):\n    pass\n",
        )
        .unwrap();
        fs::write(
            repo.join("tests/conftest.py"),
            r#"import pytest
from tests.pkg.errors import AppError

@pytest.fixture
def raise_app_error():
    def _boom():
        raise AppError("boom")
    return _boom
"#,
        )
        .unwrap();
        fs::write(
            repo.join("tests/test_err.py"),
            r#"import pytest
from tests.pkg import test_leaf
from tests.pkg.errors import AppError

def test_raises_same_error_class(raise_app_error):
    assert test_leaf.VAL == 1
    with pytest.raises(AppError):
        raise_app_error()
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

        let mut initial_epoch = String::new();
        for _ in 0..60 {
            if let Ok(DaemonResponse::Status {
                workers_total,
                code_epoch,
                ..
            }) = daemon_status(&repo, &python, SlotRole::Agent, Some(cache_dir.path())).await
                && workers_total == 1
            {
                initial_epoch = code_epoch;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        assert!(!initial_epoch.is_empty(), "warm daemon failed to start");

        let run_cfg = RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_err.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        };

        let r1 = execute_via_daemon(&run_cfg).await.expect("daemon run 1");
        assert_eq!(r1.exit_code, 0, "daemon run 1 failed: {:?}", r1.results);
        assert_eq!(r1.passed, 1);

        // Edit ONLY test files (`tests/pkg/test_leaf.py` and `tests/test_err.py`), leaving
        // `core_epoch` identical so daemon takes `broadcast_invalidate_all`.
        fs::write(repo.join("tests/pkg/test_leaf.py"), "VAL = 2\n").unwrap();
        fs::write(
            repo.join("tests/test_err.py"),
            r#"import pytest
from tests.pkg import test_leaf
from tests.pkg.errors import AppError

def test_raises_same_error_class(raise_app_error):
    assert test_leaf.VAL == 2
    with pytest.raises(AppError):
        raise_app_error()
"#,
        )
        .unwrap();

        let r2 = execute_via_daemon(&run_cfg).await.expect("daemon run 2");
        assert_eq!(
            r2.exit_code, 0,
            "daemon run 2 must recycle worker and pass pytest.raises(AppError): {:?}",
            r2.results
        );
        assert_eq!(r2.passed, 1);

        let after_status = daemon_status(&repo, &python, SlotRole::Agent, Some(cache_dir.path()))
            .await
            .expect("daemon status after run 2");
        if let DaemonResponse::Status { code_epoch, .. } = after_status {
            assert_eq!(
                code_epoch, initial_epoch,
                "core_epoch must be unchanged so test exercises broadcast_invalidate_all recycle"
            );
        } else {
            panic!("unexpected daemon status: {after_status:?}");
        }

        let _ = daemon_stop(&repo, &python, SlotRole::Agent, Some(cache_dir.path())).await;
        let _ = server_handle.await;
    }
}

#[tokio::test]
async fn r2_explicit_nodeids_reports_matching_plugin_deselections() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let cache_dir = tempfile::tempdir().expect("cache dir");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        r#"def pytest_collection_modifyitems(config, items):
    selected = []
    deselected = []
    for item in items:
        if (
            item.name in ("test_target_deselected", "test_sibling_deselected", "test_cls_desel")
            or item.nodeid.endswith("test_param[drop]")
        ):
            deselected.append(item)
        else:
            selected.append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = selected
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_desel.py"),
        r#"import pytest

def test_target_deselected():
    assert True

def test_sibling_deselected():
    assert True

def test_kept():
    assert True

@pytest.mark.parametrize("kind", ["keep", "drop"])
def test_param(kind):
    assert kind in ("keep", "drop")

class TestGroup:
    def test_cls_keep(self):
        assert True

    def test_cls_desel(self):
        assert True
"#,
    )
    .unwrap();

    // 1. Explicitly requested deselected test -> deselected == 1 (siblings ignored).
    let rep_desel = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_desel.py::test_target_deselected".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("explicit deselected run");
    assert_eq!(rep_desel.passed, 0);
    assert_eq!(
        rep_desel.deselected, 1,
        "explicitly requested test deselected by hook must report deselected=1: {:?}",
        rep_desel
    );

    // 2. Explicitly requested kept test -> deselected == 0 (unrelated deselected siblings ignored).
    let rep_kept = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_desel.py::test_kept".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("explicit kept run");
    assert_eq!(rep_kept.exit_code, 0);
    assert_eq!(rep_kept.passed, 1);
    assert_eq!(
        rep_kept.deselected, 0,
        "unrelated deselected siblings must not count toward explicit kept test: {:?}",
        rep_kept
    );

    // 3. Explicit parametrized base target with 1 of 2 params deselected -> deselected == 1, passed == 1.
    let rep_param = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_desel.py::test_param".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("explicit param run");
    assert_eq!(rep_param.exit_code, 0);
    assert_eq!(rep_param.passed, 1);
    assert_eq!(
        rep_param.deselected, 1,
        "parametrized explicit target must report matching deselected param: {:?}",
        rep_param
    );

    // 4. Explicit class target with 1 of 2 methods deselected -> deselected == 1, passed == 1.
    let rep_cls = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["tests/test_desel.py::TestGroup".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("explicit class run");
    assert_eq!(rep_cls.exit_code, 0);
    assert_eq!(rep_cls.passed, 1);
    assert_eq!(
        rep_cls.deselected, 1,
        "class explicit target must report matching deselected method: {:?}",
        rep_cls
    );
}
