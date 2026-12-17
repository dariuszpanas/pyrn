//! End-to-end CLI tests for `--daemon` live progress, `-v --progress log`, `--ndjson`, and `-s`.

use pyrn_runner::{
    CacheLayout, DaemonResponse, DaemonServeConfig, SlotRole, daemon_status, daemon_stop,
    serve_daemon,
};
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn test_python() -> Option<String> {
    if let Ok(p) = std::env::var("PYRN_TEST_PYTHON")
        && !p.trim().is_empty()
    {
        return Some(p);
    }
    for cand in ["python", "python3"] {
        if Command::new(cand)
            .args(["-c", "import pytest"])
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some(cand.to_owned());
        }
    }
    None
}

async fn wait_for_daemon_ready(
    root: &Path,
    python: &str,
    cache_dir: &Path,
    state_path: &Path,
    daemon: &mut tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut last_err = String::new();
    while Instant::now() < deadline {
        if daemon.is_finished() {
            let outcome = daemon.await;
            panic!("warm daemon exited before becoming ready: {outcome:?}");
        }
        if state_path.is_file() {
            match daemon_status(root, python, SlotRole::Agent, Some(cache_dir)).await {
                Ok(DaemonResponse::Status { .. }) => return,
                Ok(other) => last_err = format!("unexpected status: {other:?}"),
                Err(err) => last_err = format!("{err:#}"),
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("warm daemon did not become ready within 60s (last status error: {last_err})");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_daemon_streams_verbose_log_ndjson_and_passthrough_stdout_live() {
    let Some(python) = test_python() else {
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let repo = work.path().join("repo");
    let cache = work.path().join("cache");
    let waiting = work.path().join("waiting");
    let release = work.path().join("release");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_gate.py"),
        r#"from pathlib import Path
import time

def test_first():
    print("DAEMON_PASSTHROUGH_FIRST", flush=True)
    assert True

def test_gate():
    gate_dir = Path(__file__).resolve().parents[2]
    (gate_dir / "waiting").write_text("1", encoding="utf-8")
    deadline = time.monotonic() + 25.0
    while not (gate_dir / "release").exists():
        assert time.monotonic() < deadline, "timed out waiting for release"
        time.sleep(0.03)
    print("DAEMON_PASSTHROUGH_GATE", flush=True)
    assert True
"#,
    )
    .unwrap();

    let layout = CacheLayout::prepare(Some(&cache), SlotRole::Agent, &repo, &python, "").unwrap();
    let mut daemon = tokio::spawn(serve_daemon(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    }));
    wait_for_daemon_ready(
        &repo,
        &python,
        &cache,
        &layout.daemon_state_path,
        &mut daemon,
    )
    .await;

    let bin = env!("CARGO_BIN_EXE_pyrn");

    // 1. `--daemon -v --progress log`: streams `test_first PASSED` and counts live to stderr
    //    while `test_gate` is still blocked, and never double-prints verbose rows in stdout.
    {
        let _ = fs::remove_file(&waiting);
        let _ = fs::remove_file(&release);
        let mut child = Command::new(bin)
            .args([
                "--plain",
                "run",
                "--daemon",
                "-v",
                "--progress",
                "log",
                "--top-slow=0",
                "--python",
                &python,
                "--repo",
            ])
            .arg(&repo)
            .arg("--cache-dir")
            .arg(&cache)
            .env("TERMINAL_WIDTH", "160")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (tx, rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut log = String::new();
            loop {
                let start = log.len();
                if reader.read_line(&mut log).unwrap() == 0 {
                    break;
                }
                let line = &log[start..];
                if line.ends_with('\n') {
                    let _ = tx.send(line.to_owned());
                }
            }
            log
        });

        let deadline = Instant::now() + Duration::from_secs(20);
        let mut saw_first_row = false;
        let mut saw_progress_counts = false;
        while let Ok(line) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            if line.starts_with("tests/test_gate.py::test_first PASSED") {
                saw_first_row = true;
            }
            if line.contains("1 completed, 0 failed") {
                saw_progress_counts = true;
            }
            if saw_first_row && saw_progress_counts {
                break;
            }
        }
        assert!(!release.exists());
        fs::write(&release, "go").unwrap();
        let output = child.wait_with_output().unwrap();
        let stderr_log = reader.join().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success(), "{stdout}\n{stderr_log}");
        assert!(saw_first_row, "missing live test_first row:\n{stderr_log}");
        assert!(
            saw_progress_counts,
            "missing live progress counts:\n{stderr_log}"
        );
        assert!(
            !stderr_log.contains("running via warm daemon"),
            "blind spinner message must not replace live progress:\n{stderr_log}"
        );
        assert!(
            !stderr_log.contains(['\r', '\x1b']),
            "non-TTY stderr must stay free of control escapes: {stderr_log:?}"
        );
        assert_eq!(stderr_log.matches("::test_first PASSED").count(), 1);
        assert_eq!(stderr_log.matches("::test_gate PASSED").count(), 1);
        // Deduplicated by `out.streamed`: neither test row may be double-printed in stdout.
        assert!(
            !stdout.contains("::test_first"),
            "test_first was double-printed in stdout:\n{stdout}"
        );
        assert!(
            !stdout.contains("::test_gate"),
            "test_gate was double-printed in stdout:\n{stdout}"
        );
    }

    // 2. `--daemon --ndjson`: streams `run_started` and `test_first` live to stdout BEFORE release.
    {
        let _ = fs::remove_file(&waiting);
        let _ = fs::remove_file(&release);
        let mut child = Command::new(bin)
            .args(["run", "--daemon", "--ndjson", "--python", &python, "--repo"])
            .arg(&repo)
            .arg("--cache-dir")
            .arg(&cache)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout_pipe = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout_pipe);
            let mut out = String::new();
            loop {
                let start = out.len();
                if reader.read_line(&mut out).unwrap() == 0 {
                    break;
                }
                let line = &out[start..];
                if line.ends_with('\n') {
                    let _ = tx.send(line.to_owned());
                }
            }
            out
        });

        let deadline = Instant::now() + Duration::from_secs(20);
        let mut saw_started = false;
        let mut saw_first_ndjson = false;
        while let Ok(line) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            let ev: Value = serde_json::from_str(line.trim()).expect("valid NDJSON event");
            if ev["type"] == "run_started" {
                saw_started = true;
            }
            if ev["type"] == "test_finished"
                && ev["nodeid"]
                    .as_str()
                    .is_some_and(|s| s.ends_with("::test_first"))
            {
                saw_first_ndjson = true;
                break;
            }
        }
        assert!(!release.exists());
        fs::write(&release, "go").unwrap();
        let output = child.wait_with_output().unwrap();
        let ndjson_out = reader.join().unwrap();
        assert!(
            output.status.success(),
            "{ndjson_out}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(saw_started, "expected run_started live:\n{ndjson_out}");
        assert!(
            saw_first_ndjson,
            "expected test_first live before release:\n{ndjson_out}"
        );
        let events: Vec<Value> = ndjson_out
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid NDJSON line"))
            .collect();
        let test_events: Vec<&str> = events
            .iter()
            .filter(|e| e["type"] == "test_finished")
            .filter_map(|e| e["nodeid"].as_str())
            .collect();
        assert_eq!(
            test_events.len(),
            2,
            "must not duplicate test_finished: {events:?}"
        );
        let last = events.last().expect("run_finished event");
        assert_eq!(last["type"], "run_finished");
        assert_eq!(last["passed"], 2);
    }

    // 3. `--daemon -s`: forwards live worker stdout chunks to the client's stdout.
    {
        fs::write(&release, "go").unwrap();
        let output = Command::new(bin)
            .args([
                "--plain", "run", "--daemon", "-s", "--python", &python, "--repo",
            ])
            .arg(&repo)
            .arg("--cache-dir")
            .arg(&cache)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(
            stdout.contains("DAEMON_PASSTHROUGH_FIRST"),
            "missing streamed -s stdout from test_first:\n{stdout}"
        );
        assert!(
            stdout.contains("DAEMON_PASSTHROUGH_GATE"),
            "missing streamed -s stdout from test_gate:\n{stdout}"
        );
    }

    daemon_stop(&repo, &python, SlotRole::Agent, Some(&cache))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), daemon)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
