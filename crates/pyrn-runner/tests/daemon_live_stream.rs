//! End-to-end integration tests for live warm-daemon event streaming (#595).

use pyrn_runner::daemon::{
    DaemonServeConfig, DaemonStateFile, daemon_status, daemon_stop, execute_via_daemon,
    serve_daemon,
};
use pyrn_runner::facade::{
    BackendMode, EventSink, ExecVerdict, ExecutionEvent, ExecutionRequest, TestOutcome,
    execute_with_events,
};
use pyrn_runner::protocol::{
    CoverageFilterOptions, DaemonOutputStream, DaemonRequest, DaemonResponse, DaemonRunOverrides,
    DaemonStreamEvent, IgnoreFilterOptions, LastFailedNoFailures,
};
use pyrn_runner::{CacheLayout, RunConfig, SlotRole};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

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

fn build_run_request(auth_token: String, stream_events: bool) -> DaemonRequest {
    DaemonRequest::Run {
        auth_token,
        paths: vec!["tests/test_gate.py".to_owned()],
        markers: None,
        keyword: None,
        test_timeout_secs: 30,
        reruns: 0,
        fast_path: true,
        shard_heavy: true,
        trace: false,
        trace_granularity: "file".to_owned(),
        trace_symbols: true,
        cov_sysmon: false,
        cov_out: None,
        cov_filters: Box::new(CoverageFilterOptions::default()),
        explicit_nodeids_by_file: None,
        exclude_nodeids_by_file: None,
        maxfail: None,
        last_failed: false,
        last_failed_no_failures: LastFailedNoFailures::All,
        failed_first: false,
        ignore_filters: Box::new(IgnoreFilterOptions::default()),
        collect_only: false,
        run_overrides: Box::new(DaemonRunOverrides {
            stream_events,
            ..DaemonRunOverrides::default()
        }),
    }
}

async fn read_next_response<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> DaemonResponse {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(20), reader.read_line(&mut line))
        .await
        .expect("timed out waiting for daemon frame")
        .expect("read daemon frame");
    assert!(n > 0, "daemon closed socket unexpectedly");
    serde_json::from_str(line.trim_end()).expect("valid DaemonResponse JSON")
}

struct GateReleasingSink {
    release_path: PathBuf,
    released_on_first: bool,
    events: Vec<(Instant, ExecutionEvent)>,
}

impl EventSink for GateReleasingSink {
    fn on_event(&mut self, event: ExecutionEvent) {
        if let ExecutionEvent::TestFinished {
            ref nodeid,
            outcome,
            ..
        } = event
            && nodeid.ends_with("::test_first")
            && outcome == TestOutcome::Passed
        {
            fs::write(&self.release_path, "go").expect("release gated test from EventSink");
            self.released_on_first = true;
        }
        self.events.push((Instant::now(), event));
    }
}

#[tokio::test]
async fn daemon_streams_live_events_preserves_compat_survives_disconnect_and_feeds_facade() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let cache = tmp.path().join("cache");
    let waiting = tmp.path().join("waiting");
    let release = tmp.path().join("release");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        root.join("tests/test_gate.py"),
        r#"from pathlib import Path
import time

def test_first():
    assert 1 + 1 == 2

def test_gate():
    gate_dir = Path(__file__).resolve().parents[2]
    (gate_dir / "waiting").write_text("1", encoding="utf-8")
    deadline = time.monotonic() + 25.0
    while not (gate_dir / "release").exists():
        assert time.monotonic() < deadline, "timed out waiting for release gate"
        time.sleep(0.03)
    assert True
"#,
    )
    .unwrap();

    let layout = CacheLayout::prepare(Some(&cache), SlotRole::Agent, &root, &python, "").unwrap();
    let server = DaemonServeConfig {
        project_root: root.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        config_file: None,
        markers: None,
        extra_pytest_args: Vec::new(),
        sqlite_template: false,
    };
    let mut daemon_handle = tokio::spawn(serve_daemon(server));
    wait_for_daemon_ready(
        &root,
        &python,
        &cache,
        &layout.daemon_state_path,
        &mut daemon_handle,
    )
    .await;
    let state: DaemonStateFile =
        serde_json::from_str(&fs::read_to_string(&layout.daemon_state_path).unwrap()).unwrap();

    // 1. Incremental streaming: verify `RunPlan`, `UnitStarted`, and `TestFinished(test_first)`
    //    arrive over the socket BEFORE `release` is written (while `test_gate` is still blocked).
    {
        let mut sock = TcpStream::connect((state.host.as_str(), state.port))
            .await
            .unwrap();
        let req = build_run_request(state.auth_token.clone(), true);
        let mut wire = serde_json::to_string(&req).unwrap();
        wire.push('\n');
        sock.write_all(wire.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();

        let mut reader = BufReader::new(sock);
        let mut saw_plan = false;
        let mut saw_unit_started = false;
        let mut saw_first_finished = false;
        while !saw_first_finished {
            match read_next_response(&mut reader).await {
                DaemonResponse::Event { event } => match event {
                    DaemonStreamEvent::RunPlan {
                        workers,
                        total_units,
                        ..
                    } => {
                        assert_eq!(workers, 1);
                        assert_eq!(total_units, 1);
                        saw_plan = true;
                    }
                    DaemonStreamEvent::UnitStarted { active_workers, .. } => {
                        assert_eq!(active_workers, 1);
                        saw_unit_started = true;
                    }
                    DaemonStreamEvent::TestFinished {
                        nodeid, outcome, ..
                    } if nodeid.ends_with("::test_first") => {
                        assert_eq!(outcome, TestOutcome::Passed);
                        saw_first_finished = true;
                    }
                    _ => {}
                },
                other => panic!("expected live Event before RunResult, got {other:?}"),
            }
        }
        assert!(saw_plan, "expected RunPlan before first TestFinished");
        assert!(
            saw_unit_started,
            "expected UnitStarted before first TestFinished"
        );
        // `test_gate` is still blocked because `release` does not exist yet.
        assert!(!release.exists());
        fs::write(&release, "go").unwrap();

        let mut saw_gate_finished = false;
        let report = loop {
            match read_next_response(&mut reader).await {
                DaemonResponse::Event {
                    event:
                        DaemonStreamEvent::TestFinished {
                            nodeid, outcome, ..
                        },
                } if nodeid.ends_with("::test_gate") => {
                    assert_eq!(outcome, TestOutcome::Passed);
                    saw_gate_finished = true;
                }
                DaemonResponse::Event { .. } => {}
                DaemonResponse::RunResult { report } => break *report,
                other => panic!("unexpected terminal daemon frame: {other:?}"),
            }
        };
        assert!(saw_gate_finished);
        assert_eq!((report.exit_code, report.passed), (0, 2), "{report:?}");
    }

    // 2. Backward compatibility (`stream_events: false`): first frame must be `RunResult`.
    {
        let mut sock = TcpStream::connect((state.host.as_str(), state.port))
            .await
            .unwrap();
        let req = build_run_request(state.auth_token.clone(), false);
        let mut wire = serde_json::to_string(&req).unwrap();
        wire.push('\n');
        sock.write_all(wire.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();

        let mut reader = BufReader::new(sock);
        match read_next_response(&mut reader).await {
            DaemonResponse::RunResult { report } => {
                assert_eq!((report.exit_code, report.passed), (0, 2), "{report:?}");
            }
            other => panic!("stream_events=false must send only RunResult, got {other:?}"),
        }
    }

    // 3. Client disconnect mid-stream must not crash or stall the daemon server.
    {
        let _ = fs::remove_file(&waiting);
        let _ = fs::remove_file(&release);
        let mut sock = TcpStream::connect((state.host.as_str(), state.port))
            .await
            .unwrap();
        let req = build_run_request(state.auth_token.clone(), true);
        let mut wire = serde_json::to_string(&req).unwrap();
        wire.push('\n');
        sock.write_all(wire.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();

        let mut reader = BufReader::new(sock);
        loop {
            match read_next_response(&mut reader).await {
                DaemonResponse::Event {
                    event: DaemonStreamEvent::TestFinished { nodeid, .. },
                } if nodeid.ends_with("::test_first") => break,
                DaemonResponse::Event { .. } => {}
                other => panic!("expected live test_first before disconnect, got {other:?}"),
            }
        }
        // Abruptly disconnect while `test_gate` is still executing, then unblock the worker.
        drop(reader);
        fs::write(&release, "go").unwrap();

        // Subsequent daemon status and run must both succeed cleanly on the same daemon.
        let status = daemon_status(&root, &python, SlotRole::Agent, Some(&cache))
            .await
            .expect("daemon stays responsive after client disconnect");
        assert!(matches!(status, DaemonResponse::Status { .. }));

        let follow_up = execute_via_daemon(&RunConfig {
            project_root: root.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_gate.py".to_owned()],
            cache_dir: Some(cache.clone()),
            workers: Some(1),
            ..RunConfig::default()
        })
        .await
        .expect("follow-up daemon run after mid-stream disconnect");
        assert_eq!((follow_up.exit_code, follow_up.passed), (0, 2));
    }

    // 4. `facade::execute_with_events` with `.daemon(true)` receives `TestFinished(test_first)`
    //    incrementally in real time (proved by releasing the `test_gate` barrier inside `on_event`).
    {
        let _ = fs::remove_file(&waiting);
        let _ = fs::remove_file(&release);
        let mut sink = GateReleasingSink {
            release_path: release.clone(),
            released_on_first: false,
            events: Vec::new(),
        };
        let req = ExecutionRequest::new(&root)
            .backend(BackendMode::Pyrn)
            .daemon(true)
            .python(&python)
            .cache_dir(&cache)
            .target("tests/test_gate.py")
            .test_timeout_secs(30);
        let summary = execute_with_events(&req, &mut sink)
            .await
            .expect("facade daemon streaming run");
        assert!(
            sink.released_on_first,
            "EventSink did not receive test_first live"
        );
        assert!(summary.ok, "{summary:?}");
        assert_eq!(summary.verdict, ExecVerdict::Pass);
        assert_eq!(summary.passed, 2);

        let finished_ids: Vec<String> = sink
            .events
            .iter()
            .filter_map(|(_, ev)| match ev {
                ExecutionEvent::TestFinished { nodeid, .. } => Some(nodeid.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(finished_ids.len(), 2, "{:?}", sink.events);
        assert!(
            finished_ids[0].ends_with("::test_first"),
            "{finished_ids:?}"
        );
        assert!(finished_ids[1].ends_with("::test_gate"), "{finished_ids:?}");
        assert!(matches!(
            sink.events.last().map(|(_, ev)| ev),
            Some(ExecutionEvent::RunFinished {
                passed: 2,
                exit_code: 0,
                ..
            })
        ));
    }

    daemon_stop(&root, &python, SlotRole::Agent, Some(&cache))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), daemon_handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn daemon_global_rerun_worker_replacement_preserves_passthrough_stdout_sink() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        root.join("tests/test_rerun_stdout.py"),
        r#"import os
from pathlib import Path

def test_crash_then_recover_stdout():
    counter_path = Path(__file__).resolve().parents[2] / "attempt_count.txt"
    attempt = int(counter_path.read_text(encoding="utf-8")) if counter_path.exists() else 0
    counter_path.write_text(str(attempt + 1), encoding="utf-8")
    if attempt == 0:
        assert False, "initial failure triggers global rerun"
    if attempt == 1:
        os._exit(1)
    print(f"REPLACED_WORKER_PASSTHROUGH_ATTEMPT_{attempt}", flush=True)
    assert True
"#,
    )
    .unwrap();

    let layout = CacheLayout::prepare(Some(&cache), SlotRole::Agent, &root, &python, "").unwrap();
    let mut daemon_handle = tokio::spawn(serve_daemon(DaemonServeConfig {
        project_root: root.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        config_file: None,
        markers: None,
        extra_pytest_args: Vec::new(),
        sqlite_template: false,
    }));
    wait_for_daemon_ready(
        &root,
        &python,
        &cache,
        &layout.daemon_state_path,
        &mut daemon_handle,
    )
    .await;
    let state: DaemonStateFile =
        serde_json::from_str(&fs::read_to_string(&layout.daemon_state_path).unwrap()).unwrap();

    let run_streaming_passthrough = |reruns: u32| {
        let host = state.host.clone();
        let port = state.port;
        let auth_token = state.auth_token.clone();
        async move {
            let mut sock = TcpStream::connect((host.as_str(), port)).await.unwrap();
            let req = DaemonRequest::Run {
                auth_token,
                paths: vec!["tests/test_rerun_stdout.py".to_owned()],
                markers: None,
                keyword: None,
                test_timeout_secs: 30,
                reruns,
                fast_path: true,
                shard_heavy: true,
                trace: false,
                trace_granularity: "file".to_owned(),
                trace_symbols: true,
                cov_sysmon: false,
                cov_out: None,
                cov_filters: Box::new(CoverageFilterOptions::default()),
                explicit_nodeids_by_file: None,
                exclude_nodeids_by_file: None,
                maxfail: None,
                last_failed: false,
                last_failed_no_failures: LastFailedNoFailures::All,
                failed_first: false,
                ignore_filters: Box::new(IgnoreFilterOptions::default()),
                collect_only: false,
                run_overrides: Box::new(DaemonRunOverrides {
                    extra_pytest_args: vec!["-s".to_owned()],
                    passthrough_stdout: true,
                    stream_events: true,
                    ..DaemonRunOverrides::default()
                }),
            };
            let mut wire = serde_json::to_string(&req).unwrap();
            wire.push('\n');
            sock.write_all(wire.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();

            let mut reader = BufReader::new(sock);
            let mut streamed_stdout = String::new();
            let mut saw_resolved_flaky = false;
            let report = loop {
                match read_next_response(&mut reader).await {
                    DaemonResponse::Event { event } => match event {
                        DaemonStreamEvent::OutputChunk {
                            stream: DaemonOutputStream::Stdout,
                            text,
                        } => streamed_stdout.push_str(&text),
                        DaemonStreamEvent::TestFinished {
                            outcome: TestOutcome::Flaky,
                            resolved_retry: true,
                            ..
                        } => saw_resolved_flaky = true,
                        _ => {}
                    },
                    DaemonResponse::RunResult { report } => break *report,
                    other => panic!("unexpected daemon response: {other:?}"),
                }
            };
            (report, streamed_stdout, saw_resolved_flaky)
        }
    };

    // Run 1: attempt 0 fails, attempt 1 crashes the global-rerun worker (forcing replacement),
    // attempt 2 runs on the replaced worker and must still stream `-s` stdout chunks.
    let (r1, out1, saw_flaky) = run_streaming_passthrough(2).await;
    assert_eq!((r1.exit_code, r1.flaky), (0, 1), "{r1:?}");
    assert!(saw_flaky, "expected resolved_retry Flaky event");
    assert!(
        out1.contains("REPLACED_WORKER_PASSTHROUGH_ATTEMPT_2"),
        "replaced global-rerun worker dropped stdout sink: {out1:?}"
    );

    // Run 2: warm reuse of that surviving replacement worker must continue forwarding `-s` stdout.
    let (r2, out2, _) = run_streaming_passthrough(0).await;
    assert_eq!((r2.exit_code, r2.passed), (0, 1), "{r2:?}");
    assert!(
        out2.contains("REPLACED_WORKER_PASSTHROUGH_ATTEMPT_3"),
        "surviving replacement worker dropped stdout sink on follow-up run: {out2:?}"
    );

    daemon_stop(&root, &python, SlotRole::Agent, Some(&cache))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), daemon_handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn daemon_passthrough_streams_conftest_startup_stdout_on_worker_recycle() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        root.join("conftest.py"),
        r#"import os
import sys

os.write(1, b"CONFTEST_MODULE_BOOT_STDOUT\n")

def pytest_configure(config):
    sys.__stdout__.write("CONFTEST_CONFIGURE_HOOK_STDOUT\n")
    sys.__stdout__.flush()
"#,
    )
    .unwrap();
    fs::write(
        root.join("tests/test_startup_stdout.py"),
        r#"def test_body_prints():
    print("TEST_BODY_PASSTHROUGH_STDOUT", flush=True)
    assert True
"#,
    )
    .unwrap();

    let layout = CacheLayout::prepare(Some(&cache), SlotRole::Agent, &root, &python, "").unwrap();
    let mut daemon_handle = tokio::spawn(serve_daemon(DaemonServeConfig {
        project_root: root.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        config_file: None,
        markers: None,
        extra_pytest_args: Vec::new(),
        sqlite_template: false,
    }));
    wait_for_daemon_ready(
        &root,
        &python,
        &cache,
        &layout.daemon_state_path,
        &mut daemon_handle,
    )
    .await;
    let state: DaemonStateFile =
        serde_json::from_str(&fs::read_to_string(&layout.daemon_state_path).unwrap()).unwrap();

    // First `-s` request recycles workers (`passthrough_stdout` transitions false -> true);
    // module-level and `pytest_configure` prints in `conftest.py` must stream to the client.
    let mut sock = TcpStream::connect((state.host.as_str(), state.port))
        .await
        .unwrap();
    let req = DaemonRequest::Run {
        auth_token: state.auth_token.clone(),
        paths: vec!["tests/test_startup_stdout.py".to_owned()],
        markers: None,
        keyword: None,
        test_timeout_secs: 30,
        reruns: 0,
        fast_path: true,
        shard_heavy: true,
        trace: false,
        trace_granularity: "file".to_owned(),
        trace_symbols: true,
        cov_sysmon: false,
        cov_out: None,
        cov_filters: Box::new(CoverageFilterOptions::default()),
        explicit_nodeids_by_file: None,
        exclude_nodeids_by_file: None,
        maxfail: None,
        last_failed: false,
        last_failed_no_failures: LastFailedNoFailures::All,
        failed_first: false,
        ignore_filters: Box::new(IgnoreFilterOptions::default()),
        collect_only: false,
        run_overrides: Box::new(DaemonRunOverrides {
            extra_pytest_args: vec!["-s".to_owned()],
            passthrough_stdout: true,
            stream_events: true,
            ..DaemonRunOverrides::default()
        }),
    };
    let mut wire = serde_json::to_string(&req).unwrap();
    wire.push('\n');
    sock.write_all(wire.as_bytes()).await.unwrap();
    sock.flush().await.unwrap();

    let mut reader = BufReader::new(sock);
    let mut streamed_stdout = String::new();
    let report = loop {
        match read_next_response(&mut reader).await {
            DaemonResponse::Event {
                event:
                    DaemonStreamEvent::OutputChunk {
                        stream: DaemonOutputStream::Stdout,
                        text,
                    },
            } => streamed_stdout.push_str(&text),
            DaemonResponse::Event { .. } => {}
            DaemonResponse::RunResult { report } => break *report,
            other => panic!("unexpected daemon response: {other:?}"),
        }
    };
    assert_eq!((report.exit_code, report.passed), (0, 1), "{report:?}");
    assert!(
        streamed_stdout.contains("CONFTEST_MODULE_BOOT_STDOUT"),
        "missing conftest.py top-level startup print on worker recycle: {streamed_stdout:?}"
    );
    assert!(
        streamed_stdout.contains("CONFTEST_CONFIGURE_HOOK_STDOUT"),
        "missing pytest_configure hook startup print on worker recycle: {streamed_stdout:?}"
    );
    assert!(
        streamed_stdout.contains("TEST_BODY_PASSTHROUGH_STDOUT"),
        "missing test body passthrough print: {streamed_stdout:?}"
    );

    daemon_stop(&root, &python, SlotRole::Agent, Some(&cache))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), daemon_handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
