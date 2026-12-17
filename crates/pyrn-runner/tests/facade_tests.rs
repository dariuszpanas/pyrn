//! External integration tests for the public `pyrn_runner::facade` API.
//!
//! Strictly imports public types and functions from `pyrn_runner::facade` without referencing
//! internal runner modules (`RunConfig`, `UnifiedRunOptions`, `supervisor`, `hybrid`, etc.).

use pyrn_runner::facade::{
    BackendMode, EventSink, ExecVerdict, ExecutionEvent, ExecutionRequest, ExecutionSummary,
    TestOutcome, execute, execute_blocking, execute_with_events, execute_with_events_blocking,
    qualify, qualify_blocking,
};
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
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

struct TimedEventRecorder {
    events: Vec<(Instant, ExecutionEvent)>,
}

impl TimedEventRecorder {
    fn new() -> Self {
        Self { events: Vec::new() }
    }
}

impl EventSink for TimedEventRecorder {
    fn on_event(&mut self, event: ExecutionEvent) {
        self.events.push((Instant::now(), event));
    }
}

#[tokio::test]
async fn facade_execute_reports_outcomes_junitxml_and_collection_errors() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_outcomes.py"),
        r#"import pytest

def test_pass_one():
    assert 1 + 1 == 2

def test_pass_two():
    assert "pyrn".upper() == "PYRN"

def test_fail_one():
    assert 2 * 2 == 5

@pytest.mark.skip(reason="intentional skip")
def test_skip_one():
    assert False

@pytest.mark.xfail(reason="expected failure")
def test_xfail_one():
    assert False
"#,
    )
    .unwrap();

    let request = ExecutionRequest::new(&repo)
        .backend(BackendMode::Pyrn)
        .workers(2)
        .python(&python)
        .cache_dir(&cache)
        .junitxml("reports/junit.xml")
        .junit_suite_name("facade-suite")
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");

    let summary = execute(&request).await.unwrap();
    assert!(!summary.ok);
    assert_eq!(summary.exit_code, 1);
    assert_eq!(summary.verdict, ExecVerdict::Failed);
    assert_eq!(summary.backend, BackendMode::Pyrn);
    assert_eq!(summary.total_collected, 5);
    assert_eq!(summary.passed, 2);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.skipped, 1);
    assert_eq!(summary.xfailed, 1);
    assert_eq!(summary.failures.len(), 1, "{:?}", summary.failures);
    assert_eq!(
        summary.failures[0].nodeid,
        "tests/test_outcomes.py::test_fail_one"
    );
    assert_eq!(summary.failures[0].outcome, TestOutcome::Failed);
    assert!(summary.failures[0].message.is_some());

    let junit_path = summary.junitxml.as_ref().expect("junitxml path recorded");
    assert!(junit_path.is_file(), "missing {}", junit_path.display());
    let xml = fs::read_to_string(junit_path).unwrap();
    assert!(xml.contains("facade-suite"), "{xml}");
    assert!(xml.contains("test_fail_one"), "{xml}");
    assert!(xml.contains("test_pass_one"), "{xml}");

    // Summary must serialize and deserialize cleanly as pure value types.
    let encoded = serde_json::to_string(&summary).unwrap();
    let decoded: ExecutionSummary = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, summary);

    // Collection errors must never be swallowed or dropped from `failures`.
    fs::write(
        repo.join("tests/test_broken_syntax.py"),
        "def test_broken(:\n    pass\n",
    )
    .unwrap();
    let broken_req = ExecutionRequest::new(&repo)
        .backend(BackendMode::Pyrn)
        .target("tests/test_broken_syntax.py")
        .workers(1)
        .python(&python)
        .cache_dir(&cache)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");
    let broken = execute(&broken_req).await.unwrap();
    assert!(!broken.ok);
    assert_eq!(broken.exit_code, 2);
    assert_eq!(broken.verdict, ExecVerdict::ConfigError);
    assert!(
        !broken.collection_errors.is_empty(),
        "expected collection error: {broken:?}"
    );
    assert!(
        !broken.failures.is_empty(),
        "collection errors must be reflected in failures: {broken:?}"
    );
}

#[tokio::test]
async fn facade_execute_with_events_streams_ordered_live_events_for_pyrn_and_pytest() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_a_fast.py"),
        "def test_fast_a():\n    assert 1 == 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_b_slow.py"),
        "import time\n\ndef test_slow_b():\n    time.sleep(0.25)\n    assert 2 == 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_c_fast.py"),
        "def test_fast_c():\n    assert 3 == 3\n",
    )
    .unwrap();

    // 1. Live streaming through PyRN worker backend.
    let pyrn_req = ExecutionRequest::new(repo.join("."))
        .backend(BackendMode::Pyrn)
        .workers(1)
        .python(&python)
        .cache_dir(&cache)
        .test_timeout_secs(30)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");

    let mut recorder = TimedEventRecorder::new();
    let pyrn_summary = execute_with_events(&pyrn_req, &mut recorder).await.unwrap();
    assert!(pyrn_summary.ok, "{pyrn_summary:?}");
    assert_eq!(pyrn_summary.backend, BackendMode::Pyrn);
    assert_eq!(pyrn_summary.passed, 3);

    assert!(
        recorder.events.len() >= 6,
        "expected RunStarted + BackendSelected + 3 TestFinished + RunFinished, got {:?}",
        recorder.events
    );
    assert!(
        matches!(
            &recorder.events[0].1,
            ExecutionEvent::RunStarted {
                requested_backend: BackendMode::Pyrn,
                ..
            }
        ),
        "first event must be RunStarted: {:?}",
        recorder.events[0].1
    );
    assert!(
        matches!(
            &recorder.events[1].1,
            ExecutionEvent::BackendSelected {
                backend: BackendMode::Pyrn,
                ..
            }
        ),
        "second event must be BackendSelected(Pyrn): {:?}",
        recorder.events[1].1
    );
    assert!(
        matches!(
            &recorder.events.last().unwrap().1,
            ExecutionEvent::RunFinished {
                verdict: ExecVerdict::Pass,
                exit_code: 0,
                backend: BackendMode::Pyrn,
                passed: 3,
                failed: 0,
                ..
            }
        ),
        "last event must be RunFinished: {:?}",
        recorder.events.last().unwrap().1
    );

    let middle = &recorder.events[2..recorder.events.len() - 1];
    let mut seen_pyrn = BTreeMap::new();
    for (ts, ev) in middle {
        match ev {
            ExecutionEvent::TestFinished {
                nodeid, outcome, ..
            } => {
                assert_eq!(*outcome, TestOutcome::Passed);
                seen_pyrn.insert(nodeid.clone(), *ts);
            }
            other => panic!("unexpected middle event: {other:?}"),
        }
    }
    assert_eq!(seen_pyrn.len(), 3, "{seen_pyrn:?}");
    let first_ts = middle.first().unwrap().0;
    let last_ts = middle.last().unwrap().0;
    assert!(
        last_ts.saturating_duration_since(first_ts) >= Duration::from_millis(100),
        "expected live streamed TestFinished timestamps spanning the 250ms test, got {:?}",
        last_ts.saturating_duration_since(first_ts)
    );

    // 2. Ordered event streaming through native `pytest` backend using a closure EventSink.
    let pytest_req = ExecutionRequest::new(&repo)
        .backend(BackendMode::Pytest)
        .python(&python)
        .cache_dir(&cache)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");

    let mut pytest_events = Vec::new();
    let pytest_summary = execute_with_events(&pytest_req, &mut |ev: ExecutionEvent| {
        pytest_events.push(ev);
    })
    .await
    .unwrap();
    assert!(pytest_summary.ok, "{pytest_summary:?}");
    assert_eq!(pytest_summary.backend, BackendMode::Pytest);
    assert_eq!(pytest_summary.passed, 3);
    assert!(matches!(
        pytest_events.first(),
        Some(ExecutionEvent::RunStarted {
            requested_backend: BackendMode::Pytest,
            ..
        })
    ));
    assert!(matches!(
        pytest_events.get(1),
        Some(ExecutionEvent::BackendSelected {
            backend: BackendMode::Pytest,
            ..
        })
    ));
    let pytest_finished: Vec<&str> = pytest_events
        .iter()
        .filter_map(|ev| match ev {
            ExecutionEvent::TestFinished {
                nodeid, worker_id, ..
            } => {
                assert_eq!(worker_id, "pytest");
                Some(nodeid.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(pytest_finished.len(), 3, "{pytest_events:?}");
    assert!(matches!(
        pytest_events.last(),
        Some(ExecutionEvent::RunFinished {
            verdict: ExecVerdict::Pass,
            exit_code: 0,
            backend: BackendMode::Pytest,
            passed: 3,
            ..
        })
    ));
}

#[tokio::test]
async fn facade_hybrid_pytest_files_invocation_dir_and_qualify_bypass() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests/legacy")).unwrap();
    fs::create_dir_all(repo.join("tests/sub")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join(".pyrn.toml"),
        "[runner]\npytest_files = [\"tests/legacy/*.py\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_fast.py"),
        "def test_fast():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/legacy/test_quarantined.py"),
        "def test_quarantined():\n    assert 2 + 2 == 4\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_extra_legacy.py"),
        "def test_extra_legacy():\n    assert 3 + 3 == 6\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/sub/test_nested.py"),
        "def test_nested():\n    assert 4 + 4 == 8\n",
    )
    .unwrap();

    // 1. Hybrid `pytest_files` via ExecutionRequest splits PyRN and native pytest lanes.
    let hybrid_req = ExecutionRequest::new(&repo)
        .pytest_files(["*_legacy.py"])
        .workers(2)
        .python(&python)
        .cache_dir(&cache)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");

    let mut hybrid_events = Vec::new();
    let hybrid_summary = execute_with_events(&hybrid_req, &mut |ev| hybrid_events.push(ev))
        .await
        .unwrap();
    assert!(hybrid_summary.ok, "{hybrid_summary:?}");
    assert_eq!(hybrid_summary.backend, BackendMode::Pyrn);
    assert_eq!(hybrid_summary.passed, 4);
    assert!(
        hybrid_summary.lanes.hybrid_active,
        "{:?}",
        hybrid_summary.lanes
    );
    assert_eq!(hybrid_summary.lanes.pyrn_files, 2);
    assert_eq!(hybrid_summary.lanes.pytest_files, 2);

    let backend_ev = hybrid_events
        .iter()
        .find_map(|ev| match ev {
            ExecutionEvent::BackendSelected { backend, lanes, .. } => {
                Some((*backend, lanes.clone()))
            }
            _ => None,
        })
        .expect("BackendSelected event expected");
    assert_eq!(backend_ev.0, BackendMode::Pyrn);
    let selected_lanes = backend_ev.1.expect("hybrid lane info expected");
    assert!(selected_lanes.hybrid_active);
    assert_eq!(selected_lanes.pyrn_files, 2);
    assert_eq!(selected_lanes.pytest_files, 2);

    let mut worker_by_node = BTreeMap::new();
    for ev in &hybrid_events {
        if let ExecutionEvent::TestFinished {
            nodeid, worker_id, ..
        } = ev
        {
            worker_by_node.insert(nodeid.clone(), worker_id.clone());
        }
    }
    assert_eq!(
        worker_by_node
            .get("tests/legacy/test_quarantined.py::test_quarantined")
            .map(String::as_str),
        Some("pytest")
    );
    assert_eq!(
        worker_by_node
            .get("tests/test_extra_legacy.py::test_extra_legacy")
            .map(String::as_str),
        Some("pytest")
    );
    assert_ne!(
        worker_by_node
            .get("tests/test_fast.py::test_fast")
            .map(String::as_str),
        Some("pytest")
    );

    // 2. `invocation_dir` scopes execution and qualification to the nested subdirectory.
    let nested_req = ExecutionRequest::new(&repo)
        .invocation_dir("tests/sub")
        .workers(1)
        .python(&python)
        .cache_dir(&cache)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");
    let nested_summary = execute(&nested_req).await.unwrap();
    assert!(nested_summary.ok, "{nested_summary:?}");
    assert_eq!(nested_summary.total_collected, 1);
    assert_eq!(nested_summary.passed, 1);

    let nested_parity = qualify(&nested_req).await.unwrap();
    assert!(nested_parity.ok, "{nested_parity:?}");
    assert_eq!(nested_parity.matched_nodes, 1);

    // 3. `qualify` bypasses BOTH `.pyrn.toml` and `ExecutionRequest::pytest_files`
    //    (`disable_hybrid_lane = true`), verifying pure pytest vs pure pyrn across all 4 tests.
    let parity = qualify(&hybrid_req).await.unwrap();
    assert!(parity.ok, "{parity:?}");
    assert_eq!(parity.exit_code, 0);
    assert_eq!(parity.matched_nodes, 4);
    assert_eq!(parity.false_greens, 0);
    assert!(parity.divergences.is_empty());
}

#[test]
fn facade_blocking_entry_points_execute_and_qualify_without_async_runtime() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_sync.py"),
        "def test_sync_ok():\n    assert 10 == 5 + 5\n",
    )
    .unwrap();

    let req = ExecutionRequest::new(&repo)
        .workers(1)
        .python(&python)
        .cache_dir(&cache)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");

    let summary = execute_blocking(&req).unwrap();
    assert!(summary.ok, "{summary:?}");
    assert_eq!(summary.passed, 1);

    let mut events = Vec::new();
    let streamed = execute_with_events_blocking(&req, &mut |ev| events.push(ev)).unwrap();
    assert!(streamed.ok, "{streamed:?}");
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ExecutionEvent::BackendSelected { .. }))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ExecutionEvent::TestFinished { .. }))
    );
    assert!(matches!(
        events.last(),
        Some(ExecutionEvent::RunFinished { .. })
    ));

    let parity = qualify_blocking(&req).unwrap();
    assert!(parity.ok, "{parity:?}");
    assert_eq!(parity.matched_nodes, 1);
}

#[allow(dead_code)]
async fn docs_embedding_runner_example_compiles() -> anyhow::Result<()> {
    let request = ExecutionRequest::new(".")
        .backend(BackendMode::Auto)
        .pytest_files(["tests/legacy/*.py"])
        .workers(2)
        .junitxml("target/junit.xml");

    let summary = execute_with_events(&request, &mut |event: ExecutionEvent| match event {
        ExecutionEvent::BackendSelected {
            backend, reason, ..
        } => {
            let _ = (backend, reason);
        }
        ExecutionEvent::TestFinished {
            nodeid,
            outcome,
            duration_ms,
            ..
        } => {
            let _ = (nodeid, outcome.as_str(), duration_ms);
        }
        ExecutionEvent::RunFinished {
            verdict,
            exit_code,
            passed,
            failed,
            ..
        } => {
            let _ = (verdict.as_str(), exit_code, passed, failed);
        }
        _ => {}
    })
    .await?;

    let _ = (summary.ok, summary.failures.len());
    let parity = qualify(&request).await?;
    let _ = (parity.ok, parity.matched_nodes);
    Ok(())
}

#[test]
fn embedding_docs_cover_pyrn_runner_facade_symbols() {
    let doc = include_str!("../../../docs/embedding.md");
    for symbol in [
        "## Embedding `pyrn-runner`",
        "pyrn_runner::facade",
        "ExecutionRequest",
        "ExecutionEvent",
        "EventSink",
        "ExecutionSummary",
        "ExecutionFailure",
        "ExecutionLaneSummary",
        "execute_with_events",
        "qualify",
    ] {
        assert!(
            doc.contains(symbol),
            "docs/embedding.md missing facade documentation symbol '{symbol}'"
        );
    }
}
