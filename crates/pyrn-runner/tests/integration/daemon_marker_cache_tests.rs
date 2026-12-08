use pyrn_runner::{
    ConfidenceTier, DaemonResponse, DaemonServeConfig, ExecVerdict, RunConfig, SlotRole,
    UnifiedRunOptions, daemon_status, daemon_stop, execute_unified_run, serve_daemon,
};
use std::{fs, path::Path, time::Duration};

fn test_python() -> Option<String> {
    if let Ok(python) = std::env::var("PYRN_TEST_PYTHON") {
        assert!(
            std::process::Command::new(&python)
                .args(["-c", "import pytest"])
                .status()
                .expect("configured Python")
                .success()
        );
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
                .is_ok_and(|status| status.success())
        })
        .map(str::to_owned)
}

fn options(
    repo: &Path,
    cache: &Path,
    python: &str,
    daemon: bool,
    markers: Option<&str>,
) -> UnifiedRunOptions {
    UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.to_owned(),
            python_exe: python.to_owned(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.to_owned()),
            markers: markers.map(str::to_owned),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon,
        cache: true,
        ..UnifiedRunOptions::default()
    }
}

async fn start(
    repo: &Path,
    cache: &Path,
    python: &str,
    markers: &str,
) -> tokio::task::JoinHandle<()> {
    let cfg = DaemonServeConfig {
        project_root: repo.to_owned(),
        python_exe: python.to_owned(),
        config_file: None,
        markers: Some(markers.to_owned()),
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.to_owned()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move {
        serve_daemon(cfg).await.expect("serve daemon");
    });
    for _ in 0..100 {
        if let Ok(DaemonResponse::Status {
            workers_total,
            marker_selection,
            ..
        }) = daemon_status(repo, python, SlotRole::Verify, Some(cache)).await
            && workers_total > 0
        {
            assert_eq!(
                marker_selection
                    .expect("selection contract")
                    .markers
                    .as_deref(),
                Some(markers)
            );
            return handle;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon did not become ready");
}

async fn stop(repo: &Path, cache: &Path, python: &str, handle: tokio::task::JoinHandle<()>) {
    daemon_stop(repo, python, SlotRole::Verify, Some(cache))
        .await
        .expect("stop daemon");
    tokio::time::timeout(Duration::from_secs(20), handle)
        .await
        .expect("daemon stopped")
        .unwrap();
}

fn fixture(repo: &Path, failing: bool) {
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\nmarkers =\n    fast: selected parameter\n",
    )
    .unwrap();
    let condition = if failing { "x == 1" } else { "x in (1, 2)" };
    fs::write(repo.join("tests/test_marker.py"), format!(
        "import pytest\n\n@pytest.mark.parametrize('x', [pytest.param(1, marks=pytest.mark.fast), 2])\ndef test_case(x):\n    assert {condition}\n"
    )).unwrap();
}

#[tokio::test]
async fn inherited_daemon_marker_never_seeds_or_reads_an_unfiltered_family() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fixture(&repo, true);
    let handle = start(&repo, &cache, &python, "fast").await;
    let warm = execute_unified_run(&options(&repo, &cache, &python, true, None))
        .await
        .unwrap();
    assert_eq!(
        (
            warm.report.exit_code,
            warm.report.passed,
            warm.report.failed,
            warm.report.tests_cached,
            warm.cache_seeded
        ),
        (0, 1, 0, 0, 1),
        "{warm:?}"
    );
    assert_eq!(
        warm.report
            .daemon_marker_selection
            .unwrap()
            .markers
            .as_deref(),
        Some("fast")
    );
    let hit = execute_unified_run(&options(&repo, &cache, &python, true, None))
        .await
        .unwrap();
    assert_eq!(
        (hit.report.exit_code, hit.report.tests_cached),
        (0, 1),
        "{hit:?}"
    );

    // Clearing the startup default and overriding it must both execute the failing member.
    for marker in ["", "not fast"] {
        let run = execute_unified_run(&options(&repo, &cache, &python, true, Some(marker)))
            .await
            .unwrap();
        assert_eq!(
            (
                run.report.exit_code,
                run.report.failed,
                run.report.tests_cached,
                run.cache_seeded
            ),
            (1, 1, 0, 0),
            "{marker:?}: {run:?}"
        );
        assert_eq!(run.report.verdict, ExecVerdict::Failed);
    }
    stop(&repo, &cache, &python, handle).await;
    let cold = execute_unified_run(&options(&repo, &cache, &python, false, None))
        .await
        .unwrap();
    assert_eq!(
        (
            cold.report.exit_code,
            cold.report.total_collected,
            cold.report.passed,
            cold.report.failed,
            cold.report.tests_cached,
            cold.cache_seeded
        ),
        (1, 2, 1, 1, 0, 0),
        "{cold:?}"
    );
    let filtered = execute_unified_run(&options(&repo, &cache, &python, false, Some("fast")))
        .await
        .unwrap();
    assert_eq!(filtered.report.exit_code, 0, "{filtered:?}");
    assert_eq!(filtered.report.passed + filtered.report.tests_cached, 1);
    assert_eq!(filtered.report.failed, 0);

    // A new daemon with another default cannot consume the former daemon's passing subset.
    let handle = start(&repo, &cache, &python, "not fast").await;
    let changed = execute_unified_run(&options(&repo, &cache, &python, true, None))
        .await
        .unwrap();
    assert_eq!(
        (
            changed.report.exit_code,
            changed.report.failed,
            changed.report.tests_cached,
            changed.cache_seeded
        ),
        (1, 1, 0, 0),
        "{changed:?}"
    );
    stop(&repo, &cache, &python, handle).await;
}

#[tokio::test]
async fn cold_unfiltered_family_cannot_replace_a_filtered_daemon_request() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fixture(&repo, false);
    let cold = execute_unified_run(&options(&repo, &cache, &python, false, None))
        .await
        .unwrap();
    assert_eq!((cold.report.passed, cold.cache_seeded), (2, 1), "{cold:?}");
    let handle = start(&repo, &cache, &python, "fast").await;
    let warm = execute_unified_run(&options(&repo, &cache, &python, true, None))
        .await
        .unwrap();
    assert_eq!(
        (
            warm.report.total_collected,
            warm.report.passed,
            warm.report.tests_cached,
            warm.cache_seeded
        ),
        (1, 1, 0, 1),
        "{warm:?}"
    );
    stop(&repo, &cache, &python, handle).await;
}

#[tokio::test]
async fn run_report_exposes_cache_phase_timings_and_compact_v2_roundtrips() {
    use pyrn_core::{DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex};
    use std::collections::BTreeSet;

    // Verify sorted/two-pointer `compact_v2` + `into_expanded` + `merge` preserves exact sets
    // including unsorted & duplicate inputs.
    let traces = vec![
        DynamicTestTrace {
            nodeid: "tests/test_t.py::test_a".to_owned(),
            file_path: "tests\\test_t.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 1.0,
            executed_py_files: vec![
                "pkg/b.py".to_owned(),
                "pkg/a.py".to_owned(),
                "pkg/a.py".to_owned(),
            ],
            executed_symbols: vec![
                "pkg/b.py::shared".to_owned(),
                "pkg/a.py::only_a".to_owned(),
                "pkg/b.py::shared".to_owned(),
            ],
            listed_dirs: vec!["./".to_owned(), "data/".to_owned()],
            env_vars_read: BTreeSet::from(["SHARED".to_owned(), "ONLY_A".to_owned()]),
            ..DynamicTestTrace::default()
        },
        DynamicTestTrace {
            nodeid: "tests/test_t.py::test_b".to_owned(),
            file_path: "tests/test_t.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 2.0,
            executed_py_files: vec!["pkg/c.py".to_owned(), "pkg/b.py".to_owned()],
            executed_symbols: vec!["pkg/c.py::only_b".to_owned(), "pkg/b.py::shared".to_owned()],
            listed_dirs: vec!["data".to_owned()],
            env_vars_read: BTreeSet::from(["SHARED".to_owned()]),
            ..DynamicTestTrace::default()
        },
    ];
    let compact = DynamicTraceFile::compact_v2(
        &traces,
        3.0,
        "3.12".to_owned(),
        "pyrn-worker.sys.monitoring+audit+environ+symbols".to_owned(),
    );
    let shared = compact.file_shared.get("tests/test_t.py").expect("shared");
    assert_eq!(shared.executed_py_files, vec!["pkg/b.py"]);
    assert_eq!(shared.executed_symbols, vec!["pkg/b.py::shared"]);
    assert_eq!(shared.listed_dirs, vec!["data"]);
    assert_eq!(shared.env_vars_read, BTreeSet::from(["SHARED".to_owned()]));

    let idx = DynamicTraceIndex::from_trace_file(compact);
    let ta = idx.by_nodeid.get("tests/test_t.py::test_a").expect("ta");
    assert_eq!(ta.executed_py_files, vec!["pkg/a.py", "pkg/b.py"]);
    assert_eq!(
        ta.executed_symbols,
        vec!["pkg/a.py::only_a", "pkg/b.py::shared"]
    );
    let tb = idx.by_nodeid.get("tests/test_t.py::test_b").expect("tb");
    assert_eq!(tb.executed_py_files, vec!["pkg/b.py", "pkg/c.py"]);
    assert_eq!(
        tb.executed_symbols,
        vec!["pkg/b.py::shared", "pkg/c.py::only_b"]
    );
    let file_agg = idx.by_test_file.get("tests/test_t.py").expect("file_agg");
    assert_eq!(file_agg.executed_symbols.len(), 3);

    // Verify `RunReport` serializes `trace_load_ms`, `cas_lookup_ms`, and `cas_store_ms`
    // and deserializes legacy JSON missing those fields cleanly via `#[serde(default)]`.
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fixture(&repo, false);

    let run1 = execute_unified_run(&options(&repo, &cache, &python, false, None))
        .await
        .unwrap();
    assert_eq!(run1.report.exit_code, 0, "{run1:?}");
    let run2 = execute_unified_run(&options(&repo, &cache, &python, false, None))
        .await
        .unwrap();
    assert_eq!(run2.report.exit_code, 0, "{run2:?}");
    assert_eq!(run2.report.tests_cached, 1, "{run2:?}");

    let mut json_val = serde_json::to_value(&run2.report).expect("serialize RunReport");
    let obj = json_val.as_object_mut().expect("RunReport JSON object");
    for field in ["trace_load_ms", "cas_lookup_ms", "cas_store_ms"] {
        assert!(
            obj.get(field).and_then(serde_json::Value::as_u64).is_some(),
            "RunReport JSON missing u64 field `{field}`: {obj:?}"
        );
        obj.remove(field);
    }
    let decoded: pyrn_runner::protocol::RunReport = serde_json::from_value(json_val)
        .expect("legacy RunReport JSON without cache timing fields");
    assert_eq!(
        (
            decoded.trace_load_ms,
            decoded.cas_lookup_ms,
            decoded.cas_store_ms
        ),
        (0, 0, 0)
    );
}
