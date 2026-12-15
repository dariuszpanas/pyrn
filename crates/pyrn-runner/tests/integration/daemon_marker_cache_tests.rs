use pyrn_runner::{
    ConfidenceTier, DaemonResponse, DaemonServeConfig, ExecVerdict, RunConfig, SlotRole,
    UnifiedRunOptions, daemon_status, daemon_stop, execute_unified_run, serve_daemon,
};
use std::{
    fs,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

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

async fn wait_for_payload_test(signal: &Path, value: &str) {
    wait_for_payload_test_signal(signal, &[value]).await;
}

async fn wait_for_payload_test_signal(signal: &Path, expected: &[&str]) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while !fs::read_to_string(signal).is_ok_and(|current| expected.contains(&current.as_str()))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("expected worker signal {expected:?}"));
}

fn python_with_symbol_tracing() -> Option<String> {
    let python = test_python()?;
    std::process::Command::new(&python)
        .args(["-c", "import sys; assert hasattr(sys, 'monitoring')"])
        .output()
        .expect("check Python tracing")
        .status
        .success()
        .then_some(python)
}

async fn concurrent_asset_edit_keeps_cas_consistent(daemon: bool) {
    let Some(python) = python_with_symbol_tracing() else {
        return;
    };

    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    let signal = temp.path().join("worker.txt");
    let asset = repo.join("payload.txt");
    let trace = temp.path().join("trace.json");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\nmarkers =\n    fast: selected tests\n",
    )
    .unwrap();
    let signal_literal = serde_json::to_string(&signal.to_string_lossy()).unwrap();
    fs::write(
        repo.join("tests/test_payload.py"),
        format!(
            r#"from pathlib import Path
from time import monotonic, sleep

import pytest

@pytest.mark.fast
def test_payload():
    payload = Path("payload.txt")
    value = payload.read_text(encoding="ascii")
    if value != "fresh":
        value = wait_for_editor(payload, value)
    assert value == "fresh"

# Only the concurrent edit scenario observes an external coordination file
# and a clock. Keep those operations out of the stable input reader.
def wait_for_editor(payload, value):
    signal = Path({signal_literal})
    will_restore = signal.read_text(encoding="ascii") == "will-restore"
    signal.write_text("waiting", encoding="ascii")
    deadline = monotonic() + 3
    while value != "fresh" and monotonic() < deadline:
        sleep(0.01)
        value = payload.read_text(encoding="ascii")
    if value == "fresh" and will_restore:
        signal.write_text("observed", encoding="ascii")
        # Wait for the exact restoration before pytest finishes.
        deadline = monotonic() + 15
        current = payload.read_text(encoding="ascii")
        saw_empty = False
        while current != "stale" and monotonic() < deadline:
            if current == "" and not saw_empty:
                signal.write_text("truncated", encoding="ascii")
                saw_empty = True
            sleep(0.01)
            current = payload.read_text(encoding="ascii")
        signal.write_text("restored" if current == "stale" else "still-edited", encoding="ascii")
    return value
"#
        ),
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_independent.py"),
        "import pytest\n\n@pytest.mark.fast\ndef test_independent():\n    assert True\n",
    )
    .unwrap();
    fs::write(&asset, "stale").unwrap();

    let handle = if daemon {
        Some(start(&repo, &cache, &python, "fast").await)
    } else {
        None
    };
    let opts = UnifiedRunOptions {
        trace_out: Some(trace.clone()),
        ..options(&repo, &cache, &python, daemon, Some("fast"))
    };

    // Seed the coordination file so the reader needs no untracked stat probe.
    fs::write(&signal, "initial").unwrap();
    // Exercise the first seed with a save that remains in place until pytest exits.
    let (changed, ()) = tokio::join!(execute_unified_run(&opts), async {
        wait_for_payload_test(&signal, "waiting").await;
        fs::write(&asset, "fresh").unwrap();
    });
    let changed = changed.unwrap();
    assert_eq!((changed.report.exit_code, changed.report.passed), (0, 2));
    assert_eq!(changed.cache_seeded, 0, "{changed:?}");
    assert!(!trace.exists());
    fs::write(&asset, "stale").unwrap();
    let restored = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (
            restored.report.exit_code,
            restored.report.failed,
            restored.report.tests_cached
        ),
        (1, 1, 0),
        "{restored:?}"
    );

    // A stable run can seed, and a stable warm run can use both passes.
    fs::write(&asset, "fresh").unwrap();
    let stable = execute_unified_run(&opts).await.unwrap();
    assert_eq!(stable.report.exit_code, 0, "{stable:?}");
    let warm = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (warm.report.exit_code, warm.report.tests_cached),
        (0, 2),
        "{warm:?}"
    );
    let trusted_trace = fs::read(&trace).unwrap();

    // With an independent hit, a mixed run must fail closed even when the changed asset is
    // restored before the worker exits. The restored bytes alone would match the starting tree.
    fs::write(&asset, "stale").unwrap();
    fs::write(&signal, "will-restore").unwrap();
    let (changed, ()) = tokio::join!(execute_unified_run(&opts), async {
        wait_for_payload_test(&signal, "waiting").await;
        fs::write(&asset, "fresh").unwrap();
        wait_for_payload_test(&signal, "observed").await;
        // Hold the file empty until the worker observes the intermediate state.
        fs::write(&asset, b"").unwrap();
        wait_for_payload_test_signal(&signal, &["truncated", "still-edited"]).await;
        fs::write(&asset, "stale").unwrap();
    });
    assert_eq!(fs::read_to_string(&signal).unwrap(), "restored");
    let error = changed.expect_err("mixed run must reject speculative hits");
    assert!(
        error
            .to_string()
            .contains("project input 'payload.txt' changed during the run"),
        "{error:#}"
    );
    assert_eq!(fs::read(&trace).unwrap(), trusted_trace);
    let rerun = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (
            rerun.report.exit_code,
            rerun.report.failed,
            rerun.report.tests_cached
        ),
        (1, 1, 1),
        "{rerun:?}"
    );

    if let Some(handle) = handle {
        stop(&repo, &cache, &python, handle).await;
    }
}

#[tokio::test]
async fn concurrent_asset_edit_keeps_cold_cas_consistent() {
    concurrent_asset_edit_keeps_cas_consistent(false).await;
}

#[tokio::test]
async fn concurrent_asset_edit_keeps_daemon_cas_consistent() {
    concurrent_asset_edit_keeps_cas_consistent(true).await;
}

fn write_source_version(path: &Path, source: &str, modified: SystemTime) {
    fs::write(path, source).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(modified)
        .unwrap();
}

async fn restored_import_forces_dependency_rerun(daemon: bool) {
    let Some(python) = python_with_symbol_tracing() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    let signal = temp.path().join("worker.txt");
    let module = repo.join("sampledep.py");
    let signal_literal = serde_json::to_string(&signal.to_string_lossy()).unwrap();
    let stale_source = "# unchanged\nvalue = \"stale\"\n";
    let transient_source = "# transient\nvalue = \"fresh\"\n";
    let stable_source = "value = \"fresh\"\n";
    assert_eq!(stale_source.len(), transient_source.len());
    let stale_literal = serde_json::to_string(stale_source).unwrap();
    let transient_literal = serde_json::to_string(transient_source).unwrap();
    let stable_literal = serde_json::to_string(stable_source).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\npythonpath = .\nmarkers =\n    fast: selected tests\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_sample.py"),
        format!(
            r#"from pathlib import Path
from time import monotonic, sleep

import pytest

@pytest.mark.fast
def test_import():
    signal = Path({signal_literal})
    source = Path("sampledep.py")
    signal.write_text("waiting", encoding="ascii")
    contents = source.read_text(encoding="ascii")
    deadline = monotonic() + 2
    while contents not in ({transient_literal}, {stable_literal}) and monotonic() < deadline:
        sleep(0.01)
        contents = source.read_text(encoding="ascii")
    from sampledep import value
    if contents == {transient_literal} and value == "fresh":
        signal.write_text("observed", encoding="ascii")
        while source.read_text(encoding="ascii") != {stale_literal}:
            sleep(0.01)
        signal.write_text("restored", encoding="ascii")
    assert value == "fresh"
"#
        ),
    )
    .unwrap();

    // The file versions differ within a single second. Python's timestamp-based bytecode
    // header truncates the modification time, so equal-sized edits can share its key.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let second = UNIX_EPOCH + Duration::from_secs(now.as_secs() - 10);
    write_source_version(&module, stale_source, second + Duration::from_millis(100));
    let handle = if daemon {
        Some(start(&repo, &cache, &python, "fast").await)
    } else {
        None
    };
    let opts = options(&repo, &cache, &python, daemon, Some("fast"));

    let (edited, ()) = tokio::join!(execute_unified_run(&opts), async {
        wait_for_payload_test(&signal, "waiting").await;
        write_source_version(
            &module,
            transient_source,
            second + Duration::from_millis(200),
        );
        wait_for_payload_test(&signal, "observed").await;
        // A truncating write can expose an empty file before old contents are restored.
        fs::write(&module, b"").unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        write_source_version(&module, stale_source, second + Duration::from_millis(300));
    });
    let edited = edited.unwrap();
    assert_eq!(fs::read_to_string(&signal).unwrap(), "restored");
    assert_eq!(
        (edited.report.exit_code, edited.cache_seeded),
        (0, 0),
        "{edited:?}"
    );

    // Repeated runs of the restored source must import it again. The first run after restoring
    // must not seed a pass from the old bytecode or the daemon's resident module.
    for _ in 0..2 {
        let restored = execute_unified_run(&opts).await.unwrap();
        assert_eq!(
            (
                restored.report.exit_code,
                restored.report.failed,
                restored.report.tests_cached,
                restored.cache_seeded
            ),
            (1, 1, 0, 0),
            "{restored:?}"
        );
    }

    fs::write(&module, stable_source).unwrap();
    let stable = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (stable.report.exit_code, stable.cache_seeded),
        (0, 1),
        "{stable:?}"
    );
    let warm = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (warm.report.exit_code, warm.report.tests_cached),
        (0, 1),
        "{warm:?}"
    );

    if let Some(handle) = handle {
        stop(&repo, &cache, &python, handle).await;
    }
}

#[tokio::test]
async fn restored_import_forces_cold_rerun() {
    restored_import_forces_dependency_rerun(false).await;
}

#[tokio::test]
async fn restored_import_forces_daemon_rerun() {
    restored_import_forces_dependency_rerun(true).await;
}

#[tokio::test]
async fn hypothesis_storage_can_change_until_a_test_reads_it() {
    let Some(python) = python_with_symbol_tracing() else {
        return;
    };

    for override_dir in [None, Some("property-state")] {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let stage = repo.join("stage.txt");
        let writer = repo.join("tests/test_writer.py");
        let storage = override_dir.unwrap_or(".hypothesis");
        let generated = repo.join(storage).join("constants/record");
        let trace = temp.path().join("trace.json");
        fs::create_dir_all(repo.join("tests")).unwrap();
        fs::write(
            repo.join("pytest.ini"),
            "[pytest]\ntestpaths = tests\nmarkers =\n    fast: selected tests\n",
        )
        .unwrap();
        fs::write(
            repo.join("tests/test_independent.py"),
            "import pytest\n\n@pytest.mark.fast\ndef test_independent():\n    assert True\n",
        )
        .unwrap();
        let source = r#"import os
from pathlib import Path

import pytest

@pytest.mark.fast
def test_update_storage():
    record = Path(os.environ["PYRN_TEST_HYPOTHESIS_RECORD"])
    record.parent.mkdir(parents=True, exist_ok=True)
    stage = Path("stage.txt").read_text(encoding="ascii")
    record.write_text(stage, encoding="ascii")
"#;
        fs::write(&writer, source).unwrap();
        fs::write(&stage, "first").unwrap();

        let cache = temp.path().join("cache");
        let mut opts = options(&repo, &cache, &python, false, Some("fast"));
        opts.trace_out = Some(trace.clone());
        opts.run.env_overrides.insert(
            "HYPOTHESIS_STORAGE_DIRECTORY".to_owned(),
            override_dir
                .unwrap_or(pyrn_runner::ENV_REMOVE_SENTINEL)
                .to_owned(),
        );

        opts.run.env_overrides.insert(
            "PYRN_TEST_HYPOTHESIS_RECORD".to_owned(),
            generated.to_string_lossy().into_owned(),
        );

        let cold = execute_unified_run(&opts).await.unwrap();
        assert_eq!(cold.report.exit_code, 0, "{cold:?}");
        assert!(cold.cache_seeded > 0, "{cold:?}");
        assert_eq!(fs::read_to_string(&generated).unwrap(), "first");

        fs::write(&stage, "second").unwrap();
        let warm = execute_unified_run(&opts).await.unwrap();
        assert_eq!(
            (
                warm.report.exit_code,
                warm.report.passed,
                warm.report.tests_cached
            ),
            (0, 1, 1),
            "{warm:?}"
        );
        assert_eq!(fs::read_to_string(&generated).unwrap(), "second");
        let trusted_trace = fs::read(&trace).unwrap();

        // A file under the same storage directory is an input when the test reads it.
        fs::write(
            &writer,
            format!("{source}    assert record.read_text(encoding=\"ascii\") == stage\n"),
        )
        .unwrap();
        fs::write(&stage, "third").unwrap();
        opts.run.cache_dir = Some(temp.path().join("fresh-cache"));
        let observed = execute_unified_run(&opts).await.unwrap();
        assert_eq!((observed.report.exit_code, observed.cache_seeded), (0, 0));
        assert!(observed.report.traces.iter().any(|entry| {
            entry
                .read_assets
                .contains(&format!("{storage}/constants/record"))
        }));
        assert_eq!(fs::read_to_string(&generated).unwrap(), "third");
        assert_eq!(fs::read(&trace).unwrap(), trusted_trace);
    }
}
