use super::*;

const FILE: &str = "test_refresh.py";

fn previous_run() -> (DynamicTraceIndex, RunReport) {
    let mut report = empty_report(
        "cold",
        SlotRole::Verify,
        ConfidenceTier::StrictImpacted,
        1,
        "test",
        0,
        0,
    );
    report.trace_symbols_verified = true;
    report.trace_reflect_lines_verified = true;
    report.traces = ["test_value[a]", "test_value[b]", "test_sibling"]
        .map(|name| DynamicTestTrace {
            nodeid: format!("{FILE}::{name}"),
            file_path: FILE.to_owned(),
            outcome: "passed".to_owned(),
            ..DynamicTestTrace::default()
        })
        .to_vec();
    report.traces[1].read_assets.push("only_b.json".to_owned());
    let previous = DynamicTraceFile::compact_v2(
        &report.traces,
        0.0,
        "3.12".to_owned(),
        reflect_lines_backend(false, false).to_owned(),
    );
    (DynamicTraceIndex::from_trace_file(previous), report)
}

fn changed(existing: &DynamicTraceIndex, report: &RunReport, full_file: bool) -> bool {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join(FILE), "").unwrap();
    let mut executed = BTreeSet::new();
    if full_file {
        executed.insert(FILE.to_owned());
    }
    let merged = merge_traces_for_export(
        Some(existing),
        &report.traces,
        root.path(),
        &executed,
        false,
    );
    let backend = merged_traces_backend(Some(existing), &merged, Some(report));
    trace_graph_inputs_changed(existing, report, merged.len(), backend)
}

#[test]
fn fixture_marker_and_outcome_changes_refresh_the_graph_but_timing_does_not() {
    let (existing, mut report) = previous_run();
    report.traces[0].duration_ms = 42.0;
    assert!(!changed(&existing, &report, true));

    report.traces[0].fixtures.push("db".to_owned());
    assert!(changed(&existing, &report, true));
    report.traces[0].fixtures.clear();
    report.traces[0].markers.push("slow".to_owned());
    assert!(changed(&existing, &report, true));
    report.traces[0].markers.clear();
    report.traces[0].outcome = "skipped".to_owned();
    assert!(changed(&existing, &report, true));
}

#[test]
fn full_file_execution_drops_a_variant_and_its_dependency() {
    let (existing, mut report) = previous_run();
    report.traces.remove(1);
    assert!(changed(&existing, &report, true));

    // The roster can also change without a change in the total count.
    let mut replacement = report.traces[0].clone();
    replacement.nodeid = format!("{FILE}::test_value[c]");
    report.traces.push(replacement);
    assert!(changed(&existing, &report, true));
}

#[test]
fn partial_execution_keeps_the_cached_sibling_family() {
    let (existing, mut report) = previous_run();
    report.traces.drain(..2);
    assert!(!changed(&existing, &report, false));
}

#[test]
fn weaker_backend_refreshes_the_graph_including_cached_siblings() {
    let (existing, mut report) = previous_run();
    report.traces.truncate(2);
    report.trace_reflect_lines_verified = false;
    assert!(changed(&existing, &report, false));
}
