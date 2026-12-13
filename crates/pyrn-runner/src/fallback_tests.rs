use super::*;
use TestOutcome::{Cached, Failed, Flaky, Passed, Skipped, Xfailed, Xpassed};

fn run(cases: &[(&str, TestOutcome)]) -> RunReport {
    let mut report = empty_report(
        "cold",
        SlotRole::Verify,
        ConfidenceTier::StrictImpacted,
        1,
        "test",
        10,
        0,
    );
    for &(id, outcome) in cases {
        let nodeid = format!("test_alias.py::test_value[{id}]");
        if outcome == Cached {
            report.tests_cached += 1;
        } else {
            report.traces.push(DynamicTestTrace {
                nodeid: nodeid.clone(),
                file_path: "test_alias.py".to_owned(),
                outcome: outcome.as_str().to_owned(),
                ..DynamicTestTrace::default()
            });
        }
        report.results.push(TestRecord {
            nodeid,
            outcome,
            setup_ms: 0.0,
            call_ms: 1.0,
            teardown_ms: 0.0,
            total_ms: 1.0,
            worker_id: "w0-hermetic".to_owned(),
            lane: ResourceLane::Hermetic,
            fast_path: false,
            attempts: if outcome == Flaky { 2 } else { 1 },
            longrepr: None,
        });
    }
    report.total_collected = cases.len();
    report.worker_stats.push(WorkerStats {
        worker_id: "w0-hermetic".to_owned(),
        tests_run: cases.len() - report.tests_cached,
        ..WorkerStats::default()
    });
    report
}

#[test]
fn fallback_uses_recollected_parameters_traces_and_worker_slots() {
    let mut first = run(&[
        ("<object at 0x100>", Passed),
        ("<object at 0x200>", Passed),
        ("stable", Passed),
        ("old-skip", Skipped),
        ("old-xfail", Xfailed),
        ("old-xpass", Xpassed),
        ("cached", Cached),
    ]);
    first.traces[2].read_assets.push("first.json".to_owned());
    let second = run(&[
        ("<object at 0x300>", Passed),
        ("<object at 0x400>", Passed),
        ("stable", Passed),
    ]);
    let expected: Vec<_> = second.results.iter().map(|r| r.nodeid.clone()).collect();
    let merged = merge_fallback_run_reports(first, second, 0);

    assert!(merged.results.iter().map(|r| &r.nodeid).eq(&expected));
    assert!(merged.traces.iter().map(|t| &t.nodeid).eq(&expected));
    assert!(merged.traces.iter().all(|t| t.read_assets.is_empty()));
    assert_eq!(
        (merged.total_collected, merged.passed, merged.tests_cached),
        (3, 3, 0)
    );
    assert_eq!(merged.worker_stats.len(), 1);
    assert_eq!(merged.worker_stats[0].tests_run, 3);
    assert_eq!(merged.wall_ms, 20);
}

#[test]
fn fallback_keeps_unmatched_failures_and_flakes_in_the_same_family() {
    let first = run(&[("a", Failed), ("b", Flaky), ("c", Passed)]);
    let second = run(&[("d", Passed)]);
    let merged = merge_fallback_run_reports(first, second, 1);

    let cases: Vec<_> = merged
        .results
        .iter()
        .map(|r| (r.nodeid.as_str(), r.outcome))
        .collect();
    assert_eq!(
        cases,
        [
            ("test_alias.py::test_value[a]", Failed),
            ("test_alias.py::test_value[b]", Flaky),
            ("test_alias.py::test_value[d]", Passed),
        ]
    );
    assert_eq!((merged.failed, merged.flaky, merged.passed), (1, 1, 1));
    assert_ne!(merged.exit_code, 0);
}

#[test]
fn partial_fallback_does_not_fill_missing_results_from_the_first_run() {
    let first = run(&[("a", Passed), ("b", Passed), ("c", Cached)]);
    let mut second = run(&[("a", Passed)]);
    second.total_collected = 3;
    let merged = merge_fallback_run_reports(first, second, 0);

    assert_eq!(merged.total_collected, 3);
    assert_eq!(merged.results.len(), 1);
    assert_eq!(merged.passed, 1);
    assert_eq!(merged.traces.len(), 1);
}

#[test]
fn failed_recollection_cannot_restore_a_speculative_pass() {
    let first = run(&[("a", Passed), ("b", Cached)]);
    let mut second = run(&[]);
    second
        .collection_errors
        .push("test_alias.py: collection failed".to_owned());
    let merged = merge_fallback_run_reports(first, second, 0);

    assert!(merged.results.is_empty());
    assert!(merged.traces.is_empty());
    assert_eq!(merged.collection_errors.len(), 1);
    assert_ne!(merged.exit_code, 0);
}
