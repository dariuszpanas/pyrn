use pyrn_core::graph::{CacheSafety, DynamicImportSource, ImpactResult, ImpactedTestFile};
use pyrn_core::key::TestCacheKeyRecord;
use pyrn_runner::{
    AffinityWorkQueue, BottleneckSeverity, ConfidenceTier, DiscoveredFile, MAX_BOTTLENECK_HINTS,
    MAX_RECEIPT_BYTES, ResourceLane, RunBottleneckContext, RunReport, ScheduleDiagnostics,
    SlotRole, TestOutcome, TestRecord, TimingHistory, WorkerStats, analyze_plan_bottlenecks,
    analyze_run_bottlenecks, build_compact_receipt, collect_top_taint_reasons, empty_report,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn mk_record(nodeid: &str, worker_id: &str, total_ms: f64, lane: ResourceLane) -> TestRecord {
    TestRecord {
        nodeid: nodeid.to_owned(),
        outcome: TestOutcome::Passed,
        setup_ms: total_ms * 0.1,
        call_ms: total_ms * 0.8,
        teardown_ms: total_ms * 0.1,
        total_ms,
        worker_id: worker_id.to_owned(),
        lane,
        fast_path: false,
        attempts: 1,
        longrepr: None,
    }
}

fn mk_worker(
    id: &str,
    lane: &str,
    units_run: usize,
    tests_run: usize,
    active_ms: f64,
) -> WorkerStats {
    WorkerStats {
        worker_id: id.to_owned(),
        lane: lane.to_owned(),
        boot_ms: 80.0,
        collect_ms: 40.0,
        db_setup_ms: 0.0,
        db_template_hits: 0,
        exec_ms: active_ms,
        wall_active_ms: active_ms,
        tests_run,
        fast_path_tests: 0,
        units_run,
        restarts: 0,
    }
}

fn mk_impact(
    changed_files: &[&str],
    total_test_files: usize,
    impacted_files: Vec<ImpactedTestFile>,
) -> ImpactResult {
    let impacted_n = impacted_files.len();
    let reduction = if total_test_files > 0 {
        ((total_test_files.saturating_sub(impacted_n)) as f64 / total_test_files as f64) * 100.0
    } else {
        0.0
    };
    ImpactResult {
        requested_tier: ConfidenceTier::StrictImpacted,
        effective_tier: ConfidenceTier::StrictImpacted,
        full_fallback_reasons: Vec::new(),
        changed_files: changed_files.iter().map(|s| (*s).to_owned()).collect(),
        semantic_changed_files: changed_files.iter().map(|s| (*s).to_owned()).collect(),
        comment_or_format_only_files: Vec::new(),
        excluded_changed_files: Vec::new(),
        dynamic_import_sources: Vec::new(),
        symbol_pruned_edges: 0,
        total_test_files,
        impacted_test_files: impacted_n,
        total_test_nodes: total_test_files * 2,
        impacted_test_nodes: impacted_n * 2,
        tainted_test_nodes: 0,
        reduction_pct: reduction,
        impacted: impacted_files,
        selected_nodeids_by_file: Default::default(),
        eval_ms: 1.0,
    }
}

fn mk_discovered(rel: &str, pkg_roots: &[&str], lane: ResourceLane) -> DiscoveredFile {
    DiscoveredFile {
        rel_path: rel.to_owned(),
        abs_path: PathBuf::from(rel),
        lane,
        estimated_tests: 4,
        line_count: 40,
        has_module_fixture: false,
        has_transactional_django_db: false,
        likely_mixed_django_db: false,
        package_fixture_roots: pkg_roots.iter().map(|s| (*s).to_owned()).collect(),
        speculative_custom_file: false,
    }
}

#[test]
fn healthy_runs_stay_silent_and_omit_bottlenecks_from_json() {
    let mut rep = empty_report(
        "cold",
        SlotRole::Agent,
        ConfidenceTier::StrictImpacted,
        4,
        "physical_cpus",
        1200,
        40,
    );
    rep.pool_ready_ms = 150;
    rep.total_collected = 8;
    rep.tests_selected = 8;
    rep.passed = 8;
    rep.worker_stats = vec![
        mk_worker("w0", "hermetic", 1, 2, 300.0),
        mk_worker("w1", "hermetic", 1, 2, 310.0),
        mk_worker("w2", "hermetic", 1, 2, 290.0),
        mk_worker("w3", "hermetic", 1, 2, 320.0),
    ];
    rep.results = vec![
        mk_record(
            "tests/test_a.py::test_1",
            "w0",
            150.0,
            ResourceLane::Hermetic,
        ),
        mk_record(
            "tests/test_b.py::test_1",
            "w1",
            150.0,
            ResourceLane::Hermetic,
        ),
        mk_record(
            "tests/test_c.py::test_1",
            "w2",
            150.0,
            ResourceLane::Hermetic,
        ),
        mk_record(
            "tests/test_d.py::test_1",
            "w3",
            150.0,
            ResourceLane::Hermetic,
        ),
    ];
    rep.schedule_diagnostics = Some(ScheduleDiagnostics {
        worker_budget: 4,
        auto_recommended_workers: Some(4),
        files_scheduled: 4,
        scheduled_units: 4,
        largest_unit_files: 1,
        ..ScheduleDiagnostics::default()
    });

    let hints = analyze_run_bottlenecks(&rep, &RunBottleneckContext::default());
    assert!(hints.is_empty(), "expected no hints, got {hints:?}");

    let serialized = serde_json::to_value(&rep).expect("serialize RunReport");
    assert!(
        serialized.get("bottlenecks").is_none(),
        "empty bottlenecks must be omitted for JSON backward compatibility"
    );

    // Explicit -w 1 on package-grouped files stays silent.
    let mut single_w = rep.clone();
    single_w.workers_requested = 1;
    single_w.worker_stats = vec![mk_worker("w0", "hermetic", 1, 8, 900.0)];
    single_w.schedule_diagnostics = Some(ScheduleDiagnostics {
        worker_budget: 1,
        auto_recommended_workers: None,
        files_scheduled: 6,
        scheduled_units: 1,
        package_grouped_files: 6,
        package_fixture_roots: vec!["tests".to_owned()],
        largest_unit_files: 6,
        ..ScheduleDiagnostics::default()
    });
    assert!(
        analyze_run_bottlenecks(
            &single_w,
            &RunBottleneckContext {
                available_workers: Some(1),
                ..RunBottleneckContext::default()
            }
        )
        .is_empty()
    );

    // Fast auto-mode batching of small files (<2s) stays silent.
    let mut auto_fast = rep.clone();
    auto_fast.wall_ms = 400;
    auto_fast.workers_requested = 1;
    auto_fast.worker_stats = vec![mk_worker("w0", "hermetic", 1, 8, 120.0)];
    auto_fast.schedule_diagnostics = Some(ScheduleDiagnostics {
        worker_budget: 8,
        auto_recommended_workers: Some(1),
        files_scheduled: 9,
        scheduled_units: 1,
        bundled_small_files: 9,
        largest_unit_files: 9,
        ..ScheduleDiagnostics::default()
    });
    assert!(analyze_run_bottlenecks(&auto_fast, &RunBottleneckContext::default()).is_empty());

    // Fast streaming run where 1 worker finishes 4 independent micro-units before siblings wake up.
    let mut fast_stream = rep.clone();
    fast_stream.wall_ms = 350;
    fast_stream.worker_stats = vec![
        mk_worker("w0", "hermetic", 4, 8, 20.0),
        mk_worker("w1", "hermetic", 0, 0, 0.0),
        mk_worker("w2", "hermetic", 0, 0, 0.0),
        mk_worker("w3", "hermetic", 0, 0, 0.0),
    ];
    assert!(analyze_run_bottlenecks(&fast_stream, &RunBottleneckContext::default()).is_empty());

    // All-cached run stays silent.
    let mut cached = empty_report(
        "cold+cas",
        SlotRole::Agent,
        ConfidenceTier::StrictImpacted,
        0,
        "all_cached",
        2500,
        10,
    );
    cached.tests_cached = 20;
    cached.tests_selected = 20;
    assert!(
        analyze_run_bottlenecks(
            &cached,
            &RunBottleneckContext {
                cache_enabled: true,
                available_workers: Some(8),
                ..RunBottleneckContext::default()
            }
        )
        .is_empty()
    );
}

#[test]
fn detects_serial_unit_collapse_for_package_fixtures_serial_markers_and_bundling() {
    // 1. Package roots include inferred lifetimes even when no fixture is confirmed.
    let mut pkg_rep = empty_report(
        "cold",
        SlotRole::Verify,
        ConfidenceTier::StrictImpacted,
        1,
        "scheduled_units",
        4500,
        50,
    );
    pkg_rep.total_collected = 24;
    pkg_rep.passed = 24;
    pkg_rep.worker_stats = vec![mk_worker("w0", "sqlite_django", 1, 24, 4100.0)];
    pkg_rep.schedule_diagnostics = Some(ScheduleDiagnostics {
        worker_budget: 8,
        auto_recommended_workers: Some(4),
        files_scheduled: 6,
        scheduled_units: 1,
        package_grouped_files: 6,
        package_fixture_roots: vec!["tests/unit".to_owned()],
        largest_unit_files: 6,
        ..ScheduleDiagnostics::default()
    });
    let pkg_hints = analyze_run_bottlenecks(
        &pkg_rep,
        &RunBottleneckContext {
            available_workers: Some(8),
            ..RunBottleneckContext::default()
        },
    );
    assert_eq!(pkg_hints.len(), 1, "{pkg_hints:?}");
    assert_eq!(pkg_hints[0].code, "serial_unit_collapse");
    assert_eq!(pkg_hints[0].severity, BottleneckSeverity::Warn);
    assert!(
        pkg_hints[0].cause.contains("tests/unit"),
        "{}",
        pkg_hints[0].cause
    );
    let pkg = &pkg_hints[0];
    assert!(pkg.cause.contains("may share a package-scoped fixture"));
    assert!(pkg.suggestion.contains("conftest.py imports"));
    assert!(pkg.suggestion.contains("dynamic plugin registration"));
    assert!(pkg.suggestion.contains("[runner].non_fixture_imports"));
    assert!(pkg.suggestion.contains("module or function scope"));
    assert!(pkg.suggestion.contains("per-worker resource isolation"));

    // 2. Serial markers routing all files to serial_external.
    let mut serial_rep = empty_report(
        "cold",
        SlotRole::Agent,
        ConfidenceTier::StrictImpacted,
        4,
        "physical_cpus",
        1800,
        30,
    );
    serial_rep.total_collected = 8;
    serial_rep.passed = 8;
    serial_rep.worker_stats = vec![mk_worker("w0-serial", "serial_external", 4, 8, 1500.0)];
    serial_rep.schedule_diagnostics = Some(ScheduleDiagnostics {
        worker_budget: 4,
        auto_recommended_workers: None,
        files_scheduled: 4,
        scheduled_units: 4,
        serial_external_files: 4,
        largest_unit_files: 1,
        ..ScheduleDiagnostics::default()
    });
    let serial_hints = analyze_run_bottlenecks(&serial_rep, &RunBottleneckContext::default());
    assert_eq!(serial_hints.len(), 1, "{serial_hints:?}");
    assert_eq!(serial_hints[0].code, "serial_unit_collapse");
    assert!(
        serial_hints[0].cause.contains("serial_external"),
        "{}",
        serial_hints[0].cause
    );
    assert!(
        serial_hints[0]
            .suggestion
            .contains("[runner].serial_markers"),
        "{}",
        serial_hints[0].suggestion
    );

    // 3. Slow auto-bundled unit (>= 2s) triggers warning with -w hint.
    let mut bundle_rep = empty_report(
        "cold",
        SlotRole::Agent,
        ConfidenceTier::StrictImpacted,
        1,
        "scheduled_units",
        3000,
        30,
    );
    bundle_rep.total_collected = 20;
    bundle_rep.passed = 20;
    bundle_rep.worker_stats = vec![mk_worker("w0", "hermetic", 1, 20, 2700.0)];
    bundle_rep.schedule_diagnostics = Some(ScheduleDiagnostics {
        worker_budget: 8,
        auto_recommended_workers: Some(1),
        files_scheduled: 10,
        scheduled_units: 1,
        bundled_small_files: 10,
        largest_unit_files: 10,
        ..ScheduleDiagnostics::default()
    });
    let bundle_hints = analyze_run_bottlenecks(&bundle_rep, &RunBottleneckContext::default());
    assert_eq!(bundle_hints.len(), 1, "{bundle_hints:?}");
    assert_eq!(bundle_hints[0].code, "serial_unit_collapse");
    assert!(
        bundle_hints[0].cause.contains("bundled"),
        "{}",
        bundle_hints[0].cause
    );
    assert!(
        bundle_hints[0].suggestion.contains("-w 4"),
        "{}",
        bundle_hints[0].suggestion
    );
}

#[test]
fn scheduler_records_multi_file_package_roots_without_counting_singletons() {
    let files = vec![
        mk_discovered(
            "tests/pkg/test_1.py",
            &["tests/pkg"],
            ResourceLane::Hermetic,
        ),
        mk_discovered(
            "tests/pkg/test_2.py",
            &["tests/pkg"],
            ResourceLane::Hermetic,
        ),
        mk_discovered(
            "tests/pkg/test_3.py",
            &["tests/pkg"],
            ResourceLane::Hermetic,
        ),
        mk_discovered(
            "tests/solo/test_only.py",
            &["tests/solo"],
            ResourceLane::Hermetic,
        ),
    ];
    let history = TimingHistory::default();
    let (queue, herm, sqlite) = AffinityWorkQueue::build(&files, &history, 8, true, None, None);
    assert_eq!(herm, 2);
    assert_eq!(sqlite, 0);
    let diag = queue.schedule_diagnostics();
    assert_eq!(diag.worker_budget, 8);
    assert_eq!(diag.files_scheduled, 4);
    assert_eq!(diag.scheduled_units, 2);
    assert_eq!(diag.package_grouped_files, 3);
    assert_eq!(diag.package_fixture_roots, vec!["tests/pkg".to_owned()]);
    assert_eq!(diag.largest_unit_files, 3);
}

#[test]
fn detects_high_cas_taint_only_when_cache_enabled_and_thresholds_met() {
    let mk_key = |idx: usize, reasons: &[&str]| TestCacheKeyRecord {
        nodeid: format!("tests/test_x.py::test_{idx}"),
        file_path: "tests/test_x.py".to_owned(),
        cache_key: "0".repeat(64),
        safety: if reasons.is_empty() {
            CacheSafety::DeterministicCacheable
        } else {
            CacheSafety::TaintedAlwaysRun {
                reasons: reasons.iter().map(|s| (*s).to_owned()).collect(),
            }
        },
        closure_file_count: 1,
        uses_raw_hash: false,
        uses_symbol_hashing: true,
    };

    let records = vec![
        mk_key(0, &["unresolved_namespace:pkg/loader.py", "subprocess"]),
        mk_key(1, &["unresolved_namespace:pkg/loader.py", "subprocess"]),
        mk_key(2, &["unresolved_namespace:pkg/loader.py", "socket"]),
        mk_key(3, &["unresolved_namespace:pkg/loader.py", "socket"]),
        mk_key(4, &["unresolved_namespace:pkg/loader.py", "marker:net"]),
        mk_key(5, &["unresolved_namespace:pkg/loader.py", "fixture:live"]),
        mk_key(6, &["subprocess"]),
        mk_key(7, &["subprocess"]),
        mk_key(8, &["socket"]),
        mk_key(9, &[]),
    ];
    let top = collect_top_taint_reasons(&records, 3);
    assert_eq!(
        top,
        vec![
            ("unresolved_namespace:pkg/loader.py".to_owned(), 6),
            ("subprocess".to_owned(), 4),
            ("socket".to_owned(), 3),
        ]
    );

    let mut rep = empty_report(
        "cold+cas",
        SlotRole::Agent,
        ConfidenceTier::StrictImpacted,
        2,
        "physical_cpus",
        800,
        20,
    );
    rep.total_collected = 10;
    rep.tests_selected = 10;
    rep.tests_tainted = 9;
    rep.passed = 10;

    // Suppressed when --cache is inactive.
    assert!(
        analyze_run_bottlenecks(
            &rep,
            &RunBottleneckContext {
                cache_enabled: false,
                static_tests_total: Some(10),
                top_taint_reasons: &top,
                ..RunBottleneckContext::default()
            }
        )
        .is_empty()
    );

    // Fires Warn at 90% when --cache is active.
    let hints = analyze_run_bottlenecks(
        &rep,
        &RunBottleneckContext {
            cache_enabled: true,
            static_tests_total: Some(10),
            top_taint_reasons: &top,
            ..RunBottleneckContext::default()
        },
    );
    assert_eq!(hints.len(), 1, "{hints:?}");
    assert_eq!(hints[0].code, "high_cas_taint");
    assert_eq!(hints[0].severity, BottleneckSeverity::Warn);
    assert!(
        hints[0]
            .cause
            .contains("unresolved_namespace:pkg/loader.py (6 tests)")
    );
    assert!(
        hints[0].suggestion.contains("dynamic attribute reflection"),
        "{}",
        hints[0].suggestion
    );
    assert!(
        !hints[0].suggestion.contains("--exempt-dynamic-import"),
        "unresolved_namespace must not recommend --exempt-dynamic-import: {}",
        hints[0].suggestion
    );

    // dynamic_import:<mod> recommends --exempt-dynamic-import <mod> and [tia].exempt_dynamic_imports.
    let dyn_taint_hints = analyze_run_bottlenecks(
        &rep,
        &RunBottleneckContext {
            cache_enabled: true,
            static_tests_total: Some(10),
            top_taint_reasons: &[("dynamic_import:pkg/loader.py".to_owned(), 9)],
            ..RunBottleneckContext::default()
        },
    );
    assert_eq!(dyn_taint_hints.len(), 1);
    assert!(
        dyn_taint_hints[0]
            .suggestion
            .contains("--exempt-dynamic-import pkg/loader.py"),
        "{}",
        dyn_taint_hints[0].suggestion
    );
    assert!(
        dyn_taint_hints[0]
            .suggestion
            .contains("[tia].exempt_dynamic_imports")
    );

    // Fires Info at exactly 50% (5/10); marker taint must not suggest --exempt-dynamic-import.
    rep.tests_tainted = 5;
    let info_hints = analyze_run_bottlenecks(
        &rep,
        &RunBottleneckContext {
            cache_enabled: true,
            static_tests_total: Some(10),
            top_taint_reasons: &[("marker:impure".to_owned(), 5)],
            ..RunBottleneckContext::default()
        },
    );
    assert_eq!(info_hints.len(), 1);
    assert_eq!(info_hints[0].severity, BottleneckSeverity::Info);
    assert!(info_hints[0].suggestion.contains("[tia].tainted_markers"));
    assert!(
        !info_hints[0].suggestion.contains("--exempt-dynamic-import"),
        "{}",
        info_hints[0].suggestion
    );

    // call:/network: taints suggest isolating/mocking side effects without --exempt-dynamic-import.
    let call_hints = analyze_run_bottlenecks(
        &rep,
        &RunBottleneckContext {
            cache_enabled: true,
            static_tests_total: Some(10),
            top_taint_reasons: &[("call:subprocess.run".to_owned(), 5)],
            ..RunBottleneckContext::default()
        },
    );
    assert_eq!(call_hints.len(), 1);
    assert!(call_hints[0].suggestion.contains("subprocess"));
    assert!(
        !call_hints[0].suggestion.contains("--exempt-dynamic-import"),
        "{}",
        call_hints[0].suggestion
    );

    // parse_fallback:<file> suggests fixing syntax/parser fallback and never mentions --exempt-dynamic-import.
    let pf_hints = analyze_run_bottlenecks(
        &rep,
        &RunBottleneckContext {
            cache_enabled: true,
            static_tests_total: Some(10),
            top_taint_reasons: &[("parse_fallback:pkg/broken.py".to_owned(), 5)],
            ..RunBottleneckContext::default()
        },
    );
    assert_eq!(pf_hints.len(), 1);
    assert!(pf_hints[0].suggestion.contains("parser fallback"));
    assert!(
        !pf_hints[0].suggestion.contains("--exempt-dynamic-import"),
        "must not recommend exempting parse_fallback: {}",
        pf_hints[0].suggestion
    );

    // Below minimum count (4/4) stays silent.
    rep.tests_tainted = 4;
    assert!(
        analyze_run_bottlenecks(
            &rep,
            &RunBottleneckContext {
                cache_enabled: true,
                static_tests_total: Some(4),
                ..RunBottleneckContext::default()
            }
        )
        .is_empty()
    );

    // Below 50% (5/12) stays silent.
    rep.tests_tainted = 5;
    assert!(
        analyze_run_bottlenecks(
            &rep,
            &RunBottleneckContext {
                cache_enabled: true,
                static_tests_total: Some(12),
                ..RunBottleneckContext::default()
            }
        )
        .is_empty()
    );

    // Post-trace clearance: 5/5 statically tainted cleared to 0 and seeded stays silent.
    rep.total_collected = 5;
    rep.tests_selected = 5;
    rep.tests_tainted = 5;
    rep.passed = 5;
    assert!(
        analyze_run_bottlenecks(
            &rep,
            &RunBottleneckContext {
                cache_enabled: true,
                static_tests_total: Some(5),
                post_trace_tainted: Some(0),
                cache_seeded: 5,
                top_taint_reasons: &[],
                ..RunBottleneckContext::default()
            }
        )
        .is_empty()
    );

    // Partial post-trace clearance below threshold (10/10 -> 4/10) stays silent.
    rep.total_collected = 10;
    rep.tests_selected = 10;
    rep.tests_tainted = 10;
    rep.passed = 10;
    assert!(
        analyze_run_bottlenecks(
            &rep,
            &RunBottleneckContext {
                cache_enabled: true,
                static_tests_total: Some(10),
                post_trace_tainted: Some(4),
                cache_seeded: 6,
                top_taint_reasons: &[("marker:impure".to_owned(), 4)],
                ..RunBottleneckContext::default()
            }
        )
        .is_empty()
    );

    // Partial post-trace clearance still >= 50% (10/10 -> 5/10) lowers severity to Info and reports clearance + seeded count.
    let partial_hints = analyze_run_bottlenecks(
        &rep,
        &RunBottleneckContext {
            cache_enabled: true,
            static_tests_total: Some(10),
            post_trace_tainted: Some(5),
            cache_seeded: 5,
            top_taint_reasons: &[("marker:impure".to_owned(), 5)],
            ..RunBottleneckContext::default()
        },
    );
    assert_eq!(partial_hints.len(), 1, "{partial_hints:?}");
    assert_eq!(partial_hints[0].code, "high_cas_taint");
    assert_eq!(partial_hints[0].severity, BottleneckSeverity::Info);
    assert!(
        partial_hints[0]
            .summary
            .contains("5/10 static tests (50%) remain CAS-tainted after tracing (5 cleared)"),
        "{}",
        partial_hints[0].summary
    );
    assert!(
        partial_hints[0]
            .cause
            .contains("marker:impure (5 tests) (5 of 10 pre-trace tainted cleared; 5 seeded)."),
        "{}",
        partial_hints[0].cause
    );

    // Cleared tests that did not seed (e.g. failed assertions) omit `; 0 seeded`.
    let partial_unseeded = analyze_run_bottlenecks(
        &rep,
        &RunBottleneckContext {
            cache_enabled: true,
            static_tests_total: Some(10),
            post_trace_tainted: Some(5),
            cache_seeded: 0,
            top_taint_reasons: &[("marker:impure".to_owned(), 5)],
            ..RunBottleneckContext::default()
        },
    );
    assert_eq!(partial_unseeded.len(), 1);
    assert!(
        partial_unseeded[0]
            .cause
            .ends_with("(5 of 10 pre-trace tainted cleared)."),
        "{}",
        partial_unseeded[0].cause
    );

    // Dynamic post-trace taint on statically clean tests (0/6 -> 6/6) emits Warn.
    rep.total_collected = 6;
    rep.tests_selected = 6;
    rep.tests_tainted = 0;
    let dyn_added = analyze_run_bottlenecks(
        &rep,
        &RunBottleneckContext {
            cache_enabled: true,
            static_tests_total: Some(6),
            post_trace_tainted: Some(6),
            cache_seeded: 0,
            top_taint_reasons: &[("dynamic:audit_socket".to_owned(), 6)],
            ..RunBottleneckContext::default()
        },
    );
    assert_eq!(dyn_added.len(), 1);
    assert_eq!(dyn_added[0].severity, BottleneckSeverity::Warn);
    assert!(
        dyn_added[0]
            .summary
            .contains("6/6 static tests (100%) are CAS-tainted after tracing"),
        "{}",
        dyn_added[0].summary
    );
    assert!(
        dyn_added[0]
            .cause
            .contains("dynamic:audit_socket (6 tests)."),
        "{}",
        dyn_added[0].cause
    );
}

#[test]
fn detects_high_tia_fanout_culprits_and_ignores_benign_cases() {
    let mk_files = |n: usize, reason: &str| -> Vec<ImpactedTestFile> {
        (0..n)
            .map(|i| ImpactedTestFile {
                test_file: format!("tests/test_{i}.py"),
                test_count: 2,
                reasons: vec![reason.to_owned()],
                has_tainted_tests: false,
            })
            .collect()
    };

    // 1. Healthy selective plan (2/10) stays silent.
    let healthy = mk_impact(&["pkg/a.py"], 10, mk_files(2, "import:pkg/a.py"));
    assert!(analyze_plan_bottlenecks(&healthy).is_empty());

    // 2. Explicit FullVerified request stays silent.
    let mut explicit_full = mk_impact(&["pkg/a.py"], 10, mk_files(10, "full"));
    explicit_full.requested_tier = ConfidenceTier::FullVerified;
    explicit_full.effective_tier = ConfidenceTier::FullVerified;
    explicit_full
        .full_fallback_reasons
        .push("explicitly requested full_verified tier".to_owned());
    assert!(analyze_plan_bottlenecks(&explicit_full).is_empty());

    // 3. Empty diff stays silent.
    let mut empty_diff = mk_impact(&[], 10, mk_files(10, "full"));
    empty_diff.effective_tier = ConfidenceTier::FullVerified;
    empty_diff
        .full_fallback_reasons
        .push("no base or changed files".to_owned());
    assert!(analyze_plan_bottlenecks(&empty_diff).is_empty());

    // 4. Direct edit to 4 test files selecting 4/5 stays silent.
    let direct_edits = mk_impact(
        &[
            "tests/test_0.py",
            "tests/test_1.py",
            "tests/test_2.py",
            "tests/test_3.py",
        ],
        5,
        mk_files(4, "direct"),
    );
    assert!(analyze_plan_bottlenecks(&direct_edits).is_empty());

    // 5. Large repo-wide diff (20 changed out of 40 test files) stays silent.
    let big_changed: Vec<String> = (0..20).map(|i| format!("pkg/m_{i}.py")).collect();
    let big_refs: Vec<&str> = big_changed.iter().map(String::as_str).collect();
    let big_diff = mk_impact(&big_refs, 40, mk_files(36, "import"));
    assert!(analyze_plan_bottlenecks(&big_diff).is_empty());

    // 6. Global trigger fallback.
    let mut global_fb = mk_impact(&["pyproject.toml"], 5, mk_files(5, "full_fallback"));
    global_fb.effective_tier = ConfidenceTier::FullVerified;
    global_fb
        .full_fallback_reasons
        .push("global trigger modified: pyproject.toml".to_owned());
    let g_hints = analyze_plan_bottlenecks(&global_fb);
    assert_eq!(g_hints.len(), 1);
    assert_eq!(g_hints[0].code, "high_tia_fanout");
    assert_eq!(g_hints[0].severity, BottleneckSeverity::Warn);
    assert!(
        g_hints[0]
            .cause
            .contains("global trigger modified: pyproject.toml")
    );
    assert!(
        g_hints[0]
            .suggestion
            .contains("bypass --tia-exclude for soundness"),
        "{}",
        g_hints[0].suggestion
    );
    assert!(
        !g_hints[0]
            .suggestion
            .contains("--tia-exclude pyproject.toml"),
        "global trigger must not suggest no-op --tia-exclude: {}",
        g_hints[0].suggestion
    );

    // 7. unknown_path_policy=full fallback.
    let mut unk_fb = mk_impact(&["assets/banner.svg"], 5, mk_files(5, "full_fallback"));
    unk_fb.effective_tier = ConfidenceTier::FullVerified;
    unk_fb.full_fallback_reasons.push(
        "unmapped file under fail-closed unknown_path_policy=full: assets/banner.svg".to_owned(),
    );
    let u_hints = analyze_plan_bottlenecks(&unk_fb);
    assert_eq!(u_hints.len(), 1);
    assert!(u_hints[0].cause.contains("unknown_path_policy=full"));
    assert!(
        u_hints[0]
            .suggestion
            .contains("--tia-exclude assets/banner.svg")
    );

    // 8. dynamic_import_suspect fan-out (8/10 = 80%).
    let mut dyn_imp = mk_impact(&["pkg/leaf.py"], 10, mk_files(8, "dynamic_import_suspect"));
    dyn_imp.dynamic_import_sources.push(DynamicImportSource {
        module: "pkg/registry.py".to_owned(),
        reasons: vec!["importlib.import_module(<dynamic>)".to_owned()],
        affected_test_count: 8,
    });
    let d_hints = analyze_plan_bottlenecks(&dyn_imp);
    assert_eq!(d_hints.len(), 1);
    assert_eq!(d_hints[0].severity, BottleneckSeverity::Info);
    assert!(d_hints[0].cause.contains("pkg/registry.py (8 files)"));
    assert!(
        d_hints[0]
            .suggestion
            .contains("--exempt-dynamic-import pkg/registry.py")
    );

    // 9. unresolved_namespace fan-out wins over smaller dynamic_import_suspect count.
    let mut unres_imp = mk_impact(
        &["pkg/leaf.py"],
        10,
        mk_files(9, "unresolved_namespace:pkg/compat.py"),
    );
    unres_imp.dynamic_import_sources.push(DynamicImportSource {
        module: "pkg/tiny.py".to_owned(),
        reasons: vec!["importlib.import_module(<dynamic>)".to_owned()],
        affected_test_count: 1,
    });
    let r_hints = analyze_plan_bottlenecks(&unres_imp);
    assert_eq!(r_hints.len(), 1);
    assert_eq!(r_hints[0].severity, BottleneckSeverity::Warn);
    assert!(r_hints[0].cause.contains("unresolved_namespace"));
    assert!(r_hints[0].cause.contains("pkg/compat.py (9 files)"));
    assert!(
        !r_hints[0].suggestion.contains("--exempt-dynamic-import"),
        "unresolved_namespace fan-out must not suggest --exempt-dynamic-import: {}",
        r_hints[0].suggestion
    );

    // 10. Static hub fan-out.
    let hub_imp = mk_impact(&["pkg/hub.py"], 10, mk_files(10, "import:pkg/hub.py"));
    let h_hints = analyze_plan_bottlenecks(&hub_imp);
    assert_eq!(h_hints.len(), 1);
    assert!(h_hints[0].cause.contains("pkg/hub.py"));
    assert!(h_hints[0].suggestion.contains("hub helpers"));
}

#[test]
fn detects_high_startup_overhead_for_cold_runs_only() {
    let mut rep = empty_report(
        "cold",
        SlotRole::Agent,
        ConfidenceTier::StrictImpacted,
        4,
        "physical_cpus",
        3000,
        200,
    );
    rep.pool_ready_ms = 1600;
    rep.total_collected = 10;
    rep.passed = 10;

    // 60% startup, fast discovery -> Info without slow discovery warning.
    let info = analyze_run_bottlenecks(&rep, &RunBottleneckContext::default());
    assert_eq!(info.len(), 1, "{info:?}");
    assert_eq!(info[0].code, "high_startup_overhead");
    assert_eq!(info[0].severity, BottleneckSeverity::Info);
    assert!(!info[0].cause.contains("slow discovery"));
    assert!(info[0].suggestion.contains("pyrn daemon start"));
    assert!(info[0].suggestion.contains("--daemon"));

    // 77% startup with discovery >= 500ms -> Warn + slow discovery flag.
    rep.discovery_ms = 700;
    let warn = analyze_run_bottlenecks(&rep, &RunBottleneckContext::default());
    assert_eq!(warn.len(), 1);
    assert_eq!(warn[0].severity, BottleneckSeverity::Warn);
    assert!(warn[0].cause.contains("slow discovery >= 500ms"));

    // Warm daemon run stays silent.
    let mut warm = rep.clone();
    warm.mode = "warm-daemon".to_owned();
    assert!(analyze_run_bottlenecks(&warm, &RunBottleneckContext::default()).is_empty());

    // Fast cold run (< 2000ms) stays silent.
    let mut fast = rep.clone();
    fast.wall_ms = 1500;
    fast.discovery_ms = 400;
    fast.pool_ready_ms = 800;
    assert!(analyze_run_bottlenecks(&fast, &RunBottleneckContext::default()).is_empty());

    // Exactly 50% stays silent.
    let mut exact = rep.clone();
    exact.wall_ms = 4000;
    exact.discovery_ms = 500;
    exact.pool_ready_ms = 1500;
    assert!(analyze_run_bottlenecks(&exact, &RunBottleneckContext::default()).is_empty());
}

#[test]
fn detects_worker_tail_skew_and_names_unsharded_reason() {
    let mut rep = empty_report(
        "cold",
        SlotRole::Verify,
        ConfidenceTier::StrictImpacted,
        4,
        "physical_cpus",
        12_500,
        100,
    );
    rep.pool_ready_ms = 400;
    rep.total_collected = 6;
    rep.passed = 6;
    rep.worker_stats = vec![
        mk_worker("w0", "hermetic", 2, 2, 1800.0),
        mk_worker("w1", "hermetic", 2, 2, 2000.0),
        mk_worker("w2", "hermetic", 2, 1, 2100.0),
        mk_worker("w3", "hermetic", 1, 2, 12_000.0),
    ];
    rep.results = vec![
        mk_record(
            "tests/test_fast_a.py::test_1",
            "w0",
            900.0,
            ResourceLane::Hermetic,
        ),
        mk_record(
            "tests/test_fast_b.py::test_1",
            "w1",
            1000.0,
            ResourceLane::Hermetic,
        ),
        mk_record(
            "tests/test_fast_c.py::test_1",
            "w2",
            1100.0,
            ResourceLane::Hermetic,
        ),
        mk_record(
            "tests/test_heavy.py::test_slow_1",
            "w3",
            6000.0,
            ResourceLane::Hermetic,
        ),
        mk_record(
            "tests/test_heavy.py::test_slow_2",
            "w3",
            5800.0,
            ResourceLane::Hermetic,
        ),
    ];
    rep.schedule_diagnostics = Some(ScheduleDiagnostics {
        worker_budget: 4,
        files_scheduled: 4,
        scheduled_units: 4,
        largest_unit_files: 1,
        slowest_file_unsharded_reason: Some("module_fixture".to_owned()),
        ..ScheduleDiagnostics::default()
    });

    let hints = analyze_run_bottlenecks(&rep, &RunBottleneckContext::default());
    assert_eq!(hints.len(), 1, "{hints:?}");
    assert_eq!(hints[0].code, "worker_tail_skew");
    assert_eq!(hints[0].severity, BottleneckSeverity::Warn);
    assert!(
        hints[0].summary.contains("tests/test_heavy.py"),
        "{}",
        hints[0].summary
    );
    assert!(
        hints[0]
            .cause
            .contains("Shared test state or unverified fixture scope"),
        "{}",
        hints[0].cause
    );
    assert!(
        hints[0]
            .suggestion
            .contains("Split independent tests out of `tests/test_heavy.py`")
    );
    assert!(
        hints[0]
            .suggestion
            .contains("review fixture, parametrization, and event loop scopes")
    );
    assert!(
        hints[0]
            .suggestion
            .contains("`PYRN_SHARD_MODULE_FIXTURES=1` for the suite")
    );

    // Stateful class reason.
    rep.schedule_diagnostics
        .as_mut()
        .unwrap()
        .slowest_file_unsharded_reason = Some("stateful_class".to_owned());
    let cls_hints = analyze_run_bottlenecks(&rep, &RunBottleneckContext::default());
    assert!(
        cls_hints[0].cause.contains("TestCase"),
        "{}",
        cls_hints[0].cause
    );

    // The package reason can also reflect uncertainty during discovery.
    rep.schedule_diagnostics
        .as_mut()
        .unwrap()
        .slowest_file_unsharded_reason = Some("package_fixture".to_owned());
    let pkg_hints = analyze_run_bottlenecks(&rep, &RunBottleneckContext::default());
    let pkg = &pkg_hints[0];
    assert_eq!(pkg.code, "worker_tail_skew");
    assert!(pkg.cause.contains("may share a package-scoped fixture"));
    assert!(pkg.suggestion.contains("conftest.py imports"));
    assert!(pkg.suggestion.contains("module or function scope"));

    // Dominant single test fallback when unsharded reason is absent.
    rep.schedule_diagnostics
        .as_mut()
        .unwrap()
        .slowest_file_unsharded_reason = None;
    rep.results[3].total_ms = 10_000.0;
    rep.results[4].total_ms = 1_000.0;
    let dom_hints = analyze_run_bottlenecks(&rep, &RunBottleneckContext::default());
    assert!(
        dom_hints[0].cause.contains("test_slow_1"),
        "{}",
        dom_hints[0].cause
    );

    // Fewer than 4 active workers stays silent.
    let mut small_pool = rep.clone();
    small_pool.worker_stats.remove(0);
    assert!(analyze_run_bottlenecks(&small_pool, &RunBottleneckContext::default()).is_empty());

    // Wall < 5000ms stays silent.
    let mut short_wall = rep.clone();
    short_wall.wall_ms = 4900;
    assert!(analyze_run_bottlenecks(&short_wall, &RunBottleneckContext::default()).is_empty());
}

#[test]
fn detects_worker_restarts_and_pytest_timeout_contention() {
    let mut crash_rep = empty_report(
        "cold",
        SlotRole::Agent,
        ConfidenceTier::StrictImpacted,
        2,
        "physical_cpus",
        1000,
        20,
    );
    crash_rep.worker_restarts = 2;
    crash_rep.crashed = 2;
    let c_hints = analyze_run_bottlenecks(&crash_rep, &RunBottleneckContext::default());
    assert_eq!(c_hints.len(), 1);
    assert_eq!(c_hints[0].code, "worker_restarts");
    assert_eq!(c_hints[0].severity, BottleneckSeverity::Warn);
    assert!(c_hints[0].cause.contains("crashed=2"));
    assert!(!c_hints[0].suggestion.contains("no:timeout"));

    // Timeout restart includes pytest-timeout thread-kill hint.
    let mut timeout_rep = crash_rep.clone();
    timeout_rep.crashed = 0;
    timeout_rep.timed_out = 1;
    timeout_rep.worker_restarts = 1;
    let t_hints = analyze_run_bottlenecks(
        &timeout_rep,
        &RunBottleneckContext {
            extra_pytest_args: &["--timeout=5".to_owned()],
            ..RunBottleneckContext::default()
        },
    );
    assert_eq!(t_hints.len(), 1);
    assert!(
        t_hints[0].cause.contains("pytest-timeout"),
        "{}",
        t_hints[0].cause
    );
    assert!(
        t_hints[0].suggestion.contains("no:timeout"),
        "{}",
        t_hints[0].suggestion
    );
    assert!(
        t_hints[0].suggestion.contains("thread-kill"),
        "{}",
        t_hints[0].suggestion
    );
}

#[test]
fn sanitizes_paths_preserves_receipt_budget_and_handles_legacy_json() {
    // Combine multiple triggers with synthetic absolute paths to confirm zero leakage.
    let mut rep = empty_report(
        "cold+cas",
        SlotRole::Verify,
        ConfidenceTier::StrictImpacted,
        4,
        "physical_cpus",
        12_000,
        3_000,
    );
    rep.pool_ready_ms = 5_000;
    rep.total_collected = 10;
    rep.tests_selected = 10;
    rep.tests_tainted = 10;
    rep.worker_restarts = 1;
    rep.timed_out = 1;
    rep.worker_stats = vec![
        mk_worker("w0", "hermetic", 1, 2, 1000.0),
        mk_worker("w1", "hermetic", 1, 2, 1000.0),
        mk_worker("w2", "hermetic", 1, 2, 1000.0),
        mk_worker("w3", "hermetic", 1, 4, 9000.0),
    ];
    rep.results = vec![mk_record(
        r"Z:\build\sandbox\tests\test_secret.py::test_slow",
        "w3",
        8900.0,
        ResourceLane::Hermetic,
    )];

    let mut impact = mk_impact(
        &["/workspace/private/pyproject.toml"],
        6,
        (0..6)
            .map(|i| ImpactedTestFile {
                test_file: format!("tests/test_{i}.py"),
                test_count: 1,
                reasons: vec!["full".to_owned()],
                has_tainted_tests: true,
            })
            .collect(),
    );
    impact.effective_tier = ConfidenceTier::FullVerified;
    impact
        .full_fallback_reasons
        .push("global trigger modified: /workspace/private/pyproject.toml".to_owned());

    let tainted_reasons = vec![
        (
            r"unresolved_namespace:Z:\build\sandbox\pkg\mod.py".to_owned(),
            10usize,
        ),
        (r"Z:\build\sandbox\pkg\bare.py".to_owned(), 8usize),
    ];

    let hints = analyze_run_bottlenecks(
        &rep,
        &RunBottleneckContext {
            impact: Some(&impact),
            cache_enabled: true,
            collect_only: false,
            available_workers: Some(4),
            static_tests_total: Some(10),
            top_taint_reasons: &tainted_reasons,
            extra_pytest_args: &[],
            ..RunBottleneckContext::default()
        },
    );
    assert!(hints.len() <= MAX_BOTTLENECK_HINTS);
    assert_eq!(hints.len(), 5, "{hints:?}");
    let joined = serde_json::to_string(&hints).expect("serialize hints");
    assert!(!joined.contains(r"Z:\build"), "leaked drive root: {joined}");
    assert!(!joined.contains("Z:/build"), "leaked drive root: {joined}");
    assert!(!joined.contains("Z:"), "leaked drive letter: {joined}");
    assert!(joined.contains("pkg/bare.py"), "{joined}");
    assert!(
        !joined.contains("/workspace/private"),
        "leaked POSIX root: {joined}"
    );
    assert!(joined.contains("tests/test_secret.py"), "{joined}");
    assert!(joined.contains("pkg/mod.py"), "{joined}");

    // Every hint code is unique and Warn appears before Info.
    let mut seen = BTreeMap::new();
    let mut saw_info = false;
    for h in &hints {
        assert!(seen.insert(h.code.clone(), true).is_none());
        if h.severity == BottleneckSeverity::Info {
            saw_info = true;
        } else {
            assert!(!saw_info, "Warn must sort before Info: {hints:?}");
        }
    }

    // CompactReceipt stays strictly <= 2,048 B even with full bottlenecks attached.
    rep.bottlenecks = hints;
    let (_receipt, bytes) = build_compact_receipt(&rep, &"f".repeat(64));
    assert!(
        bytes.len() <= MAX_RECEIPT_BYTES,
        "receipt exceeded {} bytes: {}",
        MAX_RECEIPT_BYTES,
        bytes.len()
    );

    // collect_only suppresses execution-phase hints while preserving restarts & TIA fanout.
    let co_hints = analyze_run_bottlenecks(
        &rep,
        &RunBottleneckContext {
            impact: Some(&impact),
            cache_enabled: false,
            collect_only: true,
            available_workers: Some(4),
            static_tests_total: None,
            top_taint_reasons: &[],
            extra_pytest_args: &[],
            ..RunBottleneckContext::default()
        },
    );
    let co_codes: Vec<&str> = co_hints.iter().map(|h| h.code.as_str()).collect();
    assert_eq!(co_codes, vec!["worker_restarts", "high_tia_fanout"]);

    // Legacy RunReport JSON without schedule_diagnostics or bottlenecks still deserializes.
    let mut legacy_val = serde_json::to_value(&rep).expect("to_value");
    let obj = legacy_val.as_object_mut().expect("object");
    obj.remove("schedule_diagnostics");
    obj.remove("bottlenecks");
    let decoded: RunReport = serde_json::from_value(legacy_val).expect("legacy deserialize");
    assert!(decoded.schedule_diagnostics.is_none());
    assert!(decoded.bottlenecks.is_empty());
}
