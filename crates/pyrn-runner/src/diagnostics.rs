//! Actionable slow-test/fixture/straggler profiling ("why was this run slow?"),
//! `pyrn doctor` environment & container budget inspection, key-value metrics emission,
//! and `<= 2 KiB` `CompactReceipt` + `<= 128 B` `CrashCapsule`.

use crate::daemon::daemon_status;
use crate::discovery::compute_migrations_hash;
use crate::isolation::{CacheLayout, clean_canonical_path};
use crate::protocol::{
    BottleneckHint, BottleneckSeverity, CompactReceipt, ConfidenceTier, CrashCapsule,
    DaemonResponse, ExecVerdict, ResourceLane, RunMetrics, RunReport, SlotRole, StreamEvent,
    TestOutcome, TestRecord, WorkerStats,
};
use crate::resources::{ResourceBudget, detect_worker_budget};
use crate::supervisor::emit_stream;
use anyhow::Result;
use pyrn_core::config::PyrnConfig;
use pyrn_core::graph::{CacheSafety, ImpactResult};
use pyrn_core::key::TestCacheKeyRecord;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

/// Maximum number of deduplicated [`BottleneckHint`] entries emitted for a run or plan.
pub const MAX_BOTTLENECK_HINTS: usize = 6;

const MAX_HINT_SUMMARY_CHARS: usize = 200;
const MAX_HINT_DETAIL_CHARS: usize = 320;

// The scheduler records package roots for both known and possible shared lifetimes.
const PACKAGE_GROUPING_ADVICE: &str = "Check conftest.py imports, module-level calls and dynamic plugin registration. \
    Use [runner].non_fixture_imports only for external names verified to be non-fixtures. \
    Consider module or function scope for stateless fixtures. Verify per-worker resource isolation before splitting tests.";

/// Optional run-level context supplementing [`RunReport`] during bottleneck analysis.
#[derive(Clone, Debug, Default)]
pub struct RunBottleneckContext<'a> {
    pub impact: Option<&'a ImpactResult>,
    pub cache_enabled: bool,
    pub collect_only: bool,
    /// Worker budget available before capping by `scheduled_units`.
    pub available_workers: Option<usize>,
    /// Exact count of static AST test nodes considered when computing CAS taint ratios.
    pub static_tests_total: Option<usize>,
    /// Post-trace count of static AST test nodes still marked `TaintedAlwaysRun` after dynamic
    /// trace merging and cache-key recomputation (`None` when tracing/re-keying did not run,
    /// falling back to `report.tests_tainted`).
    pub post_trace_tainted: Option<usize>,
    /// Count of passing base test entries written to CAS during this run.
    pub cache_seeded: usize,
    /// Top `(reason, test_count)` entries tallied from effective CAS taint records
    /// (post-trace when available, otherwise pre-trace static taint).
    pub top_taint_reasons: &'a [(String, usize)],
    /// Passthrough pytest args used to detect explicit `pytest-timeout` configuration.
    pub extra_pytest_args: &'a [String],
}

/// Tally the top `limit` static CAS taint reasons across `records` deterministically
/// (descending affected-test count, then lexicographic order).
#[must_use]
pub fn collect_top_taint_reasons(
    records: &[TestCacheKeyRecord],
    limit: usize,
) -> Vec<(String, usize)> {
    collect_top_taint_reasons_iter(records.iter(), limit)
}

/// Iterator variant of [`collect_top_taint_reasons`] that avoids cloning records from map values.
#[must_use]
pub(crate) fn collect_top_taint_reasons_iter<'a>(
    records: impl IntoIterator<Item = &'a TestCacheKeyRecord>,
    limit: usize,
) -> Vec<(String, usize)> {
    if limit == 0 {
        return Vec::new();
    }
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for rec in records {
        if let CacheSafety::TaintedAlwaysRun { reasons } = &rec.safety {
            let unique: BTreeSet<&str> = reasons
                .iter()
                .map(|r| r.trim())
                .filter(|r| !r.is_empty())
                .collect();
            for reason in unique {
                *counts.entry(sanitize_reason(reason)).or_insert(0) += 1;
            }
        }
    }
    let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(limit);
    ranked
}

/// Return the repo-relative POSIX path of the slowest executed test file on the straggler worker
/// (falling back to the globally slowest executed file if the straggler has no file records).
#[must_use]
pub fn find_straggler_slowest_file(
    worker_stats: &[WorkerStats],
    results: &[TestRecord],
) -> Option<String> {
    let straggler_id = worker_stats
        .iter()
        .filter(|w| w.units_run > 0 || w.tests_run > 0)
        .max_by(|a, b| {
            a.wall_active_ms
                .total_cmp(&b.wall_active_ms)
                .then_with(|| b.worker_id.cmp(&a.worker_id))
        })
        .map(|w| w.worker_id.as_str());

    let pick_slowest = |worker_filter: Option<&str>| -> Option<String> {
        let mut per_file: BTreeMap<String, f64> = BTreeMap::new();
        for rec in results {
            if rec.outcome == TestOutcome::Cached || rec.nodeid.starts_with('<') {
                continue;
            }
            if let Some(wid) = worker_filter
                && rec.worker_id != wid
            {
                continue;
            }
            let raw_file = rec.nodeid.split("::").next().unwrap_or(&rec.nodeid);
            let file = sanitize_display_path(raw_file);
            if file.is_empty() {
                continue;
            }
            *per_file.entry(file).or_insert(0.0) += rec.total_ms.max(0.0);
        }
        per_file
            .into_iter()
            .max_by(|a, b| a.1.total_cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
            .map(|(file, _)| file)
    };

    straggler_id
        .and_then(|wid| pick_slowest(Some(wid)))
        .or_else(|| pick_slowest(None))
}

/// Detect actionable, bounded, deduplicated bottleneck hints for a `pyrn plan` impact result.
///
/// Returns an empty `Vec` when selection is healthy or when `FullVerified` was explicitly requested.
#[must_use]
pub fn analyze_plan_bottlenecks(impact: &ImpactResult) -> Vec<BottleneckHint> {
    let mut hints = Vec::new();
    if let Some(hint) = detect_high_tia_fanout(impact) {
        hints.push(hint);
    }
    finalize_bottlenecks(hints)
}

/// Detect actionable, bounded, deduplicated bottleneck hints for a completed [`RunReport`].
///
/// Stays completely silent (returns an empty `Vec`) when a run is healthy and fast.
#[must_use]
pub fn analyze_run_bottlenecks(
    report: &RunReport,
    ctx: &RunBottleneckContext<'_>,
) -> Vec<BottleneckHint> {
    let mut hints = Vec::new();
    if !ctx.collect_only {
        if let Some(hint) = detect_serial_unit_collapse(report, ctx) {
            hints.push(hint);
        }
        if let Some(hint) = detect_high_startup_overhead(report) {
            hints.push(hint);
        }
        if let Some(hint) = detect_worker_tail_skew(report) {
            hints.push(hint);
        }
    }
    if let Some(hint) = detect_worker_restarts(report, ctx.extra_pytest_args) {
        hints.push(hint);
    }
    if let Some(hint) =
        detect_session_cache_block(report, ctx).or_else(|| detect_high_cas_taint(report, ctx))
    {
        hints.push(hint);
    }
    if let Some(impact) = ctx.impact
        && let Some(hint) = detect_high_tia_fanout(impact)
    {
        hints.push(hint);
    }
    finalize_bottlenecks(hints)
}

fn hint_code_priority(code: &str) -> u8 {
    match code {
        "serial_unit_collapse" => 0,
        "worker_restarts" => 1,
        "cache_session_blocked" | "high_cas_taint" => 2,
        "high_tia_fanout" => 3,
        "worker_tail_skew" => 4,
        "high_startup_overhead" => 5,
        _ => u8::MAX,
    }
}

fn finalize_bottlenecks(raw: Vec<BottleneckHint>) -> Vec<BottleneckHint> {
    let mut by_code: BTreeMap<String, BottleneckHint> = BTreeMap::new();
    for mut hint in raw {
        hint.summary = truncate_chars(hint.summary.trim(), MAX_HINT_SUMMARY_CHARS);
        hint.cause = truncate_chars(hint.cause.trim(), MAX_HINT_DETAIL_CHARS);
        hint.suggestion = truncate_chars(hint.suggestion.trim(), MAX_HINT_DETAIL_CHARS);
        by_code
            .entry(hint.code.clone())
            .and_modify(|existing| {
                if hint.severity < existing.severity {
                    *existing = hint.clone();
                }
            })
            .or_insert(hint);
    }
    let mut out: Vec<BottleneckHint> = by_code.into_values().collect();
    out.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| hint_code_priority(&a.code).cmp(&hint_code_priority(&b.code)))
            .then_with(|| a.code.cmp(&b.code))
    });
    out.truncate(MAX_BOTTLENECK_HINTS);
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    while out.ends_with(char::is_whitespace) {
        out.pop();
    }
    out.push_str("...");
    out
}

fn looks_like_abs_path(s: &str) -> bool {
    if s.starts_with('/') {
        return true;
    }
    let bytes = s.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
}

fn sanitize_display_path(raw: &str) -> String {
    let mut norm = raw.trim().replace('\\', "/");
    while let Some(stripped) = norm.strip_prefix("./") {
        norm = stripped.to_owned();
    }
    if looks_like_abs_path(&norm) {
        let segs: Vec<&str> = norm
            .split('/')
            .filter(|seg| !seg.is_empty() && !(seg.len() == 2 && seg.ends_with(':')))
            .collect();
        return match segs.len() {
            0 => String::new(),
            1 => segs[0].to_owned(),
            n => format!("{}/{}", segs[n - 2], segs[n - 1]),
        };
    }
    norm
}

fn sanitize_reason(raw: &str) -> String {
    let trimmed = raw.trim();
    let trimmed_norm = trimmed.replace('\\', "/");
    if looks_like_abs_path(&trimmed_norm) {
        return sanitize_display_path(&trimmed_norm);
    }
    if let Some((prefix, rest)) = trimmed.split_once(": ") {
        let rest_norm = rest.trim().replace('\\', "/");
        if looks_like_abs_path(&rest_norm) || rest.contains('\\') {
            return format!("{prefix}: {}", sanitize_display_path(&rest_norm));
        }
        return trimmed.to_owned();
    }
    if let Some((prefix, rest)) = trimmed.split_once(':') {
        let rest_norm = rest.trim().replace('\\', "/");
        if looks_like_abs_path(&rest_norm) || rest.contains('\\') {
            return format!("{prefix}:{}", sanitize_display_path(&rest_norm));
        }
        return trimmed.to_owned();
    }
    if trimmed.contains('\\') {
        return sanitize_display_path(&trimmed_norm);
    }
    trimmed.to_owned()
}

fn extract_exemptable_module(reasons: &[(String, usize)]) -> Option<String> {
    for (reason, _) in reasons {
        let rest = reason
            .strip_prefix("dynamic_import:")
            .or_else(|| reason.strip_prefix("dynamic_import_suspect:"));
        if let Some(candidate) = rest {
            let clean = sanitize_display_path(candidate);
            if clean.ends_with(".py") && !clean.contains(char::is_whitespace) {
                return Some(clean);
            }
        }
    }
    None
}

fn detect_serial_unit_collapse(
    report: &RunReport,
    ctx: &RunBottleneckContext<'_>,
) -> Option<BottleneckHint> {
    if report.mode == "pytest"
        || report.total_collected == 0
        || matches!(
            report.worker_limit_reason.as_str(),
            "all_cached" | "last_failed_none"
        )
    {
        return None;
    }

    let mut executed_files: BTreeSet<String> = BTreeSet::new();
    let mut serial_result_files: BTreeSet<String> = BTreeSet::new();
    for rec in &report.results {
        if rec.outcome == TestOutcome::Cached || rec.nodeid.starts_with('<') {
            continue;
        }
        let f = sanitize_display_path(rec.nodeid.split("::").next().unwrap_or(&rec.nodeid));
        if !f.is_empty() {
            if rec.lane == ResourceLane::SerialExternal {
                serial_result_files.insert(f.clone());
            }
            executed_files.insert(f);
        }
    }

    let sched = report.schedule_diagnostics.as_ref();
    let files_count = sched
        .map(|s| s.files_scheduled.max(executed_files.len()))
        .unwrap_or_else(|| executed_files.len());
    if files_count < 2 {
        return None;
    }

    let available_workers = match (sched, ctx.available_workers) {
        (Some(s), Some(avail)) => s.worker_budget.max(avail).max(report.workers_requested),
        (Some(s), None) => s.worker_budget.max(report.workers_requested),
        (None, Some(avail)) => avail.max(report.workers_requested),
        (None, None) => report.workers_requested,
    };
    if available_workers <= 1 {
        return None;
    }

    let active_workers = report
        .worker_stats
        .iter()
        .filter(|w| w.units_run > 0 || w.tests_run > 0)
        .count();
    let scheduled_units = sched
        .map(|s| s.scheduled_units)
        .unwrap_or_else(|| report.worker_stats.iter().map(|w| w.units_run).sum());

    let pkg_grouped = sched.map_or(0, |s| s.package_grouped_files);
    let serial_files = sched
        .map(|s| s.serial_external_files.max(serial_result_files.len()))
        .unwrap_or_else(|| serial_result_files.len());
    let bundled_files = sched.map_or(0, |s| s.bundled_small_files);
    let largest_unit_files = sched.map_or(0, |s| s.largest_unit_files);
    let auto_single_worker = sched.and_then(|s| s.auto_recommended_workers) == Some(1);

    let structural_collapse = pkg_grouped >= 2 || serial_files >= 2;
    let collapsed = if structural_collapse {
        let single_unit_hit = scheduled_units == 1
            && !(auto_single_worker && files_count < 4 && report.wall_ms < 2000);
        let single_active_hit = files_count >= 4 && active_workers <= 1;
        single_unit_hit || single_active_hit
    } else if auto_single_worker && report.wall_ms < 2000 {
        // Stay silent when auto-mode intentionally bundled tiny pure-CPU files on a fast (<2s) run.
        false
    } else {
        let single_unit_hit = scheduled_units == 1;
        let single_active_hit = files_count >= 4
            && active_workers <= 1
            && (scheduled_units <= 1
                || largest_unit_files >= files_count.saturating_sub(1)
                || report.wall_ms >= 2000);
        single_unit_hit || single_active_hit
    };
    if !collapsed {
        return None;
    }

    let severity = if files_count >= 4 || report.wall_ms >= 2000 {
        BottleneckSeverity::Warn
    } else {
        BottleneckSeverity::Info
    };

    let summary = if scheduled_units == 1 {
        format!(
            "{files_count} test files collapsed into 1 unit ({active_workers}/{available_workers} workers active)"
        )
    } else {
        format!(
            "{files_count} test files ran on {active_workers}/{available_workers} workers ({scheduled_units} units)"
        )
    };

    let (cause, suggestion) = if pkg_grouped >= 2 && pkg_grouped >= serial_files {
        let roots = sched
            .map(|s| {
                s.package_fixture_roots
                    .iter()
                    .take(3)
                    .map(|r| sanitize_display_path(r))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let roots_desc = if roots.is_empty() {
            "shared package root".to_owned()
        } else {
            roots.join(", ")
        };
        let mut cause = format!(
            "PyRN grouped {pkg_grouped}/{files_count} files because they may share a package-scoped fixture or setup hook ({roots_desc})."
        );
        if let Some(schedule) = sched
            && !schedule.package_grouping_causes.is_empty()
        {
            cause.push_str(" See ");
            cause.push_str(&schedule.package_grouping_causes.join(", "));
            cause.push('.');
        }
        (cause, PACKAGE_GROUPING_ADVICE.to_owned())
    } else if serial_files >= 2 {
        (
            format!(
                "{serial_files}/{files_count} files were routed to the single serial_external lane via configured serial_markers."
            ),
            "Apply serial markers only to tests needing exclusive external resources and review [runner].serial_markers in .pyrn.toml so independent files run in parallel.".to_owned(),
        )
    } else if bundled_files >= 2 || largest_unit_files >= 2 {
        let bundled_desc = largest_unit_files.max(bundled_files);
        (
            format!(
                "Up to {bundled_desc}/{files_count} files were bundled into a single WorkUnit (scheduled_units={scheduled_units}, limit={}).",
                report.worker_limit_reason
            ),
            "Pass an explicit worker count (e.g. -w 4) if bundled files are heavier than static estimates, or split large shared conftest/file groups.".to_owned(),
        )
    } else {
        (
            format!(
                "{files_count} files executed on {active_workers} active worker(s) with {scheduled_units} scheduled unit(s) despite {available_workers} available workers (limit={}).",
                report.worker_limit_reason
            ),
            "Check for shared scope=\"package\" fixtures, [runner].serial_markers in .pyrn.toml, or one slow file monopolizing execution; run with -w <N> or split shared fixtures.".to_owned(),
        )
    };

    Some(BottleneckHint {
        code: "serial_unit_collapse".to_owned(),
        severity,
        summary,
        cause,
        suggestion,
    })
}

fn detect_session_cache_block(
    report: &RunReport,
    ctx: &RunBottleneckContext<'_>,
) -> Option<BottleneckHint> {
    if !ctx.cache_enabled || ctx.collect_only || ctx.cache_seeded > 0 || report.results.is_empty() {
        return None;
    }
    let mut cause = match (
        report.dynamic_plugin_registered,
        report.session_finalization_required,
    ) {
        (true, Some(true)) => {
            "The pytest plugin set changed and PyRN had to finalize a worker session."
        }
        (true, _) => {
            "A pytest plugin was registered or removed during the run, even if it was later restored."
        }
        (false, Some(true)) => "PyRN had to finalize a worker session before returning results.",
        _ => "",
    }
    .to_owned();
    if report
        .schedule_diagnostics
        .as_ref()
        .is_some_and(|d| d.collection_hook_scope != crate::protocol::CollectionScope::Independent)
    {
        if !cause.is_empty() {
            cause.push(' ');
        }
        cause.push_str("A pytest hook requires the complete selection. Cache hits would hide items from that hook.");
    }
    if report.unverified_audit_callback {
        if !cause.is_empty() {
            cause.push(' ');
        }
        cause.push_str("PyRN could not verify Python audit callbacks in a worker.");
    }
    if cause.is_empty() {
        return None;
    }
    let check = if report.unverified_audit_callback {
        "Check worker startup and sys.addaudithook registrations."
    } else {
        "Check pytest plugins and session hooks."
    };
    Some(BottleneckHint {
        code: "cache_session_blocked".to_owned(),
        severity: BottleneckSeverity::Info,
        summary: "PyRN could not save test results for reuse in this session".to_owned(),
        cause,
        suggestion: format!(
            "{check} Explicit --trace keeps dependency tracking active even when caching is unavailable."
        ),
    })
}

fn detect_high_cas_taint(
    report: &RunReport,
    ctx: &RunBottleneckContext<'_>,
) -> Option<BottleneckHint> {
    if !ctx.cache_enabled {
        return None;
    }
    let pre_tainted = report.tests_tainted;
    let (tainted, used_post_trace) = match ctx.post_trace_tainted {
        Some(post) => (post, true),
        None => (pre_tainted, false),
    };
    if tainted < 5 {
        return None;
    }
    let total = ctx
        .static_tests_total
        .unwrap_or(report.tests_selected)
        .max(tainted);
    if total == 0 || tainted.saturating_mul(2) < total {
        return None;
    }

    let pct_val = (tainted as f64 / total as f64) * 100.0;
    let severity = if tainted.saturating_mul(4) >= total.saturating_mul(3) {
        BottleneckSeverity::Warn
    } else {
        BottleneckSeverity::Info
    };

    let cleared = if used_post_trace {
        pre_tainted.saturating_sub(tainted)
    } else {
        0
    };
    let summary = if cleared > 0 {
        format!(
            "{tainted}/{total} static tests ({pct_val:.0}%) remain CAS-tainted after tracing ({cleared} cleared) and skip result caching"
        )
    } else if used_post_trace && tainted > pre_tainted {
        format!(
            "{tainted}/{total} static tests ({pct_val:.0}%) are CAS-tainted after tracing and skip result caching"
        )
    } else {
        format!(
            "{tainted}/{total} static tests ({pct_val:.0}%) are CAS-tainted and skip result caching"
        )
    };

    let clearance_note = if cleared > 0 && ctx.cache_seeded > 0 {
        format!(
            " ({cleared} of {pre_tainted} pre-trace tainted cleared; {} seeded)",
            ctx.cache_seeded
        )
    } else if cleared > 0 {
        format!(" ({cleared} of {pre_tainted} pre-trace tainted cleared)")
    } else {
        String::new()
    };

    let top: Vec<(String, usize)> = ctx
        .top_taint_reasons
        .iter()
        .take(3)
        .map(|(r, n)| (sanitize_reason(r), *n))
        .collect();
    let cause = if top.is_empty() {
        if cleared > 0 {
            format!(
                "{tainted} of {total} static tests remain TaintedAlwaysRun after tracing{clearance_note}."
            )
        } else if used_post_trace && tainted > pre_tainted {
            format!(
                "{tainted} of {total} static tests were marked TaintedAlwaysRun after tracing under --cache, preventing cache reads and seeding."
            )
        } else {
            format!(
                "{tainted} of {total} static tests were marked TaintedAlwaysRun under --cache, preventing cache reads and seeding."
            )
        }
    } else {
        let formatted: Vec<String> = top
            .iter()
            .map(|(r, n)| {
                let word = if *n == 1 { "test" } else { "tests" };
                format!("{r} ({n} {word})")
            })
            .collect();
        format!(
            "Top taint reasons: {}{clearance_note}.",
            formatted.join(", ")
        )
    };

    let has_dynamic_import = top
        .iter()
        .any(|(r, _)| r.starts_with("dynamic_import:") || r.starts_with("dynamic_import_suspect"));
    let suggestion = if let Some(sample_mod) = extract_exemptable_module(&top) {
        format!(
            "Pass --exempt-dynamic-import {sample_mod} or add it to [tia].exempt_dynamic_imports in .pyrn.toml when safe, or isolate dynamic imports out of shared helper modules."
        )
    } else if has_dynamic_import {
        "Pass --exempt-dynamic-import <module> or add it to [tia].exempt_dynamic_imports in .pyrn.toml for verified dynamic imports, or replace them with static imports.".to_owned()
    } else if let Some((primary, _)) = top.first() {
        if primary == "parse_fallback" || primary.starts_with("parse_fallback:") {
            "Fix Python syntax or parser fallback in the listed file(s) so pyrn can build an AST closure for caching.".to_owned()
        } else if primary.starts_with("unresolved_namespace:") {
            "Replace dynamic attribute reflection or wildcard imports in the listed module(s) with explicit static exports, or isolate dynamic helpers into leaf modules.".to_owned()
        } else if primary.starts_with("call:")
            || primary.starts_with("network:")
            || primary.starts_with("subprocess")
            || primary.starts_with("socket")
        {
            "Isolate or mock subprocess, network, or process-level side effects behind narrow helpers or fixtures instead of shared imports.".to_owned()
        } else if primary.starts_with("marker:") || primary.starts_with("fixture:") {
            "Review [tia].tainted_markers / [tia].tainted_fixtures in .pyrn.toml and apply those markers or fixtures only to tests with genuine external side effects.".to_owned()
        } else if primary == "config_error" || primary.starts_with("config_error:") {
            "Fix the configuration error reported above so pyrn can safely compute cache keys."
                .to_owned()
        } else {
            "Isolate global side effects, dynamic reflection, or unindexed dependencies behind narrow helpers or test-local fixtures so unrelated tests remain cacheable.".to_owned()
        }
    } else {
        "Isolate dynamic reflection, dynamic imports, or global side effects out of shared modules (for verified dynamic imports, use --exempt-dynamic-import or [tia].exempt_dynamic_imports in .pyrn.toml).".to_owned()
    };

    Some(BottleneckHint {
        code: "high_cas_taint".to_owned(),
        severity,
        summary,
        cause,
        suggestion,
    })
}

fn detect_high_tia_fanout(impact: &ImpactResult) -> Option<BottleneckHint> {
    if impact.requested_tier == ConfidenceTier::FullVerified || impact.changed_files.is_empty() {
        return None;
    }
    let total = impact.total_test_files;
    let impacted = impact.impacted_test_files;
    let changed_n = impact.changed_files.len();
    let small_diff = changed_n <= 10 || changed_n.saturating_mul(4) <= total;
    if !small_diff {
        return None;
    }

    let hit_full_fallback = impact.effective_tier == ConfidenceTier::FullVerified
        && !impact.full_fallback_reasons.is_empty();

    if hit_full_fallback {
        if total < 2 || impacted < 2 {
            return None;
        }
    } else {
        if total < 3 || impacted.saturating_mul(5) < total.saturating_mul(4) {
            return None;
        }
        // Avoid flagging direct edits to test files themselves as fan-out.
        let changed_set: HashSet<&str> = impact.changed_files.iter().map(String::as_str).collect();
        let directly_changed_tests = impact
            .impacted
            .iter()
            .filter(|f| changed_set.contains(f.test_file.as_str()))
            .count();
        if impacted <= directly_changed_tests || impacted < changed_n.saturating_add(2) {
            return None;
        }
    }

    let pct_val = if total > 0 {
        (impacted as f64 / total as f64) * 100.0
    } else {
        0.0
    };
    let severity = if hit_full_fallback || impacted.saturating_mul(10) >= total.saturating_mul(9) {
        BottleneckSeverity::Warn
    } else {
        BottleneckSeverity::Info
    };

    let diff_word = if changed_n == 1 { "file" } else { "files" };
    let summary = if hit_full_fallback {
        format!(
            "TIA fell back to full suite ({impacted}/{total} files) on {changed_n} changed {diff_word}"
        )
    } else {
        format!(
            "TIA selected {impacted}/{total} files ({pct_val:.0}%) on {changed_n} changed {diff_word}"
        )
    };

    let global_reasons: Vec<String> = impact
        .full_fallback_reasons
        .iter()
        .filter(|r| {
            let low = r.to_ascii_lowercase();
            low.contains("global trigger") || low.contains("conftest")
        })
        .take(2)
        .map(|r| sanitize_reason(r))
        .collect();
    let unknown_path_reasons: Vec<String> = impact
        .full_fallback_reasons
        .iter()
        .filter(|r| r.contains("unknown_path_policy=full"))
        .take(2)
        .map(|r| sanitize_reason(r))
        .collect();

    let mut dyn_sources = impact.dynamic_import_sources.clone();
    dyn_sources.sort_by(|a, b| {
        b.affected_test_count
            .cmp(&a.affected_test_count)
            .then_with(|| a.module.cmp(&b.module))
    });
    let dyn_reason_count = impact
        .impacted
        .iter()
        .filter(|f| {
            f.reasons
                .iter()
                .any(|r| r.contains("dynamic_import_suspect"))
        })
        .count();
    let max_dyn_affected = dyn_sources
        .first()
        .map(|s| s.affected_test_count)
        .unwrap_or(0)
        .max(dyn_reason_count);

    let mut unres_counts: BTreeMap<String, usize> = BTreeMap::new();
    for file in &impact.impacted {
        let mut seen_mods: BTreeSet<String> = BTreeSet::new();
        for reason in &file.reasons {
            if let Some(mod_raw) = reason.strip_prefix("unresolved_namespace:") {
                seen_mods.insert(sanitize_display_path(mod_raw));
            }
        }
        for m in seen_mods {
            *unres_counts.entry(m).or_insert(0) += 1;
        }
    }
    let mut unres_ranked: Vec<(String, usize)> = unres_counts.into_iter().collect();
    unres_ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let max_unres_affected = unres_ranked.first().map(|(_, c)| *c).unwrap_or(0);

    let (cause, suggestion) = if hit_full_fallback && !global_reasons.is_empty() {
        (
            format!(
                "FullVerified fallback triggered by {}.",
                global_reasons.join("; ")
            ),
            "Global triggers intentionally bypass --tia-exclude for soundness; separate lockfile/config bumps from code changes, isolate non-behavioral linter-only config edits, or move fixtures out of root conftest.py into narrower subtree conftest.py files.".to_owned(),
        )
    } else if hit_full_fallback && !unknown_path_reasons.is_empty() {
        let sample_path = unknown_path_reasons[0]
            .split_once(": ")
            .map(|(_, p)| sanitize_display_path(p))
            .filter(|p| !p.is_empty() && !p.contains(char::is_whitespace));
        let exclude_hint = match sample_path {
            Some(p) => format!("--tia-exclude {p} or [tia].tia_exclude"),
            None => "--tia-exclude or [tia].tia_exclude".to_owned(),
        };
        (
            format!(
                "FullVerified fallback triggered by unknown_path_policy=full ({}).",
                unknown_path_reasons.join("; ")
            ),
            format!(
                "Exclude non-test assets with {exclude_hint} in .pyrn.toml, or adjust [tia].unknown_path_policy when safe."
            ),
        )
    } else if max_dyn_affected > 0 && max_dyn_affected >= max_unres_affected {
        if !dyn_sources.is_empty() {
            let desc: Vec<String> = dyn_sources
                .iter()
                .take(3)
                .map(|s| {
                    format!(
                        "{} ({} files)",
                        sanitize_display_path(&s.module),
                        s.affected_test_count
                    )
                })
                .collect();
            let sample_mod = sanitize_display_path(&dyn_sources[0].module);
            (
                format!(
                    "Speculative dynamic_import_suspect fan-out from {}.",
                    desc.join(", ")
                ),
                format!(
                    "Pass --exempt-dynamic-import {sample_mod} or add it to [tia].exempt_dynamic_imports in .pyrn.toml if safe, or replace dynamic imports with static imports."
                ),
            )
        } else {
            (
                format!(
                    "Speculative dynamic_import_suspect fan-out matched {dyn_reason_count}/{total} test files."
                ),
                "Pass --exempt-dynamic-import <module> or configure [tia].exempt_dynamic_imports in .pyrn.toml for verified dynamic imports, or prefer static imports.".to_owned(),
            )
        }
    } else if max_unres_affected > 0 {
        let desc: Vec<String> = unres_ranked
            .iter()
            .take(3)
            .map(|(m, c)| format!("{m} ({c} files)"))
            .collect();
        let sample_mod = &unres_ranked[0].0;
        (
            format!(
                "Conservative unresolved_namespace fan-out from {}.",
                desc.join(", ")
            ),
            format!(
                "Replace dynamic attribute lookups or wildcard imports in {sample_mod} with explicit static exports, or isolate dynamic helpers in a leaf module."
            ),
        )
    } else if hit_full_fallback {
        let reasons: Vec<String> = impact
            .full_fallback_reasons
            .iter()
            .take(2)
            .map(|r| sanitize_reason(r))
            .collect();
        let is_config_err = impact
            .full_fallback_reasons
            .iter()
            .any(|r| r.starts_with("config_error"));
        let hint = if is_config_err {
            "Fix the configuration error reported above so TIA can resume incremental selection."
                .to_owned()
        } else {
            "Exclude non-behavioral files with --tia-exclude / [tia].tia_exclude in .pyrn.toml, or split hub configuration/helpers.".to_owned()
        };
        (
            format!("FullVerified fallback: {}.", reasons.join("; ")),
            hint,
        )
    } else {
        let changed_preview: Vec<String> = if impact.semantic_changed_files.is_empty() {
            &impact.changed_files
        } else {
            &impact.semantic_changed_files
        }
        .iter()
        .take(3)
        .map(|p| sanitize_display_path(p))
        .collect();
        (
            format!(
                "Wide static dependency fan-out from {} reached {impacted}/{total} test files.",
                changed_preview.join(", ")
            ),
            "Split high-fanout hub helpers or shared fixtures into smaller focused modules, or exclude non-behavioral paths via --tia-exclude / [tia].tia_exclude in .pyrn.toml.".to_owned(),
        )
    };

    Some(BottleneckHint {
        code: "high_tia_fanout".to_owned(),
        severity,
        summary,
        cause,
        suggestion,
    })
}

fn detect_high_startup_overhead(report: &RunReport) -> Option<BottleneckHint> {
    if report.mode == "pytest"
        || report.mode.starts_with("warm-daemon")
        || report.wall_ms < 2000
        || (report.total_collected == 0
            && matches!(
                report.worker_limit_reason.as_str(),
                "all_cached" | "last_failed_none"
            ))
    {
        return None;
    }
    let startup_ms = report.discovery_ms.saturating_add(report.pool_ready_ms);
    if startup_ms.saturating_mul(2) <= report.wall_ms {
        return None;
    }

    let share_pct = ((startup_ms as f64 / report.wall_ms as f64) * 100.0).min(100.0);
    let slow_discovery = report.discovery_ms >= 500;
    let severity = if startup_ms.saturating_mul(10) >= report.wall_ms.saturating_mul(7) {
        BottleneckSeverity::Warn
    } else {
        BottleneckSeverity::Info
    };

    let summary = format!(
        "Startup overhead used {:.2}s of {:.2}s wall time ({share_pct:.0}%)",
        startup_ms as f64 / 1000.0,
        report.wall_ms as f64 / 1000.0,
    );
    let cause = if slow_discovery {
        format!(
            "Cold run spent discovery={}ms (slow discovery >= 500ms) + pool_ready={}ms launching workers.",
            report.discovery_ms, report.pool_ready_ms
        )
    } else {
        format!(
            "Cold run spent discovery={}ms + pool_ready={}ms launching workers.",
            report.discovery_ms, report.pool_ready_ms
        )
    };
    let suggestion = if slow_discovery {
        "Keep workers warm with `pyrn daemon start --repo .` (foreground) + `pyrn run --daemon`, and narrow testpaths/norecursedirs/ignore rules or trim heavy pytest plugins to cut discovery time.".to_owned()
    } else {
        "Keep workers warm with `pyrn daemon start --repo .` (foreground) and run subsequent checks with `pyrn run --daemon` to amortize cold pool startup.".to_owned()
    };

    Some(BottleneckHint {
        code: "high_startup_overhead".to_owned(),
        severity,
        summary,
        cause,
        suggestion,
    })
}

fn detect_worker_tail_skew(report: &RunReport) -> Option<BottleneckHint> {
    if report.wall_ms < 5000 {
        return None;
    }
    let active: Vec<&WorkerStats> = report
        .worker_stats
        .iter()
        .filter(|w| w.units_run > 0 || w.tests_run > 0)
        .collect();
    if active.len() < 4 {
        return None;
    }

    let mut times: Vec<f64> = active.iter().map(|w| w.wall_active_ms.max(0.0)).collect();
    times.sort_by(f64::total_cmp);
    let median_ms = times[times.len() / 2];
    let straggler = active.iter().copied().max_by(|a, b| {
        a.wall_active_ms
            .total_cmp(&b.wall_active_ms)
            .then_with(|| b.worker_id.cmp(&a.worker_id))
    })?;
    let max_ms = straggler.wall_active_ms.max(0.0);
    let tail_skew_ms = (max_ms - median_ms).max(0.0);
    if !(max_ms > 2.5 * median_ms && tail_skew_ms >= 3000.0) {
        return None;
    }

    let slowest_file = find_straggler_slowest_file(&report.worker_stats, &report.results);
    let unsharded_reason = report
        .schedule_diagnostics
        .as_ref()
        .and_then(|s| s.slowest_file_unsharded_reason.as_deref());

    let (file_cpu_ms, file_tests, dominant_test) = if let Some(ref sf) = slowest_file {
        let mut sum = 0.0f64;
        let mut count = 0usize;
        let mut max_test: Option<(&str, f64)> = None;
        for rec in &report.results {
            if rec.outcome == TestOutcome::Cached || rec.nodeid.starts_with('<') {
                continue;
            }
            let f = sanitize_display_path(rec.nodeid.split("::").next().unwrap_or(&rec.nodeid));
            if f == *sf {
                let dur = rec.total_ms.max(0.0);
                sum += dur;
                count += 1;
                if max_test.is_none_or(|(_, best)| dur > best) {
                    let test_label = rec
                        .nodeid
                        .split_once("::")
                        .map(|(_, rest)| rest)
                        .unwrap_or(&rec.nodeid);
                    max_test = Some((test_label, dur));
                }
            }
        }
        let dom = max_test.filter(|(_, dur)| sum > 0.0 && *dur >= sum * 0.6 && count >= 2);
        (sum, count, dom)
    } else {
        (0.0, 0, None)
    };

    let severity = if tail_skew_ms >= 5000.0 || max_ms > 4.0 * median_ms {
        BottleneckSeverity::Warn
    } else {
        BottleneckSeverity::Info
    };

    let target_label = slowest_file
        .as_deref()
        .unwrap_or(straggler.worker_id.as_str());
    let summary = format!(
        "Worker tail skew added {:.1}s waiting on {target_label}",
        tail_skew_ms / 1000.0
    );

    let reason_clause = match unsharded_reason {
        Some("module_fixture") => {
            ". Shared test state or unverified fixture scope keeps the file together by default"
                .to_owned()
        }
        Some("strict_module_hook") => {
            "; imperative module hook (`setup_module`/`teardown_module`) disables intra-file sharding"
                .to_owned()
        }
        Some("stateful_class") => {
            "; stateful class lifecycle (`TestCase`/`setUpClass` or `scope=\"class\"` fixture) disables intra-file sharding"
                .to_owned()
        }
        Some("package_fixture") => {
            ". PyRN kept this file intact because its tests may share a package-scoped fixture or setup hook"
                .to_owned()
        }
        Some("serial_marker") => {
            "; configured `serial_markers` pins this file to the single `serial_external` lane"
                .to_owned()
        }
        Some("sharding_disabled") => {
            "; intra-file sharding was disabled (`--no-shard-heavy`)".to_owned()
        }
        _ => {
            if let Some((tname, tms)) = dominant_test {
                format!(
                    "; single slow test `{tname}` ({:.1}s) dominates this file",
                    tms / 1000.0
                )
            } else if file_tests >= 2 {
                "; shared module-scoped fixture or TestCase class may be preventing intra-file sharding".to_owned()
            } else {
                String::new()
            }
        }
    };

    let cause = if let Some(ref sf) = slowest_file {
        format!(
            "Worker {} ran {:.1}s vs {:.1}s median across {} active workers; slowest file `{sf}` took {:.1}s across {file_tests} test(s){reason_clause}.",
            straggler.worker_id,
            max_ms / 1000.0,
            median_ms / 1000.0,
            active.len(),
            file_cpu_ms / 1000.0,
        )
    } else {
        format!(
            "Worker {} ran {:.1}s vs {:.1}s median across {} active workers (tail_skew={:.1}s).",
            straggler.worker_id,
            max_ms / 1000.0,
            median_ms / 1000.0,
            active.len(),
            tail_skew_ms / 1000.0,
        )
    };

    let suggestion = match unsharded_reason {
        Some("module_fixture") => format!(
            "Split independent tests out of `{target_label}`. Before enabling `PYRN_SHARD_MODULE_FIXTURES=1` for the suite, review fixture, parametrization, and event loop scopes and verify that the affected tests can run independently."
        ),
        Some("stateful_class") => format!(
            "Split large `TestCase` / `scope=\"class\"` test classes in `{target_label}` across separate files so multiple workers can execute them concurrently."
        ),
        Some("strict_module_hook") => format!(
            "Split `{target_label}` into smaller modules or replace `setup_module`/`teardown_module` with function-scoped fixtures to enable intra-file sharding."
        ),
        Some("package_fixture") => PACKAGE_GROUPING_ADVICE.to_owned(),
        Some("serial_marker") => format!(
            "Split only the exclusive tests out of `{target_label}` so the remaining tests leave the `serial_external` lane."
        ),
        Some("sharding_disabled") => format!(
            "Re-enable intra-file sharding (omit `--no-shard-heavy`) or split `{target_label}` into smaller test files."
        ),
        _ => format!(
            "Split `{target_label}` into smaller independent test files (and avoid wide module/class fixtures or oversized TestCase classes) so work balances across workers."
        ),
    };

    Some(BottleneckHint {
        code: "worker_tail_skew".to_owned(),
        severity,
        summary,
        cause,
        suggestion,
    })
}

fn detect_worker_restarts(
    report: &RunReport,
    extra_pytest_args: &[String],
) -> Option<BottleneckHint> {
    if report.worker_restarts == 0 {
        return None;
    }

    let mentions_pytest_timeout = extra_pytest_args.iter().any(|arg| {
        let low = arg.to_ascii_lowercase();
        low == "--timeout" || low.starts_with("--timeout=") || low.contains("timeout_method")
    }) || report
        .results
        .iter()
        .filter_map(|r| r.longrepr.as_deref())
        .chain(report.collection_errors.iter().map(String::as_str))
        .any(|text| {
            let low = text.to_ascii_lowercase();
            low.contains("pytest-timeout")
                || low.contains("pytest_timeout")
                || low.contains("failed: timeout >")
        });

    let mut detail_parts = Vec::new();
    if report.timed_out > 0 {
        detail_parts.push(format!("{} timed out", report.timed_out));
    }
    if report.crashed > 0 {
        detail_parts.push(format!("{} crashed", report.crashed));
    }
    let detail = if detail_parts.is_empty() {
        "fault recovery".to_owned()
    } else {
        detail_parts.join(", ")
    };

    let restart_word = if report.worker_restarts == 1 {
        "restart"
    } else {
        "restarts"
    };
    let summary = format!(
        "{} worker {restart_word} occurred during the run ({detail})",
        report.worker_restarts
    );

    let cause = if mentions_pytest_timeout {
        format!(
            "{} worker process(es) were respawned after crashes or timeouts (timed_out={}, crashed={}), with pytest-timeout activity detected; respawning re-pays interpreter boot and collection.",
            report.worker_restarts, report.timed_out, report.crashed
        )
    } else if report.timed_out > 0 {
        format!(
            "{} worker process(es) were respawned after timeout/crash faults (timed_out={}, crashed={}), adding interpreter reboot and re-collection overhead.",
            report.worker_restarts, report.timed_out, report.crashed
        )
    } else {
        format!(
            "{} worker process(es) crashed unexpectedly and were respawned (crashed={}), adding interpreter reboot and re-collection overhead.",
            report.worker_restarts, report.crashed
        )
    };

    let suggestion = if mentions_pytest_timeout || report.timed_out > 0 {
        "Inspect the timed-out test(s); if using pytest-timeout thread-kill mode, disable it (`-- -p no:timeout` or `timeout_method=signal`) and rely on pyrn's `--test-timeout` to avoid cross-test thread-kill contention.".to_owned()
    } else {
        "Inspect the crashed test(s) for native segfaults, os._exit, or memory exhaustion, and lower worker concurrency (`-w`) if workers are running out of memory.".to_owned()
    };

    Some(BottleneckHint {
        code: "worker_restarts".to_owned(),
        severity: BottleneckSeverity::Warn,
        summary,
        cause,
        suggestion,
    })
}

/// Build shared `pyrn_core::receipt::RunMetrics` from a `RunReport`.
#[must_use]
pub fn build_run_metrics(report: &RunReport) -> RunMetrics {
    let total_failures = report.failed + report.errors + report.timed_out + report.crashed;
    let total_denom = report
        .tests_selected
        .max(report.total_collected + report.tests_cached);
    let cache_hit_pct = (report.tests_cached * 100)
        .checked_div(total_denom)
        .unwrap_or(0) as i64;
    RunMetrics {
        tests_total: (report.total_collected + report.tests_cached) as i64,
        tests_selected: report.tests_selected as i64,
        tests_cached: report.tests_cached as i64,
        tests_tainted: report.tests_tainted as i64,
        tests_passed: report.passed as i64,
        tests_failed: total_failures as i64,
        tests_skipped: report.skipped as i64,
        tests_xfailed: report.xfailed as i64,
        tests_xpassed: report.xpassed as i64,
        tests_flaky: report.flaky as i64,
        tests_timed_out: report.timed_out as i64,
        tests_crashed: report.crashed as i64,
        fast_path_tests: report.fast_path_tests as i64,
        workers_selected: report.workers_requested as i64,
        worker_restarts: i64::from(report.worker_restarts),
        db_template_hits: i64::from(report.db_template_hits),
        cache_hit_pct,
        tia_parse_ms: report.tia_parse_ms as i64,
        tia_graph_ms: report.tia_graph_ms as i64,
        wall_ms: report.wall_ms as i64,
        discovery_ms: report.discovery_ms as i64,
        pool_ready_ms: report.pool_ready_ms as i64,
    }
}

/// Format deterministic `<prefix> key=<i64>` metrics line (including `workers_selected=<N>`).
#[must_use]
pub fn format_metrics_kv(report: &RunReport, prefix: &str) -> String {
    build_run_metrics(report).to_kv_line(prefix)
}

/// Print deterministic `<prefix> key=<i64>` metrics line to stdout.
pub fn emit_metrics_kv(report: &RunReport, prefix: &str) {
    println!("{}", format_metrics_kv(report, prefix));
}

/// Emit NDJSON `StreamEvent` replay for warm-daemon, cached, or unified runs.
pub fn emit_ndjson_from_report(report: &RunReport, project_root: &Path) {
    let unique_files: HashSet<&str> = report
        .results
        .iter()
        .map(|r| r.nodeid.split("::").next().unwrap_or(&r.nodeid))
        .collect();
    let units_scheduled: usize = report.worker_stats.iter().map(|w| w.units_run).sum();
    emit_stream(&StreamEvent::RunStarted {
        mode: report.mode.clone(),
        role: report.role,
        tier: report.tier,
        project_root: project_root.to_string_lossy().into_owned(),
        workers: report.workers_requested,
        files_discovered: unique_files.len(),
        units_scheduled,
        tests_cached: report.tests_cached,
    });
    for rec in &report.results {
        if matches!(rec.outcome, TestOutcome::Crashed | TestOutcome::TimedOut) {
            emit_stream(&StreamEvent::WorkerFault {
                worker_id: rec.worker_id.clone(),
                kind: rec.outcome.as_str().to_owned(),
                nodeid: Some(rec.nodeid.clone()),
                requeued: 0,
            });
        }
        emit_stream(&StreamEvent::TestFinished {
            nodeid: rec.nodeid.clone(),
            outcome: rec.outcome,
            duration_ms: rec.total_ms,
            worker_id: rec.worker_id.clone(),
            fast_path: rec.fast_path,
        });
    }
    emit_ndjson_run_finished(report);
}

/// Emit the final NDJSON `run_finished` event with full outcome counts (`errors`, `xfailed`, `xpassed`).
pub fn emit_ndjson_run_finished(report: &RunReport) {
    let finished = pyrn_core::receipt::RunFinishedDetailed::new(
        report.verdict,
        report.exit_code,
        report.wall_ms,
        report.passed,
        report.tests_cached,
        report.failed,
        report.skipped,
        report.errors,
        report.xfailed,
        report.xpassed,
        report.flaky,
        report.timed_out,
        report.crashed,
    );
    if let Ok(line) = serde_json::to_string(&finished) {
        use std::io::Write as _;
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

/// Build a guaranteed `<= 2,048 B` compact receipt JSON + `<= 128 B` `CrashCapsule`.
#[must_use]
pub fn build_compact_receipt(
    report: &RunReport,
    env_fingerprint: &str,
) -> (CompactReceipt, Vec<u8>) {
    let total_failures = report.failed + report.errors + report.timed_out + report.crashed;

    let crash_capsule = report
        .results
        .iter()
        .find(|r| r.outcome.is_failure())
        .map(|r| {
            CrashCapsule::from_failure(
                "pyrn",
                &r.nodeid,
                r.longrepr.as_deref().unwrap_or(&r.nodeid),
            )
        })
        .or_else(|| {
            report
                .collection_errors
                .first()
                .map(|e| CrashCapsule::from_failure("pyrn-collect", "collection", e))
        })
        .or_else(|| {
            report
                .coverage_threshold_error
                .as_deref()
                .map(|e| CrashCapsule::from_failure("pyrn-cov", "coverage", e))
        });

    let empty_suffix = if report.total_collected == 0
        && report.tests_cached == 0
        && report.collection_errors.is_empty()
        && (report.verdict != ExecVerdict::Pass || report.exit_code != 0)
    {
        " no_tests_collected=true"
    } else {
        ""
    };
    let cov_gate_suffix = if report.coverage_threshold_error.is_some() {
        " cov_threshold_failed=true"
    } else {
        ""
    };
    let mut extra_outcomes = String::new();
    if report.xfailed > 0 {
        extra_outcomes.push_str(&format!(" xfailed={}", report.xfailed));
    }
    if report.xpassed > 0 {
        extra_outcomes.push_str(&format!(" xpassed={}", report.xpassed));
    }
    if report.errors > 0 {
        extra_outcomes.push_str(&format!(" errors={}", report.errors));
    }
    let summary = format!(
        "{} mode={} tier={} workers={}({}) passed={} cached={} failed={} skipped={}{} flaky={} wall={}ms{}{}",
        report.verdict.as_str(),
        report.mode,
        report.tier.as_str(),
        report.workers_requested,
        report.worker_limit_reason,
        report.passed,
        report.tests_cached,
        total_failures,
        report.skipped,
        extra_outcomes,
        report.flaky,
        report.wall_ms,
        empty_suffix,
        cov_gate_suffix,
    );

    let receipt = CompactReceipt {
        schema: CompactReceipt::SCHEMA_V1.to_owned(),
        verdict: report.verdict,
        tier: report.tier,
        role: report.role,
        env_fingerprint: env_fingerprint[..16.min(env_fingerprint.len())].to_owned(),
        wall_ms: report.wall_ms,
        tests_total: report.total_collected + report.tests_cached,
        tests_selected: report.tests_selected,
        tests_cached: report.tests_cached,
        tests_tainted: report.tests_tainted,
        tests_passed: report.passed,
        tests_failed: total_failures,
        tests_skipped: report.skipped,
        tests_xfailed: report.xfailed,
        tests_xpassed: report.xpassed,
        tests_errors: report.errors,
        tests_flaky: report.flaky,
        worker_restarts: report.worker_restarts,
        fast_path_tests: report.fast_path_tests,
        crash_capsule,
        summary,
    };

    let bytes = receipt.to_bounded_json();
    (receipt, bytes)
}

/// Print human-readable test summary + actionable "Why was this run slow?" diagnostics.
pub fn print_human_summary(report: &RunReport, top_slow: usize, show_failures: usize) {
    println!(
        "\n=== pyrn ({}, role={}, tier={}, workers={} [limit={}]) ===",
        report.mode,
        report.role.as_str(),
        report.tier.as_str(),
        report.workers_requested,
        report.worker_limit_reason,
    );
    println!(
        "Outcomes: {} passed, {} cached, {} failed, {} skipped, {} xfailed, {} xpassed, {} errors, {} timed_out, {} crashed, {} flaky (executed={}, deselected={})",
        report.passed,
        report.tests_cached,
        report.failed,
        report.skipped,
        report.xfailed,
        report.xpassed,
        report.errors,
        report.timed_out,
        report.crashed,
        report.flaky,
        report.total_collected,
        report.deselected,
    );
    let queued = report
        .daemon_queue_ms
        .map(|ms| format!(" | daemon_queue={ms}ms"))
        .unwrap_or_default();
    println!(
        "Timing:   wall={:.2}s{queued} | discovery={}ms | tia={}ms | pool_ready={}ms | sum_collect={:.2}s | sum_db_setup={:.2}s (template_hits={}) | fast_path={}/{} ({:.1}%) | restarts={}",
        report.wall_ms as f64 / 1000.0,
        report.discovery_ms,
        report.tia_parse_ms + report.tia_graph_ms,
        report.pool_ready_ms,
        report.collect_total_ms / 1000.0,
        report.db_setup_total_ms / 1000.0,
        report.db_template_hits,
        report.fast_path_tests,
        report.total_collected,
        if report.total_collected > 0 {
            (report.fast_path_tests as f64 / report.total_collected as f64) * 100.0
        } else {
            0.0
        },
        report.worker_restarts,
    );
    if let Some(ref hybrid) = report.hybrid_lane {
        println!("Hybrid:   {}", hybrid.format_summary());
    }
    if let Some(ref cov) = report.coverage_file {
        println!("Coverage: merged sysmon data -> {cov}");
    }

    let failures: Vec<&TestRecord> = report
        .results
        .iter()
        .filter(|r| r.outcome.is_failure() || r.outcome == TestOutcome::Flaky)
        .collect();
    if !failures.is_empty() && show_failures > 0 {
        println!(
            "\n--- Failures / Faults / Flakes ({} total) ---",
            failures.len()
        );
        for rec in failures.iter().take(show_failures) {
            println!(
                "  [{:?}] {} ({:.1}ms, worker={}, attempts={})",
                rec.outcome, rec.nodeid, rec.total_ms, rec.worker_id, rec.attempts
            );
            if let Some(ref lr) = rec.longrepr {
                for line in lr.lines().take(6) {
                    println!("      {line}");
                }
            }
        }
    }
    if !report.collection_errors.is_empty() {
        println!(
            "\n--- Collection Errors ({}) ---",
            report.collection_errors.len()
        );
        for err in report.collection_errors.iter().take(5) {
            for line in err.lines().take(8) {
                println!("  {line}");
            }
        }
    }

    if top_slow > 0 && !report.results.is_empty() {
        print_slow_diagnostics(report, top_slow);
    }

    if !report.bottlenecks.is_empty() {
        println!(
            "\n--- Optimization Hints ({}) ---",
            report.bottlenecks.len()
        );
        for hint in &report.bottlenecks {
            let level = match hint.severity {
                BottleneckSeverity::Warn => "WARN",
                BottleneckSeverity::Info => "INFO",
            };
            println!("  [{level}] {}: {}", hint.code, hint.summary);
            println!("    cause: {}", hint.cause);
            println!("    hint:  {}", hint.suggestion);
        }
    }
}

fn print_slow_diagnostics(report: &RunReport, top_n: usize) {
    let total_setup_ms: f64 = report.results.iter().map(|r| r.setup_ms).sum();
    let total_call_ms: f64 = report.results.iter().map(|r| r.call_ms).sum();
    let total_teardown_ms: f64 = report.results.iter().map(|r| r.teardown_ms).sum();
    let total_cpu_ms = total_setup_ms + total_call_ms + total_teardown_ms;

    let active_workers: Vec<f64> = report
        .worker_stats
        .iter()
        .filter(|w| w.units_run > 0 || w.tests_run > 0)
        .map(|w| w.wall_active_ms)
        .collect();

    let (median_w, max_w, straggler_id) = if !active_workers.is_empty() {
        let mut sorted = active_workers.clone();
        sorted.sort_by(f64::total_cmp);
        let med = sorted[sorted.len() / 2];
        let max_stat = report
            .worker_stats
            .iter()
            .max_by(|a, b| a.wall_active_ms.total_cmp(&b.wall_active_ms));
        (
            med,
            max_stat.map_or(0.0, |s| s.wall_active_ms),
            max_stat.map_or("-", |s| s.worker_id.as_str()),
        )
    } else {
        (0.0, 0.0, "-")
    };

    let parallel_eff = if report.wall_ms > 0 && !active_workers.is_empty() {
        let sum_active: f64 = active_workers.iter().sum();
        (sum_active / (report.wall_ms as f64 * active_workers.len() as f64)) * 100.0
    } else {
        0.0
    };

    println!("\n--- Why Was This Run Slow? (Diagnostics) ---");
    println!(
        "  CPU test breakdown: setup={:.2}s ({:.1}%) | call={:.2}s ({:.1}%) | teardown={:.2}s ({:.1}%)",
        total_setup_ms / 1000.0,
        pct(total_setup_ms, total_cpu_ms),
        total_call_ms / 1000.0,
        pct(total_call_ms, total_cpu_ms),
        total_teardown_ms / 1000.0,
        pct(total_teardown_ms, total_cpu_ms),
    );
    println!(
        "  Worker balance:     active_workers={} | median_active={:.2}s | max_active={:.2}s ({}) | tail_skew={:.2}s | efficiency={:.1}%",
        active_workers.len(),
        median_w / 1000.0,
        max_w / 1000.0,
        straggler_id,
        (max_w - median_w).max(0.0) / 1000.0,
        parallel_eff,
    );

    let mut by_test: Vec<&TestRecord> = report
        .results
        .iter()
        .filter(|r| r.outcome != TestOutcome::Cached)
        .collect();
    by_test.sort_by(|a, b| b.total_ms.total_cmp(&a.total_ms));
    println!("  Top {} slowest tests:", top_n.min(by_test.len()));
    for rec in by_test.iter().take(top_n) {
        println!(
            "    {:7.1}ms (setup={:6.1} call={:6.1} td={:5.1}) [{}] {}",
            rec.total_ms,
            rec.setup_ms,
            rec.call_ms,
            rec.teardown_ms,
            if rec.fast_path { "fast" } else { "pytest" },
            rec.nodeid
        );
    }

    let mut per_file: BTreeMap<String, (f64, usize)> = BTreeMap::new();
    for r in report
        .results
        .iter()
        .filter(|r| r.outcome != TestOutcome::Cached)
    {
        let f = r.nodeid.split("::").next().unwrap_or(&r.nodeid).to_owned();
        let entry = per_file.entry(f).or_insert((0.0, 0));
        entry.0 += r.total_ms;
        entry.1 += 1;
    }
    let mut file_vec: Vec<(String, f64, usize)> = per_file
        .into_iter()
        .map(|(f, (ms, n))| (f, ms, n))
        .collect();
    file_vec.sort_by(|a, b| b.1.total_cmp(&a.1));
    println!(
        "  Top {} slowest files (sum of test CPU ms):",
        top_n.min(file_vec.len())
    );
    for (f, ms, n) in file_vec.iter().take(top_n) {
        println!("    {:7.1}ms ({:4} tests) {}", ms, n, f);
    }
}

/// Structured diagnostics returned by `pyrn doctor`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DoctorReport {
    pub project_root: String,
    pub python_exe: String,
    pub python_version: Option<String>,
    pub pytest_version: Option<String>,
    pub coverage_version: Option<String>,
    pub sys_monitoring_available: bool,
    pub role: SlotRole,
    pub worker_budget: ResourceBudget,
    pub worker_budget_explanation: String,
    pub testpaths: Vec<String>,
    pub python_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub norecursedirs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pytest_config_source: Option<String>,
    pub pure_autouse_guards: Vec<String>,
    pub cache_dir: String,
    pub timings_path: String,
    pub cas_db_path: String,
    pub sqlite_template_path: String,
    pub sqlite_template_exists: bool,
    pub daemon_running: bool,
    pub daemon_pid: Option<u32>,
    pub daemon_workers: Option<usize>,
}

/// Returned before collection or cache access when the chosen runtime is unsupported.
#[derive(Debug)]
pub struct UnsupportedRuntime(String);

impl std::fmt::Display for UnsupportedRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsupportedRuntime {}

fn supported(python: (u32, u32), pytest: (u32, u32)) -> bool {
    python >= (3, 12) && pytest >= (8, 4)
}

pub(crate) fn check_versions(
    python: Option<&str>,
    pytest: Option<&str>,
) -> Result<(), UnsupportedRuntime> {
    let py = python.and_then(crate::discovery::parse_major_minor_version_str);
    let pt = pytest.and_then(crate::discovery::parse_major_minor_version_str);
    if py.zip(pt).is_some_and(|(py, pt)| supported(py, pt)) {
        return Ok(());
    }
    let advice = if py.is_none_or(|version| version < (3, 12)) {
        "Activate a Python 3.12+ environment or select its interpreter with --python."
    } else {
        "Upgrade pytest in that environment with python -m pip install --upgrade \"pytest>=8.4\"."
    };
    Err(UnsupportedRuntime(format!(
        "PyRN requires Python >= 3.12 and pytest >= 8.4. Found Python {} and pytest {}. {advice}",
        python.unwrap_or("unavailable"),
        pytest.unwrap_or("unavailable"),
    )))
}

/// Avoid starting another Python process for ordinary project virtual environments.
/// Confirm ambiguous or outdated metadata with the selected interpreter itself.
pub async fn check_runtime(
    project_root: &Path,
    python_exe: &str,
) -> Result<(), UnsupportedRuntime> {
    if crate::env_fp::local_venv_versions(Path::new(python_exe))
        .is_some_and(|(py, pt)| supported(py, pt))
    {
        return Ok(());
    }
    let (python, pytest, _, _) = probe_python_env(project_root, python_exe).await;
    check_versions(python.as_deref(), pytest.as_deref())
}

/// Collect full environment, container resource budget, Python/pytest/sysmon, and daemon health diagnostics.
pub async fn collect_doctor_report(
    project_root: &Path,
    python_exe: &str,
    role: SlotRole,
    cache_dir: Option<&Path>,
) -> Result<DoctorReport> {
    let root = clean_canonical_path(
        std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let cfg = PyrnConfig::try_load_from_dir(&root)?;
    let (python_version, pytest_version, coverage_version, sys_monitoring_available) =
        probe_python_env(&root, python_exe).await;
    check_versions(python_version.as_deref(), pytest_version.as_deref())?;
    let budget = detect_worker_budget(Some(&root), None, None);
    let mig_hash = compute_migrations_hash(&root, python_exe);
    let cache = CacheLayout::prepare(cache_dir, role, &root, python_exe, &mig_hash)?;

    let (daemon_running, daemon_pid, daemon_workers) =
        match daemon_status(&root, python_exe, role, cache_dir).await {
            Ok(DaemonResponse::Status {
                pid, workers_total, ..
            }) => (true, Some(pid), Some(workers_total)),
            _ => (false, None, None),
        };

    Ok(DoctorReport {
        project_root: root.to_string_lossy().into_owned(),
        python_exe: python_exe.to_owned(),
        python_version,
        pytest_version,
        coverage_version,
        sys_monitoring_available,
        role,
        worker_budget_explanation: budget.explain(),
        worker_budget: budget,
        testpaths: cfg.testpaths,
        python_files: cfg.python_files,
        norecursedirs: cfg.norecursedirs,
        pytest_config_source: cfg.pytest_config_source,
        pure_autouse_guards: cfg.pure_autouse_guards,
        cache_dir: cache.runtime_dir.to_string_lossy().into_owned(),
        timings_path: cache.timings_path.to_string_lossy().into_owned(),
        cas_db_path: cache.cas_db_path.to_string_lossy().into_owned(),
        sqlite_template_path: cache.sqlite_template_path.to_string_lossy().into_owned(),
        sqlite_template_exists: qualified_sqlite_template_exists(&cache.sqlite_template_path),
        daemon_running,
        daemon_pid,
        daemon_workers,
    })
}

// The worker appends a runtime schema digest to this namespace path. Presence
// means a snapshot exists, not that the current Django configuration can use it.
fn qualified_sqlite_template_exists(base: &Path) -> bool {
    let Some(parent) = base.parent() else {
        return false;
    };
    let Some(stem) = base.file_stem().and_then(|name| name.to_str()) else {
        return false;
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return false;
    };
    let prefixes = [format!("{stem}_v3_create_"), format!("{stem}_v3_migrate_")];
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return false;
        };
        prefixes.iter().any(|prefix| {
            name.strip_prefix(prefix)
                .and_then(|suffix| suffix.strip_suffix(".sqlite3"))
                .is_some_and(|digest| {
                    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        }) && entry
            .metadata()
            .is_ok_and(|metadata| metadata.is_file() && metadata.len() > 0)
    })
}

async fn probe_python_env(
    project_root: &Path,
    python_exe: &str,
) -> (Option<String>, Option<String>, Option<String>, bool) {
    // Keep the probe script single-line with no raw newlines or double quotes so Windows `.cmd` /
    // `.bat` interpreter shims pass it through cleanly without tripping `cmd.exe` quoting rules.
    let script = "import json, sys; \
        out = {'py': '.'.join(map(str, sys.version_info[:3])), 'sysmon': hasattr(sys, 'monitoring'), 'pytest': None, 'cov': None}; \
        exec('try:\\n import pytest; out[\\'pytest\\'] = pytest.__version__\\nexcept Exception: pass\\ntry:\\n import coverage; out[\\'cov\\'] = coverage.__version__\\nexcept Exception: pass'); \
        print(json.dumps(out))";

    let resolved_exe = crate::env_fp::resolve_python_exe_for_project(
        python_exe,
        project_root,
        &crate::collect_normalized_env(),
    )
    .unwrap_or_else(|| std::path::PathBuf::from(python_exe));

    let Ok(output) = tokio::process::Command::new(&resolved_exe)
        .current_dir(project_root)
        .arg("-c")
        .arg(script)
        .output()
        .await
    else {
        return (None, None, None, false);
    };
    if !output.status.success() {
        return (None, None, None, false);
    }
    let Some(val) = output
        .stdout
        .split(|&byte| byte == b'\n')
        .rev()
        .filter_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
        .find(|val| val["py"].is_string())
    else {
        return (None, None, None, false);
    };
    (
        val.get("py").and_then(|v| v.as_str()).map(str::to_owned),
        val.get("pytest")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        val.get("cov").and_then(|v| v.as_str()).map(str::to_owned),
        val.get("sysmon").and_then(|v| v.as_bool()).unwrap_or(false),
    )
}

fn pct(part: f64, whole: f64) -> f64 {
    if whole <= 0.0 {
        0.0
    } else {
        (part / whole) * 100.0
    }
}

fn xml_escape_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\t' | '\n' | '\r' => out.push(ch),
            c if (c as u32) < 0x20 || c == '\u{7F}' || c == '\u{FFFE}' || c == '\u{FFFF}' => {
                out.push('\u{FFFD}');
            }
            c => out.push(c),
        }
    }
    out
}

fn xml_escape_attr(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(' '),
            c if (c as u32) < 0x20 || c == '\u{7F}' || c == '\u{FFFE}' || c == '\u{FFFF}' => {
                out.push('\u{FFFD}');
            }
            c => out.push(c),
        }
    }
    out
}

fn split_nodeid_classname_name(nodeid: &str) -> (String, String) {
    let Some((file_part, rest)) = nodeid.split_once("::") else {
        return ("pyrn".to_owned(), nodeid.to_owned());
    };
    let norm_file = file_part.replace('\\', "/");
    let mod_name = norm_file
        .strip_suffix(".py")
        .unwrap_or(&norm_file)
        .trim_start_matches("./")
        .replace('/', ".");

    let (before_bracket, bracket_suffix) = match rest.find('[') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let mut segs: Vec<&str> = before_bracket.split("::").collect();
    let fn_base = segs.pop().unwrap_or(before_bracket);
    let name = format!("{fn_base}{bracket_suffix}");
    let classname = if segs.is_empty() {
        mod_name
    } else if mod_name.is_empty() {
        segs.join(".")
    } else {
        format!("{mod_name}.{}", segs.join("."))
    };
    (classname, name)
}

fn junit_short_message(longrepr: Option<&str>, fallback: &str) -> String {
    let Some(raw) = longrepr else {
        return fallback.to_owned();
    };
    let tb_part = raw.split("\n--- Captured ").next().unwrap_or(raw);
    let best = tb_part
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| l.starts_with("E "))
        .map(|l| l.trim_start_matches('E').trim())
        .filter(|l| !l.is_empty())
        .or_else(|| tb_part.lines().rev().map(str::trim).find(|l| !l.is_empty()))
        .unwrap_or(fallback);
    if best.len() > 240 {
        best.chars().take(240).collect()
    } else {
        best.to_owned()
    }
}

/// Extract a clean skip reason from a raw Python 3-tuple `longrepr` repr such as
/// `('path/to/test.py', 7, 'Skipped: reason')` without leaking local absolute file paths.
fn parse_python_skip_tuple_reason(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('(') && trimmed.ends_with(')')) {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    // Find the first comma outside quotes (after path) and second comma (after line number).
    let bytes = inner.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;
    let mut commas = [0usize; 2];
    let mut found = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            in_quote = Some(b);
        } else if b == b',' {
            commas[found] = idx;
            found += 1;
            if found == 2 {
                break;
            }
        }
    }
    if found < 2 {
        return None;
    }
    let line_part = inner[commas[0] + 1..commas[1]].trim();
    if line_part.is_empty() || !line_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let msg_part = inner[commas[1] + 1..].trim();
    let quote = msg_part.as_bytes().first().copied()?;
    if (quote != b'\'' && quote != b'"')
        || msg_part.len() < 2
        || msg_part.as_bytes().last().copied() != Some(quote)
    {
        return None;
    }
    let quoted_body = &msg_part[1..msg_part.len() - 1];
    let mut unescaped = String::with_capacity(quoted_body.len());
    let mut chars = quoted_body.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => unescaped.push('\n'),
                Some('t') => unescaped.push('\t'),
                Some('r') => unescaped.push('\r'),
                Some(other) => unescaped.push(other),
                None => unescaped.push('\\'),
            }
        } else {
            unescaped.push(ch);
        }
    }
    let cleaned = unescaped
        .trim()
        .strip_prefix("Skipped:")
        .or_else(|| unescaped.trim().strip_prefix("XFAIL"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| unescaped.trim());
    Some(cleaned.to_owned())
}

fn junit_skip_or_xfail_message_and_body(
    outcome: TestOutcome,
    longrepr: Option<&str>,
    fallback: &str,
) -> (String, Option<String>) {
    let Some(raw) = longrepr.map(str::trim).filter(|s| !s.is_empty()) else {
        return (fallback.to_owned(), None);
    };
    if let Some(reason) = parse_python_skip_tuple_reason(raw) {
        let msg = if reason.len() > 240 {
            reason.chars().take(240).collect()
        } else {
            reason.clone()
        };
        return (msg, Some(reason));
    }
    if outcome == TestOutcome::Xfailed {
        // Prefer an explicit xfail reason line (`XFAIL: <reason>` / `xfail: <reason>` /
        // `reason: <reason>`) when provided by the worker; fall back to `junit_short_message`.
        for line in raw.lines() {
            let trimmed = line.trim();
            for prefix in [
                "XFAIL reason:",
                "xfail reason:",
                "XFAIL:",
                "XFAIL ",
                "xfail:",
                "wasxfail:",
                "reason:",
            ] {
                if let Some(rest) = trimmed.strip_prefix(prefix) {
                    let clean = rest.trim();
                    if !clean.is_empty() {
                        let msg = if clean.len() > 240 {
                            clean.chars().take(240).collect()
                        } else {
                            clean.to_owned()
                        };
                        return (msg, Some(raw.to_owned()));
                    }
                }
            }
        }
    }
    if outcome == TestOutcome::Skipped
        && let Some(clean) = raw.strip_prefix("Skipped:").map(str::trim)
        && !clean.is_empty()
    {
        let msg = if clean.len() > 240 {
            clean.chars().take(240).collect()
        } else {
            clean.to_owned()
        };
        return (msg, Some(clean.to_owned()));
    }
    (
        junit_short_message(Some(raw), fallback),
        Some(raw.to_owned()),
    )
}

/// Format a [`RunReport`] as a standard XML 1.0 JUnit report (`<testsuites>` / `<testsuite>`).
///
/// Includes passed, failed, errored, timed-out, crashed, skipped, xfailed, xpassed, flaky,
/// cached results, and collection errors with full XML escaping and control-character sanitization.
#[must_use]
pub fn format_junit_xml(report: &RunReport, suite_name: &str) -> String {
    use std::fmt::Write as _;

    let effective_suite = if suite_name.trim().is_empty() {
        "pyrn"
    } else {
        suite_name.trim()
    };

    let mut results: Vec<&TestRecord> = report.results.iter().collect();
    results.sort_by(|a, b| a.nodeid.cmp(&b.nodeid));

    // An explicit item under a skipped module produces a usage diagnostic
    // (exit 4), but pytest's JUnit inventory only contains the skipped module.
    let collection_errors = report.collection_errors.iter().filter(|error| {
        !(report.exit_code == 4
            && error
                .strip_prefix("ERROR: not found: ")
                .and_then(|selector| selector.split_once("::"))
                .is_some_and(|(file, _)| report.collection_skips.contains_key(file)))
    });
    let mut errors = collection_errors.clone().count();
    let total_tests = results.len() + errors + report.collection_skips.len();
    let mut failures = 0usize;
    let mut skipped = report.collection_skips.len();

    for r in &results {
        match r.outcome {
            TestOutcome::Failed => failures += 1,
            TestOutcome::Error | TestOutcome::TimedOut | TestOutcome::Crashed => errors += 1,
            TestOutcome::Skipped | TestOutcome::Xfailed => skipped += 1,
            TestOutcome::Passed
            | TestOutcome::Xpassed
            | TestOutcome::Flaky
            | TestOutcome::Cached => {}
        }
    }

    let wall_secs = format!("{:.3}", report.wall_ms as f64 / 1000.0);
    let suite_attr = xml_escape_attr(effective_suite);

    let mut xml = String::with_capacity(256 + results.len() * 192);
    xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    let _ = writeln!(
        xml,
        "<testsuites name=\"{suite_attr}\" tests=\"{total_tests}\" failures=\"{failures}\" errors=\"{errors}\" skipped=\"{skipped}\" time=\"{wall_secs}\">"
    );
    let _ = writeln!(
        xml,
        "  <testsuite name=\"{suite_attr}\" tests=\"{total_tests}\" failures=\"{failures}\" errors=\"{errors}\" skipped=\"{skipped}\" time=\"{wall_secs}\">"
    );

    for rec in results {
        let (classname, name) = split_nodeid_classname_name(&rec.nodeid);
        let cls_attr = xml_escape_attr(&classname);
        let name_attr = xml_escape_attr(&name);
        let dur = format!("{:.6}", rec.total_ms / 1000.0);

        match rec.outcome {
            TestOutcome::Passed => {
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"{cls_attr}\" name=\"{name_attr}\" time=\"{dur}\" />"
                );
            }
            TestOutcome::Cached => {
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"{cls_attr}\" name=\"{name_attr}\" time=\"{dur}\">"
                );
                xml.push_str("      <properties>\n");
                xml.push_str("        <property name=\"pyrn.outcome\" value=\"cached\" />\n");
                xml.push_str("      </properties>\n");
                xml.push_str("    </testcase>\n");
            }
            TestOutcome::Flaky => {
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"{cls_attr}\" name=\"{name_attr}\" time=\"{dur}\">"
                );
                xml.push_str("      <properties>\n");
                xml.push_str("        <property name=\"pyrn.outcome\" value=\"flaky\" />\n");
                let _ = writeln!(
                    xml,
                    "        <property name=\"pyrn.attempts\" value=\"{}\" />",
                    rec.attempts
                );
                xml.push_str("      </properties>\n");
                xml.push_str("    </testcase>\n");
            }
            TestOutcome::Xpassed => {
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"{cls_attr}\" name=\"{name_attr}\" time=\"{dur}\">"
                );
                xml.push_str("      <properties>\n");
                xml.push_str("        <property name=\"pyrn.outcome\" value=\"xpassed\" />\n");
                xml.push_str("      </properties>\n");
                xml.push_str("    </testcase>\n");
            }
            TestOutcome::Skipped | TestOutcome::Xfailed => {
                let kind = if rec.outcome == TestOutcome::Xfailed {
                    "pytest.xfail"
                } else {
                    "pytest.skip"
                };
                let (raw_msg, body_opt) = junit_skip_or_xfail_message_and_body(
                    rec.outcome,
                    rec.longrepr.as_deref(),
                    kind,
                );
                let msg = xml_escape_attr(&raw_msg);
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"{cls_attr}\" name=\"{name_attr}\" time=\"{dur}\">"
                );
                if let Some(ref detail) = body_opt
                    && !detail.is_empty()
                {
                    let body = xml_escape_text(detail);
                    let _ = writeln!(
                        xml,
                        "      <skipped type=\"{kind}\" message=\"{msg}\">{body}</skipped>"
                    );
                } else {
                    let _ = writeln!(xml, "      <skipped type=\"{kind}\" message=\"{msg}\" />");
                }
                xml.push_str("    </testcase>\n");
            }
            TestOutcome::Failed => {
                let msg =
                    xml_escape_attr(&junit_short_message(rec.longrepr.as_deref(), "test failed"));
                let body = xml_escape_text(rec.longrepr.as_deref().unwrap_or("test failed"));
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"{cls_attr}\" name=\"{name_attr}\" time=\"{dur}\">"
                );
                let _ = writeln!(xml, "      <failure message=\"{msg}\">{body}</failure>");
                xml.push_str("    </testcase>\n");
            }
            TestOutcome::Error | TestOutcome::TimedOut | TestOutcome::Crashed => {
                let kind = match rec.outcome {
                    TestOutcome::TimedOut => "timeout",
                    TestOutcome::Crashed => "crash",
                    _ => "error",
                };
                let msg = xml_escape_attr(&junit_short_message(rec.longrepr.as_deref(), kind));
                let body = xml_escape_text(rec.longrepr.as_deref().unwrap_or(kind));
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"{cls_attr}\" name=\"{name_attr}\" time=\"{dur}\">"
                );
                let _ = writeln!(
                    xml,
                    "      <error type=\"{kind}\" message=\"{msg}\">{body}</error>"
                );
                xml.push_str("    </testcase>\n");
            }
        }
    }

    for (nodeid, reason) in &report.collection_skips {
        let (class, name) = if nodeid.contains("::") {
            split_nodeid_classname_name(nodeid)
        } else {
            (
                String::new(),
                nodeid
                    .strip_suffix(".py")
                    .unwrap_or(nodeid)
                    .replace('/', "."),
            )
        };
        let _ = writeln!(
            xml,
            "    <testcase classname=\"{}\" name=\"{}\" time=\"0.000000\">",
            xml_escape_attr(&class),
            xml_escape_attr(&name),
        );
        let _ = writeln!(
            xml,
            "      <skipped message=\"collection skipped\">{}</skipped>",
            xml_escape_text(reason),
        );
        xml.push_str("    </testcase>\n");
    }

    for (idx, err) in collection_errors.enumerate() {
        let msg = xml_escape_attr(&junit_short_message(Some(err), "collection error"));
        let body = xml_escape_text(err);
        let _ = writeln!(
            xml,
            "    <testcase classname=\"pyrn.collection\" name=\"collection_error_{}\" time=\"0.000000\">",
            idx + 1
        );
        let _ = writeln!(
            xml,
            "      <error type=\"collection\" message=\"{msg}\">{body}</error>"
        );
        xml.push_str("    </testcase>\n");
    }

    xml.push_str("  </testsuite>\n");
    xml.push_str("</testsuites>\n");
    xml
}

/// Write a standard JUnit XML report to `path`, creating parent directories automatically.
pub fn write_junit_xml(path: &Path, report: &RunReport, suite_name: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let xml = format_junit_xml(report, suite_name);
    std::fs::write(path, xml.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        ConfidenceTier, DEFAULT_METRICS_PREFIX, ExecVerdict, MAX_CRASH_CAPSULE_BYTES,
        MAX_RECEIPT_BYTES, ResourceLane,
    };
    use crate::supervisor::empty_report;

    #[test]
    fn runtime_floor_reports_the_dependency_that_needs_upgrading() {
        for pytest in ["8.4.0", "9.2.0", "9.3.0"] {
            check_versions(Some("3.12.0"), Some(pytest)).unwrap();
        }
        let old_python = check_versions(Some("3.11.9"), Some("9.2.0")).unwrap_err();
        assert!(old_python.to_string().contains("--python"));
        assert!(!old_python.to_string().contains("pip install"));
        for pytest in [Some("8.3.5"), Some("unknown"), None] {
            let old_pytest = check_versions(Some("3.12.0"), pytest).unwrap_err();
            assert!(old_pytest.to_string().contains("pip install"));
        }
    }

    #[test]
    fn doctor_reports_only_nonempty_qualified_sqlite_snapshots() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("sqlite_template_v3_schema.sqlite3");
        std::fs::write(&base, b"unqualified legacy snapshot").unwrap();
        assert!(!qualified_sqlite_template_exists(&base));
        let qualified = root.path().join(format!(
            "sqlite_template_v3_schema_v3_create_{}.sqlite3",
            "a".repeat(64)
        ));
        std::fs::write(&qualified, b"").unwrap();
        assert!(!qualified_sqlite_template_exists(&base));
        std::fs::write(&qualified, b"snapshot exists").unwrap();
        assert!(qualified_sqlite_template_exists(&base));
        assert!(!qualified_sqlite_template_exists(
            &root.path().join("sqlite_template_v3_other.sqlite3")
        ));
    }

    #[test]
    fn compact_receipt_and_run_metrics_respect_bounds_and_prefix() {
        let mut rep = empty_report(
            "cold",
            SlotRole::Verify,
            ConfidenceTier::StrictImpacted,
            16,
            "physical_cpus",
            1234,
            12,
        );
        rep.failed = 1;
        rep.total_collected = 100;
        rep.tests_selected = 100;
        rep.passed = 99;
        rep.verdict = ExecVerdict::Failed;
        rep.exit_code = 1;
        rep.results.push(TestRecord {
            nodeid: "tests/unit/test_long.py::test_something_that_failed".to_owned(),
            outcome: TestOutcome::Failed,
            setup_ms: 1.0,
            call_ms: 2.0,
            teardown_ms: 0.5,
            total_ms: 3.5,
            worker_id: "w0-hermetic".to_owned(),
            lane: ResourceLane::Hermetic,
            fast_path: true,
            attempts: 1,
            longrepr: Some("E   AssertionError: ".to_owned() + &"x".repeat(4000)),
        });

        let (receipt, bytes) = build_compact_receipt(&rep, &"a".repeat(64));
        assert!(bytes.len() <= MAX_RECEIPT_BYTES);
        assert_eq!(receipt.verdict, ExecVerdict::Failed);
        let cap = receipt.crash_capsule.expect("crash capsule");
        assert!(cap.summary.len() <= MAX_CRASH_CAPSULE_BYTES);

        let default_line = format_metrics_kv(&rep, DEFAULT_METRICS_PREFIX);
        assert!(default_line.starts_with("PYRN_METRIC "));
        assert!(default_line.contains("workers_selected=16"));

        let custom_line = format_metrics_kv(&rep, "CUSTOM_METRIC");
        assert!(custom_line.starts_with("CUSTOM_METRIC "));
        assert!(custom_line.contains("workers_selected=16"));
    }

    #[test]
    fn compact_receipt_omits_no_tests_collected_on_passing_zero_impact_run() {
        let mut passing_zero = empty_report(
            "cold",
            SlotRole::Verify,
            ConfidenceTier::StrictImpacted,
            1,
            "zero_impact",
            12,
            0,
        );
        passing_zero.verdict = ExecVerdict::Pass;
        passing_zero.exit_code = 0;
        let (pass_receipt, _) = build_compact_receipt(&passing_zero, &"a".repeat(64));
        assert!(
            pass_receipt.summary.starts_with("pass "),
            "got: {}",
            pass_receipt.summary
        );
        assert!(
            !pass_receipt.summary.contains("no_tests_collected=true"),
            "passing zero-impact receipt should not append no_tests_collected=true: {}",
            pass_receipt.summary
        );

        let mut failed_empty = passing_zero;
        failed_empty.verdict = ExecVerdict::Failed;
        failed_empty.exit_code = 5;
        let (fail_receipt, _) = build_compact_receipt(&failed_empty, &"a".repeat(64));
        assert!(
            fail_receipt.summary.contains("no_tests_collected=true"),
            "failing empty-selection receipt must retain no_tests_collected=true: {}",
            fail_receipt.summary
        );
    }

    #[test]
    fn format_junit_xml_handles_all_outcomes_and_escapes_special_chars() {
        let mut rep = empty_report(
            "cold+cas",
            SlotRole::Verify,
            ConfidenceTier::StrictImpacted,
            2,
            "test",
            1500,
            10,
        );
        let mk = |nodeid: &str, outcome: TestOutcome, longrepr: Option<&str>, attempts: u32| {
            TestRecord {
                nodeid: nodeid.to_owned(),
                outcome,
                setup_ms: 0.5,
                call_ms: 2.0,
                teardown_ms: 0.5,
                total_ms: 3.0,
                worker_id: "w0".to_owned(),
                lane: ResourceLane::Hermetic,
                fast_path: false,
                attempts,
                longrepr: longrepr.map(str::to_owned),
            }
        };
        rep.results = vec![
            mk(
                "tests/unit/test_a.py::test_pass",
                TestOutcome::Passed,
                None,
                1,
            ),
            mk(
                "tests/unit/test_a.py::TestCls::test_fail[a<b&\"c\"]",
                TestOutcome::Failed,
                Some("E   assert 'x<y' == \"a&b\"\x00\x1b[31m"),
                1,
            ),
            mk(
                "tests/unit/test_a.py::test_err",
                TestOutcome::Error,
                Some("fixture setup failed"),
                1,
            ),
            mk(
                "tests/unit/test_a.py::test_timeout",
                TestOutcome::TimedOut,
                Some("exceeded 10s"),
                1,
            ),
            mk(
                "tests/unit/test_a.py::test_crash",
                TestOutcome::Crashed,
                Some("SIGSEGV"),
                1,
            ),
            mk(
                "tests/unit/test_a.py::test_skip",
                TestOutcome::Skipped,
                Some("not supported"),
                1,
            ),
            mk(
                "tests/unit/test_a.py::test_xfail",
                TestOutcome::Xfailed,
                Some("known bug"),
                1,
            ),
            mk(
                "tests/unit/test_a.py::test_xpass",
                TestOutcome::Xpassed,
                None,
                1,
            ),
            mk(
                "tests/unit/test_a.py::test_flaky",
                TestOutcome::Flaky,
                None,
                2,
            ),
            mk(
                "tests/unit/test_a.py::test_cached",
                TestOutcome::Cached,
                Some("CAS hit"),
                0,
            ),
        ];
        rep.collection_errors
            .push("tests/test_bad.py: SyntaxError <bad>".to_owned());

        let xml = format_junit_xml(&rep, "ci & <suite>");
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>"));
        assert!(xml.contains("name=\"ci &amp; &lt;suite&gt;\""));
        assert!(xml.contains("tests=\"11\" failures=\"1\" errors=\"4\" skipped=\"2\""));
        assert!(xml.contains("classname=\"tests.unit.test_a.TestCls\""));
        assert!(xml.contains("name=\"test_fail[a&lt;b&amp;&quot;c&quot;]\""));
        assert!(xml.contains("<failure message="));
        assert!(xml.contains("<error type=\"timeout\""));
        assert!(xml.contains("<error type=\"crash\""));
        assert!(xml.contains("<error type=\"collection\""));
        assert!(xml.contains("<skipped type=\"pytest.skip\""));
        assert!(xml.contains("<skipped type=\"pytest.xfail\""));
        assert!(xml.contains("name=\"pyrn.outcome\" value=\"flaky\""));
        assert!(xml.contains("name=\"pyrn.attempts\" value=\"2\""));
        assert!(xml.contains("name=\"pyrn.outcome\" value=\"cached\""));
        assert!(!xml.contains('\x00'));
        assert!(!xml.contains('\x1b'));
    }

    #[test]
    fn junit_strips_python_skip_tuple_and_receipt_tracks_xfail_xpass_errors() {
        let mut rep = empty_report(
            "cold",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "test",
            10,
            1,
        );
        rep.total_collected = 11;
        rep.passed = 1;
        rep.skipped = 1;
        rep.xfailed = 2;
        rep.xpassed = 3;
        rep.errors = 4;
        rep.results = vec![
            TestRecord {
                nodeid: "tests/test_a.py::test_skip".to_owned(),
                outcome: TestOutcome::Skipped,
                setup_ms: 0.1,
                call_ms: 0.0,
                teardown_ms: 0.0,
                total_ms: 0.1,
                worker_id: "w0".to_owned(),
                lane: ResourceLane::Hermetic,
                fast_path: false,
                attempts: 1,
                longrepr: Some("('/workspace/repo/tests/test_a.py', 12, 'Skipped: skip reason')".to_owned()),
            },
            TestRecord {
                nodeid: "tests/test_a.py::test_xf".to_owned(),
                outcome: TestOutcome::Xfailed,
                setup_ms: 0.1,
                call_ms: 0.1,
                teardown_ms: 0.0,
                total_ms: 0.2,
                worker_id: "w0".to_owned(),
                lane: ResourceLane::Hermetic,
                fast_path: false,
                attempts: 1,
                longrepr: Some(
                    "def test_xf():\n>       assert False\nE       assert False\nxfail reason: known issue".to_owned(),
                ),
            },
        ];

        let xml = format_junit_xml(&rep, "suite");
        assert!(xml.contains("message=\"skip reason\""), "xml:\n{xml}");
        assert!(
            !xml.contains("/workspace/repo"),
            "raw tuple path leaked:\n{xml}"
        );
        assert!(xml.contains("message=\"known issue\""), "xml:\n{xml}");

        let (receipt, bytes) = build_compact_receipt(&rep, "envfp123");
        assert_eq!(receipt.tests_xfailed, 2);
        assert_eq!(receipt.tests_xpassed, 3);
        assert_eq!(receipt.tests_errors, 4);
        assert!(
            receipt.summary.contains("xfailed=2"),
            "summary: {}",
            receipt.summary
        );
        assert!(
            receipt.summary.contains("xpassed=3"),
            "summary: {}",
            receipt.summary
        );
        assert!(
            receipt.summary.contains("errors=4"),
            "summary: {}",
            receipt.summary
        );
        assert!(bytes.len() <= crate::MAX_RECEIPT_BYTES);
    }
}
