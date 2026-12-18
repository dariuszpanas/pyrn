#![forbid(unsafe_code)]

//! `pyrn-runner` — Isolated warm-pool Rust execution engine, container-aware worker resource
//! budgeter, and unified TIA + CAS-cached pytest pipeline.
//!
//! Public entry points for `pyrn-cli` and programmatic callers:
//! - [`execute_unified_run`]: Unified pipeline supporting full execution, `--tia` symbol-level
//!   impact selection, `--cache` SQLite WAL CAS hits/seeding, `--daemon` persistent warm pool,
//!   `--trace` PEP 669 + PEP 578 + `os.environ` dynamic tracing, and `--cov-sysmon` coverage.
//! - [`execute_cold_run`] / [`execute_via_daemon`]: Direct cold or warm-daemon execution.
//! - [`serve_daemon`] / [`daemon_status`] / [`daemon_stop`]: Persistent warm worker daemon control.
//! - [`detect_worker_budget`] / [`physical_default_workers`]: Container-aware physical-core sizing.
//! - [`collect_doctor_report`]: Environment, cgroup budget, Python/sysmon, and daemon health checks.
//! - [`build_compact_receipt`] / [`format_metrics_kv`] / [`emit_metrics_kv`]: structured receipts and KV metrics.

pub mod daemon;
pub mod diagnostics;
mod directory_inventory;
pub mod discovery;
pub mod env_fp;
pub mod facade;
#[cfg(test)]
mod fallback_tests;
mod fixture_lifecycle;
pub mod hybrid;
pub mod isolation;
mod item_checks;
mod plugin_cache;
pub mod progress;
pub mod protocol;
pub mod pytest_backend;
pub mod qualify;
pub mod resources;
pub mod scheduler;
pub mod supervisor;
pub mod terminal;
#[cfg(test)]
mod trace_refresh_tests;
mod warnings;
#[cfg(windows)]
mod windows_stat;
mod worker_groups;

pub use daemon::{
    DaemonServeConfig, DaemonStateFile, daemon_status, daemon_stop, execute_via_daemon,
    execute_via_daemon_with_exclusions, send_daemon_request, serve_daemon,
};
pub use diagnostics::{
    DoctorReport, MAX_BOTTLENECK_HINTS, RunBottleneckContext, analyze_plan_bottlenecks,
    analyze_run_bottlenecks, build_compact_receipt, build_run_metrics, collect_doctor_report,
    collect_top_taint_reasons, emit_metrics_kv, emit_ndjson_from_report, emit_ndjson_run_finished,
    find_straggler_slowest_file, format_junit_xml, format_metrics_kv, print_human_summary,
    write_junit_xml,
};
pub use discovery::{
    DiscoveredFile, FileContentSig, RepoFingerprint, ResolvedTargets,
    collect_configured_report_output_paths, compute_migrations_hash, diff_changed_test_files,
    discover_test_files, discover_test_files_with_targets, intersect_nodeid_selectors,
    merge_explicit_allowlists, nodeid_matches_selector, normalize_ignore_entries, resolve_targets,
    scan_repo_fingerprint, scan_repo_fingerprint_excluding, to_rel_posix,
};
pub use env_fp::{
    InterpreterEnvFingerprint, compute_interpreter_env_fingerprint, resolve_python_exe_for_project,
    verified_empty_pytest_plugins,
};
pub use facade::{
    EventSink, ExecutionEvent, ExecutionFailure, ExecutionLaneSummary, ExecutionRequest,
    ExecutionSummary, execute, execute_blocking, execute_with_events, execute_with_events_blocking,
    qualify_blocking,
};
pub use hybrid::{
    HYBRID_SKIP_BACKEND_PYTEST, HybridPartition, collect_effective_pytest_files,
    matches_pytest_file_pattern, merge_hybrid_reports, normalize_posix_rel_path,
    partition_test_files,
};
pub use isolation::{
    CacheLayout, CoverageReportKind, CoverageReportOutcome, EMBEDDED_TRACE_PLUGIN_PY,
    EMBEDDED_WORKER_PY, WorkerSandbox, clean_canonical_path, default_cache_root,
    generate_auth_token, generate_coverage_reports, has_non_empty_cov_filters,
    merge_coverage_shards, merge_coverage_shards_with_config, merge_coverage_shards_with_options,
    parse_cov_report_spec, prepare_short_sandbox_root, resolve_cov_config, short_sandbox_root,
    validate_cov_fail_under, validate_cov_filters, validate_cov_report_specs,
};
pub use progress::{
    ActiveStraggler, DaemonProgressGuard, LiveProgress, LogProgress, ProgressDecisionInputs,
    ProgressSnapshot, detect_live_progress_enabled, detect_log_progress_enabled, format_phase_line,
    format_progress_line, should_enable_live_progress,
};
pub use protocol::{
    BottleneckHint, BottleneckSeverity, CompactReceipt, ConfidenceTier, CoverageFilterOptions,
    CrashCapsule, DEFAULT_METRICS_PREFIX, DaemonMarkerSelection, DaemonOutputStream, DaemonRequest,
    DaemonResponse, DaemonRunOverrides, DaemonStartupContract, DaemonStreamEvent, DynamicTestTrace,
    DynamicTraceFile, EmptyCollectedFile, ExecVerdict, HybridLaneSummary, IgnoreFilterOptions,
    LastFailedNoFailures, MAX_CRASH_CAPSULE_BYTES, MAX_RECEIPT_BYTES, ResourceLane, RunMetrics,
    RunReport, ScheduleDiagnostics, SlotRole, StreamEvent, TestOutcome, TestRecord, WarningRecord,
    WorkerCommand, WorkerEvent, WorkerStats,
};
pub use pyrn_core::BackendMode;
pub use pytest_backend::{
    AUTO_TINY_MAX_TEST_FILES, BackendSelectionInputs, NativePytestPassthroughConfig,
    NativePytestReason, SelectedBackend, count_candidate_test_files_up_to,
    execute_native_pytest_passthrough, execute_native_pytest_run,
    has_interactive_or_inspection_flag, select_execution_backend,
};
pub use qualify::{
    QualifyDivergence, QualifyDivergenceKind, QualifyFileCandidate, QualifyLegSummary,
    QualifyReport, QualifyTiming, compare_qualify_reports, normalize_nodeid, run_qualify,
};
pub use resources::{
    DEFAULT_WORKER_MEM_MB, EffectiveWorkerBudget, HostConstraints, ResourceBudget,
    RunnerResourceConfig, detect_host_constraints, detect_worker_budget,
    load_runner_resource_config, parse_cgroup_memory_max, parse_cgroup_v1_quota,
    parse_cgroup_v2_cpu_max, parse_cpuset_list, parse_proc_self_cgroup_v2_rel,
    physical_default_workers, resolve_worker_budget,
};
pub use scheduler::{
    AffinityWorkQueue, LastFailedStore, TimingHistory, WorkUnit, plan_worker_split,
};
pub use supervisor::{
    ENV_REMOVE_SENTINEL, LiveWorker, RunConfig, WorkerSpawnSpec, compute_verdict, emit_stream,
    empty_report, execute_cold_run, execute_cold_run_with_exclusions, execute_on_pool,
    find_conftest_seed_dir, spawn_worker, spawn_worker_pool,
};

use anyhow::{Context, Result, bail};
use pyrn_core::cache::{CachedEmptyCollectionEntry, CachedTestEntry, CasTestCache};
use pyrn_core::config::PyrnConfig;
use pyrn_core::dynamic::{DynamicTraceIndex, base_nodeid};
use pyrn_core::git_replay::{
    GitBaseConfigSnapshot, git_changed_specs_with_deletion_base,
    git_paths_indicated_django_at_base, load_git_base_config_snapshot,
};
use pyrn_core::graph::{
    ChangedFileSpec, DependencyGraph, EdgeKind, GraphConfig, ImpactResult,
    is_django_synthetic_path_for_tree,
};
use pyrn_core::key::{FileCollectionKeyRecord, TestCacheKeyRecord};
use pyrn_core::tree::{InMemoryTree, TreeSource, normalize_rel_path};
use rayon::prelude::{IntoParallelIterator, ParallelIterator};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

/// High-level options for [`execute_unified_run`] combining execution, TIA, CAS cache, and daemon.
#[derive(Clone, Debug, Default)]
pub struct UnifiedRunOptions {
    pub run: RunConfig,
    /// Explicit execution backend override (`None` inherits `[runner].backend` from `.pyrn.toml`,
    /// defaulting to `BackendMode::Auto`).
    pub backend: Option<BackendMode>,
    /// Route execution misses through an already-running warm persistent daemon.
    pub daemon: bool,
    /// Enable symbol-level Test Impact Analysis via `pyrn-core`.
    pub tia: bool,
    /// Enable SQLite WAL content-addressed test result caching via `pyrn-core::CasTestCache`.
    pub cache: bool,
    /// Explicitly allow combining `--cache` with coverage capture even though cached tests skip
    /// Python execution and emit partial coverage.
    pub allow_partial_cov: bool,
    /// Git base ref for TIA symbol diffing (e.g. `"HEAD"`, `"main"`, `"origin/main"`).
    pub base_ref: Option<String>,
    /// Explicit changed file paths for TIA (takes precedence over `base_ref` when non-empty).
    pub changed_files: Vec<String>,
    /// Optional pre-existing dynamic trace JSON path to refine TIA edges & cache keys.
    pub trace_in: Option<PathBuf>,
    /// Optional output path to write collected `DynamicTraceFile` JSON.
    pub trace_out: Option<PathBuf>,
    /// Omit environment names from explicit trace exports. Internal cache snapshots
    /// retain the names needed to invalidate results when environment values change.
    pub redact_trace_env: bool,
    /// Optional commit SHA metadata recorded when seeding CAS cache entries.
    pub commit_sha: Option<String>,
    /// Extra repository-relative paths or globs excluded from TIA impact triggering
    /// (merged with `.pyrn.toml` `tia_exclude`).
    pub tia_exclude: Vec<String>,
    /// Extra module paths, dotted module names, or globs exempted from speculative
    /// `dynamic_import_suspect` fan-out (merged with `.pyrn.toml` `exempt_dynamic_imports`).
    pub exempt_dynamic_imports: Vec<String>,
    /// Extra test file paths or glob patterns quarantined to execute via native `pytest` while
    /// remaining files run in PyRN workers (merged with `.pyrn.toml` `[runner].pytest_files`).
    pub pytest_files: Vec<String>,
    /// Ignore `.pyrn.toml` / CLI `pytest_files` quarantine patterns and execute purely on the
    /// requested backend (used by `pyrn qualify` so both legs test pure `pytest` vs pure `pyrn`).
    pub disable_hybrid_lane: bool,
}

/// Complete outcome of [`execute_unified_run`], ready for CLI output, receipts, and KV metrics.
#[derive(Clone, Debug)]
pub struct UnifiedRunOutcome {
    pub report: RunReport,
    pub impact: Option<ImpactResult>,
    pub env_fingerprint: String,
    pub cache_seeded: usize,
    pub resource_budget: ResourceBudget,
    /// True when `--cache` was enabled but CAS reads were bypassed fail-closed (e.g. TIA
    /// `FullVerified` fallback or un-fingerprintable runtime environment).
    pub cas_reads_bypassed: bool,
    /// True when `--tia` legitimately yielded zero tests to execute (either 0 impacted files
    /// overall, or a TIA-narrowed subset whose intersection with an active item filter or
    /// pytest deselection was empty).
    pub tia_zero_impact: bool,
    /// Concrete execution backend selected for this run (`BackendMode::Pyrn` or `BackendMode::Pytest`).
    pub backend: BackendMode,
}

impl UnifiedRunOutcome {
    /// True when `--tia` legitimately yielded zero tests to execute (0 impacted files overall,
    /// or a TIA-narrowed subset filtered empty by an active item filter or pytest deselection).
    #[must_use]
    pub fn is_tia_zero_impact(&self) -> bool {
        self.tia_zero_impact || is_tia_zero_impact_run(&self.report, self.impact.as_ref(), false)
    }

    /// True when the run cleanly collected zero items unexpectedly (neither `--lf --lfnf none`
    /// nor a legitimate zero-impact TIA run).
    #[must_use]
    pub fn is_unexpected_empty_selection(&self) -> bool {
        !self.is_tia_zero_impact() && unexpected_empty_selection(&self.report, self.impact.as_ref())
    }
}

/// Remove a SQLite CAS database, its `-wal`/`-shm` sidecars, and any sibling `dynamic_traces_*.json`
/// shared trace snapshots so a clean cache state can be created.
pub fn remove_cas_db_files(path: &Path) -> Result<bool> {
    let mut removed_any = false;
    let base = path.as_os_str().to_os_string();
    let mut wal = base.clone();
    wal.push("-wal");
    let mut shm = base;
    shm.push("-shm");
    for cand in [path.to_path_buf(), PathBuf::from(wal), PathBuf::from(shm)] {
        match fs::remove_file(&cand) {
            Ok(()) => removed_any = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("remove CAS cache file '{}'", cand.display()));
            }
        }
    }
    if let Some(parent) = path.parent()
        && let Ok(entries) = fs::read_dir(parent)
    {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let s = fname.to_string_lossy();
            if s.starts_with("dynamic_traces_") && s.ends_with(".json") {
                match fs::remove_file(entry.path()) {
                    Ok(()) => removed_any = true,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("remove shared trace file '{}'", entry.path().display())
                        });
                    }
                }
            }
        }
    }
    Ok(removed_any)
}

fn is_sqlite_corruption_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    msg.contains("not a database")
        || msg.contains("database disk image is malformed")
        || msg.contains("file is encrypted")
        || msg.contains("sqlite_corrupt")
        || msg.contains("sqlite_notadb")
        || msg.contains("malformed")
}

/// Open `CasTestCache`, automatically recovering by removing and recreating the SQLite database
/// if it is corrupt or truncated (`R2-32`).
pub fn open_cas_cache_recovering(path: &Path) -> Result<CasTestCache> {
    match CasTestCache::open(path) {
        Ok(cas) => Ok(cas),
        Err(err) if is_sqlite_corruption_error(&err) => {
            eprintln!(
                "pyrn warning: CAS cache '{}' is corrupt ({err:#}); recreating a clean cache database.",
                path.display()
            );
            let _ = remove_cas_db_files(path);
            CasTestCache::open(path)
        }
        Err(err) => Err(err),
    }
}

// Exported traces must carry the same startup evidence as cache-seeding runs.
// A warm daemon may already have loaded its pytest configuration.
fn extend_trace_plan(
    config: &mut RunConfig,
    graph: &DependencyGraph,
    daemon: bool,
    cold_project: bool,
) {
    let mut plan = graph.fixture_trace_plan();
    // Carry the names of functions containing unresolved reflection. A call
    // can conservatively block reuse without decoding a single instruction.
    if config.trace_symbols {
        for (file, parsed) in &graph.py_files {
            for (symbol, spans) in &parsed.symbol_reflect_lines {
                if let Some(methods) = parsed.class_reflect_methods.get(symbol) {
                    for method in methods {
                        plan.insert(format!("{file}::{method}"), Vec::new());
                    }
                } else if !spans.is_empty() {
                    plan.insert(format!("{file}::{symbol}"), Vec::new());
                }
            }
        }
    }
    if !daemon && (graph.has_isolated_workspace() || cold_project) {
        plan.insert("\0workspace-config:v1".to_owned(), Vec::new());
    }
    if !plan.is_empty() {
        config
            .reflect_symbol_lines
            .get_or_insert_with(BTreeMap::new)
            .extend(plan);
    }
}

/// Execute the unified `pyrn` pipeline:
/// 1. When neither `--tia` nor `--cache` is enabled, runs directly in cold or `--daemon` pool.
/// 2. When `--tia` and/or `--cache` is enabled:
///    - Loads `InMemoryTree` + `PyrnConfig` + optional `DynamicTraceIndex` and builds `DependencyGraph`.
///    - Computes impacted test files (for `--tia`) and BLAKE3 closure cache keys (for `--cache`).
///    - Serves verified passing (`outcome == "passed"`), non-tainted cache hits from `CasTestCache`
///      (respecting `SlotRole::{Agent, Verify}` segregation).
///    - Executes ONLY uncached impacted tests in the cold or `--daemon` warm pool (collecting PEP 669
///      + PEP 578 + `os.environ` traces when caching is active so dynamic taints/env-reads are enforced).
///    - Seeds ONLY all-passing, non-tainted test families back into `CasTestCache`.
pub async fn execute_unified_run(opts: &UnifiedRunOptions) -> Result<UnifiedRunOutcome> {
    execute_unified_run_with_env(opts, None).await
}

// A daemon restart between preflight and execution must never combine cache hits with
// a differently filtered run or seed those results under the preflight identity.
fn verify_daemon_marker_contract(
    report: &RunReport,
    expected: Option<&protocol::DaemonMarkerSelection>,
) -> Result<()> {
    if let Some(expected) = expected
        && report.daemon_marker_selection.as_ref() != Some(expected)
    {
        bail!(
            "daemon marker selection changed after cache lookup; retry the run against the current daemon"
        );
    }
    Ok(())
}

fn verify_daemon_startup_contract(
    report: &RunReport,
    expected: Option<&protocol::DaemonStartupContract>,
) -> Result<()> {
    if let Some(expected) = expected
        && report.daemon_startup_contract.as_ref() != Some(expected)
    {
        bail!(
            "daemon startup configuration or pytest arguments changed after cache lookup; retry the run against the current daemon"
        );
    }
    Ok(())
}

pub(crate) fn normalize_contract_config_path(
    project_root: &Path,
    config_file: Option<&Path>,
) -> Option<String> {
    let raw = config_file?;
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        project_root.join(raw)
    };
    let canon = clean_canonical_path(fs::canonicalize(&abs).unwrap_or(abs));
    Some(canon.to_string_lossy().into_owned())
}

pub(crate) fn merge_daemon_and_client_extra_args(
    daemon_args: &[String],
    client_args: &[String],
    client_has_config_file: bool,
) -> Vec<String> {
    if daemon_args.is_empty() {
        return client_args.to_vec();
    }
    let client_sets_cfg = client_has_config_file
        || client_args.iter().any(|arg| {
            arg == "-c"
                || arg == "--config-file"
                || arg.starts_with("--config-file=")
                || (arg.starts_with("-c") && arg.len() > 2 && !arg.starts_with("--"))
        });
    let mut merged = Vec::with_capacity(daemon_args.len() + client_args.len());
    let mut i = 0usize;
    while i < daemon_args.len() {
        let tok = &daemon_args[i];
        if client_sets_cfg {
            if tok == "-c" || tok == "--config-file" {
                i += 2;
                continue;
            }
            if tok.starts_with("--config-file=")
                || (tok.starts_with("-c") && tok.len() > 2 && !tok.starts_with("--"))
            {
                i += 1;
                continue;
            }
        }
        merged.push(tok.clone());
        i += 1;
    }
    if merged.is_empty() || client_args.starts_with(&merged) {
        return client_args.to_vec();
    }
    merged.extend_from_slice(client_args);
    merged
}

/// Like [`execute_unified_run`], allowing callers/tests to inject an explicit environment map
/// (e.g. `DJANGO_SETTINGS_MODULE`) without mutating process-global environment variables.
pub async fn execute_unified_run_with_env(
    opts: &UnifiedRunOptions,
    env_override: Option<&BTreeMap<String, String>>,
) -> Result<UnifiedRunOutcome> {
    Box::pin(execute_unified_run_with_empty_exit_code(
        opts,
        env_override,
        0,
    ))
    .await
}

/// A plan can intentionally skip all tests only if it has an indexed suite.
#[must_use]
pub fn is_zero_impact(impact: Option<&ImpactResult>) -> bool {
    impact.is_some_and(|i| {
        i.impacted.is_empty()
            && i.effective_tier != ConfidenceTier::FullVerified
            && i.total_test_files > 0
    })
}

/// True when TIA narrowed the suite to a proper subset of indexed test files
/// without falling back to `FullVerified`.
#[must_use]
pub fn is_tia_narrowed(impact: Option<&ImpactResult>) -> bool {
    impact.is_some_and(|i| {
        i.effective_tier != ConfidenceTier::FullVerified
            && i.total_test_files > 0
            && i.impacted.len() < i.total_test_files
    })
}

/// True when a run cleanly collected zero tests because TIA either impacted zero files
/// or narrowed the suite to a proper subset whose intersection with an active item filter
/// (or pytest deselection) was empty.
#[must_use]
pub fn is_tia_zero_impact_run(
    report: &RunReport,
    impact: Option<&ImpactResult>,
    item_filter_active: bool,
) -> bool {
    is_zero_impact(impact)
        || (report.total_collected == 0
            && report.tests_cached == 0
            && report.collection_errors.is_empty()
            && is_tia_narrowed(impact)
            && (item_filter_active || report.deselected > 0))
}

/// An empty collection is intentional for last-failed skips and zero-impact plans
/// (including TIA-narrowed runs whose impacted subset was filtered empty).
#[must_use]
pub fn unexpected_empty_selection(report: &RunReport, impact: Option<&ImpactResult>) -> bool {
    unexpected_empty_selection_with_filter(report, impact, false)
}

/// Like [`unexpected_empty_selection`], additionally taking whether an item-level
/// pytest filter (`-m`, `-k`, or `--deselect` via CLI, daemon defaults, `addopts`,
/// or `PYTEST_ADDOPTS`) was active for the run.
#[must_use]
pub fn unexpected_empty_selection_with_filter(
    report: &RunReport,
    impact: Option<&ImpactResult>,
    item_filter_active: bool,
) -> bool {
    report.total_collected == 0
        && report.tests_cached == 0
        && report.collection_errors.is_empty()
        && report.worker_limit_reason != "last_failed_none"
        && !is_tia_zero_impact_run(report, impact, item_filter_active)
}

fn apply_empty_exit_code(
    report: &mut RunReport,
    impact: Option<&ImpactResult>,
    item_filter_active: bool,
    code: u8,
) {
    if code != 0
        && report.exit_code == 0
        && unexpected_empty_selection_with_filter(report, impact, item_filter_active)
    {
        report.exit_code = i32::from(code);
        report.verdict = ExecVerdict::Failed;
    }
}

pub(crate) fn finish_ndjson_stream(report: &RunReport, project_root: &Path, streamed_live: bool) {
    if supervisor::has_active_stream_observer() {
        if !streamed_live {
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
        }
        return;
    }
    if streamed_live {
        emit_ndjson_run_finished(report);
    } else {
        emit_ndjson_from_report(report, project_root);
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_native_pytest_unified(
    project_root: &Path,
    run_cfg: &RunConfig,
    combined_overrides: BTreeMap<String, String>,
    cand_pyrn_cfg: &PyrnConfig,
    original_targets: &[String],
    layout: CacheLayout,
    mut resource_budget: ResourceBudget,
    reason: pytest_backend::NativePytestReason,
    empty_exit_code: u8,
    discovery_ms: u64,
    trace_in_load_ms: u64,
    hybrid_skipped_reason: Option<String>,
) -> Result<UnifiedRunOutcome> {
    let emit_ndjson = run_cfg.ndjson;
    supervisor::emit_backend_selected(
        BackendMode::Pytest,
        reason.limit_reason(),
        hybrid_skipped_reason
            .as_ref()
            .map(|r| HybridLaneSummary::skipped(r.clone())),
    );
    let mut exec_cfg = run_cfg.clone();
    exec_cfg.env_overrides = combined_overrides;
    if supervisor::has_active_stream_observer() {
        exec_cfg.ndjson = false;
    }
    let (mut report, streamed_live) =
        Box::pin(pytest_backend::execute_native_pytest_run_defer_finish(
            &exec_cfg,
            cand_pyrn_cfg,
            original_targets,
            &layout,
            &resource_budget,
            reason,
            empty_exit_code,
            discovery_ms,
        ))
        .await?;
    report.trace_load_ms = trace_in_load_ms;
    if let Some(reason) = hybrid_skipped_reason {
        report.hybrid_lane = Some(HybridLaneSummary::skipped(reason));
    }
    report.bottlenecks = analyze_run_bottlenecks(
        &report,
        &RunBottleneckContext {
            impact: None,
            cache_enabled: false,
            collect_only: run_cfg.collect_only,
            available_workers: Some(resource_budget.selected_workers),
            static_tests_total: None,
            post_trace_tainted: None,
            cache_seeded: 0,
            top_taint_reasons: &[],
            extra_pytest_args: &run_cfg.extra_pytest_args,
        },
    );
    if emit_ndjson {
        finish_ndjson_stream(&report, project_root, streamed_live);
    }
    if let Some(schedule) = &report.schedule_diagnostics {
        resource_budget.scheduled_units = Some(schedule.scheduled_units);
        resource_budget.selected_workers = report.workers_requested;
        resource_budget
            .limiting_factor
            .clone_from(&report.worker_limit_reason);
    }
    Ok(UnifiedRunOutcome {
        report,
        impact: None,
        env_fingerprint: layout.env_fingerprint,
        cache_seeded: 0,
        resource_budget,
        cas_reads_bypassed: false,
        tia_zero_impact: false,
        backend: BackendMode::Pytest,
    })
}

/// Finalize the CLI empty-selection verdict before emitting the last NDJSON event.
/// Earlier events can still stream while tests execute.
pub async fn execute_unified_run_with_empty_exit_code(
    opts: &UnifiedRunOptions,
    env_override: Option<&BTreeMap<String, String>>,
    empty_exit_code: u8,
) -> Result<UnifiedRunOutcome> {
    let t_total = Instant::now();
    let project_root =
        clean_canonical_path(fs::canonicalize(&opts.run.project_root).with_context(|| {
            format!("resolve project_root {}", opts.run.project_root.display())
        })?);

    let mut run_cfg = opts.run.clone();
    let original_targets = opts.run.targets.clone();
    // Daemon and cache paths may defer NDJSON until the final report is ready.
    // Keep human progress off even if the inner run disables event streaming.
    if run_cfg.ndjson {
        run_cfg.log_progress = None;
        run_cfg.live_progress = false;
    }
    run_cfg.project_root = project_root.clone();
    let orig_client_markers = run_cfg.markers.clone();
    let orig_client_config_file = run_cfg.config_file.clone();
    let orig_client_extra_args = run_cfg.extra_pytest_args.clone();
    let mut base_config_tree_opt: Option<InMemoryTree> = None;
    let mut preloaded_auth_pyrn_cfg: Option<PyrnConfig> = None;
    if opts.tia
        && let Some(base) = opts.base_ref.as_deref()
    {
        match load_git_base_config_snapshot(&project_root, base)? {
            GitBaseConfigSnapshot::Commit(bt) => {
                let auth_cfg = PyrnConfig::try_from_tree(&bt)?;
                base_config_tree_opt = Some(bt);
                preloaded_auth_pyrn_cfg = Some(auth_cfg);
            }
            GitBaseConfigSnapshot::EmptyTree | GitBaseConfigSnapshot::UnresolvableBase(_) => {}
        }
    }
    let has_auth_base_cfg = base_config_tree_opt.is_some();
    let use_daemon = opts.daemon && !has_auth_base_cfg;

    // Resolve inherited daemon defaults (`-m`, `-c`, `-- <extra_pytest_args>`, and active
    // `daemon_runtime_env_fp`) before discovery and every CAS lookup. Older daemons cannot
    // attest to this contract, so they remain executable without CAS.
    let mut daemon_default_contract = None;
    let (daemon_marker_contract, daemon_startup_contract, daemon_status_rt_fp) = if use_daemon {
        match daemon_status(
            &project_root,
            &run_cfg.python_exe,
            run_cfg.role,
            run_cfg.cache_dir.as_deref(),
        )
        .await
        {
            Ok(DaemonResponse::Status {
                startup_contract: Some(defaults),
                daemon_runtime_env_fp,
                ..
            }) => {
                daemon_default_contract = Some(defaults.clone());
                let defaults = *defaults;
                let client_has_cfg = orig_client_config_file.is_some();
                run_cfg.markers = run_cfg.markers.or(defaults.markers);
                run_cfg.config_file = run_cfg
                    .config_file
                    .or_else(|| defaults.config_file.map(PathBuf::from));
                run_cfg.extra_pytest_args = merge_daemon_and_client_extra_args(
                    &defaults.extra_pytest_args,
                    &orig_client_extra_args,
                    client_has_cfg,
                );
                let marker_contract = protocol::DaemonMarkerSelection {
                    markers: run_cfg.markers.clone(),
                };
                let startup_contract = protocol::DaemonStartupContract {
                    markers: run_cfg.markers.clone(),
                    config_file: normalize_contract_config_path(
                        &project_root,
                        run_cfg.config_file.as_deref(),
                    ),
                    extra_pytest_args: run_cfg.extra_pytest_args.clone(),
                };
                (
                    Some(marker_contract),
                    Some(startup_contract),
                    daemon_runtime_env_fp,
                )
            }
            Ok(DaemonResponse::Status {
                marker_selection, ..
            }) => {
                if let Some(defaults) = marker_selection {
                    run_cfg.markers = run_cfg.markers.or(defaults.markers);
                }
                if opts.cache {
                    eprintln!(
                        "pyrn warning: daemon does not report its startup config/extra-args contract; disabling CAS until the daemon is restarted"
                    );
                }
                (None, None, None)
            }
            Ok(other) => bail!("unable to resolve daemon cache selection: {other:?}"),
            Err(err) if opts.cache => return Err(err),
            Err(_) => (None, None, None),
        }
    } else {
        (None, None, None)
    };
    if let Some(ref trace_out) = opts.trace_out {
        run_cfg.trace = true;
        let resolved_trace_out = if trace_out.is_absolute() {
            trace_out.clone()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(trace_out))
                .unwrap_or_else(|_| trace_out.clone())
        };
        if !run_cfg.report_outputs.contains(&resolved_trace_out) {
            run_cfg.report_outputs.push(resolved_trace_out);
        }
    }
    if run_cfg.trace_granularity.eq_ignore_ascii_case("symbol") {
        run_cfg.trace_granularity = "test".to_owned();
        run_cfg.trace_symbols = true;
    }
    validate_cov_filters(&run_cfg.cov_source, &run_cfg.cov_include)?;
    let _ = validate_cov_report_specs(&run_cfg.cov_report)?;
    let _ = validate_cov_fail_under(run_cfg.cov_fail_under)?;
    let _ = resolve_cov_config(&project_root, run_cfg.cov_config.as_deref())?;
    if (opts.cache || opts.tia) && run_cfg.coverage_enabled() && !opts.allow_partial_cov {
        let mode_flag = match (opts.cache, opts.tia) {
            (true, true) => "--cache / --tia",
            (true, false) => "--cache",
            (false, true) => "--tia",
            (false, false) => unreachable!(),
        };
        bail!(
            "{mode_flag} cannot be combined with coverage capture (--cov-sysmon / --cov-branch / --cov-out / --cov-source / --cov-include / --cov-omit / --cov-config / --cov-report / --cov-fail-under) because skipped/cached tests do not execute Python and emit silently incomplete coverage; omit {mode_flag} for accurate coverage, or pass --allow-partial-cov to intentionally measure only executed tests"
        );
    }
    let t_trace_in = Instant::now();
    let loaded_trace_in = match opts.trace_in {
        Some(ref trace_in) => Some(
            DynamicTraceIndex::load_json(trace_in)
                .with_context(|| format!("load dynamic traces '{}'", trace_in.display()))?,
        ),
        None => None,
    };
    let trace_in_load_ms = if loaded_trace_in.is_some() {
        t_trace_in.elapsed().as_millis() as u64
    } else {
        0
    };
    let cand_pyrn_cfg = PyrnConfig::try_load_from_dir(&project_root)?;
    let requested_backend = opts.backend.unwrap_or(cand_pyrn_cfg.backend);
    let effective_pytest_files = if opts.disable_hybrid_lane {
        Vec::new()
    } else {
        hybrid::collect_effective_pytest_files(
            &project_root,
            &cand_pyrn_cfg.pytest_files,
            &opts.pytest_files,
        )
    };
    let backend_inputs = pytest_backend::BackendSelectionInputs {
        requested: requested_backend,
        daemon: opts.daemon,
        cache: opts.cache,
        tia: opts.tia,
        trace: run_cfg.trace || opts.trace_out.is_some(),
        reruns: run_cfg.reruns,
        last_failed: run_cfg.last_failed,
        failed_first: run_cfg.failed_first,
        workers: run_cfg.workers,
        interactive_or_inspection: false,
        requires_pyrn_runtime: cand_pyrn_cfg.xdist_worker_id
            || cand_pyrn_cfg.follow_python_children
            || cand_pyrn_cfg.django_settings_module.is_some()
            || run_cfg.explicit_nodeids_by_file.is_some()
            || run_cfg.speculative_custom_files.is_some(),
        extra_pytest_args: &run_cfg.extra_pytest_args,
    };
    let defer_auto_runtime_check =
        backend_inputs.can_defer_auto_runtime_check(!effective_pytest_files.is_empty());
    let explicit_pytest_selected = if requested_backend == BackendMode::Pytest {
        let selected = pytest_backend::select_execution_backend(&backend_inputs, |_| 0)?;
        match selected {
            pytest_backend::SelectedBackend::Pytest(reason) => Some(reason),
            pytest_backend::SelectedBackend::Pyrn => None,
        }
    } else {
        None
    };
    let resource_budget = detect_worker_budget(Some(&project_root), run_cfg.workers, None);

    let mut combined_overrides = run_cfg.env_overrides.clone();
    if let Some(custom) = env_override {
        for (k, v) in custom {
            #[cfg(windows)]
            {
                combined_overrides.retain(|existing, _| !existing.eq_ignore_ascii_case(k));
            }
            combined_overrides.insert(k.clone(), v.clone());
        }
    }

    // `project_dir`, `last_failed_path`, and `cas_db_path` depend only on `(role, project_root, python_exe)`,
    // so avoid walking the repository for `migrations_hash` here (cold/daemon execution computes it once).
    let prepare = |base: Option<&Path>| {
        CacheLayout::prepare(base, run_cfg.role, &project_root, &run_cfg.python_exe, "")
    };
    // Workers need a writable runtime even without --cache. Use one private
    // directory for the entire cold run, including worker boot and finalization.
    // Never substitute an empty store for a requested daemon or failure history.
    let _temporary_cache;
    let layout = match prepare(run_cfg.cache_dir.as_deref()) {
        Ok(layout) => layout,
        Err(error)
            if !opts.daemon
                && !run_cfg.last_failed
                && !run_cfg.failed_first
                && error.downcast_ref::<std::io::Error>().is_some_and(|e| {
                    matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied
                            | std::io::ErrorKind::ReadOnlyFilesystem
                    )
                }) =>
        {
            // The default merged coverage file lives inside the runtime.
            // Never report a file we would immediately delete, or silently
            // start --cov-append from an empty coverage database.
            if run_cfg.coverage_enabled() && run_cfg.cov_out.is_none() && !run_cfg.collect_only {
                return Err(error).context(
                    "default coverage storage is not writable. Choose a persistent file with --cov-out or COVERAGE_FILE",
                );
            }
            _temporary_cache = tempfile::Builder::new()
                .prefix("pyrn-run-")
                .tempdir()
                .with_context(|| {
                    format!("create temporary runtime after cache error: {error:#}")
                })?;
            eprintln!(
                "pyrn warning: cache directory is not writable. Using temporary storage for this run."
            );
            run_cfg.cache_dir = Some(_temporary_cache.path().to_owned());
            prepare(run_cfg.cache_dir.as_deref())?
        }
        Err(error) => return Err(error),
    };

    if let Some(reason) = explicit_pytest_selected {
        let hybrid_skipped = if !effective_pytest_files.is_empty() {
            eprintln!(
                "pyrn warning: hybrid pytest_files lane skipped: {}",
                hybrid::HYBRID_SKIP_BACKEND_PYTEST
            );
            Some(hybrid::HYBRID_SKIP_BACKEND_PYTEST.to_owned())
        } else {
            None
        };
        return execute_native_pytest_unified(
            &project_root,
            &run_cfg,
            combined_overrides,
            &cand_pyrn_cfg,
            &original_targets,
            layout,
            resource_budget,
            reason,
            empty_exit_code,
            0,
            trace_in_load_ms,
            hybrid_skipped,
        )
        .await;
    }

    // Stepwise needs pytest's full collection to validate its resume point.
    // Use the same authoritative configuration as normal impact selection.
    let ambient_addopts = std::env::var("PYTEST_ADDOPTS").ok();
    let env_addopts = env_fp::env_get(&combined_overrides, "PYTEST_ADDOPTS")
        .or(ambient_addopts.as_deref())
        .filter(|v| *v != supervisor::ENV_REMOVE_SENTINEL);
    let ephemeral_base_dir = if let Some(ref bt) = base_config_tree_opt
        && !has_explicit_pytest_config_arg(
            run_cfg.config_file.as_deref(),
            &run_cfg.extra_pytest_args,
            env_addopts,
        ) {
        Some(EphemeralConfigDir::from_tree(&layout.runtime_dir, bt)?)
    } else {
        None
    };
    let discovery_cfg_root = ephemeral_base_dir
        .as_ref()
        .map_or(project_root.as_path(), EphemeralConfigDir::path);

    // Merge positional addopts once, before selection. Reapplying them to
    // worker dispatch would put cached and unaffected files back in the queue.
    let (config_args, env_args) = discovery::configured_pytest_args(
        discovery_cfg_root,
        run_cfg.config_file.as_deref(),
        &run_cfg.extra_pytest_args,
        env_addopts,
    );
    let sources = [&config_args[..], &env_args, &run_cfg.extra_pytest_args];
    let invocation_dir = env_fp::env_get(&combined_overrides, env_fp::INVOCATION_DIR_KEY);
    run_cfg.targets = discovery::configured_run_targets(
        &project_root,
        &sources,
        invocation_dir,
        run_cfg.targets,
    )?;
    if run_cfg.targets.is_empty() {
        // The implicit working directory is always a path, even with --pyargs.
        run_cfg.targets.extend(invocation_dir.map(str::to_owned));
    } else if sources
        .iter()
        .any(|args| pyrn_core::config::args_enable_pyargs(args))
    {
        let env = merge_env_override(&collect_normalized_env(), &combined_overrides);
        let pythonpath = env_fp::env_get(&env, "PYTHONPATH");
        let effective = discovery::resolve_effective_discovery_for_project_and_config_root(
            &project_root,
            discovery_cfg_root,
            preloaded_auth_pyrn_cfg.as_ref().unwrap_or(&cand_pyrn_cfg),
            run_cfg.config_file.as_deref(),
            &run_cfg.extra_pytest_args,
            discovery::EffectiveDiscoveryEnv {
                addopts: env_addopts,
                plugins: None,
                pythonpath,
                invocation_dir,
            },
            discovery::detect_pytest_supports_addopts_pythonpath_override(
                &project_root,
                Some(&run_cfg.python_exe),
                pythonpath,
                Some(&env),
            ),
        );
        discovery::expand_run_pyargs(
            &project_root,
            invocation_dir,
            &mut run_cfg.targets,
            &effective.pyargs_search_paths,
        );
    }
    let mut resolved_targets = discovery::resolve_run_targets(&project_root, &run_cfg.targets)?;
    let wants_stepwise = sources.iter().any(|s| discovery::wants_stepwise(s));
    let has_configured_addopts_targets =
        discovery::configured_run_targets(&project_root, &sources, invocation_dir, Vec::new())
            .is_ok_and(|t| !t.is_empty());

    let mut hybrid_skipped_reason: Option<String> = None;
    let mut force_pyrn_after_hybrid_refusal = false;
    if !effective_pytest_files.is_empty() {
        match Box::pin(hybrid::try_execute_hybrid(hybrid::HybridDispatchContext {
            project_root: &project_root,
            run_cfg: &run_cfg,
            cand_pyrn_cfg: &cand_pyrn_cfg,
            requested_backend,
            daemon: opts.daemon,
            cache: opts.cache,
            tia: opts.tia,
            trace_out_enabled: opts.trace_out.is_some(),
            wants_stepwise,
            has_configured_addopts_targets,
            effective_pytest_files: &effective_pytest_files,
            combined_overrides: &combined_overrides,
            invocation_dir,
            original_targets: &original_targets,
            layout: &layout,
            resource_budget: &resource_budget,
            empty_exit_code,
            trace_in_load_ms,
            t_total,
        }))
        .await?
        {
            hybrid::HybridDispatchOutcome::Completed(outcome) => return Ok(*outcome),
            hybrid::HybridDispatchOutcome::ContinueNormal {
                skipped_reason,
                force_pyrn,
            } => {
                hybrid_skipped_reason = skipped_reason;
                force_pyrn_after_hybrid_refusal = force_pyrn;
            }
        }
    }

    let t_backend_sel = Instant::now();
    let selected_backend = if force_pyrn_after_hybrid_refusal {
        pytest_backend::SelectedBackend::Pyrn
    } else {
        pytest_backend::select_execution_backend(&backend_inputs, |limit| {
            let mut eff_base = cand_pyrn_cfg.clone();
            let norm_ignores = normalize_ignore_entries(&project_root, &run_cfg.ignore);
            eff_base.extend_ignores(&norm_ignores, &run_cfg.ignore_globs);
            let eff = discovery::resolve_effective_discovery_for_project_and_config_root(
                &project_root,
                &project_root,
                &eff_base,
                run_cfg.config_file.as_deref(),
                &run_cfg.extra_pytest_args,
                discovery::EffectiveDiscoveryEnv {
                    addopts: env_addopts,
                    plugins: None,
                    pythonpath: None,
                    invocation_dir,
                },
                false,
            );
            let mut eff_cfg = eff.config;
            eff_cfg.doctest_globs = eff.doctest_globs;
            pytest_backend::count_candidate_test_files_up_to(
                &project_root,
                &eff_cfg,
                &resolved_targets,
                eff.doctest_modules,
                limit,
            )
        })?
    };
    if let pytest_backend::SelectedBackend::Pytest(reason) = selected_backend {
        let discovery_ms = t_backend_sel.elapsed().as_millis() as u64;
        return execute_native_pytest_unified(
            &project_root,
            &run_cfg,
            combined_overrides,
            &cand_pyrn_cfg,
            &original_targets,
            layout,
            resource_budget,
            reason,
            empty_exit_code,
            discovery_ms,
            trace_in_load_ms,
            hybrid_skipped_reason,
        )
        .await;
    }
    let auto_single_unit_eligible = defer_auto_runtime_check
        && !force_pyrn_after_hybrid_refusal
        && !run_cfg.collect_only
        && !opts.tia
        && !opts.cache
        && !use_daemon;
    if defer_auto_runtime_check && !auto_single_unit_eligible {
        let effective_python = pytest_backend::resolve_effective_python(
            &project_root,
            &run_cfg.python_exe,
            &combined_overrides,
        );
        diagnostics::check_runtime(&project_root, &effective_python)
            .await
            .map_err(anyhow::Error::new)?;
    }
    let stepwise = (opts.tia || opts.cache) && wants_stepwise;

    if (!opts.tia && !opts.cache) || stepwise {
        let emit_ndjson = run_cfg.ndjson;
        let mut exec_cfg = run_cfg.clone();
        exec_cfg.env_overrides = combined_overrides;
        exec_cfg.ndjson = emit_ndjson;
        let prepared_cold = if auto_single_unit_eligible {
            let outcome = supervisor::prepare_cold_run_plan(
                &exec_cfg,
                None,
                preloaded_auth_pyrn_cfg.as_ref(),
                ephemeral_base_dir.as_ref().map(EphemeralConfigDir::path),
                None,
            )
            .await?;
            if let supervisor::ColdPlanOutcome::Ready(ref plan) = outcome
                && plan.is_confirmed_single_unit()
            {
                let reason = pytest_backend::NativePytestReason::AutoSingleUnit {
                    discovered_files: plan.files_count(),
                };
                let discovery_ms = plan.discovery_ms();
                drop(outcome);
                return execute_native_pytest_unified(
                    &project_root,
                    &run_cfg,
                    exec_cfg.env_overrides,
                    &cand_pyrn_cfg,
                    &original_targets,
                    layout,
                    resource_budget,
                    reason,
                    empty_exit_code,
                    discovery_ms,
                    trace_in_load_ms,
                    hybrid_skipped_reason,
                )
                .await;
            }
            let effective_python = pytest_backend::resolve_effective_python(
                &project_root,
                &run_cfg.python_exe,
                &exec_cfg.env_overrides,
            );
            diagnostics::check_runtime(&project_root, &effective_python)
                .await
                .map_err(anyhow::Error::new)?;
            Some(outcome)
        } else {
            None
        };
        supervisor::emit_backend_selected(
            BackendMode::Pyrn,
            if use_daemon { "daemon" } else { "pyrn" },
            hybrid_skipped_reason
                .as_ref()
                .map(|r| HybridLaneSummary::skipped(r.clone())),
        );
        // Standalone trace exports are also consumed by `plan --trace-in`.
        // Without this evidence the worker retains ordinary file-wide reads.
        if opts.trace_out.is_some()
            && let Ok(tree) = InMemoryTree::load_from_fs(&project_root)
        {
            let graph =
                DependencyGraph::build(&tree, None, GraphConfig::from_project(cand_pyrn_cfg));
            extend_trace_plan(&mut exec_cfg, &graph, use_daemon, false);
        }
        let (mut report, streamed_live) = if use_daemon {
            // The daemon applies its startup defaults itself.
            exec_cfg.markers = orig_client_markers;
            exec_cfg.config_file = orig_client_config_file;
            exec_cfg.extra_pytest_args = orig_client_extra_args;
            let (mut rep, streamed) =
                daemon::execute_via_daemon_with_cache_hits_defer_finish(&exec_cfg, None, false)
                    .await?;
            if !exec_cfg.trace {
                mark_daemon_untraced_if_running(&layout, &project_root, &run_cfg).await;
            }
            rep.wall_ms = t_total.elapsed().as_millis() as u64;
            (rep, streamed)
        } else if let Some(prepared) = prepared_cold {
            match prepared {
                supervisor::ColdPlanOutcome::Empty(report) => (*report, false),
                supervisor::ColdPlanOutcome::Ready(plan) => {
                    supervisor::execute_prepared_cold_run_defer_finish(
                        *plan,
                        &exec_cfg,
                        None,
                        ephemeral_base_dir.as_ref().map(EphemeralConfigDir::path),
                        None,
                    )
                    .await?
                }
            }
        } else {
            supervisor::execute_cold_run_with_exclusions_defer_finish(
                &exec_cfg,
                None,
                preloaded_auth_pyrn_cfg.as_ref(),
                ephemeral_base_dir.as_ref().map(EphemeralConfigDir::path),
                None,
            )
            .await?
        };

        report.trace_load_ms = trace_in_load_ms;
        if let Some(reason) = hybrid_skipped_reason {
            report.hybrid_lane = Some(HybridLaneSummary::skipped(reason));
        }
        normalize_report_exit_code_and_errors(&mut report, &resolved_targets, &run_cfg, false);
        report.bottlenecks = analyze_run_bottlenecks(
            &report,
            &RunBottleneckContext {
                impact: None,
                cache_enabled: false,
                collect_only: run_cfg.collect_only,
                available_workers: if use_daemon {
                    None
                } else {
                    Some(resource_budget.selected_workers)
                },
                static_tests_total: None,
                post_trace_tainted: None,
                cache_seeded: 0,
                top_taint_reasons: &[],
                extra_pytest_args: &run_cfg.extra_pytest_args,
            },
        );
        apply_empty_exit_code(&mut report, None, false, empty_exit_code);
        if emit_ndjson {
            finish_ndjson_stream(&report, &project_root, streamed_live);
        }

        if let Some(ref trace_out) = opts.trace_out {
            let executed_full =
                collect_executed_full_files(&report, &resolved_targets, &run_cfg, None, None);
            let merged = merge_traces_for_export(
                loaded_trace_in.as_ref(),
                &report.traces,
                &project_root,
                &executed_full,
                opts.redact_trace_env,
            );
            let py_ver = resolve_python_version_for_trace(&project_root, &run_cfg.python_exe, None);
            let backend = merged_traces_backend(loaded_trace_in.as_ref(), &merged, Some(&report));
            write_trace_file(
                trace_out,
                &merged,
                report.wall_ms as f64,
                &py_ver,
                backend,
                TraceDestination::Export,
            )?;
        }

        // Diagnostics above need the available capacity. For the result,
        // report the actual cold pool after scheduling and auto-sizing.
        let mut resource_budget = resource_budget;
        if !use_daemon && let Some(schedule) = &report.schedule_diagnostics {
            resource_budget.scheduled_units = Some(schedule.scheduled_units);
            resource_budget.selected_workers = report.workers_requested;
            resource_budget
                .limiting_factor
                .clone_from(&report.worker_limit_reason);
        }
        return Ok(UnifiedRunOutcome {
            report,
            impact: None,
            env_fingerprint: layout.env_fingerprint,
            cache_seeded: 0,
            resource_budget,
            cas_reads_bypassed: stepwise && opts.cache && !run_cfg.collect_only,
            tia_zero_impact: false,
            backend: BackendMode::Pyrn,
        });
    }

    // --- Unified TIA + CAS Cache Pipeline ---
    supervisor::emit_backend_selected(
        BackendMode::Pyrn,
        if use_daemon { "daemon" } else { "pyrn" },
        hybrid_skipped_reason
            .as_ref()
            .map(|r| HybridLaneSummary::skipped(r.clone())),
    );
    if run_cfg.last_failed {
        let lf_store = LastFailedStore::load_existing(&layout.last_failed_path, &project_root);
        if lf_store.is_empty() {
            if run_cfg.last_failed_no_failures == LastFailedNoFailures::None {
                let mode_label = if opts.daemon {
                    "warm-daemon+cas"
                } else {
                    "cold+cas"
                };
                let wall_ms = t_total.elapsed().as_millis() as u64;
                let mut rep = empty_report(
                    mode_label,
                    run_cfg.role,
                    run_cfg.tier,
                    0,
                    "last_failed_none",
                    wall_ms,
                    0,
                );
                if let Some(reason) = hybrid_skipped_reason {
                    rep.hybrid_lane = Some(HybridLaneSummary::skipped(reason));
                }
                if run_cfg.ndjson {
                    finish_ndjson_stream(&rep, &project_root, false);
                }
                if let Some(ref trace_out) = opts.trace_out {
                    let empty_full = BTreeSet::new();
                    let merged = merge_traces_for_export(
                        loaded_trace_in.as_ref(),
                        &[],
                        &project_root,
                        &empty_full,
                        opts.redact_trace_env,
                    );
                    let py_ver =
                        resolve_python_version_for_trace(&project_root, &run_cfg.python_exe, None);
                    let backend = merged_traces_backend(loaded_trace_in.as_ref(), &merged, None);
                    write_trace_file(
                        trace_out,
                        &merged,
                        wall_ms as f64,
                        &py_ver,
                        backend,
                        TraceDestination::Export,
                    )?;
                }
                return Ok(UnifiedRunOutcome {
                    report: rep,
                    impact: None,
                    env_fingerprint: layout.env_fingerprint,
                    cache_seeded: 0,
                    resource_budget,
                    cas_reads_bypassed: false,
                    tia_zero_impact: false,
                    backend: BackendMode::Pyrn,
                });
            }
        } else {
            run_cfg.explicit_nodeids_by_file = Some(merge_explicit_allowlists(
                run_cfg.explicit_nodeids_by_file.as_ref(),
                &lf_store.failed_by_file,
            ));
        }
    }

    let raw_auth_base_cfg = preloaded_auth_pyrn_cfg.clone();
    let mut pyrn_cfg = preloaded_auth_pyrn_cfg.unwrap_or_else(|| cand_pyrn_cfg.clone());
    let norm_ignores = normalize_ignore_entries(&project_root, &run_cfg.ignore);
    pyrn_cfg.extend_ignores(&norm_ignores, &run_cfg.ignore_globs);
    let fixture_discovery_cfg = pyrn_cfg.clone();
    let norm_tia_exclude = normalize_ignore_entries(&project_root, &opts.tia_exclude);
    let norm_exempt_dyn = normalize_ignore_entries(&project_root, &opts.exempt_dynamic_imports);
    pyrn_cfg.extend_tia_exclusions(&norm_tia_exclude, &norm_exempt_dyn);
    let (tree, input_versions) = if opts.cache {
        InMemoryTree::load_from_fs_with_versions(&project_root)
            .map(|(tree, versions)| (tree, Some(versions)))
    } else {
        InMemoryTree::load_from_fs(&project_root).map(|tree| (tree, None))
    }
    .with_context(|| format!("load repo tree {}", project_root.display()))?;

    let persisted_trace_path = layout.project_dir.join("dynamic_traces.json");

    let env_map = if combined_overrides.is_empty() {
        collect_normalized_env()
    } else {
        merge_env_override(&collect_normalized_env(), &combined_overrides)
    };
    let effective_interp_env = env_map.clone();

    let env_addopts = env_fp::env_get(&env_map, "PYTEST_ADDOPTS");
    let env_pythonpath = env_fp::env_get(&env_map, "PYTHONPATH");
    let addopts_overrides_pythonpath =
        discovery::detect_pytest_supports_addopts_pythonpath_override(
            &project_root,
            Some(run_cfg.python_exe.as_str()),
            env_pythonpath,
            Some(&effective_interp_env),
        );
    let effective_discovery = discovery::resolve_effective_discovery_for_project_and_config_root(
        &project_root,
        discovery_cfg_root,
        &pyrn_cfg,
        run_cfg.config_file.as_deref(),
        &run_cfg.extra_pytest_args,
        discovery::EffectiveDiscoveryEnv {
            addopts: env_addopts,
            plugins: None,
            pythonpath: env_pythonpath,
            invocation_dir: env_fp::env_get(&env_map, env_fp::INVOCATION_DIR_KEY),
        },
        addopts_overrides_pythonpath,
    );
    pyrn_cfg = effective_discovery.config.clone();

    let mut graph_pyrn_cfg = pyrn_cfg.clone();
    graph_pyrn_cfg.doctest_globs = effective_discovery.doctest_globs.clone();
    // Keep `DependencyGraph::build` aligned with effective discovery roots:
    // - When effective discovery falls back to `.` (no `tests/` dir, `-o testpaths=`, or
    //   `--doctest-modules` without explicit `testpaths`), clear `testpaths` so root/package
    //   tests are indexed too.
    // - When `testpaths` was explicitly set to `["tests"]` (e.g. via `-c custom.ini` or
    //   `-o testpaths=tests`), use `"tests/"` so `DependencyGraph::build`'s default-equality
    //   merge does not overwrite it with an unrelated root `pytest.ini`/`pyproject.toml`.
    let effective_root_targets = discovery::resolve_effective_discovery_targets(
        &project_root,
        &ResolvedTargets::default(),
        &effective_discovery,
    );
    if effective_root_targets.len() == 1 && effective_root_targets[0] == "." {
        graph_pyrn_cfg.testpaths = vec![".".to_owned()];
    } else if effective_discovery.explicit_testpaths
        && graph_pyrn_cfg.testpaths.len() == 1
        && graph_pyrn_cfg.testpaths[0] == "tests"
    {
        graph_pyrn_cfg.testpaths[0] = "tests/".to_owned();
    }
    if !resolved_targets.is_empty() {
        let target_roots = discovery::resolve_effective_discovery_targets(
            &project_root,
            &resolved_targets,
            &effective_discovery,
        );
        for tr in target_roots {
            if tr == "." {
                if !graph_pyrn_cfg.testpaths.iter().any(|tp| tp == ".") {
                    graph_pyrn_cfg.testpaths.push(".".to_owned());
                }
                continue;
            }
            let p = Path::new(&tr);
            let rel = if p.is_absolute() {
                env_fp::strip_prefix_portable(p, &project_root).unwrap_or_default()
            } else {
                normalize_rel_path(&tr)
            };
            if !rel.is_empty() && !graph_pyrn_cfg.testpaths.contains(&rel) {
                graph_pyrn_cfg.testpaths.push(rel);
            }
        }
    }

    let mut base_graph_cfg = GraphConfig::from_project(graph_pyrn_cfg);
    let explicit_plugins = !effective_discovery.active_plugins.is_empty()
        || discovery::requests_plugin(&run_cfg.extra_pytest_args)
        || env_fp::env_get(&env_map, "PYTEST_PLUGINS").is_some_and(|v| !v.is_empty());
    let possible_autoload = env_fp::env_get(&env_map, "PYTEST_DISABLE_PLUGIN_AUTOLOAD")
        .is_none_or(str::is_empty)
        && !verified_empty_pytest_plugins(
            &project_root,
            &run_cfg.python_exe,
            &env_map,
            &effective_discovery.extra_pythonpath,
        );
    // A running daemon may have loaded plugins before the current on-disk
    // inventory or client environment. Its startup contract omits that list.
    if use_daemon
        || explicit_plugins
        || possible_autoload
        || env_addopts.is_some_and(|v| !v.is_empty())
        || !effective_discovery.usefixtures.is_empty()
        || effective_discovery.doctest_modules
    {
        base_graph_cfg.project.implicit_fixture_requests = true;
    }
    if !effective_discovery.usefixtures.is_empty() {
        base_graph_cfg.conftest_policy = pyrn_core::ConftestPolicy::StrictAllImports;
    }
    if let Some(dsm) = env_map
        .get("DJANGO_SETTINGS_MODULE")
        .filter(|s| !s.is_empty())
    {
        base_graph_cfg.django_settings_module = dsm.clone();
    }

    // Resolve TIA diff specs and base-commit Django signals BEFORE building the dependency graph
    // so deleting or editing away the last Django marker or import in the candidate tree cannot
    // disable Django classification or deletion recovery under `unknown_path_policy = "mapped_only"`.
    let import_roots = if opts.tia || opts.cache {
        pyrn_core::git_replay::git_import_roots(
            &project_root,
            env_pythonpath,
            &effective_discovery.extra_pythonpath,
        )
    } else {
        Ok(Default::default())
    };
    let mut deletion_base = None;
    let precomputed_tia_diff: Option<std::result::Result<Vec<ChangedFileSpec>, String>> = if opts
        .tia
    {
        if !opts.changed_files.is_empty() {
            let caller_cwd = std::env::current_dir().ok();
            let specs: Vec<ChangedFileSpec> = opts
                .changed_files
                .iter()
                .map(|p| {
                    pyrn_core::resolve_changed_file_spec_for_repo(
                        &project_root,
                        caller_cwd.as_deref(),
                        p,
                        &tree,
                    )
                })
                .filter(|s| !s.path.is_empty())
                .collect();
            let norm_changed_paths: Vec<String> = specs.iter().map(|s| s.path.clone()).collect();
            let has_django_semantic_change = specs
                .iter()
                .any(|s| is_django_synthetic_path_for_tree(&s.path, tree.paths()));
            if let Some(base) = opts.base_ref.as_deref() {
                match git_paths_indicated_django_at_base(
                    &project_root,
                    base,
                    &norm_changed_paths,
                    &pyrn_cfg,
                ) {
                    Ok(true) => {
                        base_graph_cfg.trusted_is_django_project = true;
                    }
                    Ok(false) => {}
                    Err(_) => {
                        // Without a readable trusted base, fail closed whenever an explicit
                        // changed path is a Django semantic file (edited or deleted).
                        if has_django_semantic_change {
                            base_graph_cfg.trusted_is_django_project = true;
                        }
                    }
                }
            } else if has_django_semantic_change {
                // Explicit `--changed` without `--base` cannot trust `HEAD` (in a committed PR
                // `HEAD` IS the candidate), so fail closed when any changed path is a Django
                // semantic file.
                base_graph_cfg.trusted_is_django_project = true;
            }
            Some(Ok(specs))
        } else {
            let base = opts.base_ref.as_deref().unwrap_or("HEAD");
            match git_changed_specs_with_deletion_base(&project_root, base, &pyrn_cfg, &tree) {
                Ok(_)
                    if import_roots.as_ref().map_or(true, |roots| {
                        roots.siblings_changed(&project_root, base).unwrap_or(true)
                    }) =>
                {
                    Some(Err(
                        "sibling Python import root changed or could not be verified".to_owned(),
                    ))
                }
                Ok((diff, base)) => {
                    deletion_base = base;
                    if diff.base_indicated_django {
                        base_graph_cfg.trusted_is_django_project = true;
                    }
                    Some(Ok(diff.specs))
                }
                Err(err) => Some(Err(format!(
                    "git diff against {base} failed (fail-closed): {err}"
                ))),
            }
        }
    } else {
        None
    };

    let (eff_cfg, _) = base_graph_cfg.clone().effective_for_tier(run_cfg.tier);
    let cold_project = (opts.cache && !opts.tia && !opts.daemon && run_cfg.config_file.is_none())
        .then(|| pyrn_core::workspace::cold_project_hash(&tree, &eff_cfg.project))
        .flatten();
    let project_fp_prefix =
        compute_project_fp_prefix(&tree, &eff_cfg.project, cold_project.as_ref());
    let shared_trace_path = layout
        .cas_db_path
        .with_file_name(format!("dynamic_traces_{project_fp_prefix}.json"));
    let t_trace_load = Instant::now();
    let local_trace = read_trace_text(&persisted_trace_path);
    // Git cannot see inputs consumed by pytest_configure. A trace from an
    // invocation with a different plugin set cannot establish their absence.
    use env_fp::write_lp;
    let mut inputs = blake3::Hasher::new();
    write_lp(&mut inputs, b"pyrn.impact-runtime.v1");
    write_lp(
        &mut inputs,
        env_fp::ambient_runtime_fingerprint(&env_map).as_bytes(),
    );
    let installed = if possible_autoload && (opts.cache || opts.tia) {
        discovery::installed_pytest_plugins(
            &project_root,
            &run_cfg.python_exe,
            &env_map,
            &effective_discovery.extra_pythonpath,
        )
    } else {
        Vec::new()
    };
    for (name, module) in &installed {
        write_lp(&mut inputs, name.as_bytes());
        write_lp(&mut inputs, module.as_bytes());
    }
    for key in [
        "PYTEST_PLUGINS",
        "PYTEST_ADDOPTS",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
    ] {
        write_lp(
            &mut inputs,
            env_fp::env_get(&env_map, key)
                .unwrap_or_default()
                .as_bytes(),
        );
    }
    for plugin in &effective_discovery.active_plugins {
        write_lp(&mut inputs, plugin.as_bytes());
    }
    let mut ambient = inputs.finalize().to_hex().to_string();
    let mut requires_baseline = explicit_plugins
        || !installed.is_empty()
        || env_fp::env_get(&env_map, "DJANGO_SETTINGS_MODULE").is_some();
    let mut import_roots_verified = import_roots.is_ok();
    if let Ok(roots) = &import_roots
        && !roots.external.is_empty()
    {
        requires_baseline = true;
        let mut hasher = blake3::Hasher::new();
        for path in &roots.external {
            hasher.update(path.as_os_str().as_encoded_bytes());
            hasher.update(&[0]);
        }
        import_roots_verified =
            env_fp::hash_extra_search_paths(&mut hasher, &roots.external, &project_root, None)
                .is_some();
        ambient.push_str(&hasher.finalize().to_hex());
    }
    // Native libraries and the interpreter can consume e.g. TZ and LC_* before
    // Python can observe a read. Git cannot attribute a change to specific tests.
    let local_trace_present = local_trace.is_some();
    let (
        mut dynamic_idx,
        local_unskipped_prior_files,
        shared_unskipped_prior_files,
        local_trace_stamp,
        local_trace_valid,
        local_had_all_indexed_nodeids,
        local_trace_backend,
        local_trace_python_version,
        shared_matches_local,
    ) = if let Some(ref loaded) = loaded_trace_in {
        let stamp = local_trace.as_deref().and_then(parse_ambient_runtime_stamp);
        drop(local_trace);
        (
            loaded.clone(),
            BTreeSet::new(),
            BTreeSet::new(),
            stamp,
            false,
            false,
            None,
            None,
            false,
        )
    } else {
        let loaded = load_worktree_trace_index(local_trace, &shared_trace_path);
        (
            loaded.index,
            loaded.local_unskipped_files,
            loaded.shared_unskipped_files,
            loaded.local_stamp,
            loaded.local_valid,
            loaded.local_had_all_indexed_nodeids,
            loaded.local_backend,
            loaded.local_python_version,
            loaded.shared_matches_local,
        )
    };
    let ambient_changed = !import_roots_verified
        || if local_trace_present {
            local_trace_stamp.as_deref() != Some(ambient.as_str())
        } else {
            requires_baseline
        };
    let trace_load_ms = trace_in_load_ms.saturating_add(t_trace_load.elapsed().as_millis() as u64);

    let mut verified_boot_absence = verify_boot_absence(&project_root, &dynamic_idx);
    let build_graph = |dynamic: Option<&DynamicTraceIndex>, config, absent: &BTreeSet<String>| {
        let mut graph =
            DependencyGraph::build_with_verified_boot_absence(&tree, dynamic, config, absent);
        if cold_project.is_some() {
            graph.apply_cold_config_projection(&tree);
        }
        graph
    };
    let graph = build_graph(
        (!dynamic_idx.is_empty()).then_some(&dynamic_idx),
        eff_cfg,
        &verified_boot_absence,
    );
    debug_assert_eq!(
        &graph.project_fingerprint[..16],
        project_fp_prefix.as_str(),
        "shared_trace_path prefix must match DependencyGraph::project_fingerprint[..16]"
    );
    let tia_parse_ms = graph.timings.parse_and_hash_ms.round() as u64;
    let tia_graph_ms = graph.timings.graph_build_ms.round() as u64;

    // 1. Determine selected files (either via TIA impact analysis or full discovery).
    // Include ALL discovered test files when `!opts.tia` so files with 0 static `def test_*`
    // functions (e.g. inherited `unittest.TestCase` subclasses or `pytest_generate_tests`) are NEVER dropped!
    let (
        mut discovered_paths,
        discovered_speculative_custom,
        unindexed_alias_targets,
        joint_collection,
    ) = discover_test_paths_without_reread(
        &project_root,
        &resolved_targets,
        &effective_discovery,
        &tree,
        &installed,
        &run_cfg,
        &env_map,
    );
    let file_selected = |file: &str| {
        resolved_targets.matches_file(file)
            && run_cfg
                .explicit_nodeids_by_file
                .as_ref()
                .is_none_or(|files| files.get(file).is_some_and(|nodeids| !nodeids.is_empty()))
    };
    let fixture_lifecycles = {
        let candidates = || {
            discovered_paths
                .iter()
                .map(String::as_str)
                .filter(|file| file_selected(file))
        };
        let mut lifecycles = fixture_lifecycle::FixtureLifecycles::scan_package_initializers(
            &project_root,
            candidates(),
            Some(&tree),
        );
        let include_module_fixtures = opts.cache
            && !run_cfg.collect_only
            && candidates().any(|file| {
                graph
                    .deferred_fixture_teardown_consumers(file)
                    .next()
                    .is_some()
            });
        // Include declarations imported from helpers as well as decorators
        // in the tests themselves. Use the already loaded source tree.
        let has_worker_groups = tree.paths().iter().any(|path| {
            path.ends_with(".py")
                && tree.get(path).is_some_and(|bytes| {
                    std::str::from_utf8(bytes).is_ok_and(|s| s.contains("xdist_group"))
                })
        });
        if has_worker_groups
            || include_module_fixtures
            || fixture_lifecycle::may_have_package_fixtures(&project_root, candidates())
        {
            let python =
                resolve_python_exe_for_project(&run_cfg.python_exe, &project_root, &env_map)
                    .map(|path| path.to_string_lossy().into_owned())
                    .unwrap_or_else(|| run_cfg.python_exe.clone());
            let (mut files, _, _) = supervisor::discover_run_files(
                &run_cfg,
                &fixture_discovery_cfg,
                ephemeral_base_dir.as_ref().map(EphemeralConfigDir::path),
                &env_map,
                &python,
            )?;
            files.retain(|file| file_selected(&file.rel_path));
            let groups = if has_worker_groups {
                let mut search = effective_discovery.config.source_roots.clone();
                search.extend_from_slice(&effective_discovery.extra_pythonpath);
                worker_groups::collect_worker_groups(&project_root, &files, &search)
            } else {
                worker_groups::WorkerGroups::new()
            };
            lifecycles.add_package_fixtures(&project_root, &files, &tree, &groups);
            if include_module_fixtures {
                lifecycles.add_module_fixtures(&files, &graph);
            }
        }
        lifecycles
    };
    let (impact_opt, selected_files) = if opts.tia {
        let precomputed_tia_diff =
            if joint_collection && !matches!(precomputed_tia_diff, Some(Err(_))) {
                Some(Err(
                    "pytest collection hook requires the complete selection".to_owned(),
                ))
            } else if ambient_changed && !matches!(precomputed_tia_diff, Some(Err(_))) {
                Some(Err(
                    "ambient runtime environment changed or could not be verified".to_owned(),
                ))
            } else {
                precomputed_tia_diff
            };
        let (changed_specs, imp): (Vec<ChangedFileSpec>, ImpactResult) = match precomputed_tia_diff
        {
            Some(Ok(specs)) => {
                let impact = graph.compute_run_impact(
                    &specs,
                    run_cfg.tier,
                    deletion_base.as_ref().map(|b| b as &dyn TreeSource),
                );
                (specs, impact)
            }
            Some(Err(reason)) => {
                // Fail closed whenever git diff / merge-base cannot be computed
                // (e.g. shallow clone missing base ref) instead of selecting 0 tests.
                let mut fallback =
                    graph.compute_impact_with_symbols(&[], ConfidenceTier::FullVerified);
                fallback.full_fallback_reasons = vec![reason];
                (Vec::new(), fallback)
            }
            None => unreachable!("precomputed_tia_diff is always Some when opts.tia"),
        };
        let impacted_set: BTreeSet<String> = imp
            .impacted
            .iter()
            .map(|i| normalize_rel_path(&i.test_file))
            .collect();
        let mut files: BTreeSet<String> = impacted_set
            .iter()
            .filter(|rel| discovered_paths.contains(*rel))
            .cloned()
            .collect();
        for (alias_rel, canon_opt) in &unindexed_alias_targets {
            match canon_opt {
                Some(canon_rel) => {
                    if impacted_set.contains(canon_rel) || impacted_set.contains(alias_rel) {
                        files.insert(alias_rel.clone());
                    }
                }
                None => {
                    // External symlink or unindexed target absent from `InMemoryTree`: include
                    // conservatively so cold/strict TIA never drops an unanalyzed test alias.
                    files.insert(alias_rel.clone());
                }
            }
        }
        // Safety net for test files with 0 static `def test_*` functions, doctest modules,
        // gitignored generated tests, explicit targets outside `testpaths`, or preserved symlink
        // aliases whose zero-static canonical target or lexical directory context is reachable:
        let zero_static: Vec<String> = discovered_paths
            .into_iter()
            .filter(|rel| {
                !unindexed_alias_targets.contains_key(rel) && !graph.tests_by_file.contains_key(rel)
            })
            .collect();
        let unresolved_aliases: Vec<(&String, &String)> = unindexed_alias_targets
            .iter()
            .filter_map(|(alias_rel, canon_opt)| {
                let canon_rel = canon_opt.as_ref()?;
                (!files.contains(alias_rel)).then_some((alias_rel, canon_rel))
            })
            .collect();
        if !zero_static.is_empty() || !unresolved_aliases.is_empty() {
            if imp.effective_tier == ConfidenceTier::FullVerified {
                files.extend(zero_static);
                for (alias_rel, _) in unresolved_aliases {
                    files.insert(alias_rel.clone());
                }
            } else {
                let excluded_set: BTreeSet<&str> = imp
                    .excluded_changed_files
                    .iter()
                    .map(String::as_str)
                    .collect();
                let active_changed_specs: Vec<ChangedFileSpec> = changed_specs
                    .iter()
                    .filter(|s| !excluded_set.contains(normalize_rel_path(&s.path).as_str()))
                    .cloned()
                    .collect();
                let reachable = reverse_reachable_from_changes(&graph, &active_changed_specs);
                for rel in zero_static {
                    // Direct text targets can bypass the configured doctest glob.
                    // Their examples can still import a changed Python helper.
                    if reachable.contains(&rel)
                        || (!rel.ends_with(".py")
                            && !discovered_speculative_custom.contains(&rel)
                            && !active_changed_specs.is_empty())
                    {
                        files.insert(rel);
                    }
                }
                for (alias_rel, canon_rel) in unresolved_aliases {
                    let zero_static_canon_hit = !graph.tests_by_file.contains_key(canon_rel)
                        && reachable.contains(canon_rel);
                    if zero_static_canon_hit
                        || lexical_alias_context_impacted(alias_rel, canon_rel, &reachable)
                    {
                        files.insert(alias_rel.clone());
                    }
                }
            }
        }
        files.retain(|file| file_selected(file));
        fixture_lifecycles.include_siblings(&mut files);
        // Feed the same selectors to collection, cache lookup, fallback runs
        // and trace merging. A partial file cannot replace sibling traces.
        for (file, impacted) in &imp.selected_nodeids_by_file {
            if !files.contains(file) || fixture_lifecycles.root(file).is_some() {
                continue;
            }
            let mut selectors = impacted.clone();
            for previous in [
                resolved_targets.explicit_nodeids_by_file.get(file),
                run_cfg
                    .explicit_nodeids_by_file
                    .as_ref()
                    .and_then(|map| map.get(file)),
            ]
            .into_iter()
            .flatten()
            {
                selectors = intersect_nodeid_selectors(previous, &selectors);
            }
            if selectors.is_empty() {
                files.remove(file);
            } else {
                resolved_targets
                    .explicit_nodeids_by_file
                    .insert(file.clone(), selectors);
            }
        }
        (Some(imp), files)
    } else {
        discovered_paths.retain(|file| file_selected(file));
        (None, discovered_paths)
    };
    let effective_speculative_custom = run_cfg
        .speculative_custom_files
        .clone()
        .unwrap_or(discovered_speculative_custom);

    // 2. Compute BLAKE3 cache keys strictly across selected test files (avoiding full-suite
    //    closure walks during incremental `--tia --cache` runs).
    let t_cas_lookup = Instant::now();
    let effective_tier = impact_opt
        .as_ref()
        .map_or(run_cfg.tier, |i| i.effective_tier);
    let checkout_id = canonical_checkout_id(&project_root);
    let selected_file_set: BTreeSet<String> = selected_files.iter().cloned().collect();
    // Include portable interpreter + site-packages + user-site metadata, marker/keyword
    // filters, explicit pytest config file contents, and extra pytest args in the CAS env
    // fingerprint so different virtualenvs/plugins/flags never collide. Fails closed (disables
    // CAS reads and seeding) when the interpreter environment or explicit config cannot be
    // fingerprinted soundly.
    let workspace = ((graph.has_isolated_workspace() || cold_project.is_some()) && !use_daemon)
        .then_some(&pyrn_cfg);
    let auth_cfg_digest = compute_authoritative_config_digest(
        base_config_tree_opt.as_ref().unwrap_or(&tree),
        workspace,
    );
    let auth_base_dir_for_fp = ephemeral_base_dir.as_ref().map(EphemeralConfigDir::path);
    let mut scoped_verify_outputs = BTreeSet::new();
    let runtime_fp_opt = if opts.cache
        && !run_cfg.collect_only
        && (!use_daemon || daemon_startup_contract.is_some())
    {
        let indexed_repo_files: BTreeSet<String> =
            tree.paths().iter().map(|p| normalize_rel_path(p)).collect();
        let requested_outputs = &pyrn_cfg.verify_cache_output_paths;
        let verified_outputs = if !opts.daemon
            && run_cfg.role == SlotRole::Verify
            && (!opts.tia || has_auth_base_cfg)
            && env_fp::env_get(&effective_interp_env, "PYTHONPATH").is_none_or(str::is_empty)
            && requested_outputs.iter().all(|path| {
                !indexed_repo_files.contains(path)
                    && env_fp::is_regular_verify_cache_output(&project_root, path)
                    && is_gitignored_verify_cache_output(&project_root, path)
            }) {
            requested_outputs.iter().cloned().collect()
        } else {
            BTreeSet::new()
        };
        let computed = compute_runtime_env_fingerprint_with_auth_base(
            &project_root,
            auth_base_dir_for_fp,
            &run_cfg.python_exe,
            run_cfg.config_file.as_deref(),
            &run_cfg.extra_pytest_args,
            &effective_interp_env,
            Some(&indexed_repo_files),
            &verified_outputs,
            workspace,
        );
        if let Some((evidence, runtime_fp)) = computed {
            let interp_fp = evidence.interpreter;
            if use_daemon && evidence.opaque_startup {
                eprintln!(
                    "pyrn warning: --cache disabled for this warm daemon because Python startup code can retain unobserved state across runs."
                );
                None
            } else {
                if evidence.scoped_verify_results {
                    scoped_verify_outputs = verified_outputs;
                }
                Some((interp_fp, runtime_fp))
            }
        } else {
            eprintln!(
                "pyrn warning: --cache disabled (fail-closed) because the Python runtime environment could not be fingerprinted for '{}'; check PYTHONHOME, executable .pth files, or Windows Store AppExecAlias venvs (run `pyrn doctor --repo .` for details).",
                run_cfg.python_exe
            );
            None
        }
    } else {
        None
    };
    let mut metadata_root_watch = if let Some((interp_fp, _)) = &runtime_fp_opt
        && !scoped_verify_outputs.is_empty()
    {
        directory_inventory::MetadataRootWatch::start(
            &project_root,
            &interp_fp.resolved_python_exe,
            &scoped_verify_outputs,
        )
        .await
    } else {
        None
    };
    let mut directory_inventories = if opts.cache && !run_cfg.collect_only && !use_daemon {
        directory_inventory::DirectoryInventories::observe_before_run(
            &project_root,
            &selected_file_set,
            &graph,
            &dynamic_idx,
            metadata_root_watch.is_some(),
            run_cfg.role == SlotRole::Verify
                && (graph.is_django_project
                    || env_fp::env_get(&env_map, "PYTEST_PLUGINS").is_some()
                    || graph.py_files.iter().any(|(path, p)| {
                        path.ends_with("conftest.py")
                            && p.hook_symbols.iter().any(|h| h == "pytest_configure")
                    })),
        )
    } else {
        // A persistent worker can already hold state derived from an earlier directory listing.
        directory_inventory::DirectoryInventories::default()
    };
    if !directory_inventories.verified_metadata_root_absence() {
        metadata_root_watch = None;
    }
    let interpreter_prefix = if opts.cache
        && !run_cfg.collect_only
        && !use_daemon
        && graph
            .py_files
            .values()
            .any(|parsed| !parsed.interpreter_prefix_lines.is_empty())
    {
        probe_interpreter_prefix(&project_root, &run_cfg.python_exe, &effective_interp_env).await
    } else {
        None
    };
    let mut all_key_records = graph.compute_cache_keys_with_metadata_inventories(
        &selected_file_set,
        &env_map,
        effective_tier,
        interpreter_prefix.as_deref(),
        directory_inventories.verified_metadata_root_absence(),
        &directory_inventories.verified_metadata_inventories(
            &selected_file_set,
            &graph,
            run_cfg.role,
        ),
    );
    apply_checkout_scoping_to_test_keys(
        &mut all_key_records,
        &graph,
        &dynamic_idx,
        effective_tier,
        &checkout_id,
    );
    let mut selected_key_records: Vec<TestCacheKeyRecord> = all_key_records
        .into_iter()
        .filter(|r| selected_files.contains(&r.file_path))
        .filter(|r| resolved_targets.allows_static_nodeid(&r.file_path, &r.nodeid))
        .filter(|r| {
            run_cfg
                .explicit_nodeids_by_file
                .as_ref()
                .is_none_or(|caller_map| {
                    caller_map.get(&r.file_path).is_some_and(|sels| {
                        sels.iter().any(|sel| {
                            !sel.contains('[') && nodeid_matches_selector(&r.nodeid, sel)
                        })
                    })
                })
        })
        .collect();
    if opts.cache && !run_cfg.collect_only {
        directory_inventories.bind_keys(&mut selected_key_records, &dynamic_idx, &graph);
    }

    let tests_selected = selected_key_records.len();
    let tests_tainted = selected_key_records
        .iter()
        .filter(|r| r.safety.is_tainted())
        .count();
    let top_taint_reasons = if opts.cache && tests_tainted > 0 {
        collect_top_taint_reasons(&selected_key_records, 3)
    } else {
        Vec::new()
    };

    let cas_env_fp_opt = runtime_fp_opt.as_ref().map(|(_, runtime_fp)| {
        compute_cas_env_fingerprint(
            &graph.env_fingerprint,
            runtime_fp,
            &auth_cfg_digest,
            run_cfg.markers.as_deref(),
            run_cfg.keyword.as_deref(),
        )
    });
    let collection_env_fp_opt = cas_env_fp_opt.as_deref().and_then(|cas_env_fp| {
        if run_cfg.collect_only
            || run_cfg.last_failed
            || effective_discovery.doctest_modules
            || !scoped_verify_outputs.is_empty()
        {
            return None;
        }
        compute_collection_env_fingerprint(
            &project_root,
            auth_base_dir_for_fp,
            base_config_tree_opt.as_ref(),
            &tree,
            &graph,
            &pyrn_cfg,
            cas_env_fp,
            run_cfg.config_file.as_deref(),
            &run_cfg.extra_pytest_args,
            &env_map,
            &selected_files,
        )
    });

    let has_per_file_selector = |file: &str| -> bool {
        resolved_targets
            .explicit_nodeids_by_file
            .get(file)
            .is_some_and(|v| !v.is_empty())
            || run_cfg
                .explicit_nodeids_by_file
                .as_ref()
                .and_then(|m| m.get(file))
                .is_some_and(|v| !v.is_empty())
    };
    let lifecycle_file_cacheable =
        |file: &str| !run_cfg.last_failed && !run_cfg.failed_first && !has_per_file_selector(file);

    let file_collection_keys: BTreeMap<String, FileCollectionKeyRecord> =
        if collection_env_fp_opt.is_some() {
            let mut keys = compute_file_collection_keys_parallel(
                &graph,
                &selected_files,
                &env_map,
                effective_tier,
                &checkout_id,
            );
            // Empty collection entries do not carry per-test inventory proof.
            keys.retain(|file, _| {
                dynamic_idx
                    .by_test_file
                    .get(file)
                    .is_none_or(|deps| deps.listed_dirs.is_empty())
            });
            keys
        } else {
            BTreeMap::new()
        };

    // 3. Look up verified passing (`outcome == "passed"`) non-tainted cache hits and build a
    //    STRICT NEGATIVE SKIP-LIST (`exclude_by_file`) rather than a positive allowlist.
    //    This guarantees inherited `unittest.TestCase` methods and `pytest_generate_tests`
    //    items are NEVER silently dropped!
    let mut cached_records: Vec<TestRecord> = Vec::new();
    let mut cached_base_nodeids: BTreeSet<String> = BTreeSet::new();
    let mut exclude_by_file: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut static_total_by_file: BTreeMap<String, usize> = BTreeMap::new();
    let mut static_cached_by_file: BTreeMap<String, usize> = BTreeMap::new();
    let mut key_by_base_nodeid: BTreeMap<String, TestCacheKeyRecord> = BTreeMap::new();
    let mut lifecycle_hit_records = Vec::new();

    // Running a subset changes session.items and can separate tests that
    // share state through a group assigned during collection. Do not seed or
    // use partial results even if the passing file appears independent.
    let mut cas_opt = if cas_env_fp_opt.is_some() && !joint_collection {
        match open_cas_cache_recovering(&layout.cas_db_path) {
            Ok(cas) => Some(cas),
            Err(err) => {
                eprintln!(
                    "pyrn warning: unable to open CAS cache '{}' ({err:#}); continuing without cache.",
                    layout.cas_db_path.display()
                );
                None
            }
        }
    } else {
        None
    };

    // When TIA fails closed to `FullVerified` (unmapped non-Python file, global trigger, or git
    // diff failure), bypass CAS reads so 100% of selected tests execute cold and cannot serve
    // stale hits from before an untracked external file changed; fresh results are still seeded.
    let boot_absence_changed = selected_files
        .iter()
        .filter_map(|file| dynamic_idx.by_test_file.get(file))
        .any(|file| !file.boot_absent_assets.is_subset(&verified_boot_absence));
    let bypass_cas_reads = boot_absence_changed
        || impact_opt.as_ref().is_some_and(|i| {
            i.effective_tier == ConfidenceTier::FullVerified && !i.full_fallback_reasons.is_empty()
        });
    let cas_reads_bypassed =
        opts.cache && !run_cfg.collect_only && (bypass_cas_reads || cas_opt.is_none());

    if let (Some(cas), Some(cas_env_fp)) = (cas_opt.as_mut(), cas_env_fp_opt.as_deref())
        && !bypass_cas_reads
    {
        let lifecycle_keys = fixture_lifecycles.cache_keys(
            &selected_files,
            &selected_key_records,
            lifecycle_file_cacheable,
            |_| true,
        );
        let cacheable_keys: Vec<String> = selected_key_records
            .iter()
            .filter(|r| !r.safety.is_tainted())
            .filter_map(|r| fixture_lifecycles.cache_key(r, &lifecycle_keys))
            .map(str::to_owned)
            .collect();

        let hits = cas.lookup_passing_hits(
            run_cfg.role,
            &graph.project_fingerprint,
            cas_env_fp,
            &cacheable_keys,
            true,
        )?;

        for rec in selected_key_records {
            *static_total_by_file
                .entry(rec.file_path.clone())
                .or_insert(0) += 1;
            if !rec.safety.is_tainted()
                && let Some(hit) = fixture_lifecycles
                    .cache_key(&rec, &lifecycle_keys)
                    .and_then(|key| hits.get(key))
            {
                *static_cached_by_file
                    .entry(rec.file_path.clone())
                    .or_insert(0) += 1;
                cached_base_nodeids.insert(rec.nodeid.clone());
                exclude_by_file
                    .entry(rec.file_path.clone())
                    .or_default()
                    .push(rec.nodeid.clone());
                cached_records.push(TestRecord {
                    nodeid: rec.nodeid.clone(),
                    outcome: TestOutcome::Cached,
                    setup_ms: 0.0,
                    call_ms: 0.0,
                    teardown_ms: 0.0,
                    total_ms: 0.0,
                    worker_id: "cas-cache".to_owned(),
                    lane: ResourceLane::Hermetic,
                    fast_path: true,
                    attempts: 0,
                    longrepr: Some(format!("CAS hit (saved {:.1}ms)", hit.duration_ms)),
                });
                if fixture_lifecycles.contains_test(&rec) {
                    lifecycle_hit_records.push(rec);
                }
                continue;
            }
            key_by_base_nodeid.insert(rec.nodeid.clone(), rec);
        }
    } else {
        for rec in selected_key_records {
            *static_total_by_file
                .entry(rec.file_path.clone())
                .or_insert(0) += 1;
            key_by_base_nodeid.insert(rec.nodeid.clone(), rec);
        }
    }

    // 3b. Look up verified file-level empty-collection hits (`collection_empty_cache`) for
    //     pure-static files without per-file nodeid selectors or passing `test_cache` hits.
    let mut empty_cached_by_file: BTreeMap<String, usize> = BTreeMap::new();
    if let (Some(cas), Some(coll_env_fp)) = (cas_opt.as_mut(), collection_env_fp_opt.as_deref())
        && !bypass_cas_reads
        && !run_cfg.collect_only
        && !run_cfg.last_failed
    {
        let mut lookup_keys: Vec<String> = Vec::new();
        let mut key_to_files: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (file, rec) in &file_collection_keys {
            if !rec.pure_static_collection_surface
                || has_per_file_selector(file)
                || fixture_lifecycles.root(file).is_some()
                || static_cached_by_file.get(file).copied().unwrap_or(0) > 0
            {
                continue;
            }
            lookup_keys.push(rec.cache_key.clone());
            key_to_files
                .entry(rec.cache_key.clone())
                .or_default()
                .push(file.clone());
        }
        if !lookup_keys.is_empty() {
            let empty_hits = cas.lookup_empty_collection_hits(
                run_cfg.role,
                &graph.project_fingerprint,
                coll_env_fp,
                &lookup_keys,
                true,
            )?;
            for (k, entry) in empty_hits {
                if let Some(files) = key_to_files.get(&k) {
                    for f in files {
                        empty_cached_by_file.insert(f.clone(), entry.deselected_count);
                    }
                }
            }
        }
    }

    // Build dynamic base-nodeid inventory per file from persisted traces so mixed files with
    // inherited/generated items NEVER get skipped as "100% cached" on Run 2!
    let cas_lookup_ms = t_cas_lookup.elapsed().as_millis() as u64;
    let mut dynamic_bases_by_file: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for tr in dynamic_idx.by_nodeid.values() {
        let f = normalize_rel_path(&tr.file_path);
        dynamic_bases_by_file
            .entry(f)
            .or_default()
            .insert(base_nodeid(&tr.nodeid));
    }

    // Decide which selected files STILL need pytest execution:
    // A file may only be skipped completely if:
    //   (1) it has a verified `collection_empty_cache` hit (pure-static collection surface), OR
    //   (2) `--cache` is enabled, AND it has >= 1 static AST test node AND 100% of its static AST
    //       test nodes hit CAS, AND its source has no custom subclassed `Test*` classes or dynamic
    //       test generators, AND every dynamically observed base nodeid for this file is in CAS hits!
    let mut files_to_run = Vec::new();
    for file in &selected_files {
        if empty_cached_by_file.contains_key(file) {
            continue;
        }
        let static_total = static_total_by_file.get(file).copied().unwrap_or(0);
        let static_cached = static_cached_by_file.get(file).copied().unwrap_or(0);
        let all_static_cached = opts.cache
            && !run_cfg.collect_only
            && static_total > 0
            && static_cached == static_total;

        let all_target_selectors_cached = resolved_targets
            .explicit_nodeids_by_file
            .get(file)
            .is_none_or(|sels| {
                sels.iter().all(|sel| {
                    !sel.contains('[')
                        && cached_base_nodeids
                            .iter()
                            .any(|nid| nodeid_matches_selector(nid, sel))
                })
            });
        let all_caller_selectors_cached = run_cfg
            .explicit_nodeids_by_file
            .as_ref()
            .and_then(|m| m.get(file))
            .is_none_or(|sels| {
                sels.iter().all(|sel| {
                    !sel.contains('[')
                        && cached_base_nodeids
                            .iter()
                            .any(|nid| nodeid_matches_selector(nid, sel))
                })
            });

        let may_have_non_static = tree
            .get(file)
            .and_then(|b| std::str::from_utf8(b).ok())
            .is_none_or(|src| {
                file_may_have_non_static_tests(src)
                    || (effective_discovery.doctest_modules
                        && (src.contains(">>>")
                            || src.contains("__test__")
                            || src.contains("__doc__")))
            });

        let has_uncached_dynamic = dynamic_bases_by_file.get(file).is_some_and(|bases| {
            bases.iter().any(|b| {
                resolved_targets.matches_dynamic_base(file, b) && !cached_base_nodeids.contains(b)
            })
        });

        if all_static_cached
            && all_target_selectors_cached
            && all_caller_selectors_cached
            && !may_have_non_static
            && !has_uncached_dynamic
        {
            continue;
        }
        files_to_run.push(file.clone());
    }

    // One miss (or a file that still needs collection) requires real execution of all
    // selected siblings. Pytest must see the same item set at setup and teardown.
    if !lifecycle_hit_records.is_empty() {
        let mut required_files: BTreeSet<String> = files_to_run.into_iter().collect();
        fixture_lifecycles.include_siblings(&mut required_files);
        for rec in lifecycle_hit_records {
            if required_files.contains(&rec.file_path) {
                cached_base_nodeids.remove(&rec.nodeid);
                key_by_base_nodeid.insert(rec.nodeid.clone(), rec);
            }
        }
        exclude_by_file.retain(|_, members| {
            members.retain(|nodeid| cached_base_nodeids.contains(nodeid));
            !members.is_empty()
        });
        files_to_run = required_files.into_iter().collect();
        cached_records.retain(|rec| cached_base_nodeids.contains(&rec.nodeid));
    }

    let mut cached_count = cached_records.len();
    let mut empty_cached_count = empty_cached_by_file.len();
    let mut empty_cached_deselected: usize = empty_cached_by_file.values().sum();

    // All-hit requests have no Run reply to attest the daemon's current workers.
    let all_cached_daemon = use_daemon && files_to_run.is_empty() && !selected_files.is_empty();
    let daemon_cache_receipt = if all_cached_daemon && (cached_count > 0 || empty_cached_count > 0)
    {
        match daemon::daemon_audit_status(
            &project_root,
            &run_cfg.python_exe,
            run_cfg.role,
            run_cfg.cache_dir.as_deref(),
        )
        .await
        {
            Ok(DaemonResponse::Status {
                daemon_runtime_env_fp,
                startup_contract,
                ..
            }) if startup_contract == daemon_default_contract => daemon_runtime_env_fp,
            _ => None,
        }
    } else {
        daemon_status_rt_fp.clone()
    };
    if all_cached_daemon
        && runtime_fp_opt.as_ref().is_none_or(|(_, client_rt_fp)| {
            daemon_cache_receipt.as_deref() != Some(client_rt_fp.as_str())
        })
    {
        files_to_run = selected_files.iter().cloned().collect();
        exclude_by_file.clear();
        cached_records.clear();
        cached_base_nodeids.clear();
        empty_cached_by_file.clear();
        cached_count = 0;
        empty_cached_count = 0;
        empty_cached_deselected = 0;
    }

    let item_scope = item_checks::Scope {
        env: &env_map,
        prefix: interpreter_prefix.as_deref(),
        inventory: &directory_inventories,
        checkout: &checkout_id,
        lifecycle: &fixture_lifecycles,
    };
    let mut item_permits = BTreeMap::new();
    let mut discarded_item_evidence = false;
    let mut untraced_permanently_tainted_files: BTreeSet<String> = BTreeSet::new();
    let mut session_veto_can_stop_trace = false;
    // 4. Execute ONLY files with uncached or potentially non-static tests (skipping workers
    //    completely when 100% of selected files are provably cached!).
    let emit_ndjson_after = run_cfg.ndjson;
    let mut streamed_live_ndjson = false;
    let mut report = if files_to_run.is_empty() {
        let mode_label = if use_daemon {
            "warm-daemon+cas"
        } else {
            "cold+cas"
        };
        let mut rep = empty_report(
            mode_label,
            run_cfg.role,
            effective_tier,
            0,
            "all_cached",
            t_total.elapsed().as_millis() as u64,
            0,
        );
        rep.tests_selected = tests_selected;
        rep.tests_cached = cached_count;
        rep.tests_tainted = tests_tainted;
        rep.deselected = empty_cached_deselected;
        rep.empty_collection_cached = empty_cached_count;
        rep.tia_parse_ms = tia_parse_ms;
        rep.tia_graph_ms = tia_graph_ms;
        rep.trace_load_ms = trace_load_ms;
        rep.cas_lookup_ms = cas_lookup_ms;
        if use_daemon {
            rep.daemon_marker_selection = daemon_marker_contract.clone();
            rep.daemon_startup_contract = daemon_startup_contract.clone();
            rep.daemon_runtime_env_fp = daemon_cache_receipt;
        }
        rep.results = cached_records;
        rep.results.sort_by(|a, b| a.nodeid.cmp(&b.nodeid));
        rep
    } else {
        let mut exec_cfg = run_cfg.clone();
        if use_daemon {
            // Send raw client overrides so the daemon merges its startup `-m`, `-c`, and `--`
            // defaults once and attests the effective contract back on `RunReport`.
            exec_cfg.markers = orig_client_markers.clone();
            exec_cfg.config_file = orig_client_config_file.clone();
            exec_cfg.extra_pytest_args = orig_client_extra_args.clone();
        }
        // On cold runs, pass the exact resolved absolute interpreter path and environment
        // overrides that were fingerprinted so worker execution always matches the CAS key.
        if !use_daemon {
            exec_cfg.metadata_root_watch = directory_inventories.verified_metadata_root_absence();
            if let Some((ref interp_fp, _)) = runtime_fp_opt {
                exec_cfg.python_exe = interp_fp.resolved_python_exe.to_string_lossy().into_owned();
            }
            exec_cfg.env_overrides = combined_overrides.clone();
            if collection_env_fp_opt.is_some() {
                let pure_set: BTreeSet<String> = files_to_run
                    .iter()
                    .filter(|f| {
                        !has_per_file_selector(f)
                            && fixture_lifecycles.root(f).is_none()
                            && file_collection_keys
                                .get(*f)
                                .is_some_and(|r| r.pure_static_collection_surface)
                    })
                    .cloned()
                    .collect();
                if !pure_set.is_empty() {
                    if !run_cfg.failed_first {
                        let empty_cands: BTreeSet<String> = pure_set
                            .iter()
                            .filter(|f| {
                                likely_empty_under_selector(
                                    &graph,
                                    f,
                                    run_cfg.markers.as_deref(),
                                    run_cfg.keyword.as_deref(),
                                )
                            })
                            .cloned()
                            .collect();
                        if !empty_cands.is_empty() {
                            exec_cfg.priority_empty_candidates = Some(empty_cands);
                        }
                    }
                    exec_cfg.pure_static_collection_files = Some(pure_set);
                }
            }
        }
        // `OPT-8`: On a cold `--cache` seed run with zero skipped files (`!opts.tia` and all
        // selected files must run), preserve `run_cfg.targets` directly so `execute_cold_run`
        // walks testpaths once instead of paying `2 * N` individual `fs::canonicalize` calls.
        let keep_original_targets = !opts.tia
            && cached_count == 0
            && empty_cached_count == 0
            && files_to_run.len() == selected_files.len();
        if keep_original_targets {
            exec_cfg.targets = run_cfg.targets.clone();
        } else {
            exec_cfg.targets = files_to_run
                .iter()
                .flat_map(
                    |file| match resolved_targets.explicit_nodeids_by_file.get(file) {
                        Some(sels) if !sels.is_empty() => sels.clone(),
                        _ => vec![file.clone()],
                    },
                )
                .collect();
        }
        let effective_explicit_init_paths = run_cfg
            .explicit_init_paths
            .clone()
            .unwrap_or_else(|| supervisor::explicit_init_paths_from_resolved(&resolved_targets));
        exec_cfg.tier = effective_tier;
        exec_cfg.speculative_custom_files = Some(effective_speculative_custom.clone());
        exec_cfg.explicit_init_paths = Some(effective_explicit_init_paths.clone());
        exec_cfg.explicit_nodeids_by_file = run_cfg.explicit_nodeids_by_file.as_ref().map(|map| {
            let run_set: BTreeSet<&str> = files_to_run.iter().map(String::as_str).collect();
            map.iter()
                .filter(|(k, _)| run_set.contains(k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        });
        let cache_only_no_explicit_trace =
            cas_opt.is_some() && !use_daemon && !run_cfg.trace && opts.trace_out.is_none();
        let stop_trace_on_session_veto =
            cache_only_no_explicit_trace && cached_count == 0 && empty_cached_count == 0;
        let has_empty_candidate = has_empty_collection_candidate(&graph, &exec_cfg);
        let permanently_tainted_files =
            if cache_only_no_explicit_trace && !run_cfg.collect_only && opts.trace_in.is_none() {
                collect_permanently_tainted_files(
                    &graph,
                    &files_to_run,
                    &key_by_base_nodeid,
                    exec_cfg.pure_static_collection_files.as_ref(),
                    has_empty_candidate,
                )
            } else {
                BTreeSet::new()
            };
        untraced_permanently_tainted_files = permanently_tainted_files;
        let all_remaining_permanently_tainted = !files_to_run.is_empty()
            && !key_by_base_nodeid.is_empty()
            && untraced_permanently_tainted_files.len() == files_to_run.len()
            && !has_empty_candidate;
        // An existing trace may carry stronger backend guarantees, and a
        // pure collection candidate can still seed a verified empty result.
        // Keep `&& !opts.tia` here so 100%-tainted `--tia --cache` runs without a
        // session veto still emit repo-only traces via `\0skip-call-monitoring:v1`.
        let skip_seed_trace = stop_trace_on_session_veto
            && !opts.tia
            && !run_cfg.collect_only
            && opts.trace_in.is_none()
            && all_remaining_permanently_tainted;
        if cas_opt.is_some() && !skip_seed_trace {
            exec_cfg.trace = true;
            exec_cfg.trace_symbols = true;
            exec_cfg.reflect_symbol_lines = Some(BTreeMap::new());
        }
        if exec_cfg.trace {
            if all_remaining_permanently_tainted && cache_only_no_explicit_trace && !opts.tia {
                // Warm `--cache` runs with speculative hits still verify audit callbacks
                // without arming sys.monitoring or shipping line-level reflection plans.
                exec_cfg
                    .reflect_symbol_lines
                    .get_or_insert_with(BTreeMap::new)
                    .insert("\0skip-monitoring:v1".to_owned(), Vec::new());
            } else {
                extend_trace_plan(&mut exec_cfg, &graph, use_daemon, cold_project.is_some());
                if all_remaining_permanently_tainted && cache_only_no_explicit_trace {
                    // `--tia --cache` runs emit repo-only traces marked
                    // `call_monitoring_skipped` so TIA selection stays fail-closed
                    // without per-call `CALL` overhead.
                    exec_cfg
                        .reflect_symbol_lines
                        .get_or_insert_with(BTreeMap::new)
                        .insert("\0skip-call-monitoring:v1".to_owned(), Vec::new());
                }
            }
        }
        let can_stream_live = emit_ndjson_after && cached_count == 0 && empty_cached_count == 0;
        exec_cfg.ndjson = can_stream_live;

        let auth_base_dir_arg = ephemeral_base_dir.as_ref().map(EphemeralConfigDir::path);
        let exclude_arg = (!exclude_by_file.is_empty()).then_some(&exclude_by_file);
        if !use_daemon
            && !bypass_cas_reads
            && !emit_ndjson_after
            && !opts.tia
            && !skip_seed_trace
            && item_checks::supported(&exec_cfg)
            && let (Some(cas), Some(fp)) = (cas_opt.as_ref(), cas_env_fp_opt.as_deref())
        {
            item_permits =
                item_scope.checks(&graph, &dynamic_idx, &key_by_base_nodeid, cas, fp, |file| {
                    lifecycle_file_cacheable(file) && !exclude_by_file.contains_key(file)
                });
            if !item_permits.is_empty()
                && let Some(lines) = exec_cfg.reflect_symbol_lines.as_mut()
            {
                lines.insert("\0item-inputs:v1".to_owned(), Vec::new());
            }
        }
        if exec_cfg.trace
            && cache_only_no_explicit_trace
            && !opts.tia
            && !skip_seed_trace
            && !all_remaining_permanently_tainted
            && !run_cfg.collect_only
            && opts.trace_in.is_none()
            && item_permits.values().all(|permit| permit == "capture")
            && let Some(lines) = exec_cfg.reflect_symbol_lines.as_mut()
        {
            lines.insert("\0suspend-tainted-tail:v1".to_owned(), Vec::new());
        }
        let mut rep = if use_daemon {
            let (r, streamed) = daemon::execute_via_daemon_with_cache_hits_defer_finish(
                &exec_cfg,
                exclude_arg,
                cached_count > 0 || empty_cached_count > 0,
            )
            .await?;
            streamed_live_ndjson = streamed;
            verify_daemon_marker_contract(&r, daemon_marker_contract.as_ref())?;
            verify_daemon_startup_contract(&r, daemon_startup_contract.as_ref())?;
            if !exec_cfg.trace {
                mark_daemon_untraced_if_running(&layout, &project_root, &run_cfg).await;
            }
            r
        } else if can_stream_live {
            let (r, streamed) = supervisor::execute_cold_run_with_exclusions_defer_finish(
                &exec_cfg,
                exclude_arg,
                raw_auth_base_cfg.as_ref(),
                auth_base_dir_arg,
                Some(&graph),
            )
            .await?;
            streamed_live_ndjson = streamed;
            r
        } else {
            let trace_for_seed_only = stop_trace_on_session_veto
                && item_permits.values().all(|permit| permit == "capture");
            session_veto_can_stop_trace |= trace_for_seed_only;
            let cache = supervisor::ColdCache {
                item_checks: (!item_permits.is_empty()).then_some(&item_permits),
                seed_sources: Some(&tree),
                trace_for_seed_only,
                untraced_tainted_files: (cache_only_no_explicit_trace
                    && !opts.tia
                    && !skip_seed_trace
                    && !all_remaining_permanently_tainted
                    && !untraced_permanently_tainted_files.is_empty()
                    && item_permits.values().all(|permit| permit == "capture"))
                .then_some(&untraced_permanently_tainted_files),
                skip_cov_reports: false,
            };
            supervisor::execute_cold_run_with_exclusions_and_auth_config(
                &exec_cfg,
                exclude_arg,
                raw_auth_base_cfg.as_ref(),
                auth_base_dir_arg,
                Some(&graph),
                cache,
            )
            .await?
        };

        // A late plugin change or a completion hook that needs the executed tests can invalidate
        // speculative hits. The daemon runtime must also match the client CAS fingerprint.
        // Re-run the selection without exclusions and preserve Pass 1 failures.
        let daemon_rt_fp_mismatch = use_daemon
            && runtime_fp_opt.as_ref().is_none_or(|(_, client_rt_fp)| {
                rep.daemon_runtime_env_fp.as_deref() != Some(client_rt_fp.as_str())
            });
        let late_hits = rep.tests_cached > 0;
        // A live assertion hit still ran through pytest's setup and teardown.
        // Only full executions can refresh the dependency index or seed a pass.
        let mut partial_gap = false;
        if late_hits {
            rep.traces.retain(|trace| {
                if trace.outcome != "cached" {
                    return true;
                }
                partial_gap |= !trace.taint_reasons.is_empty()
                    || trace.executed_symbols.contains(&trace.nodeid);
                false
            });
        }
        let incomplete_checks = late_hits
            && (partial_gap
                || rep.worker_restarts != 0
                || !rep.trace_symbols_verified
                || !rep.trace_reflect_lines_verified
                || rep.session_finalization_required != Some(false)
                || !rep.collection_errors.is_empty());
        let pass1_session_vetoed = rep.dynamic_plugin_registered
            || rep.unverified_audit_callback
            || rep.session_finalization_required == Some(true);
        if (incomplete_checks || pass1_session_vetoed || daemon_rt_fp_mismatch)
            && (cached_count > 0 || empty_cached_count > 0 || late_hits)
        {
            item_permits.clear();
            if let Some(log) = &exec_cfg.log_progress {
                log.fallback();
            }
            discarded_item_evidence = incomplete_checks;
            cached_base_nodeids.clear();
            exclude_by_file.clear();
            empty_cached_by_file.clear();
            let mut fallback_cfg = exec_cfg.clone();
            let skip_pass2_trace = pass1_session_vetoed && cache_only_no_explicit_trace;
            if skip_pass2_trace {
                fallback_cfg.trace = false;
                fallback_cfg.trace_symbols = false;
                fallback_cfg.reflect_symbol_lines = None;
                session_veto_can_stop_trace = true;
            } else if let Some(lines) = fallback_cfg.reflect_symbol_lines.as_mut() {
                lines.remove("\0item-inputs:v1");
                let had_skip_monitoring = lines.remove("\0skip-monitoring:v1").is_some();
                lines.remove("\0skip-call-monitoring:v1");
                lines.remove("\0suspend-tainted-tail:v1");
                if had_skip_monitoring && fallback_cfg.trace {
                    extend_trace_plan(
                        &mut fallback_cfg,
                        &graph,
                        use_daemon,
                        cold_project.is_some(),
                    );
                }
            }
            fallback_cfg.ndjson = false;
            fallback_cfg.pure_static_collection_files = None;
            fallback_cfg.priority_empty_candidates = None;
            fallback_cfg.targets = selected_files
                .iter()
                .flat_map(
                    |file| match resolved_targets.explicit_nodeids_by_file.get(file) {
                        Some(sels) if !sels.is_empty() => sels.clone(),
                        _ => vec![file.clone()],
                    },
                )
                .collect();
            fallback_cfg.explicit_nodeids_by_file = run_cfg.explicit_nodeids_by_file.clone();
            fallback_cfg.speculative_custom_files = Some(effective_speculative_custom);
            fallback_cfg.explicit_init_paths = Some(effective_explicit_init_paths);

            let pass2 = if use_daemon {
                let r = execute_via_daemon_with_exclusions(&fallback_cfg, None).await?;
                verify_daemon_marker_contract(&r, daemon_marker_contract.as_ref())?;
                verify_daemon_startup_contract(&r, daemon_startup_contract.as_ref())?;
                r
            } else {
                let pass2_cache = if !skip_pass2_trace && cache_only_no_explicit_trace {
                    session_veto_can_stop_trace = true;
                    supervisor::ColdCache {
                        seed_sources: Some(&tree),
                        trace_for_seed_only: true,
                        ..supervisor::ColdCache::default()
                    }
                } else {
                    supervisor::ColdCache::default()
                };
                supervisor::execute_cold_run_with_exclusions_and_auth_config(
                    &fallback_cfg,
                    None,
                    raw_auth_base_cfg.as_ref(),
                    auth_base_dir_arg,
                    Some(&graph),
                    pass2_cache,
                )
                .await?
            };
            let had_dyn_plugin = rep.dynamic_plugin_registered || pass2.dynamic_plugin_registered;
            rep = merge_fallback_run_reports(rep, pass2, run_cfg.reruns);
            rep.dynamic_plugin_registered = had_dyn_plugin;
            rep.tia_parse_ms = tia_parse_ms;
            rep.tia_graph_ms = tia_graph_ms;
            rep.trace_load_ms = trace_load_ms;
            rep.cas_lookup_ms = cas_lookup_ms;
            rep.tests_selected = tests_selected.max(rep.total_collected);
            rep.tests_cached = 0;
            rep.empty_collection_cached = 0;
            rep.tests_tainted = tests_tainted;
            rep.tier = effective_tier;
            rep
        } else {
            rep.tia_parse_ms = tia_parse_ms;
            rep.tia_graph_ms = tia_graph_ms;
            rep.trace_load_ms = trace_load_ms;
            rep.cas_lookup_ms = cas_lookup_ms;
            account_cached_results(
                &mut rep,
                tests_selected,
                cached_records,
                &mut cached_base_nodeids,
            );
            rep.tests_tainted = tests_tainted;
            rep.deselected += empty_cached_deselected;
            rep.empty_collection_cached = empty_cached_count;
            rep.tier = effective_tier;

            rep
        }
    };

    // Registration can be discovered after some test or empty-collection results arrived.
    // Preserve the run-wide gap in exported traces as well as the cache decisions.
    if report.unverified_audit_callback {
        for trace in &mut report.traces {
            let reason = "dynamic:unverified_audit_callback";
            if !trace.taint_reasons.iter().any(|taint| taint == reason) {
                trace.taint_reasons.push(reason.to_owned());
            }
        }
    }

    // Keys and exclusions use the tree captured before pytest starts. An edit can make a
    // genuine pass witness a different input, or make an exclusion skip a now-failing test.
    let mut inputs_unchanged = true;
    let metadata_root_stable = if let Some(watch) = metadata_root_watch {
        directory_inventory::DirectoryInventories::metadata_root_candidate_free(&project_root)
            && watch.finish().await
    } else {
        false
    };
    if let Some(dir) = directory_inventories.recheck_after_run(
        &project_root,
        &dynamic_idx,
        &graph,
        metadata_root_stable,
        report
            .results
            .iter()
            .filter(|record| record.outcome == TestOutcome::Cached)
            .map(|record| record.nodeid.as_str()),
    ) {
        bail!("listed directory '{dir}' changed during the run. Retry once inputs are stable");
    }
    if !metadata_root_stable {
        for trace in &mut report.traces {
            if std::mem::take(&mut trace.metadata_root_absent) {
                trace.listed_dirs.push(".".to_owned());
            }
        }
    }
    if let Some(path) = scoped_verify_outputs
        .iter()
        .find(|path| !env_fp::is_regular_verify_cache_output(&project_root, path))
    {
        if report.tests_cached > 0 || opts.tia {
            bail!("Verify cache output '{path}' changed kind or disappeared during the run");
        }
        inputs_unchanged = false;
    }
    if let Some(path) = verified_boot_absence
        .iter()
        .find(|path| !is_boot_asset_absent(&project_root, path))
    {
        if report.tests_cached > 0 || report.empty_collection_cached > 0 || opts.tia {
            bail!("boot asset '{path}' appeared during the run. Retry once inputs are stable");
        }
        inputs_unchanged = false;
    }
    if let Some(versions) = input_versions
        && (cas_opt.is_some() || opts.trace_out.is_some())
    {
        let mut outputs = effective_discovery.configured_report_outputs.clone();
        outputs.extend(discovery::hypothesis_storage_paths(&env_map));
        outputs.extend(run_cfg.report_outputs.iter().cloned());
        outputs.push(layout.project_dir.clone());
        outputs.push(layout.cas_db_path.clone());
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut state_file = layout.cas_db_path.clone().into_os_string();
            state_file.push(suffix);
            outputs.push(PathBuf::from(state_file));
        }
        if let Some(coverage_file) = env_fp::env_get(&env_map, "COVERAGE_FILE") {
            outputs.push(PathBuf::from(coverage_file));
        }
        let outputs = discovery::normalize_excluded_repo_rel_paths(&project_root, &outputs);
        let changed = versions
            .first_changed_path(&project_root, &tree, |path| {
                !path.ends_with(".py")
                    && !path.ends_with(".pyi")
                    && !graph.global_trigger_files.contains(path)
                    && !graph
                        .dir_watchers
                        .keys()
                        .any(|dir| listed_dir_contains(dir, path))
                    && ((discovery::is_excluded_report_output(path, &outputs)
                        && !graph.reverse_deps.contains_key(path)
                        && !report
                            .traces
                            .iter()
                            .any(|trace| trace_observes_path(trace, path)))
                        || is_sqlite_bookkeeping(path, &graph, &dynamic_idx, &report.traces))
            })
            .context("recheck project inputs used by the test cache")?;
        if let Some(path) = changed {
            if report.tests_cached > 0 || report.empty_collection_cached > 0 || opts.tia {
                bail!(
                    "project input '{path}' changed during the run. Retry once edits are complete so test selection and cache hits use the current inputs"
                );
            }
            inputs_unchanged = false;
            eprintln!(
                "pyrn warning: project input '{path}' changed during the run. Skipping cache and trace writes"
            );
        }
    }

    if !run_cfg.collect_only && inputs_unchanged {
        let mut lf_store = LastFailedStore::load_existing(&layout.last_failed_path, &project_root);
        let ran_partial_subset = opts.tia
            || !run_cfg.targets.is_empty()
            || run_cfg.markers.is_some()
            || run_cfg.keyword.is_some()
            || run_cfg.last_failed
            || run_cfg.maxfail.is_some_and(|n| n > 0)
            || run_cfg.explicit_nodeids_by_file.is_some();
        let real_results: Vec<TestRecord> = report
            .results
            .iter()
            .filter(|r| !scheduler::is_synthetic_teardown_nodeid(&r.nodeid))
            .cloned()
            .collect();
        lf_store.update_from_results_and_collection_errors(
            &real_results,
            &report.collection_errors,
            ran_partial_subset,
        );
        if ran_partial_subset {
            let mut clean_empty: Vec<String> = report.zero_test_files.clone();
            clean_empty.extend(
                empty_cached_by_file
                    .iter()
                    .filter(|(_, desel)| **desel == 0)
                    .map(|(f, _)| f.clone()),
            );
            if !clean_empty.is_empty() {
                lf_store.clear_clean_empty_files(&clean_empty, &report.collection_errors);
            }
        }
        lf_store.save(&layout.last_failed_path);
    }

    let mut effective_opt_cfg = run_cfg.clone();
    effective_opt_cfg.env_overrides = combined_overrides.clone();
    if let Some(ref eph) = ephemeral_base_dir {
        effective_opt_cfg.config_file = Some(
            PyrnConfig::detect_pytest_config_in_dir(eph.path())
                .unwrap_or_else(|| eph.path().join("pytest.ini")),
        );
    }
    let effective_option_tokens = collect_effective_pytest_option_tokens(&effective_opt_cfg);
    let item_filter_active =
        run_has_active_item_filter_with_tokens(&effective_opt_cfg, &effective_option_tokens);
    normalize_report_exit_code_and_errors(
        &mut report,
        &resolved_targets,
        &effective_opt_cfg,
        opts.tia,
    );
    let tia_zero_impact = is_tia_zero_impact_run(&report, impact_opt.as_ref(), item_filter_active);
    apply_empty_exit_code(
        &mut report,
        impact_opt.as_ref(),
        item_filter_active,
        empty_exit_code,
    );
    if emit_ndjson_after {
        finish_ndjson_stream(&report, &project_root, streamed_live_ndjson);
    }

    // 5. Seed ONLY verified all-passing, non-tainted base nodeid families back into CasTestCache!
    // In `--daemon` mode, verify the daemon pool's runtime env fingerprint, startup values for
    // every observed env var (captured before test-local `monkeypatch.setenv` mutations), and
    // import-tracing cleanliness from process boot (`R2-02`) so stale/mismatched/untraced warm
    // workers never poison CAS.
    let t_cas_store = Instant::now();
    let mut cache_seeded = 0usize;
    let mut local_trace_export = None;
    let mut post_trace_tainted: Option<usize> = None;
    let mut post_trace_top_reasons: Vec<(String, usize)> = Vec::new();
    let mut probed_py_ver: Option<String> = None;
    let mut cached_lower_tier_graphs_no_dyn: BTreeMap<&'static str, DependencyGraph> =
        BTreeMap::new();
    let total_run_failures = report.failed + report.errors + report.timed_out + report.crashed;
    let maxfail_aborted = run_cfg
        .maxfail
        .is_some_and(|m| m > 0 && total_run_failures >= m)
        || (total_run_failures > 0 && extra_args_have_maxfail(&effective_option_tokens));
    let has_session_teardown_error = report
        .results
        .iter()
        .any(|r| r.nodeid.starts_with("<session teardown:") && r.outcome.is_failure());
    let daemon_has_untraced_taint = report.traces.iter().any(|tr| {
        tr.taint_reasons
            .iter()
            .any(|reason| reason.contains("daemon_untraced_imports"))
    });
    let daemon_traced_from_boot = if use_daemon {
        !daemon_has_untraced_taint
            && !daemon_untraced_marker_matches(&layout, &project_root, &run_cfg).await
    } else {
        true
    };
    let sysmon_unavailable_in_worker = report.traces.iter().any(|tr| {
        tr.taint_reasons
            .iter()
            .any(|reason| reason == "dynamic:sys_monitoring_unavailable")
    });
    if cas_opt.is_some() && sysmon_unavailable_in_worker {
        eprintln!(
            "pyrn warning: skipping cache storage because no sys.monitoring tool slot was available."
        );
    }
    let daemon_env_matches = if use_daemon {
        daemon_traced_from_boot
            && daemon_marker_contract.is_some()
            && daemon_startup_contract.is_some()
            && report.daemon_marker_selection == daemon_marker_contract
            && report.daemon_startup_contract == daemon_startup_contract
            && runtime_fp_opt.as_ref().is_some_and(|(_, client_rt_fp)| {
                report.daemon_runtime_env_fp.as_deref() == Some(client_rt_fp.as_str())
                    && report.daemon_startup_env.as_ref().is_some_and(|startup| {
                        startup.iter().all(|(k, daemon_val)| {
                            env_fp::env_get(&env_map, k) == daemon_val.as_deref()
                        }) && report
                            .traces
                            .iter()
                            .all(|tr| tr.env_vars_read.iter().all(|k| startup.contains_key(k)))
                    })
            })
    } else {
        true
    };
    let mut executed_full_files = collect_executed_full_files(
        &report,
        &resolved_targets,
        &effective_opt_cfg,
        Some(&exclude_by_file),
        Some(&cached_base_nodeids),
    );
    // Permanently tainted files executed without tracing must NOT retain stale prior
    // full-looking traces (whose runtime dependencies may have changed since the last
    // traced run). Only synthesize `call_monitoring_skipped = true` invalidation markers
    // for files that actually have an unskipped prior trace in the worktree or shared
    // store, and exclude already-invalidated or never-traced files from
    // `executed_full_files` so warm runs avoid redundant merges/rewrites while
    // preserving existing fail-closed markers.
    let mut local_needs_untraced_invalidation = false;
    let mut shared_needs_untraced_invalidation = false;
    let untraced_tainted_markers: Vec<DynamicTestTrace> = if untraced_permanently_tainted_files
        .is_empty()
    {
        Vec::new()
    } else {
        let traced_files: BTreeSet<String> = report
            .traces
            .iter()
            .map(|tr| normalize_rel_path(&tr.file_path))
            .collect();
        let mut stale_untraced_tainted_files = BTreeSet::new();
        for file in &untraced_permanently_tainted_files {
            if traced_files.contains(file) {
                continue;
            }
            let stale_in_local = local_unskipped_prior_files.contains(file);
            let stale_in_shared = shared_unskipped_prior_files.contains(file);
            if stale_in_local || stale_in_shared {
                stale_untraced_tainted_files.insert(file.clone());
                local_needs_untraced_invalidation |= stale_in_local;
                shared_needs_untraced_invalidation |= stale_in_shared;
            }
        }
        executed_full_files.retain(|file| {
            !untraced_permanently_tainted_files.contains(file)
                || traced_files.contains(file)
                || stale_untraced_tainted_files.contains(file)
        });
        if stale_untraced_tainted_files.is_empty() {
            Vec::new()
        } else {
            let mut markers = Vec::new();
            let mut covered_files = BTreeSet::new();
            for r in &report.results {
                if r.outcome == TestOutcome::Cached || r.nodeid.starts_with("<session teardown:") {
                    continue;
                }
                let Some(file) = r.nodeid.split("::").next().map(normalize_rel_path) else {
                    continue;
                };
                if !stale_untraced_tainted_files.contains(&file) {
                    continue;
                }
                covered_files.insert(file.clone());
                markers.push(DynamicTestTrace {
                    nodeid: r.nodeid.clone(),
                    file_path: file,
                    outcome: r.outcome.as_str().to_owned(),
                    duration_ms: r.total_ms,
                    call_monitoring_skipped: true,
                    ..DynamicTestTrace::default()
                });
            }
            for tr in dynamic_idx.by_nodeid.values() {
                let file = normalize_rel_path(&tr.file_path);
                if stale_untraced_tainted_files.contains(&file)
                    && !covered_files.contains(&file)
                    && (!tr.call_monitoring_skipped || shared_unskipped_prior_files.contains(&file))
                {
                    markers.push(DynamicTestTrace {
                        nodeid: tr.nodeid.clone(),
                        file_path: file,
                        outcome: tr.outcome.clone(),
                        duration_ms: tr.duration_ms,
                        call_monitoring_skipped: true,
                        ..DynamicTestTrace::default()
                    });
                }
            }
            markers
        }
    };
    let mut persisted_local_untraced_markers = false;
    let mut persisted_shared_untraced_markers = false;
    if let (Some(cas), Some(cas_env_fp), Some((_, client_rt_fp))) = (
        cas_opt.as_mut(),
        cas_env_fp_opt.as_deref(),
        runtime_fp_opt.as_ref(),
    ) && inputs_unchanged
        && !discarded_item_evidence
        && daemon_env_matches
        && !sysmon_unavailable_in_worker
        && !report.unverified_audit_callback
        && !has_session_teardown_error
        && report.session_finalization_required == Some(false)
        && !report.dynamic_plugin_registered
        && !report.results.is_empty()
    {
        let mut dynamic_taint_by_base: BTreeSet<String> = BTreeSet::new();
        let mut traced_bases: BTreeSet<String> = BTreeSet::new();
        for tr in &report.traces {
            let base = base_nodeid(&tr.nodeid);
            traced_bases.insert(base.clone());
            // A complete child receipt still carries its process audit event.
            // The rebuilt graph must verify it before a seed can be eligible.
            if (!tr.taint_reasons.is_empty() && !tr.has_only_child_launch_taints())
                || tr.call_monitoring_skipped
            {
                dynamic_taint_by_base.insert(base);
            }
        }

        // Seed with the same graph inputs that the next lookup will load.
        // Only the merged snapshot tells us which old variants were retained
        // and which backend guarantees still hold across the whole file.
        let mut updated_graph_opt: Option<DependencyGraph> = None;
        let mut traces_changed_graph_inputs = false;
        if !report.traces.is_empty()
            || (local_needs_untraced_invalidation && !untraced_tainted_markers.is_empty())
        {
            persisted_local_untraced_markers = true;
            let persisted_py_ver = probed_py_ver
                .get_or_insert_with(|| {
                    resolve_python_version_for_trace(
                        &project_root,
                        &run_cfg.python_exe,
                        runtime_fp_opt.as_ref(),
                    )
                })
                .clone();

            let incoming_for_persist: std::borrow::Cow<'_, [DynamicTestTrace]> =
                if untraced_tainted_markers.is_empty() {
                    std::borrow::Cow::Borrowed(report.traces.as_slice())
                } else {
                    let mut combined =
                        Vec::with_capacity(report.traces.len() + untraced_tainted_markers.len());
                    combined.extend(report.traces.iter().cloned());
                    combined.extend(untraced_tainted_markers.iter().cloned());
                    std::borrow::Cow::Owned(combined)
                };

            let merged_list = merge_traces_for_export(
                Some(&dynamic_idx),
                incoming_for_persist.as_ref(),
                &project_root,
                &executed_full_files,
                false,
            );
            let local_backend =
                merged_traces_backend(Some(&dynamic_idx), &merged_list, Some(&report));
            // A failing or filtered run must not certify untouched cases
            // under a different environment. Require a complete refresh.
            let stamp = if !import_roots_verified
                || ambient_changed
                    && (report.exit_code != 0
                        || !resolved_targets.is_empty()
                        || report.traces.is_empty()
                        || !merged_list
                            .iter()
                            .all(|trace| executed_full_files.contains(&trace.file_path)))
            {
                "unverified"
            } else {
                &ambient
            };
            traces_changed_graph_inputs = trace_graph_inputs_changed_for_traces(
                &dynamic_idx,
                incoming_for_persist.as_ref(),
                merged_list.len(),
                local_backend,
            );
            let skip_local_write = loaded_trace_in.is_none()
                && !traces_changed_graph_inputs
                && !local_needs_untraced_invalidation
                && local_trace_valid
                && local_had_all_indexed_nodeids
                && local_trace_stamp.as_deref() == Some(stamp)
                && local_trace_backend.as_deref() == Some(local_backend)
                && local_trace_python_version.as_deref() == Some(persisted_py_ver.as_str())
                && persisted_trace_path.is_file();
            let shared_needed = shared_trace_path != persisted_trace_path
                && (!report.traces.is_empty() || shared_needs_untraced_invalidation);
            let skip_shared_write = skip_local_write
                && !shared_needs_untraced_invalidation
                && shared_matches_local
                && shared_trace_path.is_file();
            if skip_local_write && (!shared_needed || skip_shared_write) {
                if shared_needed {
                    persisted_shared_untraced_markers = true;
                }
            } else {
                if !skip_local_write {
                    // Release the superseded index before serializing the snapshots and
                    // constructing replacement aggregates. Large indexes can own millions of strings.
                    release_dynamic_trace_index(std::mem::take(&mut dynamic_idx));
                    let _ = write_trace_file(
                        &persisted_trace_path,
                        &merged_list,
                        report.wall_ms as f64,
                        &persisted_py_ver,
                        local_backend,
                        TraceDestination::Worktree(stamp),
                    );
                }
                let mut seed_trace = DynamicTraceFile {
                    schema_version: pyrn_core::TRACE_SCHEMA_VERSION_V2,
                    python_version: persisted_py_ver,
                    monitoring_backend: local_backend.to_owned(),
                    total_wall_ms: report.wall_ms as f64,
                    file_shared: BTreeMap::new(),
                    tests: merged_list,
                };
                let mut shared_overlaid = false;
                if shared_needed {
                    persisted_shared_untraced_markers = true;
                    if !skip_shared_write {
                        let existing_shared = read_trace_text(&shared_trace_path)
                            .and_then(|raw| serde_json::from_str::<DynamicTraceFile>(&raw).ok());
                        let incoming_all_call_skipped = !incoming_for_persist.is_empty()
                            && incoming_for_persist
                                .iter()
                                .all(|tr| tr.call_monitoring_skipped);
                        let incoming_backend = merged_traces_backend(
                            None,
                            incoming_for_persist.as_ref(),
                            Some(&report),
                        );
                        let shared_merged = merge_traces_union_non_destructive(
                            existing_shared.clone(),
                            incoming_for_persist.as_ref(),
                        );
                        let shared_backend = if incoming_all_call_skipped
                            && !report.unverified_audit_callback
                            && !report.traces.iter().any(|tr| {
                                tr.taint_reasons
                                    .iter()
                                    .any(|reason| reason == "dynamic:audit_hook_unavailable")
                            })
                            && shared_merged.iter().any(|tr| !tr.call_monitoring_skipped)
                        {
                            existing_shared.as_ref().map_or("", |prev| {
                                common_trace_backend(
                                    &prev.monitoring_backend,
                                    &prev.monitoring_backend,
                                )
                            })
                        } else {
                            shared_traces_backend(existing_shared.as_ref(), incoming_backend)
                        };
                        let _ = write_trace_file(
                            &shared_trace_path,
                            &shared_merged,
                            report.wall_ms as f64,
                            &seed_trace.python_version,
                            shared_backend,
                            TraceDestination::Shared,
                        );
                        // Default lookup also sees cases known only to the shared cache.
                        // Use the same overlay for seeding without changing either file.
                        // Both merges return sorted, unique node IDs. Matching rosters
                        // need no overlay because local observations win every tie.
                        if loaded_trace_in.is_none()
                            && !seed_trace
                                .tests
                                .iter()
                                .map(|t| &t.nodeid)
                                .eq(shared_merged.iter().map(|t| &t.nodeid))
                        {
                            // The shared fallback belongs to lookup only. In particular,
                            // its weaker backend must not dilute a local --trace-out.
                            if opts.trace_out.is_some() {
                                let mut exported = seed_trace.tests.clone();
                                if opts.redact_trace_env {
                                    for record in &mut exported {
                                        record.redact_env_reads();
                                    }
                                }
                                local_trace_export = Some((exported, local_backend));
                            }
                            let local_count = seed_trace.tests.len();
                            let shared_trace = DynamicTraceFile {
                                monitoring_backend: shared_backend.to_owned(),
                                tests: shared_merged,
                                ..DynamicTraceFile::default()
                            };
                            seed_trace = retain_worktree_trace_records(seed_trace, shared_trace)
                                .0
                                .expect("local merge contains the executed cases");
                            traces_changed_graph_inputs |= seed_trace.tests.len() != local_count;
                            shared_overlaid = true;
                        }
                    }
                }

                if !skip_local_write || shared_overlaid {
                    if skip_local_write {
                        release_dynamic_trace_index(std::mem::take(&mut dynamic_idx));
                    }
                    dynamic_idx = DynamicTraceIndex::from_trace_file(seed_trace);
                }
            }
            if !report.traces.is_empty()
                && (traces_changed_graph_inputs
                    || !tiers_share_graph_config(run_cfg.tier, effective_tier))
            {
                let (re_cfg, _) = base_graph_cfg.clone().effective_for_tier(effective_tier);
                verified_boot_absence = verify_boot_absence(&project_root, &dynamic_idx);
                let updated_graph = build_graph(Some(&dynamic_idx), re_cfg, &verified_boot_absence);
                let tracked_files: BTreeSet<String> = key_by_base_nodeid
                    .values()
                    .map(|rec| rec.file_path.clone())
                    .collect();
                let mut updated_keys = updated_graph.compute_cache_keys_with_metadata_inventories(
                    &tracked_files,
                    &env_map,
                    effective_tier,
                    interpreter_prefix.as_deref(),
                    directory_inventories.verified_metadata_root_absence(),
                    &directory_inventories.verified_metadata_inventories(
                        &tracked_files,
                        &updated_graph,
                        run_cfg.role,
                    ),
                );
                apply_checkout_scoping_to_test_keys(
                    &mut updated_keys,
                    &updated_graph,
                    &dynamic_idx,
                    effective_tier,
                    &checkout_id,
                );
                directory_inventories.bind_keys(&mut updated_keys, &dynamic_idx, &updated_graph);
                for rec in updated_keys {
                    if key_by_base_nodeid.contains_key(&rec.nodeid) {
                        key_by_base_nodeid.insert(rec.nodeid.clone(), rec);
                    }
                }
                let updated_tainted = key_by_base_nodeid
                    .values()
                    .filter(|r| r.safety.is_tainted())
                    .count();
                post_trace_tainted = Some(updated_tainted);
                post_trace_top_reasons = if updated_tainted > 0 {
                    diagnostics::collect_top_taint_reasons_iter(key_by_base_nodeid.values(), 3)
                } else {
                    Vec::new()
                };
                updated_graph_opt = Some(updated_graph);
            }
        }

        // Aggregate executed outcomes per base nodeid (handling parametrized families soundly and
        // blocking partial parametrized families cut short by `-x` / `--maxfail` or crashes, `R2-03`).
        let mut failed_files: BTreeSet<String> = BTreeSet::new();
        let mut family_outcomes: BTreeMap<String, (usize, usize, f64, bool)> = BTreeMap::new();
        for r in &report.results {
            if r.outcome == TestOutcome::Cached || r.nodeid.starts_with("<session teardown:") {
                continue;
            }
            let base = base_nodeid(&r.nodeid);
            let is_param_member = r.nodeid != base || r.nodeid.contains('[');
            if r.outcome != TestOutcome::Passed
                && let Some(file_part) = r.nodeid.split("::").next()
            {
                failed_files.insert(normalize_rel_path(file_part));
            }
            let entry = family_outcomes.entry(base).or_insert((0, 0, 0.0, false));
            if r.outcome == TestOutcome::Passed {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
            entry.2 += r.total_ms;
            entry.3 |= is_param_member;
        }

        let incomplete_run_aborted = maxfail_aborted || report.crashed > 0 || report.timed_out > 0;
        let seed_graph = updated_graph_opt.as_ref().unwrap_or(&graph);
        let eligible_families: Vec<(String, f64)> = family_outcomes
            .into_iter()
            .filter_map(|(base_nid, (passed_n, non_passed_n, dur_ms, is_param))| {
                let file_part = base_nid
                    .split("::")
                    .next()
                    .map(normalize_rel_path)
                    .unwrap_or_default();
                let param_cut_short = is_param
                    && (incomplete_run_aborted
                        || (total_run_failures > 0 && failed_files.contains(&file_part)));
                let missing_trace = !traced_bases.contains(&base_nid);
                if passed_n == 0
                    || non_passed_n > 0
                    || param_cut_short
                    || missing_trace
                    || dynamic_taint_by_base.contains(&base_nid)
                    || !key_by_base_nodeid.contains_key(&base_nid)
                    || !directory_inventories.has_proof(
                        &dynamic_idx,
                        seed_graph,
                        &base_nid,
                        &file_part,
                    )
                {
                    None
                } else {
                    Some((base_nid, dur_ms))
                }
            })
            .collect();

        if !eligible_families.is_empty() {
            let commit_sha = opts
                .commit_sha
                .clone()
                .unwrap_or_else(|| "working-tree".to_owned());
            let mut to_seed = Vec::new();
            // Publication must use the inventory that survived the post-run check.
            let item_witnesses = item_checks::Scope {
                env: &env_map,
                prefix: interpreter_prefix.as_deref(),
                inventory: &directory_inventories,
                checkout: &checkout_id,
                lifecycle: &fixture_lifecycles,
            }
            .witnesses(
                seed_graph,
                &dynamic_idx,
                &key_by_base_nodeid,
                &report,
                &item_permits,
            );
            let mut seeded_nodeids: BTreeSet<String> = BTreeSet::new();
            let eligible_set: BTreeSet<&str> = eligible_families
                .iter()
                .map(|(nid, _)| nid.as_str())
                .collect();
            let lifecycle_seed_keys =
                if total_run_failures == 0 && report.collection_errors.is_empty() {
                    fixture_lifecycles.cache_keys(
                        &selected_files,
                        key_by_base_nodeid.values(),
                        lifecycle_file_cacheable,
                        |rec| eligible_set.contains(rec.nodeid.as_str()),
                    )
                } else {
                    BTreeMap::new()
                };

            for (base_nid, dur_ms) in &eligible_families {
                let Some(key_rec) = key_by_base_nodeid.get(base_nid) else {
                    continue;
                };
                if key_rec.safety.is_tainted() {
                    continue;
                }
                let Some(cache_key) = fixture_lifecycles.cache_key(key_rec, &lifecycle_seed_keys)
                else {
                    continue;
                };
                seeded_nodeids.insert(base_nid.clone());
                to_seed.push(CachedTestEntry {
                    cache_key: cache_key.to_owned(),
                    role: run_cfg.role,
                    project_fp: graph.project_fingerprint.clone(),
                    env_fingerprint: cas_env_fp.to_owned(),
                    nodeid: base_nid.clone(),
                    outcome: "passed".to_owned(),
                    duration_ms: *dur_ms,
                    commit_sha: commit_sha.clone(),
                    witness_128b: item_witnesses
                        .get(base_nid)
                        .cloned()
                        .unwrap_or_else(|| "pass".to_owned()),
                    confidence_tier: effective_tier.as_str().to_owned(),
                    created_at_epoch_s: 0,
                    hit_count: 0,
                });
            }

            // Monotonic cross-tier dual-seeding: a verified passing run at a stronger confidence
            // tier (`FullVerified` > `TransitiveImpacted` > `StrictImpacted`) also seeds keys for
            // strictly weaker tiers so PR runs (`--tier strict --tia --cache`) get hits from
            // `main`-seeded `--tier full --cache` databases, while weaker runs never satisfy
            // stronger tiers.
            let lower_tiers = lower_tiers_to_dual_seed(effective_tier);
            if !lower_tiers.is_empty() {
                let eligible_files: BTreeSet<String> = eligible_families
                    .iter()
                    .filter_map(|(nid, _)| nid.split("::").next().map(normalize_rel_path))
                    .collect();
                let current_graph = updated_graph_opt.as_ref().unwrap_or(&graph);
                let dynamic_ref = (!dynamic_idx.is_empty()).then_some(&dynamic_idx);

                for &lower_tier in lower_tiers {
                    let owned_graph;
                    let tier_graph: &DependencyGraph =
                        if tiers_share_graph_config(effective_tier, lower_tier) {
                            // Both `FullVerified` and `TransitiveImpacted` share the exact same
                            // `effective_for_tier` graph configuration (`StrictAllImports`, raw hash).
                            current_graph
                        } else if !traces_changed_graph_inputs
                            && tiers_share_graph_config(run_cfg.tier, lower_tier)
                        {
                            // Reuse the initial `graph` already built for `run_cfg.tier` when
                            // trace-derived graph inputs did not change (`OPT-8`).
                            &graph
                        } else if dynamic_ref.is_none() {
                            cached_lower_tier_graphs_no_dyn
                                .entry(lower_tier.as_str())
                                .or_insert_with(|| {
                                    let (lower_cfg, _) =
                                        base_graph_cfg.clone().effective_for_tier(lower_tier);
                                    build_graph(None, lower_cfg, &BTreeSet::new())
                                })
                        } else {
                            let (lower_cfg, _) =
                                base_graph_cfg.clone().effective_for_tier(lower_tier);
                            owned_graph =
                                build_graph(dynamic_ref, lower_cfg, &verified_boot_absence);
                            &owned_graph
                        };

                    let tier_cas_env_fp = compute_cas_env_fingerprint(
                        &tier_graph.env_fingerprint,
                        client_rt_fp,
                        &auth_cfg_digest,
                        run_cfg.markers.as_deref(),
                        run_cfg.keyword.as_deref(),
                    );
                    let mut tier_key_vec: Vec<TestCacheKeyRecord> = tier_graph
                        .compute_cache_keys_with_metadata_inventories(
                            &eligible_files,
                            &env_map,
                            lower_tier,
                            interpreter_prefix.as_deref(),
                            directory_inventories.verified_metadata_root_absence(),
                            &directory_inventories.verified_metadata_inventories(
                                &eligible_files,
                                tier_graph,
                                run_cfg.role,
                            ),
                        )
                        .into_iter()
                        .filter(|rec| eligible_set.contains(rec.nodeid.as_str()))
                        .collect();
                    apply_checkout_scoping_to_test_keys(
                        &mut tier_key_vec,
                        tier_graph,
                        &dynamic_idx,
                        lower_tier,
                        &checkout_id,
                    );
                    directory_inventories.bind_keys(&mut tier_key_vec, &dynamic_idx, tier_graph);
                    let tier_lifecycle_keys = fixture_lifecycles.cache_keys(
                        &selected_files,
                        &tier_key_vec,
                        lifecycle_file_cacheable,
                        |rec| lifecycle_seed_keys.contains_key(&rec.nodeid),
                    );
                    let tier_keys: BTreeMap<String, TestCacheKeyRecord> = tier_key_vec
                        .into_iter()
                        .map(|rec| (rec.nodeid.clone(), rec))
                        .collect();

                    for (base_nid, dur_ms) in &eligible_families {
                        let Some(key_rec) = tier_keys.get(base_nid) else {
                            continue;
                        };
                        if key_rec.safety.is_tainted() {
                            continue;
                        }
                        let Some(cache_key) =
                            fixture_lifecycles.cache_key(key_rec, &tier_lifecycle_keys)
                        else {
                            continue;
                        };
                        seeded_nodeids.insert(base_nid.clone());
                        to_seed.push(CachedTestEntry {
                            cache_key: cache_key.to_owned(),
                            role: run_cfg.role,
                            project_fp: tier_graph.project_fingerprint.clone(),
                            env_fingerprint: tier_cas_env_fp.clone(),
                            nodeid: base_nid.clone(),
                            outcome: "passed".to_owned(),
                            duration_ms: *dur_ms,
                            commit_sha: commit_sha.clone(),
                            witness_128b: "pass".to_owned(),
                            confidence_tier: lower_tier.as_str().to_owned(),
                            created_at_epoch_s: 0,
                            hit_count: 0,
                        });
                    }
                }
            }

            if !to_seed.is_empty() {
                cas.put_passing_batch(&to_seed)?;
                cache_seeded = seeded_nodeids.len();
            }
        }
    }

    // 5b. Seed ONLY verified pure-static empty-collection files from clean unexecuted cold workers
    //     into `collection_empty_cache` (with monotonic cross-tier dual-seeding).
    if let (Some(cas), Some(coll_env_fp), Some((_, client_rt_fp))) = (
        cas_opt.as_mut(),
        collection_env_fp_opt.as_deref(),
        runtime_fp_opt.as_ref(),
    ) && inputs_unchanged
        && !use_daemon
        && !sysmon_unavailable_in_worker
        && !report.unverified_audit_callback
        && !run_cfg.collect_only
        && !run_cfg.last_failed
        && !maxfail_aborted
        && !has_session_teardown_error
        && report.session_finalization_required == Some(false)
        && report.collection_errors.is_empty()
        && !report.dynamic_plugin_registered
        && !report.empty_collected_files.is_empty()
    {
        let files_with_results: BTreeSet<String> = report
            .results
            .iter()
            .filter_map(|r| r.nodeid.split("::").next())
            .map(normalize_rel_path)
            .collect();
        let eligible_empty: Vec<&EmptyCollectedFile> = report
            .empty_collected_files
            .iter()
            .filter(|ecf| {
                ecf.clean_unexecuted_worker
                    && !has_per_file_selector(&ecf.file_path)
                    && fixture_lifecycles.root(&ecf.file_path).is_none()
                    && !files_with_results.contains(&ecf.file_path)
                    && file_collection_keys
                        .get(&ecf.file_path)
                        .is_some_and(|rec| rec.pure_static_collection_surface)
            })
            .collect();

        if !eligible_empty.is_empty() {
            let commit_sha = opts
                .commit_sha
                .clone()
                .unwrap_or_else(|| "working-tree".to_owned());
            let mut empty_to_seed = Vec::new();
            for ecf in &eligible_empty {
                let Some(key_rec) = file_collection_keys.get(&ecf.file_path) else {
                    continue;
                };
                empty_to_seed.push(CachedEmptyCollectionEntry {
                    cache_key: key_rec.cache_key.clone(),
                    role: run_cfg.role,
                    project_fp: graph.project_fingerprint.clone(),
                    collection_env_fp: coll_env_fp.to_owned(),
                    file_path: ecf.file_path.clone(),
                    deselected_count: ecf.deselected,
                    commit_sha: commit_sha.clone(),
                    confidence_tier: effective_tier.as_str().to_owned(),
                    created_at_epoch_s: 0,
                    hit_count: 0,
                });
            }

            let lower_tiers = lower_tiers_to_dual_seed(effective_tier);
            if !lower_tiers.is_empty() {
                for &lower_tier in lower_tiers {
                    let tier_graph: &DependencyGraph = if effective_tier
                        == ConfidenceTier::FullVerified
                        && lower_tier == ConfidenceTier::TransitiveImpacted
                    {
                        &graph
                    } else {
                        cached_lower_tier_graphs_no_dyn
                            .entry(lower_tier.as_str())
                            .or_insert_with(|| {
                                let (lower_cfg, _) =
                                    base_graph_cfg.clone().effective_for_tier(lower_tier);
                                build_graph(None, lower_cfg, &BTreeSet::new())
                            })
                    };

                    let tier_cas_env_fp = compute_cas_env_fingerprint(
                        &tier_graph.env_fingerprint,
                        client_rt_fp,
                        &auth_cfg_digest,
                        run_cfg.markers.as_deref(),
                        run_cfg.keyword.as_deref(),
                    );
                    let Some(tier_coll_env_fp) = compute_collection_env_fingerprint(
                        &project_root,
                        auth_base_dir_for_fp,
                        base_config_tree_opt.as_ref(),
                        &tree,
                        tier_graph,
                        &pyrn_cfg,
                        &tier_cas_env_fp,
                        run_cfg.config_file.as_deref(),
                        &run_cfg.extra_pytest_args,
                        &env_map,
                        &selected_files,
                    ) else {
                        continue;
                    };

                    for ecf in &eligible_empty {
                        let tier_key = scope_collection_key_if_checkout_dependent(
                            &ecf.file_path,
                            tier_graph.compute_file_collection_key_for_path(
                                &ecf.file_path,
                                &env_map,
                                lower_tier,
                            ),
                            tier_graph,
                            &checkout_id,
                        );
                        if !tier_key.pure_static_collection_surface {
                            continue;
                        }
                        empty_to_seed.push(CachedEmptyCollectionEntry {
                            cache_key: tier_key.cache_key,
                            role: run_cfg.role,
                            project_fp: tier_graph.project_fingerprint.clone(),
                            collection_env_fp: tier_coll_env_fp.clone(),
                            file_path: ecf.file_path.clone(),
                            deselected_count: ecf.deselected,
                            commit_sha: commit_sha.clone(),
                            confidence_tier: lower_tier.as_str().to_owned(),
                            created_at_epoch_s: 0,
                            hit_count: 0,
                        });
                    }
                }
            }

            if !empty_to_seed.is_empty() {
                cas.put_empty_collection_batch(&empty_to_seed)?;
            }
        }
    }
    let session_veto_stopped_trace = session_veto_can_stop_trace
        && inputs_unchanged
        && !run_cfg.collect_only
        && (report.unverified_audit_callback
            || report.dynamic_plugin_registered
            || report.session_finalization_required == Some(true));
    let mut need_fallback_local =
        local_needs_untraced_invalidation && !persisted_local_untraced_markers;
    let mut need_fallback_shared = shared_needs_untraced_invalidation
        && !persisted_shared_untraced_markers
        && shared_trace_path != persisted_trace_path;
    let mut fallback_markers = untraced_tainted_markers;
    if cas_opt.is_some()
        && session_veto_stopped_trace
        && (!local_unskipped_prior_files.is_empty() || !shared_unskipped_prior_files.is_empty())
    {
        let mut stale_veto_files = BTreeSet::new();
        for r in &report.results {
            if r.outcome == TestOutcome::Cached
                || scheduler::is_synthetic_teardown_nodeid(&r.nodeid)
            {
                continue;
            }
            let Some(file) = r.nodeid.split("::").next().map(normalize_rel_path) else {
                continue;
            };
            let stale_in_local = local_unskipped_prior_files.contains(&file);
            let stale_in_shared = shared_unskipped_prior_files.contains(&file);
            if stale_in_local || stale_in_shared {
                stale_veto_files.insert(file);
                need_fallback_local |= stale_in_local;
                need_fallback_shared |=
                    stale_in_shared && shared_trace_path != persisted_trace_path;
            }
        }
        for file in &executed_full_files {
            let stale_in_local = local_unskipped_prior_files.contains(file);
            let stale_in_shared = shared_unskipped_prior_files.contains(file);
            if stale_in_local || stale_in_shared {
                stale_veto_files.insert(file.clone());
                need_fallback_local |= stale_in_local;
                need_fallback_shared |=
                    stale_in_shared && shared_trace_path != persisted_trace_path;
            }
        }
        if !stale_veto_files.is_empty() {
            let mut marker_nodeids: BTreeSet<String> =
                fallback_markers.iter().map(|m| m.nodeid.clone()).collect();
            let mut covered_files: BTreeSet<String> = fallback_markers
                .iter()
                .map(|m| m.file_path.clone())
                .collect();
            for r in &report.results {
                if r.outcome == TestOutcome::Cached
                    || scheduler::is_synthetic_teardown_nodeid(&r.nodeid)
                {
                    continue;
                }
                let Some(file) = r.nodeid.split("::").next().map(normalize_rel_path) else {
                    continue;
                };
                if !stale_veto_files.contains(&file) {
                    continue;
                }
                covered_files.insert(file.clone());
                if marker_nodeids.insert(r.nodeid.clone()) {
                    fallback_markers.push(DynamicTestTrace {
                        nodeid: r.nodeid.clone(),
                        file_path: file,
                        outcome: r.outcome.as_str().to_owned(),
                        duration_ms: r.total_ms,
                        call_monitoring_skipped: true,
                        ..DynamicTestTrace::default()
                    });
                }
            }
            for tr in dynamic_idx.by_nodeid.values() {
                let file = normalize_rel_path(&tr.file_path);
                if stale_veto_files.contains(&file)
                    && !covered_files.contains(&file)
                    && (!tr.call_monitoring_skipped || shared_unskipped_prior_files.contains(&file))
                    && marker_nodeids.insert(tr.nodeid.clone())
                {
                    fallback_markers.push(DynamicTestTrace {
                        nodeid: tr.nodeid.clone(),
                        file_path: file,
                        outcome: tr.outcome.clone(),
                        duration_ms: tr.duration_ms,
                        call_monitoring_skipped: true,
                        ..DynamicTestTrace::default()
                    });
                }
            }
        }
    }
    if cas_opt.is_some()
        && !fallback_markers.is_empty()
        && (need_fallback_local || need_fallback_shared)
    {
        let persisted_py_ver = probed_py_ver
            .get_or_insert_with(|| {
                resolve_python_version_for_trace(
                    &project_root,
                    &run_cfg.python_exe,
                    runtime_fp_opt.as_ref(),
                )
            })
            .clone();
        if need_fallback_local {
            let merged_list = merge_traces_for_export(
                Some(&dynamic_idx),
                &fallback_markers,
                &project_root,
                &executed_full_files,
                false,
            );
            let local_backend = merged_traces_backend(Some(&dynamic_idx), &merged_list, None);
            let _ = write_trace_file(
                &persisted_trace_path,
                &merged_list,
                report.wall_ms as f64,
                &persisted_py_ver,
                local_backend,
                TraceDestination::Worktree("unverified"),
            );
        }
        if need_fallback_shared {
            let existing_shared = read_trace_text(&shared_trace_path)
                .and_then(|raw| serde_json::from_str::<DynamicTraceFile>(&raw).ok());
            let mut shared_markers = fallback_markers;
            if session_veto_stopped_trace && let Some(shared) = existing_shared.as_ref() {
                let mut seen_nodeids: BTreeSet<String> =
                    shared_markers.iter().map(|m| m.nodeid.clone()).collect();
                for tr in &shared.tests {
                    let file = normalize_rel_path(&tr.file_path);
                    if executed_full_files.contains(&file)
                        && !tr.call_monitoring_skipped
                        && seen_nodeids.insert(tr.nodeid.clone())
                    {
                        shared_markers.push(DynamicTestTrace {
                            nodeid: tr.nodeid.clone(),
                            file_path: file,
                            outcome: tr.outcome.clone(),
                            duration_ms: tr.duration_ms,
                            call_monitoring_skipped: true,
                            ..DynamicTestTrace::default()
                        });
                    }
                }
            }
            let shared_merged =
                merge_traces_union_non_destructive(existing_shared.clone(), &shared_markers);
            let shared_backend = if shared_merged.iter().any(|tr| !tr.call_monitoring_skipped) {
                existing_shared.as_ref().map_or("", |prev| {
                    common_trace_backend(&prev.monitoring_backend, &prev.monitoring_backend)
                })
            } else {
                ""
            };
            let _ = write_trace_file(
                &shared_trace_path,
                &shared_merged,
                report.wall_ms as f64,
                &persisted_py_ver,
                shared_backend,
                TraceDestination::Shared,
            );
        }
    }

    report.cas_store_ms = t_cas_store.elapsed().as_millis() as u64;
    report.wall_ms = t_total.elapsed().as_millis() as u64;
    if let Some(reason) = hybrid_skipped_reason {
        report.hybrid_lane = Some(HybridLaneSummary::skipped(reason));
    }
    let effective_top_taint_reasons = if post_trace_tainted.is_some() {
        &post_trace_top_reasons
    } else {
        &top_taint_reasons
    };
    report.bottlenecks = analyze_run_bottlenecks(
        &report,
        &RunBottleneckContext {
            impact: impact_opt.as_ref(),
            cache_enabled: cas_opt.is_some(),
            collect_only: run_cfg.collect_only,
            available_workers: if use_daemon {
                None
            } else {
                Some(resource_budget.selected_workers)
            },
            static_tests_total: Some(tests_selected),
            post_trace_tainted,
            cache_seeded,
            top_taint_reasons: effective_top_taint_reasons,
            extra_pytest_args: &run_cfg.extra_pytest_args,
        },
    );

    if let Some(ref trace_out) = opts.trace_out
        && inputs_unchanged
    {
        let (merged, backend) = local_trace_export.unwrap_or_else(|| {
            let export_base = loaded_trace_in
                .as_ref()
                .or(opts.cache.then_some(&dynamic_idx));
            let merged = merge_traces_for_export(
                export_base,
                &report.traces,
                &project_root,
                &executed_full_files,
                opts.redact_trace_env,
            );
            let backend = merged_traces_backend(export_base, &merged, Some(&report));
            (merged, backend)
        });
        let py_ver = probed_py_ver.unwrap_or_else(|| {
            resolve_python_version_for_trace(
                &project_root,
                &run_cfg.python_exe,
                runtime_fp_opt.as_ref(),
            )
        });
        write_trace_file(
            trace_out,
            &merged,
            report.wall_ms as f64,
            &py_ver,
            backend,
            TraceDestination::Export,
        )?;
    }

    Ok(UnifiedRunOutcome {
        report,
        impact: impact_opt,
        env_fingerprint: cas_env_fp_opt.unwrap_or(graph.env_fingerprint),
        cache_seeded,
        resource_budget,
        cas_reads_bypassed,
        tia_zero_impact,
        backend: BackendMode::Pyrn,
    })
}

fn trusted_ephemeral_config_dirs() -> &'static std::sync::Mutex<std::collections::HashSet<PathBuf>>
{
    static REGISTRY: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<PathBuf>>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

pub(crate) fn is_trusted_ephemeral_config_dir(dir: &Path) -> bool {
    let canon = clean_canonical_path(fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()));
    trusted_ephemeral_config_dirs()
        .lock()
        .is_ok_and(|set| set.contains(&canon))
}

pub(crate) fn rebase_pythonpath_overrides_to_project_root(
    args: &mut [String],
    project_root: &Path,
) {
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--" {
            break;
        }
        if args[i] == "-o" || args[i] == "--override-ini" {
            if let Some(spec) = args.get(i + 1).cloned()
                && let Some(rebased) = rebase_override_ini_pythonpath_spec(&spec, project_root)
            {
                args[i + 1] = rebased;
            }
            i += 2;
            continue;
        } else if let Some(spec) = args[i].strip_prefix("-o=") {
            if let Some(rebased) = rebase_override_ini_pythonpath_spec(spec, project_root) {
                args[i] = format!("-o={rebased}");
            }
        } else if let Some(spec) = args[i].strip_prefix("--override-ini=") {
            if let Some(rebased) = rebase_override_ini_pythonpath_spec(spec, project_root) {
                args[i] = format!("--override-ini={rebased}");
            }
        } else if args[i].starts_with("-o") && !args[i].starts_with("--") && args[i].len() > 2 {
            let spec = &args[i][2..];
            if let Some(rebased) = rebase_override_ini_pythonpath_spec(spec, project_root) {
                args[i] = format!("-o{rebased}");
            }
        }
        i += 1;
    }
}

fn rebase_override_ini_pythonpath_spec(spec: &str, project_root: &Path) -> Option<String> {
    let (k, v) = spec.split_once('=')?;
    if !k.trim().eq_ignore_ascii_case("pythonpath") {
        return None;
    }
    let rebased_entries: Vec<String> = discovery::split_shell_tokens(v)
        .into_iter()
        .filter(|tok| !tok.is_empty())
        .map(|entry| {
            let candidate = Path::new(&entry);
            let full = if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                project_root.join(candidate)
            };
            let s = full.to_string_lossy().replace('\\', "/");
            discovery::shlex_quote_ini_token(&s)
        })
        .collect();
    Some(format!("pythonpath={}", rebased_entries.join(" ")))
}

struct EphemeralConfigDir {
    dir: PathBuf,
    canon: PathBuf,
}

impl EphemeralConfigDir {
    fn from_tree(parent: &Path, tree: &InMemoryTree) -> Result<Self> {
        let mut entropy = [0u8; 8];
        let _ = getrandom::fill(&mut entropy);
        let mut hex = String::with_capacity(16);
        for b in entropy {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let dir = parent.join(format!("base-cfg-{hex}"));
        fs::create_dir_all(&dir)?;
        for rel in tree.paths() {
            if let Some(bytes) = tree.get(rel) {
                if let Some(sub) = Path::new(rel)
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                {
                    fs::create_dir_all(dir.join(sub))?;
                }
                fs::write(dir.join(rel), bytes)?;
            }
        }
        let canon = clean_canonical_path(fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone()));
        if let Ok(mut set) = trusted_ephemeral_config_dirs().lock() {
            set.insert(canon.clone());
        }
        Ok(Self { dir, canon })
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for EphemeralConfigDir {
    fn drop(&mut self) {
        if let Ok(mut set) = trusted_ephemeral_config_dirs().lock() {
            set.remove(&self.canon);
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn has_explicit_pytest_config_arg(
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_addopts: Option<&str>,
) -> bool {
    if config_file.is_some() || discovery::has_explicit_config_file_arg(extra_pytest_args) {
        return true;
    }
    env_addopts
        .is_some_and(|s| discovery::has_explicit_config_file_arg(&discovery::split_shell_tokens(s)))
}

fn is_pep578_audited_static_taint_reason(reason: &str) -> bool {
    let Some(callee) = reason.strip_prefix("call:") else {
        return false;
    };
    matches!(
        callee,
        "subprocess.run"
            | "subprocess.Popen"
            | "subprocess.call"
            | "subprocess.check_output"
            | "subprocess.check_call"
            | "Popen"
            | "os.popen"
            | "create_subprocess_exec"
            | "create_subprocess_shell"
    ) || callee.ends_with(".Popen")
        || callee.ends_with(".create_subprocess_exec")
        || callee.ends_with(".create_subprocess_shell")
}

/// True iff a static taint tag can never be discharged by worker-emitted dynamic traces.
fn is_worker_unclearable_static_taint(reason: &str) -> bool {
    !reason.starts_with("call:reflect.")
        && !reason.starts_with("network:reflect.")
        && !reason.starts_with("unresolved_namespace:")
        && !reason.starts_with("dynamic:")
        && !reason.starts_with("runtime:")
        && reason != "network:getattr.request.ctx"
        && !is_pep578_audited_static_taint_reason(reason)
}

fn has_empty_collection_candidate(graph: &DependencyGraph, exec_cfg: &RunConfig) -> bool {
    let Some(pure) = exec_cfg.pure_static_collection_files.as_ref() else {
        return false;
    };
    if pure.is_empty() {
        return false;
    }
    if exec_cfg.markers.is_some()
        || exec_cfg.keyword.is_some()
        || exec_cfg.priority_empty_candidates.is_some()
    {
        return true;
    }
    let has_mk_token = collect_effective_pytest_option_tokens(exec_cfg)
        .iter()
        .any(|t| {
            t == "-m"
                || t == "-k"
                || t.starts_with("-m=")
                || t.starts_with("-k=")
                || (t.starts_with("-m") && !t.starts_with("--") && t.len() > 2)
                || (t.starts_with("-k") && !t.starts_with("--") && t.len() > 2)
        });
    if has_mk_token {
        return true;
    }
    pure.iter()
        .any(|f| graph.tests_by_file.get(f).is_none_or(Vec::is_empty))
}

/// Collect permanent module-level static taints reachable from `file` solely through
/// module-scoped static imports, package inits, conftests, and Django category hubs.
/// A taint from an indirect symbol-scoped edge or conditional call can disappear when
/// the graph is rebuilt with observations, so only unconditional module taints qualify.
fn permanent_module_taints_for_file<'a>(
    graph: &'a DependencyGraph,
    file: &'a str,
) -> BTreeSet<&'a str> {
    let mut visited: BTreeSet<&'a str> = BTreeSet::new();
    let mut queue: std::collections::VecDeque<&'a str> = std::collections::VecDeque::new();
    let mut out: BTreeSet<&'a str> = BTreeSet::new();
    visited.insert(file);
    queue.push_back(file);
    while let Some(curr) = queue.pop_front() {
        if let Some(parsed) = graph.py_files.get(curr) {
            for r in &parsed.module_taint_reasons {
                if is_worker_unclearable_static_taint(r) {
                    out.insert(r.as_str());
                }
            }
        }
        if let Some(edges) = graph.forward_deps.get(curr) {
            for (target, edge) in edges {
                if edge.caller_symbols.is_none()
                    && (edge.kinds.contains(&EdgeKind::StaticImport)
                        || edge.kinds.contains(&EdgeKind::PackageInit)
                        || edge.kinds.contains(&EdgeKind::ConftestFile)
                        || edge.kinds.contains(&EdgeKind::DjangoDbModels)
                        || edge.kinds.contains(&EdgeKind::DjangoDbMigrations)
                        || edge.kinds.contains(&EdgeKind::DjangoSettings))
                    && visited.insert(target.as_str())
                {
                    queue.push_back(target.as_str());
                }
            }
        }
    }
    out
}

fn test_is_permanently_statically_tainted(
    graph: &DependencyGraph,
    record: &TestCacheKeyRecord,
    module_taints: &BTreeSet<&str>,
) -> bool {
    let pyrn_core::CacheSafety::TaintedAlwaysRun { reasons } = &record.safety else {
        return false;
    };
    if reasons.iter().any(|r| {
        r.starts_with("marker:")
            || r.starts_with("fixture:")
            || r == "parse_fallback"
            || r.starts_with("parse_fallback:")
            || r == "config_error"
            || r == "duplicate_test_definition"
            || r == "unindexed_existence_probe"
            || r.starts_with("unindexed_closure_dep:")
    }) {
        return true;
    }
    if reasons.iter().any(|r| module_taints.contains(r.as_str())) {
        return true;
    }
    graph
        .tests_by_file
        .get(&record.file_path)
        .is_some_and(|idxs| {
            idxs.iter().any(|&i| {
                graph.tests[i].nodeid == record.nodeid
                    && graph.tests[i].taint_reasons.iter().any(|r| {
                        is_worker_unclearable_static_taint(r)
                            && reasons.iter().any(|rec_r| rec_r == r)
                    })
            })
        })
}

/// Return files in `files_to_run` whose every remaining static test in `keys` is
/// permanently statically `TaintedAlwaysRun` and cannot be cleared by worker tracing
/// or seed an empty-collection cache entry.
fn collect_permanently_tainted_files(
    graph: &DependencyGraph,
    files: &[String],
    keys: &BTreeMap<String, TestCacheKeyRecord>,
    pure_static_collection_files: Option<&BTreeSet<String>>,
    has_empty_candidate: bool,
) -> BTreeSet<String> {
    if keys.is_empty() {
        return BTreeSet::new();
    }
    let mut keys_by_file: BTreeMap<&str, Vec<&TestCacheKeyRecord>> = BTreeMap::new();
    for rec in keys.values() {
        keys_by_file
            .entry(rec.file_path.as_str())
            .or_default()
            .push(rec);
    }
    let mut result = BTreeSet::new();
    for file in files {
        if has_empty_candidate
            && pure_static_collection_files.is_some_and(|pure| pure.contains(file))
        {
            continue;
        }
        let module_taints = permanent_module_taints_for_file(graph, file);
        match keys_by_file.get(file.as_str()) {
            Some(file_keys) if !file_keys.is_empty() => {
                if file_keys
                    .iter()
                    .all(|rec| test_is_permanently_statically_tainted(graph, rec, &module_taints))
                {
                    result.insert(file.clone());
                }
            }
            _ => {
                // A file with zero static `def test_*` keys (for example platform-gated
                // or dynamically collected tests) is still permanently tainted whenever it
                // unconditionally imports an unclearable module-level static taint.
                if !module_taints.is_empty() {
                    result.insert(file.clone());
                }
            }
        }
    }
    result
}

fn lower_tiers_to_dual_seed(effective_tier: ConfidenceTier) -> &'static [ConfidenceTier] {
    match effective_tier {
        ConfidenceTier::FullVerified => &[
            ConfidenceTier::TransitiveImpacted,
            ConfidenceTier::StrictImpacted,
        ],
        ConfidenceTier::TransitiveImpacted => &[ConfidenceTier::StrictImpacted],
        ConfidenceTier::StrictImpacted => &[],
    }
}

fn reverse_reachable_from_changes(
    graph: &DependencyGraph,
    changed_specs: &[ChangedFileSpec],
) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue = std::collections::VecDeque::new();
    for spec in changed_specs {
        let p = normalize_rel_path(&spec.path);
        if visited.insert(p.clone()) {
            queue.push_back(p);
        }
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(dependents) = graph.reverse_deps.get(&cur) {
            for dep in dependents {
                if visited.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    visited
}

pub(crate) fn collect_normalized_env() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in std::env::vars() {
        if k.eq_ignore_ascii_case(env_fp::INVOCATION_DIR_KEY) {
            continue;
        }
        #[cfg(windows)]
        {
            map.insert(k.to_ascii_uppercase(), v.clone());
        }
        map.insert(k, v);
    }
    map
}

const KNOWN_PURE_TEST_BASE_CLASSES: &[&str] = &[
    "object",
    "TestCase",
    "SimpleTestCase",
    "TransactionTestCase",
    "LiveServerTestCase",
    "unittest.TestCase",
    "django.test.TestCase",
    "django.test.SimpleTestCase",
    "django.test.TransactionTestCase",
];

/// Conservative static check: returns `true` if a test file might collect tests not visible as
/// direct `def test_*` functions (inherited `unittest.TestCase` mixins, `pytest_generate_tests`,
/// `load_tests`, or custom collectors). When `true`, `--cache` will still collect the file and
/// exclude only verified CAS hits rather than skipping the file completely.
fn file_may_have_non_static_tests(source: &str) -> bool {
    if source.contains("pytest_generate_tests")
        || source.contains("pytest_pycollect_makeitem")
        || source.contains("def load_tests")
        || source.contains("TestSuite")
    {
        return true;
    }
    for line in source.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("class ")
            && let Some(open_paren) = rest.find('(')
        {
            let cls_name = rest[..open_paren].trim();
            if cls_name.starts_with("Test") {
                let after = &rest[open_paren + 1..];
                let bases_str = after.split(')').next().unwrap_or(after).trim();
                for base in bases_str.split(',') {
                    let b = base.trim();
                    if b.is_empty() {
                        continue;
                    }
                    if !KNOWN_PURE_TEST_BASE_CLASSES.contains(&b) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn merge_env_override(
    base: &BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged = base.clone();
    for (k, v) in overrides {
        #[cfg(windows)]
        {
            merged.retain(|existing, _| !existing.eq_ignore_ascii_case(k));
        }
        if v == supervisor::ENV_REMOVE_SENTINEL {
            merged.remove(k);
            continue;
        }
        #[cfg(windows)]
        {
            merged.insert(k.to_ascii_uppercase(), v.clone());
        }
        merged.insert(k.clone(), v.clone());
    }
    merged
}

fn sanitized_env_addopts_tokens(
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_map: &BTreeMap<String, String>,
) -> Vec<String> {
    let Some(raw_env) = env_fp::env_get(env_map, "PYTEST_ADDOPTS")
        .filter(|v| *v != supervisor::ENV_REMOVE_SENTINEL)
    else {
        return Vec::new();
    };
    let env_tokens = discovery::split_shell_tokens(raw_env);
    let strip_cfg =
        config_file.is_some() || discovery::has_explicit_config_file_arg(extra_pytest_args);
    discovery::sanitize_pytest_addopts_tokens(&env_tokens, strip_cfg)
}

fn scan_pytest_arg_slice_for_configs(
    args: &[String],
    explicit_cfg_paths: &mut Vec<PathBuf>,
    override_pythonpaths: &mut Vec<String>,
) -> bool {
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--" {
            break;
        }
        if arg == "--rootdir" || arg.starts_with("--rootdir=") {
            // `--rootdir` changes pytest's config discovery and relative `pythonpath` base;
            // fail closed rather than fingerprinting the wrong search paths.
            return false;
        }
        if arg == "-c" || arg == "--config-file" {
            if let Some(next) = args.get(idx + 1) {
                explicit_cfg_paths.push(PathBuf::from(next));
                idx += 2;
                continue;
            }
            return false;
        } else if let Some(rest) = arg.strip_prefix("-c=") {
            explicit_cfg_paths.push(PathBuf::from(rest));
        } else if let Some(rest) = arg.strip_prefix("--config-file=") {
            explicit_cfg_paths.push(PathBuf::from(rest));
        } else if let Some(rest) = arg.strip_prefix("-c")
            && !rest.is_empty()
        {
            explicit_cfg_paths.push(PathBuf::from(rest));
        } else if arg == "-o" || arg == "--override-ini" {
            if let Some(next) = args.get(idx + 1) {
                let Some(maybe_pp) = parse_override_ini_spec(next) else {
                    return false;
                };
                if let Some(val) = maybe_pp {
                    override_pythonpaths.push(val);
                }
                idx += 2;
                continue;
            }
            return false;
        } else if let Some(rest) = arg
            .strip_prefix("-o=")
            .or_else(|| arg.strip_prefix("--override-ini="))
            .or_else(|| arg.strip_prefix("-o").filter(|r| !r.is_empty()))
        {
            let Some(maybe_pp) = parse_override_ini_spec(rest) else {
                return false;
            };
            if let Some(val) = maybe_pp {
                override_pythonpaths.push(val);
            }
        }
        idx += 1;
    }
    true
}

/// Read and hash any explicit pytest config file specified via `run_cfg.config_file` or `-c`
/// inside sanitized `PYTEST_ADDOPTS` / `extra_pytest_args`, AND validate/content-hash any
/// `pythonpath` search-path entries configured in explicit configs, auto-detected pytest configs,
/// or `-o pythonpath=...` overrides.
/// Returns `(false, None)` (fail closed) if a referenced config file cannot be read, if `--rootdir`
/// or `addopts` alter config/`pythonpath` resolution, or if `pythonpath` syntax cannot be parsed.
#[cfg(test)]
fn hash_explicit_pytest_configs(
    project_root: &Path,
    config_file: Option<&Path>,
    env_addopts_tokens: &[String],
    extra_pytest_args: &[String],
    indexed_repo_py_files: Option<&BTreeSet<String>>,
) -> (bool, Option<String>) {
    hash_explicit_pytest_configs_with_auth_base(
        project_root,
        None,
        config_file,
        env_addopts_tokens,
        extra_pytest_args,
        indexed_repo_py_files,
        None,
    )
}

fn hash_explicit_pytest_configs_with_auth_base(
    project_root: &Path,
    auth_base_cfg_dir: Option<&Path>,
    config_file: Option<&Path>,
    env_addopts_tokens: &[String],
    extra_pytest_args: &[String],
    indexed_repo_py_files: Option<&BTreeSet<String>>,
    workspace: Option<&PyrnConfig>,
) -> (bool, Option<String>) {
    let mut explicit_cfg_paths: Vec<PathBuf> = Vec::new();
    let mut override_pythonpaths: Vec<String> = Vec::new();
    if let Some(p) = config_file {
        explicit_cfg_paths.push(p.to_path_buf());
    }
    if !scan_pytest_arg_slice_for_configs(
        env_addopts_tokens,
        &mut explicit_cfg_paths,
        &mut override_pythonpaths,
    ) || !scan_pytest_arg_slice_for_configs(
        extra_pytest_args,
        &mut explicit_cfg_paths,
        &mut override_pythonpaths,
    ) {
        return (false, None);
    }

    let project_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );

    // Collect resolved `pythonpath` directories from explicit configs, auto-detected repo config
    // (when no explicit `-c` was passed), and `-o pythonpath=...` CLI overrides.
    let mut resolved_pythonpaths: Vec<PathBuf> = Vec::new();
    let mut effective_cfg_dir: Option<PathBuf> = None;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pyrn.pytest-cfg.v4\0");
    let mut has_any_payload = false;

    for raw in &explicit_cfg_paths {
        has_any_payload = true;
        // Preserve the lexical (non-dereferenced) config location to match pytest's
        // `os.path.abspath` resolution of relative settings on symlinked config files.
        let lexical_cfg = lexical_config_path(raw, project_root, &project_canon);
        let Ok(canon_cfg) = fs::canonicalize(&lexical_cfg).map(clean_canonical_path) else {
            return (false, None);
        };
        let Ok(bytes) = fs::read(&canon_cfg) else {
            return (false, None);
        };
        let cfg_dir = lexical_cfg.parent().unwrap_or(&project_canon).to_path_buf();
        effective_cfg_dir = Some(cfg_dir.clone());
        let text = String::from_utf8_lossy(&bytes);
        let Some(entries) = parse_pytest_config_pythonpath(&lexical_cfg, &text) else {
            return (false, None);
        };
        for entry in entries {
            let p = PathBuf::from(&entry);
            resolved_pythonpaths.push(if p.is_absolute() { p } else { cfg_dir.join(p) });
        }

        // Include normalized lexical config file location because pytest resolves relative
        // settings against the symlink's parent directory, not its dereferenced target.
        if let Some(rel) = env_fp::strip_prefix_portable(&lexical_cfg, &project_canon) {
            hasher.update(b"loc:project\0");
            hasher.update(&(rel.len() as u64).to_le_bytes());
            hasher.update(rel.as_bytes());
        } else {
            let loc = lexical_cfg.to_string_lossy().replace('\\', "/");
            hasher.update(b"loc:external\0");
            hasher.update(&(loc.len() as u64).to_le_bytes());
            hasher.update(loc.as_bytes());
        }
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }

    // Even without an explicit `-c`, an auto-detected pytest config (`pytest.toml`, `.pytest.toml`,
    // `pytest.ini`, `.pytest.ini`, `pyproject.toml`, `tox.ini`, `setup.cfg`) may declare
    // `pythonpath = .venv/src/dep` or a gitignored/excluded directory outside `InMemoryTree`.
    // When `--tia --base` materializes an authoritative base-config snapshot (`auth_base_cfg_dir`),
    // inspect that snapshot while stripping `auto_detect_canon` and resolving relative `pythonpath`
    // entries against `project_canon` so random temp-dir names never perturb CAS keys.
    if explicit_cfg_paths.is_empty() {
        let auto_detect_canon = match auth_base_cfg_dir {
            Some(base_dir) => clean_canonical_path(
                fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf()),
            ),
            None => project_canon.clone(),
        };
        let Some(auto_cfg_opt) = detect_effective_pytest_config(&auto_detect_canon) else {
            return (false, None);
        };
        if let Some(auto_cfg) = auto_cfg_opt {
            has_any_payload = true;
            let Ok(bytes) = fs::read(&auto_cfg) else {
                return (false, None);
            };
            let cfg_dir = if auth_base_cfg_dir.is_some() {
                project_canon.clone()
            } else {
                auto_cfg.parent().unwrap_or(&project_canon).to_path_buf()
            };
            effective_cfg_dir = Some(cfg_dir.clone());
            let text = String::from_utf8_lossy(&bytes);
            let Some(entries) = parse_pytest_config_pythonpath(&auto_cfg, &text) else {
                return (false, None);
            };
            for entry in entries {
                let p = PathBuf::from(&entry);
                resolved_pythonpaths.push(if p.is_absolute() { p } else { cfg_dir.join(p) });
            }
            if let Some(rel) = env_fp::strip_prefix_portable(&auto_cfg, &auto_detect_canon) {
                hasher.update(b"loc:auto\0");
                hasher.update(&(rel.len() as u64).to_le_bytes());
                hasher.update(rel.as_bytes());
            } else {
                let loc = auto_cfg.to_string_lossy().replace('\\', "/");
                hasher.update(b"loc:auto_external\0");
                hasher.update(&(loc.len() as u64).to_le_bytes());
                hasher.update(loc.as_bytes());
            }
            // Private group rows are covered by member keys. Other cold
            // requests omit only offline tools from the ambient key.
            let bytes = if let Some(config) = workspace
                && auto_cfg == auto_detect_canon.join("pyproject.toml")
            {
                pyrn_core::workspace::cold_config_projection(&bytes, config).unwrap_or(bytes)
            } else {
                bytes
            };
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
    }

    let override_base_dir = effective_cfg_dir.as_deref().unwrap_or(&project_canon);
    for raw_val in override_pythonpaths {
        let Some(entries) = split_simple_ini_pythonpath(&raw_val) else {
            return (false, None);
        };
        resolved_pythonpaths.clear();
        for entry in entries {
            let p = PathBuf::from(&entry);
            resolved_pythonpaths.push(if p.is_absolute() {
                p
            } else {
                override_base_dir.join(p)
            });
        }
    }

    if !resolved_pythonpaths.is_empty() {
        has_any_payload = true;
        if env_fp::hash_extra_search_paths(
            &mut hasher,
            &resolved_pythonpaths,
            &project_canon,
            indexed_repo_py_files,
        )
        .is_none()
        {
            return (false, None);
        }
    }

    if !has_any_payload {
        return (true, None);
    }
    (true, Some(hasher.finalize().to_hex().to_string()))
}

fn lexical_clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn lexical_config_path(raw: &Path, project_root: &Path, project_canon: &Path) -> PathBuf {
    if raw.is_relative() {
        return lexical_clean_path(&project_canon.join(raw));
    }
    if let Ok(rel) = raw.strip_prefix(project_root) {
        return lexical_clean_path(&project_canon.join(rel));
    }
    if let Some(rel) = env_fp::strip_prefix_portable(raw, project_canon) {
        return lexical_clean_path(&project_canon.join(rel));
    }
    lexical_clean_path(raw)
}

/// Detect the active pytest config file in `project_canon` following pytest 9's exact precedence:
/// `pytest.toml` > `.pytest.toml` > `pytest.ini` > `.pytest.ini` > `pyproject.toml` > `tox.ini` > `setup.cfg`.
/// Returns `None` (fail closed) if a candidate TOML config exists but cannot be read or parsed.
fn detect_effective_pytest_config(project_canon: &Path) -> Option<Option<PathBuf>> {
    for name in ["pytest.toml", ".pytest.toml", "pytest.ini", ".pytest.ini"] {
        let p = project_canon.join(name);
        if p.is_file() {
            return Some(Some(p));
        }
    }

    let pyproject = project_canon.join("pyproject.toml");
    let mut fallback_pyproject: Option<PathBuf> = None;
    if pyproject.is_file() {
        let text = fs::read_to_string(&pyproject).ok()?;
        let parsed: toml::Value = toml::from_str(&text).ok()?;
        let has_pytest_table = parsed
            .get("tool")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("pytest"))
            .and_then(toml::Value::as_table)
            .is_some();
        if has_pytest_table {
            return Some(Some(pyproject));
        }
        fallback_pyproject = Some(pyproject);
    }

    let tox = project_canon.join("tox.ini");
    if tox.is_file() {
        let text = fs::read_to_string(&tox).ok()?;
        if ini_has_section(&text, "pytest") {
            return Some(Some(tox));
        }
    }

    let setup_cfg = project_canon.join("setup.cfg");
    if setup_cfg.is_file() {
        let text = fs::read_to_string(&setup_cfg).ok()?;
        if ini_has_section(&text, "tool:pytest") {
            return Some(Some(setup_cfg));
        }
    }

    Some(fallback_pyproject)
}

fn ini_section_header_name(line: &str) -> Option<&str> {
    if line.starts_with(' ') || line.starts_with('\t') {
        return None;
    }
    let trimmed = line.trim();
    if !trimmed.starts_with('[') {
        return None;
    }
    let header = trimmed
        .split(['#', ';'])
        .next()
        .unwrap_or(trimmed)
        .trim_end();
    header
        .ends_with(']')
        .then(|| header[1..header.len() - 1].trim())
}

fn ini_has_section(text: &str, target_lower: &str) -> bool {
    text.lines().any(|line| {
        ini_section_header_name(line).is_some_and(|sec| sec.eq_ignore_ascii_case(target_lower))
    })
}

/// Inspect a `-o` / `--override-ini` spec (`key=value`).
/// Returns `None` (fail closed) if `addopts` overrides config or `pythonpath` flags,
/// `Some(Some(val))` for `pythonpath=...`, or `Some(None)` for unrelated options.
fn parse_override_ini_spec(spec: &str) -> Option<Option<String>> {
    let Some((k, v)) = spec.split_once('=') else {
        return Some(None);
    };
    let key = k.trim();
    let val = v.trim();
    if key.eq_ignore_ascii_case("pythonpath") {
        return Some(Some(val.to_owned()));
    }
    if key.eq_ignore_ascii_case("addopts") && addopts_may_alter_config_or_pythonpath(val) {
        return None;
    }
    Some(None)
}

fn addopts_may_alter_config_or_pythonpath(raw: &str) -> bool {
    if raw.to_ascii_lowercase().contains("pythonpath") {
        return true;
    }
    raw.split_whitespace().any(|tok| {
        let t = tok.trim_matches(|c| c == '"' || c == '\'');
        t == "-c"
            || t == "--config-file"
            || t == "--rootdir"
            || t == "-o"
            || t == "--override-ini"
            || t.starts_with("-c=")
            || t.starts_with("--config-file=")
            || t.starts_with("--rootdir=")
            || t.starts_with("-o=")
            || t.starts_with("--override-ini=")
            || (t.starts_with("-c") && !t.starts_with("--") && t.len() > 2)
            || (t.starts_with("-o") && !t.starts_with("--") && t.len() > 2)
    })
}

fn split_simple_ini_pythonpath(raw: &str) -> Option<Vec<String>> {
    // Reject configparser interpolation or quoted tokens we do not shell-unescape.
    if raw.contains("%(") || raw.contains('"') || raw.contains('\'') {
        return None;
    }
    Some(
        raw.split_whitespace()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

/// Extract `pythonpath` search-path entries from a pytest INI or TOML config file.
/// Returns `Some(vec)` on clean parse (empty if `pythonpath` is not configured) or `None`
/// (fail closed) if the file cannot be parsed reliably or `addopts` alters config/`pythonpath`.
fn parse_pytest_config_pythonpath(path: &Path, text: &str) -> Option<Vec<String>> {
    let is_toml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
    if is_toml {
        parse_toml_pythonpath(text)
    } else {
        parse_ini_pythonpath(text)
    }
}

fn parse_ini_pythonpath(text: &str) -> Option<Vec<String>> {
    let mut entries: Vec<String> = Vec::new();
    let mut in_pytest_section = false;
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            i += 1;
            continue;
        }
        if let Some(sec_raw) = ini_section_header_name(line) {
            let sec = sec_raw.to_ascii_lowercase();
            in_pytest_section = sec == "pytest" || sec == "tool:pytest";
            i += 1;
            continue;
        }
        if in_pytest_section
            && !line.starts_with(' ')
            && !line.starts_with('\t')
            && let Some(sep_idx) = line.find(['=', ':'])
        {
            let key = line[..sep_idx].trim();
            let is_pythonpath = key.eq_ignore_ascii_case("pythonpath");
            let is_addopts = key.eq_ignore_ascii_case("addopts");
            if is_pythonpath || is_addopts {
                // Match pytest's `iniconfig` parser (which preserves inline `#` and `;` tokens on
                // option values while skipping full-line comments) so CAS fingerprints hash every
                // directory that pytest actually adds to `sys.path`.
                let mut combined = line[sep_idx + 1..].trim().to_owned();
                i += 1;
                while i < lines.len() {
                    let cont = lines[i];
                    if cont.trim().is_empty() {
                        i += 1;
                        continue;
                    }
                    if cont.starts_with(' ') || cont.starts_with('\t') {
                        let ct = cont.trim();
                        if !ct.starts_with('#') && !ct.starts_with(';') {
                            if !combined.is_empty() {
                                combined.push(' ');
                            }
                            combined.push_str(ct);
                        }
                        i += 1;
                    } else {
                        break;
                    }
                }
                if is_addopts {
                    if addopts_may_alter_config_or_pythonpath(&combined) {
                        return None;
                    }
                } else {
                    let parsed = split_simple_ini_pythonpath(&combined)?;
                    entries.extend(parsed);
                }
                continue;
            }
        }
        i += 1;
    }
    Some(entries)
}

fn parse_toml_pythonpath(text: &str) -> Option<Vec<String>> {
    // Parse structurally with the `toml` crate so quoted keys (`"pythonpath"`), dotted keys
    // (`tool.pytest.ini_options.pythonpath = [...]`), inline tables, and pytest 9 native
    // `[pytest]` / `[tool.pytest]` tables are always recognized, failing closed on invalid TOML.
    let value: toml::Value = toml::from_str(text).ok()?;
    let mut entries: Vec<String> = Vec::new();
    let mut tables: Vec<&toml::value::Table> = Vec::new();

    if let Some(t) = value.get("pytest").and_then(toml::Value::as_table) {
        tables.push(t);
    }
    if let Some(tool_pytest) = value
        .get("tool")
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("pytest"))
        .and_then(toml::Value::as_table)
    {
        tables.push(tool_pytest);
        if let Some(ini_opts) = tool_pytest
            .get("ini_options")
            .and_then(toml::Value::as_table)
        {
            tables.push(ini_opts);
        }
    }

    for table in tables {
        if let Some(addopts_val) = table.get("addopts") {
            match addopts_val {
                toml::Value::String(s) => {
                    if addopts_may_alter_config_or_pythonpath(s) {
                        return None;
                    }
                }
                toml::Value::Array(arr) => {
                    for item in arr {
                        let s = item.as_str()?;
                        if addopts_may_alter_config_or_pythonpath(s) {
                            return None;
                        }
                    }
                }
                _ => return None,
            }
        }
        if let Some(pp_val) = table.get("pythonpath") {
            match pp_val {
                toml::Value::Array(arr) => {
                    for item in arr {
                        let s = item.as_str()?.trim();
                        if !s.is_empty() {
                            entries.push(s.to_owned());
                        }
                    }
                }
                toml::Value::String(s) => {
                    entries.extend(s.split_whitespace().map(str::to_owned));
                }
                _ => return None,
            }
        }
    }

    Some(entries)
}

async fn probe_interpreter_prefix(
    project_root: &Path,
    python_exe: &str,
    env_map: &BTreeMap<String, String>,
) -> Option<String> {
    let python = resolve_python_exe_for_project(python_exe, project_root, env_map)?;
    // The prefix itself is a key input. Startup customizations can make
    // a separate probe and worker disagree, regardless of Python version.
    const PROBE: &str = r"
import sys
if (
    type(sys.prefix) is not str
    or 'sitecustomize' in sys.modules
    or 'usercustomize' in sys.modules
):
    raise SystemExit(1)
print(sys.prefix.encode('utf-8').hex())
";
    let mut child = tokio::process::Command::new(python);
    child
        .args(["-B", "-c", PROBE])
        .current_dir(project_root)
        .env_clear()
        .envs(env_map)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(std::time::Duration::from_secs(5), child.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let prefix = std::str::from_utf8(&output.stdout).ok()?.trim_end();
    (!prefix.is_empty()
        && prefix.len().is_multiple_of(2)
        && prefix
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then(|| prefix.to_owned())
}

pub(crate) fn compute_runtime_env_fingerprint(
    project_root: &Path,
    python_exe: &str,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_map: &BTreeMap<String, String>,
    indexed_repo_py_files: Option<&BTreeSet<String>>,
) -> Option<(env_fp::InterpreterFingerprintEvidence, String)> {
    compute_runtime_env_fingerprint_with_auth_base(
        project_root,
        None,
        python_exe,
        config_file,
        extra_pytest_args,
        env_map,
        indexed_repo_py_files,
        &BTreeSet::new(),
        None,
    )
}

fn is_gitignored_verify_cache_output(project_root: &Path, relative: &str) -> bool {
    std::process::Command::new("git")
        .args(["check-ignore", "--quiet", "--", relative])
        .current_dir(project_root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[allow(clippy::too_many_arguments)]
fn compute_runtime_env_fingerprint_with_auth_base(
    project_root: &Path,
    auth_base_cfg_dir: Option<&Path>,
    python_exe: &str,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_map: &BTreeMap<String, String>,
    indexed_repo_py_files: Option<&BTreeSet<String>>,
    verified_outputs: &BTreeSet<String>,
    workspace: Option<&PyrnConfig>,
) -> Option<(env_fp::InterpreterFingerprintEvidence, String)> {
    let env_addopts_tokens = sanitized_env_addopts_tokens(config_file, extra_pytest_args, env_map);
    let (config_file_fp_valid, config_file_hash) = hash_explicit_pytest_configs_with_auth_base(
        project_root,
        auth_base_cfg_dir,
        config_file,
        &env_addopts_tokens,
        extra_pytest_args,
        indexed_repo_py_files,
        workspace,
    );
    if !config_file_fp_valid {
        return None;
    }
    let evidence = env_fp::compute_interpreter_fingerprint_for_verify_results(
        project_root,
        python_exe,
        env_map,
        indexed_repo_py_files,
        verified_outputs,
    )?;
    let mut h = blake3::Hasher::new();
    let write_lp = |hasher: &mut blake3::Hasher, data: &[u8]| {
        hasher.update(&(data.len() as u64).to_le_bytes());
        hasher.update(data);
    };
    write_lp(&mut h, b"pyrn.runtime-env.v2");
    // Older workers and CAS passes predate fail-closed Hypothesis marker detection.
    write_lp(&mut h, b"pyrn.hypothesis-taint.v1");
    // A cache entry can predate worker affinity for pytest's named groups.
    write_lp(&mut h, b"pyrn.pytest-worker-groups.v1");
    // Old cache entries can predate tracking reads of interpreter installation paths.
    write_lp(&mut h, b"pyrn.interpreter-location.v1");
    // Old passing and empty-collection entries can predate live directory evidence.
    write_lp(&mut h, b"pyrn.live-directory-inventory.v1");
    // Older traces do not distinguish stock metadata lookups from ordinary listings.
    write_lp(&mut h, b"pyrn.metadata-lookup-inventory.v2");
    // Older workers can miss source dependencies when a FastAPI context lookup is memoized.
    write_lp(&mut h, b"pyrn.fastapi-endpoint-context.v1");
    // Older workers missed directory listings retained by startup and collection hooks.
    write_lp(&mut h, b"pyrn.pytest-boot-assets.v2");
    write_lp(
        &mut h,
        env_fp::checkout_entry_points(project_root)?.as_bytes(),
    );
    // Old traces may also omit checkout inputs retained by collection hooks.
    write_lp(&mut h, b"pyrn.pytest-collection-assets.v1");
    // Old traces may omit checkout inputs read while importing pytest dependencies.
    write_lp(&mut h, b"pyrn.pytest-early-assets.v1");
    // Older signature checks could invoke a custom function dictionary's items method.
    write_lp(&mut h, b"pyrn.reflection-callback-guards.v3");
    // Older workers may have claimed audit evidence when CPython declined registration.
    write_lp(&mut h, b"pyrn.audit-hook-confirmation.v1");
    // Older rows can miss Python dependencies reached inside additional audit callbacks.
    write_lp(&mut h, b"pyrn.audit-callback-capture.v1");
    // Module fixture sharding can change fixture lifetimes. Old cache rows
    // shared a partition across both settings.
    let module_fixture_sharding = env_fp::env_get(env_map, scheduler::MODULE_FIXTURE_SHARDING_ENV)
        .is_some_and(scheduler::module_fixture_sharding_enabled);
    write_lp(&mut h, b"pyrn.module-fixture-sharding.v1");
    h.update(&[u8::from(module_fixture_sharding)]);
    if evidence.opaque_startup {
        // Cold and daemon runs shared these rows before daemon reuse was disabled.
        write_lp(&mut h, b"pyrn.opaque-startup-cold-cas.v1");
    }
    write_lp(&mut h, evidence.interpreter.fingerprint.as_bytes());
    match config_file_hash.as_deref() {
        Some(ch) => {
            write_lp(&mut h, b"cfg:set");
            write_lp(&mut h, ch.as_bytes());
        }
        None => write_lp(&mut h, b"cfg:none"),
    }
    write_lp(&mut h, b"env_addopts");
    h.update(&(env_addopts_tokens.len() as u64).to_le_bytes());
    for tok in &env_addopts_tokens {
        write_lp(&mut h, tok.as_bytes());
    }
    h.update(&(extra_pytest_args.len() as u64).to_le_bytes());
    for arg in extra_pytest_args {
        write_lp(&mut h, arg.as_bytes());
    }
    let rt_fp = h.finalize().to_hex().to_string();
    Some((evidence, rt_fp))
}

fn compute_authoritative_config_digest(
    cfg_tree: &InMemoryTree,
    workspace: Option<&PyrnConfig>,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"pyrn.auth-root-cfg.v1\0");
    for rel in pyrn_core::AUTHORITATIVE_CONFIG_PATHS {
        h.update(&(rel.len() as u64).to_le_bytes());
        h.update(rel.as_bytes());
        match cfg_tree.get(rel) {
            Some(bytes) => {
                // Git can store LF for a CRLF checkout. Normalize only PyRN's
                // own parsed settings here. File dependency edges stay raw.
                let projection = workspace.and_then(|config| match *rel {
                    "pyproject.toml" => pyrn_core::workspace::cold_config_projection(bytes, config),
                    ".pyrn.toml" | "pyrn.toml" if config.workspace.is_some() => Some(
                        std::str::from_utf8(bytes)
                            .ok()?
                            .replace("\r\n", "\n")
                            .into_bytes(),
                    ),
                    _ => None,
                });
                let bytes = projection.as_deref().unwrap_or(bytes);
                h.update(&[1u8]);
                h.update(&(bytes.len() as u64).to_le_bytes());
                h.update(bytes);
            }
            None => {
                h.update(&[0u8]);
            }
        }
    }
    h.finalize().to_hex().to_string()
}

fn listed_dir_contains(dir: &str, path: &str) -> bool {
    if dir == "." {
        return !path.contains('/');
    }
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn trace_observes_path(trace: &DynamicTestTrace, path: &str) -> bool {
    trace
        .read_assets
        .iter()
        .chain(&trace.boot_absent_assets)
        .any(|asset| asset == path)
        || trace.executed_py_files.iter().any(|file| file == path)
        || trace
            .listed_dirs
            .iter()
            .any(|dir| listed_dir_contains(dir, path))
}

fn is_sqlite_bookkeeping(
    path: &str,
    graph: &DependencyGraph,
    prior: &DynamicTraceIndex,
    traces: &[DynamicTestTrace],
) -> bool {
    let Some(database) = path.strip_suffix("-shm") else {
        return false;
    };
    let sidecar_registered_by_sqlite = |trace: &DynamicTestTrace| {
        trace
            .taint_reasons
            .iter()
            .any(|reason| reason == "dynamic:sqlite3.connect")
            && trace.read_assets.iter().any(|asset| asset == database)
            && trace.read_assets.iter().any(|asset| asset == path)
    };
    // SQLite can update read locks in shared memory during a query. The audit hook records
    // that sidecar together with the database on a trace that is already ineligible for CAS.
    if !traces.iter().any(sidecar_registered_by_sqlite) {
        return false;
    }
    if graph.reverse_deps.get(path).is_some_and(|files| {
        files.iter().any(|file| {
            graph
                .forward_deps
                .get(file)
                .and_then(|edges| edges.get(path))
                .is_none_or(|edge| {
                    edge.kinds
                        .iter()
                        .any(|kind| *kind != EdgeKind::DynamicTraceAsset)
                })
        })
    }) {
        return false;
    }
    // Keep independent traced reads, including evidence for cases skipped in this run.
    !traces
        .iter()
        .chain(prior.by_nodeid.values())
        .any(|trace| trace_observes_path(trace, path) && !sidecar_registered_by_sqlite(trace))
}

#[test]
fn sqlite_bookkeeping_keeps_independent_sidecar_reads_guarded() {
    let sidecar = "data.sqlite-shm";
    let sqlite = DynamicTestTrace {
        read_assets: vec!["data.sqlite".to_owned(), sidecar.to_owned()],
        taint_reasons: vec!["dynamic:sqlite3.connect".to_owned()],
        ..DynamicTestTrace::default()
    };
    let traces = [sqlite];
    let graph = DependencyGraph::build(&InMemoryTree::default(), None, GraphConfig::default());
    let mut prior = DynamicTraceIndex::default();
    assert!(is_sqlite_bookkeeping(sidecar, &graph, &prior, &traces));
    assert!(!is_sqlite_bookkeeping(sidecar, &graph, &prior, &[]));
    assert!(!is_sqlite_bookkeeping(
        "data.sqlite-wal",
        &graph,
        &prior,
        &traces
    ));

    let reader = DynamicTestTrace {
        read_assets: vec![sidecar.to_owned()],
        ..DynamicTestTrace::default()
    };
    let together = [traces[0].clone(), reader.clone()];
    assert!(!is_sqlite_bookkeeping(sidecar, &graph, &prior, &together));
    prior
        .by_nodeid
        .insert("test_reader.py::test_reader".to_owned(), reader);
    assert!(!is_sqlite_bookkeeping(sidecar, &graph, &prior, &traces));

    let tree = InMemoryTree::from_map(BTreeMap::from([
        (sidecar.to_owned(), b"shared memory".to_vec()),
        (
            "test_reader.py".to_owned(),
            b"def test_reader():\n    assert open('data.sqlite-shm').read()\n".to_vec(),
        ),
    ]));
    let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
    assert!(graph.reverse_deps.contains_key(sidecar));
    assert!(!is_sqlite_bookkeeping(
        sidecar,
        &graph,
        &DynamicTraceIndex::default(),
        &traces
    ));
}

fn compute_cas_env_fingerprint(
    base_env_fp: &str,
    runtime_env_fp: &str,
    auth_cfg_digest: &str,
    markers: Option<&str>,
    keyword: Option<&str>,
) -> String {
    let mut h = blake3::Hasher::new();
    let write_lp = |hasher: &mut blake3::Hasher, data: &[u8]| {
        hasher.update(&(data.len() as u64).to_le_bytes());
        hasher.update(data);
    };
    // Discard results seeded before callbacks and plugin inputs were tracked.
    write_lp(&mut h, b"pyrn.cas-env.v6");
    // Invalidate passes/empty-collection records created before completion hooks
    // were finalized and excluded from caching, before attempting any lookup.
    write_lp(&mut h, b"pyrn.session-completion.v1");
    write_lp(&mut h, base_env_fp.as_bytes());
    write_lp(&mut h, runtime_env_fp.as_bytes());
    write_lp(&mut h, b"auth_cfg");
    write_lp(&mut h, auth_cfg_digest.as_bytes());
    match markers {
        Some(m) => {
            write_lp(&mut h, b"m:set");
            write_lp(&mut h, m.as_bytes());
        }
        None => write_lp(&mut h, b"m:none"),
    }
    match keyword {
        Some(k) => {
            write_lp(&mut h, b"k:set");
            write_lp(&mut h, k.as_bytes());
        }
        None => write_lp(&mut h, b"k:none"),
    }
    h.finalize().to_hex().to_string()
}

type DiscoveredPathsWithProvenance = (
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeMap<String, Option<String>>,
    bool,
);

fn lexical_alias_context_impacted(
    alias_rel: &str,
    canon_rel: &str,
    reachable: &BTreeSet<String>,
) -> bool {
    if reachable.contains(alias_rel) {
        return true;
    }
    let alias_parent = alias_rel.rsplit_once('/').map_or("", |(d, _)| d);
    let canon_parent = canon_rel.rsplit_once('/').map_or("", |(d, _)| d);
    if alias_parent == canon_parent {
        return false;
    }
    let mut cur_opt = Some(alias_parent);
    while let Some(dir) = cur_opt {
        let cf = if dir.is_empty() {
            "conftest.py".to_owned()
        } else {
            format!("{dir}/conftest.py")
        };
        let init = if dir.is_empty() {
            "__init__.py".to_owned()
        } else {
            format!("{dir}/__init__.py")
        };
        if reachable.contains(&cf) || reachable.contains(&init) {
            return true;
        }
        cur_opt = if dir.is_empty() {
            None
        } else {
            Some(dir.rsplit_once('/').map_or("", |(p, _)| p))
        };
    }
    if alias_parent.is_empty() {
        reachable
            .iter()
            .any(|p| !p.contains('/') && p.ends_with(".py"))
    } else {
        let prefix = format!("{alias_parent}/");
        reachable
            .range(prefix.clone()..)
            .take_while(|p| p.starts_with(&prefix))
            .any(|p| p.ends_with(".py"))
    }
}

/// Discover matching test file paths (plus speculative custom-collector provenance and canonical
/// in-tree targets for symlink aliases) from the filesystem without reading file contents.
///
/// Delegates to [`discovery::collect_matching_test_paths_with_provenance`] so directory discovery
/// (including `.gitignore` filtering) and explicit file-target handling stay strictly identical to
/// uncached [`discover_test_files`] while avoiding redundant per-file reads.
fn discover_test_paths_without_reread(
    project_root: &Path,
    resolved_targets: &ResolvedTargets,
    effective: &discovery::EffectiveDiscoveryConfig,
    tree: &InMemoryTree,
    installed: &[(String, String)],
    run: &RunConfig,
    env: &BTreeMap<String, String>,
) -> DiscoveredPathsWithProvenance {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let mut plugins = effective.active_plugins.clone();
    plugins.extend(
        installed
            .iter()
            .filter(|(name, module)| {
                !effective.disabled_plugins.contains(name)
                    && !effective.disabled_plugins.contains(module)
            })
            .map(|(_, module)| module.clone()),
    );
    if let Some(explicit) = env_fp::env_get(env, "PYTEST_PLUGINS") {
        plugins.extend(explicit.split(',').map(|p| p.trim().to_owned()));
    }
    let mut search = effective.config.source_roots.clone();
    search.extend_from_slice(&effective.extra_pythonpath);
    if !plugins.is_empty() {
        search.extend(
            env_fp::collect_python_plugin_search_dirs(
                project_root,
                Some(&run.python_exe),
                &search,
                env_fp::env_get(env, "PYTHONPATH"),
                Some(env),
            )
            .into_iter()
            .map(|dir| dir.to_string_lossy().into_owned()),
        );
    }
    let (seen, spec_custom) = discovery::collect_matching_test_paths_with_provenance(
        &root_canon,
        resolved_targets,
        effective,
        &plugins,
        &search,
    );
    let mut paths = BTreeSet::new();
    let mut unindexed_alias_targets = BTreeMap::new();
    for (rel, abs_path) in seen {
        let norm_rel = normalize_rel_path(&rel);
        if tree.raw_blob_hash(&norm_rel).is_none() {
            let canon_in_tree = fs::canonicalize(&abs_path)
                .ok()
                .map(clean_canonical_path)
                .and_then(|canon| {
                    canon
                        .strip_prefix(&root_canon)
                        .ok()
                        .map(|r| normalize_rel_path(&r.to_string_lossy()))
                })
                .filter(|canon_rel| {
                    tree.raw_blob_hash(canon_rel).is_some()
                        && effective.config.matches_test_filename(canon_rel)
                });
            unindexed_alias_targets.insert(norm_rel.clone(), canon_in_tree);
        }
        paths.insert(norm_rel);
    }
    let mut conftests = BTreeSet::new();
    for path in &paths {
        for parent in Path::new(path).ancestors().skip(1) {
            if !conftests.insert(normalize_rel_path(
                &parent.join("conftest.py").to_string_lossy(),
            )) {
                break;
            }
        }
    }
    let collection = discovery::collection_hooks::collection_requirements(
        &root_canon,
        &conftests,
        &plugins,
        &search,
        effective.collection_markers(run.markers.as_deref()),
    );
    if collection.check_report_consumers() {
        for path in &paths {
            collection.observe_test(tree.get(path));
        }
    }
    let joint_collection =
        collection.scope() != discovery::collection_hooks::CollectionScope::Independent;
    (
        paths,
        spec_custom,
        unindexed_alias_targets,
        joint_collection,
    )
}

#[cfg(test)]
fn trace_graph_inputs_changed(
    existing: &DynamicTraceIndex,
    report: &RunReport,
    merged_count: usize,
    backend: &str,
) -> bool {
    trace_graph_inputs_changed_for_traces(existing, &report.traces, merged_count, backend)
}

fn trace_graph_inputs_changed_for_traces(
    existing: &DynamicTraceIndex,
    incoming_traces: &[DynamicTestTrace],
    merged_count: usize,
    backend: &str,
) -> bool {
    // The local merge retains untouched rows verbatim. A removal changes
    // the count or is paired with a new node ID, checked below. Duplicate
    // input rows can also collapse during the merge.
    if existing.by_nodeid.len() != merged_count || existing.trace_count != merged_count {
        return true;
    }
    let incoming_verified = pyrn_core::is_verified_pep669_audit_backend(backend);
    if incoming_verified {
        if !existing.is_all_backend_verified()
            || existing.is_all_symbols_backend_verified()
                != pyrn_core::is_verified_symbol_backend(backend)
            || existing.is_all_reflect_lines_backend_verified()
                != pyrn_core::is_verified_reflect_lines_backend(backend)
            || existing.is_all_getattr_ctx_backend_verified()
                != pyrn_core::is_verified_getattr_ctx_backend(backend)
            || existing.is_all_cwd_abspath_backend_verified()
                != pyrn_core::is_verified_cwd_abspath_backend(backend)
        {
            return true;
        }
    } else if existing.is_empty() || existing.has_any_verified_backend_trace() {
        // Keep transitions from empty, verified, or mixed-verified indexes to an
        // unverified backend forcing a rebuild, while allowing unchanged
        // all-unverified snapshots (e.g. all-`call_monitoring_skipped`) to compare
        // incoming records field-for-field.
        return true;
    }
    for tr in incoming_traces {
        let Some(prev) = existing.by_nodeid.get(&tr.nodeid) else {
            return true;
        };
        if normalize_rel_path(&prev.file_path) != normalize_rel_path(&tr.file_path)
            || prev.outcome != tr.outcome
            || prev.fixtures != tr.fixtures
            || prev.markers != tr.markers
            || prev.executed_py_files != tr.executed_py_files
            || prev.executed_symbols != tr.executed_symbols
            || prev.verified_fixture_imports != tr.verified_fixture_imports
            || prev.verified_reexport_bindings != tr.verified_reexport_bindings
            || prev.verified_type_registries != tr.verified_type_registries
            || prev.verified_dataclass_field_reads != tr.verified_dataclass_field_reads
            || prev.verified_direct_params != tr.verified_direct_params
            || prev.read_assets != tr.read_assets
            || prev.boot_absent_assets != tr.boot_absent_assets
            || prev.listed_dirs != tr.listed_dirs
            || prev.metadata_inventory_dirs != tr.metadata_inventory_dirs
            || prev.finder_dirs != tr.finder_dirs
            || prev.verified_run_module != tr.verified_run_module
            || prev.verified_python_child != tr.verified_python_child
            || prev.metadata_root_absent != tr.metadata_root_absent
            || prev.env_vars_read != tr.env_vars_read
            || prev.taint_reasons != tr.taint_reasons
            || prev.call_monitoring_skipped != tr.call_monitoring_skipped
        {
            return true;
        }
    }
    false
}

fn tiers_share_graph_config(a: ConfidenceTier, b: ConfidenceTier) -> bool {
    a == b
        || matches!(
            (a, b),
            (
                ConfidenceTier::FullVerified,
                ConfidenceTier::TransitiveImpacted
            ) | (
                ConfidenceTier::TransitiveImpacted,
                ConfidenceTier::FullVerified
            )
        )
}

fn canonical_checkout_id(project_root: &Path) -> String {
    let canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    canon.to_string_lossy().into_owned()
}

fn scope_cas_key_for_checkout(base_cache_key: &str, checkout_id: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pyrn.checkout-scoped-key.v1\0");
    hasher.update(base_cache_key.as_bytes());
    hasher.update(b"\0");
    hasher.update(checkout_id.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn resolve_relative_base_module(
    curr_mod: &str,
    is_pkg_init: bool,
    level: usize,
    sub_module: Option<&str>,
) -> String {
    let mut parts: Vec<&str> = if curr_mod.is_empty() {
        Vec::new()
    } else {
        curr_mod.split('.').collect()
    };
    let pops = level.saturating_sub(usize::from(is_pkg_init));
    for _ in 0..pops {
        parts.pop();
    }
    if let Some(sub) = sub_module
        && !sub.is_empty()
    {
        parts.extend(sub.split('.'));
    }
    parts.join(".")
}

fn parsed_file_imports_submodule_as_bare_value(
    p: &pyrn_core::ParsedPyFile,
    curr_mod: &str,
    is_pkg_init: bool,
    graph: &DependencyGraph,
) -> bool {
    if p.bare_value_names.is_empty() {
        return false;
    }
    for imp in &p.imports {
        if imp.is_whole_module {
            continue;
        }
        let base_mod = if imp.level == 0 {
            imp.module.clone().unwrap_or_default()
        } else {
            resolve_relative_base_module(curr_mod, is_pkg_init, imp.level, imp.module.as_deref())
        };
        for orig_name in &imp.names {
            if orig_name == "*" {
                continue;
            }
            let any_local_used = match imp.aliases.get(orig_name) {
                Some(locals) if !locals.is_empty() => {
                    locals.iter().any(|ln| p.bare_value_names.contains(ln))
                }
                _ => p.bare_value_names.contains(orig_name),
            };
            if !any_local_used {
                continue;
            }
            let cand = if base_mod.is_empty() {
                orig_name.clone()
            } else {
                format!("{base_mod}.{orig_name}")
            };
            if graph.module_to_path.contains_key(&cand) {
                return true;
            }
        }
    }
    false
}

fn parsed_file_top_level_uses_checkout_location(
    dep_path: &str,
    p: &pyrn_core::ParsedPyFile,
    graph: &DependencyGraph,
) -> bool {
    if p.parse_fallback
        || p.module_uses_checkout_location
        || p.uses_source_introspection
        || p.uses_unresolved_namespace
        || p.uses_dynamic_file_exec
        || p.has_checkout_sensitive_asset_io()
        || p.uses_unresolvable_dynamic_import
    {
        return true;
    }
    let curr_mod = graph
        .path_to_module
        .get(dep_path)
        .map_or("", String::as_str);
    let is_pkg_init = dep_path == "__init__.py" || dep_path.ends_with("/__init__.py");
    if parsed_file_imports_submodule_as_bare_value(p, curr_mod, is_pkg_init, graph) {
        return true;
    }
    (dep_path == "conftest.py" || dep_path.ends_with("/conftest.py"))
        && p.hook_symbols
            .iter()
            .any(|h| p.symbols.get(h).is_some_and(|s| s.uses_checkout_location))
}

fn parsed_filter_uses_checkout_location(
    dep_path: &str,
    p: &pyrn_core::ParsedPyFile,
    filter: &pyrn_core::SymbolFilter,
    use_sym: bool,
    graph: &DependencyGraph,
) -> bool {
    if parsed_file_top_level_uses_checkout_location(dep_path, p, graph) {
        return true;
    }
    match (use_sym && !p.defines_module_getattr, filter) {
        (false, _) | (true, pyrn_core::SymbolFilter::All) => {
            p.symbols.values().any(|s| s.uses_checkout_location)
        }
        (true, pyrn_core::SymbolFilter::Named(names)) => {
            if !names.iter().all(|nm| p.symbols.contains_key(nm)) {
                p.symbols.values().any(|s| s.uses_checkout_location)
            } else {
                let mut seeds = names.clone();
                for pref in &p.eager_taint_referenced_names {
                    if p.symbols.contains_key(pref) {
                        seeds.insert(pref.clone());
                    }
                }
                p.intra_taint_symbol_deps(&seeds)
                    .iter()
                    .any(|sym| p.symbols.get(sym).is_some_and(|s| s.uses_checkout_location))
            }
        }
        (true, pyrn_core::SymbolFilter::PreambleOnly) => {
            let seeds: BTreeSet<String> = p
                .eager_taint_referenced_names
                .iter()
                .filter(|pref| p.symbols.contains_key(*pref))
                .cloned()
                .collect();
            p.intra_taint_symbol_deps(&seeds)
                .iter()
                .any(|sym| p.symbols.get(sym).is_some_and(|s| s.uses_checkout_location))
        }
    }
}

/// Scope CAS keys by canonical checkout directory strictly for tests whose AST, active/autouse
/// fixtures, or transitive module/symbol closure may observe checkout-location state (`__file__`,
/// `os.getcwd()`, `Path.resolve()`, `sys.path`, `request`/`pytestconfig`, etc.).
///
/// Location-independent tests keep checkout-agnostic keys (enabling cross-worktree CAS hits),
/// while location-dependent tests keep full single-checkout CAS reuse without cross-checkout
/// false positives.
fn apply_checkout_scoping_to_test_keys(
    records: &mut [TestCacheKeyRecord],
    graph: &DependencyGraph,
    dynamic_idx: &DynamicTraceIndex,
    tier: ConfidenceTier,
    checkout_id: &str,
) {
    let use_sym = tier == ConfidenceTier::StrictImpacted && graph.config.symbol_level_tia;
    let test_by_nodeid: BTreeMap<&str, &pyrn_core::TestNode> =
        graph.tests.iter().map(|t| (t.nodeid.as_str(), t)).collect();
    let mut file_closure_cache: BTreeMap<String, (bool, Vec<String>)> = BTreeMap::new();
    let mut dyn_file_uses_loc_cache: std::collections::HashMap<&str, bool> =
        std::collections::HashMap::new();

    // Only untainted records can be looked up or written. Records that become
    // eligible after tracing are recomputed and scoped with that newer graph.
    for rec in records.iter_mut().filter(|rec| !rec.safety.is_tainted()) {
        let (closure_uses_loc, provider_files) = file_closure_cache
            .entry(rec.file_path.clone())
            .or_insert_with(|| {
                let closure = graph.transitive_deps_detailed(&rec.file_path, use_sym);
                let mut uses_loc = false;
                let mut providers = Vec::new();
                for (dep, filter) in &closure {
                    let Some(p) = graph.py_files.get(dep) else {
                        continue;
                    };
                    if !p.fixtures.is_empty() {
                        providers.push(dep.clone());
                    }
                    let dep_loc = if dep == &rec.file_path {
                        parsed_file_top_level_uses_checkout_location(dep, p, graph)
                    } else {
                        parsed_filter_uses_checkout_location(dep, p, filter, use_sym, graph)
                    };
                    if dep_loc {
                        uses_loc = true;
                    }
                }
                if !providers.iter().any(|f| f == &rec.file_path)
                    && graph
                        .py_files
                        .get(&rec.file_path)
                        .is_some_and(|p| !p.fixtures.is_empty())
                {
                    providers.push(rec.file_path.clone());
                }
                (uses_loc, providers)
            });

        let mut uses_loc = *closure_uses_loc;
        let Some(&test_node) = test_by_nodeid.get(rec.nodeid.as_str()) else {
            rec.cache_key = scope_cas_key_for_checkout(&rec.cache_key, checkout_id);
            continue;
        };
        if test_node.uses_checkout_location {
            uses_loc = true;
        }

        let base_nid = base_nodeid(&rec.nodeid);
        let dyn_deps = dynamic_idx
            .by_base_nodeid
            .get(&base_nid)
            .or_else(|| dynamic_idx.by_test_file.get(&rec.file_path));

        if !uses_loc && let Some(d) = dyn_deps {
            for exec_py in &d.executed_py_files {
                if exec_py == &rec.file_path {
                    continue;
                }
                let dep_loc = *dyn_file_uses_loc_cache
                    .entry(exec_py.as_str())
                    .or_insert_with(|| match graph.py_files.get(exec_py) {
                        Some(p) => parsed_filter_uses_checkout_location(
                            exec_py,
                            p,
                            &pyrn_core::SymbolFilter::All,
                            false,
                            graph,
                        ),
                        None => true,
                    });
                if dep_loc {
                    uses_loc = true;
                    break;
                }
            }
        }

        if !uses_loc {
            let mut seen_fx = BTreeSet::new();
            let mut fx_queue = std::collections::VecDeque::new();
            for fx in &test_node.fixture_params {
                if seen_fx.insert(fx.clone()) {
                    fx_queue.push_back(fx.clone());
                }
            }
            if let Some(d) = dyn_deps {
                for fx in &d.fixtures {
                    if seen_fx.insert(fx.clone()) {
                        fx_queue.push_back(fx.clone());
                    }
                }
            }
            for prov_file in provider_files.iter() {
                if let Some(p) = graph.py_files.get(prov_file) {
                    for fx in &p.fixtures {
                        if fx.autouse
                            && !fx.is_cache_reset_only
                            && (!fx.is_db_conditional || test_node.uses_django_db)
                            && seen_fx.insert(fx.name.clone())
                        {
                            fx_queue.push_back(fx.name.clone());
                        }
                    }
                }
            }
            while let Some(fx_name) = fx_queue.pop_front() {
                if pyrn_core::parser::is_checkout_location_fixture(&fx_name) {
                    uses_loc = true;
                    break;
                }
                for prov_file in provider_files.iter() {
                    let Some(p) = graph.py_files.get(prov_file) else {
                        continue;
                    };
                    for fx_def in &p.fixtures {
                        if fx_def.name != fx_name {
                            continue;
                        }
                        if fx_def.uses_checkout_location {
                            uses_loc = true;
                            break;
                        }
                        for dep_param in &fx_def.params {
                            if seen_fx.insert(dep_param.clone()) {
                                fx_queue.push_back(dep_param.clone());
                            }
                        }
                    }
                    if uses_loc {
                        break;
                    }
                }
                if uses_loc {
                    break;
                }
            }
        }

        if uses_loc {
            rec.cache_key = scope_cas_key_for_checkout(&rec.cache_key, checkout_id);
        }
    }
}

fn scope_collection_key_if_checkout_dependent(
    file_path: &str,
    mut rec: FileCollectionKeyRecord,
    graph: &DependencyGraph,
    checkout_id: &str,
) -> FileCollectionKeyRecord {
    let (_pure, closure) = graph.collection_import_closure(file_path);
    let uses_loc = closure.iter().any(|dep| {
        graph.py_files.get(dep).is_some_and(|p| {
            parsed_filter_uses_checkout_location(
                dep,
                p,
                &pyrn_core::SymbolFilter::All,
                false,
                graph,
            )
        })
    });
    if uses_loc {
        rec.cache_key = scope_cas_key_for_checkout(&rec.cache_key, checkout_id);
    }
    rec
}

fn compute_file_collection_keys_parallel(
    graph: &DependencyGraph,
    selected_files: &BTreeSet<String>,
    env_map: &BTreeMap<String, String>,
    effective_tier: ConfidenceTier,
    checkout_id: &str,
) -> BTreeMap<String, FileCollectionKeyRecord> {
    let files: Vec<&String> = selected_files
        .iter()
        .filter(|file| {
            graph.py_files.get(*file).is_some_and(|parsed| {
                !parsed.parse_fallback && parsed.has_pure_static_collection_surface
            })
        })
        .collect();
    let eligible_key = |file: &String| {
        let rec = graph.compute_file_collection_key_for_path(file, env_map, effective_tier);
        rec.pure_static_collection_surface.then(|| {
            let rec = scope_collection_key_if_checkout_dependent(file, rec, graph, checkout_id);
            (file.clone(), rec)
        })
    };
    if files.len() < 32 {
        return files.into_iter().filter_map(eligible_key).collect();
    }

    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .clamp(1, 16)
        .min(files.len());
    let chunk_size = files.len().div_ceil(threads);
    let mut out = BTreeMap::new();
    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(threads);
        for chunk in files.chunks(chunk_size) {
            handles.push(s.spawn(move || {
                chunk
                    .iter()
                    .copied()
                    .filter_map(eligible_key)
                    .collect::<Vec<_>>()
            }));
        }
        for handle in handles {
            if let Ok(part) = handle.join() {
                for (k, v) in part {
                    out.insert(k, v);
                }
            }
        }
    });
    out
}

fn daemon_untraced_marker_path(layout: &CacheLayout) -> PathBuf {
    layout.runtime_dir.join("daemon_untraced.marker")
}

async fn mark_daemon_untraced_if_running(
    layout: &CacheLayout,
    project_root: &Path,
    run_cfg: &RunConfig,
) {
    if let Ok(DaemonResponse::Status {
        pid, code_epoch, ..
    }) = daemon_status(
        project_root,
        &run_cfg.python_exe,
        run_cfg.role,
        run_cfg.cache_dir.as_deref(),
    )
    .await
    {
        let marker = daemon_untraced_marker_path(layout);
        let _ = fs::write(marker, format!("{pid}:{code_epoch}"));
    }
}

async fn daemon_untraced_marker_matches(
    layout: &CacheLayout,
    project_root: &Path,
    run_cfg: &RunConfig,
) -> bool {
    let marker = daemon_untraced_marker_path(layout);
    let Ok(raw) = fs::read_to_string(&marker) else {
        return false;
    };
    let expected = raw.trim();
    if expected.is_empty() {
        return false;
    }
    match daemon_status(
        project_root,
        &run_cfg.python_exe,
        run_cfg.role,
        run_cfg.cache_dir.as_deref(),
    )
    .await
    {
        Ok(DaemonResponse::Status {
            pid, code_epoch, ..
        }) => {
            let current = format!("{pid}:{code_epoch}");
            if current == expected {
                true
            } else {
                let _ = fs::remove_file(&marker);
                false
            }
        }
        _ => true,
    }
}

fn extra_args_maxfail_limit(extra_pytest_args: &[String]) -> Option<usize> {
    let mut limit: Option<usize> = None;
    let mut i = 0usize;
    while i < extra_pytest_args.len() {
        let arg = &extra_pytest_args[i];
        if arg == "--" {
            break;
        }
        if arg == "-x" || arg == "--exitfirst" {
            limit = Some(1);
        } else if let Some(raw) = arg.strip_prefix("--maxfail=") {
            limit = raw.trim().parse::<usize>().ok().filter(|&n| n > 0);
        } else if arg == "--maxfail"
            && let Some(raw) = extra_pytest_args.get(i + 1)
        {
            limit = raw.trim().parse::<usize>().ok().filter(|&n| n > 0);
            i += 2;
            continue;
        }
        i += 1;
    }
    limit
}

fn extra_args_have_maxfail(extra_pytest_args: &[String]) -> bool {
    extra_args_maxfail_limit(extra_pytest_args).is_some()
}

fn split_addopts_tokens(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else if ch == '\\'
                && q == '"'
                && let Some(&next) = chars.peek()
                && (next == '"' || next == '\\')
            {
                cur.push(chars.next().unwrap());
            } else {
                cur.push(ch);
            }
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn extract_explicit_config_from_tokens(tokens: &[String]) -> Option<PathBuf> {
    let mut found: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--" {
            break;
        }
        if tok == "-c" || tok == "--config-file" {
            if let Some(next) = tokens.get(i + 1) {
                found = Some(PathBuf::from(next));
                i += 2;
                continue;
            }
        } else if let Some(rest) = tok
            .strip_prefix("-c=")
            .or_else(|| tok.strip_prefix("--config-file="))
            .or_else(|| {
                tok.strip_prefix("-c")
                    .filter(|r| !r.is_empty() && !tok.starts_with("--"))
            })
        {
            found = Some(PathBuf::from(rest));
        }
        i += 1;
    }
    found
}

fn extract_override_addopts_from_tokens(tokens: &[String]) -> Option<Vec<String>> {
    let mut override_tokens: Option<Vec<String>> = None;
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--" {
            break;
        }
        let spec_opt = if tok == "-o" || tok == "--override-ini" {
            i += 1;
            tokens.get(i).map(String::as_str)
        } else {
            tok.strip_prefix("-o=")
                .or_else(|| tok.strip_prefix("--override-ini="))
                .or_else(|| {
                    tok.strip_prefix("-o")
                        .filter(|r| !r.is_empty() && !tok.starts_with("--"))
                })
        };
        if let Some(spec) = spec_opt
            && let Some((k, v)) = spec.split_once('=')
            && k.trim().eq_ignore_ascii_case("addopts")
        {
            override_tokens = Some(split_addopts_tokens(v));
        }
        i += 1;
    }
    override_tokens
}

fn extract_config_addopts_tokens(path: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let is_toml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
    if is_toml {
        let Ok(value) = toml::from_str::<toml::Value>(&text) else {
            return Vec::new();
        };
        let mut tables = Vec::new();
        if let Some(t) = value.get("pytest").and_then(toml::Value::as_table) {
            tables.push(t);
        }
        if let Some(tp) = value
            .get("tool")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("pytest"))
            .and_then(toml::Value::as_table)
        {
            tables.push(tp);
            if let Some(ini) = tp.get("ini_options").and_then(toml::Value::as_table) {
                tables.push(ini);
            }
        }
        for table in tables {
            if let Some(val) = table.get("addopts") {
                match val {
                    toml::Value::String(s) => return split_addopts_tokens(s),
                    toml::Value::Array(arr) => {
                        let mut toks = Vec::new();
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                toks.extend(split_addopts_tokens(s));
                            }
                        }
                        return toks;
                    }
                    _ => {}
                }
            }
        }
        return Vec::new();
    }

    let mut in_pytest_section = false;
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            i += 1;
            continue;
        }
        if let Some(sec_raw) = ini_section_header_name(line) {
            let sec = sec_raw.to_ascii_lowercase();
            in_pytest_section = sec == "pytest" || sec == "tool:pytest";
            i += 1;
            continue;
        }
        if in_pytest_section
            && !line.starts_with(' ')
            && !line.starts_with('\t')
            && let Some(sep_idx) = line.find(['=', ':'])
            && line[..sep_idx].trim().eq_ignore_ascii_case("addopts")
        {
            let mut combined = line[sep_idx + 1..].trim().to_owned();
            i += 1;
            while i < lines.len() {
                let cont = lines[i];
                if cont.trim().is_empty() {
                    i += 1;
                    continue;
                }
                if cont.starts_with(' ') || cont.starts_with('\t') {
                    let ct = cont.trim();
                    if !ct.starts_with('#') && !ct.starts_with(';') {
                        if !combined.is_empty() {
                            combined.push(' ');
                        }
                        combined.push_str(ct);
                    }
                    i += 1;
                } else {
                    break;
                }
            }
            return split_addopts_tokens(&combined);
        }
        i += 1;
    }
    Vec::new()
}

fn collect_effective_pytest_option_tokens(run_cfg: &RunConfig) -> Vec<String> {
    let env_addopts = match env_fp::env_get(&run_cfg.env_overrides, "PYTEST_ADDOPTS") {
        Some(v) if v == supervisor::ENV_REMOVE_SENTINEL => None,
        Some(v) => Some(v.to_owned()),
        None => std::env::var("PYTEST_ADDOPTS").ok(),
    };
    let env_tokens = env_addopts
        .as_deref()
        .map(split_addopts_tokens)
        .unwrap_or_default();

    let effective_cfg_path = run_cfg
        .config_file
        .clone()
        .or_else(|| extract_explicit_config_from_tokens(&run_cfg.extra_pytest_args))
        .or_else(|| extract_explicit_config_from_tokens(&env_tokens))
        .map(|p| {
            if p.is_absolute() {
                p
            } else {
                run_cfg.project_root.join(p)
            }
        })
        .or_else(|| PyrnConfig::detect_pytest_config_in_dir(&run_cfg.project_root));

    let mut config_tokens = effective_cfg_path
        .as_deref()
        .map(extract_config_addopts_tokens)
        .unwrap_or_default();
    if let Some(ov) = extract_override_addopts_from_tokens(&env_tokens) {
        config_tokens = ov;
    }
    if let Some(ov) = extract_override_addopts_from_tokens(&run_cfg.extra_pytest_args) {
        config_tokens = ov;
    }

    let mut all = config_tokens;
    all.extend(env_tokens);
    all.extend(run_cfg.extra_pytest_args.iter().cloned());
    all
}

fn parse_item_filters_from_tokens<'a>(
    tokens: &'a [String],
) -> (Option<&'a str>, Option<&'a str>, bool) {
    let mut last_markexpr: Option<&'a str> = None;
    let mut last_keyword: Option<&'a str> = None;
    let mut has_deselect = false;
    let mut i = 0usize;
    while i < tokens.len() {
        let s = tokens[i].as_str();
        if s == "--" {
            break;
        }
        if s == "-m" {
            last_markexpr = tokens.get(i + 1).map(String::as_str);
            i += 2;
            continue;
        }
        if s == "-k" || s == "--keyword" {
            last_keyword = tokens.get(i + 1).map(String::as_str);
            i += 2;
            continue;
        }
        if let Some(val) = s.strip_prefix("--keyword=") {
            last_keyword = Some(val);
            i += 1;
            continue;
        }
        if s == "--deselect" {
            if tokens.get(i + 1).is_some_and(|v| !v.trim().is_empty()) {
                has_deselect = true;
            }
            i += 2;
            continue;
        }
        if let Some(val) = s.strip_prefix("--deselect=") {
            if !val.trim().is_empty() {
                has_deselect = true;
            }
            i += 1;
            continue;
        }
        if matches!(
            s,
            "-c" | "--config-file"
                | "-o"
                | "--override-ini"
                | "-r"
                | "-W"
                | "--pythonwarnings"
                | "-p"
                | "-n"
                | "--numprocesses"
                | "--rootdir"
                | "--confcutdir"
                | "--basetemp"
                | "--tb"
                | "--capture"
                | "--color"
                | "--durations"
                | "--doctest-glob"
                | "--junitxml"
                | "--junit-xml"
                | "--ignore"
                | "--ignore-glob"
                | "--maxfail"
        ) {
            i += 2;
            continue;
        }
        if let Some(rest) = s.strip_prefix('-')
            && !s.starts_with("--")
            && !rest.is_empty()
        {
            for (idx, ch) in rest.char_indices() {
                let tail = &rest[idx + ch.len_utf8()..];
                match ch {
                    'm' => {
                        if tail.is_empty() {
                            last_markexpr = tokens.get(i + 1).map(String::as_str);
                            i += 1;
                        } else {
                            last_markexpr = Some(tail.strip_prefix('=').unwrap_or(tail));
                        }
                        break;
                    }
                    'k' => {
                        if tail.is_empty() {
                            last_keyword = tokens.get(i + 1).map(String::as_str);
                            i += 1;
                        } else {
                            last_keyword = Some(tail.strip_prefix('=').unwrap_or(tail));
                        }
                        break;
                    }
                    'c' | 'o' | 'r' | 'W' | 'p' | 'n' => {
                        if tail.is_empty() {
                            i += 1;
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }
    (last_markexpr, last_keyword, has_deselect)
}

fn run_has_active_item_filter_with_tokens(run_cfg: &RunConfig, tokens: &[String]) -> bool {
    let (token_markexpr, token_keyword, has_deselect) = parse_item_filters_from_tokens(tokens);
    let effective_markexpr = run_cfg.markers.as_deref().or(token_markexpr);
    let effective_keyword = run_cfg.keyword.as_deref().or(token_keyword);
    effective_markexpr.is_some_and(|m| !m.trim().is_empty())
        || effective_keyword.is_some_and(|k| !k.trim().is_empty())
        || has_deselect
}

fn tokens_have_selection_filter(tokens: &[String]) -> bool {
    tokens.iter().take_while(|a| a.as_str() != "--").any(|tok| {
        tok == "-k"
            || tok == "-m"
            || tok == "--deselect"
            || tok == "--ignore"
            || tok == "--ignore-glob"
            || tok == "--lf"
            || tok == "--last-failed"
            || tok.starts_with("--deselect=")
            || tok.starts_with("--ignore=")
            || tok.starts_with("--ignore-glob=")
            || (tok.starts_with("-k") && !tok.starts_with("--"))
            || (tok.starts_with("-m") && !tok.starts_with("--"))
    })
}

fn is_pytest_usage_error_message(msg: &str) -> bool {
    msg.contains("Wrong expression passed to '-m'")
        || msg.contains("Wrong expression passed to '-k'")
        || msg.contains("UsageError")
        || msg.starts_with("ERROR: not found:")
}

/// Deduplicate collection errors and enforce pytest-compatible exit-code parity (`R2-40`):
/// - Nonexistent explicit `file.py::nodeid` targets -> exit `4` (`ERROR: not found: ...`)
/// - Invalid `-m`/`-k` expressions (`UsageError`) -> exit `4`
/// - Collection errors (`SyntaxError`/`ImportError`/etc.) -> exit `2`
fn normalize_report_exit_code_and_errors(
    report: &mut RunReport,
    resolved_targets: &ResolvedTargets,
    run_cfg: &RunConfig,
    tia_enabled: bool,
) {
    if report.collection_errors.len() > 1 {
        let mut seen = BTreeSet::new();
        report.collection_errors.retain(|err| {
            let dedup_key = if is_pytest_usage_error_message(err) {
                err.find("UsageError:")
                    .or_else(|| err.find("wrong expression passed to"))
                    .or_else(|| err.find("ERROR: not found:"))
                    .map_or(err.as_str(), |idx| err[idx..].trim())
            } else {
                err.as_str()
            };
            seen.insert(dedup_key.to_owned())
        });
    }

    let effective_option_tokens = collect_effective_pytest_option_tokens(run_cfg);
    let effective_maxfail = run_cfg
        .maxfail
        .filter(|&n| n > 0)
        .or_else(|| extra_args_maxfail_limit(&effective_option_tokens));
    let total_failures = report
        .failed
        .saturating_add(report.errors)
        .saturating_add(report.crashed)
        .saturating_add(report.timed_out);
    let maxfail_reached = effective_maxfail.is_some_and(|limit| total_failures >= limit);
    let execution_aborted = !run_cfg.collect_only
        && (maxfail_reached
            || report.crashed > 0
            || report.timed_out > 0
            || (report.total_collected > 0 && report.results.len() < report.total_collected));

    let can_check_missing_explicit_nodeids = !tia_enabled
        && !run_cfg.last_failed
        && !execution_aborted
        && report.deselected == 0
        && run_cfg.markers.is_none()
        && run_cfg.keyword.is_none()
        && run_cfg.ignore.is_empty()
        && run_cfg.ignore_globs.is_empty()
        && !tokens_have_selection_filter(&effective_option_tokens)
        && report.collection_errors.is_empty()
        && !resolved_targets.explicit_nodeids_by_file.is_empty();

    if can_check_missing_explicit_nodeids {
        let mut missing_selectors: Vec<String> = Vec::new();
        for sels in resolved_targets.explicit_nodeids_by_file.values() {
            for sel in sels {
                let matched = report
                    .collected_nodeids
                    .iter()
                    .any(|nid| nodeid_matches_selector(nid, sel))
                    || (!run_cfg.collect_only
                        && report
                            .results
                            .iter()
                            .any(|r| nodeid_matches_selector(&r.nodeid, sel)));
                if !matched {
                    missing_selectors.push(sel.clone());
                }
            }
        }
        for sel in missing_selectors {
            report
                .collection_errors
                .push(format!("ERROR: not found: {sel}"));
        }
    }

    if !report.collection_errors.is_empty() {
        let is_usage_err = report
            .collection_errors
            .iter()
            .any(|e| is_pytest_usage_error_message(e));
        report.verdict = ExecVerdict::ConfigError;
        report.exit_code = if is_usage_err { 4 } else { 2 };
    }
}

fn collect_executed_full_files(
    report: &RunReport,
    resolved_targets: &ResolvedTargets,
    run_cfg: &RunConfig,
    exclude_by_file: Option<&BTreeMap<String, Vec<String>>>,
    cached_base_nodeids: Option<&BTreeSet<String>>,
) -> BTreeSet<String> {
    let effective_option_tokens = collect_effective_pytest_option_tokens(run_cfg);
    let total_failures = report.failed + report.errors + report.timed_out + report.crashed;
    let executed_non_cached = report
        .results
        .iter()
        .filter(|r| {
            !matches!(r.outcome, TestOutcome::Cached) && !r.nodeid.starts_with("<session teardown:")
        })
        .count();
    let aborted = run_cfg
        .maxfail
        .is_some_and(|m| m > 0 && total_failures >= m)
        || (total_failures > 0 && extra_args_have_maxfail(&effective_option_tokens))
        || report.crashed > 0
        || report.timed_out > 0
        || (report.total_collected > 0 && executed_non_cached < report.total_collected);
    if aborted
        || run_cfg.collect_only
        || run_cfg.last_failed
        || report.deselected > 0
        || run_cfg.markers.is_some()
        || run_cfg.keyword.is_some()
        || tokens_have_selection_filter(&effective_option_tokens)
        || !report.collection_errors.is_empty()
    {
        return BTreeSet::new();
    }

    let mut cached_files: BTreeSet<String> = BTreeSet::new();
    if let Some(cached) = cached_base_nodeids {
        for nid in cached {
            if let Some(f) = nid.split("::").next() {
                cached_files.insert(normalize_rel_path(f));
            }
        }
    }

    let mut candidates: BTreeSet<String> = BTreeSet::new();
    for tr in &report.traces {
        let f = normalize_rel_path(&tr.file_path);
        if !f.is_empty() {
            candidates.insert(f);
        }
    }
    for r in &report.results {
        if r.outcome == TestOutcome::Cached || r.nodeid.starts_with("<session teardown:") {
            continue;
        }
        if let Some(f) = r.nodeid.split("::").next() {
            candidates.insert(normalize_rel_path(f));
        }
    }
    for ecf in &report.empty_collected_files {
        candidates.insert(normalize_rel_path(&ecf.file_path));
    }

    candidates.retain(|file| {
        let has_target_sel = resolved_targets
            .explicit_nodeids_by_file
            .get(file)
            .is_some_and(|v| !v.is_empty());
        let has_caller_sel = run_cfg
            .explicit_nodeids_by_file
            .as_ref()
            .and_then(|m| m.get(file))
            .is_some_and(|v| !v.is_empty());
        let has_exclusions = exclude_by_file
            .and_then(|m| m.get(file))
            .is_some_and(|v| !v.is_empty());
        !has_target_sel && !has_caller_sel && !has_exclusions && !cached_files.contains(file)
    });
    candidates
}

const PARALLEL_TRACE_RECORDS: usize = 256;

fn release_dynamic_trace_index(index: DynamicTraceIndex) {
    if index.trace_count < PARALLEL_TRACE_RECORDS || rayon::current_num_threads() <= 1 {
        return;
    }
    let DynamicTraceIndex {
        by_nodeid,
        by_base_nodeid,
        by_test_file,
        file_durations_ms,
        trace_count: _,
    } = index;
    rayon::join(
        || by_nodeid.into_par_iter().for_each(drop),
        || {
            by_base_nodeid.into_par_iter().for_each(drop);
            drop((by_test_file, file_durations_ms));
        },
    );
}

fn merge_traces_for_export(
    base: Option<&DynamicTraceIndex>,
    new_traces: &[DynamicTestTrace],
    project_root: &Path,
    executed_full_files: &BTreeSet<String>,
    redact_env: bool,
) -> Vec<DynamicTestTrace> {
    let mut file_exists_cache: std::collections::HashMap<String, bool> =
        std::collections::HashMap::new();
    let mut by_nodeid: BTreeMap<_, _> = base
        .map(|idx| {
            idx.by_nodeid
                .iter()
                .filter(|(_, tr)| {
                    let norm_file = normalize_rel_path(&tr.file_path);
                    if norm_file.is_empty() || executed_full_files.contains(&norm_file) {
                        return false;
                    }
                    *file_exists_cache
                        .entry(norm_file.clone())
                        .or_insert_with(|| project_root.join(&norm_file).is_file())
                })
                .map(|(nodeid, trace)| (nodeid.as_str(), (trace, false)))
                .collect()
        })
        .unwrap_or_default();
    for trace in new_traces {
        by_nodeid.insert(trace.nodeid.as_str(), (trace, true));
    }

    // Choose the latest observation first, then copy each retained record once.
    let copy_trace = |(trace, incoming): (&DynamicTestTrace, bool)| {
        let mut record = trace.clone();
        if incoming {
            record.file_path = normalize_rel_path(&trace.file_path);
        }
        if redact_env {
            record.redact_env_reads();
        }
        record
    };
    if by_nodeid.len() >= PARALLEL_TRACE_RECORDS {
        by_nodeid
            .into_values()
            .collect::<Vec<_>>()
            .into_par_iter()
            .map(copy_trace)
            .collect()
    } else {
        by_nodeid.into_values().map(copy_trace).collect()
    }
}

fn compute_project_fp_prefix(
    tree: &InMemoryTree,
    project: &PyrnConfig,
    cold_project: Option<&String>,
) -> String {
    let mut roots = project.source_roots.clone();
    let has_src_init = tree.contains("src/__init__.py");
    let has_src_py = tree
        .paths()
        .iter()
        .any(|p| p.starts_with("src/") && p.ends_with(".py"));
    if !has_src_init && has_src_py && !roots.iter().any(|r| r == "src") {
        roots.push("src".to_owned());
    }
    if !roots.iter().any(String::is_empty) {
        roots.push(String::new());
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(pyrn_core::DOMAIN_PROJECT_FP.as_bytes());
    hasher.update(b"\0");
    for r in &roots {
        hasher.update(r.as_bytes());
        hasher.update(b";");
    }
    for cfg_file in [
        "pyproject.toml",
        "pytest.toml",
        ".pytest.toml",
        "pytest.ini",
        ".pytest.ini",
        "tox.ini",
        "setup.cfg",
    ] {
        if let Some(h) = tree.raw_blob_hash(cfg_file) {
            let h = if cfg_file == "pyproject.toml" {
                cold_project
                    .cloned()
                    .or_else(|| pyrn_core::workspace::project_hash(tree, project))
                    .unwrap_or(h)
            } else {
                h
            };
            hasher.update(cfg_file.as_bytes());
            hasher.update(b"=");
            hasher.update(h.as_bytes());
            hasher.update(b"\n");
        }
    }
    let hex = hasher.finalize().to_hex();
    hex.as_str()[..16].to_owned()
}

fn is_strictly_sorted_strings(xs: &[String]) -> bool {
    xs.windows(2).all(|w| w[0] < w[1])
}

fn sorted_vec_union(a: &[String], b: &[String]) -> Vec<String> {
    if a.is_empty() {
        if is_strictly_sorted_strings(b) {
            return b.to_vec();
        }
        let mut out = b.to_vec();
        out.sort_unstable();
        out.dedup();
        return out;
    }
    if b.is_empty() {
        if is_strictly_sorted_strings(a) {
            return a.to_vec();
        }
        let mut out = a.to_vec();
        out.sort_unstable();
        out.dedup();
        return out;
    }
    if is_strictly_sorted_strings(a) && is_strictly_sorted_strings(b) {
        let mut out = Vec::with_capacity(a.len().max(b.len()));
        let (mut i, mut j) = (0usize, 0usize);
        while i < a.len() && j < b.len() {
            match a[i].cmp(&b[j]) {
                std::cmp::Ordering::Less => {
                    out.push(a[i].clone());
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    out.push(b[j].clone());
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    out.push(a[i].clone());
                    i += 1;
                    j += 1;
                }
            }
        }
        out.extend_from_slice(&a[i..]);
        out.extend_from_slice(&b[j..]);
        return out;
    }
    let mut out = Vec::with_capacity(a.len() + b.len());
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out.sort_unstable();
    out.dedup();
    out
}

fn merge_executed_symbols_non_destructive(
    prev_py: &[String],
    prev_syms: &[String],
    inc_py: &[String],
    inc_syms: &[String],
) -> Vec<String> {
    let mut prev_sym_files: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(prev_py.len());
    for sym in prev_syms {
        if let Some((f, _)) = sym.split_once("::") {
            prev_sym_files.insert(f);
        }
    }
    let mut inc_sym_files: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(inc_py.len());
    for sym in inc_syms {
        if let Some((f, _)) = sym.split_once("::") {
            inc_sym_files.insert(f);
        }
    }
    let mut whole_files: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for p in prev_py {
        if !prev_sym_files.contains(p.as_str()) {
            whole_files.insert(p.as_str());
        }
    }
    for p in inc_py {
        if !inc_sym_files.contains(p.as_str()) {
            whole_files.insert(p.as_str());
        }
    }
    if whole_files.is_empty() {
        return sorted_vec_union(prev_syms, inc_syms);
    }
    let mut out = Vec::with_capacity(prev_syms.len().max(inc_syms.len()));
    for sym in prev_syms.iter().chain(inc_syms.iter()) {
        if let Some((f, _)) = sym.split_once("::")
            && whole_files.contains(f)
        {
            continue;
        }
        out.push(sym.clone());
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Non-destructively merge `new_traces` into the shared cross-worktree trace seed snapshot:
/// preserves absent-file entries from sibling branches and unions all dependency/taint sets per
/// `nodeid` so a branch that drops a runtime dependency can never erase TIA edges for sibling worktrees.
fn merge_traces_union_non_destructive(
    base: Option<DynamicTraceFile>,
    new_traces: &[DynamicTestTrace],
) -> Vec<DynamicTestTrace> {
    let mut by_nodeid: BTreeMap<_, (Option<DynamicTestTrace>, Vec<&DynamicTestTrace>)> = base
        .into_iter()
        .flat_map(|file| file.into_expanded().tests)
        .map(|mut trace| {
            trace.file_path = normalize_rel_path(&trace.file_path);
            (trace.nodeid.clone(), (Some(trace), Vec::new()))
        })
        .collect();
    for tr in new_traces {
        by_nodeid.entry(tr.nodeid.clone()).or_default().1.push(tr);
    }

    // Each node is independent, but repeated observations of one node must be merged
    // in their original order to preserve the outcome and whole-file fallbacks.
    let merge_node = |(previous, updates): (Option<DynamicTestTrace>, Vec<&DynamicTestTrace>)| {
        let mut updates = updates.into_iter();
        let mut prev = previous.unwrap_or_else(|| {
            let mut first = updates
                .next()
                .expect("new node must have an observation")
                .clone();
            first.file_path = normalize_rel_path(&first.file_path);
            first
        });
        for tr in updates {
            let merged_py = sorted_vec_union(&prev.executed_py_files, &tr.executed_py_files);
            let merged_syms = merge_executed_symbols_non_destructive(
                &prev.executed_py_files,
                &prev.executed_symbols,
                &tr.executed_py_files,
                &tr.executed_symbols,
            );
            prev.file_path = normalize_rel_path(&tr.file_path);
            prev.outcome.clone_from(&tr.outcome);
            prev.duration_ms = tr.duration_ms;
            prev.executed_py_files = merged_py;
            prev.executed_symbols = merged_syms;
            prev.verified_fixture_imports
                .retain(|path| tr.verified_fixture_imports.contains(path));
            prev.verified_reexport_bindings
                .retain(|binding| tr.verified_reexport_bindings.contains(binding));
            prev.verified_type_registries
                .retain(|binding| tr.verified_type_registries.contains(binding));
            prev.verified_dataclass_field_reads
                .retain(|scope| tr.verified_dataclass_field_reads.contains(scope));
            prev.verified_direct_params
                .retain(|name| tr.verified_direct_params.contains(name));
            prev.read_assets = sorted_vec_union(&prev.read_assets, &tr.read_assets);
            prev.boot_absent_assets =
                sorted_vec_union(&prev.boot_absent_assets, &tr.boot_absent_assets);
            prev.listed_dirs = sorted_vec_union(&prev.listed_dirs, &tr.listed_dirs);
            prev.metadata_root_absent |= tr.metadata_root_absent;
            for k in &tr.env_vars_read {
                if !prev.env_vars_read.contains(k.as_str()) {
                    prev.env_vars_read.insert(k.clone());
                }
            }
            prev.fixtures = sorted_vec_union(&prev.fixtures, &tr.fixtures);
            prev.markers = sorted_vec_union(&prev.markers, &tr.markers);
            prev.taint_reasons = sorted_vec_union(&prev.taint_reasons, &tr.taint_reasons);
            prev.call_monitoring_skipped |= tr.call_monitoring_skipped;
        }
        // A union of observations from independent checkouts cannot establish
        // that all directory consumers qualify for the same narrowed receipt.
        prev.metadata_inventory_dirs.clear();
        prev.finder_dirs.clear();
        prev.verified_run_module = None;
        prev.verified_python_child = None;
        if std::mem::take(&mut prev.metadata_root_absent) {
            prev.listed_dirs = sorted_vec_union(&prev.listed_dirs, &[".".to_owned()]);
        }
        prev
    };
    if new_traces.len() < PARALLEL_TRACE_RECORDS {
        return by_nodeid.into_values().map(merge_node).collect();
    }
    // The indexed iterator keeps the snapshot in node ID order.
    by_nodeid
        .into_values()
        .collect::<Vec<_>>()
        .into_par_iter()
        .map(merge_node)
        .collect()
}

fn resolve_python_version_for_trace(
    project_root: &Path,
    python_exe: &str,
    runtime_fp_opt: Option<&(InterpreterEnvFingerprint, String)>,
) -> String {
    env_fp::resolve_python_version_fast(project_root, python_exe, runtime_fp_opt.map(|(fp, _)| fp))
}

fn reflect_lines_backend(getattr_ctx: bool, cwd_abspath: bool) -> &'static str {
    match (getattr_ctx, cwd_abspath) {
        (true, true) => {
            "pyrn-worker.sys.monitoring+audit+environ+symbols+reflect_lines+getattr_ctx+cwd_abspath"
        }
        (true, false) => {
            "pyrn-worker.sys.monitoring+audit+environ+symbols+reflect_lines+getattr_ctx"
        }
        (false, true) => {
            "pyrn-worker.sys.monitoring+audit+environ+symbols+reflect_lines+cwd_abspath"
        }
        (false, false) => "pyrn-worker.sys.monitoring+audit+environ+symbols+reflect_lines",
    }
}

fn merged_traces_backend(
    existing: Option<&DynamicTraceIndex>,
    merged: &[DynamicTestTrace],
    report: Option<&RunReport>,
) -> &'static str {
    let incoming = report.map_or(&[][..], |r| r.traces.as_slice());
    let incoming_nodeids: BTreeSet<&str> = incoming.iter().map(|t| t.nodeid.as_str()).collect();
    let incoming_has_symbols = report.is_some_and(|r| r.trace_symbols_verified);
    let incoming_has_reflect_lines =
        incoming_has_symbols && report.is_some_and(|r| r.trace_reflect_lines_verified);
    let incoming_audit_available = !incoming.iter().any(|trace| {
        trace
            .taint_reasons
            .iter()
            .any(|reason| reason == "dynamic:audit_hook_unavailable")
    });
    if !incoming_audit_available {
        return "";
    }
    let incoming_full = incoming.iter().any(|tr| !tr.call_monitoring_skipped);
    let any_full_in_merged = merged.iter().any(|tr| !tr.call_monitoring_skipped);
    if !merged.is_empty() && !any_full_in_merged {
        return "";
    }
    let check_tier = |incoming_ok: bool,
                      all_prev_ok: fn(&DynamicTraceIndex) -> bool,
                      prev_base_ok: fn(&DynamicTraceIndex, &str) -> bool|
     -> bool {
        if !incoming_ok && incoming_full {
            return false;
        }
        if merged.is_empty() {
            return incoming_ok;
        }
        match existing {
            None => incoming_ok && (incoming.is_empty() || incoming_full),
            Some(prev) if (incoming_ok || !incoming_full) && all_prev_ok(prev) => true,
            Some(prev) => merged.iter().all(|tr| {
                if tr.call_monitoring_skipped {
                    true
                } else if incoming_nodeids.contains(tr.nodeid.as_str()) {
                    incoming_ok
                } else {
                    prev_base_ok(prev, &base_nodeid(&tr.nodeid))
                }
            }),
        }
    };
    let all_verified = check_tier(
        incoming_audit_available,
        DynamicTraceIndex::is_all_backend_verified,
        DynamicTraceIndex::has_verified_backend_base_trace,
    );
    if !all_verified {
        return "";
    }
    let all_symbols = check_tier(
        incoming_has_symbols,
        DynamicTraceIndex::is_all_symbols_backend_verified,
        DynamicTraceIndex::has_verified_symbols_backend_base_trace,
    );
    if !all_symbols {
        return "pyrn-worker.sys.monitoring+audit+environ";
    }
    let all_reflect_lines = check_tier(
        incoming_has_reflect_lines,
        DynamicTraceIndex::is_all_reflect_lines_backend_verified,
        DynamicTraceIndex::has_verified_reflect_lines_backend_base_trace,
    );
    if all_reflect_lines {
        let all_getattr_ctx = check_tier(
            incoming_has_reflect_lines && report.is_some_and(|r| r.trace_getattr_ctx_verified),
            DynamicTraceIndex::is_all_getattr_ctx_backend_verified,
            DynamicTraceIndex::has_verified_getattr_ctx_backend_base_trace,
        );
        let all_cwd_abspath = check_tier(
            incoming_has_reflect_lines && report.is_some_and(|r| r.trace_cwd_abspath_verified),
            DynamicTraceIndex::is_all_cwd_abspath_backend_verified,
            DynamicTraceIndex::has_verified_cwd_abspath_backend_base_trace,
        );
        reflect_lines_backend(all_getattr_ctx, all_cwd_abspath)
    } else {
        "pyrn-worker.sys.monitoring+audit+environ+symbols"
    }
}

fn read_trace_text(path: &Path) -> Option<String> {
    path.is_file()
        .then(|| fs::read_to_string(path).ok())
        .flatten()
}

fn is_boot_asset_absent(root: &Path, asset: &str) -> bool {
    let path = Path::new(asset);
    !asset.is_empty()
        && path
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
        && fs::symlink_metadata(root.join(path))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

fn verify_boot_absence(root: &Path, traces: &DynamicTraceIndex) -> BTreeSet<String> {
    let observed: BTreeSet<&str> = traces
        .by_test_file
        .values()
        .flat_map(|file| file.boot_absent_assets.iter().map(String::as_str))
        .collect();
    observed
        .into_iter()
        .filter(|asset| is_boot_asset_absent(root, asset))
        .map(str::to_owned)
        .collect()
}

struct LoadedWorktreeTraces {
    index: DynamicTraceIndex,
    /// Files present in the worktree trace store whose prior records have no
    /// `call_monitoring_skipped` marker yet.
    local_unskipped_files: BTreeSet<String>,
    /// Files present in the shared trace store whose prior records have no
    /// `call_monitoring_skipped` marker yet.
    shared_unskipped_files: BTreeSet<String>,
    /// Verified `ambient_runtime` stamp parsed from the worktree trace file, if present.
    local_stamp: Option<String>,
    /// True when the worktree trace file existed on disk and parsed cleanly as schema v2.
    local_valid: bool,
    /// True when the worktree trace file already contained every indexed node ID with no
    /// fallback records merged from the shared trace store and no duplicate local node IDs.
    local_had_all_indexed_nodeids: bool,
    /// File-level `monitoring_backend` header from the worktree trace file.
    local_backend: Option<String>,
    /// File-level `python_version` header from the worktree trace file.
    local_python_version: Option<String>,
    /// True when the shared trace store existed on disk with an identical `DynamicTraceFile`
    /// payload to the worktree trace store.
    shared_matches_local: bool,
}

fn parse_ambient_runtime_stamp(raw: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Stamp {
        ambient_runtime: String,
    }
    serde_json::from_str::<Stamp>(raw)
        .ok()
        .map(|s| s.ambient_runtime)
}

fn split_ambient_runtime_prefix(raw: &str) -> Option<(&str, &str)> {
    let rest = raw.strip_prefix("{\"ambient_runtime\":\"")?;
    let quote_end = rest.find('"')?;
    let stamp = &rest[..quote_end];
    if stamp.contains(['\\', '\n', '\r']) {
        return None;
    }
    let after = rest[quote_end + 1..].strip_prefix(',')?;
    Some((stamp, after))
}

fn extract_ambient_runtime_stamp_validated(raw: &str) -> Option<String> {
    if let Some((stamp, after)) = split_ambient_runtime_prefix(raw)
        && after.starts_with("\"schema_version\":")
    {
        return Some(stamp.to_owned());
    }
    parse_ambient_runtime_stamp(raw)
}

fn local_and_shared_have_identical_payload(local: &str, shared: &str) -> bool {
    local == shared
        || split_ambient_runtime_prefix(local)
            .is_some_and(|(_, suffix)| shared.strip_prefix('{') == Some(suffix))
}

fn files_with_unskipped_prior_traces(file: &DynamicTraceFile) -> BTreeSet<String> {
    if file.tests.is_empty() {
        return BTreeSet::new();
    }
    let mut skipped_by_raw: std::collections::HashMap<&str, bool> =
        std::collections::HashMap::new();
    for tr in &file.tests {
        let is_skipped = tr.call_monitoring_skipped
            || tr
                .taint_reasons
                .iter()
                .any(|r| r == "dynamic:seed_trace_omitted");
        match skipped_by_raw.get_mut(tr.file_path.as_str()) {
            Some(slot) => *slot |= is_skipped,
            None => {
                skipped_by_raw.insert(tr.file_path.as_str(), is_skipped);
            }
        }
    }
    let mut skipped_norm: BTreeSet<String> = BTreeSet::new();
    for (path, shared) in &file.file_shared {
        if shared
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:seed_trace_omitted")
        {
            let norm = normalize_rel_path(path);
            if !norm.is_empty() {
                skipped_norm.insert(norm);
            }
        }
    }
    let mut unskipped_norm: BTreeSet<String> = BTreeSet::new();
    for (raw, is_skipped) in skipped_by_raw {
        let norm = normalize_rel_path(raw);
        if norm.is_empty() {
            continue;
        }
        if is_skipped {
            skipped_norm.insert(norm);
        } else {
            unskipped_norm.insert(norm);
        }
    }
    for skipped in &skipped_norm {
        unskipped_norm.remove(skipped);
    }
    unskipped_norm
}

fn load_worktree_trace_index(local: Option<String>, shared_path: &Path) -> LoadedWorktreeTraces {
    let shared = read_trace_text(shared_path);
    let parse = |raw: &str| serde_json::from_str::<DynamicTraceFile>(raw).ok();
    let mut local_stamp = None;
    let mut local_valid = false;
    let mut local_had_all_indexed_nodeids = false;
    let mut local_backend = None;
    let mut local_python_version = None;
    let mut shared_matches_local = false;
    let (retained, local_unskipped_files, shared_unskipped_files) = match (local, shared) {
        (Some(local), Some(shared)) if local_and_shared_have_identical_payload(&local, &shared) => {
            let parsed = parse(&local);
            if let Some(ref f) = parsed {
                local_stamp = extract_ambient_runtime_stamp_validated(&local);
                local_valid = f.schema_version == pyrn_core::TRACE_SCHEMA_VERSION_V2;
                local_had_all_indexed_nodeids = local_valid;
                local_backend = Some(f.monitoring_backend.clone());
                local_python_version = Some(f.python_version.clone());
                shared_matches_local = local_valid;
            }
            let unskipped = parsed
                .as_ref()
                .map(files_with_unskipped_prior_traces)
                .unwrap_or_default();
            (parsed, unskipped.clone(), unskipped)
        }
        (local, shared) => {
            let local_file = local.as_deref().and_then(parse);
            let shared_file = shared.as_deref().and_then(parse);
            if let (Some(raw), Some(f)) = (local.as_deref(), local_file.as_ref()) {
                local_stamp = extract_ambient_runtime_stamp_validated(raw);
                local_valid = f.schema_version == pyrn_core::TRACE_SCHEMA_VERSION_V2;
                local_backend = Some(f.monitoring_backend.clone());
                local_python_version = Some(f.python_version.clone());
            }
            let local_unskipped = local_file
                .as_ref()
                .map(files_with_unskipped_prior_traces)
                .unwrap_or_default();
            let shared_unskipped = shared_file
                .as_ref()
                .map(files_with_unskipped_prior_traces)
                .unwrap_or_default();
            let retained = match (local_file, shared_file) {
                (Some(local), Some(shared)) => {
                    let (merged, local_only) = retain_worktree_trace_records(local, shared);
                    local_had_all_indexed_nodeids = local_valid && local_only;
                    merged
                }
                (Some(local), None) => {
                    local_had_all_indexed_nodeids = local_valid;
                    Some(local)
                }
                (None, shared) => shared,
            };
            (retained, local_unskipped, shared_unskipped)
        }
    };
    let index = retained
        .map(DynamicTraceIndex::from_trace_file)
        .unwrap_or_default();
    LoadedWorktreeTraces {
        index,
        local_unskipped_files,
        shared_unskipped_files,
        local_stamp,
        local_valid,
        local_had_all_indexed_nodeids,
        local_backend,
        local_python_version,
        shared_matches_local,
    }
}

fn retain_worktree_trace_records(
    local: DynamicTraceFile,
    mut shared: DynamicTraceFile,
) -> (Option<DynamicTraceFile>, bool) {
    // A checkout's own record wins when both files contain the same case.
    let mut local = local.into_expanded();
    let orig_local_len = local.tests.len();
    let mut by_nodeid: BTreeMap<_, _> = std::mem::take(&mut local.tests)
        .into_iter()
        .map(|trace| (trace.nodeid.clone(), trace))
        .collect();
    shared
        .tests
        .retain(|trace| !by_nodeid.contains_key(&trace.nodeid));
    let local_had_all = shared.tests.is_empty() && by_nodeid.len() == orig_local_len;
    if by_nodeid.is_empty() && shared.tests.is_empty() {
        return (None, local_had_all);
    }
    let local_has_full = by_nodeid.values().any(|tr| !tr.call_monitoring_skipped);
    let shared_has_full = shared.tests.iter().any(|tr| !tr.call_monitoring_skipped);
    local.monitoring_backend = match (local_has_full, shared_has_full) {
        (false, false) => String::new(),
        (false, true) => shared.monitoring_backend.clone(),
        (true, false) => local.monitoring_backend,
        (true, true) => {
            common_trace_backend(&local.monitoring_backend, &shared.monitoring_backend).to_owned()
        }
    };
    by_nodeid.extend(
        shared
            .into_expanded()
            .tests
            .into_iter()
            .map(|trace| (trace.nodeid.clone(), trace)),
    );
    local.tests = by_nodeid.into_values().collect();
    (Some(local), local_had_all)
}

fn shared_traces_backend(
    previous: Option<&DynamicTraceFile>,
    incoming_backend: &'static str,
) -> &'static str {
    let Some(previous) =
        previous.filter(|file| file.tests.iter().any(|tr| !tr.call_monitoring_skipped))
    else {
        return incoming_backend;
    };
    // A shared merge retains evidence from every prior case, including cases
    // also present in the new run. Both file headers must attest each feature.
    common_trace_backend(&previous.monitoring_backend, incoming_backend)
}

fn common_trace_backend(first: &str, second: &str) -> &'static str {
    let both = |verified: fn(&str) -> bool| verified(first) && verified(second);
    if !both(pyrn_core::is_verified_pep669_audit_backend) {
        ""
    } else if !both(pyrn_core::is_verified_symbol_backend) {
        "pyrn-worker.sys.monitoring+audit+environ"
    } else if !both(pyrn_core::is_verified_reflect_lines_backend) {
        "pyrn-worker.sys.monitoring+audit+environ+symbols"
    } else {
        reflect_lines_backend(
            both(pyrn_core::is_verified_getattr_ctx_backend),
            both(pyrn_core::is_verified_cwd_abspath_backend),
        )
    }
}

enum TraceDestination<'a> {
    Export,
    Shared,
    Worktree(&'a str),
}

fn write_trace_file(
    path: &Path,
    traces: &[DynamicTestTrace],
    total_wall_ms: f64,
    python_version: &str,
    monitoring_backend: &str,
    destination: TraceDestination<'_>,
) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let payload = DynamicTraceFile::compact_v2(
        traces,
        total_wall_ms,
        python_version.to_owned(),
        monitoring_backend.to_owned(),
    );
    let bytes = match destination {
        TraceDestination::Export => serde_json::to_vec_pretty(&payload)?,
        TraceDestination::Shared => serde_json::to_vec(&payload)?,
        // Bind the stamp to the atomic snapshot without exporting host
        // fingerprints or adding them to portable cross-checkout traces.
        TraceDestination::Worktree(ambient_runtime) => {
            #[derive(serde::Serialize)]
            struct Snapshot<'a> {
                ambient_runtime: &'a str,
                #[serde(flatten)]
                trace: &'a DynamicTraceFile,
            }
            serde_json::to_vec(&Snapshot {
                ambient_runtime,
                trace: &payload,
            })?
        }
    };
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn extra_args_disallow_collection_empty_cache(extra_pytest_args: &[String]) -> bool {
    let mut i = 0usize;
    while i < extra_pytest_args.len() {
        let arg = &extra_pytest_args[i];
        if arg == "--" {
            break;
        }
        if arg == "-p" {
            let next_is_disable = extra_pytest_args
                .get(i + 1)
                .is_some_and(|v| v.starts_with("no:") && v.len() > 3);
            if !next_is_disable {
                return true;
            }
            i += 2;
            continue;
        }
        if let Some(rest) = arg.strip_prefix("-p=") {
            if !rest.starts_with("no:") || rest.len() <= 3 {
                return true;
            }
            i += 1;
            continue;
        }
        if arg.starts_with("-p") && arg.len() > 2 && !arg.starts_with("--") {
            let rest = &arg[2..];
            if !rest.starts_with("no:") || rest.len() <= 3 {
                return true;
            }
            i += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-c" | "--config-file"
                | "-o"
                | "--override-ini"
                | "--plugins"
                | "--rootdir"
                | "--confcutdir"
                | "--import-mode"
                | "--noconftest"
                | "--ignore"
                | "--ignore-glob"
                | "--deselect"
                | "--collect-only"
                | "--co"
                | "--lf"
                | "--last-failed"
                | "--sw"
                | "--stepwise"
                | "--doctest-modules"
                | "--doctest-glob"
                | "--pyargs"
                | "--continue-on-collection-errors"
        ) || arg.starts_with("-c=")
            || arg.starts_with("--config-file=")
            || (arg.starts_with("-c") && arg.len() > 2 && !arg.starts_with("--"))
            || arg.starts_with("-o=")
            || arg.starts_with("--override-ini=")
            || (arg.starts_with("-o") && arg.len() > 2 && !arg.starts_with("--"))
            || arg.starts_with("--rootdir=")
            || arg.starts_with("--confcutdir=")
            || arg.starts_with("--import-mode=")
            || arg.starts_with("--ignore=")
            || arg.starts_with("--ignore-glob=")
            || arg.starts_with("--deselect=")
            || arg.starts_with("--doctest-glob=")
        {
            return true;
        }
        i += 1;
    }
    false
}

fn dir_has_any_pytest_config(dir: &Path) -> bool {
    for direct in ["pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml"] {
        if dir.join(direct).is_file() {
            return true;
        }
    }
    let pyproject = dir.join("pyproject.toml");
    if pyproject.is_file() {
        let Ok(text) = fs::read_to_string(&pyproject) else {
            return true;
        };
        let Ok(val) = toml::from_str::<toml::Value>(&text) else {
            return true;
        };
        if val
            .get("tool")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("pytest"))
            .is_some()
        {
            return true;
        }
    }
    let tox = dir.join("tox.ini");
    if tox.is_file() {
        let Ok(text) = fs::read_to_string(&tox) else {
            return true;
        };
        if ini_has_section(&text, "pytest") {
            return true;
        }
    }
    let setup = dir.join("setup.cfg");
    if setup.is_file() {
        let Ok(text) = fs::read_to_string(&setup) else {
            return true;
        };
        if ini_has_section(&text, "tool:pytest") {
            return true;
        }
    }
    false
}

fn pyproject_has_native_pytest9_table(project_canon: &Path) -> bool {
    if project_canon.join("pytest.ini").is_file() || project_canon.join(".pytest.ini").is_file() {
        return false;
    }
    let pyproject = project_canon.join("pyproject.toml");
    if !pyproject.is_file() {
        return false;
    }
    let Ok(text) = fs::read_to_string(&pyproject) else {
        return true;
    };
    let Ok(val) = toml::from_str::<toml::Value>(&text) else {
        return true;
    };
    val.get("tool")
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("pytest"))
        .and_then(toml::Value::as_table)
        .is_some_and(|pt| pt.keys().any(|k| k != "ini_options"))
}

#[allow(clippy::too_many_arguments)]
fn compute_collection_env_fingerprint(
    project_root: &Path,
    auth_base_cfg_dir: Option<&Path>,
    auth_base_cfg_tree: Option<&InMemoryTree>,
    tree: &InMemoryTree,
    graph: &DependencyGraph,
    pyrn_cfg: &PyrnConfig,
    cas_env_fp: &str,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_map: &BTreeMap<String, String>,
    selected_files: &BTreeSet<String>,
) -> Option<String> {
    let env_addopts_tokens = sanitized_env_addopts_tokens(config_file, extra_pytest_args, env_map);
    if config_file.is_some()
        || extra_args_disallow_collection_empty_cache(&env_addopts_tokens)
        || extra_args_disallow_collection_empty_cache(extra_pytest_args)
    {
        return None;
    }
    let project_canon = clean_canonical_path(fs::canonicalize(project_root).ok()?);
    let cfg_root_canon = match auth_base_cfg_dir {
        Some(d) => clean_canonical_path(fs::canonicalize(d).ok()?),
        None => project_canon.clone(),
    };
    let cfg_tree = auth_base_cfg_tree.unwrap_or(tree);
    // Fail closed when pytest 9 native TOML config tables/files are active until PyrnConfig
    // parses their `python_files`/`python_classes`/`python_functions` options directly, or when
    // the active root pytest config is unindexed (e.g. gitignored), or when no root config is
    // present and an ancestor directory above `project_canon` supplies an inherited pytest config.
    if cfg_root_canon.join("pytest.toml").is_file()
        || cfg_root_canon.join(".pytest.toml").is_file()
        || pyproject_has_native_pytest9_table(&cfg_root_canon)
    {
        return None;
    }
    match pyrn_cfg.pytest_config_source.as_deref() {
        Some(cfg_rel) => {
            cfg_tree.get(cfg_rel)?;
            let cfg_addopts = discovery::sanitize_pytest_addopts_tokens(
                &extract_config_addopts_tokens(&cfg_root_canon.join(cfg_rel)),
                false,
            );
            if extra_args_disallow_collection_empty_cache(&cfg_addopts) {
                return None;
            }
        }
        None => {
            if auth_base_cfg_dir.is_none()
                && project_canon
                    .ancestors()
                    .skip(1)
                    .any(dir_has_any_pytest_config)
            {
                return None;
            }
        }
    }

    let raw_hashseed = env_fp::env_get(env_map, "PYTHONHASHSEED").map(str::trim);
    let effective_hashseed = match raw_hashseed {
        None | Some("") => "0",
        Some(s) if s.chars().all(|c| c.is_ascii_digit()) => s,
        Some(_) => return None,
    };

    // Fail closed if any ancestor directory of a selected test file (or repo root / `tests`)
    // contains an on-disk `conftest.py` that is not indexed in `tree` (e.g. gitignored), or an
    // indexed `conftest.py` that is neither explicitly allowlisted in `pure_collection_hooks`
    // nor statically proved side-effect-free at import time (`collection_import_closure`).
    let pure_hooks_set: BTreeSet<&str> = pyrn_cfg
        .pure_collection_hooks
        .iter()
        .map(String::as_str)
        .collect();
    let mut check_dirs: BTreeSet<String> = BTreeSet::from([String::new(), "tests".to_owned()]);
    for f in selected_files {
        let mut cur = f.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if !check_dirs.insert(parent.to_owned()) {
                break;
            }
            cur = parent;
        }
    }
    for dir in &check_dirs {
        if !dir.is_empty() && dir_has_any_pytest_config(&project_canon.join(dir)) {
            return None;
        }
        let rel_cf = if dir.is_empty() {
            "conftest.py".to_owned()
        } else {
            format!("{dir}/conftest.py")
        };
        let disk_cf = project_canon.join(&rel_cf);
        if disk_cf.is_file() && tree.get(&rel_cf).is_none() {
            return None;
        }
        if tree.get(&rel_cf).is_some()
            && !pure_hooks_set.contains(rel_cf.as_str())
            && !graph.collection_import_closure(&rel_cf).0
        {
            return None;
        }
    }

    let mut h = blake3::Hasher::new();
    let write_lp = |hasher: &mut blake3::Hasher, bytes: &[u8]| {
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    write_lp(&mut h, b"pyrn.collection-env-fp.v1");
    write_lp(&mut h, cas_env_fp.as_bytes());
    write_lp(&mut h, b"hashseed");
    write_lp(&mut h, effective_hashseed.as_bytes());

    // Hash every configured `pure_collection_hooks` file strictly inside `project_canon`.
    let mut hook_seeds: BTreeSet<String> = BTreeSet::new();
    for rel in &pyrn_cfg.pure_collection_hooks {
        let joined = project_canon.join(rel);
        let canon = clean_canonical_path(fs::canonicalize(&joined).ok()?);
        if !canon.is_file() || env_fp::strip_prefix_portable(&canon, &project_canon).is_none() {
            return None;
        }
        let bytes = fs::read(&canon).ok()?;
        write_lp(&mut h, b"pure_hook");
        write_lp(&mut h, rel.as_bytes());
        write_lp(&mut h, &bytes);
        hook_seeds.insert(rel.clone());
    }

    // Seed all indexed repo `conftest.py` files as well as the active Django settings module
    // (loaded during startup by allowlisted `pytest_django.plugin`).
    for p in tree.paths() {
        let rel = normalize_rel_path(p);
        if rel == "conftest.py" || rel.ends_with("/conftest.py") {
            hook_seeds.insert(rel);
        }
    }
    if !graph.config.django_settings_module.is_empty()
        && let Some(settings_path) = graph
            .module_to_path
            .get(&graph.config.django_settings_module)
    {
        hook_seeds.insert(settings_path.clone());
    }

    // Expand transitive `forward_deps` closure of every `conftest.py` and `pure_collection_hooks`
    // file so edits to helper modules imported by hooks also invalidate `collection_env_fp`.
    let mut hook_closure: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for seed in hook_seeds {
        if hook_closure.insert(seed.clone()) {
            queue.push_back(seed);
        }
    }
    while let Some(curr) = queue.pop_front() {
        if let Some(deps) = graph.forward_deps.get(&curr) {
            for (dep, detail) in deps {
                let has_static_edge = detail
                    .kinds
                    .iter()
                    .any(|k| !matches!(k, EdgeKind::DynamicTracePy | EdgeKind::DynamicTraceAsset));
                if has_static_edge && hook_closure.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
        // Also cover pytest `--import-mode=prepend` sibling/ancestor bare imports from hooks.
        if let Some(parsed) = graph.py_files.get(&curr) {
            let mut ancestor_dirs: Vec<String> = Vec::new();
            let mut cur_dir = curr.as_str();
            while let Some((parent, _)) = cur_dir.rsplit_once('/') {
                ancestor_dirs.push(parent.to_owned());
                cur_dir = parent;
            }
            for imp in &parsed.imports {
                if imp.level != 0 {
                    continue;
                }
                let mut candidates: Vec<String> = Vec::new();
                if let Some(m) = imp.module.as_deref().filter(|s| !s.is_empty()) {
                    candidates.push(m.to_owned());
                    for n in &imp.names {
                        if !n.is_empty() && n != "*" {
                            candidates.push(format!("{m}.{n}"));
                        }
                    }
                } else {
                    for n in &imp.names {
                        if !n.is_empty() && n != "*" {
                            candidates.push(n.clone());
                        }
                    }
                }
                for dotted in candidates {
                    let parts: Vec<&str> = dotted.split('.').filter(|s| !s.is_empty()).collect();
                    if parts.is_empty() {
                        continue;
                    }
                    let rel_mod = parts.join("/");
                    for dir in &ancestor_dirs {
                        let mod_file = format!("{dir}/{rel_mod}.py");
                        let pkg_init = format!("{dir}/{rel_mod}/__init__.py");
                        if tree.get(&mod_file).is_some() && hook_closure.insert(mod_file.clone()) {
                            queue.push_back(mod_file);
                        }
                        if tree.get(&pkg_init).is_some() && hook_closure.insert(pkg_init.clone()) {
                            queue.push_back(pkg_init);
                        }
                        let mut prefix = dir.clone();
                        for seg in &parts[..parts.len() - 1] {
                            prefix.push('/');
                            prefix.push_str(seg);
                            let ancestor_init = format!("{prefix}/__init__.py");
                            if tree.get(&ancestor_init).is_some()
                                && hook_closure.insert(ancestor_init.clone())
                            {
                                queue.push_back(ancestor_init);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut hook_env_keys: BTreeSet<String> = BTreeSet::new();
    for dep in &hook_closure {
        if pyrn_core::is_virtual_hub_node(dep) {
            continue;
        }
        write_lp(&mut h, b"hook_dep");
        write_lp(&mut h, dep.as_bytes());
        if let Some(raw_h) = graph.raw_hashes.get(dep) {
            write_lp(&mut h, raw_h.as_bytes());
        } else {
            let bytes = tree.get(dep)?;
            let digest = blake3::hash(bytes).to_hex().to_string();
            write_lp(&mut h, digest.as_bytes());
        }
        if let Some(parsed) = graph.py_files.get(dep) {
            for k in &parsed.env_vars_read {
                if cfg!(windows) {
                    hook_env_keys.insert(k.to_ascii_uppercase());
                } else {
                    hook_env_keys.insert(k.clone());
                }
            }
        }
    }

    let mut hashed_env_keys: BTreeSet<String> = BTreeSet::new();
    if cfg!(windows) {
        let mut win_env_upper: BTreeMap<String, &str> = BTreeMap::new();
        for (k, v) in env_map {
            win_env_upper.insert(k.to_ascii_uppercase(), v.as_str());
        }
        let upper_prefixes: Vec<String> = pyrn_cfg
            .env_allowlist_prefixes
            .iter()
            .map(|p| p.to_ascii_uppercase())
            .collect();
        for (upper_k, &v) in &win_env_upper {
            if upper_prefixes
                .iter()
                .any(|pref| upper_k.starts_with(pref.as_str()))
            {
                hashed_env_keys.insert(upper_k.clone());
                write_lp(&mut h, b"env_allow");
                write_lp(&mut h, upper_k.as_bytes());
                write_lp(&mut h, v.as_bytes());
            }
        }
    } else {
        for (k, v) in env_map {
            if pyrn_cfg
                .env_allowlist_prefixes
                .iter()
                .any(|pref| k.starts_with(pref))
            {
                hashed_env_keys.insert(k.clone());
                write_lp(&mut h, b"env_allow");
                write_lp(&mut h, k.as_bytes());
                write_lp(&mut h, v.as_bytes());
            }
        }
    }
    for k in hook_env_keys {
        if hashed_env_keys.contains(&k) {
            continue;
        }
        write_lp(&mut h, b"env_read");
        write_lp(&mut h, k.as_bytes());
        if let Some(v) = env_fp::env_get(env_map, &k) {
            write_lp(&mut h, b"SET");
            write_lp(&mut h, v.as_bytes());
        } else {
            write_lp(&mut h, b"UNSET");
        }
    }

    Some(h.finalize().to_hex().to_string())
}

/// Pure scheduling-order hint (never affects which files run): return `true` when `file` appears
/// likely to have zero matching static tests under simple `-m` or `-k` selectors so cold workers
/// collect and certify empty pure-static files before running tests.
fn likely_empty_under_selector(
    graph: &DependencyGraph,
    file: &str,
    markers: Option<&str>,
    keyword: Option<&str>,
) -> bool {
    if markers.is_none() && keyword.is_none() {
        return false;
    }
    let test_indices = graph.tests_by_file.get(file);
    let Some(idxs) = test_indices else {
        return true;
    };
    if idxs.is_empty() {
        return true;
    }

    if let Some(kw) = keyword.map(str::trim).filter(|s| !s.is_empty())
        && kw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        let kw_lower = kw.to_ascii_lowercase();
        let file_matches = file.to_ascii_lowercase().contains(&kw_lower);
        let any_test_matches = file_matches
            || idxs.iter().any(|&i| {
                graph.tests[i]
                    .nodeid
                    .to_ascii_lowercase()
                    .contains(&kw_lower)
            });
        if !any_test_matches {
            return true;
        }
    }

    if let Some(mexpr) = markers.map(str::trim).filter(|s| !s.is_empty()) {
        let is_ident =
            |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if is_ident(mexpr) && !matches!(mexpr, "and" | "or" | "not") {
            let any_has = idxs
                .iter()
                .any(|&i| graph.tests[i].markers.iter().any(|m| m == mexpr));
            if !any_has {
                return true;
            }
        } else {
            // Simple conjunction of negated markers: `not real_ray and not postgresql`.
            let clauses: Vec<&str> = mexpr.split(" and ").map(str::trim).collect();
            let mut negated = Vec::new();
            let all_neg = !clauses.is_empty()
                && clauses.iter().all(|c| {
                    if let Some(rest) = c.strip_prefix("not ") {
                        let tok = rest.trim();
                        if is_ident(tok) && !matches!(tok, "and" | "or" | "not") {
                            negated.push(tok);
                            return true;
                        }
                    }
                    false
                });
            if all_neg
                && idxs.iter().all(|&i| {
                    graph.tests[i]
                        .markers
                        .iter()
                        .any(|m| negated.contains(&m.as_str()))
                })
            {
                return true;
            }
        }
    }

    false
}

/// The supervisor includes worker-confirmed hits in its collected count. Unified
/// reports count each selected item exactly once, either as executed or cached.
fn account_cached_results(
    report: &mut RunReport,
    tests_selected: usize,
    early_hits: Vec<TestRecord>,
    cached_base_nodeids: &mut BTreeSet<String>,
) {
    report.tests_selected = tests_selected.max(report.total_collected + early_hits.len());
    if report.tests_cached > 0 {
        report.total_collected = report.total_collected.saturating_sub(report.tests_cached);
        cached_base_nodeids.extend(
            report
                .results
                .iter()
                .filter(|r| r.outcome == TestOutcome::Cached)
                .map(|r| r.nodeid.clone()),
        );
    }
    if !early_hits.is_empty() {
        report.tests_cached += early_hits.len();
        report.results.extend(early_hits);
        report.results.sort_by(|a, b| a.nodeid.cmp(&b.nodeid));
    }
}

/// The complete rerun owns the roster. A parameter's repr can contain a process-specific
/// address, so unioning successful node IDs across processes can invent extra cases.
/// Carry forward failures and flaky results even if the exact ID never appears again.
fn merge_fallback_run_reports(
    mut pass1: RunReport,
    mut pass2: RunReport,
    reruns: u32,
) -> RunReport {
    let mut warnings = warnings::WarningSummary::take(&mut pass1);
    warnings.merge(warnings::WarningSummary::take(&mut pass2));
    let mut prior: BTreeMap<_, _> = pass1
        .results
        .into_iter()
        .filter(|r| r.outcome.is_failure() || r.outcome == TestOutcome::Flaky)
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    let mut traces = pass1.traces;
    traces.retain(|tr| prior.contains_key(&tr.nodeid));
    let mut results = pass2.results;
    results.retain(|r| r.outcome != TestOutcome::Cached);
    // An unmatched first-pass error cannot fill a missing collection slot.
    let missing = pass2.total_collected.saturating_sub(results.len());
    for current in &mut results {
        let Some(mut first) = prior.remove(&current.nodeid) else {
            continue;
        };
        let recovered = matches!(current.outcome, TestOutcome::Passed | TestOutcome::Flaky);
        if first.outcome.is_failure() {
            if reruns > 0 && first.outcome != TestOutcome::TimedOut && recovered {
                first.outcome = TestOutcome::Flaky;
            } else if !current.outcome.is_failure() {
                *current = first;
                continue;
            }
        } else if !recovered {
            continue;
        }
        first.attempts = first.attempts.saturating_add(current.attempts.max(1));
        *current = first;
    }
    results.extend(prior.into_values());
    results.sort_by(|a, b| a.nodeid.cmp(&b.nodeid));
    let total_collected = results.len().saturating_add(missing);
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut skipped = pass2.collection_skips.len();
    let mut xfailed = 0usize;
    let mut xpassed = 0usize;
    let mut errors = 0usize;
    let mut timed_out = 0usize;
    let mut crashed = 0usize;
    let mut flaky = 0usize;
    let mut fast_path_tests = 0usize;
    let mut full_pytest_tests = 0usize;
    for r in &results {
        match r.outcome {
            TestOutcome::Passed => passed += 1,
            TestOutcome::Failed => failed += 1,
            TestOutcome::Skipped => skipped += 1,
            TestOutcome::Xfailed => xfailed += 1,
            TestOutcome::Xpassed => xpassed += 1,
            TestOutcome::Error => errors += 1,
            TestOutcome::TimedOut => timed_out += 1,
            TestOutcome::Crashed => crashed += 1,
            TestOutcome::Flaky => flaky += 1,
            TestOutcome::Cached => {}
        }
        if r.fast_path {
            fast_path_tests += 1;
        } else {
            full_pytest_tests += 1;
        }
    }

    let mut collection_errors = pass1.collection_errors;
    for e in pass2.collection_errors {
        if !collection_errors.contains(&e) {
            collection_errors.push(e);
        }
    }

    let mut verdict = compute_verdict(
        failed,
        errors,
        timed_out,
        crashed,
        flaky,
        !collection_errors.is_empty(),
    );
    let mut exit_code = verdict.exit_code();
    if pass2.coverage_threshold_error.is_some() {
        if exit_code == 0 {
            exit_code = 1;
        }
        if matches!(verdict, ExecVerdict::Pass | ExecVerdict::Flaky) {
            verdict = ExecVerdict::Failed;
        }
    }

    // The runs are sequential. Report the workers assigned to the final schedule
    // and charge both attempts to the elapsed time and restart counters.
    let (
        trace_symbols_verified,
        trace_reflect_lines_verified,
        trace_getattr_ctx_verified,
        trace_cwd_abspath_verified,
    ) = match (traces.is_empty(), pass2.traces.is_empty()) {
        (true, true) => (
            pass1.trace_symbols_verified && pass2.trace_symbols_verified,
            pass1.trace_reflect_lines_verified && pass2.trace_reflect_lines_verified,
            pass1.trace_getattr_ctx_verified && pass2.trace_getattr_ctx_verified,
            pass1.trace_cwd_abspath_verified && pass2.trace_cwd_abspath_verified,
        ),
        (true, false) => (
            pass2.trace_symbols_verified,
            pass2.trace_reflect_lines_verified,
            pass2.trace_getattr_ctx_verified,
            pass2.trace_cwd_abspath_verified,
        ),
        (false, true) => (
            pass1.trace_symbols_verified,
            pass1.trace_reflect_lines_verified,
            pass1.trace_getattr_ctx_verified,
            pass1.trace_cwd_abspath_verified,
        ),
        (false, false) => (
            pass1.trace_symbols_verified && pass2.trace_symbols_verified,
            pass1.trace_reflect_lines_verified && pass2.trace_reflect_lines_verified,
            pass1.trace_getattr_ctx_verified && pass2.trace_getattr_ctx_verified,
            pass1.trace_cwd_abspath_verified && pass2.trace_cwd_abspath_verified,
        ),
    };
    traces.extend(pass2.traces);

    RunReport {
        mode: pass2.mode,
        role: pass2.role,
        tier: pass2.tier,
        workers_requested: pass1.workers_requested.max(pass2.workers_requested),
        worker_limit_reason: pass2.worker_limit_reason,
        wall_ms: pass1.wall_ms.saturating_add(pass2.wall_ms),
        daemon_queue_ms: match (pass1.daemon_queue_ms, pass2.daemon_queue_ms) {
            (Some(a), Some(b)) => Some(a.saturating_add(b)),
            (value, None) | (None, value) => value,
        },
        discovery_ms: pass1.discovery_ms.saturating_add(pass2.discovery_ms),
        pool_ready_ms: pass1.pool_ready_ms.saturating_add(pass2.pool_ready_ms),
        tia_parse_ms: pass1.tia_parse_ms,
        tia_graph_ms: pass1.tia_graph_ms,
        trace_load_ms: pass1.trace_load_ms,
        cas_lookup_ms: pass1.cas_lookup_ms,
        cas_store_ms: pass1.cas_store_ms,
        collect_total_ms: pass1.collect_total_ms + pass2.collect_total_ms,
        db_setup_total_ms: pass1.db_setup_total_ms + pass2.db_setup_total_ms,
        db_template_hits: pass1.db_template_hits + pass2.db_template_hits,
        total_collected,
        tests_selected: total_collected,
        tests_cached: 0,
        tests_tainted: pass2.tests_tainted,
        deselected: pass2.deselected,
        passed,
        failed,
        skipped,
        xfailed,
        xpassed,
        errors,
        timed_out,
        crashed,
        flaky,
        fast_path_tests,
        full_pytest_tests,
        worker_restarts: pass1.worker_restarts + pass2.worker_restarts,
        coverage_file: pass2.coverage_file,
        coverage_term_report: pass2.coverage_term_report,
        coverage_reports: pass2.coverage_reports,
        coverage_threshold_error: pass2.coverage_threshold_error,
        collection_errors,
        collection_skips: pass2.collection_skips,
        warnings: warnings.records,
        warnings_dropped: warnings.dropped,
        warnings_suppressed: warnings.suppressed,
        verdict,
        exit_code,
        worker_stats: pass2.worker_stats,
        results,
        collected_nodeids: pass2.collected_nodeids,
        traces,
        daemon_runtime_env_fp: pass2.daemon_runtime_env_fp,
        daemon_marker_selection: pass2.daemon_marker_selection,
        daemon_startup_contract: pass2.daemon_startup_contract,
        daemon_startup_env: pass2.daemon_startup_env,
        empty_collected_files: Vec::new(),
        zero_test_files: pass2.zero_test_files,
        empty_collection_cached: 0,
        dynamic_plugin_registered: true,
        unverified_audit_callback: pass1.unverified_audit_callback
            || pass2.unverified_audit_callback,
        trace_symbols_verified,
        trace_reflect_lines_verified,
        trace_getattr_ctx_verified,
        trace_cwd_abspath_verified,
        session_finalization_required: match (
            pass1.session_finalization_required,
            pass2.session_finalization_required,
        ) {
            (Some(a), Some(b)) => Some(a || b),
            _ => None,
        },
        schedule_diagnostics: pass2.schedule_diagnostics.or(pass1.schedule_diagnostics),
        bottlenecks: Vec::new(),
        hybrid_lane: None,
    }
}

#[cfg(test)]
mod cas_config_tests {
    use super::*;

    #[test]
    fn daemon_marker_contract_distinguishes_legacy_inheritance_and_clear() {
        let status = serde_json::json!({
            "status": "status", "pid": 1, "project_root": "repo", "role": "verify",
            "workers_total": 1, "workers_hermetic": 1, "workers_sqlite": 0,
            "code_epoch": "a", "migrations_hash": "b", "runs_served": 0
        });
        let legacy: DaemonResponse = serde_json::from_value(status.clone()).unwrap();
        assert!(matches!(
            legacy,
            DaemonResponse::Status {
                marker_selection: None,
                ..
            }
        ));
        for markers in [None, Some(""), Some("fast")] {
            let mut advertised = status.clone();
            advertised["marker_selection"] = serde_json::json!({ "markers": markers });
            let new: DaemonResponse = serde_json::from_value(advertised).unwrap();
            let DaemonResponse::Status {
                marker_selection: Some(selection),
                ..
            } = new
            else {
                panic!("missing marker selection contract");
            };
            assert_eq!(selection.markers.as_deref(), markers);
            let mut report = empty_report(
                "warm-daemon",
                SlotRole::Verify,
                ConfidenceTier::StrictImpacted,
                1,
                "test",
                0,
                0,
            );
            // Missing evidence (old/replaced daemon) fails closed even if no tests ran.
            assert!(verify_daemon_marker_contract(&report, Some(&selection)).is_err());
            report.daemon_marker_selection = Some(selection.clone());
            assert!(verify_daemon_marker_contract(&report, Some(&selection)).is_ok());
            report.daemon_marker_selection = Some(protocol::DaemonMarkerSelection {
                markers: Some("other".to_owned()),
            });
            assert!(verify_daemon_marker_contract(&report, Some(&selection)).is_err());
        }
    }

    #[test]
    fn daemon_startup_contract_distinguishes_legacy_and_merges_extra_args() {
        let base_status = serde_json::json!({
            "status": "status", "pid": 1, "project_root": "repo", "role": "verify",
            "workers_total": 1, "workers_hermetic": 1, "workers_sqlite": 0,
            "code_epoch": "a", "migrations_hash": "b", "runs_served": 0,
            "marker_selection": { "markers": null }
        });
        let legacy: DaemonResponse = serde_json::from_value(base_status.clone()).unwrap();
        assert!(matches!(
            legacy,
            DaemonResponse::Status {
                startup_contract: None,
                ..
            }
        ));

        let mut attested = base_status;
        attested["config_file"] = serde_json::json!("strict.ini");
        attested["extra_pytest_args"] = serde_json::json!(["--strict-markers", "-W", "error"]);
        attested["daemon_runtime_env_fp"] = serde_json::json!("fp123");
        attested["startup_contract"] = serde_json::json!({
            "config_file": "strict.ini",
            "extra_pytest_args": ["--strict-markers", "-W", "error"]
        });
        let parsed: DaemonResponse = serde_json::from_value(attested).unwrap();
        let DaemonResponse::Status {
            config_file,
            extra_pytest_args,
            daemon_runtime_env_fp,
            startup_contract: Some(contract),
            ..
        } = parsed
        else {
            panic!("expected attested startup contract");
        };
        assert_eq!(config_file.as_deref(), Some("strict.ini"));
        assert_eq!(
            *extra_pytest_args,
            vec![
                "--strict-markers".to_owned(),
                "-W".to_owned(),
                "error".to_owned()
            ]
        );
        assert_eq!(daemon_runtime_env_fp.as_deref(), Some("fp123"));

        let merged = merge_daemon_and_client_extra_args(
            &contract.extra_pytest_args,
            &["-vv".to_owned()],
            false,
        );
        assert_eq!(
            merged,
            vec![
                "--strict-markers".to_owned(),
                "-W".to_owned(),
                "error".to_owned(),
                "-vv".to_owned()
            ]
        );
        let dedup_same = merge_daemon_and_client_extra_args(
            &["--log-file=reports/run.log".to_owned()],
            &["--log-file=reports/run.log".to_owned()],
            false,
        );
        assert_eq!(dedup_same, vec!["--log-file=reports/run.log".to_owned()]);

        let mut report = empty_report(
            "warm-daemon",
            SlotRole::Verify,
            ConfidenceTier::StrictImpacted,
            1,
            "test",
            0,
            0,
        );
        assert!(verify_daemon_startup_contract(&report, Some(&contract)).is_err());
        report.daemon_startup_contract = Some((*contract).clone());
        assert!(verify_daemon_startup_contract(&report, Some(&contract)).is_ok());
    }

    #[test]
    fn explicit_config_location_and_pythonpath_targets_are_fingerprinted_soundly() {
        let tmp = tempfile::tempdir().unwrap();
        let wt1 = tmp.path().join("wt1");
        let wt2 = tmp.path().join("wt2");
        let ext_a = tmp.path().join("ext_a");
        let ext_b = tmp.path().join("ext_b");
        fs::create_dir_all(wt1.join("dir_a/lib")).unwrap();
        fs::create_dir_all(wt1.join("dir_b/lib")).unwrap();
        fs::create_dir_all(wt2.join("dir_a/lib")).unwrap();
        fs::create_dir_all(ext_a.join("lib")).unwrap();
        fs::create_dir_all(&ext_b).unwrap();

        let ini_body = "[pytest]\npythonpath = lib\n";
        fs::write(wt1.join("dir_a/custom.ini"), ini_body).unwrap();
        fs::write(wt1.join("dir_b/custom.ini"), ini_body).unwrap();
        fs::write(wt2.join("dir_a/custom.ini"), ini_body).unwrap();

        let (ok_a, hash_a) =
            hash_explicit_pytest_configs(&wt1, Some(Path::new("dir_a/custom.ini")), &[], &[], None);
        let (ok_b, hash_b) =
            hash_explicit_pytest_configs(&wt1, Some(Path::new("dir_b/custom.ini")), &[], &[], None);
        let (ok_wt2, hash_wt2) =
            hash_explicit_pytest_configs(&wt2, Some(Path::new("dir_a/custom.ini")), &[], &[], None);

        assert!(ok_a && ok_b && ok_wt2);
        assert_ne!(
            hash_a, hash_b,
            "identical config files in different directories must produce different hashes"
        );
        assert_eq!(
            hash_a, hash_wt2,
            "identical in-repo config files at the same relative path must stay worktree-portable"
        );

        // Root-level `pytest.ini` pointing `pythonpath` at `.venv/src/dep` MUST content-hash it!
        let venv_dep = wt1.join(".venv/src/dep");
        fs::create_dir_all(&venv_dep).unwrap();
        fs::write(venv_dep.join("mod.py"), "X = 1\n").unwrap();
        fs::write(
            wt1.join("pytest.ini"),
            "[pytest]\npythonpath = .venv/src/dep\n",
        )
        .unwrap();
        let (ok_v1, h_v1) =
            hash_explicit_pytest_configs(&wt1, Some(Path::new("pytest.ini")), &[], &[], None);
        fs::write(venv_dep.join("mod.py"), "X = 2\n").unwrap();
        let (ok_v2, h_v2) =
            hash_explicit_pytest_configs(&wt1, Some(Path::new("pytest.ini")), &[], &[], None);
        assert!(ok_v1 && ok_v2);
        assert_ne!(
            h_v1, h_v2,
            "editing pythonpath = .venv/src/dep target must invalidate config hash"
        );

        // External config specifying `pythonpath = lib` resolves against config dir and content-hashes `lib`.
        fs::write(ext_a.join("lib/helper.py"), "V = 1\n").unwrap();
        fs::write(ext_a.join("pp.ini"), "[pytest]\npythonpath = lib\n").unwrap();
        let (ok_ep1, h_ep1) =
            hash_explicit_pytest_configs(&wt1, Some(&ext_a.join("pp.ini")), &[], &[], None);
        fs::write(ext_a.join("lib/helper.py"), "V = 2\n").unwrap();
        let (ok_ep2, h_ep2) =
            hash_explicit_pytest_configs(&wt1, Some(&ext_a.join("pp.ini")), &[], &[], None);
        assert!(ok_ep1 && ok_ep2);
        assert_ne!(
            h_ep1, h_ep2,
            "editing external config's pythonpath target must invalidate config hash"
        );

        // Unparsable pythonpath syntax (interpolation) fails closed.
        fs::write(
            ext_b.join("bad.ini"),
            "[pytest]\npythonpath = %(here)s/lib\n",
        )
        .unwrap();
        let (ok_bad, h_bad) =
            hash_explicit_pytest_configs(&wt1, Some(&ext_b.join("bad.ini")), &[], &[], None);
        assert!(!ok_bad && h_bad.is_none());

        // External config with `-o pythonpath=lib` resolves relative override against config dir.
        let ext_o = tmp.path().join("ext_override");
        fs::create_dir_all(ext_o.join("lib")).unwrap();
        fs::write(ext_o.join("plain.ini"), "[pytest]\n").unwrap();
        fs::write(ext_o.join("lib/helper.py"), "OV = 1\n").unwrap();
        let args_o = vec!["-o".to_owned(), "pythonpath=lib".to_owned()];
        let (ok_o1, h_o1) =
            hash_explicit_pytest_configs(&wt1, Some(&ext_o.join("plain.ini")), &[], &args_o, None);
        fs::write(ext_o.join("lib/helper.py"), "OV = 2\n").unwrap();
        let (ok_o2, h_o2) =
            hash_explicit_pytest_configs(&wt1, Some(&ext_o.join("plain.ini")), &[], &args_o, None);
        assert!(ok_o1 && ok_o2);
        assert_ne!(
            h_o1, h_o2,
            "-o pythonpath=lib with external -c must resolve against the selected config directory"
        );

        // `PYTEST_ADDOPTS` `--` delimiter must NOT mask `--rootdir` or `-c` in `extra_pytest_args`.
        let env_delim = vec!["--".to_owned(), "pos_target".to_owned()];
        let args_rootdir = vec!["--rootdir".to_owned(), wt1.display().to_string()];
        let (ok_masked, h_masked) =
            hash_explicit_pytest_configs(&wt1, None, &env_delim, &args_rootdir, None);
        assert!(
            !ok_masked && h_masked.is_none(),
            "-- delimiter in PYTEST_ADDOPTS must not mask --rootdir in extra_pytest_args"
        );

        // Quoted TOML key `"pythonpath"` and dotted TOML `tool.pytest.ini_options.pythonpath`
        // (including auto-detected `pyproject.toml` without explicit `-c`) must be parsed structurally.
        let wt_toml = tmp.path().join("wt_toml");
        fs::create_dir_all(wt_toml.join(".venv/src/qdep")).unwrap();
        fs::create_dir_all(wt_toml.join("build")).unwrap();
        fs::write(wt_toml.join(".venv/src/qdep/m.py"), "Q = 1\n").unwrap();
        fs::write(
            wt_toml.join("pyproject.toml"),
            "[tool.pytest.ini_options]\n\"pythonpath\" = [\".venv/src/qdep\"]\n",
        )
        .unwrap();
        let (ok_q1, h_q1) = hash_explicit_pytest_configs(&wt_toml, None, &[], &[], None);
        fs::write(wt_toml.join(".venv/src/qdep/m.py"), "Q = 2\n").unwrap();
        let (ok_q2, h_q2) = hash_explicit_pytest_configs(&wt_toml, None, &[], &[], None);
        assert!(ok_q1 && ok_q2);
        assert_ne!(
            h_q1, h_q2,
            "quoted TOML pythonpath key in pyproject.toml must be recognized"
        );

        fs::write(wt_toml.join("build/helper.py"), "B = 1\n").unwrap();
        fs::write(
            wt_toml.join("pyproject.toml"),
            "tool.pytest.ini_options.pythonpath = [\"build\"]\n",
        )
        .unwrap();
        let (ok_d1, h_d1) = hash_explicit_pytest_configs(&wt_toml, None, &[], &[], None);
        fs::write(wt_toml.join("build/helper.py"), "B = 2\n").unwrap();
        let (ok_d2, h_d2) = hash_explicit_pytest_configs(&wt_toml, None, &[], &[], None);
        assert!(ok_d1 && ok_d2);
        assert_ne!(
            h_d1, h_d2,
            "dotted TOML tool.pytest.ini_options.pythonpath must be recognized and content-hashed"
        );

        // Auto-discovered `pytest.toml` / `.pytest.toml` location and bytes (e.g. `addopts`)
        // must invalidate the runtime fingerprint and daemon `core_epoch` even without `pythonpath`.
        let wt_pt = tmp.path().join("wt_pytest_toml");
        fs::create_dir_all(&wt_pt).unwrap();
        fs::write(wt_pt.join("pytest.toml"), "[pytest]\naddopts = [\"-v\"]\n").unwrap();
        let (ok_pt1, h_pt1) = hash_explicit_pytest_configs(&wt_pt, None, &[], &[], None);
        let fp_pt1 = scan_repo_fingerprint(&wt_pt, &PyrnConfig::default());
        fs::write(wt_pt.join("pytest.toml"), "[pytest]\naddopts = [\"-q\"]\n").unwrap();
        let (ok_pt2, h_pt2) = hash_explicit_pytest_configs(&wt_pt, None, &[], &[], None);
        let fp_pt2 = scan_repo_fingerprint(&wt_pt, &PyrnConfig::default());
        assert!(ok_pt1 && ok_pt2);
        assert_ne!(
            h_pt1, h_pt2,
            "editing auto-discovered pytest.toml bytes must invalidate config fingerprint"
        );
        assert_ne!(
            fp_pt1.core_epoch, fp_pt2.core_epoch,
            "editing pytest.toml must invalidate daemon core_epoch"
        );
    }

    #[test]
    fn collection_empty_cache_fail_closed_guards_and_fallback_merge() {
        assert!(extra_args_disallow_collection_empty_cache(&[
            "-o".to_owned(),
            "python_classes=Suite*".to_owned()
        ]));
        assert!(extra_args_disallow_collection_empty_cache(&[
            "--doctest-modules".to_owned()
        ]));
        assert!(extra_args_disallow_collection_empty_cache(&[
            "-p".to_owned(),
            "myplugin".to_owned()
        ]));
        assert!(extra_args_disallow_collection_empty_cache(&[
            "-p=myplugin".to_owned()
        ]));
        assert!(!extra_args_disallow_collection_empty_cache(&[
            "-p".to_owned(),
            "no:locust".to_owned(),
            "-q".to_owned(),
            "--tb=short".to_owned()
        ]));

        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\npython_files = [\"test_*.py\"]\n",
        )
        .unwrap();
        assert!(!pyproject_has_native_pytest9_table(tmp.path()));

        fs::write(
            tmp.path().join("pyproject.toml"),
            "[tool.pytest]\npython_classes = [\"Suite*\"]\n",
        )
        .unwrap();
        assert!(pyproject_has_native_pytest9_table(tmp.path()));

        fs::write(tmp.path().join("pytest.ini"), "[pytest]\n").unwrap();
        assert!(
            !pyproject_has_native_pytest9_table(tmp.path()),
            "higher-precedence pytest.ini overrides pyproject.toml [tool.pytest]"
        );

        let make_rec = |nodeid: &str, outcome: TestOutcome, attempts: u32| TestRecord {
            nodeid: nodeid.to_owned(),
            outcome,
            setup_ms: 1.0,
            call_ms: 1.0,
            teardown_ms: 1.0,
            total_ms: 3.0,
            worker_id: "w0".to_owned(),
            lane: ResourceLane::Hermetic,
            fast_path: false,
            attempts,
            longrepr: None,
        };
        let mut p1 = empty_report(
            "cold",
            SlotRole::Verify,
            ConfidenceTier::FullVerified,
            1,
            "ok",
            10,
            1,
        );
        p1.results = vec![
            make_rec("tests/t.py::test_timeout", TestOutcome::TimedOut, 1),
            make_rec("tests/t.py::test_flaky_p1", TestOutcome::Flaky, 2),
        ];
        let mut p2 = empty_report(
            "cold",
            SlotRole::Verify,
            ConfidenceTier::FullVerified,
            1,
            "ok",
            10,
            1,
        );
        p2.results = vec![
            make_rec("tests/t.py::test_timeout", TestOutcome::Passed, 1),
            make_rec("tests/t.py::test_flaky_p1", TestOutcome::Passed, 1),
        ];
        let merged = merge_fallback_run_reports(p1, p2, 1);
        assert_eq!(merged.timed_out, 1);
        assert_eq!(merged.flaky, 1);
        assert_eq!(merged.passed, 0);
        assert_ne!(merged.exit_code, 0);

        // Pass 2 coverage-threshold failure must preserve Failed verdict and exit_code 1
        // even when all tests pass or are flaky.
        let mut cov_p1 = empty_report(
            "cold",
            SlotRole::Verify,
            ConfidenceTier::FullVerified,
            1,
            "ok",
            10,
            1,
        );
        cov_p1.results = vec![make_rec("tests/t.py::test_ok", TestOutcome::Passed, 1)];
        let mut cov_p2 = empty_report(
            "cold",
            SlotRole::Verify,
            ConfidenceTier::FullVerified,
            1,
            "ok",
            10,
            1,
        );
        cov_p2.results = vec![make_rec("tests/t.py::test_ok", TestOutcome::Passed, 1)];
        cov_p2.coverage_threshold_error =
            Some("Coverage failure: total 50.0% is below --cov-fail-under=80".to_owned());
        let cov_merged = merge_fallback_run_reports(cov_p1, cov_p2, 0);
        assert_eq!(cov_merged.passed, 1);
        assert_eq!(cov_merged.verdict, ExecVerdict::Failed);
        assert_eq!(cov_merged.exit_code, 1);
        assert!(cov_merged.coverage_threshold_error.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_explicit_config_resolves_pythonpath_against_lexical_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let ext = tmp.path().join("ext");
        fs::create_dir_all(proj.join(".git")).unwrap();
        fs::create_dir_all(proj.join("lib")).unwrap();
        fs::create_dir_all(ext.join("lib")).unwrap();
        fs::write(proj.join(".gitignore"), "lib/\n").unwrap();
        fs::write(proj.join("lib/helper.py"), "P = 1\n").unwrap();
        fs::write(ext.join("lib/helper.py"), "E = 1\n").unwrap();
        fs::write(ext.join("custom.ini"), "[pytest]\npythonpath = lib\n").unwrap();
        std::os::unix::fs::symlink(ext.join("custom.ini"), proj.join("linked.ini")).unwrap();

        let (ok1, h1) =
            hash_explicit_pytest_configs(&proj, Some(Path::new("linked.ini")), &[], &[], None);
        fs::write(proj.join("lib/helper.py"), "P = 2\n").unwrap();
        let (ok2, h2) =
            hash_explicit_pytest_configs(&proj, Some(Path::new("linked.ini")), &[], &[], None);
        assert!(ok1 && ok2);
        assert_ne!(
            h1, h2,
            "symlinked config <proj>/linked.ini -> <ext>/custom.ini must resolve pythonpath against <proj>/lib"
        );
    }

    #[test]
    fn normalize_exit_code_respects_config_addopts_and_pytest_addopts_filters() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path();
        fs::create_dir_all(proj.join("tests")).unwrap();
        fs::write(
            proj.join("tests/test_ok.py"),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();
        let resolved =
            resolve_targets(proj, &["tests/test_ok.py::test_ok".to_owned()]).expect("resolve");

        // 1. Config-level `pytest.ini` `addopts = -k other` suppresses false `ERROR: not found`.
        fs::write(proj.join("pytest.ini"), "[pytest]\naddopts = -k other\n").unwrap();
        let cfg_ini = RunConfig {
            project_root: proj.to_path_buf(),
            ..RunConfig::default()
        };
        let mut rep_ini = empty_report(
            "cold",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "ok",
            1,
            0,
        );
        normalize_report_exit_code_and_errors(&mut rep_ini, &resolved, &cfg_ini, false);
        assert_eq!(rep_ini.exit_code, 0);
        assert!(rep_ini.collection_errors.is_empty());

        // 2. `PYTEST_ADDOPTS=-k other` suppresses false `ERROR: not found` even without pytest.ini.
        fs::remove_file(proj.join("pytest.ini")).unwrap();
        let mut env_overrides = BTreeMap::new();
        env_overrides.insert("PYTEST_ADDOPTS".to_owned(), "-k other".to_owned());
        let cfg_env = RunConfig {
            project_root: proj.to_path_buf(),
            env_overrides,
            ..RunConfig::default()
        };
        let mut rep_env = empty_report(
            "cold",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "ok",
            1,
            0,
        );
        normalize_report_exit_code_and_errors(&mut rep_env, &resolved, &cfg_env, false);
        assert_eq!(rep_env.exit_code, 0);
        assert!(rep_env.collection_errors.is_empty());

        // 3. Deselected count > 0 also suppresses false `ERROR: not found`.
        let cfg_plain = RunConfig {
            project_root: proj.to_path_buf(),
            ..RunConfig::default()
        };
        let mut rep_desel = empty_report(
            "cold",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "ok",
            1,
            0,
        );
        rep_desel.deselected = 1;
        normalize_report_exit_code_and_errors(&mut rep_desel, &resolved, &cfg_plain, false);
        assert_eq!(rep_desel.exit_code, 0);
        assert!(rep_desel.collection_errors.is_empty());

        // 4. Without any filter or deselection, an unmatched explicit selector still exits 4.
        let mut rep_missing = empty_report(
            "cold",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "ok",
            1,
            0,
        );
        normalize_report_exit_code_and_errors(&mut rep_missing, &resolved, &cfg_plain, false);
        assert_eq!(rep_missing.exit_code, 4);
        assert_eq!(
            rep_missing.collection_errors,
            vec!["ERROR: not found: tests/test_ok.py::test_ok".to_owned()]
        );
    }

    #[test]
    fn mixed_cache_hits_count_once_and_protect_only_their_own_files() {
        let mut report = empty_report(
            "cold",
            SlotRole::Verify,
            ConfidenceTier::StrictImpacted,
            1,
            "ok",
            1,
            0,
        );
        let record = |nodeid: &str, outcome: TestOutcome| TestRecord {
            nodeid: nodeid.to_owned(),
            outcome,
            setup_ms: 0.0,
            call_ms: 0.0,
            teardown_ms: 0.0,
            total_ms: 0.0,
            worker_id: "w0".to_owned(),
            lane: ResourceLane::Hermetic,
            fast_path: false,
            attempts: u32::from(outcome != TestOutcome::Cached),
            longrepr: None,
        };
        let early = record("test_early.py::test_cached", TestOutcome::Cached);
        let late = record("test_mixed.py::test_cached", TestOutcome::Cached);
        let mut cached = BTreeSet::from([early.nodeid.clone()]);
        report.results = vec![
            record("test_full.py::test_run", TestOutcome::Passed),
            record("test_mixed.py::test_run", TestOutcome::Passed),
            late.clone(),
        ];
        report.passed = 2;
        report.total_collected = 3;
        report.tests_cached = 1;
        account_cached_results(&mut report, 3, vec![early], &mut cached);
        assert_eq!(report.tests_selected, 4);
        assert_eq!(report.total_collected, 2);
        assert_eq!(report.tests_cached, 2);
        assert_eq!(
            report.total_collected + report.tests_cached,
            report.results.len()
        );
        assert!(cached.contains(&late.nodeid));
        let project = tempfile::tempdir().unwrap();
        let cfg = RunConfig {
            project_root: project.path().to_path_buf(),
            ..RunConfig::default()
        };
        let full = collect_executed_full_files(
            &report,
            &ResolvedTargets::default(),
            &cfg,
            None,
            Some(&cached),
        );
        assert_eq!(full, BTreeSet::from(["test_full.py".to_owned()]));
    }

    #[test]
    fn collect_executed_full_files_skips_incomplete_pytest_exit_zero_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path();
        fs::create_dir_all(proj.join("tests")).unwrap();
        fs::write(
            proj.join("tests/test_early_exit.py"),
            "def test_a(): pass\ndef test_b(): pass\n",
        )
        .unwrap();
        let resolved = resolve_targets(proj, &[]).expect("resolve");
        let run_cfg = RunConfig {
            project_root: proj.to_path_buf(),
            ..RunConfig::default()
        };

        let make_rec = |nodeid: &str, outcome: TestOutcome| TestRecord {
            nodeid: nodeid.to_owned(),
            outcome,
            setup_ms: 0.1,
            call_ms: 0.1,
            teardown_ms: 0.0,
            total_ms: 0.2,
            worker_id: "w0".to_owned(),
            lane: ResourceLane::Hermetic,
            fast_path: false,
            attempts: 1,
            longrepr: None,
        };

        // 1. Early `pytest.exit(..., returncode=0)`: 2 collected, only 1 executed, 0 failures.
        //    Must return empty so unexecuted tests in `test_early_exit.py` keep their prior traces.
        let mut incomplete = empty_report(
            "cold",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "ok",
            1,
            0,
        );
        incomplete.total_collected = 2;
        incomplete.passed = 1;
        incomplete.results = vec![make_rec(
            "tests/test_early_exit.py::test_a",
            TestOutcome::Passed,
        )];
        assert!(
            collect_executed_full_files(&incomplete, &resolved, &run_cfg, None, None).is_empty(),
            "incomplete pytest.exit(returncode=0) run must not mark file as fully executed"
        );

        // 2. Even when cached results from other files push `results.len() >= total_collected`,
        //    `executed_non_cached < total_collected` still catches the incomplete execution.
        incomplete.results.push(make_rec(
            "tests/test_cached.py::test_c1",
            TestOutcome::Cached,
        ));
        incomplete.results.push(make_rec(
            "tests/test_cached.py::test_c2",
            TestOutcome::Cached,
        ));
        assert!(
            collect_executed_full_files(&incomplete, &resolved, &run_cfg, None, None).is_empty(),
            "cached hits from other files must not mask incomplete execution"
        );

        // 3. Complete run (`executed_non_cached == total_collected`) marks the file for trace pruning.
        let mut complete = empty_report(
            "cold",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "ok",
            1,
            0,
        );
        complete.total_collected = 2;
        complete.passed = 2;
        complete.results = vec![
            make_rec("tests/test_early_exit.py::test_a", TestOutcome::Passed),
            make_rec("tests/test_early_exit.py::test_b", TestOutcome::Passed),
        ];
        let full = collect_executed_full_files(&complete, &resolved, &run_cfg, None, None);
        assert!(full.contains("tests/test_early_exit.py"));
    }

    #[test]
    fn ini_iniconfig_parity_hashes_trailing_pythonpath_tokens_after_hash_and_header_comments() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let ext_dep = tmp.path().join("ext_dep");
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::create_dir_all(&ext_dep).unwrap();
        fs::write(proj.join("src/mod_a.py"), "X = 1\n").unwrap();
        fs::write(ext_dep.join("ext_mod.py"), "Y = 1\n").unwrap();
        let ext_s = ext_dep.to_string_lossy().replace('\\', "/");
        fs::write(
            proj.join("tox.ini"),
            format!("[pytest] # inline header comment\npythonpath = src # {ext_s}\n"),
        )
        .unwrap();

        let (ok1, h1) = hash_explicit_pytest_configs(&proj, None, &[], &[], None);
        assert!(ok1 && h1.is_some());
        assert!(dir_has_any_pytest_config(&proj));

        // Modifying Python code inside `ext_dep` after `#` MUST invalidate the CAS config hash
        // because pytest's `iniconfig` preserves `#` and `ext_dep` in `pythonpath`.
        fs::write(ext_dep.join("ext_mod.py"), "Y = 2\n").unwrap();
        let (ok2, h2) = hash_explicit_pytest_configs(&proj, None, &[], &[], None);
        assert!(ok2 && h2.is_some());
        assert_ne!(
            h1, h2,
            "editing external pythonpath directory after `#` in INI must invalidate CAS fingerprint"
        );
    }

    #[test]
    fn redact_trace_env_covers_merged_shared_reads_and_blocks_reuse_only_for_readers() {
        let dir = tempfile::tempdir().unwrap();
        let file = "test_env.py";
        let source = b"def test_a(): pass\ndef test_b(): pass\ndef test_clean(): pass\n";
        fs::write(dir.path().join(file), source).unwrap();
        let trace = |name: &str| DynamicTestTrace {
            nodeid: format!("{file}::{name}"),
            file_path: file.to_owned(),
            outcome: "passed".to_owned(),
            ..DynamicTestTrace::default()
        };
        let mut previous = [trace("test_a"), trace("test_b")];
        for record in &mut previous {
            record.env_vars_read.insert("BOOT_NAME".to_owned());
        }
        let compact = |records: &[DynamicTestTrace]| {
            DynamicTraceFile::compact_v2(
                records,
                0.0,
                "3.12".to_owned(),
                "sys.monitoring+audit+environ".to_owned(),
            )
        };
        let base = compact(&previous);
        assert!(base.file_shared[file].env_vars_read.contains("BOOT_NAME"));
        let index = DynamicTraceIndex::from_trace_file(base);
        let mut incoming = [trace("test_b"), trace("test_clean")];
        incoming[0].env_vars_read.insert("NEW_NAME".to_owned());
        incoming[0]
            .taint_reasons
            .push("dynamic:environ_iter".to_owned());
        let merge = |redact| {
            merge_traces_for_export(
                Some(&index),
                &incoming,
                dir.path(),
                &BTreeSet::new(),
                redact,
            )
        };
        let exported = serde_json::to_string(&compact(&merge(true))).unwrap();
        assert!(!exported.contains("env_vars_read"));
        let replay = DynamicTraceIndex::from_json_str(&exported).unwrap();
        assert_eq!(
            replay.by_nodeid["test_env.py::test_a"].taint_reasons,
            ["dynamic:redacted_env_v1"]
        );
        assert_eq!(
            replay.by_nodeid["test_env.py::test_b"].taint_reasons,
            ["dynamic:environ_iter", "dynamic:redacted_env_v1"]
        );
        let mut tree = InMemoryTree::default();
        tree.insert(file, source.to_vec());
        let graph = DependencyGraph::build(&tree, Some(&replay), GraphConfig::default());
        assert_eq!(graph.tests.len(), 3);
        for (test, safety) in graph.tests.iter().zip(&graph.test_safety) {
            assert_eq!(safety.is_tainted(), test.symbol_name != "test_clean");
        }
        let internal = DynamicTraceIndex::from_trace_file(compact(&merge(false)));
        assert!(
            internal.by_nodeid["test_env.py::test_a"]
                .env_vars_read
                .contains("BOOT_NAME")
        );
        assert!(
            internal.by_nodeid["test_env.py::test_b"]
                .env_vars_read
                .contains("NEW_NAME")
        );
    }

    #[test]
    fn merge_traces_union_non_destructive_preserves_whole_file_semantics_and_scales_linearly() {
        let prev_trace = DynamicTestTrace {
            nodeid: "tests/test_a.py::test_mix".to_owned(),
            file_path: "tests/test_a.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 1.0,
            executed_py_files: vec![
                "pkg/inc_whole.py".to_owned(),
                "pkg/prev_whole.py".to_owned(),
                "pkg/shared.py".to_owned(),
            ],
            // `pkg/prev_whole.py` has NO symbol entries in prev -> whole-file tracking must win.
            executed_symbols: vec![
                "pkg/inc_whole.py::fn_a".to_owned(),
                "pkg/shared.py::Cls::m1".to_owned(),
                "pkg/shared.py::fn_x".to_owned(),
            ],
            read_assets: vec!["data/a.json".to_owned()],
            boot_absent_assets: vec!["data/old.conf".to_owned()],
            listed_dirs: vec!["data".to_owned()],
            finder_dirs: Vec::new(),
            verified_run_module: None,
            verified_python_child: None,
            verified_item_inputs: None,
            metadata_inventory_dirs: vec!["data".to_owned()],
            metadata_root_absent: false,
            env_vars_read: BTreeSet::from(["ENV_A".to_owned()]),
            fixtures: vec!["fx_b".to_owned(), "fx_a".to_owned()],
            markers: vec!["slow".to_owned()],
            taint_reasons: vec!["dynamic:t1".to_owned()],
            verified_dataclass_field_reads: BTreeSet::new(),
            verified_direct_params: BTreeSet::from(["value".to_owned(), "previous".to_owned()]),
            verified_fixture_imports: BTreeSet::from(["shared.py".to_owned(), "old.py".to_owned()]),
            verified_reexport_bindings: BTreeSet::from([
                "shared".to_owned(),
                "previous".to_owned(),
            ]),
            verified_type_registries: BTreeSet::from([
                "shared-registry".to_owned(),
                "previous-registry".to_owned(),
            ]),
            call_monitoring_skipped: false,
        };
        let sibling_only = DynamicTestTrace {
            nodeid: "tests/test_other_branch.py::test_keep".to_owned(),
            file_path: "tests/test_other_branch.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 0.5,
            ..DynamicTestTrace::default()
        };
        let base = DynamicTraceFile {
            schema_version: pyrn_core::TRACE_SCHEMA_VERSION_V2,
            python_version: "3.12".to_owned(),
            monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ+symbols".to_owned(),
            total_wall_ms: 1.5,
            file_shared: BTreeMap::new(),
            tests: vec![prev_trace, sibling_only],
        };
        let inc_trace = DynamicTestTrace {
            nodeid: "tests/test_a.py::test_mix".to_owned(),
            file_path: "tests\\test_a.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 2.0,
            executed_py_files: vec![
                "pkg/shared.py".to_owned(),
                "pkg/inc_whole.py".to_owned(),
                "pkg/prev_whole.py".to_owned(),
                "pkg/new_only.py".to_owned(),
            ],
            // `pkg/inc_whole.py` has NO symbol entries in inc -> whole-file tracking must win.
            executed_symbols: vec![
                "pkg/prev_whole.py::fn_b".to_owned(),
                "pkg/shared.py::fn_y".to_owned(),
                "pkg/shared.py::fn_x".to_owned(),
                "pkg/new_only.py::helper".to_owned(),
                "bare_symbol_without_sep".to_owned(),
            ],
            read_assets: vec!["data/b.json".to_owned(), "data/a.json".to_owned()],
            boot_absent_assets: vec!["data/new.conf".to_owned()],
            listed_dirs: vec!["data".to_owned(), "data/sub".to_owned()],
            finder_dirs: vec!["data/sub".to_owned()],
            verified_run_module: None,
            verified_python_child: None,
            verified_item_inputs: None,
            metadata_inventory_dirs: vec!["data".to_owned()],
            metadata_root_absent: false,
            env_vars_read: BTreeSet::from(["ENV_B".to_owned(), "ENV_A".to_owned()]),
            fixtures: vec!["fx_a".to_owned(), "fx_c".to_owned()],
            markers: vec!["unit".to_owned()],
            taint_reasons: vec!["dynamic:t2".to_owned()],
            verified_dataclass_field_reads: BTreeSet::new(),
            verified_direct_params: BTreeSet::from(["value".to_owned(), "incoming".to_owned()]),
            verified_fixture_imports: BTreeSet::from(["shared.py".to_owned(), "new.py".to_owned()]),
            verified_reexport_bindings: BTreeSet::from([
                "shared".to_owned(),
                "incoming".to_owned(),
            ]),
            verified_type_registries: BTreeSet::from([
                "shared-registry".to_owned(),
                "incoming-registry".to_owned(),
            ]),
            call_monitoring_skipped: false,
        };

        let merged = merge_traces_union_non_destructive(Some(base), &[inc_trace]);
        assert_eq!(merged.len(), 2, "sibling-branch trace must be preserved");
        let mix = merged
            .iter()
            .find(|t| t.nodeid == "tests/test_a.py::test_mix")
            .expect("merged mix trace");
        assert_eq!(mix.file_path, "tests/test_a.py");
        assert_eq!(
            mix.verified_reexport_bindings,
            BTreeSet::from(["shared".to_owned()])
        );
        assert_eq!(
            mix.verified_type_registries,
            BTreeSet::from(["shared-registry".to_owned()])
        );
        assert_eq!(
            mix.verified_direct_params,
            BTreeSet::from(["value".to_owned()])
        );
        assert_eq!(
            mix.executed_py_files,
            vec![
                "pkg/inc_whole.py",
                "pkg/new_only.py",
                "pkg/prev_whole.py",
                "pkg/shared.py",
            ]
        );
        assert_eq!(
            mix.executed_symbols,
            vec![
                "bare_symbol_without_sep",
                "pkg/new_only.py::helper",
                "pkg/shared.py::Cls::m1",
                "pkg/shared.py::fn_x",
                "pkg/shared.py::fn_y",
            ]
        );
        assert_eq!(mix.read_assets, vec!["data/a.json", "data/b.json"]);
        assert_eq!(
            mix.boot_absent_assets,
            vec!["data/new.conf", "data/old.conf"]
        );
        assert_eq!(mix.listed_dirs, vec!["data", "data/sub"]);
        assert_eq!(
            mix.verified_fixture_imports,
            BTreeSet::from(["shared.py".to_owned()])
        );
        assert!(mix.metadata_inventory_dirs.is_empty());
        assert!(mix.finder_dirs.is_empty());
        assert_eq!(
            mix.env_vars_read,
            BTreeSet::from(["ENV_A".to_owned(), "ENV_B".to_owned()])
        );
        assert_eq!(mix.fixtures, vec!["fx_a", "fx_b", "fx_c"]);
        assert_eq!(mix.markers, vec!["slow", "unit"]);
        assert_eq!(mix.taint_reasons, vec!["dynamic:t1", "dynamic:t2"]);

        // Exercise the parallel path with 256 tests and 400 symbols per test.
        let py_files: Vec<String> = (0..20).map(|i| format!("pkg/mod_{i:02}.py")).collect();
        let syms: Vec<String> = (0..400)
            .map(|i| format!("pkg/mod_{:02}.py::fn_{i:03}", i % 20))
            .collect();
        let mut syms_sorted = syms;
        syms_sorted.sort();
        let mut bulk: Vec<DynamicTestTrace> = (0..256)
            .map(|t| DynamicTestTrace {
                nodeid: format!("tests/test_bulk.py::test_{t:03}"),
                file_path: "tests/test_bulk.py".to_owned(),
                outcome: "passed".to_owned(),
                duration_ms: 1.0,
                executed_py_files: py_files.clone(),
                executed_symbols: syms_sorted.clone(),
                ..DynamicTestTrace::default()
            })
            .collect();
        bulk[0].verified_reexport_bindings =
            BTreeSet::from(["shared".to_owned(), "once".to_owned()]);
        let bulk_base = DynamicTraceFile::compact_v2(
            &bulk,
            256.0,
            "3.12".to_owned(),
            "pyrn-worker.sys.monitoring+audit+environ+symbols".to_owned(),
        );
        let mut repeated = bulk[0].clone();
        bulk[0].verified_reexport_bindings.remove("once");
        bulk[0].read_assets.push("data/first.json".to_owned());
        repeated.read_assets.push("data/second.json".to_owned());
        repeated.duration_ms = 2.0;
        repeated.outcome = "failed".to_owned();
        bulk.push(repeated);

        let bulk_merged = merge_traces_union_non_destructive(Some(bulk_base), &bulk);
        assert_eq!(bulk_merged.len(), 256);
        assert_eq!(bulk_merged[0].nodeid, bulk[0].nodeid);
        assert_eq!(bulk_merged[0].executed_symbols.len(), 400);
        assert_eq!(
            bulk_merged[0].read_assets,
            ["data/first.json", "data/second.json"]
        );
        assert_eq!(
            bulk_merged[0].verified_reexport_bindings,
            BTreeSet::from(["shared".to_owned()])
        );
        assert_eq!(bulk_merged[0].duration_ms, 2.0);
        assert_eq!(bulk_merged[0].outcome, "failed");
    }

    #[test]
    fn shared_trace_header_requires_both_runs_to_attest_retained_evidence() {
        let incoming = reflect_lines_backend(true, true);
        let mut previous = DynamicTraceFile::default();
        assert_eq!(shared_traces_backend(Some(&previous), incoming), incoming);

        previous.tests.push(DynamicTestTrace::default());
        assert_eq!(shared_traces_backend(Some(&previous), incoming), "");
        previous.monitoring_backend = reflect_lines_backend(false, true).to_owned();
        assert_eq!(
            shared_traces_backend(Some(&previous), incoming),
            reflect_lines_backend(false, true),
        );
        assert_eq!(
            shared_traces_backend(Some(&previous), reflect_lines_backend(true, false)),
            reflect_lines_backend(false, false),
        );
    }

    #[test]
    fn checkout_trace_load_verifies_only_retained_records() {
        let case = |name: &str, asset: &str| DynamicTestTrace {
            nodeid: format!("tests/test_worktree.py::{name}"),
            file_path: "tests/test_worktree.py".to_owned(),
            read_assets: vec![asset.to_owned()],
            ..DynamicTestTrace::default()
        };
        let verified = reflect_lines_backend(true, true);
        let local = DynamicTraceFile::compact_v2(
            &[case("test_local", "data/local.txt")],
            0.0,
            String::new(),
            verified.to_owned(),
        );
        let shared = DynamicTraceFile::compact_v2(
            &[
                case("test_local", "data/shared.txt"),
                case("test_sibling", "data/shared.txt"),
            ],
            0.0,
            String::new(),
            String::new(),
        );
        assert!(!shared.file_shared.is_empty());

        let (combined, local_had_all) =
            retain_worktree_trace_records(local.clone(), shared.clone());
        let combined = combined.unwrap();
        assert!(!local_had_all);
        assert_eq!(combined.tests.len(), 2);
        assert_eq!(combined.tests[0].read_assets, ["data/local.txt"]);
        assert_eq!(combined.tests[1].read_assets, ["data/shared.txt"]);
        assert_eq!(combined.monitoring_backend, "");

        let mut all_replaced = shared;
        all_replaced.tests.pop();
        let (combined, local_had_all) = retain_worktree_trace_records(local, all_replaced);
        let combined = combined.unwrap();
        assert!(local_had_all);
        assert_eq!(combined.tests.len(), 1);
        assert_eq!(combined.tests[0].read_assets, ["data/local.txt"]);
        assert_eq!(combined.monitoring_backend, verified);
    }

    fn sample_impact(
        effective_tier: ConfidenceTier,
        total_test_files: usize,
        impacted_files: &[&str],
    ) -> ImpactResult {
        let impacted: Vec<pyrn_core::graph::ImpactedTestFile> = impacted_files
            .iter()
            .map(|f| pyrn_core::graph::ImpactedTestFile {
                test_file: (*f).to_owned(),
                test_count: 1,
                reasons: vec!["static_import".to_owned()],
                has_tainted_tests: false,
            })
            .collect();
        ImpactResult {
            requested_tier: effective_tier,
            effective_tier,
            full_fallback_reasons: Vec::new(),
            changed_files: vec!["src/lane_a.py".to_owned()],
            semantic_changed_files: vec!["src/lane_a.py".to_owned()],
            comment_or_format_only_files: Vec::new(),
            excluded_changed_files: Vec::new(),
            dynamic_import_sources: Vec::new(),
            symbol_pruned_edges: 0,
            total_test_files,
            impacted_test_files: impacted.len(),
            total_test_nodes: total_test_files,
            impacted_test_nodes: impacted.len(),
            tainted_test_nodes: 0,
            reduction_pct: 0.0,
            impacted,
            selected_nodeids_by_file: BTreeMap::new(),
            eval_ms: 0.1,
        }
    }

    #[test]
    fn parse_item_filters_and_run_filter_detection_match_pytest_precedence() {
        let toks =
            |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        let mut cfg = RunConfig::default();
        assert!(!run_has_active_item_filter_with_tokens(&cfg, &[]));
        assert!(!run_has_active_item_filter_with_tokens(
            &cfg,
            &toks(&["-o", "markers=tooling", "-Wmodule", "-omarkers=foo", "-q"]),
        ));
        assert!(!run_has_active_item_filter_with_tokens(
            &cfg,
            &toks(&["--", "-m", "tooling", "-k", "lane_b"]),
        ));

        for active_args in [
            &["-m", "tooling"][..],
            &["-mtooling"][..],
            &["-m=tooling"][..],
            &["-qm", "tooling"][..],
            &["-k", "lane_b"][..],
            &["-klane_b"][..],
            &["--keyword=lane_b"][..],
            &["--deselect", "tests/test_a.py::test_x"][..],
            &["--deselect=tests/test_a.py::test_x"][..],
        ] {
            assert!(
                run_has_active_item_filter_with_tokens(&cfg, &toks(active_args)),
                "expected active item filter for {active_args:?}"
            );
        }

        // Trailing `-m ""` in tokens or explicit `markers = Some("")` clears an earlier `-m`.
        assert!(!run_has_active_item_filter_with_tokens(
            &cfg,
            &toks(&["-m", "tooling", "-m", ""]),
        ));
        cfg.markers = Some(String::new());
        assert!(!run_has_active_item_filter_with_tokens(
            &cfg,
            &toks(&["-m", "tooling"]),
        ));
        cfg.markers = Some("tooling".to_owned());
        assert!(run_has_active_item_filter_with_tokens(&cfg, &[]));
    }

    #[test]
    fn tia_narrowed_empty_filter_is_zero_impact_while_full_all_and_unfiltered_fail_closed() {
        let make_empty_report = |deselected: usize| {
            let mut r = empty_report(
                "cold",
                SlotRole::Agent,
                ConfidenceTier::StrictImpacted,
                1,
                "requested",
                10,
                1,
            );
            r.deselected = deselected;
            r
        };

        // 1. Classic 0-file TIA zero-impact.
        let zero_imp = sample_impact(ConfidenceTier::StrictImpacted, 2, &[]);
        let mut rep = make_empty_report(0);
        assert!(is_tia_zero_impact_run(&rep, Some(&zero_imp), false));
        assert!(!unexpected_empty_selection(&rep, Some(&zero_imp)));
        apply_empty_exit_code(&mut rep, Some(&zero_imp), false, 5);
        assert_eq!(rep.exit_code, 0);
        assert_eq!(rep.verdict, ExecVerdict::Pass);

        // 2. TIA-narrowed (1 of 2 files) + active item filter (even with deselected == 0).
        for tier in [
            ConfidenceTier::StrictImpacted,
            ConfidenceTier::TransitiveImpacted,
        ] {
            let narrowed = sample_impact(tier, 2, &["tests/test_lane_a.py"]);
            let mut rep_active = make_empty_report(0);
            assert!(is_tia_narrowed(Some(&narrowed)));
            assert!(is_tia_zero_impact_run(&rep_active, Some(&narrowed), true));
            assert!(!unexpected_empty_selection_with_filter(
                &rep_active,
                Some(&narrowed),
                true,
            ));
            apply_empty_exit_code(&mut rep_active, Some(&narrowed), true, 5);
            assert_eq!(rep_active.exit_code, 0);

            // Also exempted when pytest deselected items (`deselected > 0`), even without CLI `-m`/`-k`.
            let mut rep_desel = make_empty_report(2);
            assert!(is_tia_zero_impact_run(&rep_desel, Some(&narrowed), false));
            assert!(!unexpected_empty_selection(&rep_desel, Some(&narrowed)));
            apply_empty_exit_code(&mut rep_desel, Some(&narrowed), false, 5);
            assert_eq!(rep_desel.exit_code, 0);

            // Unfiltered empty impacted file (`item_filter_active == false` AND `deselected == 0`)
            // must STILL fail closed with exit 5.
            let mut rep_unfiltered = make_empty_report(0);
            assert!(!is_tia_zero_impact_run(
                &rep_unfiltered,
                Some(&narrowed),
                false,
            ));
            assert!(unexpected_empty_selection_with_filter(
                &rep_unfiltered,
                Some(&narrowed),
                false,
            ));
            apply_empty_exit_code(&mut rep_unfiltered, Some(&narrowed), false, 5);
            assert_eq!(rep_unfiltered.exit_code, 5);
            assert_eq!(rep_unfiltered.verdict, ExecVerdict::Failed);
        }

        // 3. FullVerified tier must ALWAYS fail closed even when filtered/deselected.
        let full_imp = sample_impact(ConfidenceTier::FullVerified, 2, &["tests/test_lane_a.py"]);
        let mut rep_full = make_empty_report(2);
        assert!(!is_tia_narrowed(Some(&full_imp)));
        assert!(!is_tia_zero_impact_run(&rep_full, Some(&full_imp), true));
        apply_empty_exit_code(&mut rep_full, Some(&full_imp), true, 5);
        assert_eq!(rep_full.exit_code, 5);

        // 4. All test files impacted (`impacted.len() == total_test_files`) must fail closed.
        let all_imp = sample_impact(
            ConfidenceTier::StrictImpacted,
            2,
            &["tests/test_lane_a.py", "tests/test_lane_b.py"],
        );
        let mut rep_all = make_empty_report(2);
        assert!(!is_tia_narrowed(Some(&all_imp)));
        assert!(!is_tia_zero_impact_run(&rep_all, Some(&all_imp), true));
        apply_empty_exit_code(&mut rep_all, Some(&all_imp), true, 5);
        assert_eq!(rep_all.exit_code, 5);

        // 5. 0-test repository (`total_test_files == 0`) must fail closed.
        let empty_suite_imp = sample_impact(ConfidenceTier::StrictImpacted, 0, &[]);
        let mut rep_zero_suite = make_empty_report(0);
        assert!(!is_tia_narrowed(Some(&empty_suite_imp)));
        assert!(!is_tia_zero_impact_run(
            &rep_zero_suite,
            Some(&empty_suite_imp),
            true,
        ));
        apply_empty_exit_code(&mut rep_zero_suite, Some(&empty_suite_imp), true, 5);
        assert_eq!(rep_zero_suite.exit_code, 5);

        // 6. Non-TIA run (`impact == None`) must fail closed.
        let mut rep_non_tia = make_empty_report(3);
        assert!(!is_tia_zero_impact_run(&rep_non_tia, None, true));
        apply_empty_exit_code(&mut rep_non_tia, None, true, 5);
        assert_eq!(rep_non_tia.exit_code, 5);

        // 7. Non-empty or collection-error runs are NOT zero-impact.
        let narrowed = sample_impact(ConfidenceTier::StrictImpacted, 2, &["tests/test_lane_a.py"]);
        let mut rep_collected = make_empty_report(1);
        rep_collected.total_collected = 1;
        assert!(!is_tia_zero_impact_run(
            &rep_collected,
            Some(&narrowed),
            true
        ));
        let mut rep_cached = make_empty_report(1);
        rep_cached.tests_cached = 1;
        assert!(!is_tia_zero_impact_run(&rep_cached, Some(&narrowed), true));
        let mut rep_err = make_empty_report(0);
        rep_err.collection_errors.push("SyntaxError".to_owned());
        assert!(!is_tia_zero_impact_run(&rep_err, Some(&narrowed), true));
    }

    #[test]
    fn files_with_unskipped_prior_traces_tracks_local_and_shared_independently() {
        let make_trace =
            |file: &str, name: &str, skipped: bool, taints: &[&str]| DynamicTestTrace {
                nodeid: format!("{file}::{name}"),
                file_path: file.to_owned(),
                outcome: "passed".to_owned(),
                call_monitoring_skipped: skipped,
                taint_reasons: taints.iter().map(|s| (*s).to_owned()).collect(),
                ..DynamicTestTrace::default()
            };

        // Compact v2 factors common `taint_reasons` into `file_shared`. Verify both direct
        // `call_monitoring_skipped` and factored legacy `dynamic:seed_trace_omitted` are
        // recognized as already skipped, while stale-only files are reported.
        let compact = DynamicTraceFile::compact_v2(
            &[
                make_trace("tests/test_stale.py", "test_a", false, &[]),
                make_trace("tests/test_already_skipped.py", "test_old", false, &[]),
                make_trace("tests/test_already_skipped.py", "test_new", true, &[]),
                make_trace(
                    "tests/test_legacy_omitted.py",
                    "test_1",
                    false,
                    &["dynamic:seed_trace_omitted"],
                ),
                make_trace(
                    "tests/test_legacy_omitted.py",
                    "test_2",
                    false,
                    &["dynamic:seed_trace_omitted"],
                ),
            ],
            0.0,
            String::new(),
            String::new(),
        );
        assert!(
            compact
                .file_shared
                .get("tests/test_legacy_omitted.py")
                .is_some_and(|s| s
                    .taint_reasons
                    .iter()
                    .any(|r| r == "dynamic:seed_trace_omitted"))
        );
        assert_eq!(
            files_with_unskipped_prior_traces(&compact),
            BTreeSet::from(["tests/test_stale.py".to_owned()])
        );

        let tmp = tempfile::tempdir().expect("tempdir");
        let shared_path = tmp.path().join("dynamic_traces_shared.json");
        let local_only_skipped = DynamicTraceFile::compact_v2(
            &[
                make_trace("tests/test_shared_stale.py", "test_a", true, &[]),
                make_trace("tests/test_local_stale.py", "test_a", false, &[]),
            ],
            0.0,
            String::new(),
            String::new(),
        );
        let shared_file = DynamicTraceFile::compact_v2(
            &[
                make_trace("tests/test_shared_stale.py", "test_a", false, &[]),
                make_trace("tests/test_local_stale.py", "test_a", true, &[]),
            ],
            0.0,
            String::new(),
            String::new(),
        );
        fs::write(
            &shared_path,
            serde_json::to_string(&shared_file).expect("serialize shared"),
        )
        .expect("write shared");
        let local_raw = serde_json::to_string(&local_only_skipped).expect("serialize local");

        let loaded = load_worktree_trace_index(Some(local_raw), &shared_path);
        assert_eq!(
            loaded.local_unskipped_files,
            BTreeSet::from(["tests/test_local_stale.py".to_owned()])
        );
        assert_eq!(
            loaded.shared_unskipped_files,
            BTreeSet::from(["tests/test_shared_stale.py".to_owned()])
        );

        // Equal local and shared text hits the single-parse fast path and populates both sets.
        let identical = serde_json::to_string(&shared_file).expect("serialize identical");
        let loaded_same = load_worktree_trace_index(Some(identical), &shared_path);
        assert_eq!(
            loaded_same.local_unskipped_files,
            BTreeSet::from(["tests/test_shared_stale.py".to_owned()])
        );
        assert_eq!(
            loaded_same.shared_unskipped_files,
            BTreeSet::from(["tests/test_shared_stale.py".to_owned()])
        );
    }

    #[test]
    fn trace_graph_inputs_changed_stays_false_on_warm_mixed_run_with_skipped_marker() {
        let verified = reflect_lines_backend(true, true);
        let clean = DynamicTestTrace {
            nodeid: "tests/test_clean.py::test_ok".to_owned(),
            file_path: "tests/test_clean.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 1.0,
            ..DynamicTestTrace::default()
        };
        let dyn_tainted = DynamicTestTrace {
            nodeid: "tests/test_dyn.py::test_ext".to_owned(),
            file_path: "tests/test_dyn.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 2.0,
            taint_reasons: vec!["dynamic:external_file_read".to_owned()],
            ..DynamicTestTrace::default()
        };
        let already_skipped = DynamicTestTrace {
            nodeid: "tests/test_tainted.py::test_perm".to_owned(),
            file_path: "tests/test_tainted.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 3.0,
            call_monitoring_skipped: true,
            ..DynamicTestTrace::default()
        };
        let existing = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
            &[clean, dyn_tainted.clone(), already_skipped],
            6.0,
            "3.12".to_owned(),
            verified.to_owned(),
        ));
        let mut warm_dyn = dyn_tainted;
        warm_dyn.duration_ms = 2.5;
        let tmp = tempfile::tempdir().expect("tempdir");
        for rel in [
            "tests/test_clean.py",
            "tests/test_dyn.py",
            "tests/test_tainted.py",
        ] {
            let p = tmp.path().join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "def test_x(): pass\n").unwrap();
        }
        // Already-invalidated `tests/test_tainted.py` is excluded from `executed_full_files`,
        // so `merge_traces_for_export` retains its marker verbatim while `incoming` contains
        // only the traced `tests/test_dyn.py` record.
        let executed_full = BTreeSet::from(["tests/test_dyn.py".to_owned()]);
        let merged = merge_traces_for_export(
            Some(&existing),
            std::slice::from_ref(&warm_dyn),
            tmp.path(),
            &executed_full,
            false,
        );
        assert_eq!(merged.len(), 3);
        assert!(
            merged
                .iter()
                .any(|tr| tr.file_path == "tests/test_tainted.py" && tr.call_monitoring_skipped)
        );
        assert!(
            !trace_graph_inputs_changed_for_traces(
                &existing,
                std::slice::from_ref(&warm_dyn),
                merged.len(),
                verified,
            ),
            "unchanged warm mixed run with already-invalidated tainted marker must not trigger graph rebuild"
        );
    }

    #[test]
    fn trace_graph_inputs_changed_handles_all_skipped_unverified_and_mixed_transitions() {
        let verified = reflect_lines_backend(true, true);
        let skipped_a = DynamicTestTrace {
            nodeid: "tests/test_env.py::test_a".to_owned(),
            file_path: "tests/test_env.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 1.0,
            executed_py_files: vec!["tests/test_env.py".to_owned()],
            taint_reasons: vec!["dynamic:environ_iter".to_owned()],
            call_monitoring_skipped: true,
            ..DynamicTestTrace::default()
        };
        let skipped_b = DynamicTestTrace {
            nodeid: "tests/test_env.py::test_b".to_owned(),
            file_path: "tests/test_env.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 2.0,
            executed_py_files: vec!["tests/test_env.py".to_owned()],
            taint_reasons: vec!["dynamic:environ_iter".to_owned()],
            call_monitoring_skipped: true,
            ..DynamicTestTrace::default()
        };

        // 1. All-`call_monitoring_skipped` unverified (`""`) snapshot with identical warm traces
        //    (differing only in `duration_ms`) must NOT trigger a graph rebuild.
        let existing_unverified = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
            &[skipped_a.clone(), skipped_b.clone()],
            3.0,
            "3.12".to_owned(),
            String::new(),
        ));
        assert!(!existing_unverified.is_all_backend_verified());
        assert!(!existing_unverified.has_any_verified_backend_trace());

        let mut warm_a = skipped_a.clone();
        warm_a.duration_ms = 4.5;
        let mut warm_b = skipped_b.clone();
        warm_b.duration_ms = 5.5;
        assert!(
            !trace_graph_inputs_changed_for_traces(
                &existing_unverified,
                &[warm_a.clone(), warm_b.clone()],
                2,
                "",
            ),
            "unchanged all-call-skipped unverified warm run must not rebuild graph"
        );

        // 2. Field edits on an unverified trace (taint, asset, outcome, or skipped flag) MUST rebuild.
        let mut edited_taint = warm_a.clone();
        edited_taint
            .taint_reasons
            .push("dynamic:external_file_read".to_owned());
        assert!(trace_graph_inputs_changed_for_traces(
            &existing_unverified,
            &[edited_taint, warm_b.clone()],
            2,
            "",
        ));
        let mut edited_outcome = warm_a.clone();
        edited_outcome.outcome = "failed".to_owned();
        assert!(trace_graph_inputs_changed_for_traces(
            &existing_unverified,
            &[edited_outcome, warm_b.clone()],
            2,
            "",
        ));
        let mut edited_flag = warm_a.clone();
        edited_flag.call_monitoring_skipped = false;
        assert!(trace_graph_inputs_changed_for_traces(
            &existing_unverified,
            &[edited_flag, warm_b.clone()],
            2,
            "",
        ));

        // 3. Upgrading from all-unverified -> verified MUST trigger a rebuild.
        assert!(trace_graph_inputs_changed_for_traces(
            &existing_unverified,
            &[warm_a.clone(), warm_b.clone()],
            2,
            verified,
        ));

        // 4. Downgrading from mixed-verified (one verified base + one unverified base) to
        //    unverified `""` MUST trigger a rebuild even though `is_all_backend_verified()` is false.
        let mut existing_mixed = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
            std::slice::from_ref(&skipped_a),
            1.0,
            "3.12".to_owned(),
            verified.to_owned(),
        ));
        existing_mixed.merge(DynamicTraceFile::compact_v2(
            std::slice::from_ref(&skipped_b),
            2.0,
            "3.12".to_owned(),
            String::new(),
        ));
        assert!(!existing_mixed.is_all_backend_verified());
        assert!(existing_mixed.has_any_verified_backend_trace());
        assert!(
            trace_graph_inputs_changed_for_traces(
                &existing_mixed,
                &[warm_a.clone(), warm_b.clone()],
                2,
                "",
            ),
            "mixed-verified -> unverified transition must trigger a graph rebuild"
        );

        // 5. Downgrading from all-verified -> unverified MUST trigger a rebuild.
        let existing_verified = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
            &[skipped_a, skipped_b],
            3.0,
            "3.12".to_owned(),
            verified.to_owned(),
        ));
        assert!(trace_graph_inputs_changed_for_traces(
            &existing_verified,
            &[warm_a, warm_b],
            2,
            "",
        ));
    }

    #[test]
    fn load_worktree_trace_index_fast_path_matches_stamped_local_and_shared() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let local_path = tmp.path().join("dynamic_traces.json");
        let shared_path = tmp.path().join("dynamic_traces_shared.json");
        let trace = DynamicTestTrace {
            nodeid: "tests/test_a.py::test_x".to_owned(),
            file_path: "tests/test_a.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 1.0,
            taint_reasons: vec!["dynamic:environ_iter".to_owned()],
            call_monitoring_skipped: true,
            ..DynamicTestTrace::default()
        };
        let stamp = "abcdef0123456789";
        write_trace_file(
            &local_path,
            std::slice::from_ref(&trace),
            12.0,
            "3.12.10",
            "",
            TraceDestination::Worktree(stamp),
        )
        .expect("write worktree trace");
        write_trace_file(
            &shared_path,
            std::slice::from_ref(&trace),
            12.0,
            "3.12.10",
            "",
            TraceDestination::Shared,
        )
        .expect("write shared trace");

        let local_raw = read_trace_text(&local_path);
        let loaded = load_worktree_trace_index(local_raw, &shared_path);
        assert!(loaded.local_valid);
        assert!(loaded.local_had_all_indexed_nodeids);
        assert!(loaded.shared_matches_local);
        assert_eq!(loaded.local_stamp.as_deref(), Some(stamp));
        assert_eq!(loaded.local_backend.as_deref(), Some(""));
        assert_eq!(loaded.local_python_version.as_deref(), Some("3.12.10"));
        assert_eq!(loaded.index.trace_count, 1);

        // If shared carries an extra node ID from another checkout, neither fast-skip flag holds.
        let extra = DynamicTestTrace {
            nodeid: "tests/test_b.py::test_y".to_owned(),
            file_path: "tests/test_b.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 1.0,
            call_monitoring_skipped: true,
            ..DynamicTestTrace::default()
        };
        write_trace_file(
            &shared_path,
            &[trace, extra],
            12.0,
            "3.12.10",
            "",
            TraceDestination::Shared,
        )
        .expect("write expanded shared trace");
        let loaded_diff = load_worktree_trace_index(read_trace_text(&local_path), &shared_path);
        assert!(loaded_diff.local_valid);
        assert!(!loaded_diff.local_had_all_indexed_nodeids);
        assert!(!loaded_diff.shared_matches_local);
        assert_eq!(loaded_diff.index.trace_count, 2);
    }

    #[test]
    fn collect_permanently_tainted_files_includes_zero_static_key_file_with_module_taint() {
        let mut tree = InMemoryTree::default();
        tree.insert(
            "pkg/__init__.py",
            "import os\nROOT = os.path.abspath(os.getcwd())\n"
                .as_bytes()
                .to_vec(),
        );
        tree.insert(
            "tests/test_regular.py",
            "import pkg\ndef test_ok():\n    assert pkg.ROOT\n"
                .as_bytes()
                .to_vec(),
        );
        // Platform-gated tests have zero top-level static `def test_*` entries in `keys`,
        // but unconditionally import `pkg` (`call:cwd_abspath`).
        tree.insert(
            "tests/test_platform_gated.py",
            "import sys\nimport pkg\nif sys.platform == 'win32':\n    def test_win():\n        assert pkg.ROOT\n"
                .as_bytes()
                .to_vec(),
        );
        // Clean 0-static-key file with no permanent module taint must NOT be marked tainted.
        tree.insert(
            "tests/test_clean_gated.py",
            "import sys\nif sys.platform == 'win32':\n    def test_win_clean():\n        assert True\n"
                .as_bytes()
                .to_vec(),
        );

        let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
        let env = BTreeMap::new();
        let keys: BTreeMap<String, TestCacheKeyRecord> = graph
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .map(|r| (r.nodeid.clone(), r))
            .collect();
        assert!(
            keys.values()
                .all(|r| r.file_path == "tests/test_regular.py"),
            "expected only test_regular.py to have static keys, got {keys:?}"
        );

        let tainted = collect_permanently_tainted_files(
            &graph,
            &[
                "tests/test_regular.py".to_owned(),
                "tests/test_platform_gated.py".to_owned(),
                "tests/test_clean_gated.py".to_owned(),
            ],
            &keys,
            None,
            false,
        );
        assert!(tainted.contains("tests/test_regular.py"), "{tainted:?}");
        assert!(
            tainted.contains("tests/test_platform_gated.py"),
            "0-static-key file with permanent module taint must be marked permanently tainted: {tainted:?}"
        );
        assert!(
            !tainted.contains("tests/test_clean_gated.py"),
            "0-static-key file without permanent module taint must stay traced: {tainted:?}"
        );
    }
}
