//! Wire protocol types for Orchestrator <-> Worker and Client <-> Warm Daemon.
//!
//! Shared execution contracts (`SlotRole`, `ConfidenceTier`, `ResourceLane`, `TestOutcome`,
//! `ExecVerdict`, `CrashCapsule`, `CompactReceipt`, `StreamEvent`, `RunMetrics`) are imported
//! directly from `pyrn_core::receipt` so `pyrn-core`, `pyrn-runner`, and `pyrn-cli` speak one
//! unified contract.

pub use pyrn_core::dynamic::{DynamicTestTrace, DynamicTraceFile};
pub use pyrn_core::receipt::{
    CompactReceipt, ConfidenceTier, CrashCapsule, DEFAULT_METRICS_PREFIX, ExecVerdict,
    MAX_CRASH_CAPSULE_BYTES, MAX_RECEIPT_BYTES, ResourceLane, RunMetrics, SlotRole, StreamEvent,
    TestOutcome,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Behavior of `--lf` / `--last-failed` when no failures were recorded in the previous run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LastFailedNoFailures {
    /// Fall back to running all discovered/selected tests (matches pytest default `--lfnf=all`).
    #[default]
    All,
    /// Select zero tests and exit without executing the suite (`--lfnf=none`).
    None,
}

/// Optional per-run ignore path/glob overrides serialized flat onto wire commands.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoreFilterOptions {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_globs: Vec<String>,
}

/// Optional per-run pytest flag, client environment, and coverage report overrides serialized
/// flat onto [`DaemonRequest::Run`] without bloating the enum variant size.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DaemonRunOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_file: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_pytest_args: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub client_env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passthrough_stdout: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cov_report: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cov_fail_under: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub report_outputs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speculative_custom_files: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_init_paths: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflect_symbol_lines: Option<BTreeMap<String, Vec<(u32, u32)>>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub speculative_cache_hits: bool,
    /// Opt into incremental [`DaemonResponse::Event`] frames before the final `RunResult`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stream_events: bool,
}

/// Optional per-run coverage filter overrides serialized flat onto wire commands.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageFilterOptions {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cov_source: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cov_include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cov_omit: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cov_config: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cov_branch: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cov_append: bool,
}

impl CoverageFilterOptions {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cov_source.is_empty()
            && self.cov_include.is_empty()
            && self.cov_omit.is_empty()
            && self.cov_config.is_none()
            && !self.cov_branch
            && !self.cov_append
    }
}

/// 1-based inclusive `(start_line, end_line)` spans per `rel_path::top_symbol` carrying static
/// `:reflect.` taints, used for targeted PEP 669 local `LINE` monitoring (`+reflect_lines`).
pub type ReflectSymbolLinesMap = BTreeMap<String, Vec<(u32, u32)>>;

/// Commands sent from Rust supervisor -> Python worker over loopback NDJSON.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum WorkerCommand {
    RunUnit {
        unit_id: String,
        paths: Vec<String>,
        markers: Option<String>,
        keyword: Option<String>,
        shard_index: usize,
        shard_total: usize,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        shard_positions: Vec<usize>,
        explicit_nodeids: Option<Box<Vec<String>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exclude_nodeids: Option<Box<Vec<String>>>,
        fast_path: bool,
        changed_paths: Vec<String>,
        #[serde(default)]
        trace: bool,
        #[serde(default = "default_trace_granularity")]
        trace_granularity: String,
        #[serde(default = "default_true")]
        trace_symbols: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reflect_symbol_lines: Option<Box<ReflectSymbolLinesMap>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cov_data_file: Option<Box<String>>,
        #[serde(default, flatten)]
        cov_filters: Box<CoverageFilterOptions>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        maxfail: Option<u32>,
        #[serde(default)]
        collect_only: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        speculative_custom_paths: Option<Box<Vec<String>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        explicit_init_paths: Option<Box<Vec<String>>>,
    },
    Invalidate {
        changed_paths: Vec<String>,
    },
    /// Advisory, one-way veto for independently executing cold cache misses.
    StopSeedTrace,
    Ping,
    Shutdown,
}

/// Supervisor-only checks for a dispatched unit. Cold Verify may also request live input checks.
#[derive(Serialize)]
pub(crate) struct CheckedRunUnit<'a> {
    #[serde(flatten)]
    pub command: &'a WorkerCommand,
    /// Shared across all workers and retries of this run, independent of IPC authentication.
    pub testrun_uid: &'a str,
    /// Cold cache misses only. A plugin veto can end observation even inside a unit.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub trace_for_seed_only: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub poll_seed_veto: bool,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub item_checks: &'a BTreeMap<String, String>,
    #[serde(flatten)]
    pub collection: &'a UnitCollection,
}

/// Local conftest path -> (wrapped import, wrapper class, original member).
pub(crate) type CollectionWrappers = BTreeMap<String, Vec<(String, String, String)>>;

#[derive(Serialize)]
pub(crate) struct UnitCollection {
    /// The worker can collect the targeted directories as a single inventory.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub full_inventory: bool,
    /// Per-path upper bounds. Absent for independent units, retries and collect-only.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub inventory_splits: Vec<usize>,
    /// Only selectors supplied by the user, even when retrying a subset of failures.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub collection_nodeids: BTreeMap<String, Vec<String>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub collection_wrappers: CollectionWrappers,
    /// An empty list requires session fallback for every package fixture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_package_scope: Option<Vec<String>>,
}

fn default_trace_granularity() -> String {
    "file".to_owned()
}

fn default_true() -> bool {
    true
}

/// One test file observed by a worker to collect zero items cleanly under the active selector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmptyCollectedFile {
    pub file_path: String,
    pub deselected: usize,
    #[serde(default)]
    pub clean_unexecuted_worker: bool,
}

/// A single pytest warning location and message, with its number of occurrences.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarningRecord {
    pub when: String,
    pub nodeid: String,
    pub category: String,
    pub message: String,
    pub filename: String,
    pub lineno: usize,
    pub count: usize,
}

fn no_warnings_dropped(value: &usize) -> bool {
    *value == 0
}

/// Events streamed from Python worker -> Rust supervisor over loopback NDJSON.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum WorkerEvent {
    /// Each root owns one or more shards. Other group members have zero shards.
    InventoryReady {
        unit_id: String,
        inventory_digest: String,
        item_count: usize,
        file_groups: Vec<usize>,
        file_counts: Vec<usize>,
        /// Exact `(root, shard)` jobs whose collected items need an unflushed Django DB.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clean_django_jobs: Option<Vec<(usize, usize)>>,
        /// True when this worker already flushed Django DB state in an earlier run.
        #[serde(default)]
        flushed_django_db: bool,
    },
    InventoryNext {
        unit_id: String,
        /// True when this worker has flushed Django DB state.
        #[serde(default)]
        flushed_django_db: bool,
    },
    /// Flushed worker refused to execute a unit (or pulled inventory job) before item 0
    /// because at least one collected item needs an unflushed Django DB.
    UnitNeedsCleanDjangoWorker {
        unit_id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rejected_jobs: Vec<(usize, usize)>,
        #[serde(default)]
        unverified_audit_callback: bool,
    },
    Hello {
        auth_token: String,
        worker_id: String,
        pid: u32,
        lane: ResourceLane,
        boot_ms: f64,
        #[serde(default)]
        reflect_lines_loaded: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        independent_conftests: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        boot_absent_assets: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unverified_audit_callback: Option<bool>,
    },
    Pong {
        worker_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unverified_audit_callback: Option<bool>,
    },
    Invalidated {
        worker_id: String,
        #[serde(default)]
        unverified_audit_callback: bool,
    },
    /// A worker stopped cache-only tracing after a permanent plugin change.
    DynamicPluginRegistered,
    UnitCollected {
        unit_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inventory_digest: Option<String>,
        nodeids: Vec<String>,
        deselected: usize,
        collect_ms: f64,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        collection_skips: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        empty_files: Vec<EmptyCollectedFile>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        zero_test_files: Vec<String>,
        #[serde(default)]
        dynamic_plugin_registered: bool,
        #[serde(default)]
        unverified_audit_callback: bool,
    },
    UnitCollectError {
        unit_id: String,
        collect_ms: f64,
        error: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        additional_errors: Vec<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        collection_skips: BTreeMap<String, String>,
        #[serde(default)]
        dynamic_plugin_registered: bool,
        #[serde(default)]
        unverified_audit_callback: bool,
    },
    TestStart {
        unit_id: String,
        nodeid: String,
    },
    TestResult {
        unit_id: String,
        nodeid: String,
        outcome: TestOutcome,
        setup_ms: f64,
        call_ms: f64,
        teardown_ms: f64,
        fast_path: bool,
        longrepr: Option<String>,
        #[serde(default)]
        trace: Option<Box<DynamicTestTrace>>,
    },
    UnitDone {
        unit_id: String,
        db_setup_ms: f64,
        db_template_hit: bool,
        #[serde(default)]
        db_template_hits: u32,
        #[serde(default)]
        dynamic_plugin_registered: bool,
        /// This process cannot safely collect or run another unit.
        #[serde(default)]
        output_closed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trace_backend: Option<String>,
        /// Scheduling hint only. Never used as evidence about a case's dependencies.
        #[serde(default)]
        collected_shared_reflection: bool,
        /// Empty for older workers or when an event could not be attributed.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        collection_reflection_paths: Vec<String>,
        #[serde(default)]
        unverified_audit_callback: bool,
        /// True when a seed-only unit suspended monitoring on a tainted tail item.
        #[serde(default)]
        untraced_monitoring_suspended: bool,
        /// True when this worker has flushed Django DB state (via transactional test,
        /// dynamic transactional fixture request, or `flush` management command).
        #[serde(default)]
        flushed_django_db: bool,
    },
    SessionClosed {
        unverified_audit_callback: bool,
    },
    Warnings {
        warnings: Vec<WarningRecord>,
        dropped: usize,
        suppressed: bool,
    },
    WorkerError {
        message: String,
    },
    /// A completion hook needs all selected test bodies to run during this session.
    SessionFinalizationRequired,
    /// Completion must run before returning, even if some test results were reused.
    SessionFinalizationRequested,
}

/// Per-test completed record retained by the Rust orchestrator.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TestRecord {
    pub nodeid: String,
    pub outcome: TestOutcome,
    pub setup_ms: f64,
    pub call_ms: f64,
    pub teardown_ms: f64,
    pub total_ms: f64,
    pub worker_id: String,
    pub lane: ResourceLane,
    pub fast_path: bool,
    pub attempts: u32,
    pub longrepr: Option<String>,
}

/// Per-worker utilization & straggler stats.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WorkerStats {
    pub worker_id: String,
    pub lane: String,
    pub boot_ms: f64,
    pub collect_ms: f64,
    pub db_setup_ms: f64,
    pub db_template_hits: u32,
    pub exec_ms: f64,
    pub wall_active_ms: f64,
    pub tests_run: usize,
    pub fast_path_tests: usize,
    pub units_run: usize,
    pub restarts: u32,
}

/// Marker selection advertised by a daemon. An absent contract means an older daemon;
/// `markers: None` means no startup override, while `Some("")` explicitly clears it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonMarkerSelection {
    pub markers: Option<String>,
}

/// Startup configuration and passthrough pytest arguments advertised by a warm daemon.
/// An absent contract (`None`) identifies an older daemon that cannot attest to its
/// startup `-c <config>` or `-- <extra_pytest_args>`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStartupContract {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markers: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_file: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_pytest_args: Vec<String>,
}

/// Severity level for an actionable [`BottleneckHint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BottleneckSeverity {
    Warn,
    Info,
}

impl BottleneckSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Info => "info",
        }
    }
}

/// Actionable, bounded suite bottleneck or refactoring hint surfaced only when a genuine
/// performance degradation or fallback occurs during `pyrn run` or `pyrn plan`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BottleneckHint {
    pub code: String,
    pub severity: BottleneckSeverity,
    pub summary: String,
    pub cause: String,
    pub suggestion: String,
}

/// A cross-inventory hook needs a complete session in each process.
/// Workers can agree on dynamically created groups once collection finishes.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionScope {
    #[default]
    Independent,
    PerWorker,
    Serial,
}

/// Lightweight, bounded scheduling metadata captured when building an `AffinityWorkQueue` so
/// post-run bottleneck analysis can explain why files collapsed into few units or remained
/// unsharded without leaking local absolute paths.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleDiagnostics {
    /// Collection policy required by the active pytest hooks, before worker limits.
    #[serde(default)]
    pub collection_hook_scope: CollectionScope,
    /// Worker budget available before capping by `scheduled_units`.
    #[serde(default)]
    pub worker_budget: usize,
    /// Worker count chosen by auto-mode heuristics (`None` when explicit `-w` was passed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_recommended_workers: Option<usize>,
    /// Total discovered test files fed into the scheduler.
    #[serde(default)]
    pub files_scheduled: usize,
    /// Total `WorkUnit`s emitted across all resource lanes.
    #[serde(default)]
    pub scheduled_units: usize,
    /// Files merged into multi-file package-fixture components (`group.len() >= 2`).
    #[serde(default)]
    pub package_grouped_files: usize,
    /// Up to 3 repo-relative package roots driving multi-file package-fixture grouping.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_fixture_roots: Vec<String>,
    /// Up to three source locations and reasons behind package grouping.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_grouping_causes: Vec<String>,
    /// Files assigned to the single `serial_external` lane (via `serial_markers`).
    #[serde(default)]
    pub serial_external_files: usize,
    /// Non-package files bundled into multi-file units by small/empty-unit batching.
    #[serde(default)]
    pub bundled_small_files: usize,
    /// Largest number of test files packed into any single `WorkUnit`.
    #[serde(default)]
    pub largest_unit_files: usize,
    /// Why the straggler worker's slowest file was kept unsharded, populated only when
    /// parallel tail skew is eligible (`active >= 4`, `wall_ms >= 5000ms`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slowest_file_unsharded_reason: Option<String>,
}

/// Summary of per-file hybrid `pytest` quarantine lane routing for a run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridLaneSummary {
    /// Number of discovered test files executed via PyRN's parallel worker pool.
    pub pyrn_files: usize,
    /// Number of discovered test files executed via the native `pytest` quarantine lane.
    pub pytest_files: usize,
    /// Non-empty when `pytest_files` rules were configured but hybrid splitting was skipped or
    /// refused fail-closed (for example `CollectionScope::PerWorker`, `--daemon`, `--cache`,
    /// `--tia`, `--backend=pytest`, or cross-lane nodeid selectors).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

impl HybridLaneSummary {
    /// Construct an active hybrid lane summary (`pyrn_files` + `pytest_files`).
    #[must_use]
    pub const fn active(pyrn_files: usize, pytest_files: usize) -> Self {
        Self {
            pyrn_files,
            pytest_files,
            skipped_reason: None,
        }
    }

    /// Construct a fail-closed skipped hybrid summary with a human-readable diagnostic reason.
    #[must_use]
    pub fn skipped(reason: impl Into<String>) -> Self {
        Self {
            pyrn_files: 0,
            pytest_files: 0,
            skipped_reason: Some(reason.into()),
        }
    }

    /// Format a concise 1-line summary (e.g. `"3 files via pyrn, 1 file via pytest lane"`).
    #[must_use]
    pub fn format_summary(&self) -> String {
        if let Some(ref reason) = self.skipped_reason {
            return format!("skipped ({reason})");
        }
        let pyrn_word = if self.pyrn_files == 1 {
            "file"
        } else {
            "files"
        };
        let pytest_word = if self.pytest_files == 1 {
            "file"
        } else {
            "files"
        };
        format!(
            "{} {pyrn_word} via pyrn, {} {pytest_word} via pytest lane",
            self.pyrn_files, self.pytest_files
        )
    }
}

/// Complete run report returned by cold execution, warm daemon execution, and unified TIA+CAS runs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunReport {
    pub mode: String,
    pub role: SlotRole,
    pub tier: ConfidenceTier,
    pub workers_requested: usize,
    pub worker_limit_reason: String,
    pub wall_ms: u64,
    /// Time within wall_ms spent waiting for exclusive access to the daemon's
    /// worker pool, including any reset or refill after the previous reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_queue_ms: Option<u64>,
    pub discovery_ms: u64,
    pub pool_ready_ms: u64,
    pub tia_parse_ms: u64,
    pub tia_graph_ms: u64,
    #[serde(default)]
    pub trace_load_ms: u64,
    #[serde(default)]
    pub cas_lookup_ms: u64,
    #[serde(default)]
    pub cas_store_ms: u64,
    pub collect_total_ms: f64,
    pub db_setup_total_ms: f64,
    pub db_template_hits: u32,
    pub total_collected: usize,
    pub tests_selected: usize,
    pub tests_cached: usize,
    pub tests_tainted: usize,
    pub deselected: usize,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub xfailed: usize,
    pub xpassed: usize,
    pub errors: usize,
    pub timed_out: usize,
    pub crashed: usize,
    pub flaky: usize,
    pub fast_path_tests: usize,
    pub full_pytest_tests: usize,
    pub worker_restarts: u32,
    pub coverage_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_term_report: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_reports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_threshold_error: Option<String>,
    pub collection_errors: Vec<String>,
    /// Skipped collectors by node ID. These contribute to `skipped` but
    /// produce no items, so a skip-only collection still has zero tests.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub collection_skips: BTreeMap<String, String>,
    /// Warnings observed during collection, test execution and session hooks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<WarningRecord>,
    /// Individual occurrences omitted by the worker or supervisor size bounds.
    #[serde(default, skip_serializing_if = "no_warnings_dropped")]
    pub warnings_dropped: usize,
    /// Pytest's --disable-warnings hides details while retaining the count.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub warnings_suppressed: bool,
    pub verdict: ExecVerdict,
    pub exit_code: i32,
    pub worker_stats: Vec<WorkerStats>,
    pub results: Vec<TestRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collected_nodeids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traces: Vec<DynamicTestTrace>,
    /// Runtime interpreter + site-packages + explicit pytest config fingerprint observed by the
    /// daemon pool that executed this run (used to verify `--daemon --cache` seeding parity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_runtime_env_fp: Option<String>,
    /// Effective marker override used by the daemon, including inherited startup defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_marker_selection: Option<DaemonMarkerSelection>,
    /// Effective `(markers, config_file, extra_pytest_args)` contract executed by the daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_startup_contract: Option<DaemonStartupContract>,
    /// Warm daemon startup values for environment variables observed via `traces[*].env_vars_read`
    /// (plus `DJANGO_SETTINGS_MODULE`), captured before test execution so test-local mutations
    /// like `monkeypatch.setenv` do not cause false parity mismatches. `None` for cold runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_startup_env: Option<BTreeMap<String, Option<String>>>,
    /// Test files verified by workers to collect zero items cleanly during this run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub empty_collected_files: Vec<EmptyCollectedFile>,
    /// Test files observed to collect zero items cleanly (with zero deselected items) during this
    /// run, including under explicit/last-failed selectors or warm daemons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zero_test_files: Vec<String>,
    /// Number of test files skipped via verified `collection_empty_cache` hits.
    #[serde(default)]
    pub empty_collection_cached: usize,
    /// True when any worker observed a dynamic non-conftest plugin registration during collection.
    #[serde(default)]
    pub dynamic_plugin_registered: bool,
    /// True when any attempted worker could execute an unobserved audit callback.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unverified_audit_callback: bool,
    /// True when every traced unit in this run reported a verified `+symbols` backend.
    #[serde(default)]
    pub trace_symbols_verified: bool,
    /// True when every traced unit in this run reported a verified `+symbols+reflect_lines` backend.
    #[serde(default)]
    pub trace_reflect_lines_verified: bool,
    /// True when every traced unit in this run reported a verified
    /// `+symbols+reflect_lines+getattr_ctx` backend.
    #[serde(default)]
    pub trace_getattr_ctx_verified: bool,
    /// True when every traced unit checked the configured POSIX cwd normalization sites.
    #[serde(default)]
    pub trace_cwd_abspath_verified: bool,
    /// Project/plugin completion hooks were active; these sessions cannot seed cached passes.
    /// `None` identifies older daemons without the completion contract.
    #[serde(default)]
    pub session_finalization_required: Option<bool>,
    /// Lightweight scheduling metadata captured once per executed pool queue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_diagnostics: Option<ScheduleDiagnostics>,
    /// Actionable, deduplicated bottleneck and refactoring hints (omitted when empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bottlenecks: Vec<BottleneckHint>,
    /// Per-file hybrid `pytest` quarantine lane summary (omitted when `pytest_files` is unused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hybrid_lane: Option<HybridLaneSummary>,
}

/// Client -> Warm Daemon RPC requests.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Status {
        auth_token: String,
    },
    AuditStatus {
        auth_token: String,
    },
    Stop {
        auth_token: String,
    },
    Run {
        auth_token: String,
        paths: Vec<String>,
        markers: Option<String>,
        keyword: Option<String>,
        test_timeout_secs: u64,
        reruns: u32,
        fast_path: bool,
        shard_heavy: bool,
        #[serde(default)]
        trace: bool,
        #[serde(default = "default_trace_granularity")]
        trace_granularity: String,
        #[serde(default = "default_true")]
        trace_symbols: bool,
        #[serde(default)]
        cov_sysmon: bool,
        #[serde(default)]
        cov_out: Option<String>,
        #[serde(default, flatten)]
        cov_filters: Box<CoverageFilterOptions>,
        #[serde(default)]
        explicit_nodeids_by_file: Option<Box<std::collections::BTreeMap<String, Vec<String>>>>,
        #[serde(default)]
        exclude_nodeids_by_file: Option<Box<std::collections::BTreeMap<String, Vec<String>>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        maxfail: Option<u32>,
        #[serde(default)]
        last_failed: bool,
        #[serde(default)]
        last_failed_no_failures: LastFailedNoFailures,
        #[serde(default)]
        failed_first: bool,
        #[serde(default, flatten)]
        ignore_filters: Box<IgnoreFilterOptions>,
        #[serde(default)]
        collect_only: bool,
        #[serde(default, flatten)]
        run_overrides: Box<DaemonRunOverrides>,
    },
}

fn is_boxed_vec_empty(v: &[String]) -> bool {
    v.is_empty()
}

/// Output stream selector for live `-s` / `--capture=no` chunks forwarded by a warm daemon.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonOutputStream {
    Stdout,
    Stderr,
}

/// Incremental execution event streamed from a warm daemon before `RunResult`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DaemonStreamEvent {
    /// Coarse lifecycle phase before or after worker execution.
    Phase { label: String },
    /// Initial run plan emitted once discovery and scheduling complete.
    RunPlan {
        workers: usize,
        total_units: usize,
        files_discovered: usize,
        estimated_tests: usize,
    },
    /// A worker popped a unit and began collecting or executing it.
    UnitStarted {
        worker_id: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        file: String,
        active_workers: usize,
    },
    /// Authoritative collection denominator update after unit collection or recovery bisection.
    CollectionUpdated {
        total_collected: usize,
        estimated: bool,
        units_total: usize,
    },
    /// A worker started executing a single test item.
    TestStarted { worker_id: String, nodeid: String },
    /// A test item finished (or an inline rerun settled).
    TestFinished {
        nodeid: String,
        outcome: TestOutcome,
        duration_ms: f64,
        worker_id: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        fast_path: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        deferred: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        resolved_retry: bool,
    },
    /// Collection error(s) observed during execution.
    CollectionError { count: usize },
    /// A worker finished or released a unit, carrying authoritative unit and worker counts.
    UnitFinished {
        worker_id: String,
        units_done: usize,
        units_total: usize,
        active_workers: usize,
    },
    /// A worker crashed or timed out mid-unit.
    WorkerFault {
        worker_id: String,
        kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nodeid: Option<String>,
        requeued: usize,
    },
    /// Live `-s` / `--capture=no` passthrough chunk from a warm worker.
    OutputChunk {
        stream: DaemonOutputStream,
        text: String,
    },
}

/// Warm Daemon -> Client RPC responses.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DaemonResponse {
    Status {
        pid: u32,
        project_root: String,
        role: SlotRole,
        workers_total: usize,
        workers_hermetic: usize,
        workers_sqlite: usize,
        code_epoch: String,
        migrations_hash: String,
        runs_served: u64,
        /// Startup marker defaults, resolved before client cache lookup.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        marker_selection: Option<DaemonMarkerSelection>,
        /// Startup `-c <config>` path configured when the daemon started, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config_file: Option<String>,
        /// Startup `-- <extra_pytest_args>` configured when the daemon started.
        #[serde(default, skip_serializing_if = "is_boxed_vec_empty")]
        extra_pytest_args: Box<Vec<String>>,
        /// Active daemon worker pool runtime environment fingerprint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        daemon_runtime_env_fp: Option<String>,
        /// Attested startup configuration contract (`markers`, `config_file`, `extra_pytest_args`),
        /// resolved before client cache lookup (`None` on older daemons).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        startup_contract: Option<Box<DaemonStartupContract>>,
    },
    /// Incremental live event frame emitted during `DaemonRequest::Run` when `stream_events` is true.
    Event {
        event: DaemonStreamEvent,
    },
    Stopped,
    RunResult {
        report: Box<RunReport>,
    },
    Error {
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_checks_extend_run_unit_only_when_requested() {
        // The worker peeks for exactly this frame without draining the command stream.
        assert_eq!(
            serde_json::to_string(&WorkerCommand::StopSeedTrace).unwrap(),
            r#"{"cmd":"stop_seed_trace"}"#
        );
        let command: WorkerCommand = serde_json::from_value(serde_json::json!({
            "cmd": "run_unit",
            "unit_id": "u",
            "paths": ["a.py"],
            "shard_index": 0,
            "shard_total": 1,
            "fast_path": false,
            "changed_paths": [],
        }))
        .unwrap();
        let encode = |item_checks: &BTreeMap<String, String>, check_package_scope| {
            serde_json::to_value(CheckedRunUnit {
                command: &command,
                testrun_uid: "run-id",
                trace_for_seed_only: false,
                poll_seed_veto: false,
                item_checks,
                collection: &UnitCollection {
                    full_inventory: false,
                    inventory_splits: Vec::new(),
                    collection_nodeids: BTreeMap::new(),
                    collection_wrappers: BTreeMap::new(),
                    check_package_scope,
                },
            })
            .unwrap()
        };
        let mut expected = serde_json::to_value(&command).unwrap();
        expected["testrun_uid"] = serde_json::json!("run-id");
        assert_eq!(encode(&BTreeMap::new(), None), expected);
        let checks = BTreeMap::from([("a.py::test_new".to_owned(), "capture".to_owned())]);
        expected["item_checks"] = serde_json::to_value(&checks).unwrap();
        assert_eq!(encode(&checks, None), expected);
        expected["check_package_scope"] = serde_json::json!([]);
        assert_eq!(encode(&checks, Some(Vec::new())), expected);
        expected["check_package_scope"] = serde_json::json!(["pkg"]);
        assert_eq!(encode(&checks, Some(vec!["pkg".to_owned()])), expected);
    }

    #[test]
    fn daemon_stream_events_and_overrides_preserve_backward_compatibility() {
        let default_overrides = DaemonRunOverrides::default();
        assert!(!default_overrides.stream_events);
        let default_json = serde_json::to_value(&default_overrides).unwrap();
        assert!(default_json.get("stream_events").is_none());

        // Older client payloads omit `stream_events` and must deserialize with `false`.
        let legacy: DaemonRunOverrides = serde_json::from_str("{}").unwrap();
        assert!(!legacy.stream_events);

        let streaming = DaemonRunOverrides {
            stream_events: true,
            ..DaemonRunOverrides::default()
        };
        let encoded = serde_json::to_value(&streaming).unwrap();
        assert_eq!(encoded["stream_events"], serde_json::json!(true));
        assert_eq!(
            serde_json::from_value::<DaemonRunOverrides>(encoded).unwrap(),
            streaming
        );

        let events = [
            DaemonStreamEvent::Phase {
                label: "discovering".to_owned(),
            },
            DaemonStreamEvent::RunPlan {
                workers: 4,
                total_units: 6,
                files_discovered: 6,
                estimated_tests: 42,
            },
            DaemonStreamEvent::UnitStarted {
                worker_id: "w0-hermetic".to_owned(),
                file: "tests/test_a.py".to_owned(),
                active_workers: 1,
            },
            DaemonStreamEvent::CollectionUpdated {
                total_collected: 45,
                estimated: true,
                units_total: 6,
            },
            DaemonStreamEvent::TestStarted {
                worker_id: "w0-hermetic".to_owned(),
                nodeid: "tests/test_a.py::test_one".to_owned(),
            },
            DaemonStreamEvent::TestFinished {
                nodeid: "tests/test_a.py::test_one".to_owned(),
                outcome: TestOutcome::Passed,
                duration_ms: 12.5,
                worker_id: "w0-hermetic".to_owned(),
                fast_path: true,
                deferred: false,
                resolved_retry: false,
            },
            DaemonStreamEvent::CollectionError { count: 1 },
            DaemonStreamEvent::UnitFinished {
                worker_id: "w0-hermetic".to_owned(),
                units_done: 1,
                units_total: 6,
                active_workers: 0,
            },
            DaemonStreamEvent::WorkerFault {
                worker_id: "w1-hermetic".to_owned(),
                kind: "crashed".to_owned(),
                nodeid: Some("tests/test_b.py::test_crash".to_owned()),
                requeued: 2,
            },
            DaemonStreamEvent::OutputChunk {
                stream: DaemonOutputStream::Stdout,
                text: "hello from -s\n".to_owned(),
            },
        ];

        for ev in events {
            let wire = serde_json::to_string(&DaemonResponse::Event { event: ev.clone() }).unwrap();
            assert!(wire.contains(r#""status":"event""#), "{wire}");
            let decoded: DaemonResponse = serde_json::from_str(&wire).unwrap();
            match decoded {
                DaemonResponse::Event { event } => assert_eq!(event, ev),
                other => panic!("expected DaemonResponse::Event, got {other:?}"),
            }
        }
    }
}
