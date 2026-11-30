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

/// Commands sent from Rust supervisor -> Python worker over loopback NDJSON.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum WorkerCommand {
    RunUnit {
        unit_id: String,
        paths: Vec<String>,
        markers: Option<String>,
        keyword: Option<String>,
        shard_index: usize,
        shard_total: usize,
        explicit_nodeids: Option<Box<Vec<String>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exclude_nodeids: Option<Box<Vec<String>>>,
        fast_path: bool,
        changed_paths: Vec<String>,
        #[serde(default)]
        trace: bool,
        #[serde(default = "default_trace_granularity")]
        trace_granularity: String,
        #[serde(default)]
        trace_symbols: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cov_data_file: Option<String>,
        #[serde(default, flatten)]
        cov_filters: Box<CoverageFilterOptions>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        maxfail: Option<u32>,
        #[serde(default)]
        collect_only: bool,
    },
    Invalidate {
        changed_paths: Vec<String>,
    },
    Ping,
    Shutdown,
}

fn default_trace_granularity() -> String {
    "file".to_owned()
}

/// Events streamed from Python worker -> Rust supervisor over loopback NDJSON.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum WorkerEvent {
    Hello {
        auth_token: String,
        worker_id: String,
        pid: u32,
        lane: ResourceLane,
        boot_ms: f64,
    },
    Pong {
        worker_id: String,
    },
    Invalidated {
        worker_id: String,
    },
    UnitCollected {
        unit_id: String,
        nodeids: Vec<String>,
        deselected: usize,
        collect_ms: f64,
        #[serde(default)]
        empty_files: Vec<EmptyCollectedFile>,
        #[serde(default)]
        dynamic_plugin_registered: bool,
    },
    UnitCollectError {
        unit_id: String,
        collect_ms: f64,
        error: String,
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
    },
    WorkerError {
        message: String,
    },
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

/// Metadata for a test file that real pytest cleanly collected with `0` matching items.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmptyCollectedFile {
    pub file_path: String,
    pub deselected: usize,
    /// Dynamic `os.environ` keys read during collection of this unit (when tracing is enabled).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collection_env_vars: Vec<String>,
    /// In-repo non-Python assets opened during collection of this unit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collection_read_assets: Vec<String>,
    /// In-repo Python files opened during collection of this unit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collection_py_files: Vec<String>,
    /// True iff this file was collected as the sole first test module on a fresh worker (zero
    /// preceding test files imported or executed on that worker).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub isolated_clean_worker: bool,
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
    pub discovery_ms: u64,
    pub pool_ready_ms: u64,
    pub tia_parse_ms: u64,
    pub tia_graph_ms: u64,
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
    pub verdict: ExecVerdict,
    pub exit_code: i32,
    pub worker_stats: Vec<WorkerStats>,
    pub results: Vec<TestRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collected_nodeids: Vec<String>,
    /// Files cleanly collected by pytest with `0` matching items (no explicit nodeid selectors,
    /// exclusions, skips, taints, or collection errors), paired with collection metadata.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub empty_collected_files: Vec<EmptyCollectedFile>,
    /// True if any worker observed a non-conftest pytest plugin registered dynamically during
    /// collection (e.g. computed `pytest_plugins` or runtime `pluginmanager.register`), which
    /// conservatively disables empty-collection caching for the entire run.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dynamic_plugin_registered: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traces: Vec<DynamicTestTrace>,
}

/// Client -> Warm Daemon RPC requests.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Status {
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
        #[serde(default)]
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
    },
    Stopped,
    RunResult {
        report: Box<RunReport>,
    },
    Error {
        message: String,
    },
}
