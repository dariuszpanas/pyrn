//! Async Tokio worker pool supervisor with:
//! - Loopback TCP NDJSON worker control (zero stdout corruption)
//! - Container-aware physical-core resource budgeting (`ResourceBudget`)
//! - Per-test hard watchdog timeouts + process-tree termination (Windows & Unix)
//! - Crash/segfault isolation with automatic worker respawn & exact remaining-item requeue
//!   (including crash/timeout recovery during `--reruns` flake verification!)
//! - Optional embedded PEP 669 + PEP 578 + `os.environ` dynamic tracing (`--trace`)
//! - Optional built-in `--cov-sysmon` isolated coverage capture + clean combine
//! - Optional live NDJSON event streaming

use crate::discovery::{
    DiscoveredFile, DiscoveryEnv, DiscoveryEnvWithCache, DiscoveryOptions,
    collect_file_conftest_scopes, compute_migrations_hash,
    detect_pytest_supports_isolated_subdir_conftests,
    discover_test_files_with_config_root_and_cache, merge_explicit_allowlists,
    normalize_ignore_entries,
};
use crate::isolation::{
    CacheLayout, CoverageReportKind, SELECTIVE_PYCACHE_BOOTSTRAP_PY, WorkerSandbox,
    clean_canonical_path, extract_config_file_from_addopts, extract_config_file_from_args,
    generate_auth_token, generate_coverage_reports_with_env, has_non_empty_cov_filters,
    invalidate_pycache_for_rel_paths, invalidate_stale_pycache,
    merge_and_report_coverage_shards_with_env, prepare_pycache_prefix, prepare_short_sandbox_root,
    resolve_cov_config, sanitize_pytest_addopts, short_sandbox_root,
    should_use_selective_pycache_bootstrap, spawn_stale_sandbox_sweep, validate_cov_fail_under,
    validate_cov_filters, validate_cov_report_specs,
};
use crate::progress::{DaemonStreamSender, LiveProgress, LogProgress, ProgressTickerGuard};
use crate::protocol::{
    CheckedRunUnit, ConfidenceTier, CoverageFilterOptions, DynamicTestTrace, EmptyCollectedFile,
    ExecVerdict, LastFailedNoFailures, ResourceLane, RunReport, SlotRole, StreamEvent, TestOutcome,
    TestRecord, UnitCollection, WorkerCommand, WorkerEvent, WorkerStats,
};
use crate::resources::detect_worker_budget;
use crate::scheduler::{
    AffinityWorkQueue, LastFailedStore, MODULE_FIXTURE_SHARDING_ENV, PopDecision, TimingHistory,
    WorkUnit, compute_unfiltered_whole_files, module_fixture_sharding_enabled, plan_worker_split,
    worker_compatible_with_paths,
};
use crate::warnings::WarningSummary;
use anyhow::{Context, Result, anyhow, bail};
use pyrn_core::config::PyrnConfig;
use pyrn_core::graph::DependencyGraph;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinSet;

/// Maximum worker restarts per slot to guarantee termination (never infinite xdist loops).
const MAX_RESTARTS_PER_SLOT: u32 = 16;

/// Prefix for synthetic `TestRecord` nodeids recording session-level teardown failures.
const SESSION_TEARDOWN_NODEID_PREFIX: &str = "<session teardown:";

/// Maximum byte length for pre-authentication worker `Hello` NDJSON frames (64 KiB).
const MAX_HELLO_FRAME_BYTES: usize = 64 * 1024;

/// Per-socket timeout for an unauthenticated connection to deliver a valid `Hello` frame.
const HELLO_AUTH_TIMEOUT: Duration = Duration::from_secs(5);

/// Grace period for the worker OS process to exit once `SessionClosed` has already confirmed
/// pytest teardown, warnings, stdio flushes, and coverage shard save completed cleanly.
const POST_SESSION_CLOSED_EXIT_GRACE: Duration = Duration::from_secs(2);

/// Maximum byte length for authenticated worker NDJSON event frames (64 MiB).
const MAX_WORKER_EVENT_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Return the smallest byte index `>= idx` that lies on a UTF-8 char boundary in `s`.
fn ceil_utf8_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Return at most the trailing `max_bytes` bytes of `s`, snapped cleanly to a UTF-8 char boundary.
fn tail_utf8_slice(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        s
    } else {
        let start = ceil_utf8_boundary(s, s.len() - max_bytes);
        &s[start..]
    }
}

/// Truncate `buf` in place when it exceeds `high_water` bytes, keeping at most the trailing
/// `keep_bytes` bytes starting on a valid UTF-8 char boundary.
fn trim_utf8_ring_buffer(buf: &mut String, high_water: usize, keep_bytes: usize) {
    if buf.len() > high_water {
        let drop_n = ceil_utf8_boundary(buf, buf.len().saturating_sub(keep_bytes));
        buf.drain(..drop_n);
    }
}

/// Execution configuration shared by cold one-shot runs, warm daemon runs, and unified TIA+CAS runs.
#[derive(Clone, Debug)]
pub struct RunConfig {
    pub project_root: PathBuf,
    pub python_exe: String,
    pub targets: Vec<String>,
    pub markers: Option<String>,
    pub keyword: Option<String>,
    pub config_file: Option<PathBuf>,
    /// `None` enables container-aware physical-core auto-sizing (`-w auto`).
    pub workers: Option<usize>,
    pub role: SlotRole,
    pub tier: ConfidenceTier,
    pub cache_dir: Option<PathBuf>,
    pub test_timeout_secs: u64,
    pub reruns: u32,
    /// Stop scheduling further work once this many deterministic failures occur (`None` or `Some(0)` disables).
    pub maxfail: Option<usize>,
    /// Re-run only tests that failed on the previous run (`--lf` / `--last-failed`).
    pub last_failed: bool,
    /// Fallback mode for `--lf` when no prior failures are recorded (`--lfnf all|none`).
    pub last_failed_no_failures: LastFailedNoFailures,
    /// Prioritize previously failing test files ahead of passing files (`--ff` / `--failed-first`).
    pub failed_first: bool,
    /// Repository-relative (or absolute) paths/directories excluded from discovery (`--ignore`).
    pub ignore: Vec<String>,
    /// Glob patterns excluded from discovery (`--ignore-glob`).
    pub ignore_globs: Vec<String>,
    /// Collect matching pytest nodeids inside workers without executing test bodies (`--collect-only` / `--co`).
    pub collect_only: bool,
    pub fast_path: bool,
    pub shard_heavy: bool,
    pub sqlite_template: bool,
    pub ndjson: bool,
    /// Stream a single-line live progress indicator to stderr when running on an interactive TTY.
    pub live_progress: bool,
    /// Flush line-oriented progress to stderr, optionally including each completed outcome.
    pub log_progress: Option<LogProgress>,
    /// Forward raw worker stdout directly to this process's stdout (used for `-s` / `--capture=no`).
    pub passthrough_stdout: bool,
    pub trace: bool,
    pub trace_granularity: String,
    pub trace_symbols: bool,
    /// The one-shot caller holds a live checkout metadata watch across the worker lifetime.
    pub metadata_root_watch: bool,
    /// Optional map from `rel_path::top_symbol` to 1-based inclusive `(start, end)` line spans
    /// carrying static `:reflect.` taints, enabling targeted PEP 669 local `LINE` monitoring
    /// (`+reflect_lines`) inside workers.
    pub reflect_symbol_lines: Option<BTreeMap<String, Vec<(u32, u32)>>>,
    pub cov_sysmon: bool,
    pub cov_branch: bool,
    pub cov_append: bool,
    pub cov_out: Option<PathBuf>,
    pub cov_source: Vec<String>,
    pub cov_include: Vec<String>,
    pub cov_omit: Vec<String>,
    pub cov_config: Option<PathBuf>,
    pub cov_report: Vec<String>,
    pub cov_fail_under: Option<f64>,
    /// Explicitly configured report/output paths (e.g. `--json-out`, `--junitxml`, `--receipt-out`,
    /// `--trace-out`) that warm daemons exclude from repository `core_epoch` fingerprinting.
    pub report_outputs: Vec<PathBuf>,
    pub extra_pytest_args: Vec<String>,
    /// Optional environment variable overrides applied to cold worker subprocesses.
    pub env_overrides: BTreeMap<String, String>,
    /// Optional explicit per-file nodeid allowlist (internal recovery/rerun use).
    pub explicit_nodeids_by_file: Option<BTreeMap<String, Vec<String>>>,
    /// Optional set of repo-relative test files proven pure-static for empty-collection caching.
    pub pure_static_collection_files: Option<BTreeSet<String>>,
    /// Optional subset of pure-static files likely to collect 0 items under the active selector,
    /// scheduled ahead of normal units so cold workers certify them before executing tests.
    pub priority_empty_candidates: Option<BTreeSet<String>>,
    /// Optional provenance override preserving which non-`.py` files were discovered speculatively
    /// via directory traversal when unified TIA/CAS runs rewrite `targets` to selected file paths.
    pub speculative_custom_files: Option<BTreeSet<String>>,
    /// Optional provenance override preserving user-specified CLI target paths (files and dirs)
    /// when unified TIA/CAS runs rewrite `targets` to selected file paths, so workers only exempt
    /// true user CLI targets (pytest `isinitpath`) from `pytest_ignore_collect`.
    pub explicit_init_paths: Option<BTreeSet<String>>,
}

impl RunConfig {
    /// Return `true` when any coverage capture, filter, report, or threshold option is enabled.
    #[must_use]
    pub fn coverage_enabled(&self) -> bool {
        self.cov_sysmon
            || self.cov_branch
            || self.cov_append
            || self.cov_out.is_some()
            || has_non_empty_cov_filters(&self.cov_source, &self.cov_include, &self.cov_omit)
            || self.cov_config.is_some()
            || !self.cov_report.is_empty()
            || self.cov_fail_under.is_some()
    }
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            project_root: PathBuf::from("."),
            python_exe: "python".to_owned(),
            targets: Vec::new(),
            markers: None,
            keyword: None,
            config_file: None,
            workers: None,
            role: SlotRole::Agent,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: None,
            test_timeout_secs: 60,
            reruns: 0,
            maxfail: None,
            last_failed: false,
            last_failed_no_failures: LastFailedNoFailures::All,
            failed_first: false,
            ignore: Vec::new(),
            ignore_globs: Vec::new(),
            collect_only: false,
            fast_path: true,
            shard_heavy: true,
            sqlite_template: true,
            ndjson: false,
            live_progress: false,
            log_progress: None,
            passthrough_stdout: false,
            trace: false,
            trace_granularity: "file".to_owned(),
            trace_symbols: true,
            metadata_root_watch: false,
            reflect_symbol_lines: None,
            cov_sysmon: false,
            cov_branch: false,
            cov_append: false,
            cov_out: None,
            cov_source: Vec::new(),
            cov_include: Vec::new(),
            cov_omit: Vec::new(),
            cov_config: None,
            cov_report: Vec::new(),
            cov_fail_under: None,
            report_outputs: Vec::new(),
            extra_pytest_args: Vec::new(),
            env_overrides: BTreeMap::new(),
            explicit_nodeids_by_file: None,
            pure_static_collection_files: None,
            priority_empty_candidates: None,
            speculative_custom_files: None,
            explicit_init_paths: None,
        }
    }
}

/// Extract normalized user-explicit CLI target paths (files, nodeid owners, and directories)
/// corresponding to pytest's `Session._initialpaths`.
pub(crate) fn explicit_init_paths_from_resolved(
    resolved: &crate::discovery::ResolvedTargets,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for f in &resolved.whole_files {
        out.insert(f.clone());
    }
    for f in resolved.explicit_nodeids_by_file.keys() {
        out.insert(f.clone());
    }
    for d in &resolved.whole_dirs {
        out.insert(d.clone());
    }
    out
}

fn unit_explicit_init_paths(
    all_init: Option<&[String]>,
    unit_paths: &[String],
) -> Option<Vec<String>> {
    let init = all_init?;
    if init.is_empty() || init.len() <= 32 {
        return Some(init.to_vec());
    }
    let norm = |raw: &str| -> String {
        let base = raw.split("::").next().unwrap_or(raw).replace('\\', "/");
        let trimmed = base.trim_start_matches("./").trim_end_matches('/');
        #[cfg(windows)]
        {
            trimmed.to_lowercase()
        }
        #[cfg(not(windows))]
        {
            trimmed.to_owned()
        }
    };
    let norm_unit: Vec<String> = unit_paths.iter().map(|p| norm(p)).collect();
    let filtered: Vec<String> = init
        .iter()
        .filter(|entry| {
            let e = norm(entry);
            if e.is_empty() || e == "." {
                return true;
            }
            let prefix = format!("{e}/");
            norm_unit.iter().any(|u| u == &e || u.starts_with(&prefix))
        })
        .cloned()
        .collect();
    if filtered.is_empty() {
        Some(init.to_vec())
    } else {
        Some(filtered)
    }
}

/// Live persistent worker handle (reused across runs in daemon mode or across units in cold mode).
pub struct LiveWorker {
    pub worker_id: String,
    pub slot_index: usize,
    pub lane: ResourceLane,
    pub pid: u32,
    pub boot_ms: f64,
    pub child: Child,
    pub reader: BufReader<OwnedReadHalf>,
    pub writer: OwnedWriteHalf,
    pub sandbox: WorkerSandbox,
    pub stderr_buf: Arc<Mutex<String>>,
    pub restarts: u32,
    /// Monotonic slot process-generation counter incremented across both planned scope recycles
    /// and fault respawns (used to disambiguate `.coverage.<worker_id>.g<generation>` shards
    /// without consuming `MAX_RESTARTS_PER_SLOT`).
    pub generation: u32,
    /// Repo-relative test paths already imported in this worker's `sys.modules` (sticky affinity).
    pub warm_files: HashSet<String>,
    /// Non-isolated (hook-bearing / module-level stateful) subdirectory `conftest.py` parent
    /// directories imported into this worker's live `pytest` session.
    pub loaded_subdir_conftests: BTreeSet<PathBuf>,
    /// True once this worker registered a dynamic pytest plugin during unit collection/execution.
    pub tainted_dynamic_plugin: bool,
    /// A test closed an output stream needed by subsequent collection or capture.
    pub output_closed: bool,
    /// True once this worker ran an untraced permanently-tainted unit or suspended monitoring
    /// on a tainted tail item; must recycle before executing any traced cacheable unit.
    pub ran_untraced_unit: bool,
    /// True once this worker has flushed Django DB state at runtime (via transactional
    /// Django DB test, dynamic `transactional_db`/`live_server` request, or `flush` command).
    /// Known-ordinary `SqliteDjango` units recycle proactively before dispatch; transactional/mixed
    /// units dispatch directly and let the worker's exact collected-item check recycle only if a
    /// collected item needs an unflushed Django DB (non-Django and pure-transactional units reuse
    /// the worker with zero recycles).
    pub ran_transactional_django: bool,
    /// True when this worker confirmed loading its boot `reflect_symbol_lines` table in `Hello`.
    pub reflect_lines_loaded: bool,
    /// Complete boot absence manifest, or `None` if the worker could not send it in `Hello`.
    pub boot_absent_assets: Option<Vec<String>>,
    /// Loaded conftests when pytest has no package fixtures or dynamic startup plugins.
    pub independent_conftests: Option<Vec<String>>,
    /// Callback audit visibility is unknown when an older worker omits its boot report.
    pub unverified_audit_callback: Option<bool>,
}

struct AuthenticatedWorkerHello {
    worker_id: String,
    boot_ms: f64,
    pid: u32,
    reflect_lines_loaded: bool,
    boot_absent_assets: Option<Vec<String>>,
    independent_conftests: Option<Vec<String>>,
    unverified_audit_callback: Option<bool>,
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

/// Monotone worst-case tracker over worker-reported active trace backends (`UnitDone.trace_backend`).
struct TraceBackendTracker {
    saw_traced_unit: AtomicBool,
    all_symbols: AtomicBool,
    all_reflect_lines: AtomicBool,
    all_getattr_ctx: AtomicBool,
    all_cwd_abspath: AtomicBool,
}

impl TraceBackendTracker {
    fn new() -> Self {
        Self {
            saw_traced_unit: AtomicBool::new(false),
            all_symbols: AtomicBool::new(true),
            all_reflect_lines: AtomicBool::new(true),
            all_getattr_ctx: AtomicBool::new(true),
            all_cwd_abspath: AtomicBool::new(true),
        }
    }

    fn record(&self, backend: Option<&str>) {
        self.saw_traced_unit.store(true, Ordering::Release);
        if !backend.is_some_and(pyrn_core::is_verified_cwd_abspath_backend) {
            self.all_cwd_abspath.store(false, Ordering::Release);
        }
        match backend {
            Some(b) => {
                if !pyrn_core::is_verified_symbol_backend(b) {
                    self.all_symbols.store(false, Ordering::Release);
                    self.all_reflect_lines.store(false, Ordering::Release);
                    self.all_getattr_ctx.store(false, Ordering::Release);
                } else if !pyrn_core::is_verified_reflect_lines_backend(b) {
                    self.all_reflect_lines.store(false, Ordering::Release);
                    self.all_getattr_ctx.store(false, Ordering::Release);
                } else if !pyrn_core::is_verified_getattr_ctx_backend(b) {
                    self.all_getattr_ctx.store(false, Ordering::Release);
                }
            }
            None => {
                self.all_symbols.store(false, Ordering::Release);
                self.all_reflect_lines.store(false, Ordering::Release);
                self.all_getattr_ctx.store(false, Ordering::Release);
            }
        }
    }

    fn flags(&self) -> (bool, bool, bool, bool) {
        if !self.saw_traced_unit.load(Ordering::Acquire) {
            return (false, false, false, false);
        }
        let sym = self.all_symbols.load(Ordering::Acquire);
        let rl = sym && self.all_reflect_lines.load(Ordering::Acquire);
        let gctx = rl && self.all_getattr_ctx.load(Ordering::Acquire);
        (
            sym,
            rl,
            gctx,
            rl && self.all_cwd_abspath.load(Ordering::Acquire),
        )
    }
}

fn boot_reflect_lines_match(
    worker: &LiveWorker,
    spawn_spec: &WorkerSpawnSpec,
    run_lines: Option<&crate::protocol::ReflectSymbolLinesMap>,
) -> bool {
    match (&spawn_spec.reflect_symbol_lines, run_lines) {
        (Some(boot_map), Some(run_map)) => worker.reflect_lines_loaded && boot_map == run_map,
        (None, None) => true,
        _ => false,
    }
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("NDJSON frame exceeded {max_bytes} bytes"),
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

async fn authenticate_worker_hello(
    stream: TcpStream,
    expected_token: String,
    auth_timeout: Duration,
) -> Option<AuthenticatedWorkerHello> {
    let _ = stream.set_nodelay(true);
    let (read_half, write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let line = match tokio::time::timeout(
        auth_timeout,
        read_bounded_line(&mut reader, MAX_HELLO_FRAME_BYTES),
    )
    .await
    {
        Ok(Ok(Some(line))) => line,
        _ => return None,
    };
    let Ok(WorkerEvent::Hello {
        auth_token,
        worker_id,
        pid,
        boot_ms,
        reflect_lines_loaded,
        boot_absent_assets,
        independent_conftests,
        unverified_audit_callback,
        ..
    }) = serde_json::from_str::<WorkerEvent>(line.trim_end())
    else {
        return None;
    };
    if auth_token != expected_token {
        return None;
    }
    Some(AuthenticatedWorkerHello {
        worker_id,
        boot_ms,
        pid,
        reflect_lines_loaded,
        boot_absent_assets,
        independent_conftests,
        unverified_audit_callback,
        reader,
        writer: write_half,
    })
}

fn resolve_worker_unit_cov_file(
    worker: &LiveWorker,
    run_cov_shard_dir: Option<&Path>,
) -> Option<String> {
    worker
        .sandbox
        .cov_data_file
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .or_else(|| {
            run_cov_shard_dir.map(|d| {
                d.join(format!(
                    ".coverage.{}.g{}",
                    worker.worker_id, worker.generation
                ))
                .to_string_lossy()
                .into_owned()
            })
        })
}

fn is_rerun_recovery(outcome: TestOutcome) -> bool {
    matches!(
        outcome,
        TestOutcome::Passed | TestOutcome::Xfailed | TestOutcome::Xpassed
    )
}

impl LiveWorker {
    fn needs_recycle(&self) -> bool {
        self.tainted_dynamic_plugin || self.output_closed
    }

    pub async fn send_cmd(&mut self, cmd: &WorkerCommand) -> Result<()> {
        self.send_wire(cmd).await
    }

    async fn send_wire(&mut self, cmd: &impl serde::Serialize) -> Result<()> {
        let mut line = serde_json::to_string(cmd)?;
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await?;
        self.writer.flush().await?;
        Ok(())
    }

    pub async fn read_event(&mut self) -> Result<Option<WorkerEvent>> {
        let Some(line) = read_bounded_line(&mut self.reader, MAX_WORKER_EVENT_FRAME_BYTES).await?
        else {
            return Ok(None);
        };
        let ev: WorkerEvent = serde_json::from_str(line.trim_end())
            .with_context(|| format!("decode worker event: {}", line.trim()))?;
        if let WorkerEvent::UnitDone {
            output_closed,
            flushed_django_db,
            ..
        } = ev
        {
            if output_closed {
                self.output_closed = true;
            }
            if flushed_django_db {
                self.ran_transactional_django = true;
            }
        }
        if matches!(
            ev,
            WorkerEvent::UnitCollected {
                unverified_audit_callback: true,
                ..
            } | WorkerEvent::UnitCollectError {
                unverified_audit_callback: true,
                ..
            } | WorkerEvent::UnitNeedsCleanDjangoWorker {
                unverified_audit_callback: true,
                ..
            } | WorkerEvent::UnitDone {
                unverified_audit_callback: true,
                ..
            } | WorkerEvent::Invalidated {
                unverified_audit_callback: true,
                ..
            } | WorkerEvent::SessionClosed {
                unverified_audit_callback: true
            } | WorkerEvent::Pong {
                unverified_audit_callback: Some(true),
                ..
            }
        ) {
            self.unverified_audit_callback = Some(true);
        }
        Ok(Some(ev))
    }

    pub async fn graceful_shutdown(self) {
        let _ = self.graceful_shutdown_collect_errors().await;
    }

    /// Send `Shutdown`, drain any remaining worker events (such as session-scoped fixture
    /// teardown `WorkerError` reports) until EOF, wait for clean exit, and return any errors.
    pub async fn graceful_shutdown_collect_errors(self) -> Vec<String> {
        self.graceful_shutdown_inner(false).await.0
    }

    /// Like [`Self::graceful_shutdown_collect_errors`], handing off ephemeral sandbox directory
    /// deletion to a non-blocking background thread once the child process has exited.
    async fn graceful_shutdown_with_audit(self) -> (Vec<String>, bool, WarningSummary) {
        self.graceful_shutdown_inner(true).await
    }

    async fn graceful_shutdown_inner(
        mut self,
        async_sandbox_cleanup: bool,
    ) -> (Vec<String>, bool, WarningSummary) {
        let mut errors = Vec::new();
        let mut summary = WarningSummary::default();
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut session_closed = false;

        if self.send_cmd(&WorkerCommand::Shutdown).await.is_ok() {
            while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, self.read_event()).await {
                    Ok(Ok(Some(WorkerEvent::Warnings {
                        warnings,
                        dropped,
                        suppressed,
                    }))) => {
                        summary.record(warnings, dropped, suppressed);
                    }
                    Ok(Ok(Some(WorkerEvent::WorkerError { message }))) => {
                        errors.push(message);
                    }
                    Ok(Ok(Some(WorkerEvent::SessionClosed { .. }))) => {
                        session_closed = true;
                        break;
                    }
                    Ok(Ok(Some(_))) => {}
                    Ok(Ok(None)) | Ok(Err(_)) | Err(_) => break,
                }
            }
        }

        let wait_budget = if session_closed {
            POST_SESSION_CLOSED_EXIT_GRACE
        } else {
            deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_default()
        };
        let wait_res = if wait_budget.is_zero() {
            Err(())
        } else {
            tokio::time::timeout(wait_budget, self.child.wait())
                .await
                .map_err(|_| ())
        };
        match wait_res {
            Ok(Ok(status)) => {
                if errors.is_empty() && !status.success() {
                    let stderr_tail = self.recent_stderr().await;
                    let suffix = if stderr_tail.trim().is_empty() {
                        String::new()
                    } else {
                        format!("\n{}", stderr_tail.trim())
                    };
                    errors.push(format!(
                        "worker {} exited with {status} during session shutdown{suffix}",
                        self.worker_id
                    ));
                }
            }
            Ok(Err(err)) => {
                errors.push(format!(
                    "worker {} session shutdown failed: {err}",
                    self.worker_id
                ));
                self.hard_kill().await;
            }
            Err(()) => {
                // Once `SessionClosed` arrived, pytest session teardown and coverage flush
                // already completed; a lingering non-daemon thread only stalls OS exit.
                if !session_closed {
                    errors.push(format!(
                        "worker {} session shutdown timed out before completion",
                        self.worker_id
                    ));
                }
                self.hard_kill().await;
            }
        }
        #[cfg(windows)]
        drop(self.sandbox.worker_job.take());
        if async_sandbox_cleanup && let Some(dir) = self.sandbox.take_deferred_cleanup_dir() {
            tokio::task::spawn_blocking(move || {
                let _ = std::fs::remove_dir_all(&dir);
            });
        }
        (
            errors,
            !session_closed || self.unverified_audit_callback != Some(false),
            summary,
        )
    }

    pub async fn hard_kill(&mut self) {
        // Closing the job kills surviving grandchildren even if the worker
        // has already exited and its PID no longer identifies this tree.
        #[cfg(windows)]
        if let Some(job) = self.sandbox.worker_job.take() {
            drop(job);
            let _ = self.child.wait().await;
            return;
        }
        kill_process_tree(self.pid, &mut self.child).await;
    }

    pub async fn recent_stderr(&self) -> String {
        let guard = self.stderr_buf.lock().await;
        tail_utf8_slice(&guard, 2048).to_owned()
    }

    async fn crash_diagnostic(&mut self, transport: String) -> String {
        // Windows can deliver a reset just before the process handle signals.
        // Only report a status observed before supervisor-initiated termination.
        #[cfg(windows)]
        let transport = {
            let observation =
                match tokio::time::timeout(Duration::from_millis(250), self.child.wait()).await {
                    Ok(Ok(status)) => match status.code() {
                        Some(code) => format!("worker exited before cleanup (exit code {code})"),
                        None => format!("worker exited before cleanup ({status})"),
                    },
                    Ok(Err(_)) => "worker exit status unavailable".to_owned(),
                    Err(_) => "no worker exit observed before cleanup".to_owned(),
                };
            format!("{transport}\nworker pid {}: {observation}", self.pid)
        };
        let tail = self.recent_stderr().await;
        let tail = tail.trim();
        if tail.is_empty() {
            transport
        } else {
            format!("{transport}\n{tail}")
        }
    }
}

impl Drop for LiveWorker {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.sandbox.worker_job.take().is_some() {
            return;
        }
        kill_process_tree_best_effort(self.pid, &mut self.child);
    }
}

#[cfg(unix)]
fn worker_group_id(pid: u32) -> Option<rustix::process::Pid> {
    // Only a dedicated worker group is a valid target. Zero and one have
    // special signal semantics, and a large unsigned PID must not wrap.
    rustix::process::Pid::from_raw(i32::try_from(pid).ok()?).filter(|p| !p.is_init())
}

#[cfg(unix)]
fn stop_worker_group(pid: u32) {
    // The worker starts with process_group(0). Some versions of the kill
    // utility silently parse a negative ID as an option.
    if let Some(group) = worker_group_id(pid) {
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
    }
}

/// A launcher can exit while its Python worker is still completing Hello.
/// Leave the launcher waitable so the group ID stays reserved through handoff
/// and any startup cleanup. Only the child handle identifies the spawned group.
fn worker_startup_exit(child: &mut Child) -> std::io::Result<Option<String>> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(pid) = child.id().and_then(worker_group_id) {
        use rustix::process::{WaitId, WaitIdOptions, waitid};
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        let status = waitid(WaitId::Pid(pid), options)?;
        return Ok(status.map(|s| {
            if let Some(code) = s.exit_status() {
                format!("exit status: {code}")
            } else if let Some(signal) = s.terminating_signal() {
                format!("signal: {signal}")
            } else {
                format!("{s:?}")
            }
        }));
    }
    child.try_wait().map(|status| status.map(|s| s.to_string()))
}

/// Best-effort synchronous process-tree cleanup used by `Drop` when a worker handle is discarded
/// before normal exit (e.g. abrupt task/future cancellation). Zero-overhead no-op once reaped.
fn kill_process_tree_best_effort(pid: u32, child: &mut Child) {
    let Some(live_pid) = child.id() else {
        return;
    };
    #[cfg(windows)]
    if child.try_wait().ok().flatten().is_some() {
        return;
    }
    let target_pid = if live_pid != 0 { live_pid } else { pid };
    if target_pid == 0 {
        return;
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/T", "/PID", &target_pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    stop_worker_group(target_pid);
}

/// Context needed to spawn or respawn a worker process.
#[derive(Clone)]
pub struct WorkerSpawnSpec {
    pub project_root: PathBuf,
    pub python_exe: String,
    pub worker_script: PathBuf,
    pub config_file: Option<PathBuf>,
    pub conftest_seed_dir: Option<PathBuf>,
    /// Additional initial `conftest.py` file anchors loaded alongside `conftest_seed_dir`
    /// during pytest `_prepareconfig` (e.g. multi-branch targets whose `conftest.py` files
    /// declare `pytest_plugins` or `pytest_addoption`).
    pub extra_conftest_seeds: Vec<PathBuf>,
    pub markers: Option<String>,
    pub sqlite_template_path: Option<PathBuf>,
    pub sandbox_parent: PathBuf,
    pub cov_shard_dir: Option<PathBuf>,
    pub cov_sysmon: bool,
    pub cov_branch: bool,
    pub cov_source: Vec<String>,
    pub cov_include: Vec<String>,
    pub cov_omit: Vec<String>,
    pub cov_config: Option<PathBuf>,
    pub pure_autouse_guards: Vec<String>,
    pub pure_collection_hooks: Vec<String>,
    pub pure_static_collection_files: Vec<String>,
    pub tainted_markers: Vec<String>,
    pub tainted_fixtures: Vec<String>,
    pub extra_pytest_args: Vec<String>,
    /// True when `extra_pytest_args` already includes sanitized tokens from `PYTEST_ADDOPTS`,
    /// instructing `pyrn_worker.py` to suppress `os.environ["PYTEST_ADDOPTS"]` during pytest config
    /// parsing so repeatable options (`action="append"`, `-v`, `-W`, `-o`, etc.) are applied once.
    pub env_addopts_forwarded: bool,
    /// Export a slot-specific xdist worker name for suites that isolate resources by it.
    pub xdist_worker_id: bool,
    pub follow_python_children: bool,
    /// True when the worker should install PEP 578 audit + `os.environ` capture during pytest
    /// config/conftest boot (required for `--cache`, `--trace`, and warm `--daemon` workers;
    /// disabled on non-tracing one-shot cold runs to eliminate per-import boot hook overhead).
    pub capture_boot_trace: bool,
    pub metadata_root_watch: bool,
    /// Optional `rel_path::top_symbol` -> `[(start_line, end_line), ...]` map passed to workers
    /// at boot so targeted PEP 669 local `LINE` monitoring covers import/conftest execution too.
    pub reflect_symbol_lines: Option<BTreeMap<String, Vec<(u32, u32)>>>,
    pub env_overrides: BTreeMap<String, String>,
    pub passthrough_stdout: bool,
    pub host: String,
    pub port: u16,
    pub auth_token: String,
}

/// Sentinel value in [`RunConfig::env_overrides`] / [`WorkerSpawnSpec::env_overrides`] instructing
/// worker spawning and CAS environment resolution to unset an inherited environment variable
/// (`cmd.env_remove(k)`). Contains NUL bytes so it can never collide with any valid OS environment
/// variable value.
pub const ENV_REMOVE_SENTINEL: &str = "\0__PYRN_UNSET__\0";

fn env_override_lookup<'a>(overrides: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    overrides.iter().find_map(|(k, v)| {
        #[cfg(windows)]
        let matched = k.eq_ignore_ascii_case(key);
        #[cfg(not(windows))]
        let matched = k == key;
        matched.then_some(v.as_str())
    })
}

/// Build the normalized environment map for a run by overlaying `overrides` on the process env.
pub(crate) fn build_merged_normalized_env(
    overrides: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged = crate::collect_normalized_env();
    for (k, v) in overrides {
        #[cfg(windows)]
        {
            merged.retain(|existing, _| !existing.eq_ignore_ascii_case(k));
        }
        #[cfg(not(windows))]
        {
            merged.remove(k);
        }
        if v != ENV_REMOVE_SENTINEL {
            #[cfg(windows)]
            {
                merged.insert(k.to_ascii_uppercase(), v.clone());
            }
            merged.insert(k.clone(), v.clone());
        }
    }
    merged
}

fn should_default_pythonhashseed(overrides: &BTreeMap<String, String>) -> bool {
    match env_override_lookup(overrides, "PYTHONHASHSEED") {
        Some(v) => v == ENV_REMOVE_SENTINEL || v.trim().is_empty(),
        None => std::env::var("PYTHONHASHSEED")
            .map(|v| v.trim().is_empty())
            .unwrap_or(true),
    }
}

fn build_worker_command(
    spec: &WorkerSpawnSpec,
    sandbox: &WorkerSandbox,
    slot_index: usize,
    cfg_json: &str,
    use_selective_pycache: bool,
) -> Command {
    let mut cmd = Command::new(&spec.python_exe);
    if use_selective_pycache && let Some(ref prefix) = sandbox.pycache_prefix {
        cmd.arg("-c")
            .arg(SELECTIVE_PYCACHE_BOOTSTRAP_PY)
            .arg(prefix)
            .arg(&spec.project_root)
            .arg(&spec.worker_script)
            .arg(cfg_json);
    } else {
        cmd.arg(&spec.worker_script).arg(cfg_json);
    }
    cmd.current_dir(&spec.project_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    cmd.process_group(0);

    for (k, v) in &spec.env_overrides {
        if v == ENV_REMOVE_SENTINEL {
            cmd.env_remove(k);
        } else {
            cmd.env(k, v);
        }
    }
    cmd.env_remove(crate::env_fp::INVOCATION_DIR_KEY);
    if should_default_pythonhashseed(&spec.env_overrides) {
        cmd.env("PYTHONHASHSEED", "0");
    }
    sandbox.apply_env_with_cov_branch(&mut cmd, spec.cov_sysmon, spec.cov_branch);
    // Install only the requested ID after the sandbox strips inherited xdist state.
    if spec.xdist_worker_id {
        cmd.env("PYTEST_XDIST_WORKER", format!("gw{slot_index}"));
    }
    cmd.env_remove("PYRN_FOLLOW_PYTHON_CHILDREN");
    if spec.follow_python_children {
        cmd.env("PYRN_FOLLOW_PYTHON_CHILDREN", "1");
    }
    let effective_addopts = match env_override_lookup(&spec.env_overrides, "PYTEST_ADDOPTS") {
        Some(v) if v == ENV_REMOVE_SENTINEL => None,
        Some(v) => Some(v.to_owned()),
        None => std::env::var("PYTEST_ADDOPTS").ok(),
    };
    if let Some(raw_addopts) = effective_addopts {
        let sanitized = sanitize_pytest_addopts(&raw_addopts);
        if sanitized.is_empty() {
            cmd.env_remove("PYTEST_ADDOPTS");
        } else {
            cmd.env("PYTEST_ADDOPTS", sanitized);
        }
    }
    cmd
}

/// Spawn a single isolated Python worker and wait for its authenticated `Hello` handshake.
pub async fn spawn_worker(
    spec: &WorkerSpawnSpec,
    listener: &Arc<Mutex<TcpListener>>,
    slot_index: usize,
    lane: ResourceLane,
    restarts: u32,
) -> Result<LiveWorker> {
    spawn_worker_with_generation(spec, listener, slot_index, lane, restarts, restarts).await
}

/// Callback receiving UTF-8 stdout chunks from `-s` / `--capture=no` warm workers.
pub(crate) type StdoutChunkFn = Arc<dyn Fn(&str) + Send + Sync>;

/// Swappable shared stdout sink installed during streaming daemon runs.
pub(crate) type SharedStdoutSink = Arc<std::sync::RwLock<Option<StdoutChunkFn>>>;

/// Spawn a single isolated Python worker with independent fault-restart (`restarts`) and
/// process-generation (`generation`) counters.
pub async fn spawn_worker_with_generation(
    spec: &WorkerSpawnSpec,
    listener: &Arc<Mutex<TcpListener>>,
    slot_index: usize,
    lane: ResourceLane,
    restarts: u32,
    generation: u32,
) -> Result<LiveWorker> {
    spawn_worker_with_generation_and_sink(
        spec, listener, slot_index, lane, restarts, generation, None,
    )
    .await
}

pub(crate) async fn spawn_worker_with_generation_and_sink(
    spec: &WorkerSpawnSpec,
    listener: &Arc<Mutex<TcpListener>>,
    slot_index: usize,
    lane: ResourceLane,
    restarts: u32,
    generation: u32,
    stdout_sink: Option<SharedStdoutSink>,
) -> Result<LiveWorker> {
    let worker_id = format!("w{slot_index}-{}", lane.as_str());
    let pycache_prefix = prepare_pycache_prefix(&spec.python_exe, &spec.project_root).ok();
    let use_selective_pycache = pycache_prefix.is_some()
        && should_use_selective_pycache_bootstrap(&spec.python_exe, &spec.project_root);
    let sandbox = WorkerSandbox::create_with_pycache(
        &spec.sandbox_parent,
        slot_index,
        &worker_id,
        spec.cov_shard_dir.as_deref(),
        pycache_prefix,
    )?;

    let cfg_json = build_worker_boot_json(spec, &worker_id, lane, &sandbox)?;
    let mut cmd =
        build_worker_command(spec, &sandbox, slot_index, &cfg_json, use_selective_pycache);

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn Python worker via {}", spec.python_exe))?;
    #[cfg(windows)]
    let sandbox = sandbox.attach_worker(&child);
    let pid = child.id().unwrap_or(0);

    let stderr_capture = attach_pipe_drainers(&mut child, spec.passthrough_stdout, stdout_sink);

    let hello = match accept_matching_worker(
        listener,
        &spec.auth_token,
        &worker_id,
        &mut child,
        &stderr_capture,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            kill_process_tree(pid, &mut child).await;
            return Err(err);
        }
    };

    Ok(LiveWorker {
        worker_id,
        slot_index,
        lane,
        pid: if hello.pid != 0 { hello.pid } else { pid },
        boot_ms: hello.boot_ms,
        child,
        reader: hello.reader,
        writer: hello.writer,
        sandbox,
        stderr_buf: stderr_capture.buf,
        restarts,
        generation,
        warm_files: HashSet::new(),
        loaded_subdir_conftests: BTreeSet::new(),
        tainted_dynamic_plugin: false,
        output_closed: false,
        ran_untraced_unit: false,
        ran_transactional_django: false,
        reflect_lines_loaded: hello.reflect_lines_loaded,
        boot_absent_assets: hello.boot_absent_assets,
        independent_conftests: hello.independent_conftests,
        unverified_audit_callback: hello.unverified_audit_callback,
    })
}

fn build_worker_boot_json(
    spec: &WorkerSpawnSpec,
    worker_id: &str,
    lane: ResourceLane,
    sandbox: &WorkerSandbox,
) -> Result<String> {
    // When `conftest_seed_dir` is `None` (no shared ancestor `conftest.py` and no non-conftest
    // regular anchor file in `start_dir..=project_root`), pass a 0-byte anchor file inside the
    // worker's ephemeral sandbox so pytest never falls back to `testpaths` or globs unrelated
    // sibling `test*/conftest.py` directories at boot.
    let effective_seed = match spec.conftest_seed_dir {
        Some(ref p) => Some(p.to_string_lossy().into_owned()),
        None => {
            let anchor = sandbox.tmp_dir.join("_seed");
            if !anchor.is_file() {
                let _ = std::fs::write(&anchor, b"");
            }
            anchor
                .is_file()
                .then(|| anchor.to_string_lossy().into_owned())
        }
    };
    let trusted_config_root = spec
        .config_file
        .as_ref()
        .and_then(|p| p.parent())
        .filter(|dir| crate::is_trusted_ephemeral_config_dir(dir))
        .map(|dir| dir.to_string_lossy().into_owned());
    // Spill `reflect_symbol_lines` into the worker's ephemeral sandbox directory instead of
    // inlining it in `sys.argv[1]` so large repositories never trip Windows's 32 KiB
    // `CreateProcess` command-line limit (Windows os error 206).
    let reflect_lines_file = match spec.reflect_symbol_lines.as_ref() {
        Some(map) => {
            let path = sandbox.tmp_dir.join("_reflect_lines.json");
            let bytes =
                serde_json::to_vec(map).context("serialize reflect_symbol_lines boot config")?;
            std::fs::write(&path, bytes).with_context(|| {
                format!(
                    "write reflect_symbol_lines boot config file {}",
                    path.display()
                )
            })?;
            Some(path.to_string_lossy().into_owned())
        }
        None => None,
    };
    let invocation_dir =
        env_override_lookup(&spec.env_overrides, crate::env_fp::INVOCATION_DIR_KEY)
            .filter(|dir| *dir != ENV_REMOVE_SENTINEL);
    // Only the caller's own working directory can authorize an external
    // junction. A relative path supplied via configuration alone cannot.
    let invocation_alias = cfg!(windows)
        && invocation_dir.is_some_and(|dir| {
            // The root may already have a long path or normalized drive
            // spelling even when the caller used an 8.3 alias.
            let Ok(cwd) = std::env::current_dir().and_then(std::fs::canonicalize) else {
                return false;
            };
            std::fs::canonicalize(spec.project_root.join(dir)).is_ok_and(|path| path == cwd)
        });
    Ok(json!({
        "host": spec.host,
        "port": spec.port,
        "auth_token": spec.auth_token,
        "worker_id": worker_id,
        "lane": lane.as_str(),
        "project_root": spec.project_root.to_string_lossy(),
        "invocation_dir": invocation_dir,
        "invocation_alias": invocation_alias,
        "config_file": spec.config_file.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "trusted_config_root": trusted_config_root,
        "conftest_seed_dir": effective_seed,
        "extra_conftest_seeds": spec
            .extra_conftest_seeds
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
        "markers": spec.markers,
        "sqlite_template_path": spec.sqlite_template_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "pure_autouse_guards": spec.pure_autouse_guards,
        "pure_collection_hooks": spec.pure_collection_hooks,
        "pure_static_collection_files": spec.pure_static_collection_files,
        "tainted_markers": spec.tainted_markers,
        "tainted_fixtures": spec.tainted_fixtures,
        "cov_data_file": sandbox.cov_data_file.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "cov_branch": spec.cov_branch,
        "cov_source": spec.cov_source,
        "cov_include": spec.cov_include,
        "cov_omit": spec.cov_omit,
        "cov_config": spec.cov_config.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "extra_pytest_args": spec.extra_pytest_args,
        "env_addopts_forwarded": spec.env_addopts_forwarded,
        "capture_boot_trace": spec.capture_boot_trace,
        "metadata_root_watch": spec.metadata_root_watch,
        "reflect_symbol_lines_file": reflect_lines_file,
    })
    .to_string())
}

struct StderrPipeCapture {
    buf: Arc<Mutex<String>>,
    eof: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl StderrPipeCapture {
    async fn wait_and_read_tail(&self, grace: Duration) -> String {
        let deadline = Instant::now() + grace;
        while !self.eof.load(Ordering::Acquire) {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if rem.is_zero() {
                break;
            }
            let notified = self.notify.notified();
            if self.eof.load(Ordering::Acquire) {
                break;
            }
            if tokio::time::timeout(rem, notified).await.is_err() {
                break;
            }
        }
        let guard = self.buf.lock().await;
        tail_utf8_slice(&guard, 2048).trim().to_owned()
    }
}

fn forward_utf8_chunks(pending: &mut Vec<u8>, chunk: &[u8], cb: &dyn Fn(&str)) {
    pending.extend_from_slice(chunk);
    loop {
        match std::str::from_utf8(pending) {
            Ok(valid) => {
                if !valid.is_empty() {
                    cb(valid);
                }
                pending.clear();
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0 {
                    if let Ok(prefix) = std::str::from_utf8(&pending[..valid_up_to]) {
                        cb(prefix);
                    }
                    pending.drain(..valid_up_to);
                }
                if let Some(bad_len) = err.error_len() {
                    cb("\u{FFFD}");
                    pending.drain(..bad_len);
                } else {
                    break;
                }
            }
        }
    }
}

fn attach_pipe_drainers(
    child: &mut Child,
    passthrough_stdout: bool,
    stdout_sink: Option<SharedStdoutSink>,
) -> StderrPipeCapture {
    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let stderr_eof = Arc::new(AtomicBool::new(false));
    let stderr_notify = Arc::new(Notify::new());
    if let Some(mut err_pipe) = child.stderr.take() {
        let buf_clone = Arc::clone(&stderr_buf);
        let eof_clone = Arc::clone(&stderr_eof);
        let notify_clone = Arc::clone(&stderr_notify);
        tokio::spawn(async move {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = err_pipe.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                let text = String::from_utf8_lossy(&chunk[..n]);
                let mut g = buf_clone.lock().await;
                g.push_str(&text);
                trim_utf8_ring_buffer(&mut g, 8192, 4096);
            }
            eof_clone.store(true, Ordering::Release);
            notify_clone.notify_waiters();
        });
    } else {
        stderr_eof.store(true, Ordering::Release);
    }
    if let Some(mut out_pipe) = child.stdout.take() {
        tokio::spawn(async move {
            let mut sink = [0u8; 4096];
            let mut pending_utf8: Vec<u8> = Vec::new();
            while let Ok(n) = out_pipe.read(&mut sink).await {
                if n == 0 {
                    break;
                }
                if passthrough_stdout {
                    let forward = stdout_sink
                        .as_ref()
                        .and_then(|slot| slot.read().ok().and_then(|g| g.clone()));
                    if let Some(cb) = forward {
                        forward_utf8_chunks(&mut pending_utf8, &sink[..n], &*cb);
                    } else {
                        let mut out = std::io::stdout().lock();
                        if !pending_utf8.is_empty() {
                            let _ = out.write_all(&pending_utf8);
                            pending_utf8.clear();
                        }
                        let _ = out.write_all(&sink[..n]);
                        let _ = out.flush();
                    }
                }
            }
            if passthrough_stdout && !pending_utf8.is_empty() {
                let forward = stdout_sink
                    .as_ref()
                    .and_then(|slot| slot.read().ok().and_then(|g| g.clone()));
                if let Some(cb) = forward {
                    let text = String::from_utf8_lossy(&pending_utf8);
                    cb(text.as_ref());
                } else {
                    let mut out = std::io::stdout().lock();
                    let _ = out.write_all(&pending_utf8);
                    let _ = out.flush();
                }
            }
        });
    }
    StderrPipeCapture {
        buf: stderr_buf,
        eof: stderr_eof,
        notify: stderr_notify,
    }
}

struct LaunchedProcess {
    pid: u32,
    child: Option<Child>,
}

impl LaunchedProcess {
    fn new(pid: u32, child: Child) -> Self {
        Self {
            pid,
            child: Some(child),
        }
    }

    fn startup_exit(&mut self) -> std::io::Result<Option<String>> {
        match self.child.as_mut() {
            Some(c) => worker_startup_exit(c),
            None => Ok(None),
        }
    }

    async fn kill_tree(&mut self) {
        if let Some(ref mut c) = self.child {
            kill_process_tree(self.pid, c).await;
        }
    }

    fn child_mut(&mut self) -> &mut Child {
        self.child
            .as_mut()
            .expect("LaunchedProcess child taken at most once")
    }

    fn take_child(mut self) -> Child {
        self.child
            .take()
            .expect("LaunchedProcess child taken at most once")
    }
}

impl Drop for LaunchedProcess {
    fn drop(&mut self) {
        if let Some(ref mut c) = self.child {
            kill_process_tree_best_effort(self.pid, c);
        }
    }
}

struct LaunchedWorker {
    slot_index: usize,
    lane: ResourceLane,
    worker_id: String,
    pid: u32,
    proc: LaunchedProcess,
    sandbox: WorkerSandbox,
    stderr: StderrPipeCapture,
}

async fn kill_launched_workers(launched: &mut [LaunchedWorker]) {
    for lw in launched {
        lw.proc.kill_tree().await;
    }
}

type SpawnedWorkerSlot = (
    usize,
    ResourceLane,
    String,
    u32,
    LaunchedProcess,
    WorkerSandbox,
);

fn spawn_single_worker_slot(
    spec: &WorkerSpawnSpec,
    slot_index: usize,
    lane: ResourceLane,
    pycache_prefix: Option<PathBuf>,
    use_selective_pycache: bool,
) -> Result<SpawnedWorkerSlot> {
    let worker_id = format!("w{slot_index}-{}", lane.as_str());
    let sandbox = WorkerSandbox::create_with_pycache(
        &spec.sandbox_parent,
        slot_index,
        &worker_id,
        spec.cov_shard_dir.as_deref(),
        pycache_prefix,
    )?;
    let cfg_json = build_worker_boot_json(spec, &worker_id, lane, &sandbox)?;
    let mut cmd =
        build_worker_command(spec, &sandbox, slot_index, &cfg_json, use_selective_pycache);

    let child = cmd
        .spawn()
        .with_context(|| format!("spawn Python worker {worker_id}"))?;
    #[cfg(windows)]
    let sandbox = sandbox.attach_worker(&child);
    let pid = child.id().unwrap_or(0);
    // Wrap immediately in `LaunchedProcess` so any early return or unwind kills the whole
    // worker process tree (`kill_process_tree_best_effort`) rather than only the direct child.
    let proc = LaunchedProcess::new(pid, child);
    Ok((slot_index, lane, worker_id, pid, proc, sandbox))
}

#[cfg(test)]
fn launch_worker_processes_with<F>(
    spec: &WorkerSpawnSpec,
    lanes: &[ResourceLane],
    spawn_slot: F,
) -> Result<Vec<LaunchedWorker>>
where
    F: Fn(usize, ResourceLane) -> Result<SpawnedWorkerSlot> + Sync,
{
    launch_worker_processes_with_sink(spec, lanes, None, spawn_slot)
}

fn launch_worker_processes_with_sink<F>(
    spec: &WorkerSpawnSpec,
    lanes: &[ResourceLane],
    stdout_sink: Option<SharedStdoutSink>,
    spawn_slot: F,
) -> Result<Vec<LaunchedWorker>>
where
    F: Fn(usize, ResourceLane) -> Result<SpawnedWorkerSlot> + Sync,
{
    let expected_count = lanes.len();
    let raw_spawned = if expected_count >= 4
        && let Ok(rt_handle) = tokio::runtime::Handle::try_current()
    {
        let next_idx = AtomicUsize::new(0);
        let thread_count = expected_count.min(8);
        let slots: Vec<std::sync::Mutex<Option<Result<SpawnedWorkerSlot>>>> = (0..expected_count)
            .map(|_| std::sync::Mutex::new(None))
            .collect();
        std::thread::scope(|scope| {
            for _ in 0..thread_count {
                let handle = &rt_handle;
                let cursor = &next_idx;
                let out_slots = &slots;
                let spawn_fn = &spawn_slot;
                scope.spawn(move || {
                    let _guard = handle.enter();
                    loop {
                        let idx = cursor.fetch_add(1, Ordering::Relaxed);
                        if idx >= expected_count {
                            break;
                        }
                        let res = spawn_fn(idx, lanes[idx]);
                        if let Ok(mut g) = out_slots[idx].lock() {
                            *g = Some(res);
                        }
                    }
                });
            }
        });
        let mut ordered = Vec::with_capacity(expected_count);
        for (idx, cell) in slots.into_iter().enumerate() {
            let item =
                cell.into_inner().ok().flatten().unwrap_or_else(|| {
                    anyhow::bail!("worker spawn thread did not finish slot {idx}")
                });
            ordered.push(item?);
        }
        ordered
    } else {
        let mut ordered = Vec::with_capacity(expected_count);
        for (slot_index, &lane) in lanes.iter().enumerate() {
            ordered.push(spawn_slot(slot_index, lane)?);
        }
        ordered
    };

    let mut launched = Vec::with_capacity(expected_count);
    for (slot_index, lane, worker_id, pid, mut proc, sandbox) in raw_spawned {
        let stderr = attach_pipe_drainers(
            proc.child_mut(),
            spec.passthrough_stdout,
            stdout_sink.clone(),
        );
        launched.push(LaunchedWorker {
            slot_index,
            lane,
            worker_id,
            pid,
            proc,
            sandbox,
            stderr,
        });
    }
    Ok(launched)
}

fn launch_worker_processes(
    spec: &WorkerSpawnSpec,
    lanes: &[ResourceLane],
    first_slot: usize,
    prepared_prefix: Option<&Path>,
    stdout_sink: Option<SharedStdoutSink>,
) -> Result<Vec<LaunchedWorker>> {
    if lanes.is_empty() {
        return Ok(Vec::new());
    }
    let pycache_prefix = prepare_pycache_prefix(&spec.python_exe, &spec.project_root).ok();
    // A real worker may have already swept this checkout for this cold
    // pool. Never carry this hint across requests, roots or prefixes.
    if let Some(ref prefix) = pycache_prefix
        && Some(prefix.as_path()) != prepared_prefix
    {
        let _ = invalidate_stale_pycache(prefix, &spec.project_root);
    }
    let use_selective_pycache = pycache_prefix.is_some()
        && should_use_selective_pycache_bootstrap(&spec.python_exe, &spec.project_root);

    launch_worker_processes_with_sink(spec, lanes, stdout_sink, |slot_index, lane| {
        spawn_single_worker_slot(
            spec,
            first_slot + slot_index,
            lane,
            pycache_prefix.clone(),
            use_selective_pycache,
        )
    })
}

/// Spawn a full pool of workers concurrently and pair each connection by `worker_id` + `auth_token`.
pub async fn spawn_worker_pool(
    spec: &WorkerSpawnSpec,
    listener: &Arc<Mutex<TcpListener>>,
    lanes: &[ResourceLane],
) -> Result<Vec<LiveWorker>> {
    spawn_worker_pool_with_sink(spec, listener, lanes, None).await
}

pub(crate) async fn spawn_worker_pool_with_sink(
    spec: &WorkerSpawnSpec,
    listener: &Arc<Mutex<TcpListener>>,
    lanes: &[ResourceLane],
    stdout_sink: Option<SharedStdoutSink>,
) -> Result<Vec<LiveWorker>> {
    let expected_count = lanes.len();
    let mut launched = launch_worker_processes(spec, lanes, 0, None, stdout_sink)?;

    let expected_ids: HashSet<String> = launched.iter().map(|lw| lw.worker_id.clone()).collect();
    let max_inflight = expected_count.saturating_mul(4).max(32);
    let mut handshakes: JoinSet<Option<AuthenticatedWorkerHello>> = JoinSet::new();
    let mut pending: HashMap<String, AuthenticatedWorkerHello> =
        HashMap::with_capacity(expected_count);
    let deadline = Instant::now() + Duration::from_secs(60);

    while pending.len() < expected_count {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            handshakes.abort_all();
            let mut details = Vec::new();
            for lw in &launched {
                if !pending.contains_key(&lw.worker_id) {
                    let tail = lw
                        .stderr
                        .wait_and_read_tail(Duration::from_millis(50))
                        .await;
                    if !tail.is_empty() {
                        details.push(format!("[{}] {tail}", lw.worker_id));
                    }
                }
            }
            kill_launched_workers(&mut launched).await;
            if details.is_empty() {
                bail!(
                    "timed out waiting for worker pool startup ({}/{expected_count} ready)",
                    pending.len()
                );
            }
            bail!(
                "timed out waiting for worker pool startup ({}/{expected_count} ready):\n{}",
                pending.len(),
                details.join("\n")
            );
        }

        let poll_slice = Duration::from_millis(50).min(remaining);
        tokio::select! {
            accept_out = async {
                let l = listener.lock().await;
                l.accept().await
            }, if handshakes.len() < max_inflight => {
                match accept_out {
                    Ok((stream, _)) => {
                        let tok = spec.auth_token.clone();
                        let hs_timeout = HELLO_AUTH_TIMEOUT.min(remaining);
                        handshakes.spawn(async move {
                            authenticate_worker_hello(stream, tok, hs_timeout).await
                        });
                    }
                    Err(e) => {
                        handshakes.abort_all();
                        kill_launched_workers(&mut launched).await;
                        return Err(e.into());
                    }
                }
            }
            Some(joined) = handshakes.join_next(), if !handshakes.is_empty() => {
                if let Ok(Some(hello)) = joined
                    && expected_ids.contains(&hello.worker_id)
                    && !pending.contains_key(&hello.worker_id)
                {
                    pending.insert(hello.worker_id.clone(), hello);
                    continue;
                }
            }
            () = tokio::time::sleep(poll_slice) => {}
        }

        while let Some(joined) = handshakes.try_join_next() {
            if let Ok(Some(hello)) = joined
                && expected_ids.contains(&hello.worker_id)
                && !pending.contains_key(&hello.worker_id)
            {
                pending.insert(hello.worker_id.clone(), hello);
            }
        }
        if pending.len() >= expected_count {
            break;
        }

        // Fail fast if any worker process has already terminated before sending Hello.
        for idx in 0..launched.len() {
            if pending.contains_key(&launched[idx].worker_id) {
                continue;
            }
            if let Ok(Some(status)) = launched[idx].proc.startup_exit() {
                let failed_wid = launched[idx].worker_id.clone();
                // Drain any in-flight handshake briefly in case Hello arrived just before exit.
                if !handshakes.is_empty()
                    && let Ok(Some(Ok(Some(hello)))) =
                        tokio::time::timeout(Duration::from_millis(50), handshakes.join_next())
                            .await
                    && expected_ids.contains(&hello.worker_id)
                {
                    pending.insert(hello.worker_id.clone(), hello);
                    if pending.contains_key(&failed_wid) {
                        continue;
                    }
                }
                handshakes.abort_all();
                let stderr_tail = launched[idx]
                    .stderr
                    .wait_and_read_tail(Duration::from_millis(250))
                    .await;
                kill_launched_workers(&mut launched).await;
                if stderr_tail.is_empty() {
                    bail!("worker {failed_wid} exited during startup ({status}) before handshake");
                }
                bail!(
                    "worker {failed_wid} exited during startup ({status}) before handshake:\n{stderr_tail}"
                );
            }
        }
    }
    handshakes.abort_all();

    let mut workers = Vec::with_capacity(expected_count);
    for lw in launched {
        let hello = pending
            .remove(&lw.worker_id)
            .ok_or_else(|| anyhow!("missing handshake for worker {}", lw.worker_id))?;
        workers.push(LiveWorker {
            worker_id: lw.worker_id,
            slot_index: lw.slot_index,
            lane: lw.lane,
            pid: if hello.pid != 0 { hello.pid } else { lw.pid },
            boot_ms: hello.boot_ms,
            child: lw.proc.take_child(),
            reader: hello.reader,
            writer: hello.writer,
            sandbox: lw.sandbox,
            stderr_buf: lw.stderr.buf,
            restarts: 0,
            generation: 0,
            warm_files: HashSet::new(),
            loaded_subdir_conftests: BTreeSet::new(),
            tainted_dynamic_plugin: false,
            output_closed: false,
            ran_untraced_unit: false,
            ran_transactional_django: false,
            reflect_lines_loaded: hello.reflect_lines_loaded,
            boot_absent_assets: hello.boot_absent_assets,
            independent_conftests: hello.independent_conftests,
            unverified_audit_callback: hello.unverified_audit_callback,
        });
    }

    Ok(workers)
}

async fn accept_matching_worker(
    listener: &Arc<Mutex<TcpListener>>,
    expected_token: &str,
    expected_worker_id: &str,
    child: &mut Child,
    stderr: &StderrPipeCapture,
) -> Result<AuthenticatedWorkerHello> {
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut handshakes: JoinSet<Option<AuthenticatedWorkerHello>> = JoinSet::new();
    let max_inflight = 32usize;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            handshakes.abort_all();
            let stderr_tail = stderr.wait_and_read_tail(Duration::from_millis(50)).await;
            if stderr_tail.is_empty() {
                bail!("timeout waiting for respawned worker {expected_worker_id} handshake");
            }
            bail!(
                "timeout waiting for respawned worker {expected_worker_id} handshake:\n{stderr_tail}"
            );
        }

        let poll_slice = Duration::from_millis(50).min(remaining);
        tokio::select! {
            accept_out = async {
                let l = listener.lock().await;
                l.accept().await
            }, if handshakes.len() < max_inflight => {
                let (stream, _) = accept_out?;
                let tok = expected_token.to_owned();
                let hs_timeout = HELLO_AUTH_TIMEOUT.min(remaining);
                handshakes.spawn(async move {
                    authenticate_worker_hello(stream, tok, hs_timeout).await
                });
            }
            Some(joined) = handshakes.join_next(), if !handshakes.is_empty() => {
                if let Ok(Some(hello)) = joined
                    && hello.worker_id == expected_worker_id
                {
                    handshakes.abort_all();
                    return Ok(hello);
                }
            }
            () = tokio::time::sleep(poll_slice) => {}
        }

        if let Ok(Some(status)) = worker_startup_exit(child) {
            if !handshakes.is_empty()
                && let Ok(Some(Ok(Some(hello)))) =
                    tokio::time::timeout(Duration::from_millis(50), handshakes.join_next()).await
                && hello.worker_id == expected_worker_id
            {
                handshakes.abort_all();
                return Ok(hello);
            }
            handshakes.abort_all();
            let stderr_tail = stderr.wait_and_read_tail(Duration::from_millis(250)).await;
            if stderr_tail.is_empty() {
                bail!(
                    "respawned worker {expected_worker_id} exited during startup ({status}) before handshake"
                );
            }
            bail!(
                "respawned worker {expected_worker_id} exited during startup ({status}) before handshake:\n{stderr_tail}"
            );
        }
    }
}

/// Process-tree cleanup for Unix workers and Windows launchers without a job.
pub async fn kill_process_tree(pid: u32, child: &mut Child) {
    #[cfg(windows)]
    {
        // Never use a worker-reported PID. Only the child handle reserves
        // the launcher PID until the supervisor reaps it.
        let _ = pid;
        if let Some(pid) = child.id().filter(|&pid| pid != 0) {
            let _ = Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    #[cfg(not(windows))]
    {
        // A Python worker can report a PID distinct from the group leader.
        // Never signal a reported or already reaped PID as a group.
        #[cfg(unix)]
        if let Some(group) = child.id() {
            stop_worker_group(group);
        }
        let _ = pid;
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

/// Execute a cold one-shot test run (spawns fresh isolated pool, executes, shuts down cleanly).
pub async fn execute_cold_run(cfg: &RunConfig) -> Result<RunReport> {
    execute_cold_run_with_exclusions(cfg, None).await
}

/// Execute a cold one-shot test run with an optional per-file negative skip-list of verified CAS hits.
pub async fn execute_cold_run_with_exclusions(
    cfg: &RunConfig,
    exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
) -> Result<RunReport> {
    Box::pin(execute_cold_run_inner(
        cfg,
        exclude_nodeids_by_file,
        None,
        None,
        None,
        ColdCache::default(),
        true,
        None,
    ))
    .await
}

/// Only the cache population pass may stop implicit tracing when a
/// session-wide veto makes all result writes impossible.
#[derive(Clone, Copy, Default)]
pub(crate) struct ColdCache<'a> {
    pub(crate) item_checks: Option<&'a BTreeMap<String, String>>,
    pub(crate) seed_sources: Option<&'a dyn pyrn_core::TreeSource>,
    pub(crate) trace_for_seed_only: bool,
    pub(crate) untraced_tainted_files: Option<&'a BTreeSet<String>>,
    /// Defer coverage report generation and `--cov-fail-under` enforcement to a caller that
    /// combines this run's `.coverage` output with another lane (used by hybrid quarantine mode).
    pub(crate) skip_cov_reports: bool,
}

/// Execute a cold one-shot test run using an explicit authoritative `PyrnConfig` (e.g. from `--base`).
pub(crate) async fn execute_cold_run_with_exclusions_and_auth_config(
    cfg: &RunConfig,
    exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
    auth_pyrn_cfg: Option<&PyrnConfig>,
    auth_base_cfg_dir: Option<&Path>,
    graph: Option<&DependencyGraph>,
    cache: ColdCache<'_>,
) -> Result<RunReport> {
    Box::pin(execute_cold_run_inner(
        cfg,
        exclude_nodeids_by_file,
        auth_pyrn_cfg,
        auth_base_cfg_dir,
        graph,
        cache,
        true,
        None,
    ))
    .await
}

/// Execute a cold one-shot test run while preserving incremental live NDJSON emission
/// (`run_started`, `test_finished`, `worker_fault`) and deferring only the final `run_finished`
/// event so `execute_unified_run` can emit normalized exit codes and full outcome counts.
pub(crate) async fn execute_cold_run_with_exclusions_defer_finish(
    cfg: &RunConfig,
    exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
    auth_pyrn_cfg: Option<&PyrnConfig>,
    auth_base_cfg_dir: Option<&Path>,
    graph: Option<&DependencyGraph>,
) -> Result<(RunReport, bool)> {
    let mut streamed_live = false;
    let report = Box::pin(execute_cold_run_inner(
        cfg,
        exclude_nodeids_by_file,
        auth_pyrn_cfg,
        auth_base_cfg_dir,
        graph,
        ColdCache::default(),
        false,
        Some(&mut streamed_live),
    ))
    .await?;
    Ok((report, streamed_live))
}

/// Execute the PyRN worker lane of a hybrid run, optionally deferring coverage report generation
/// and threshold enforcement until both lanes' coverage shards are combined.
pub(crate) async fn execute_cold_run_for_hybrid_lane(
    cfg: &RunConfig,
    skip_cov_reports: bool,
) -> Result<RunReport> {
    Box::pin(execute_cold_run_inner(
        cfg,
        None,
        None,
        None,
        None,
        ColdCache {
            skip_cov_reports,
            ..ColdCache::default()
        },
        false,
        None,
    ))
    .await
}

pub(crate) async fn execute_prepared_cold_run_defer_finish(
    plan: PreparedColdRun,
    cfg: &RunConfig,
    exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
    auth_base_cfg_dir: Option<&Path>,
    graph: Option<&DependencyGraph>,
) -> Result<(RunReport, bool)> {
    let mut streamed_live = false;
    let report = Box::pin(execute_prepared_cold_run(
        plan,
        cfg,
        exclude_nodeids_by_file,
        auth_base_cfg_dir,
        graph,
        ColdCache::default(),
        false,
        Some(&mut streamed_live),
    ))
    .await?;
    Ok((report, streamed_live))
}

pub(crate) fn worker_groups_for_run(
    project_root: &Path,
    files: &[DiscoveredFile],
    pythonpath: &[String],
    args: &[String],
    scope: crate::discovery::collection_hooks::CollectionScope,
    collect_only: bool,
) -> (
    crate::worker_groups::WorkerGroups,
    Option<crate::worker_groups::WorkerGroups>,
) {
    use crate::discovery::collection_hooks::CollectionScope;
    let stepwise = crate::discovery::wants_stepwise(args);
    if stepwise || scope != CollectionScope::Independent {
        // Keep a single ordered collection. Each parallel copy sees all items
        // before selecting its share of the real fixture and marker groups.
        let label = if stepwise {
            "stepwise"
        } else {
            "collection hook"
        };
        let inventory = files
            .iter()
            .map(|f| (f.rel_path.clone(), BTreeSet::from([label.to_owned()])))
            .collect();
        let owners = (!stepwise && !collect_only && scope == CollectionScope::PerWorker)
            .then(|| crate::worker_groups::collect_worker_groups(project_root, files, pythonpath));
        return (inventory, owners);
    }
    (
        crate::worker_groups::collect_worker_groups(project_root, files, pythonpath),
        None,
    )
}

pub(crate) fn discover_run_files(
    cfg: &RunConfig,
    pyrn_cfg: &PyrnConfig,
    auth_base_cfg_dir: Option<&Path>,
    merged_env: &BTreeMap<String, String>,
    effective_python_exe: &str,
) -> Result<(
    Vec<DiscoveredFile>,
    crate::discovery::ResolvedTargets,
    crate::discovery::PackageGrouping,
)> {
    let discovery_env = DiscoveryEnv {
        addopts: crate::env_fp::env_get(merged_env, "PYTEST_ADDOPTS"),
        plugins: crate::env_fp::env_get(merged_env, "PYTEST_PLUGINS"),
        disable_plugin_autoload: crate::env_fp::env_get(
            merged_env,
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
        )
        .is_some_and(|value| !value.is_empty()),
        pythonpath: crate::env_fp::env_get(merged_env, "PYTHONPATH"),
        python_exe: Some(effective_python_exe),
        env_map: Some(merged_env),
    };
    discover_test_files_with_config_root_and_cache(
        &cfg.project_root,
        auth_base_cfg_dir,
        &cfg.targets,
        cfg.markers.as_deref(),
        pyrn_cfg,
        &DiscoveryOptions {
            config_file: cfg.config_file.as_deref(),
            extra_pytest_args: &cfg.extra_pytest_args,
            doctest_modules: false,
        },
        &DiscoveryEnvWithCache {
            env: &discovery_env,
            cache_dir: cfg.cache_dir.as_deref(),
            disable_plugin_cache: false,
            disable_shared_discovery_cache: false,
        },
    )
}

pub(crate) struct PreparedColdRun {
    t_start: Instant,
    discovery_ms: u64,
    parsed_cov_reports: Vec<crate::isolation::CoverageReportKind>,
    validated_fail_under: Option<f64>,
    resolved_cov_config: Option<PathBuf>,
    effective_cov_sysmon: bool,
    pyrn_cfg: PyrnConfig,
    merged_env: BTreeMap<String, String>,
    effective_python_exe: String,
    env_addopts: Option<String>,
    env_pythonpath: Option<String>,
    resolved_targets: crate::discovery::ResolvedTargets,
    grouping: crate::discovery::PackageGrouping,
    needs_sqlite_template: bool,
    cache: CacheLayout,
    last_failed_store: LastFailedStore,
    history: TimingHistory,
    initial_budget: crate::resources::ResourceBudget,
    priority_files: Option<BTreeSet<String>>,
    files: Vec<DiscoveredFile>,
    nodeid_filters_by_file: BTreeMap<String, Vec<String>>,
    worker_extra_args: Vec<String>,
    conftest_seed_dir: Option<PathBuf>,
    extra_conftest_seeds: Vec<PathBuf>,
    worker_groups: crate::worker_groups::WorkerGroups,
    inventory_groups: Option<crate::worker_groups::WorkerGroups>,
    learn_collection_reflection: bool,
    reflection_hints: Option<BTreeSet<String>>,
    scopes: Option<HashMap<String, crate::discovery::FileConftestScope>>,
    queue: AffinityWorkQueue,
    herm_units: usize,
    sqlite_units: usize,
    has_serial: bool,
    cold_progress: Option<ProgressTickerGuard>,
}

impl PreparedColdRun {
    pub(crate) fn is_confirmed_single_unit(&self) -> bool {
        self.queue.remaining() == 1
            && !self.grouping.needs_check(&self.files)
            && !self.queue.pending_inventory_session()
    }

    pub(crate) fn files_count(&self) -> usize {
        self.files.len()
    }

    pub(crate) fn discovery_ms(&self) -> u64 {
        self.discovery_ms
    }
}

pub(crate) enum ColdPlanOutcome {
    Empty(Box<RunReport>),
    Ready(Box<PreparedColdRun>),
}

#[allow(clippy::too_many_arguments)]
async fn execute_cold_run_inner(
    cfg: &RunConfig,
    exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
    auth_pyrn_cfg: Option<&PyrnConfig>,
    auth_base_cfg_dir: Option<&Path>,
    graph: Option<&DependencyGraph>,
    cold_cache: ColdCache<'_>,
    emit_run_finished: bool,
    streamed_live_out: Option<&mut bool>,
) -> Result<RunReport> {
    match prepare_cold_run_plan(
        cfg,
        exclude_nodeids_by_file,
        auth_pyrn_cfg,
        auth_base_cfg_dir,
        graph,
    )
    .await?
    {
        ColdPlanOutcome::Empty(report) => Ok(*report),
        ColdPlanOutcome::Ready(plan) => {
            Box::pin(execute_prepared_cold_run(
                *plan,
                cfg,
                exclude_nodeids_by_file,
                auth_base_cfg_dir,
                graph,
                cold_cache,
                emit_run_finished,
                streamed_live_out,
            ))
            .await
        }
    }
}

pub(crate) async fn prepare_cold_run_plan(
    cfg: &RunConfig,
    exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
    auth_pyrn_cfg: Option<&PyrnConfig>,
    auth_base_cfg_dir: Option<&Path>,
    graph: Option<&DependencyGraph>,
) -> Result<ColdPlanOutcome> {
    let t_start = Instant::now();
    validate_cov_filters(&cfg.cov_source, &cfg.cov_include)?;
    let parsed_cov_reports = validate_cov_report_specs(&cfg.cov_report)?;
    let validated_fail_under = validate_cov_fail_under(cfg.cov_fail_under)?;
    let resolved_cov_config = resolve_cov_config(&cfg.project_root, cfg.cov_config.as_deref())?;
    let effective_cov_sysmon = cfg.coverage_enabled();
    let cold_progress = LiveProgress::start_cold_run(cfg, t_start);

    let t_disc = Instant::now();
    let mut pyrn_cfg = match auth_pyrn_cfg {
        Some(auth) => auth.clone(),
        None => PyrnConfig::try_load_from_dir(&cfg.project_root)?,
    };
    let norm_ignores = normalize_ignore_entries(&cfg.project_root, &cfg.ignore);
    pyrn_cfg.extend_ignores(&norm_ignores, &cfg.ignore_globs);
    let merged_env = build_merged_normalized_env(&cfg.env_overrides);
    let effective_python_exe = crate::env_fp::resolve_python_exe_for_project(
        &cfg.python_exe,
        &cfg.project_root,
        &merged_env,
    )
    .map(|p| p.to_string_lossy().into_owned())
    .unwrap_or_else(|| cfg.python_exe.clone());
    let env_addopts = crate::env_fp::env_get(&merged_env, "PYTEST_ADDOPTS").map(str::to_owned);
    let env_pythonpath = crate::env_fp::env_get(&merged_env, "PYTHONPATH").map(str::to_owned);
    let (discovered_files, resolved_targets, grouping) = discover_run_files(
        cfg,
        &pyrn_cfg,
        auth_base_cfg_dir,
        &merged_env,
        &effective_python_exe,
    )?;
    let needs_sqlite_template = cfg.sqlite_template
        && (discovered_files
            .iter()
            .any(|f| f.lane == ResourceLane::SqliteDjango)
            || crate::discovery::project_needs_django_sqlite_template(
                &cfg.project_root,
                Some(&merged_env),
            ));
    // Defer `compute_migrations_hash` until worker execution so static single-unit
    // auto-bypass never computes a SQLite template it will not use.
    let cache = CacheLayout::prepare(
        cfg.cache_dir.as_deref(),
        cfg.role,
        &cfg.project_root,
        &cfg.python_exe,
        "no-django-sqlite",
    )?;
    let last_failed_store =
        LastFailedStore::load_existing(&cache.last_failed_path, &cfg.project_root);
    let history = TimingHistory::load(&cache.timings_path);
    let initial_budget = detect_worker_budget(Some(&cfg.project_root), cfg.workers, None);

    let effective_caller_explicit = if cfg.last_failed {
        if last_failed_store.is_empty() {
            if cfg.last_failed_no_failures == LastFailedNoFailures::None {
                return Ok(ColdPlanOutcome::Empty(Box::new(empty_report(
                    "cold",
                    cfg.role,
                    cfg.tier,
                    initial_budget.selected_workers,
                    "last_failed_none",
                    t_start.elapsed().as_millis() as u64,
                    t_disc.elapsed().as_millis() as u64,
                ))));
            }
            cfg.explicit_nodeids_by_file.clone()
        } else {
            Some(merge_explicit_allowlists(
                cfg.explicit_nodeids_by_file.as_ref(),
                &last_failed_store.failed_by_file,
            ))
        }
    } else {
        cfg.explicit_nodeids_by_file.clone()
    };

    let priority_files = (cfg.failed_first && !last_failed_store.is_empty())
        .then(|| last_failed_store.failed_files());

    let (mut files, nodeid_filters_by_file) = resolved_targets
        .filter_discovered_files(discovered_files, effective_caller_explicit.as_ref());
    if let Some(ref spec_override) = cfg.speculative_custom_files {
        for f in &mut files {
            f.speculative_custom_file = spec_override.contains(&f.rel_path);
        }
    }
    let discovery_ms = t_disc.elapsed().as_millis() as u64;

    if files.is_empty() {
        let mut report = empty_report(
            "cold",
            cfg.role,
            cfg.tier,
            initial_budget.selected_workers,
            &initial_budget.limiting_factor,
            t_start.elapsed().as_millis() as u64,
            discovery_ms,
        );
        if cfg.cov_append {
            let target_cov = cfg
                .cov_out
                .clone()
                .unwrap_or_else(|| cache.default_cov_out_path.clone());
            let resolved_target = if target_cov.is_absolute() {
                target_cov
            } else {
                cfg.project_root.join(target_cov)
            };
            if resolved_target.is_file() {
                report.coverage_file = Some(resolved_target.to_string_lossy().into_owned());
                apply_coverage_reports(
                    cfg,
                    &mut report,
                    resolved_cov_config.as_deref(),
                    &parsed_cov_reports,
                    validated_fail_under,
                )
                .await?;
            }
        }
        return Ok(ColdPlanOutcome::Empty(Box::new(report)));
    }

    let mut conftest_pythonpath = pyrn_cfg.source_roots.clone();
    if let Some(ref raw_pp) = env_pythonpath
        && !raw_pp.trim().is_empty()
    {
        for entry in std::env::split_paths(raw_pp).filter(|p| !p.as_os_str().is_empty()) {
            let s = entry.to_string_lossy().into_owned();
            if !conftest_pythonpath.contains(&s) {
                conftest_pythonpath.push(s);
            }
        }
    }
    let pytest_supports_isolated_conftests = detect_pytest_supports_isolated_subdir_conftests(
        &cfg.project_root,
        &effective_python_exe,
        env_pythonpath.as_deref(),
        Some(&merged_env),
    );
    let mut file_conftest_scopes = collect_file_conftest_scopes(
        &cfg.project_root,
        &files,
        pytest_supports_isolated_conftests,
        &conftest_pythonpath,
    );

    let worker_extra_args = crate::discovery::effective_worker_pytest_args_with_env(
        auth_base_cfg_dir.unwrap_or(&cfg.project_root),
        &pyrn_cfg,
        cfg.config_file.as_deref(),
        &cfg.extra_pytest_args,
        env_addopts.as_deref(),
    );
    let initial = crate::daemon::cold_initial_conftests(
        cfg,
        &pyrn_cfg,
        env_addopts.as_deref(),
        &worker_extra_args,
        &norm_ignores,
        &files,
        &mut file_conftest_scopes,
    );
    let mut seeds = initial.into_iter();
    let conftest_seed_dir = seeds
        .next()
        .or_else(|| find_conftest_seed_dir(&cfg.project_root, &files));
    let extra_conftest_seeds: Vec<PathBuf> = seeds.collect();
    let (worker_groups, inventory_groups) = worker_groups_for_run(
        &cfg.project_root,
        &files,
        &conftest_pythonpath,
        &worker_extra_args,
        grouping.collection,
        cfg.collect_only,
    );
    let learn_collection_reflection = cfg.role == SlotRole::Verify
        && cfg.tier == ConfidenceTier::StrictImpacted
        && !cfg.collect_only
        && cfg.trace
        // Unified runs normalize "symbol" to test granularity plus symbol capture.
        && (cfg.trace_granularity == "symbol"
            || (cfg.trace_granularity == "test" && cfg.trace_symbols))
        && cfg.reflect_symbol_lines.is_some();
    let reflection_hints = (learn_collection_reflection
        && !files
            .iter()
            .any(|file| file.lane == ResourceLane::SqliteDjango))
    .then(|| history.collection_reflection_hints(&files, graph));
    let non_serial_files = files
        .iter()
        .filter(|file| file.lane != ResourceLane::SerialExternal)
        .count();
    let check_lifetimes =
        initial_budget.selected_workers > 1 && non_serial_files > 1 && grouping.needs_check(&files);
    let scopes = check_lifetimes.then(|| file_conftest_scopes.clone());
    let (queue, herm_units, sqlite_units) = AffinityWorkQueue::build_with_worker_groups(
        &files,
        &history,
        initial_budget.selected_workers,
        cfg.shard_heavy,
        &nodeid_filters_by_file,
        exclude_nodeids_by_file,
        priority_files.as_ref(),
        cfg.priority_empty_candidates.as_ref(),
        file_conftest_scopes,
        &worker_groups,
        inventory_groups.as_ref(),
        crate::env_fp::env_get(&merged_env, MODULE_FIXTURE_SHARDING_ENV)
            .is_some_and(module_fixture_sharding_enabled),
        reflection_hints.as_ref(),
    );
    let has_serial = queue.has_serial_external();
    let total_units = queue.remaining();

    if total_units == 0 {
        let mut report = empty_report(
            "cold",
            cfg.role,
            cfg.tier,
            initial_budget.selected_workers,
            &initial_budget.limiting_factor,
            t_start.elapsed().as_millis() as u64,
            discovery_ms,
        );
        if cfg.cov_append {
            let target_cov = cfg
                .cov_out
                .clone()
                .unwrap_or_else(|| cache.default_cov_out_path.clone());
            let resolved_target = if target_cov.is_absolute() {
                target_cov
            } else {
                cfg.project_root.join(target_cov)
            };
            if resolved_target.is_file() {
                report.coverage_file = Some(resolved_target.to_string_lossy().into_owned());
                apply_coverage_reports(
                    cfg,
                    &mut report,
                    resolved_cov_config.as_deref(),
                    &parsed_cov_reports,
                    validated_fail_under,
                )
                .await?;
            }
        }
        return Ok(ColdPlanOutcome::Empty(Box::new(report)));
    }

    Ok(ColdPlanOutcome::Ready(Box::new(PreparedColdRun {
        t_start,
        discovery_ms,
        parsed_cov_reports,
        validated_fail_under,
        resolved_cov_config,
        effective_cov_sysmon,
        pyrn_cfg,
        merged_env,
        effective_python_exe,
        env_addopts,
        env_pythonpath,
        resolved_targets,
        grouping,
        needs_sqlite_template,
        cache,
        last_failed_store,
        history,
        initial_budget,
        priority_files,
        files,
        nodeid_filters_by_file,
        worker_extra_args,
        conftest_seed_dir,
        extra_conftest_seeds,
        worker_groups,
        inventory_groups,
        learn_collection_reflection,
        reflection_hints,
        scopes,
        queue,
        herm_units,
        sqlite_units,
        has_serial,
        cold_progress,
    })))
}

#[allow(clippy::too_many_arguments)]
async fn execute_prepared_cold_run(
    plan: PreparedColdRun,
    cfg: &RunConfig,
    exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
    auth_base_cfg_dir: Option<&Path>,
    graph: Option<&DependencyGraph>,
    cold_cache: ColdCache<'_>,
    emit_run_finished: bool,
    streamed_live_out: Option<&mut bool>,
) -> Result<RunReport> {
    let PreparedColdRun {
        t_start,
        discovery_ms,
        parsed_cov_reports,
        validated_fail_under,
        resolved_cov_config,
        effective_cov_sysmon,
        pyrn_cfg,
        merged_env,
        effective_python_exe,
        env_addopts,
        env_pythonpath,
        resolved_targets,
        grouping,
        needs_sqlite_template,
        mut cache,
        mut last_failed_store,
        mut history,
        initial_budget,
        priority_files,
        mut files,
        nodeid_filters_by_file,
        mut worker_extra_args,
        conftest_seed_dir,
        extra_conftest_seeds,
        worker_groups,
        inventory_groups,
        learn_collection_reflection,
        reflection_hints,
        scopes,
        mut queue,
        mut herm_units,
        mut sqlite_units,
        mut has_serial,
        mut cold_progress,
    } = plan;
    if needs_sqlite_template {
        let migrations_hash = compute_migrations_hash(&cfg.project_root, &cfg.python_exe);
        cache = CacheLayout::prepare(
            cfg.cache_dir.as_deref(),
            cfg.role,
            &cfg.project_root,
            &cfg.python_exe,
            &migrations_hash,
        )?;
    }

    if let Some(flag) = streamed_live_out {
        *flag = cfg.ndjson;
    }

    let auth_token = generate_auth_token();

    let config_file = cfg
        .config_file
        .clone()
        .or_else(|| extract_config_file_from_args(&cfg.extra_pytest_args, &cfg.project_root))
        .or_else(|| {
            env_addopts
                .as_deref()
                .and_then(|raw| extract_config_file_from_addopts(raw, &cfg.project_root))
        })
        .or_else(|| match auth_base_cfg_dir {
            Some(base_dir) => PyrnConfig::detect_pytest_config_in_dir(base_dir).or_else(|| {
                let stub = base_dir.join("pytest.ini");
                let _ = std::fs::write(&stub, b"[pytest]\n");
                Some(stub)
            }),
            None => PyrnConfig::detect_pytest_config_in_dir(&cfg.project_root),
        });

    let cov_shard_dir = if effective_cov_sysmon {
        let sandbox_root = prepare_short_sandbox_root()?;
        let d = sandbox_root.join(format!(
            "cov-{}-{}",
            std::process::id(),
            &generate_auth_token()[..12]
        ));
        #[cfg(unix)]
        {
            crate::isolation::create_private_dir_recursive(&d)?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(&d)?;
        }
        Some(d)
    } else {
        None
    };

    let spawn_config_is_trusted_base = config_file
        .as_deref()
        .and_then(Path::parent)
        .is_some_and(crate::is_trusted_ephemeral_config_dir);
    let spawn_spec = WorkerSpawnSpec {
        project_root: cfg.project_root.clone(),
        python_exe: effective_python_exe.clone(),
        worker_script: cache.worker_script.clone(),
        config_file,
        conftest_seed_dir,
        extra_conftest_seeds,
        markers: cfg.markers.clone(),
        sqlite_template_path: needs_sqlite_template.then_some(cache.sqlite_template_path.clone()),
        sandbox_parent: short_sandbox_root(),
        cov_shard_dir: cov_shard_dir.clone(),
        cov_sysmon: effective_cov_sysmon,
        cov_branch: cfg.cov_branch,
        cov_source: cfg.cov_source.clone(),
        cov_include: cfg.cov_include.clone(),
        cov_omit: cfg.cov_omit.clone(),
        cov_config: resolved_cov_config.clone(),
        pure_autouse_guards: pyrn_cfg.pure_autouse_guards.clone(),
        pure_collection_hooks: pyrn_cfg.pure_collection_hooks.clone(),
        pure_static_collection_files: cfg
            .pure_static_collection_files
            .as_ref()
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default(),
        tainted_markers: pyrn_cfg.tainted_markers.clone(),
        tainted_fixtures: pyrn_cfg.tainted_fixtures.clone(),
        extra_pytest_args: {
            if spawn_config_is_trusted_base && let Some(base_dir) = auth_base_cfg_dir {
                let quote_ini_items = |items: &[String]| -> String {
                    items
                        .iter()
                        .map(|s| crate::discovery::shlex_quote_ini_token(s))
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                let addopts_overrides_pythonpath =
                    crate::discovery::detect_pytest_supports_addopts_pythonpath_override(
                        &cfg.project_root,
                        Some(effective_python_exe.as_str()),
                        env_pythonpath.as_deref(),
                        Some(&merged_env),
                    );
                let effective_worker = crate::discovery::resolve_effective_discovery_for_root(
                    base_dir,
                    &pyrn_cfg,
                    cfg.config_file.as_deref(),
                    &cfg.extra_pytest_args,
                    env_addopts.as_deref(),
                    addopts_overrides_pythonpath,
                );
                worker_extra_args.push("-o".to_owned());
                worker_extra_args.push(format!(
                    "python_files={}",
                    quote_ini_items(&effective_worker.config.python_files)
                ));
                worker_extra_args.push("-o".to_owned());
                worker_extra_args.push(format!(
                    "python_classes={}",
                    quote_ini_items(&effective_worker.config.python_classes)
                ));
                worker_extra_args.push("-o".to_owned());
                worker_extra_args.push(format!(
                    "python_functions={}",
                    quote_ini_items(&effective_worker.config.python_functions)
                ));
                worker_extra_args.push("-o".to_owned());
                worker_extra_args.push(format!(
                    "pythonpath={}",
                    quote_ini_items(&effective_worker.extra_pythonpath)
                ));
                crate::rebase_pythonpath_overrides_to_project_root(
                    &mut worker_extra_args,
                    &cfg.project_root,
                );
            }
            worker_extra_args
        },
        env_addopts_forwarded: true,
        xdist_worker_id: pyrn_cfg.xdist_worker_id,
        follow_python_children: pyrn_cfg.follow_python_children,
        capture_boot_trace: cfg.trace,
        metadata_root_watch: cfg.metadata_root_watch,
        reflect_symbol_lines: cfg.reflect_symbol_lines.clone(),
        env_overrides: cfg.env_overrides.clone(),
        passthrough_stdout: cfg.passthrough_stdout,
        host: "127.0.0.1".to_owned(),
        port: 0,
        auth_token,
    };

    // Use the first real worker as the source of startup evidence. Do not
    // start a second pytest session to inspect the same application.
    let t_pool = Instant::now();
    let mut primed = None;
    if let Some(scopes) = scopes {
        if let Some(ref cp) = cold_progress {
            cp.progress().set_phase("verifying fixtures");
        }
        let lane = if sqlite_units > 0
            || files
                .iter()
                .any(|file| file.lane == ResourceLane::SqliteDjango)
        {
            ResourceLane::SqliteDjango
        } else {
            ResourceLane::Hermetic
        };
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut spec = spawn_spec.clone();
        spec.port = listener.local_addr()?.port();
        let listener = Arc::new(Mutex::new(listener));
        let mut interrupt = ColdInterruptWatcher::register(None);
        let lanes = [lane];
        let mut first = tokio::select! {
            result = spawn_worker_pool(&spec, &listener, &lanes) => result?,
            () = interrupt.recv() => bail!("test run interrupted during fixture discovery"),
        };
        if grouping.verify(&mut files, &first) {
            (queue, herm_units, sqlite_units) = AffinityWorkQueue::build_with_worker_groups(
                &files,
                &history,
                initial_budget.selected_workers,
                cfg.shard_heavy,
                &nodeid_filters_by_file,
                exclude_nodeids_by_file,
                priority_files.as_ref(),
                cfg.priority_empty_candidates.as_ref(),
                scopes,
                &worker_groups,
                inventory_groups.as_ref(),
                crate::env_fp::env_get(&merged_env, MODULE_FIXTURE_SHARDING_ENV)
                    .is_some_and(module_fixture_sharding_enabled),
                reflection_hints.as_ref(),
            );
            has_serial = queue.has_serial_external();
        }
        primed = first.pop();
    }
    queue.set_package_grouping(&files, &grouping);
    queue.collection_nodeids = resolved_targets.explicit_nodeids_by_file.clone();
    // Re-resolve budget with exact scheduled unit cap so we never spawn idle interpreters.
    let parallel_units = herm_units + sqlite_units;
    let budget = detect_worker_budget(
        Some(&cfg.project_root),
        cfg.workers,
        Some(parallel_units.max(usize::from(has_serial))),
    );
    let effective_parallel_workers = if parallel_units == 0 {
        0
    } else {
        budget.selected_workers
    };

    let (herm_w, sqlite_w) = plan_worker_split(
        &files,
        &history,
        effective_parallel_workers,
        herm_units,
        sqlite_units,
    );
    if reflection_hints.is_some() {
        queue.prefer_collection_reflection(&history, herm_w);
    }

    let mut lanes = Vec::with_capacity(herm_w + sqlite_w + usize::from(has_serial));
    for _ in 0..sqlite_w {
        lanes.push(ResourceLane::SqliteDjango);
    }
    for _ in 0..herm_w {
        lanes.push(ResourceLane::Hermetic);
    }
    if has_serial {
        lanes.push(ResourceLane::SerialExternal);
    }
    if lanes.is_empty() {
        lanes.push(ResourceLane::Hermetic);
    }
    // If verification failed to split a package group containing a SerialExternal
    // file (leaving zero parallel units), retire the incompatible primed worker
    // before spawning the final lane set.
    if let Some(worker) = primed.take() {
        if lanes.first() == Some(&worker.lane) {
            primed = Some(worker);
        } else {
            worker.graceful_shutdown().await;
        }
    }

    if cold_cache.trace_for_seed_only
        && cfg.trace
        && !cfg.collect_only
        && !cfg.failed_first
        && !cfg.last_failed
        && cfg.maxfail.is_none_or(|limit| limit == 0)
        && cfg.markers.is_none()
        && cfg.keyword.is_none()
        && cfg.explicit_nodeids_by_file.is_none()
        && resolved_targets.explicit_nodeids_by_file.is_empty()
        && resolved_targets.whole_files.is_empty()
        && resolved_targets.whole_dirs.len() <= 1
        && let Some(tree) = cold_cache.seed_sources
    {
        queue.prefer_plugin_registration(tree, herm_w, &spawn_spec.extra_pytest_args);
    }
    if let (Some(graph), Some(hints)) = (graph, reflection_hints.as_ref())
        && cfg.markers.is_none()
        && cfg.keyword.is_none()
        && !cfg.last_failed
    {
        queue.prefer_cold_starts(
            graph,
            &history,
            herm_w,
            hints,
            &spawn_spec.extra_pytest_args,
        );
        if let Some(checks) = cold_cache.item_checks {
            queue.prefer_item_checks(checks, herm_w, &spawn_spec.extra_pytest_args);
        }
    }
    if let Some(tainted_files) = cold_cache.untraced_tainted_files
        && cfg.trace
        && !cfg.collect_only
        && !cfg.failed_first
        && !cfg.last_failed
        && cfg.maxfail.is_none_or(|limit| limit == 0)
    {
        queue.prefer_cacheable_before_tainted(tainted_files);
    }

    if !cfg.collect_only && !cfg.ndjson && (cfg.live_progress || cfg.log_progress.is_some()) {
        queue.prepare_progress_estimates(&files);
    }
    spawn_stale_sandbox_sweep(short_sandbox_root());

    let pool_cfg: std::borrow::Cow<'_, RunConfig> = if cfg.explicit_init_paths.is_some() {
        std::borrow::Cow::Borrowed(cfg)
    } else {
        let mut owned = cfg.clone();
        owned.explicit_init_paths = Some(explicit_init_paths_from_resolved(&resolved_targets));
        std::borrow::Cow::Owned(owned)
    };

    let (mut report, surviving_workers, observed_reflection) =
        Box::pin(spawn_and_execute_cold_streaming(
            &spawn_spec,
            &lanes,
            primed,
            queue,
            &pool_cfg,
            files.len(),
            &budget.limiting_factor,
            discovery_ms,
            t_pool,
            t_start,
            cov_shard_dir.as_deref(),
            cold_cache,
            cold_progress.as_ref().map(|cp| Arc::clone(cp.progress())),
        ))
        .await?;

    if !surviving_workers.is_empty()
        && let Some(ref cp) = cold_progress
    {
        cp.progress().set_phase("finalizing sessions");
    }
    finalize_worker_sessions(surviving_workers, &mut report, cfg).await;

    // Merge isolated per-worker sysmon coverage shards AND generate all requested reports +
    // enforce CLI/config `fail_under` inside ONE single Python subprocess.
    if let Some(ref shard_dir) = cov_shard_dir {
        if let Some(ref cp) = cold_progress {
            cp.progress().set_phase("merging coverage");
        }
        let target_cov = cfg
            .cov_out
            .clone()
            .unwrap_or_else(|| cache.default_cov_out_path.clone());
        let (merged, cov_outcome) = merge_and_report_coverage_shards_with_env(
            &effective_python_exe,
            &cfg.project_root,
            shard_dir,
            &target_cov,
            resolved_cov_config.as_deref(),
            cfg.cov_append,
            &cfg.cov_source,
            &cfg.cov_include,
            &cfg.cov_omit,
            &parsed_cov_reports,
            validated_fail_under,
            cfg.collect_only || cold_cache.skip_cov_reports,
            &cfg.env_overrides,
        )
        .await?;
        if let Some(merged_path) = merged {
            report.coverage_file = Some(merged_path.to_string_lossy().into_owned());
            report.coverage_term_report = cov_outcome.term_report;
            report.coverage_reports = cov_outcome.generated_reports;
            if let Some(err) = cov_outcome.threshold_error {
                report.coverage_threshold_error = Some(err);
                if report.exit_code == 0 {
                    report.exit_code = 1;
                }
                if matches!(report.verdict, ExecVerdict::Pass | ExecVerdict::Flaky) {
                    report.verdict = ExecVerdict::Failed;
                }
            }
        } else if !cfg.collect_only
            && !cold_cache.skip_cov_reports
            && let Some(pct) = validated_fail_under
            && report.total_collected > 0
        {
            report.coverage_threshold_error = Some(format!(
                "Coverage failure: no coverage data produced to satisfy --cov-fail-under={pct}"
            ));
            if report.exit_code == 0 {
                report.exit_code = 1;
            }
            if matches!(report.verdict, ExecVerdict::Pass | ExecVerdict::Flaky) {
                report.verdict = ExecVerdict::Failed;
            }
        }
    }

    report.wall_ms = t_start.elapsed().as_millis() as u64;
    report.bottlenecks = crate::diagnostics::analyze_run_bottlenecks(
        &report,
        &crate::diagnostics::RunBottleneckContext {
            impact: None,
            cache_enabled: false,
            collect_only: cfg.collect_only,
            available_workers: Some(initial_budget.selected_workers),
            static_tests_total: None,
            post_trace_tainted: None,
            cache_seeded: 0,
            top_taint_reasons: &[],
            extra_pytest_args: &cfg.extra_pytest_args,
        },
    );
    if !cfg.collect_only {
        let real_results: Vec<TestRecord> = report
            .results
            .iter()
            .filter(|r| !crate::scheduler::is_synthetic_teardown_nodeid(&r.nodeid))
            .cloned()
            .collect();
        let total_failures_and_errors = report
            .failed
            .saturating_add(report.errors)
            .saturating_add(report.crashed)
            .saturating_add(report.timed_out);
        let whole_files = compute_unfiltered_whole_files(
            &files,
            &nodeid_filters_by_file,
            exclude_nodeids_by_file,
            cfg.markers.as_deref(),
            cfg.keyword.as_deref(),
            &spawn_spec.extra_pytest_args,
            cfg.maxfail,
            report.deselected,
            report.total_collected,
            &real_results,
            &report.collection_errors,
            total_failures_and_errors,
        );
        if learn_collection_reflection && report.trace_symbols_verified {
            // Leave unexecuted and partially observed files alone. These hints
            // live with the timings and are never part of a replayable trace.
            history
                .collection_reflection
                .retain(|path| !whole_files.contains(path));
            history.collection_reflection.extend(observed_reflection);
        }
        history.update_and_save_for_whole_files(&cache.timings_path, &real_results, &whole_files);
        let ran_partial_subset = !cfg.targets.is_empty()
            || cfg.markers.is_some()
            || cfg.keyword.is_some()
            || cfg.last_failed
            || cfg.maxfail.is_some_and(|n| n > 0)
            || cfg.explicit_nodeids_by_file.is_some()
            || exclude_nodeids_by_file.is_some_and(|m| !m.is_empty());
        last_failed_store.update_from_results_and_collection_errors(
            &real_results,
            &report.collection_errors,
            ran_partial_subset,
        );
        if ran_partial_subset && !report.zero_test_files.is_empty() {
            last_failed_store
                .clear_clean_empty_files(&report.zero_test_files, &report.collection_errors);
        }
        last_failed_store.save(&cache.last_failed_path);
    }

    if cfg.ndjson && emit_run_finished {
        crate::diagnostics::emit_ndjson_run_finished(&report);
    }

    if let Some(ref mut cp) = cold_progress {
        cp.finish();
    }

    Ok(report)
}

/// Finish worker sessions before returning a verified report, including warm completion hooks.
pub(crate) async fn finalize_worker_sessions(
    surviving_workers: Vec<LiveWorker>,
    report: &mut RunReport,
    cfg: &RunConfig,
) {
    // Shut down all ephemeral workers in parallel, collecting any session teardown failures while
    // handing off ephemeral sandbox directory removal to background threads once each child exits.
    let mut shut_handles = Vec::with_capacity(surviving_workers.len());
    for w in surviving_workers {
        let wid = if w.generation == 0 {
            w.worker_id.clone()
        } else {
            format!("{}-g{}", w.worker_id, w.generation)
        };
        let raw_wid = w.worker_id.clone();
        let lane = w.lane;
        shut_handles.push((
            wid,
            raw_wid,
            lane,
            tokio::spawn(async move { w.graceful_shutdown_with_audit().await }),
        ));
    }
    let mut teardown_errors = Vec::new();
    let mut warnings = WarningSummary::take(report);
    for (wid, raw_wid, lane, h) in shut_handles {
        let (errs, audit_opaque, shutdown_warnings) = h.await.unwrap_or_else(|err| {
            (
                vec![format!("session shutdown task failed: {err}")],
                true,
                WarningSummary::default(),
            )
        });
        warnings.merge(shutdown_warnings);
        report.unverified_audit_callback |= cfg.trace && audit_opaque;
        for (idx, msg) in errs.into_iter().enumerate() {
            teardown_errors.push((wid.clone(), raw_wid.clone(), lane, idx, msg));
        }
    }
    report.warnings = warnings.records;
    report.warnings_dropped = warnings.dropped;
    report.warnings_suppressed = warnings.suppressed;
    if !teardown_errors.is_empty() {
        teardown_errors.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.3.cmp(&b.3)));
        for (wid, raw_wid, lane, idx, msg) in teardown_errors {
            let nodeid = if idx == 0 {
                format!("{SESSION_TEARDOWN_NODEID_PREFIX}{wid}>")
            } else {
                format!("{SESSION_TEARDOWN_NODEID_PREFIX}{wid}#{idx}>")
            };
            report.errors += 1;
            if cfg.ndjson {
                emit_stream(&StreamEvent::TestFinished {
                    nodeid: nodeid.clone(),
                    outcome: TestOutcome::Error,
                    duration_ms: 0.0,
                    worker_id: raw_wid.clone(),
                    fast_path: false,
                });
            }
            report.results.push(TestRecord {
                nodeid,
                outcome: TestOutcome::Error,
                setup_ms: 0.0,
                call_ms: 0.0,
                teardown_ms: 0.0,
                total_ms: 0.0,
                worker_id: raw_wid,
                lane,
                fast_path: false,
                attempts: 1,
                longrepr: Some(msg),
            });
        }
        report.verdict = compute_verdict(
            report.failed,
            report.errors,
            report.timed_out,
            report.crashed,
            report.flaky,
            !report.collection_errors.is_empty(),
        );
        report.exit_code = report.verdict.exit_code();
    }
}

#[derive(Default)]
struct SessionFinalization {
    requested: AtomicBool,
    needs_results: AtomicBool,
}

impl SessionFinalization {
    fn record(&self, needs_results: bool) {
        self.requested.store(true, Ordering::Release);
        if needs_results {
            self.needs_results.store(true, Ordering::Release);
        }
    }
}

struct PoolExecState {
    testrun_uid: String,
    shared_queue: Arc<Mutex<AffinityWorkQueue>>,
    trace_for_seed_only: bool,
    poll_seed_veto: bool,
    untraced_tainted_files: Option<Arc<BTreeSet<String>>>,
    item_checks: Option<Arc<Mutex<PendingItemChecks>>>,
    shared_results: Arc<Mutex<Vec<TestRecord>>>,
    shared_collected: Arc<Mutex<Vec<String>>>,
    shared_traces: Arc<Mutex<Vec<DynamicTestTrace>>>,
    shared_collect_errors: Arc<Mutex<Vec<String>>>,
    shared_collect_skips: Arc<Mutex<BTreeMap<String, String>>>,
    shared_warnings: Arc<Mutex<WarningSummary>>,
    shared_empty_files: Arc<Mutex<Vec<EmptyCollectedFile>>>,
    shared_zero_test_files: Arc<Mutex<BTreeSet<String>>>,
    shared_dynamic_plugin: Arc<AtomicBool>,
    shared_audit_callback: Arc<AtomicBool>,
    shared_session_finalization: Arc<SessionFinalization>,
    shared_trace_backend: Arc<TraceBackendTracker>,
    shared_deselected: Arc<AtomicUsize>,
    shared_failures: Arc<AtomicUsize>,
    next_recovery_id: Arc<AtomicUsize>,
    abort_flag: Arc<AtomicBool>,
    maxfail_notify: Arc<Notify>,
    booting_general: Arc<AtomicUsize>,
    boot_notify: Arc<Notify>,
    effective_maxfail: Option<usize>,
    collect_only: bool,
    progress: Arc<LiveProgress>,
    owns_progress: bool,
    progress_ticker: Option<tokio::task::JoinHandle<()>>,
    cov_filters: CoverageFilterOptions,
    run_cov_shard_dir: Option<PathBuf>,
    ndjson_emitted: Arc<Mutex<HashSet<String>>>,
    stdout_sink: Option<SharedStdoutSink>,
}

/// Releases one still-booting general-lane slot as soon as the worker pops its first unit or exits.
struct BootSlotGuard {
    active: bool,
    booting_general: Arc<AtomicUsize>,
    boot_notify: Arc<Notify>,
}

impl BootSlotGuard {
    fn release(&mut self) {
        if self.active {
            self.active = false;
            self.booting_general.fetch_sub(1, Ordering::AcqRel);
            self.boot_notify.notify_waiters();
        }
    }
}

impl Drop for BootSlotGuard {
    fn drop(&mut self) {
        self.release();
    }
}

impl PoolExecState {
    #[allow(clippy::too_many_arguments)]
    fn new(
        mut queue: AffinityWorkQueue,
        spawn_spec: &WorkerSpawnSpec,
        cfg: &RunConfig,
        workers_requested: usize,
        t_start: Instant,
        run_cov_shard_dir: Option<&Path>,
        daemon_stream: Option<DaemonStreamSender>,
        stdout_sink: Option<SharedStdoutSink>,
        cold_progress: Option<Arc<LiveProgress>>,
    ) -> Self {
        let total_units = queue.remaining();
        let effective_maxfail = cfg.maxfail.filter(|&n| n > 0);
        let collect_only = cfg.collect_only;
        let (progress, owns_progress) = match (daemon_stream, cold_progress) {
            (Some(sender), _) => {
                let mut progress = LiveProgress::for_daemon_server(
                    workers_requested,
                    total_units,
                    collect_only,
                    t_start,
                    sender,
                );
                if progress.tracks_collection() && !collect_only {
                    let mut estimates = queue.take_progress_estimates();
                    if estimates.is_empty() && total_units > 0 {
                        // Direct execute_on_pool callers can supply a queue without discovery data.
                        queue.prepare_progress_estimates(&[]);
                        estimates = queue.take_progress_estimates();
                    }
                    progress.set_estimates(estimates);
                }
                (Arc::new(progress), true)
            }
            (None, Some(progress)) => {
                let estimates = if progress.tracks_collection() && !collect_only {
                    let mut estimates = queue.take_progress_estimates();
                    if estimates.is_empty() && total_units > 0 {
                        queue.prepare_progress_estimates(&[]);
                        estimates = queue.take_progress_estimates();
                    }
                    estimates
                } else {
                    HashMap::new()
                };
                progress.prepare_run_plan(workers_requested, total_units, estimates);
                (progress, false)
            }
            (None, None) => {
                let mut progress =
                    LiveProgress::for_run(cfg, workers_requested, total_units, t_start);
                if progress.tracks_collection() && !collect_only {
                    let mut estimates = queue.take_progress_estimates();
                    if estimates.is_empty() && total_units > 0 {
                        // Direct execute_on_pool callers can supply a queue without discovery data.
                        queue.prepare_progress_estimates(&[]);
                        estimates = queue.take_progress_estimates();
                    }
                    progress.set_estimates(estimates);
                }
                (Arc::new(progress), true)
            }
        };
        let progress_ticker = if owns_progress && progress.is_enabled() {
            let interval = progress.tick_interval();
            let progress = Arc::downgrade(&progress);
            Some(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    let Some(progress) = progress.upgrade() else {
                        break;
                    };
                    progress.tick_render();
                }
            }))
        } else {
            None
        };
        let resolved_unit_cov_cfg =
            resolve_cov_config(&cfg.project_root, cfg.cov_config.as_deref())
                .ok()
                .flatten()
                .or_else(|| spawn_spec.cov_config.clone())
                .map(|p| p.to_string_lossy().into_owned());
        let cov_filters = CoverageFilterOptions {
            cov_source: cfg.cov_source.clone(),
            cov_include: cfg.cov_include.clone(),
            cov_omit: cfg.cov_omit.clone(),
            cov_config: resolved_unit_cov_cfg,
            cov_branch: cfg.cov_branch,
            cov_append: cfg.cov_append,
        };
        Self {
            testrun_uid: generate_auth_token(),
            shared_queue: Arc::new(Mutex::new(queue)),
            item_checks: None,
            trace_for_seed_only: false,
            poll_seed_veto: false,
            untraced_tainted_files: None,
            shared_results: Arc::new(Mutex::new(Vec::new())),
            shared_collected: Arc::new(Mutex::new(Vec::new())),
            shared_traces: Arc::new(Mutex::new(Vec::new())),
            shared_collect_errors: Arc::new(Mutex::new(Vec::new())),
            shared_collect_skips: Arc::default(),
            shared_warnings: Arc::new(Mutex::new(WarningSummary::default())),
            shared_empty_files: Arc::new(Mutex::new(Vec::new())),
            shared_zero_test_files: Arc::new(Mutex::new(BTreeSet::new())),
            shared_dynamic_plugin: Arc::new(AtomicBool::new(false)),
            shared_audit_callback: Arc::new(AtomicBool::new(false)),
            shared_session_finalization: Arc::default(),
            shared_trace_backend: Arc::new(TraceBackendTracker::new()),
            shared_deselected: Arc::new(AtomicUsize::new(0)),
            shared_failures: Arc::new(AtomicUsize::new(0)),
            next_recovery_id: Arc::new(AtomicUsize::new(1)),
            abort_flag: Arc::new(AtomicBool::new(false)),
            maxfail_notify: Arc::new(Notify::new()),
            booting_general: Arc::new(AtomicUsize::new(0)),
            boot_notify: Arc::new(Notify::new()),
            effective_maxfail,
            collect_only,
            progress,
            owns_progress,
            progress_ticker,
            cov_filters,
            run_cov_shard_dir: run_cov_shard_dir.map(Path::to_path_buf),
            ndjson_emitted: Arc::new(Mutex::new(HashSet::new())),
            stdout_sink,
        }
    }

    fn set_booting_general(&self, count: usize) {
        self.booting_general.store(count, Ordering::Release);
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_worker_task(
        &self,
        worker: LiveWorker,
        spawn_spec: &WorkerSpawnSpec,
        listener: &Arc<Mutex<TcpListener>>,
        cfg: &RunConfig,
        changed_paths: &[String],
        run_cov_shard_dir: Option<&Path>,
        is_initial_boot: bool,
    ) -> tokio::task::JoinHandle<(Option<LiveWorker>, WorkerStats)> {
        let q = Arc::clone(&self.shared_queue);
        let item_checks = self.item_checks.clone();
        let res_store = Arc::clone(&self.shared_results);
        let collected_store = Arc::clone(&self.shared_collected);
        let trace_store = Arc::clone(&self.shared_traces);
        let col_errs = Arc::clone(&self.shared_collect_errors);
        let col_skips = Arc::clone(&self.shared_collect_skips);
        let warning_store = Arc::clone(&self.shared_warnings);
        let empty_files_store = Arc::clone(&self.shared_empty_files);
        let zero_test_files_store = Arc::clone(&self.shared_zero_test_files);
        let dyn_plugin_flag = Arc::clone(&self.shared_dynamic_plugin);
        let audit_callback_flag = Arc::clone(&self.shared_audit_callback);
        let session_finalization_flag = Arc::clone(&self.shared_session_finalization);
        let trace_backend_tracker = Arc::clone(&self.shared_trace_backend);
        let desel = Arc::clone(&self.shared_deselected);
        let fail_cnt = Arc::clone(&self.shared_failures);
        let rec_seq = Arc::clone(&self.next_recovery_id);
        let abort_flag = Arc::clone(&self.abort_flag);
        let maxfail_notify = Arc::clone(&self.maxfail_notify);
        let booting_general = Arc::clone(&self.booting_general);
        let boot_notify = Arc::clone(&self.boot_notify);
        let prog = Arc::clone(&self.progress);
        let spec = spawn_spec.clone();
        let lst = Arc::clone(listener);
        let markers = cfg.markers.clone();
        let keyword = cfg.keyword.clone();
        let timeout_secs = cfg.test_timeout_secs.max(1);
        let reruns = cfg.reruns;
        let fast_path = cfg.fast_path;
        let ndjson = cfg.ndjson;
        let trace = cfg.trace;
        let trace_for_seed_only = self.trace_for_seed_only;
        let poll_seed_veto = self.poll_seed_veto;
        let untraced_tainted_files = self.untraced_tainted_files.clone();
        let trace_granularity = cfg.trace_granularity.clone();
        let trace_symbols = cfg.trace_symbols;
        let reflect_symbol_lines = cfg.reflect_symbol_lines.clone().map(Arc::new);
        let changed = changed_paths.to_vec();
        let run_cov_dir = run_cov_shard_dir.map(Path::to_path_buf);
        let cov_filters = self.cov_filters.clone();
        let ndjson_emitted = Arc::clone(&self.ndjson_emitted);
        let effective_maxfail = self.effective_maxfail;
        let collect_only = self.collect_only;
        let explicit_init_paths: Option<Arc<Vec<String>>> = cfg
            .explicit_init_paths
            .as_ref()
            .map(|s| Arc::new(s.iter().cloned().collect()));

        let testrun_uid = self.testrun_uid.clone();
        let stdout_sink = self.stdout_sink.clone();
        let stream_observer = current_stream_observer();
        tokio::spawn(async move {
            let fut = run_worker_loop(
                testrun_uid,
                worker,
                q,
                res_store,
                collected_store,
                trace_store,
                col_errs,
                col_skips,
                warning_store,
                empty_files_store,
                zero_test_files_store,
                dyn_plugin_flag,
                audit_callback_flag,
                session_finalization_flag,
                trace_backend_tracker,
                desel,
                fail_cnt,
                abort_flag,
                maxfail_notify,
                booting_general,
                boot_notify,
                is_initial_boot,
                effective_maxfail,
                reruns,
                collect_only,
                rec_seq,
                spec,
                lst,
                markers,
                keyword,
                timeout_secs,
                fast_path,
                ndjson,
                trace,
                trace_for_seed_only,
                poll_seed_veto,
                untraced_tainted_files,
                trace_granularity,
                trace_symbols,
                reflect_symbol_lines,
                run_cov_dir,
                cov_filters,
                ndjson_emitted,
                changed,
                prog,
                explicit_init_paths,
                item_checks,
                stdout_sink,
            );
            if let Some(observer) = stream_observer {
                ACTIVE_STREAM_OBSERVER.scope(observer, fut).await
            } else {
                fut.await
            }
        })
    }

    async fn abort_and_cleanup(
        self,
        handles: Vec<tokio::task::JoinHandle<(Option<LiveWorker>, WorkerStats)>>,
    ) {
        self.abort_flag.store(true, Ordering::Release);
        self.booting_general.store(0, Ordering::Release);
        self.maxfail_notify.notify_waiters();
        self.boot_notify.notify_waiters();
        if let Some(ticker) = self.progress_ticker {
            ticker.abort();
        }
        self.progress.finish();
        for mut h in handles {
            match tokio::time::timeout(Duration::from_secs(2), &mut h).await {
                Ok(Ok((Some(mut w), _))) => {
                    w.hard_kill().await;
                }
                Ok(_) => {}
                Err(_) => {
                    h.abort();
                }
            }
        }
    }
}

/// Watches OS interruption signals (`SIGINT`/`SIGTERM` on Unix, `Ctrl-C` on Windows) so cold runs
/// that isolate worker processes in dedicated process groups (`process_group(0)`) still terminate
/// and reap every worker process group cleanly when interrupted.
pub(crate) struct ColdInterruptWatcher {
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
    cancel_notify: Option<Arc<Notify>>,
}

impl ColdInterruptWatcher {
    pub(crate) fn register(cancel_notify: Option<Arc<Notify>>) -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Self {
                sigint: signal(SignalKind::interrupt()).ok(),
                sigterm: signal(SignalKind::terminate()).ok(),
                cancel_notify,
            }
        }
        #[cfg(not(unix))]
        {
            Self { cancel_notify }
        }
    }

    pub(crate) async fn recv(&mut self) {
        let notify = self.cancel_notify.clone();
        let wait_notify = async move {
            match notify {
                Some(n) => n.notified().await,
                None => std::future::pending::<()>().await,
            }
        };
        #[cfg(unix)]
        {
            let wait_os = async {
                match (&mut self.sigint, &mut self.sigterm) {
                    (Some(i), Some(t)) => {
                        tokio::select! {
                            res = i.recv() => {
                                if res.is_none() {
                                    std::future::pending::<()>().await;
                                }
                            }
                            res = t.recv() => {
                                if res.is_none() {
                                    std::future::pending::<()>().await;
                                }
                            }
                        }
                    }
                    (Some(i), None) => {
                        if i.recv().await.is_none() {
                            std::future::pending::<()>().await;
                        }
                    }
                    (None, Some(t)) => {
                        if t.recv().await.is_none() {
                            std::future::pending::<()>().await;
                        }
                    }
                    (None, None) => {
                        if tokio::signal::ctrl_c().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                }
            };
            tokio::select! {
                () = wait_os => {}
                () = wait_notify => {}
            }
        }
        #[cfg(not(unix))]
        {
            let wait_os = async {
                if tokio::signal::ctrl_c().await.is_err() {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                () = wait_os => {}
                () = wait_notify => {}
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
impl PoolExecState {
    #[allow(clippy::too_many_arguments)]
    async fn finalize(
        self,
        handles: Vec<tokio::task::JoinHandle<(Option<LiveWorker>, WorkerStats)>>,
        spawn_spec: &WorkerSpawnSpec,
        listener: &Arc<Mutex<TcpListener>>,
        cfg: &RunConfig,
        mode: &str,
        workers_requested: usize,
        worker_limit_reason: &str,
        discovery_ms: u64,
        pool_ready_ms: u64,
        t_start: Instant,
    ) -> Result<(RunReport, Vec<LiveWorker>)> {
        self.finalize_with_cancel(
            handles,
            spawn_spec,
            listener,
            cfg,
            mode,
            workers_requested,
            worker_limit_reason,
            discovery_ms,
            pool_ready_ms,
            t_start,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_with_cancel(
        self,
        handles: Vec<tokio::task::JoinHandle<(Option<LiveWorker>, WorkerStats)>>,
        spawn_spec: &WorkerSpawnSpec,
        listener: &Arc<Mutex<TcpListener>>,
        cfg: &RunConfig,
        mode: &str,
        workers_requested: usize,
        worker_limit_reason: &str,
        discovery_ms: u64,
        pool_ready_ms: u64,
        t_start: Instant,
        mut interrupt: Option<&mut ColdInterruptWatcher>,
    ) -> Result<(RunReport, Vec<LiveWorker>)> {
        let mut surviving_workers = Vec::new();
        let mut worker_stats = Vec::new();

        let mut iter = handles.into_iter();
        while let Some(mut h) = iter.next() {
            let join_res = if let Some(ref mut watcher) = interrupt {
                tokio::select! {
                    res = &mut h => Some(res),
                    () = watcher.recv() => None,
                }
            } else {
                Some((&mut h).await)
            };
            match join_res {
                Some(res) => {
                    let (maybe_worker, stats) = res.context("worker supervisor task panicked")?;
                    if let Some(w) = maybe_worker {
                        surviving_workers.push(w);
                    }
                    worker_stats.push(stats);
                }
                None => {
                    for mut w in surviving_workers {
                        w.hard_kill().await;
                    }
                    let mut remaining = Vec::with_capacity(1 + iter.len());
                    remaining.push(h);
                    remaining.extend(iter);
                    self.abort_and_cleanup(remaining).await;
                    bail!("test run interrupted by signal");
                }
            }
        }

        let mut all_results = {
            let mut g = self.shared_results.lock().await;
            std::mem::take(&mut *g)
        };
        let mut all_traces = {
            let mut g = self.shared_traces.lock().await;
            std::mem::take(&mut *g)
        };

        // Automatic flake detection pass (`--reruns N`) with full crash/timeout respawn safety!
        // Records with `attempts > 1` were already rerun-verified inline during fail-fast execution.
        if cfg.reruns > 0 && !surviving_workers.is_empty() {
            let failing_indices: Vec<usize> = all_results
                .iter()
                .enumerate()
                .filter(|(_, r)| {
                    r.outcome.is_failure() && r.outcome != TestOutcome::TimedOut && r.attempts <= 1
                })
                .map(|(i, _)| i)
                .collect();

            if !failing_indices.is_empty() {
                let inventory = self
                    .shared_queue
                    .lock()
                    .await
                    .collection_inventory()
                    .cloned();
                let mut rerun_map: BTreeMap<String, Vec<usize>> = BTreeMap::new();
                for idx in failing_indices {
                    let file = flake_retry_key(inventory.as_ref(), &all_results[idx].nodeid);
                    rerun_map.entry(file).or_default().push(idx);
                }

                let mut worker_pool = surviving_workers;
                for attempt in 1..=cfg.reruns {
                    let mut still_failing = false;
                    for (file, indices) in &rerun_map {
                        let mut remaining_nodeids: Vec<String> = indices
                            .iter()
                            .filter(|&&i| {
                                all_results[i].outcome.is_failure()
                                    && all_results[i].outcome != TestOutcome::TimedOut
                            })
                            .map(|&i| all_results[i].nodeid.clone())
                            .collect();
                        if remaining_nodeids.is_empty() {
                            continue;
                        }
                        still_failing = true;
                        let mut sub_seq = 0usize;
                        let paths = inventory
                            .as_ref()
                            .map_or(std::slice::from_ref(file), |u| u.paths.as_slice());
                        let (
                            conftest_scopes_snap,
                            adopted,
                            rerun_is_transactional,
                            rerun_is_mixed,
                            rerun_needs_clean_django,
                        ) = {
                            let q = self.shared_queue.lock().await;
                            (
                                q.file_conftest_scopes().clone(),
                                q.non_isolated_conftests_for_paths(paths),
                                q.paths_have_transactional_django_db(paths),
                                q.paths_likely_mixed_django_db(paths),
                                q.paths_use_django_db(paths),
                            )
                        };
                        let mut force_clean_django_rerun =
                            (!rerun_is_transactional || rerun_is_mixed) && rerun_needs_clean_django;
                        while !remaining_nodeids.is_empty() {
                            let chosen_idx = worker_pool.iter().rposition(|cand| {
                                worker_compatible_with_paths(
                                    &cand.loaded_subdir_conftests,
                                    cand.needs_recycle()
                                        || (cfg.trace && cand.ran_untraced_unit)
                                        || (force_clean_django_rerun
                                            && cand.ran_transactional_django),
                                    paths,
                                    &conftest_scopes_snap,
                                )
                            });
                            let mut w = if let Some(idx) = chosen_idx {
                                worker_pool.swap_remove(idx)
                            } else if let Some(old_w) = worker_pool.pop() {
                                let slot = old_w.slot_index;
                                let lane = old_w.lane;
                                let raw_wid = old_w.worker_id.clone();
                                let wid_tag = if old_w.generation == 0 {
                                    raw_wid.clone()
                                } else {
                                    format!("{raw_wid}-g{}", old_w.generation)
                                };
                                let prev_restarts = old_w.restarts;
                                let next_gen = old_w.generation.saturating_add(1);
                                let (shut_errs, audit_opaque, warnings) =
                                    old_w.graceful_shutdown_with_audit().await;
                                self.shared_warnings.lock().await.merge(warnings);
                                if cfg.trace && audit_opaque {
                                    self.shared_audit_callback.store(true, Ordering::Release);
                                }
                                for (idx, msg) in shut_errs.into_iter().enumerate() {
                                    let nodeid = if idx == 0 {
                                        format!("{SESSION_TEARDOWN_NODEID_PREFIX}{wid_tag}>")
                                    } else {
                                        format!("{SESSION_TEARDOWN_NODEID_PREFIX}{wid_tag}#{idx}>")
                                    };
                                    self.progress.emit_teardown_error(&nodeid, &raw_wid);
                                    if cfg.ndjson {
                                        self.ndjson_emitted.lock().await.insert(nodeid.clone());
                                        emit_stream(&StreamEvent::TestFinished {
                                            nodeid: nodeid.clone(),
                                            outcome: TestOutcome::Error,
                                            duration_ms: 0.0,
                                            worker_id: raw_wid.clone(),
                                            fast_path: false,
                                        });
                                    }
                                    all_results.push(TestRecord {
                                        nodeid,
                                        outcome: TestOutcome::Error,
                                        setup_ms: 0.0,
                                        call_ms: 0.0,
                                        teardown_ms: 0.0,
                                        total_ms: 0.0,
                                        worker_id: raw_wid.clone(),
                                        lane,
                                        fast_path: false,
                                        attempts: 1,
                                        longrepr: Some(msg),
                                    });
                                }
                                let (rspec, rlst) = match TcpListener::bind("127.0.0.1:0").await {
                                    Ok(l) => match l.local_addr() {
                                        Ok(addr) => {
                                            let mut s = spawn_spec.clone();
                                            s.port = addr.port();
                                            (s, Arc::new(Mutex::new(l)))
                                        }
                                        Err(_) => (spawn_spec.clone(), Arc::clone(listener)),
                                    },
                                    Err(_) => (spawn_spec.clone(), Arc::clone(listener)),
                                };
                                let Ok(fresh_w) = spawn_worker_with_generation_and_sink(
                                    &rspec,
                                    &rlst,
                                    slot,
                                    lane,
                                    prev_restarts,
                                    next_gen,
                                    self.stdout_sink.clone(),
                                )
                                .await
                                else {
                                    break;
                                };
                                fresh_w
                            } else {
                                break;
                            };
                            w.loaded_subdir_conftests.extend(adopted.iter().cloned());
                            sub_seq += 1;
                            let unit = WorkUnit {
                                unit_id: format!("flake-r{attempt}-s{sub_seq}"),
                                lane: w.lane,
                                paths: paths.to_vec(),
                                shard_index: 0,
                                shard_total: 1,
                                explicit_nodeids: Some(remaining_nodeids.clone()),
                                exclude_nodeids: None,
                                estimated_ms: 100.0,
                                retry_attempt: attempt,
                                priority: true,
                                has_transactional_django_db: rerun_is_transactional,
                                likely_mixed_django_db: rerun_is_mixed,
                                speculative_custom_paths: inventory
                                    .as_ref()
                                    .map(|u| u.speculative_custom_paths.clone())
                                    .unwrap_or_default(),
                            };
                            let unit_cov_file =
                                resolve_worker_unit_cov_file(&w, self.run_cov_shard_dir.as_deref());
                            let rerun_init_paths: Option<Vec<String>> = cfg
                                .explicit_init_paths
                                .as_ref()
                                .map(|s| s.iter().cloned().collect());
                            let collection = self.shared_queue.lock().await.unit_collection(&unit);
                            let rerun = if let Some(ref mut watcher) = interrupt {
                                tokio::select! {
                                    res = run_single_unit_for_flake(
                                        &self.testrun_uid,
                                        &mut w,
                                        &unit,
                                        &collection,
                                        cfg.markers.as_deref(),
                                        cfg.keyword.as_deref(),
                                        cfg.test_timeout_secs.max(1),
                                        cfg.fast_path,
                                        cfg.trace,
                                        &cfg.trace_granularity,
                                        cfg.trace_symbols,
                                        cfg.reflect_symbol_lines.as_ref(),
                                        unit_cov_file,
                                        &self.cov_filters,
                                        rerun_init_paths.as_deref(),
                                    ) => res,
                                    () = watcher.recv() => {
                                        w.hard_kill().await;
                                        for mut pw in worker_pool {
                                            pw.hard_kill().await;
                                        }
                                        if let Some(ticker) = self.progress_ticker {
                                            ticker.abort();
                                        }
                                        self.progress.finish();
                                        bail!("test run interrupted by signal");
                                    }
                                }
                            } else {
                                run_single_unit_for_flake(
                                    &self.testrun_uid,
                                    &mut w,
                                    &unit,
                                    &collection,
                                    cfg.markers.as_deref(),
                                    cfg.keyword.as_deref(),
                                    cfg.test_timeout_secs.max(1),
                                    cfg.fast_path,
                                    cfg.trace,
                                    &cfg.trace_granularity,
                                    cfg.trace_symbols,
                                    cfg.reflect_symbol_lines.as_ref(),
                                    unit_cov_file,
                                    &self.cov_filters,
                                    rerun_init_paths.as_deref(),
                                )
                                .await
                            };
                            if rerun.flushed_django_db {
                                w.ran_transactional_django = true;
                            }
                            if rerun.needs_clean_django_worker {
                                w.ran_transactional_django = true;
                                worker_pool.push(w);
                                if force_clean_django_rerun {
                                    break;
                                }
                                force_clean_django_rerun = true;
                                continue;
                            }
                            if w.unverified_audit_callback == Some(true)
                                || (cfg.trace && w.unverified_audit_callback.is_none())
                            {
                                self.shared_audit_callback.store(true, Ordering::Release);
                            }
                            self.shared_warnings.lock().await.merge(rerun.warnings);
                            if rerun.dynamic_plugin_registered {
                                self.shared_dynamic_plugin.store(true, Ordering::Release);
                                w.tainted_dynamic_plugin = true;
                            }
                            if let Some(needs_results) = rerun.session_finalization {
                                self.shared_session_finalization.record(needs_results);
                            }
                            if !rerun.worker_errors.is_empty() {
                                self.shared_collect_errors
                                    .lock()
                                    .await
                                    .extend(rerun.worker_errors);
                            }

                            let mut handled: HashSet<String> = HashSet::new();
                            for (nid, out) in rerun.outcomes {
                                handled.insert(nid.clone());
                                if let Some(rec) = all_results.iter_mut().find(|r| r.nodeid == nid)
                                {
                                    rec.attempts += 1;
                                    if is_rerun_recovery(out) {
                                        rec.outcome = TestOutcome::Flaky;
                                    }
                                }
                            }
                            if cfg.trace && !rerun.traces.is_empty() {
                                self.shared_trace_backend
                                    .record(rerun.trace_backend.as_deref());
                            }
                            all_traces.extend(rerun.traces);

                            if rerun.worker_faulted {
                                if cfg.trace {
                                    self.shared_audit_callback.store(true, Ordering::Release);
                                }
                                self.progress.emit_worker_fault(
                                    &w.worker_id,
                                    rerun.fault_kind.unwrap_or("crashed"),
                                    rerun.blamed_nodeid.clone(),
                                    0,
                                );
                                if cfg.ndjson {
                                    emit_stream(&StreamEvent::WorkerFault {
                                        worker_id: w.worker_id.clone(),
                                        kind: rerun.fault_kind.unwrap_or("crashed").to_owned(),
                                        nodeid: rerun.blamed_nodeid.clone(),
                                        requeued: 0,
                                    });
                                }
                                if let Some(ref blamed) = rerun.blamed_nodeid {
                                    handled.insert(blamed.clone());
                                    if let Some(rec) =
                                        all_results.iter_mut().find(|r| r.nodeid == *blamed)
                                    {
                                        rec.attempts += 1;
                                        if rerun.fault_kind == Some("timed_out") {
                                            rec.outcome = TestOutcome::TimedOut;
                                        } else {
                                            rec.outcome = TestOutcome::Crashed;
                                        }
                                    }
                                } else if let Some(first) = remaining_nodeids.first() {
                                    handled.insert(first.clone());
                                }
                                let slot = w.slot_index;
                                let lane = w.lane;
                                let prev_restarts = w.restarts;
                                let next_gen = w.generation.saturating_add(1);
                                let wid = w.worker_id.clone();
                                w.hard_kill().await;
                                if prev_restarts < MAX_RESTARTS_PER_SLOT
                                    && let Ok(new_w) = spawn_worker_with_generation_and_sink(
                                        spawn_spec,
                                        listener,
                                        slot,
                                        lane,
                                        prev_restarts + 1,
                                        next_gen,
                                        self.stdout_sink.clone(),
                                    )
                                    .await
                                {
                                    if let Some(st) =
                                        worker_stats.iter_mut().find(|s| s.worker_id == wid)
                                    {
                                        st.restarts += 1;
                                    }
                                    worker_pool.push(new_w);
                                }
                                remaining_nodeids.retain(|nid| !handled.contains(nid));
                            } else {
                                worker_pool.push(w);
                                break;
                            }
                        }
                    }
                    if !still_failing {
                        break;
                    }
                }
                // Only the global pass's deferred cases need publishing. Inline retries
                // and TTY progress have already counted their outcomes. If a worker
                // never returned a verdict, leave that record for the final report.
                if (cfg.log_progress.is_some() && self.progress.is_enabled())
                    || self.progress.is_daemon_streaming()
                {
                    for &index in rerun_map.values().flatten() {
                        let record = &all_results[index];
                        if record.attempts > cfg.reruns
                            || matches!(record.outcome, TestOutcome::Flaky | TestOutcome::TimedOut)
                        {
                            self.progress.on_worker_result_event(
                                record.outcome,
                                &record.nodeid,
                                record.total_ms,
                                &record.worker_id,
                                record.fast_path,
                                false,
                                true,
                            );
                        }
                    }
                }
                surviving_workers = worker_pool;
            }
        }

        if cfg.ndjson {
            let mut emitted = self.ndjson_emitted.lock().await;
            for rec in &all_results {
                if emitted.insert(rec.nodeid.clone()) {
                    emit_stream(&StreamEvent::TestFinished {
                        nodeid: rec.nodeid.clone(),
                        outcome: rec.outcome,
                        duration_ms: rec.total_ms,
                        worker_id: rec.worker_id.clone(),
                        fast_path: rec.fast_path,
                    });
                }
            }
        }

        if let Some(ticker) = self.progress_ticker {
            ticker.abort();
        }
        if self.owns_progress {
            self.progress.finish();
        }

        // Build deterministic final report.
        all_results.sort_by(|a, b| a.nodeid.cmp(&b.nodeid));
        worker_stats.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));

        let mut collect_errors = self.shared_collect_errors.lock().await.clone();
        let leftover_units = {
            let queue = self.shared_queue.lock().await;
            queue.remaining() + queue.inventory.as_ref().map_or(0, |plan| plan.unclaimed())
        };
        if leftover_units > 0
            && !maxfail_reached(&self.shared_failures, self.effective_maxfail)
            && !self.abort_flag.load(Ordering::Acquire)
        {
            collect_errors.push(format!(
                "{leftover_units} scheduled test unit(s) were not executed (no compatible worker lane available or workers terminated)"
            ));
        }
        let deselected = self.shared_deselected.load(Ordering::Relaxed);

        let mut passed = 0usize;
        let mut failed = 0usize;
        let collection_skips = std::mem::take(&mut *self.shared_collect_skips.lock().await);
        let mut skipped = collection_skips.len();
        let mut xfailed = 0usize;
        let mut xpassed = 0usize;
        let mut errors = 0usize;
        let mut timed_out = 0usize;
        let mut crashed = 0usize;
        let mut flaky = 0usize;
        let mut cached = 0usize;
        let mut fast_path_tests = 0usize;
        let mut full_pytest_tests = 0usize;

        for r in &all_results {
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
                TestOutcome::Cached => {
                    cached += 1;
                    continue;
                }
            }
            if r.fast_path {
                fast_path_tests += 1;
            } else {
                full_pytest_tests += 1;
            }
        }

        let collect_total_ms: f64 = worker_stats.iter().map(|s| s.collect_ms).sum();
        let db_setup_total_ms: f64 = worker_stats.iter().map(|s| s.db_setup_ms).sum();
        let db_template_hits: u32 = worker_stats.iter().map(|s| s.db_template_hits).sum();
        let worker_restarts: u32 = worker_stats.iter().map(|s| s.restarts).sum();

        let verdict = compute_verdict(
            failed,
            errors,
            timed_out,
            crashed,
            flaky,
            !collect_errors.is_empty(),
        );
        let exit_code = verdict.exit_code();

        let mut collected_nodeids = {
            let mut g = self.shared_collected.lock().await;
            std::mem::take(&mut *g)
        };
        collected_nodeids.sort();
        collected_nodeids.dedup();
        let total_collected = if cfg.collect_only {
            collected_nodeids.len()
        } else {
            all_results.len()
        };

        let collected_empty_raw = {
            let mut g = self.shared_empty_files.lock().await;
            std::mem::take(&mut *g)
        };
        let mut empty_by_path: BTreeMap<String, EmptyCollectedFile> = BTreeMap::new();
        for ecf in collected_empty_raw {
            empty_by_path
                .entry(ecf.file_path.clone())
                .and_modify(|existing| {
                    existing.deselected = existing.deselected.max(ecf.deselected);
                    existing.clean_unexecuted_worker =
                        existing.clean_unexecuted_worker && ecf.clean_unexecuted_worker;
                })
                .or_insert(ecf);
        }
        let empty_collected_files: Vec<EmptyCollectedFile> = empty_by_path.into_values().collect();
        let zero_test_files: Vec<String> = {
            let mut g = self.shared_zero_test_files.lock().await;
            std::mem::take(&mut *g).into_iter().collect()
        };
        let dynamic_plugin_registered = self.shared_dynamic_plugin.load(Ordering::Acquire);
        let (
            trace_symbols_verified,
            trace_reflect_lines_verified,
            trace_getattr_ctx_verified,
            trace_cwd_abspath_verified,
        ) = self.shared_trace_backend.flags();
        let wall_ms = t_start.elapsed().as_millis() as u64;
        let schedule_diagnostics = {
            let g = self.shared_queue.lock().await;
            let mut diag = g.schedule_diagnostics();
            let active_worker_count = worker_stats
                .iter()
                .filter(|w| w.units_run > 0 || w.tests_run > 0)
                .count();
            if !cfg.collect_only
                && active_worker_count >= 4
                && wall_ms >= 5000
                && let Some(slowest) =
                    crate::diagnostics::find_straggler_slowest_file(&worker_stats, &all_results)
            {
                diag.slowest_file_unsharded_reason = g
                    .unsharded_reason_for_file(&slowest, &cfg.project_root, cfg.shard_heavy)
                    .map(str::to_owned);
            }
            diag
        };

        let warnings = std::mem::take(&mut *self.shared_warnings.lock().await);
        let report = RunReport {
            mode: mode.to_owned(),
            role: cfg.role,
            tier: cfg.tier,
            workers_requested,
            worker_limit_reason: worker_limit_reason.to_owned(),
            wall_ms,
            daemon_queue_ms: None,
            discovery_ms,
            pool_ready_ms,
            tia_parse_ms: 0,
            tia_graph_ms: 0,
            trace_load_ms: 0,
            cas_lookup_ms: 0,
            cas_store_ms: 0,
            collect_total_ms: round3(collect_total_ms),
            db_setup_total_ms: round3(db_setup_total_ms),
            db_template_hits,
            total_collected,
            tests_selected: total_collected,
            tests_cached: cached,
            tests_tainted: 0,
            deselected,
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
            worker_restarts,
            coverage_file: None,
            coverage_term_report: None,
            coverage_reports: Vec::new(),
            coverage_threshold_error: None,
            collection_errors: collect_errors,
            collection_skips,
            warnings: warnings.records,
            warnings_dropped: warnings.dropped,
            warnings_suppressed: warnings.suppressed,
            verdict,
            exit_code,
            worker_stats,
            results: all_results,
            collected_nodeids: if cfg.collect_only {
                collected_nodeids
            } else {
                Vec::new()
            },
            traces: all_traces,
            daemon_runtime_env_fp: None,
            daemon_marker_selection: None,
            daemon_startup_contract: None,
            daemon_startup_env: None,
            empty_collected_files,
            zero_test_files,
            empty_collection_cached: 0,
            dynamic_plugin_registered,
            unverified_audit_callback: self.shared_audit_callback.load(Ordering::Acquire),
            trace_symbols_verified,
            trace_reflect_lines_verified,
            trace_getattr_ctx_verified,
            trace_cwd_abspath_verified,
            session_finalization_required: Some(
                self.shared_session_finalization
                    .needs_results
                    .load(Ordering::Acquire),
            ),
            schedule_diagnostics: Some(schedule_diagnostics),
            bottlenecks: Vec::new(),
            hybrid_lane: None,
        };

        Ok((report, surviving_workers))
    }
}

/// Spawn cold workers concurrently and dispatch units to each worker the instant its `Hello`
/// handshake arrives, eliminating the hard all-`W`-workers boot barrier while keeping startup
/// failure detection deterministic and terminating/reaping all worker process groups on interrupt.
#[allow(clippy::too_many_arguments)]
async fn spawn_and_execute_cold_streaming(
    base_spec: &WorkerSpawnSpec,
    lanes: &[ResourceLane],
    primed: Option<LiveWorker>,
    queue: AffinityWorkQueue,
    cfg: &RunConfig,
    files_discovered: usize,
    worker_limit_reason: &str,
    discovery_ms: u64,
    t_pool: Instant,
    t_start: Instant,
    run_cov_shard_dir: Option<&Path>,
    cold_cache: ColdCache<'_>,
    cold_progress: Option<Arc<LiveProgress>>,
) -> Result<(RunReport, Vec<LiveWorker>, BTreeSet<String>)> {
    spawn_and_execute_cold_streaming_with_cancel(
        base_spec,
        lanes,
        primed,
        queue,
        cfg,
        files_discovered,
        worker_limit_reason,
        discovery_ms,
        t_pool,
        t_start,
        run_cov_shard_dir,
        cold_cache,
        None,
        cold_progress,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn spawn_and_execute_cold_streaming_with_cancel(
    base_spec: &WorkerSpawnSpec,
    lanes: &[ResourceLane],
    primed: Option<LiveWorker>,
    queue: AffinityWorkQueue,
    cfg: &RunConfig,
    files_discovered: usize,
    worker_limit_reason: &str,
    discovery_ms: u64,
    t_pool: Instant,
    t_start: Instant,
    run_cov_shard_dir: Option<&Path>,
    cold_cache: ColdCache<'_>,
    cancel_notify: Option<Arc<Notify>>,
    cold_progress: Option<Arc<LiveProgress>>,
) -> Result<(RunReport, Vec<LiveWorker>, BTreeSet<String>)> {
    let expected_count = lanes.len();
    let total_units = queue.remaining();
    let mut interrupt = ColdInterruptWatcher::register(cancel_notify);

    // Separate listeners for initial boot vs mid-run respawns guarantee that an early worker
    // crashing and respawning while sibling workers are still booting can never steal a `Hello`.
    let boot_listener = TcpListener::bind("127.0.0.1:0").await?;
    let boot_port = boot_listener.local_addr()?.port();
    let mut boot_spec = base_spec.clone();
    boot_spec.port = boot_port;

    let respawn_listener = TcpListener::bind("127.0.0.1:0").await?;
    let respawn_port = respawn_listener.local_addr()?.port();
    let respawn_listener = Arc::new(Mutex::new(respawn_listener));
    let mut respawn_spec = base_spec.clone();
    respawn_spec.port = respawn_port;

    let first_slot = usize::from(primed.is_some());
    let boot_count = expected_count.saturating_sub(first_slot);
    if boot_count > 0
        && let Some(ref progress) = cold_progress
    {
        let label = if boot_count == 1 {
            "booting 1 worker".to_owned()
        } else {
            format!("booting {boot_count} workers")
        };
        progress.set_phase(&label);
    }
    let prepared = primed
        .as_ref()
        .and_then(|worker| worker.sandbox.pycache_prefix.as_deref());
    let launched_vec =
        launch_worker_processes(&boot_spec, &lanes[first_slot..], first_slot, prepared, None)?;
    let mut booting: HashMap<String, LaunchedWorker> = HashMap::with_capacity(expected_count);
    for lw in launched_vec {
        booting.insert(lw.worker_id.clone(), lw);
    }

    let mut queue = queue;
    for (slot_idx, &lane) in lanes.iter().enumerate() {
        queue.register_worker_slot(slot_idx, lane, BTreeSet::new(), false, false);
    }
    let mut state = PoolExecState::new(
        queue,
        &respawn_spec,
        cfg,
        expected_count,
        t_start,
        run_cov_shard_dir,
        None,
        None,
        cold_progress,
    );
    if !cfg.collect_only && cfg.maxfail.is_none() {
        state
            .shared_queue
            .lock()
            .await
            .prepare_second_turns(lanes.len(), Arc::clone(&state.boot_notify));
    }
    state.trace_for_seed_only = cold_cache.trace_for_seed_only;
    state.poll_seed_veto =
        cold_cache.trace_for_seed_only && expected_count > 1 && !cfg.collect_only;
    state.untraced_tainted_files = cold_cache
        .untraced_tainted_files
        .filter(|s| !s.is_empty())
        .map(|s| Arc::new(s.clone()));
    state.item_checks = cold_cache
        .item_checks
        .and_then(|checks| PendingItemChecks::prepare(cfg, checks))
        .map(|checks| Arc::new(Mutex::new(checks)));
    let initial_general_workers = lanes
        .iter()
        .filter(|lane| **lane != ResourceLane::SerialExternal)
        .count();
    state.set_booting_general(initial_general_workers);
    let mut handles = Vec::with_capacity(expected_count);
    let mut emitted_started = false;
    if let Some(worker) = primed {
        debug_assert_eq!(lanes.first(), Some(&worker.lane));
        if cfg.ndjson {
            emitted_started = true;
            emit_stream(&StreamEvent::RunStarted {
                mode: "cold".to_owned(),
                role: cfg.role,
                tier: cfg.tier,
                project_root: cfg.project_root.to_string_lossy().into_owned(),
                workers: expected_count,
                files_discovered,
                units_scheduled: total_units,
                tests_cached: 0,
            });
        }
        state.progress.activate_run_plan();
        handles.push(state.spawn_worker_task(
            worker,
            &respawn_spec,
            &respawn_listener,
            cfg,
            &[],
            run_cov_shard_dir,
            true,
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    let max_inflight = expected_count.saturating_mul(4).max(32);
    let mut handshakes: JoinSet<Option<AuthenticatedWorkerHello>> = JoinSet::new();

    while !booting.is_empty() {
        if maxfail_reached(&state.shared_failures, state.effective_maxfail) {
            handshakes.abort_all();
            let mut rem: Vec<LaunchedWorker> = booting.into_values().collect();
            kill_launched_workers(&mut rem).await;
            state.booting_general.store(0, Ordering::Release);
            state.boot_notify.notify_waiters();
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            handshakes.abort_all();
            let mut details = Vec::new();
            let mut remaining_workers: Vec<LaunchedWorker> = booting.into_values().collect();
            remaining_workers.sort_by_key(|lw| lw.slot_index);
            for lw in &remaining_workers {
                let tail = lw
                    .stderr
                    .wait_and_read_tail(Duration::from_millis(50))
                    .await;
                if !tail.is_empty() {
                    details.push(format!("[{}] {tail}", lw.worker_id));
                }
            }
            kill_launched_workers(&mut remaining_workers).await;
            state.abort_and_cleanup(handles).await;
            let ready_n = expected_count - remaining_workers.len();
            if details.is_empty() {
                bail!(
                    "timed out waiting for worker pool startup ({ready_n}/{expected_count} ready)"
                );
            }
            bail!(
                "timed out waiting for worker pool startup ({ready_n}/{expected_count} ready):\n{}",
                details.join("\n")
            );
        }

        let poll_slice = Duration::from_millis(50).min(remaining);
        enum BootStep {
            Accepted(std::io::Result<(TcpStream, std::net::SocketAddr)>),
            Authenticated(Option<AuthenticatedWorkerHello>),
            Tick,
            Interrupted,
        }
        let step = tokio::select! {
            res = boot_listener.accept(), if handshakes.len() < max_inflight => BootStep::Accepted(res),
            Some(joined) = handshakes.join_next(), if !handshakes.is_empty() => {
                BootStep::Authenticated(joined.ok().flatten())
            }
            () = tokio::time::sleep(poll_slice) => BootStep::Tick,
            () = interrupt.recv() => BootStep::Interrupted,
        };

        match step {
            BootStep::Interrupted => {
                handshakes.abort_all();
                let mut rem: Vec<LaunchedWorker> = booting.into_values().collect();
                kill_launched_workers(&mut rem).await;
                state.abort_and_cleanup(handles).await;
                bail!("test run interrupted by signal");
            }
            BootStep::Accepted(Ok((stream, _))) => {
                let tok = boot_spec.auth_token.clone();
                let hs_timeout = HELLO_AUTH_TIMEOUT.min(remaining);
                handshakes
                    .spawn(async move { authenticate_worker_hello(stream, tok, hs_timeout).await });
            }
            BootStep::Accepted(Err(e)) => {
                handshakes.abort_all();
                let mut rem: Vec<LaunchedWorker> = booting.into_values().collect();
                kill_launched_workers(&mut rem).await;
                state.abort_and_cleanup(handles).await;
                return Err(e.into());
            }
            BootStep::Authenticated(Some(hello)) => {
                if let Some(lw) = booting.remove(&hello.worker_id) {
                    if cfg.ndjson && !emitted_started {
                        emitted_started = true;
                        emit_stream(&StreamEvent::RunStarted {
                            mode: "cold".to_owned(),
                            role: cfg.role,
                            tier: cfg.tier,
                            project_root: cfg.project_root.to_string_lossy().into_owned(),
                            workers: expected_count,
                            files_discovered,
                            units_scheduled: total_units,
                            tests_cached: 0,
                        });
                    }
                    let live = LiveWorker {
                        worker_id: lw.worker_id,
                        slot_index: lw.slot_index,
                        lane: lw.lane,
                        pid: if hello.pid != 0 { hello.pid } else { lw.pid },
                        boot_ms: hello.boot_ms,
                        child: lw.proc.take_child(),
                        reader: hello.reader,
                        writer: hello.writer,
                        sandbox: lw.sandbox,
                        stderr_buf: lw.stderr.buf,
                        restarts: 0,
                        generation: 0,
                        warm_files: HashSet::new(),
                        loaded_subdir_conftests: BTreeSet::new(),
                        tainted_dynamic_plugin: false,
                        output_closed: false,
                        ran_untraced_unit: false,
                        ran_transactional_django: false,
                        reflect_lines_loaded: hello.reflect_lines_loaded,
                        boot_absent_assets: hello.boot_absent_assets,
                        independent_conftests: hello.independent_conftests,
                        unverified_audit_callback: hello.unverified_audit_callback,
                    };
                    state.progress.activate_run_plan();
                    handles.push(state.spawn_worker_task(
                        live,
                        &respawn_spec,
                        &respawn_listener,
                        cfg,
                        &[],
                        run_cov_shard_dir,
                        true,
                    ));
                    continue;
                }
            }
            BootStep::Authenticated(None) | BootStep::Tick => {}
        }

        let mut ready_hellos = Vec::new();
        while let Some(joined) = handshakes.try_join_next() {
            if let Ok(Some(hello)) = joined {
                ready_hellos.push(hello);
            }
        }
        for hello in ready_hellos {
            if let Some(lw) = booting.remove(&hello.worker_id) {
                if cfg.ndjson && !emitted_started {
                    emitted_started = true;
                    emit_stream(&StreamEvent::RunStarted {
                        mode: "cold".to_owned(),
                        role: cfg.role,
                        tier: cfg.tier,
                        project_root: cfg.project_root.to_string_lossy().into_owned(),
                        workers: expected_count,
                        files_discovered,
                        units_scheduled: total_units,
                        tests_cached: 0,
                    });
                }
                let live = LiveWorker {
                    worker_id: lw.worker_id,
                    slot_index: lw.slot_index,
                    lane: lw.lane,
                    pid: if hello.pid != 0 { hello.pid } else { lw.pid },
                    boot_ms: hello.boot_ms,
                    child: lw.proc.take_child(),
                    reader: hello.reader,
                    writer: hello.writer,
                    sandbox: lw.sandbox,
                    stderr_buf: lw.stderr.buf,
                    restarts: 0,
                    generation: 0,
                    warm_files: HashSet::new(),
                    loaded_subdir_conftests: BTreeSet::new(),
                    tainted_dynamic_plugin: false,
                    output_closed: false,
                    ran_untraced_unit: false,
                    ran_transactional_django: false,
                    reflect_lines_loaded: hello.reflect_lines_loaded,
                    boot_absent_assets: hello.boot_absent_assets,
                    independent_conftests: hello.independent_conftests,
                    unverified_audit_callback: hello.unverified_audit_callback,
                };
                state.progress.activate_run_plan();
                handles.push(state.spawn_worker_task(
                    live,
                    &respawn_spec,
                    &respawn_listener,
                    cfg,
                    &[],
                    run_cov_shard_dir,
                    true,
                ));
            }
        }
        if booting.is_empty() {
            break;
        }

        let mut failed_info: Option<(String, String)> = None;
        for lw in booting.values_mut() {
            if let Ok(Some(status)) = lw.proc.startup_exit() {
                failed_info = Some((lw.worker_id.clone(), status));
                break;
            }
        }
        if let Some((failed_wid, status)) = failed_info {
            if !handshakes.is_empty()
                && let Ok(Some(Ok(Some(hello)))) =
                    tokio::time::timeout(Duration::from_millis(50), handshakes.join_next()).await
                && let Some(lw) = booting.remove(&hello.worker_id)
            {
                let matched_failed = lw.worker_id == failed_wid;
                if cfg.ndjson && !emitted_started {
                    emitted_started = true;
                    emit_stream(&StreamEvent::RunStarted {
                        mode: "cold".to_owned(),
                        role: cfg.role,
                        tier: cfg.tier,
                        project_root: cfg.project_root.to_string_lossy().into_owned(),
                        workers: expected_count,
                        files_discovered,
                        units_scheduled: total_units,
                        tests_cached: 0,
                    });
                }
                let live = LiveWorker {
                    worker_id: lw.worker_id,
                    slot_index: lw.slot_index,
                    lane: lw.lane,
                    pid: if hello.pid != 0 { hello.pid } else { lw.pid },
                    boot_ms: hello.boot_ms,
                    child: lw.proc.take_child(),
                    reader: hello.reader,
                    writer: hello.writer,
                    sandbox: lw.sandbox,
                    stderr_buf: lw.stderr.buf,
                    restarts: 0,
                    generation: 0,
                    warm_files: HashSet::new(),
                    loaded_subdir_conftests: BTreeSet::new(),
                    tainted_dynamic_plugin: false,
                    output_closed: false,
                    ran_untraced_unit: false,
                    ran_transactional_django: false,
                    reflect_lines_loaded: hello.reflect_lines_loaded,
                    boot_absent_assets: hello.boot_absent_assets,
                    independent_conftests: hello.independent_conftests,
                    unverified_audit_callback: hello.unverified_audit_callback,
                };
                state.progress.activate_run_plan();
                handles.push(state.spawn_worker_task(
                    live,
                    &respawn_spec,
                    &respawn_listener,
                    cfg,
                    &[],
                    run_cov_shard_dir,
                    true,
                ));
                if matched_failed {
                    continue;
                }
            }
            handshakes.abort_all();
            let stderr_tail = if let Some(lw) = booting.get(&failed_wid) {
                lw.stderr
                    .wait_and_read_tail(Duration::from_millis(250))
                    .await
            } else {
                String::new()
            };
            let mut rem: Vec<LaunchedWorker> = booting.into_values().collect();
            kill_launched_workers(&mut rem).await;
            state.abort_and_cleanup(handles).await;
            if stderr_tail.is_empty() {
                bail!("worker {failed_wid} exited during startup ({status}) before handshake");
            }
            bail!(
                "worker {failed_wid} exited during startup ({status}) before handshake:\n{stderr_tail}"
            );
        }
    }
    handshakes.abort_all();

    let pool_ready_ms = t_pool.elapsed().as_millis() as u64;
    let queue = Arc::clone(&state.shared_queue);
    let (report, surviving_workers) = Box::pin(state.finalize_with_cancel(
        handles,
        &respawn_spec,
        &respawn_listener,
        cfg,
        "cold",
        expected_count,
        worker_limit_reason,
        discovery_ms,
        pool_ready_ms,
        t_start,
        Some(&mut interrupt),
    ))
    .await?;
    let observed = std::mem::take(&mut queue.lock().await.observed_collection_reflection);
    Ok((report, surviving_workers, observed))
}

/// Core shared pool execution engine used by BOTH cold one-shot runs AND warm persistent daemon.
#[allow(clippy::too_many_arguments)]
pub async fn execute_on_pool(
    workers: Vec<LiveWorker>,
    queue: AffinityWorkQueue,
    spawn_spec: &WorkerSpawnSpec,
    listener: &Arc<Mutex<TcpListener>>,
    cfg: &RunConfig,
    changed_paths: &[String],
    mode: &str,
    worker_limit_reason: &str,
    discovery_ms: u64,
    pool_ready_ms: u64,
    t_start: Instant,
    run_cov_shard_dir: Option<&Path>,
) -> Result<(RunReport, Vec<LiveWorker>)> {
    let (mut report, surviving, finalization_requested) =
        Box::pin(execute_on_pool_with_session_finalization(
            workers,
            queue,
            spawn_spec,
            listener,
            cfg,
            changed_paths,
            mode,
            worker_limit_reason,
            discovery_ms,
            pool_ready_ms,
            t_start,
            run_cov_shard_dir,
        ))
        .await?;
    // Callers of this API use the original flag to decide when sessions must finish.
    if finalization_requested {
        report.session_finalization_required = Some(true);
    }
    Ok((report, surviving))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_on_pool_with_session_finalization(
    workers: Vec<LiveWorker>,
    queue: AffinityWorkQueue,
    spawn_spec: &WorkerSpawnSpec,
    listener: &Arc<Mutex<TcpListener>>,
    cfg: &RunConfig,
    changed_paths: &[String],
    mode: &str,
    worker_limit_reason: &str,
    discovery_ms: u64,
    pool_ready_ms: u64,
    t_start: Instant,
    run_cov_shard_dir: Option<&Path>,
) -> Result<(RunReport, Vec<LiveWorker>, bool)> {
    execute_on_pool_with_daemon_stream(
        workers,
        queue,
        spawn_spec,
        listener,
        cfg,
        changed_paths,
        mode,
        worker_limit_reason,
        discovery_ms,
        pool_ready_ms,
        t_start,
        run_cov_shard_dir,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_on_pool_with_daemon_stream(
    workers: Vec<LiveWorker>,
    queue: AffinityWorkQueue,
    spawn_spec: &WorkerSpawnSpec,
    listener: &Arc<Mutex<TcpListener>>,
    cfg: &RunConfig,
    changed_paths: &[String],
    mode: &str,
    worker_limit_reason: &str,
    discovery_ms: u64,
    pool_ready_ms: u64,
    t_start: Instant,
    run_cov_shard_dir: Option<&Path>,
    daemon_stream: Option<DaemonStreamSender>,
    stdout_sink: Option<SharedStdoutSink>,
) -> Result<(RunReport, Vec<LiveWorker>, bool)> {
    let workers_requested = workers.len();
    if !changed_paths.is_empty() {
        let mut prefixes = BTreeSet::new();
        for w in &workers {
            if let Some(ref p) = w.sandbox.pycache_prefix {
                prefixes.insert(p.clone());
            }
        }
        for prefix in prefixes {
            let _ =
                invalidate_pycache_for_rel_paths(&prefix, &spawn_spec.project_root, changed_paths);
        }
    }
    let mut queue = queue;
    for w in &workers {
        queue.register_worker_slot(
            w.slot_index,
            w.lane,
            w.loaded_subdir_conftests.clone(),
            w.needs_recycle(),
            w.ran_transactional_django,
        );
    }
    let state = PoolExecState::new(
        queue,
        spawn_spec,
        cfg,
        workers_requested,
        t_start,
        run_cov_shard_dir,
        daemon_stream,
        stdout_sink,
        None,
    );
    let mut handles = Vec::with_capacity(workers.len());
    for worker in workers {
        handles.push(state.spawn_worker_task(
            worker,
            spawn_spec,
            listener,
            cfg,
            changed_paths,
            run_cov_shard_dir,
            false,
        ));
    }

    let completion = Arc::clone(&state.shared_session_finalization);
    let (report, surviving) = Box::pin(state.finalize(
        handles,
        spawn_spec,
        listener,
        cfg,
        mode,
        workers_requested,
        worker_limit_reason,
        discovery_ms,
        pool_ready_ms,
        t_start,
    ))
    .await?;
    Ok((
        report,
        surviving,
        completion.requested.load(Ordering::Acquire),
    ))
}

/// Determine `ExecVerdict` from failure/timeout/flake counts.
#[must_use]
pub const fn compute_verdict(
    failed: usize,
    errors: usize,
    timed_out: usize,
    crashed: usize,
    flaky: usize,
    has_collect_errors: bool,
) -> ExecVerdict {
    if timed_out > 0 {
        ExecVerdict::TimedOut
    } else if failed > 0 || errors > 0 || crashed > 0 || has_collect_errors {
        ExecVerdict::Failed
    } else if flaky > 0 {
        ExecVerdict::Flaky
    } else {
        ExecVerdict::Pass
    }
}

fn maxfail_reached(failure_count: &AtomicUsize, maxfail: Option<usize>) -> bool {
    maxfail.is_some_and(|limit| failure_count.load(Ordering::Acquire) >= limit)
}

fn record_failure_and_notify(
    failure_count: &AtomicUsize,
    maxfail: Option<usize>,
    maxfail_notify: &Notify,
    delta: usize,
) -> bool {
    let prev = failure_count.fetch_add(delta, Ordering::AcqRel);
    let reached = maxfail.is_some_and(|limit| prev.saturating_add(delta) >= limit);
    if reached {
        maxfail_notify.notify_waiters();
    }
    reached
}

fn filter_nodeids_for_paths(
    nodeids: Option<&Vec<String>>,
    paths: &[String],
) -> Option<Vec<String>> {
    let list = nodeids?;
    let path_set: HashSet<String> = paths.iter().map(|p| p.replace('\\', "/")).collect();
    let filtered: Vec<String> = list
        .iter()
        .filter(|nid| {
            let file = nid.split("::").next().unwrap_or("").replace('\\', "/");
            path_set.contains(&file)
        })
        .cloned()
        .collect();
    (!filtered.is_empty()).then_some(filtered)
}

const MAX_CHECK_NODEID_BYTES: usize = 1_024;

/// Remove a file's checks on dispatch. A retry, a different slot, or a second
/// unit containing the same file cannot use the first unit's offers again.
struct PendingItemChecks(BTreeMap<String, BTreeMap<String, String>>);

impl PendingItemChecks {
    fn prepare(cfg: &RunConfig, checks: &BTreeMap<String, String>) -> Option<Self> {
        if checks.is_empty()
            || checks.len() > crate::item_checks::MAX_ITEMS
            || !crate::item_checks::supported(cfg)
            || !cfg.trace
            || !cfg.trace_symbols
        {
            return None;
        }
        let mut pending = Self(BTreeMap::new());
        for (nodeid, check) in checks {
            if nodeid.len() > MAX_CHECK_NODEID_BYTES
                || (check != "capture" && !crate::item_checks::digest(check))
            {
                continue;
            }
            let Some((file, name)) = nodeid.split_once("::") else {
                continue;
            };
            if !file.ends_with(".py") || name.is_empty() || name.contains([':', '[', ']']) {
                continue;
            }
            pending
                .0
                .entry(file.to_owned())
                .or_default()
                .insert(nodeid.clone(), check.clone());
        }
        (!pending.0.is_empty()).then_some(pending)
    }

    fn take_unit(&mut self, unit: &WorkUnit) -> BTreeMap<String, String> {
        let mut checks = BTreeMap::new();
        if unit.lane != ResourceLane::Hermetic
            || unit.retry_attempt != 0
            || unit.shard_total != 1
            || unit.shard_index != 0
            || unit.explicit_nodeids.is_some()
        {
            return checks;
        }
        for file in &unit.paths {
            if let Some(items) = self.0.remove(file) {
                checks.extend(items);
            }
        }
        if let Some(excluded) = &unit.exclude_nodeids {
            for nodeid in excluded {
                checks.remove(nodeid);
            }
        }
        checks
    }

    fn restore(&mut self, checks: BTreeMap<String, String>) {
        for (nodeid, check) in checks {
            if let Some((file, _)) = nodeid.split_once("::") {
                self.0
                    .entry(file.to_owned())
                    .or_default()
                    .insert(nodeid, check);
            }
        }
    }
}

fn valid_worker_hit(
    event: &WorkerEvent,
    unit_id: &str,
    checks: &BTreeMap<String, String>,
    collected: &[String],
    current: Option<&str>,
    completed: &HashSet<String>,
) -> bool {
    let WorkerEvent::TestResult {
        unit_id: source,
        nodeid,
        outcome: TestOutcome::Cached,
        setup_ms,
        call_ms,
        teardown_ms,
        fast_path: false,
        trace: Some(trace),
        longrepr: None,
    } = event
    else {
        return false;
    };
    source == unit_id
        && current == Some(nodeid.as_str())
        && !completed.contains(nodeid)
        && trace.nodeid == *nodeid
        && trace.outcome == "cached"
        && nodeid
            .split_once("::")
            .is_some_and(|(p, _)| p == trace.file_path)
        && checks.get(nodeid).is_some_and(|check| {
            crate::item_checks::digest(check) && trace.verified_item_inputs.as_ref() == Some(check)
        })
        && collected.iter().filter(|id| *id == nodeid).take(2).count() == 1
        && [*setup_ms, *call_ms, *teardown_ms]
            .iter()
            .all(|v| v.is_finite() && *v >= 0.0)
}

#[allow(clippy::too_many_arguments)]
async fn run_worker_loop(
    testrun_uid: String,
    mut worker: LiveWorker,
    queue: Arc<Mutex<AffinityWorkQueue>>,
    results: Arc<Mutex<Vec<TestRecord>>>,
    collected_store: Arc<Mutex<Vec<String>>>,
    traces: Arc<Mutex<Vec<DynamicTestTrace>>>,
    collect_errors: Arc<Mutex<Vec<String>>>,
    collect_skips: Arc<Mutex<BTreeMap<String, String>>>,
    warning_store: Arc<Mutex<WarningSummary>>,
    empty_files_store: Arc<Mutex<Vec<EmptyCollectedFile>>>,
    zero_test_files_store: Arc<Mutex<BTreeSet<String>>>,
    dynamic_plugin_flag: Arc<AtomicBool>,
    audit_callback_flag: Arc<AtomicBool>,
    session_finalization_flag: Arc<SessionFinalization>,
    trace_backend_tracker: Arc<TraceBackendTracker>,
    deselected_counter: Arc<AtomicUsize>,
    failure_count: Arc<AtomicUsize>,
    abort_flag: Arc<AtomicBool>,
    maxfail_notify: Arc<Notify>,
    booting_general: Arc<AtomicUsize>,
    boot_notify: Arc<Notify>,
    is_initial_boot: bool,
    maxfail: Option<usize>,
    reruns: u32,
    collect_only: bool,
    recovery_seq: Arc<AtomicUsize>,
    spawn_spec: WorkerSpawnSpec,
    listener: Arc<Mutex<TcpListener>>,
    markers: Option<String>,
    keyword: Option<String>,
    timeout_secs: u64,
    fast_path: bool,
    ndjson: bool,
    mut trace: bool,
    trace_for_seed_only: bool,
    poll_seed_veto: bool,
    untraced_tainted_files: Option<Arc<BTreeSet<String>>>,
    trace_granularity: String,
    trace_symbols: bool,
    reflect_symbol_lines: Option<Arc<crate::protocol::ReflectSymbolLinesMap>>,
    run_cov_shard_dir: Option<PathBuf>,
    cov_filters: CoverageFilterOptions,
    ndjson_emitted: Arc<Mutex<HashSet<String>>>,
    mut pending_changed_paths: Vec<String>,
    progress: Arc<LiveProgress>,
    explicit_init_paths: Option<Arc<Vec<String>>>,
    item_checks: Option<Arc<Mutex<PendingItemChecks>>>,
    stdout_sink: Option<SharedStdoutSink>,
) -> (Option<LiveWorker>, WorkerStats) {
    let mut stats = WorkerStats {
        worker_id: worker.worker_id.clone(),
        lane: worker.lane.as_str().to_owned(),
        boot_ms: worker.boot_ms,
        ..WorkerStats::default()
    };

    let mut worker_alive = true;
    let active_t0 = Instant::now();
    let mut did_work = false;
    if worker.unverified_audit_callback == Some(true)
        || (trace && worker.unverified_audit_callback.is_none())
    {
        audit_callback_flag.store(true, Ordering::Release);
    }
    let mut sent_reflect_lines = is_initial_boot
        && boot_reflect_lines_match(&worker, &spawn_spec, reflect_symbol_lines.as_deref());
    let mut boot_guard = BootSlotGuard {
        active: is_initial_boot && worker.lane != ResourceLane::SerialExternal,
        booting_general: Arc::clone(&booting_general),
        boot_notify: Arc::clone(&boot_notify),
    };
    struct PendingCleanDjangoRetry {
        unit: WorkUnit,
        shard_positions: Vec<usize>,
        collection: UnitCollection,
        checks: Option<BTreeMap<String, String>>,
    }
    let mut pending_clean_retry: Option<PendingCleanDjangoRetry> = None;

    loop {
        if abort_flag.load(Ordering::Acquire) || maxfail_reached(&failure_count, maxfail) {
            break;
        }
        let (
            unit,
            shard_positions,
            collection,
            unit_requires_proactive_clean_django,
            reused_checks,
            is_clean_django_retry,
        ) = if let Some(retry) = pending_clean_retry.take() {
            {
                let mut q = queue.lock().await;
                let adopted = q.non_isolated_conftests_for_paths(&retry.unit.paths);
                worker.loaded_subdir_conftests.extend(adopted);
                q.register_worker_slot(
                    worker.slot_index,
                    worker.lane,
                    worker.loaded_subdir_conftests.clone(),
                    false,
                    retry.unit.has_transactional_django_db,
                );
            }
            (
                retry.unit,
                retry.shard_positions,
                retry.collection,
                false,
                retry.checks,
                true,
            )
        } else {
            // Check the reservations and pop under the same lock. Otherwise
            // two workers can both see a single surplus unit and take two.
            let pop_decision = loop {
                let mut q = queue.lock().await;
                if abort_flag.load(Ordering::Acquire) || maxfail_reached(&failure_count, maxfail) {
                    break PopDecision::Done;
                }
                // This session already pulled work until its inventory was exhausted.
                // Another full collection belongs to a different worker.
                // Recovery units are still eligible after a worker replacement.
                if did_work && q.pending_inventory_session() {
                    break PopDecision::Done;
                }
                if did_work
                    && worker.lane != ResourceLane::SerialExternal
                    && !q.has_serial_external()
                {
                    let remaining = q.remaining();
                    let booting = booting_general.load(Ordering::Acquire);
                    let deadline = if stats.units_run >= 2 && remaining > booting {
                        q.second_turn_deadline(booting, Instant::now())
                    } else {
                        None
                    };
                    // Preserve one unit per still-booting peer for isolation.
                    // A second turn, where useful, is only a timed preference.
                    if (remaining > 0 && remaining <= booting) || deadline.is_some() {
                        let boot_fut = boot_notify.notified();
                        let mf_fut = maxfail_notify.notified();
                        tokio::pin!(boot_fut);
                        tokio::pin!(mf_fut);
                        boot_fut.as_mut().enable();
                        mf_fut.as_mut().enable();
                        drop(q);
                        if abort_flag.load(Ordering::Acquire)
                            || maxfail_reached(&failure_count, maxfail)
                            || booting_general.load(Ordering::Acquire) != booting
                        {
                            continue;
                        }
                        let timeout = async {
                            match deadline {
                                Some(t) => tokio::time::sleep_until(t.into()).await,
                                None => std::future::pending().await,
                            }
                        };
                        tokio::select! {
                            () = boot_fut => {}
                            () = mf_fut => {}
                            () = timeout => {}
                        }
                        continue;
                    }
                }
                let decision = q.pop_for_worker(
                    worker.slot_index,
                    worker.lane,
                    &worker.warm_files,
                    &worker.loaded_subdir_conftests,
                    worker.needs_recycle(),
                    worker.ran_transactional_django,
                );
                if is_initial_boot && matches!(decision, PopDecision::Run(_)) {
                    q.record_cold_dispatch(
                        worker.slot_index,
                        !did_work,
                        worker.boot_ms,
                        Instant::now(),
                    );
                    if did_work && q.remaining() == 0 {
                        boot_notify.notify_waiters();
                    }
                }
                boot_guard.release();
                break decision;
            };
            match pop_decision {
                PopDecision::Run(u) => {
                    let q = queue.lock().await;
                    let adopted = q.non_isolated_conftests_for_paths(&u.paths);
                    worker.loaded_subdir_conftests.extend(adopted);
                    let positions = q.shard_positions(&u);
                    let collection = q.unit_collection(&u);
                    let requires_proactive_clean =
                        q.unit_requires_proactive_clean_django_worker(&u);
                    (
                        u,
                        positions,
                        collection,
                        requires_proactive_clean,
                        None,
                        false,
                    )
                }
                PopDecision::RecycleWorker => {
                    let Some(fresh_w) = recycle_slot_worker(
                        worker,
                        &spawn_spec,
                        &listener,
                        &queue,
                        &results,
                        &collect_errors,
                        &warning_store,
                        &failure_count,
                        maxfail,
                        &maxfail_notify,
                        ndjson,
                        &ndjson_emitted,
                        &audit_callback_flag,
                        trace,
                        &progress,
                        stdout_sink.clone(),
                        false,
                    )
                    .await
                    else {
                        return (None, stats);
                    };
                    worker = fresh_w;
                    pending_changed_paths.clear();
                    continue;
                }
                PopDecision::Done => break,
            }
        };
        did_work = true;
        let _busy_guard = progress.worker_busy_guard_for_unit(
            &worker.worker_id,
            unit.paths.first().map(String::as_str).unwrap_or(""),
        );

        // The flags only transition to true. Once any is set the
        // unified runner cannot store any results from this invocation.
        // Finish every test and every hook. A requested trace or a possible
        // cache hit always retains full observation.
        if trace
            && trace_for_seed_only
            && (dynamic_plugin_flag.load(Ordering::Acquire)
                || audit_callback_flag.load(Ordering::Acquire)
                || session_finalization_flag
                    .needs_results
                    .load(Ordering::Acquire))
        {
            trace = false;
            trace_backend_tracker.record(None);
        }
        let inventory_session = !collection.inventory_splits.is_empty();
        let unit_all_tainted = trace
            && !inventory_session
            && untraced_tainted_files.as_ref().is_some_and(|set| {
                !unit.paths.is_empty() && unit.paths.iter().all(|p| set.contains(p))
            });
        let needs_django_recycle = !collect_only
            && !inventory_session
            && unit_requires_proactive_clean_django
            && worker.ran_transactional_django;
        let needs_trace_recycle = trace && !unit_all_tainted && worker.ran_untraced_unit;
        // Never execute a traced cacheable unit on a worker that previously ran
        // untraced code (which could have populated memoized dependency caches),
        // and proactively recycle a flushed worker before a statically known
        // ordinary (`Tier 0`) or likely-mixed (`Tier 1`) Django DB unit (eliminating
        // wasted double-collection while preventing sibling thundering-herd recycles).
        if needs_trace_recycle || needs_django_recycle {
            let hold_for_clean_django = needs_django_recycle && !needs_trace_recycle;
            let post_recycle_flushed = if hold_for_clean_django {
                unit.has_transactional_django_db
            } else {
                false
            };
            let held_unit = if hold_for_clean_django {
                Some(unit)
            } else {
                queue.lock().await.push_front(unit);
                None
            };
            let Some(fresh_w) = recycle_slot_worker(
                worker,
                &spawn_spec,
                &listener,
                &queue,
                &results,
                &collect_errors,
                &warning_store,
                &failure_count,
                maxfail,
                &maxfail_notify,
                ndjson,
                &ndjson_emitted,
                &audit_callback_flag,
                trace,
                &progress,
                stdout_sink.clone(),
                post_recycle_flushed,
            )
            .await
            else {
                if let Some(u) = held_unit {
                    queue.lock().await.push_front(u);
                }
                return (None, stats);
            };
            worker = fresh_w;
            did_work = false;
            pending_changed_paths.clear();
            sent_reflect_lines =
                boot_reflect_lines_match(&worker, &spawn_spec, reflect_symbol_lines.as_deref());
            if let Some(u) = held_unit {
                pending_clean_retry = Some(PendingCleanDjangoRetry {
                    unit: u,
                    shard_positions,
                    collection,
                    checks: None,
                });
            }
            continue;
        }
        let prev_flushed_django = worker.ran_transactional_django;
        let unit_trace = trace && !unit_all_tainted;
        if trace && !unit_trace {
            worker.ran_untraced_unit = true;
        }
        let changed_to_send = std::mem::take(&mut pending_changed_paths);
        for p in &changed_to_send {
            worker.warm_files.remove(p);
        }
        // In daemon mode, `worker.sandbox.cov_data_file` is `None`; append `.g<generation>` so a
        // recycled or respawned worker writes to a fresh shard instead of overwriting prior passing coverage.
        let unit_cov = resolve_worker_unit_cov_file(&worker, run_cov_shard_dir.as_deref());
        let unit_maxfail = if reruns == 0 {
            maxfail.map(|limit| {
                let remaining = limit.saturating_sub(failure_count.load(Ordering::Acquire));
                u32::try_from(remaining.max(1)).unwrap_or(u32::MAX)
            })
        } else {
            None
        };
        let unit_reflect_lines = if !sent_reflect_lines || !changed_to_send.is_empty() {
            sent_reflect_lines = true;
            reflect_symbol_lines.as_deref().cloned().map(Box::new)
        } else {
            None
        };
        let cmd = WorkerCommand::RunUnit {
            unit_id: unit.unit_id.clone(),
            paths: unit.paths.clone(),
            markers: markers.clone(),
            keyword: keyword.clone(),
            shard_index: unit.shard_index,
            shard_total: unit.shard_total,
            shard_positions: shard_positions.clone(),
            explicit_nodeids: unit.explicit_nodeids.clone().map(Box::new),
            exclude_nodeids: unit.exclude_nodeids.clone().map(Box::new),
            fast_path,
            changed_paths: changed_to_send,
            trace: unit_trace,
            trace_granularity: trace_granularity.clone(),
            trace_symbols,
            reflect_symbol_lines: unit_reflect_lines,
            cov_data_file: unit_cov.map(Box::new),
            cov_filters: Box::new(cov_filters.clone()),
            maxfail: unit_maxfail,
            collect_only,
            speculative_custom_paths: (!unit.speculative_custom_paths.is_empty())
                .then(|| Box::new(unit.speculative_custom_paths.clone())),
            explicit_init_paths: unit_explicit_init_paths(
                explicit_init_paths.as_deref().map(Vec::as_slice),
                &unit.paths,
            )
            .map(Box::new),
        };

        let mut checks = if let Some(saved) = reused_checks {
            saved
        } else {
            match &item_checks {
                Some(pending)
                    if unit_trace
                        && stats.restarts == 0
                        && !worker.tainted_dynamic_plugin
                        && worker.unverified_audit_callback == Some(false) =>
                {
                    pending.lock().await.take_unit(&unit)
                }
                _ => BTreeMap::new(),
            }
        };
        let mut poll_seed_veto = unit_trace && poll_seed_veto && !inventory_session;
        let mut dispatch = crate::scheduler::InventorySession::default();
        let wire = CheckedRunUnit {
            testrun_uid: &testrun_uid,
            command: &cmd,
            trace_for_seed_only,
            poll_seed_veto,
            item_checks: &checks,
            collection: &collection,
        };
        if let Err(send_err) = worker.send_wire(&wire).await {
            queue.lock().await.push_front(unit);
            if !try_respawn(
                &mut worker,
                &mut stats,
                &spawn_spec,
                &listener,
                &send_err.to_string(),
                stdout_sink.clone(),
            )
            .await
            {
                worker_alive = false;
                queue.lock().await.unregister_worker_slot(worker.slot_index);
                break;
            }
            did_work = false;
            sent_reflect_lines =
                boot_reflect_lines_match(&worker, &spawn_spec, reflect_symbol_lines.as_deref());
            queue.lock().await.register_worker_slot(
                worker.slot_index,
                worker.lane,
                BTreeSet::new(),
                false,
                false,
            );
            continue;
        }

        let mut collected_nodeids: Vec<String> = Vec::new();
        let mut completed_nodeids: HashSet<String> = HashSet::new();
        // Check the backend even when every offered item was a hit and no
        // fresh trace was emitted. A different unit cannot attest for this one.
        let mut unit_needs_backend = false;
        let mut unit_failures_to_verify: Vec<String> = Vec::new();
        let mut current_test: Option<String> = None;
        let mut unit_finished = false;
        let mut unit_done_ok = false;
        let mut needs_clean_django_recycle = false;
        let mut fault_kind: Option<(&'static str, String)> = None;
        let mut hit_maxfail_locally = false;
        let mut cancelled_by_sibling = false;

        let collect_deadline = Duration::from_secs(timeout_secs.saturating_mul(2).max(2));
        let test_deadline = Duration::from_secs(timeout_secs);

        while !unit_finished {
            let cancel_on_maxfail = !hit_maxfail_locally && !collect_only && maxfail.is_some();
            let notified = maxfail_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if abort_flag.load(Ordering::Acquire)
                || (cancel_on_maxfail && maxfail_reached(&failure_count, maxfail))
            {
                cancelled_by_sibling = true;
                break;
            }

            let deadline = if hit_maxfail_locally {
                Duration::from_secs(2).min(test_deadline)
            } else if current_test.is_some() {
                test_deadline
            } else {
                collect_deadline
            };

            let read_res = tokio::select! {
                res = tokio::time::timeout(deadline, worker.read_event()) => res,
                () = &mut notified => {
                    if abort_flag.load(Ordering::Acquire)
                        || (cancel_on_maxfail && maxfail_reached(&failure_count, maxfail))
                    {
                        cancelled_by_sibling = true;
                        break;
                    }
                    continue;
                }
            };

            if worker.unverified_audit_callback == Some(true) {
                audit_callback_flag.store(true, Ordering::Release);
            }
            match read_res {
                Ok(Ok(Some(ev))) => match ev {
                    request @ (WorkerEvent::InventoryReady { .. }
                    | WorkerEvent::InventoryNext { .. }) => {
                        if let WorkerEvent::InventoryReady { item_count, .. } = &request
                            && unit.retry_attempt == 0
                        {
                            // Each replica sees every item. Replace estimates once with equal
                            // shares of the known total, regardless of who executes each job.
                            let share = item_count / unit.shard_total
                                + usize::from(unit.shard_index < item_count % unit.shard_total);
                            progress.collected(&unit.unit_id, share);
                        }
                        let assignment = {
                            let mut q = queue.lock().await;
                            q.inventory
                                .as_mut()
                                .filter(|_| inventory_session && current_test.is_none())
                                .and_then(|plan| dispatch.assign(plan, &unit.unit_id, request))
                        };
                        let (jobs, last) = if let Some(batch) = assignment {
                            batch
                        } else {
                            let message =
                                "workers collected different test inventories before partitioning";
                            let mut errors = collect_errors.lock().await;
                            if !errors.iter().any(|err| err == message) {
                                errors.push(message.to_owned());
                                record_failure_and_notify(
                                    &failure_count,
                                    maxfail,
                                    &maxfail_notify,
                                    1,
                                );
                            }
                            let mut q = queue.lock().await;
                            dispatch.reject(q.inventory.as_mut())
                        };
                        let reply = serde_json::json!({
                            "cmd": "assign_inventory",
                            "unit_id": unit.unit_id,
                            "jobs": jobs,
                            "final": last,
                        });
                        if let Err(err) = worker.send_wire(&reply).await {
                            fault_kind =
                                Some(("crashed", format!("inventory dispatch failed: {err}")));
                            break;
                        }
                    }
                    WorkerEvent::UnitNeedsCleanDjangoWorker {
                        unit_id,
                        rejected_jobs,
                        ..
                    } => {
                        if inventory_session {
                            let accepted = unit_id == unit.unit_id
                                && current_test.is_none()
                                && !rejected_jobs.is_empty()
                                && {
                                    let mut q = queue.lock().await;
                                    q.inventory.as_mut().is_some_and(|plan| {
                                        dispatch.reject_for_clean_worker(plan, &rejected_jobs)
                                    })
                                };
                            if !accepted {
                                fault_kind = Some((
                                    "crashed",
                                    "unexpected clean-django inventory rejection".to_owned(),
                                ));
                                break;
                            }
                            worker.ran_transactional_django = true;
                        } else {
                            if unit_id != unit.unit_id
                                || current_test.is_some()
                                || !collected_nodeids.is_empty()
                                || is_clean_django_retry
                            {
                                fault_kind = Some((
                                    "crashed",
                                    "unexpected clean-django worker recycle request".to_owned(),
                                ));
                                break;
                            }
                            worker.ran_transactional_django = true;
                            needs_clean_django_recycle = true;
                            unit_finished = true;
                        }
                    }
                    WorkerEvent::Warnings {
                        warnings,
                        dropped,
                        suppressed,
                    } => {
                        warning_store.lock().await.record_unit(
                            warnings,
                            dropped,
                            suppressed,
                            inventory_session,
                        );
                    }
                    WorkerEvent::DynamicPluginRegistered => {
                        // This unit may still have many items to run. Veto cache
                        // publication before other workers take their next unit.
                        dynamic_plugin_flag.store(true, Ordering::Release);
                        worker.tainted_dynamic_plugin = true;
                        trace_backend_tracker.record(None);
                        checks.clear();
                    }
                    WorkerEvent::UnitCollected {
                        unit_id,
                        inventory_digest,
                        nodeids,
                        deselected,
                        collect_ms,
                        collection_skips,
                        empty_files,
                        zero_test_files,
                        dynamic_plugin_registered,
                        ..
                    } => {
                        if inventory_session
                            && (unit_id != unit.unit_id || !dispatch.acknowledge(inventory_digest))
                        {
                            fault_kind = Some(("crashed", "unexpected inventory batch".to_owned()));
                            break;
                        }
                        if unit_id != unit.unit_id || !collected_nodeids.is_empty() {
                            checks.clear();
                        }
                        stats.collect_ms += collect_ms;
                        if !collection_skips.is_empty() {
                            collect_skips.lock().await.extend(collection_skips);
                        }
                        if !inventory_session || unit.retry_attempt == 0 {
                            deselected_counter.fetch_add(deselected, Ordering::Relaxed);
                        }
                        if dynamic_plugin_registered {
                            dynamic_plugin_flag.store(true, Ordering::Release);
                            worker.tainted_dynamic_plugin = true;
                            queue.lock().await.register_worker_slot(
                                worker.slot_index,
                                worker.lane,
                                worker.loaded_subdir_conftests.clone(),
                                true,
                                worker.ran_transactional_django,
                            );
                        }
                        if !empty_files.is_empty() {
                            empty_files_store.lock().await.extend(empty_files);
                        }
                        if !zero_test_files.is_empty() {
                            zero_test_files_store.lock().await.extend(zero_test_files);
                        }
                        if !inventory_session {
                            progress.collected(&unit.unit_id, nodeids.len());
                        }
                        if collect_only && !nodeids.is_empty() {
                            collected_store.lock().await.extend(nodeids.iter().cloned());
                        }
                        collected_nodeids.extend(nodeids);
                    }
                    WorkerEvent::UnitCollectError {
                        collect_ms,
                        error,
                        additional_errors,
                        collection_skips,
                        dynamic_plugin_registered,
                        ..
                    } => {
                        stats.collect_ms += collect_ms;
                        if !collection_skips.is_empty() {
                            collect_skips.lock().await.extend(collection_skips);
                        }
                        if dynamic_plugin_registered {
                            dynamic_plugin_flag.store(true, Ordering::Release);
                            worker.tainted_dynamic_plugin = true;
                            queue.lock().await.register_worker_slot(
                                worker.slot_index,
                                worker.lane,
                                worker.loaded_subdir_conftests.clone(),
                                true,
                                worker.ran_transactional_django,
                            );
                        }
                        let added = {
                            let mut errors = collect_errors.lock().await;
                            let before = errors.len();
                            for message in std::iter::once(error).chain(additional_errors) {
                                if unit.shard_total == 1 || !errors.contains(&message) {
                                    errors.push(message);
                                }
                            }
                            errors.len() - before
                        };
                        if added > 0
                            && record_failure_and_notify(
                                &failure_count,
                                maxfail,
                                &maxfail_notify,
                                added,
                            )
                        {
                            hit_maxfail_locally = true;
                        }
                        progress.collected(&unit.unit_id, 0);
                        for _ in 0..added {
                            progress.on_collection_error();
                        }
                        progress.on_unit_finished();
                        unit_finished = true;
                    }
                    WorkerEvent::TestStart { unit_id, nodeid } => {
                        if unit_id != unit.unit_id || current_test.is_some() {
                            checks.clear();
                        }
                        progress.on_worker_test_started(&worker.worker_id, &nodeid);
                        current_test = Some(nodeid);
                    }
                    hit @ WorkerEvent::TestResult {
                        outcome: TestOutcome::Cached,
                        ..
                    } if !valid_worker_hit(
                        &hit,
                        &unit.unit_id,
                        &checks,
                        &collected_nodeids,
                        current_test.as_deref(),
                        &completed_nodeids,
                    ) =>
                    {
                        fault_kind = Some((
                            "crashed",
                            "worker returned an unverified cache hit".to_owned(),
                        ));
                        break;
                    }
                    WorkerEvent::TestResult {
                        nodeid,
                        outcome,
                        setup_ms,
                        call_ms,
                        teardown_ms,
                        fast_path: used_fp,
                        longrepr,
                        trace: maybe_trace,
                        ..
                    } => {
                        let total_ms = round3(setup_ms + call_ms + teardown_ms);
                        current_test = None;
                        completed_nodeids.insert(nodeid.clone());
                        stats.exec_ms += total_ms;
                        if outcome == TestOutcome::Cached {
                            unit_needs_backend = true;
                        } else {
                            stats.tests_run += 1;
                            if used_fp {
                                stats.fast_path_tests += 1;
                            }
                        }
                        if let Some(tr) = maybe_trace {
                            unit_needs_backend = true;
                            traces.lock().await.push(*tr);
                        }
                        let defer_result =
                            reruns > 0 && outcome.is_failure() && outcome != TestOutcome::TimedOut;
                        progress.on_worker_result_event(
                            outcome,
                            &nodeid,
                            total_ms,
                            &worker.worker_id,
                            used_fp,
                            defer_result,
                            false,
                        );
                        if ndjson && !defer_result {
                            ndjson_emitted.lock().await.insert(nodeid.clone());
                            emit_stream(&StreamEvent::TestFinished {
                                nodeid: nodeid.clone(),
                                outcome,
                                duration_ms: total_ms,
                                worker_id: worker.worker_id.clone(),
                                fast_path: used_fp,
                            });
                        }
                        if outcome.is_failure() {
                            if reruns == 0 || outcome == TestOutcome::TimedOut {
                                if record_failure_and_notify(
                                    &failure_count,
                                    maxfail,
                                    &maxfail_notify,
                                    1,
                                ) {
                                    hit_maxfail_locally = true;
                                }
                            } else if maxfail.is_some() {
                                unit_failures_to_verify.push(nodeid.clone());
                            }
                        }
                        results.lock().await.push(TestRecord {
                            nodeid,
                            outcome,
                            setup_ms,
                            call_ms,
                            teardown_ms,
                            total_ms,
                            worker_id: worker.worker_id.clone(),
                            lane: worker.lane,
                            fast_path: used_fp,
                            attempts: u32::from(outcome != TestOutcome::Cached),
                            longrepr,
                        });
                    }
                    WorkerEvent::UnitDone {
                        unit_id,
                        db_setup_ms,
                        db_template_hit,
                        db_template_hits,
                        dynamic_plugin_registered,
                        trace_backend,
                        collected_shared_reflection,
                        collection_reflection_paths,
                        untraced_monitoring_suspended,
                        ..
                    } => {
                        if dispatch.awaiting_ack() {
                            fault_kind =
                                Some(("crashed", "unacknowledged inventory assignment".to_owned()));
                            break;
                        }
                        if untraced_monitoring_suspended {
                            worker.ran_untraced_unit = true;
                        }
                        if unit_trace && unit_needs_backend {
                            trace_backend_tracker.record(if unit_id == unit.unit_id {
                                trace_backend.as_deref()
                            } else {
                                None
                            });
                            if collected_shared_reflection {
                                // Use only complete, in-batch recommendations. Legacy
                                // workers and unowned events retain the entire batch.
                                let owners = if !collection_reflection_paths.is_empty()
                                    && collection_reflection_paths
                                        .iter()
                                        .all(|path| unit.paths.contains(path))
                                {
                                    &collection_reflection_paths
                                } else {
                                    &unit.paths
                                };
                                queue
                                    .lock()
                                    .await
                                    .observed_collection_reflection
                                    .extend(owners.iter().cloned());
                            }
                        }
                        if dynamic_plugin_registered {
                            dynamic_plugin_flag.store(true, Ordering::Release);
                            worker.tainted_dynamic_plugin = true;
                            queue.lock().await.register_worker_slot(
                                worker.slot_index,
                                worker.lane,
                                worker.loaded_subdir_conftests.clone(),
                                true,
                                worker.ran_transactional_django,
                            );
                        }
                        for p in &unit.paths {
                            worker.warm_files.insert(p.clone());
                        }
                        stats.units_run += 1;
                        stats.db_setup_ms += db_setup_ms;
                        let hit_delta = if db_template_hits > 0 {
                            db_template_hits
                        } else if db_setup_ms > 0.0 && db_template_hit {
                            1
                        } else {
                            0
                        };
                        stats.db_template_hits += hit_delta;
                        if !inventory_session {
                            progress.on_unit_finished();
                        }
                        let predicted_flushed =
                            prev_flushed_django || unit.has_transactional_django_db;
                        if worker.ran_transactional_django != predicted_flushed {
                            queue.lock().await.set_worker_slot_flushed_django_db(
                                worker.slot_index,
                                worker.ran_transactional_django,
                            );
                        }
                        unit_done_ok = true;
                        unit_finished = true;
                    }
                    WorkerEvent::SessionFinalizationRequired
                    | WorkerEvent::SessionFinalizationRequested => {
                        session_finalization_flag
                            .record(matches!(ev, WorkerEvent::SessionFinalizationRequired));
                    }
                    WorkerEvent::WorkerError { message } => {
                        collect_errors.lock().await.push(message);
                        if record_failure_and_notify(&failure_count, maxfail, &maxfail_notify, 1) {
                            hit_maxfail_locally = true;
                        }
                        progress.collected(&unit.unit_id, 0);
                        progress.on_collection_error();
                        if inventory_session
                            && let Some(plan) = queue.lock().await.inventory.as_mut()
                        {
                            dispatch.release_clean(plan);
                        }
                        progress.on_unit_finished();
                        unit_finished = true;
                    }
                    _ => {}
                },
                Ok(Ok(None)) => {
                    let msg = worker
                        .crash_diagnostic(format!(
                            "worker {} terminated unexpectedly (EOF)",
                            worker.worker_id
                        ))
                        .await;
                    fault_kind = Some(("crashed", msg));
                    break;
                }
                Ok(Err(err)) => {
                    let msg = worker
                        .crash_diagnostic(format!("worker protocol error: {err}"))
                        .await;
                    fault_kind = Some(("crashed", msg));
                    break;
                }
                Err(_) => {
                    if hit_maxfail_locally {
                        cancelled_by_sibling = true;
                        break;
                    }
                    let msg = match &current_test {
                        Some(nid) => format!(
                            "test `{nid}` exceeded hard watchdog timeout of {timeout_secs}s on worker {}",
                            worker.worker_id
                        ),
                        None => format!(
                            "unit `{}` exceeded collection watchdog timeout of {}s on worker {}",
                            unit.paths.join(","),
                            collect_deadline.as_secs(),
                            worker.worker_id
                        ),
                    };
                    fault_kind = Some(("timed_out", msg));
                    break;
                }
            }
            if poll_seed_veto
                && !unit_finished
                && !worker.tainted_dynamic_plugin
                && !collected_nodeids.is_empty()
                && (dynamic_plugin_flag.load(Ordering::Acquire)
                    || audit_callback_flag.load(Ordering::Acquire)
                    || session_finalization_flag
                        .needs_results
                        .load(Ordering::Acquire))
            {
                // Give a peer already running a long unit the same veto as
                // the next dispatch. No acknowledgement or per-test wait.
                poll_seed_veto = false;
                if worker.send_cmd(&WorkerCommand::StopSeedTrace).await.is_ok() {
                    trace_backend_tracker.record(None);
                }
            }
        }

        if unit_trace && unit_needs_backend && !unit_finished {
            trace_backend_tracker.record(None);
        }

        if trace && (cancelled_by_sibling || fault_kind.is_some()) {
            audit_callback_flag.store(true, Ordering::Release);
        }

        if cancelled_by_sibling {
            if inventory_session && let Some(plan) = queue.lock().await.inventory.as_mut() {
                dispatch.release_clean(plan);
            }
            worker.hard_kill().await;
            worker_alive = false;
            break;
        }

        if needs_clean_django_recycle {
            let Some(fresh_w) = recycle_slot_worker(
                worker,
                &spawn_spec,
                &listener,
                &queue,
                &results,
                &collect_errors,
                &warning_store,
                &failure_count,
                maxfail,
                &maxfail_notify,
                ndjson,
                &ndjson_emitted,
                &audit_callback_flag,
                trace,
                &progress,
                stdout_sink.clone(),
                unit.has_transactional_django_db,
            )
            .await
            else {
                if let Some(ref pending) = item_checks
                    && !checks.is_empty()
                {
                    pending.lock().await.restore(checks);
                }
                queue.lock().await.push_front(unit);
                return (None, stats);
            };
            worker = fresh_w;
            did_work = false;
            pending_changed_paths.clear();
            sent_reflect_lines =
                boot_reflect_lines_match(&worker, &spawn_spec, reflect_symbol_lines.as_deref());
            pending_clean_retry = Some(PendingCleanDjangoRetry {
                unit,
                shard_positions,
                collection,
                checks: Some(checks),
            });
            continue;
        }

        if let Some((kind, reason)) = fault_kind {
            worker.hard_kill().await;

            // A lost transfer after claiming work cannot be safely recovered by
            // re-running the entire replica, which could execute a sibling twice.
            let blamed = current_test.clone();
            let recover_collection = !dispatch.awaiting_ack()
                && blamed.is_none()
                && collected_nodeids.is_empty()
                && unit.paths.len() > 1
                && unit.retry_attempt < 8
                && !maxfail_reached(&failure_count, maxfail);
            let grouped = recover_collection && queue.lock().await.has_worker_group(&unit.paths);
            let mut requeued_paths = 0usize;
            if let Some(ref culprit_nodeid) = blamed {
                let outcome = if kind == "timed_out" {
                    TestOutcome::TimedOut
                } else {
                    TestOutcome::Crashed
                };
                completed_nodeids.insert(culprit_nodeid.clone());
                let dur = if kind == "timed_out" {
                    (timeout_secs as f64) * 1000.0
                } else {
                    0.0
                };
                if kind == "timed_out" || reruns == 0 {
                    record_failure_and_notify(&failure_count, maxfail, &maxfail_notify, 1);
                } else if maxfail.is_some() {
                    unit_failures_to_verify.push(culprit_nodeid.clone());
                }
                progress.on_worker_result_event(
                    outcome,
                    culprit_nodeid,
                    dur,
                    &worker.worker_id,
                    false,
                    reruns > 0 && outcome != TestOutcome::TimedOut,
                    false,
                );
                results.lock().await.push(TestRecord {
                    nodeid: culprit_nodeid.clone(),
                    outcome,
                    setup_ms: 0.0,
                    call_ms: dur,
                    teardown_ms: 0.0,
                    total_ms: dur,
                    worker_id: worker.worker_id.clone(),
                    lane: worker.lane,
                    fast_path: false,
                    attempts: 1,
                    longrepr: Some(reason.clone()),
                });
            } else if grouped && unit.retry_attempt == 0 {
                // Retry a transient collection fault once without splitting the worker group.
                let rseq = recovery_seq.fetch_add(1, Ordering::Relaxed);
                let retry = WorkUnit {
                    unit_id: format!("recover-{rseq:04}"),
                    retry_attempt: 1,
                    priority: true,
                    ..unit.clone()
                };
                requeued_paths = retry.paths.len();
                progress.replace_pending(&unit.unit_id, std::slice::from_ref(&retry.unit_id));
                queue.lock().await.push_front(retry);
            } else if recover_collection && !grouped {
                // Pre-`UnitCollected` crash/timeout on a multi-file batch: bisect and requeue both
                // halves so healthy sibling files still execute and the single crashing file is
                // isolated cleanly instead of silently dropping siblings.
                let mid = unit.paths.len() / 2;
                let left_paths = unit.paths[..mid].to_vec();
                let right_paths = unit.paths[mid..].to_vec();
                let mut q = queue.lock().await;
                let mut replacements = Vec::with_capacity(2);
                for half_paths in [right_paths, left_paths] {
                    let half_explicit =
                        filter_nodeids_for_paths(unit.explicit_nodeids.as_ref(), &half_paths);
                    if unit.explicit_nodeids.is_some() && half_explicit.is_none() {
                        continue;
                    }
                    let half_exclude =
                        filter_nodeids_for_paths(unit.exclude_nodeids.as_ref(), &half_paths);
                    let half_speculative: Vec<String> = unit
                        .speculative_custom_paths
                        .iter()
                        .filter(|p| half_paths.contains(p))
                        .cloned()
                        .collect();
                    let rseq = recovery_seq.fetch_add(1, Ordering::Relaxed);
                    requeued_paths += half_paths.len();
                    replacements.push(format!("bisect-{rseq:04}"));
                    let half_transactional = q.paths_have_transactional_django_db(&half_paths)
                        || (unit.has_transactional_django_db
                            && !q.has_transactional_django_metadata());
                    let half_likely_mixed = q.paths_likely_mixed_django_db(&half_paths)
                        || (unit.likely_mixed_django_db && !q.has_transactional_django_metadata());
                    q.push_front(WorkUnit {
                        unit_id: format!("bisect-{rseq:04}"),
                        lane: unit.lane,
                        paths: half_paths,
                        shard_index: 0,
                        shard_total: 1,
                        explicit_nodeids: half_explicit,
                        exclude_nodeids: half_exclude,
                        estimated_ms: (unit.estimated_ms / 2.0).max(1.0),
                        retry_attempt: unit.retry_attempt + 1,
                        priority: true,
                        has_transactional_django_db: half_transactional,
                        likely_mixed_django_db: half_transactional && half_likely_mixed,
                        speculative_custom_paths: half_speculative,
                    });
                }
                progress.replace_pending(&unit.unit_id, &replacements);
            } else {
                progress.replace_pending(&unit.unit_id, &[]);
                let paths_label = unit.paths.join(",");
                let annotated =
                    if paths_label.is_empty() || reason.starts_with(&format!("{paths_label}: ")) {
                        reason.clone()
                    } else {
                        format!("{paths_label}: {reason}")
                    };
                collect_errors.lock().await.push(annotated);
                record_failure_and_notify(&failure_count, maxfail, &maxfail_notify, 1);
                progress.on_collection_error();
            }

            let remaining_nodeids: Vec<String> = collected_nodeids
                .into_iter()
                .filter(|nid| !completed_nodeids.contains(nid))
                .collect();
            let requeued_nodeids = if maxfail_reached(&failure_count, maxfail) {
                0
            } else {
                remaining_nodeids.len()
            };

            if requeued_nodeids > 0 {
                let rseq = recovery_seq.fetch_add(1, Ordering::Relaxed);
                queue.lock().await.push_front(WorkUnit {
                    unit_id: format!("recover-{rseq:04}"),
                    lane: unit.lane,
                    paths: unit.paths.clone(),
                    shard_index: 0,
                    shard_total: 1,
                    explicit_nodeids: Some(remaining_nodeids),
                    exclude_nodeids: None,
                    estimated_ms: unit.estimated_ms,
                    retry_attempt: unit.retry_attempt + 1,
                    priority: true,
                    has_transactional_django_db: unit.has_transactional_django_db,
                    likely_mixed_django_db: unit.likely_mixed_django_db,
                    speculative_custom_paths: unit.speculative_custom_paths.clone(),
                });
            }

            // A crashed session cannot request another batch. Keep its slot
            // available to drain unclaimed jobs even if every peer crashed.
            let resume_inventory = if inventory_session {
                let mut q = queue.lock().await;
                if blamed.is_some() && !maxfail_reached(&failure_count, maxfail) {
                    let resume = q
                        .inventory
                        .as_mut()
                        .is_some_and(|plan| dispatch.replace_crashed(plan));
                    if resume {
                        q.push_front(WorkUnit {
                            retry_attempt: unit.retry_attempt + 1,
                            priority: true,
                            ..unit.clone()
                        });
                    }
                    resume
                } else {
                    if let Some(plan) = q.inventory.as_mut() {
                        dispatch.release_clean(plan);
                    }
                    false
                }
            } else {
                false
            };
            let requeued_count = requeued_nodeids + requeued_paths + usize::from(resume_inventory);
            if requeued_count == 0 {
                // A failed worker cannot take its reserved unit while it
                // respawns, even if no part of its own work needs retrying.
                queue.lock().await.cancel_second_turns();
                progress.on_unit_finished();
            }

            progress.emit_worker_fault(&worker.worker_id, kind, blamed.clone(), requeued_count);
            if ndjson {
                emit_stream(&StreamEvent::WorkerFault {
                    worker_id: worker.worker_id.clone(),
                    kind: kind.to_owned(),
                    nodeid: blamed.clone(),
                    requeued: requeued_count,
                });
                if let Some(ref culprit_nodeid) = blamed
                    && !(reruns > 0 && kind != "timed_out")
                    && ndjson_emitted.lock().await.insert(culprit_nodeid.clone())
                {
                    let fault_outcome = if kind == "timed_out" {
                        TestOutcome::TimedOut
                    } else {
                        TestOutcome::Crashed
                    };
                    let fault_dur = if kind == "timed_out" {
                        (timeout_secs as f64) * 1000.0
                    } else {
                        0.0
                    };
                    emit_stream(&StreamEvent::TestFinished {
                        nodeid: culprit_nodeid.clone(),
                        outcome: fault_outcome,
                        duration_ms: fault_dur,
                        worker_id: worker.worker_id.clone(),
                        fast_path: false,
                    });
                }
            }

            if abort_flag.load(Ordering::Acquire)
                || (maxfail_reached(&failure_count, maxfail) && unit_failures_to_verify.is_empty())
                || !try_respawn(
                    &mut worker,
                    &mut stats,
                    &spawn_spec,
                    &listener,
                    &reason,
                    stdout_sink.clone(),
                )
                .await
            {
                worker_alive = false;
                queue.lock().await.unregister_worker_slot(worker.slot_index);
                if !unit_failures_to_verify.is_empty() {
                    record_failure_and_notify(
                        &failure_count,
                        maxfail,
                        &maxfail_notify,
                        unit_failures_to_verify.len(),
                    );
                }
                break;
            }
            did_work = false;
            sent_reflect_lines =
                boot_reflect_lines_match(&worker, &spawn_spec, reflect_symbol_lines.as_deref());
            queue.lock().await.register_worker_slot(
                worker.slot_index,
                worker.lane,
                BTreeSet::new(),
                false,
                false,
            );
        } else if inventory_session && unit_done_ok {
            // If this inventory session flushed Django DB state and additional ordinary/mixed
            // inventory jobs remain unclaimed, recycle into a fresh clean worker to drain them.
            let resume_clean = {
                let mut q = queue.lock().await;
                let can_resume = !abort_flag.load(Ordering::Acquire)
                    && !maxfail_reached(&failure_count, maxfail);
                let resume = if can_resume {
                    q.inventory
                        .as_mut()
                        .is_some_and(|plan| dispatch.finish(plan))
                } else {
                    if let Some(plan) = q.inventory.as_mut() {
                        dispatch.release_clean(plan);
                    }
                    false
                };
                if resume {
                    q.push_front(WorkUnit {
                        retry_attempt: unit.retry_attempt + 1,
                        priority: true,
                        ..unit.clone()
                    });
                }
                resume
            };
            if !resume_clean {
                progress.on_unit_finished();
            } else {
                let Some(fresh_w) = recycle_slot_worker(
                    worker,
                    &spawn_spec,
                    &listener,
                    &queue,
                    &results,
                    &collect_errors,
                    &warning_store,
                    &failure_count,
                    maxfail,
                    &maxfail_notify,
                    ndjson,
                    &ndjson_emitted,
                    &audit_callback_flag,
                    trace,
                    &progress,
                    stdout_sink.clone(),
                    false,
                )
                .await
                else {
                    return (None, stats);
                };
                worker = fresh_w;
                did_work = false;
                pending_changed_paths.clear();
                sent_reflect_lines =
                    boot_reflect_lines_match(&worker, &spawn_spec, reflect_symbol_lines.as_deref());
            }
        }

        // When both `--maxfail` and `--reruns` are active, verify this unit's failing tests
        // inline before dispatching further units so flakes that recover on rerun do not
        // prematurely trip `--maxfail`, while exhausted deterministic failures stop immediately.
        if maxfail.is_some() && reruns > 0 && !unit_failures_to_verify.is_empty() && worker_alive {
            let inventory = queue.lock().await.collection_inventory().cloned();
            let mut verify_by_file: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for nid in unit_failures_to_verify {
                let file = flake_retry_key(inventory.as_ref(), &nid);
                verify_by_file.entry(file).or_default().push(nid);
            }

            for (file, mut remaining) in verify_by_file {
                let file_verified_nodeids = remaining.clone();
                let mut retry_log = BTreeMap::new();
                for attempt in 1..=reruns {
                    if remaining.is_empty() || !worker_alive {
                        break;
                    }
                    let mut attempt_remaining = remaining.clone();
                    let mut sub_seq = 0usize;
                    let mut force_clean_django_rerun = false;
                    while !attempt_remaining.is_empty() && worker_alive {
                        sub_seq += 1;
                        let mut rerun_unit = WorkUnit {
                            unit_id: format!("ff-r{attempt}-s{sub_seq}"),
                            lane: worker.lane,
                            paths: inventory
                                .as_ref()
                                .map_or_else(|| vec![file.clone()], |u| u.paths.clone()),
                            shard_index: 0,
                            shard_total: 1,
                            explicit_nodeids: Some(attempt_remaining.clone()),
                            exclude_nodeids: None,
                            estimated_ms: 100.0,
                            retry_attempt: attempt,
                            priority: true,
                            has_transactional_django_db: false,
                            likely_mixed_django_db: false,
                            speculative_custom_paths: inventory
                                .as_ref()
                                .map(|u| u.speculative_custom_paths.clone())
                                .unwrap_or_default(),
                        };
                        let (
                            is_compat,
                            adopted_conftests,
                            collection,
                            rerun_is_transactional,
                            rerun_is_mixed,
                        ) = {
                            let q = queue.lock().await;
                            let rerun_is_transactional =
                                q.paths_have_transactional_django_db(&rerun_unit.paths);
                            let rerun_is_mixed = q.paths_likely_mixed_django_db(&rerun_unit.paths);
                            let rerun_needs_clean_django = q.paths_use_django_db(&rerun_unit.paths);
                            let proactive_clean = force_clean_django_rerun
                                || ((!rerun_is_transactional || rerun_is_mixed)
                                    && rerun_needs_clean_django);
                            let compat = worker_compatible_with_paths(
                                &worker.loaded_subdir_conftests,
                                worker.needs_recycle()
                                    || (proactive_clean && worker.ran_transactional_django),
                                &rerun_unit.paths,
                                q.file_conftest_scopes(),
                            );
                            let adopted = q.non_isolated_conftests_for_paths(&rerun_unit.paths);
                            (
                                compat,
                                adopted,
                                q.unit_collection(&rerun_unit),
                                rerun_is_transactional,
                                rerun_is_mixed,
                            )
                        };
                        rerun_unit.has_transactional_django_db = rerun_is_transactional;
                        rerun_unit.likely_mixed_django_db = rerun_is_mixed;
                        if !is_compat {
                            let Some(fresh_w) = recycle_slot_worker(
                                worker,
                                &spawn_spec,
                                &listener,
                                &queue,
                                &results,
                                &collect_errors,
                                &warning_store,
                                &failure_count,
                                maxfail,
                                &maxfail_notify,
                                ndjson,
                                &ndjson_emitted,
                                &audit_callback_flag,
                                trace,
                                &progress,
                                stdout_sink.clone(),
                                rerun_is_transactional,
                            )
                            .await
                            else {
                                record_failure_and_notify(
                                    &failure_count,
                                    maxfail,
                                    &maxfail_notify,
                                    remaining.len(),
                                );
                                return (None, stats);
                            };
                            worker = fresh_w;
                        }
                        if !adopted_conftests.is_empty() {
                            worker.loaded_subdir_conftests.extend(adopted_conftests);
                            queue.lock().await.register_worker_slot(
                                worker.slot_index,
                                worker.lane,
                                worker.loaded_subdir_conftests.clone(),
                                worker.needs_recycle(),
                                worker.ran_transactional_django || rerun_is_transactional,
                            );
                        }
                        let rerun_cov_file =
                            resolve_worker_unit_cov_file(&worker, run_cov_shard_dir.as_deref());
                        let rerun = run_single_unit_for_flake(
                            &testrun_uid,
                            &mut worker,
                            &rerun_unit,
                            &collection,
                            markers.as_deref(),
                            keyword.as_deref(),
                            timeout_secs,
                            fast_path,
                            trace,
                            &trace_granularity,
                            trace_symbols,
                            reflect_symbol_lines.as_deref(),
                            rerun_cov_file,
                            &cov_filters,
                            explicit_init_paths.as_deref().map(Vec::as_slice),
                        )
                        .await;
                        if rerun.flushed_django_db {
                            worker.ran_transactional_django = true;
                        }
                        if rerun.needs_clean_django_worker {
                            worker.ran_transactional_django = true;
                            if force_clean_django_rerun {
                                break;
                            }
                            force_clean_django_rerun = true;
                            continue;
                        }
                        if worker.unverified_audit_callback == Some(true)
                            || (trace && worker.unverified_audit_callback.is_none())
                        {
                            audit_callback_flag.store(true, Ordering::Release);
                        }
                        warning_store.lock().await.merge(rerun.warnings);
                        if rerun.dynamic_plugin_registered {
                            dynamic_plugin_flag.store(true, Ordering::Release);
                            worker.tainted_dynamic_plugin = true;
                            queue.lock().await.register_worker_slot(
                                worker.slot_index,
                                worker.lane,
                                worker.loaded_subdir_conftests.clone(),
                                true,
                                worker.ran_transactional_django,
                            );
                        }
                        if let Some(needs_results) = rerun.session_finalization {
                            session_finalization_flag.record(needs_results);
                        }
                        if !rerun.worker_errors.is_empty() {
                            collect_errors.lock().await.extend(rerun.worker_errors);
                        }

                        let mut handled: HashSet<String> = HashSet::new();
                        {
                            let mut res_guard = results.lock().await;
                            for (nid, out) in rerun.outcomes {
                                handled.insert(nid.clone());
                                if let Some(rec) = res_guard.iter_mut().find(|r| r.nodeid == nid) {
                                    rec.attempts += 1;
                                    if is_rerun_recovery(out) {
                                        rec.outcome = TestOutcome::Flaky;
                                        remaining.retain(|x| x != &nid);
                                    }
                                    progress.record_inline_retry(&mut retry_log, rec);
                                }
                            }
                        }
                        if !rerun.traces.is_empty() {
                            if trace {
                                trace_backend_tracker.record(rerun.trace_backend.as_deref());
                            }
                            traces.lock().await.extend(rerun.traces);
                        }

                        if rerun.worker_faulted {
                            if trace {
                                audit_callback_flag.store(true, Ordering::Release);
                            }
                            progress.emit_worker_fault(
                                &worker.worker_id,
                                rerun.fault_kind.unwrap_or("crashed"),
                                rerun.blamed_nodeid.clone(),
                                0,
                            );
                            if ndjson {
                                emit_stream(&StreamEvent::WorkerFault {
                                    worker_id: worker.worker_id.clone(),
                                    kind: rerun.fault_kind.unwrap_or("crashed").to_owned(),
                                    nodeid: rerun.blamed_nodeid.clone(),
                                    requeued: 0,
                                });
                            }
                            if let Some(ref blamed) = rerun.blamed_nodeid {
                                handled.insert(blamed.clone());
                                let mut res_guard = results.lock().await;
                                if let Some(rec) =
                                    res_guard.iter_mut().find(|r| r.nodeid == *blamed)
                                {
                                    rec.attempts += 1;
                                    if rerun.fault_kind == Some("timed_out") {
                                        rec.outcome = TestOutcome::TimedOut;
                                        remaining.retain(|x| x != blamed);
                                        record_failure_and_notify(
                                            &failure_count,
                                            maxfail,
                                            &maxfail_notify,
                                            1,
                                        );
                                    } else {
                                        rec.outcome = TestOutcome::Crashed;
                                    }
                                    progress.record_inline_retry(&mut retry_log, rec);
                                }
                            } else if let Some(first) = attempt_remaining.first() {
                                handled.insert(first.clone());
                            }
                            worker.hard_kill().await;
                            if !try_respawn(
                                &mut worker,
                                &mut stats,
                                &spawn_spec,
                                &listener,
                                "inline flake rerun fault",
                                stdout_sink.clone(),
                            )
                            .await
                            {
                                worker_alive = false;
                                queue.lock().await.unregister_worker_slot(worker.slot_index);
                                break;
                            }
                            sent_reflect_lines = boot_reflect_lines_match(
                                &worker,
                                &spawn_spec,
                                reflect_symbol_lines.as_deref(),
                            );
                            queue.lock().await.register_worker_slot(
                                worker.slot_index,
                                worker.lane,
                                BTreeSet::new(),
                                false,
                                false,
                            );
                            attempt_remaining.retain(|nid| !handled.contains(nid));
                        } else {
                            for p in &rerun_unit.paths {
                                worker.warm_files.insert(p.clone());
                            }
                            break;
                        }
                    }
                }

                // Publish each resolved retry once, outside the shared results lock.
                for (nodeid, (outcome, duration_ms)) in retry_log {
                    progress.on_worker_result_event(
                        outcome,
                        &nodeid,
                        duration_ms,
                        &worker.worker_id,
                        false,
                        false,
                        true,
                    );
                }

                if ndjson {
                    let res_guard = results.lock().await;
                    let mut emitted = ndjson_emitted.lock().await;
                    for nid in &file_verified_nodeids {
                        if emitted.insert(nid.clone())
                            && let Some(rec) = res_guard.iter().find(|r| &r.nodeid == nid)
                        {
                            emit_stream(&StreamEvent::TestFinished {
                                nodeid: rec.nodeid.clone(),
                                outcome: rec.outcome,
                                duration_ms: rec.total_ms,
                                worker_id: rec.worker_id.clone(),
                                fast_path: rec.fast_path,
                            });
                        }
                    }
                }

                if !remaining.is_empty() {
                    record_failure_and_notify(
                        &failure_count,
                        maxfail,
                        &maxfail_notify,
                        remaining.len(),
                    );
                }
            }
        }
    }

    if did_work || stats.units_run > 0 {
        stats.wall_active_ms = round3(active_t0.elapsed().as_secs_f64() * 1000.0);
    }
    stats.collect_ms = round3(stats.collect_ms);
    stats.db_setup_ms = round3(stats.db_setup_ms);
    stats.exec_ms = round3(stats.exec_ms);

    (worker_alive.then_some(worker), stats)
}

#[allow(clippy::too_many_arguments)]
async fn recycle_slot_worker(
    worker: LiveWorker,
    spawn_spec: &WorkerSpawnSpec,
    fallback_listener: &Arc<Mutex<TcpListener>>,
    queue: &Arc<Mutex<AffinityWorkQueue>>,
    results: &Arc<Mutex<Vec<TestRecord>>>,
    collect_errors: &Arc<Mutex<Vec<String>>>,
    warning_store: &Mutex<WarningSummary>,
    failure_count: &Arc<AtomicUsize>,
    maxfail: Option<usize>,
    maxfail_notify: &Arc<Notify>,
    ndjson: bool,
    ndjson_emitted: &Arc<Mutex<HashSet<String>>>,
    audit_callback_flag: &AtomicBool,
    trace: bool,
    progress: &LiveProgress,
    stdout_sink: Option<SharedStdoutSink>,
    post_recycle_flushed: bool,
) -> Option<LiveWorker> {
    let slot = worker.slot_index;
    let lane = worker.lane;
    // Advertise the target post-recycle clean/flushed state before shutting down and booting
    // the replacement so sibling flushed workers do not thundering-herd recycle for the same
    // remaining ordinary/mixed work.
    queue.lock().await.register_worker_slot(
        slot,
        lane,
        BTreeSet::new(),
        false,
        post_recycle_flushed,
    );
    let wid = worker.worker_id.clone();
    let wid_tag = if worker.generation == 0 {
        wid.clone()
    } else {
        format!("{wid}-g{}", worker.generation)
    };
    let prev_restarts = worker.restarts;
    let next_gen = worker.generation.saturating_add(1);
    let (shut_errs, audit_opaque, warnings) = worker.graceful_shutdown_with_audit().await;
    warning_store.lock().await.merge(warnings);
    if trace && audit_opaque {
        audit_callback_flag.store(true, Ordering::Release);
    }
    if !shut_errs.is_empty() {
        let mut guard = results.lock().await;
        for (idx, msg) in shut_errs.into_iter().enumerate() {
            let nodeid = if idx == 0 {
                format!("{SESSION_TEARDOWN_NODEID_PREFIX}{wid_tag}>")
            } else {
                format!("{SESSION_TEARDOWN_NODEID_PREFIX}{wid_tag}#{idx}>")
            };
            progress.emit_teardown_error(&nodeid, &wid);
            if ndjson {
                ndjson_emitted.lock().await.insert(nodeid.clone());
                emit_stream(&StreamEvent::TestFinished {
                    nodeid: nodeid.clone(),
                    outcome: TestOutcome::Error,
                    duration_ms: 0.0,
                    worker_id: wid.clone(),
                    fast_path: false,
                });
            }
            guard.push(TestRecord {
                nodeid,
                outcome: TestOutcome::Error,
                setup_ms: 0.0,
                call_ms: 0.0,
                teardown_ms: 0.0,
                total_ms: 0.0,
                worker_id: wid.clone(),
                lane,
                fast_path: false,
                attempts: 1,
                longrepr: Some(msg),
            });
            let _ = record_failure_and_notify(failure_count, maxfail, maxfail_notify, 1);
        }
    }
    let (rspec, rlst) = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => match l.local_addr() {
            Ok(addr) => {
                let mut s = spawn_spec.clone();
                s.port = addr.port();
                (s, Arc::new(Mutex::new(l)))
            }
            Err(_) => (spawn_spec.clone(), Arc::clone(fallback_listener)),
        },
        Err(_) => (spawn_spec.clone(), Arc::clone(fallback_listener)),
    };
    match spawn_worker_with_generation_and_sink(
        &rspec,
        &rlst,
        slot,
        lane,
        prev_restarts,
        next_gen,
        stdout_sink,
    )
    .await
    {
        Ok(new_w) => {
            queue.lock().await.register_worker_slot(
                slot,
                lane,
                BTreeSet::new(),
                false,
                post_recycle_flushed,
            );
            Some(new_w)
        }
        Err(err) => {
            queue.lock().await.unregister_worker_slot(slot);
            collect_errors
                .lock()
                .await
                .push(format!("worker {wid} recycle failed: {err}"));
            let _ = record_failure_and_notify(failure_count, maxfail, maxfail_notify, 1);
            None
        }
    }
}

async fn try_respawn(
    worker: &mut LiveWorker,
    stats: &mut WorkerStats,
    spawn_spec: &WorkerSpawnSpec,
    fallback_listener: &Arc<Mutex<TcpListener>>,
    _reason: &str,
    stdout_sink: Option<SharedStdoutSink>,
) -> bool {
    if worker.restarts >= MAX_RESTARTS_PER_SLOT {
        return false;
    }
    let next_restarts = worker.restarts + 1;
    let next_gen = worker.generation.saturating_add(1);
    // Bind a dedicated ephemeral loopback listener per respawn so concurrent worker respawns can
    // never steal each other's `Hello` handshake on a shared listener.
    let (respawn_spec, respawn_listener) = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => match l.local_addr() {
            Ok(addr) => {
                let mut spec = spawn_spec.clone();
                spec.port = addr.port();
                (spec, Arc::new(Mutex::new(l)))
            }
            Err(_) => (spawn_spec.clone(), Arc::clone(fallback_listener)),
        },
        Err(_) => (spawn_spec.clone(), Arc::clone(fallback_listener)),
    };
    match spawn_worker_with_generation_and_sink(
        &respawn_spec,
        &respawn_listener,
        worker.slot_index,
        worker.lane,
        next_restarts,
        next_gen,
        stdout_sink,
    )
    .await
    {
        Ok(new_w) => {
            stats.restarts += 1;
            *worker = new_w;
            true
        }
        Err(_) => false,
    }
}

// A complete collection is one retry group. Collect the same paths again for
// the hooks, but run only the explicit failed node IDs, without re-sharding.
fn flake_retry_key(inventory: Option<&WorkUnit>, nodeid: &str) -> String {
    inventory
        .and_then(|unit| unit.paths.first().cloned())
        .unwrap_or_else(|| nodeid.split("::").next().unwrap_or_default().to_owned())
}

struct FlakeRerunResult {
    outcomes: Vec<(String, TestOutcome)>,
    warnings: WarningSummary,
    traces: Vec<DynamicTestTrace>,
    worker_errors: Vec<String>,
    worker_faulted: bool,
    fault_kind: Option<&'static str>,
    blamed_nodeid: Option<String>,
    dynamic_plugin_registered: bool,
    session_finalization: Option<bool>,
    trace_backend: Option<String>,
    needs_clean_django_worker: bool,
    flushed_django_db: bool,
}

#[allow(clippy::too_many_arguments)]
async fn run_single_unit_for_flake(
    testrun_uid: &str,
    worker: &mut LiveWorker,
    unit: &WorkUnit,
    collection: &UnitCollection,
    markers: Option<&str>,
    keyword: Option<&str>,
    timeout_secs: u64,
    fast_path: bool,
    trace: bool,
    trace_granularity: &str,
    trace_symbols: bool,
    reflect_symbol_lines: Option<&BTreeMap<String, Vec<(u32, u32)>>>,
    cov_data_file: Option<String>,
    cov_filters: &CoverageFilterOptions,
    explicit_init_paths: Option<&[String]>,
) -> FlakeRerunResult {
    let mut res = FlakeRerunResult {
        outcomes: Vec::new(),
        warnings: WarningSummary::default(),
        traces: Vec::new(),
        worker_errors: Vec::new(),
        worker_faulted: false,
        fault_kind: None,
        blamed_nodeid: None,
        dynamic_plugin_registered: false,
        session_finalization: None,
        trace_backend: None,
        needs_clean_django_worker: false,
        flushed_django_db: false,
    };
    let cmd = WorkerCommand::RunUnit {
        unit_id: unit.unit_id.clone(),
        paths: unit.paths.clone(),
        markers: markers.map(str::to_owned),
        keyword: keyword.map(str::to_owned),
        shard_index: 0,
        shard_total: 1,
        shard_positions: Vec::new(),
        explicit_nodeids: unit.explicit_nodeids.clone().map(Box::new),
        exclude_nodeids: None,
        fast_path,
        changed_paths: Vec::new(),
        trace,
        trace_granularity: trace_granularity.to_owned(),
        trace_symbols,
        reflect_symbol_lines: reflect_symbol_lines.cloned().map(Box::new),
        cov_data_file: cov_data_file.map(Box::new),
        cov_filters: Box::new(cov_filters.clone()),
        maxfail: None,
        collect_only: false,
        speculative_custom_paths: (!unit.speculative_custom_paths.is_empty())
            .then(|| Box::new(unit.speculative_custom_paths.clone())),
        explicit_init_paths: unit_explicit_init_paths(explicit_init_paths, &unit.paths)
            .map(Box::new),
    };
    let wire = CheckedRunUnit {
        testrun_uid,
        command: &cmd,
        trace_for_seed_only: false,
        poll_seed_veto: false,
        item_checks: &BTreeMap::new(),
        collection,
    };
    if worker.send_wire(&wire).await.is_err() {
        res.worker_faulted = true;
        res.fault_kind = Some("crashed");
        return res;
    }
    let deadline = Duration::from_secs(timeout_secs);
    let mut current_test: Option<String> = None;
    loop {
        match tokio::time::timeout(deadline, worker.read_event()).await {
            Ok(Ok(Some(ev))) => match ev {
                WorkerEvent::Warnings {
                    warnings,
                    dropped,
                    suppressed,
                } => {
                    res.warnings.record(warnings, dropped, suppressed);
                }
                WorkerEvent::UnitCollected {
                    dynamic_plugin_registered,
                    ..
                } => {
                    if dynamic_plugin_registered {
                        res.dynamic_plugin_registered = true;
                    }
                }
                WorkerEvent::SessionFinalizationRequired
                | WorkerEvent::SessionFinalizationRequested => {
                    *res.session_finalization.get_or_insert(false) |=
                        matches!(ev, WorkerEvent::SessionFinalizationRequired);
                }
                WorkerEvent::TestStart { nodeid, .. } => {
                    current_test = Some(nodeid);
                }
                WorkerEvent::TestResult {
                    outcome: TestOutcome::Cached,
                    ..
                } => {
                    // Recovery never dispatches conditional checks.
                    res.worker_faulted = true;
                    res.fault_kind = Some("crashed");
                    res.blamed_nodeid = current_test;
                    break;
                }
                WorkerEvent::TestResult {
                    nodeid,
                    outcome,
                    trace: maybe_trace,
                    ..
                } => {
                    current_test = None;
                    res.outcomes.push((nodeid, outcome));
                    if let Some(tr) = maybe_trace {
                        res.traces.push(*tr);
                    }
                }
                WorkerEvent::UnitNeedsCleanDjangoWorker { .. } => {
                    res.needs_clean_django_worker = true;
                    break;
                }
                WorkerEvent::UnitDone {
                    dynamic_plugin_registered,
                    trace_backend,
                    flushed_django_db,
                    ..
                } => {
                    if dynamic_plugin_registered {
                        res.dynamic_plugin_registered = true;
                    }
                    res.trace_backend = trace_backend;
                    res.flushed_django_db = flushed_django_db;
                    break;
                }
                WorkerEvent::UnitCollectError {
                    dynamic_plugin_registered,
                    ..
                } => {
                    if dynamic_plugin_registered {
                        res.dynamic_plugin_registered = true;
                    }
                    break;
                }
                WorkerEvent::WorkerError { message } => {
                    res.worker_errors.push(message);
                    break;
                }
                _ => {}
            },
            Ok(Ok(None)) | Ok(Err(_)) => {
                res.worker_faulted = true;
                res.fault_kind = Some("crashed");
                res.blamed_nodeid = current_test;
                break;
            }
            Err(_) => {
                res.worker_faulted = true;
                res.fault_kind = Some("timed_out");
                res.blamed_nodeid = current_test;
                break;
            }
        }
    }
    res
}

fn map_to_project_root(project_root: &Path, canon_root: &Path, canon_path: &Path) -> PathBuf {
    if let Ok(rel) = canon_path.strip_prefix(canon_root) {
        if rel.as_os_str().is_empty() {
            project_root.to_path_buf()
        } else {
            project_root.join(rel)
        }
    } else {
        canon_path.to_path_buf()
    }
}

fn has_conftest_between(mut dir: &Path, stop_exclusive: &Path) -> bool {
    loop {
        if dir == stop_exclusive {
            return false;
        }
        if dir.join("conftest.py").is_file() {
            return true;
        }
        let Some(parent) = dir.parent() else {
            return false;
        };
        if !parent.starts_with(stop_exclusive) {
            return false;
        }
        dir = parent;
    }
}

fn find_non_conftest_anchor_file(start_dir: &Path, canon_root: &Path) -> Option<PathBuf> {
    const PREFERRED: &[&str] = &[
        "pyproject.toml",
        "pytest.ini",
        ".pytest.ini",
        "pytest.toml",
        ".pytest.toml",
        "setup.cfg",
        "tox.ini",
        ".pyrn.toml",
        "pyrn.toml",
    ];
    let mut cur = Some(start_dir);
    while let Some(dir) = cur {
        if !dir.starts_with(canon_root) {
            break;
        }
        for name in PREFERRED {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
        if let Ok(rd) = std::fs::read_dir(dir) {
            let mut candidates: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.file_name().is_none_or(|n| n != "conftest.py"))
                .collect();
            candidates.sort();
            if let Some(first) = candidates.into_iter().next() {
                return Some(first);
            }
        }
        if dir == canon_root {
            break;
        }
        cur = dir.parent();
    }
    None
}

/// Compute a non-directory file anchor strictly scoped to all targeted `files` (clamped inside
/// `project_root`) for pytest's `_prepareconfig` initial conftest seeding.
///
/// Returning a concrete file path (such as `<lca_conftest_dir>/conftest.py` or a targeted test
/// file) ensures pytest walks strictly upward to `project_root` — loading every shared ancestor
/// `conftest.py` while NEVER descending into unrelated child `test*` subdirectories and NEVER
/// falling back to `pyproject.toml` `testpaths`.
pub fn find_conftest_seed_dir(project_root: &Path, files: &[DiscoveredFile]) -> Option<PathBuf> {
    if files.is_empty() {
        return None;
    }

    let canon_root = clean_canonical_path(
        std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );

    let mut canon_files: Vec<PathBuf> = Vec::with_capacity(files.len());
    let mut parent_dirs: Vec<PathBuf> = Vec::with_capacity(files.len());
    for f in files {
        let abs = clean_canonical_path(
            std::fs::canonicalize(&f.abs_path).unwrap_or_else(|_| f.abs_path.clone()),
        );
        let parent = abs
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| canon_root.clone());
        canon_files.push(abs);
        parent_dirs.push(parent);
    }

    // Compute the lowest common ancestor directory across all targeted test files.
    let mut common_comps: Vec<std::path::Component<'_>> = parent_dirs[0].components().collect();
    for dir in &parent_dirs[1..] {
        let mut matched = 0usize;
        for (a, b) in common_comps.iter().zip(dir.components()) {
            if *a == b {
                matched += 1;
            } else {
                break;
            }
        }
        common_comps.truncate(matched);
    }
    let lca: PathBuf = common_comps.into_iter().collect();

    // Never walk above `project_root` or into unrelated sibling directories.
    let start_dir = if lca.starts_with(&canon_root) {
        lca
    } else {
        canon_root.clone()
    };

    let mut cur = Some(start_dir.as_path());
    while let Some(dir) = cur {
        if !dir.starts_with(&canon_root) {
            break;
        }
        let conftest = dir.join("conftest.py");
        if conftest.is_file() {
            return Some(map_to_project_root(project_root, &canon_root, &conftest));
        }
        if dir == canon_root {
            break;
        }
        cur = dir.parent();
    }

    // No `conftest.py` exists along `start_dir..=canon_root`. Return a concrete existing file
    // anchor so pytest neither falls back to `pyproject.toml` `testpaths` nor globs unrelated
    // child `test*` subdirectories under `start_dir`.
    // 1. Prefer a targeted file that has no lower `conftest.py` between its parent and `start_dir`.
    for (abs_file, parent) in canon_files.iter().zip(&parent_dirs) {
        if abs_file.is_file() && !has_conftest_between(parent, &start_dir) {
            return Some(map_to_project_root(project_root, &canon_root, abs_file));
        }
    }
    // 2. Otherwise prefer a non-`conftest.py` regular file in `start_dir..=canon_root` (e.g.
    // `pyproject.toml`) so leaf sibling `conftest.py` files are not preloaded onto every worker.
    if let Some(anchor) = find_non_conftest_anchor_file(&start_dir, &canon_root) {
        return Some(map_to_project_root(project_root, &canon_root, &anchor));
    }
    // 3. No shared ancestor `conftest.py`, no conftest-free targeted file, and no regular anchor
    // file exist along `start_dir..=canon_root`. Return `None` (never a leaf test file under a
    // sibling `conftest.py` and never a directory that globs child `test*/conftest.py`); worker
    // boot automatically supplies an isolated empty sandbox anchor file.
    None
}

/// Compute a repository-root seed anchor for persistent warm daemon worker startup.
/// Loads a root-level `conftest.py` if present, otherwise anchors on a non-`conftest.py` root
/// config/regular file (or `None` -> sandbox `_seed` anchor), NEVER unconditionally seeding
/// `tests/conftest.py`.
pub(crate) fn find_daemon_root_seed_anchor(project_root: &Path) -> Option<PathBuf> {
    let canon_root = clean_canonical_path(
        std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let root_conftest = canon_root.join("conftest.py");
    if root_conftest.is_file() {
        return Some(map_to_project_root(
            project_root,
            &canon_root,
            &root_conftest,
        ));
    }
    find_non_conftest_anchor_file(&canon_root, &canon_root)
        .map(|anchor| map_to_project_root(project_root, &canon_root, &anchor))
}

/// Internal message delivered to a task-scoped facade event observer without writing to stdout.
#[derive(Clone, Debug)]
pub(crate) enum FacadeStreamMsg {
    BackendSelected {
        backend: pyrn_core::BackendMode,
        reason: String,
        hybrid_lane: Option<crate::protocol::HybridLaneSummary>,
    },
    Stream(StreamEvent),
}

pub(crate) type StreamObserver = Arc<dyn Fn(FacadeStreamMsg) + Send + Sync>;

tokio::task_local! {
    static ACTIVE_STREAM_OBSERVER: StreamObserver;
}

pub(crate) async fn scope_stream_observer<F, T>(observer: StreamObserver, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    ACTIVE_STREAM_OBSERVER.scope(observer, fut).await
}

pub(crate) fn current_stream_observer() -> Option<StreamObserver> {
    ACTIVE_STREAM_OBSERVER.try_with(Arc::clone).ok()
}

pub(crate) fn has_active_stream_observer() -> bool {
    ACTIVE_STREAM_OBSERVER.try_with(|_| ()).is_ok()
}

pub(crate) fn emit_backend_selected(
    backend: pyrn_core::BackendMode,
    reason: impl Into<String>,
    hybrid_lane: Option<crate::protocol::HybridLaneSummary>,
) {
    let _ = ACTIVE_STREAM_OBSERVER.try_with(|observer| {
        observer(FacadeStreamMsg::BackendSelected {
            backend,
            reason: reason.into(),
            hybrid_lane,
        });
    });
}

pub fn emit_stream(ev: &StreamEvent) {
    if ACTIVE_STREAM_OBSERVER
        .try_with(|observer| observer(FacadeStreamMsg::Stream(ev.clone())))
        .is_ok()
    {
        return;
    }
    if let Ok(line) = serde_json::to_string(ev) {
        println!("{line}");
    }
}

#[must_use]
pub fn empty_report(
    mode: &str,
    role: SlotRole,
    tier: ConfidenceTier,
    workers_requested: usize,
    worker_limit_reason: &str,
    wall_ms: u64,
    discovery_ms: u64,
) -> RunReport {
    RunReport {
        mode: mode.to_owned(),
        role,
        tier,
        workers_requested,
        worker_limit_reason: worker_limit_reason.to_owned(),
        wall_ms,
        daemon_queue_ms: None,
        discovery_ms,
        pool_ready_ms: 0,
        tia_parse_ms: 0,
        tia_graph_ms: 0,
        trace_load_ms: 0,
        cas_lookup_ms: 0,
        cas_store_ms: 0,
        collect_total_ms: 0.0,
        db_setup_total_ms: 0.0,
        db_template_hits: 0,
        total_collected: 0,
        tests_selected: 0,
        tests_cached: 0,
        tests_tainted: 0,
        deselected: 0,
        passed: 0,
        failed: 0,
        skipped: 0,
        xfailed: 0,
        xpassed: 0,
        errors: 0,
        timed_out: 0,
        crashed: 0,
        flaky: 0,
        fast_path_tests: 0,
        full_pytest_tests: 0,
        worker_restarts: 0,
        coverage_file: None,
        coverage_term_report: None,
        coverage_reports: Vec::new(),
        coverage_threshold_error: None,
        collection_errors: Vec::new(),
        collection_skips: BTreeMap::new(),
        warnings: Vec::new(),
        warnings_dropped: 0,
        warnings_suppressed: false,
        verdict: ExecVerdict::Pass,
        exit_code: 0,
        worker_stats: Vec::new(),
        results: Vec::new(),
        collected_nodeids: Vec::new(),
        traces: Vec::new(),
        daemon_runtime_env_fp: None,
        daemon_marker_selection: None,
        daemon_startup_contract: None,
        daemon_startup_env: None,
        empty_collected_files: Vec::new(),
        zero_test_files: Vec::new(),
        empty_collection_cached: 0,
        dynamic_plugin_registered: false,
        unverified_audit_callback: false,
        trace_symbols_verified: false,
        trace_reflect_lines_verified: false,
        trace_getattr_ctx_verified: false,
        trace_cwd_abspath_verified: false,
        session_finalization_required: Some(false),
        schedule_diagnostics: None,
        bottlenecks: Vec::new(),
        hybrid_lane: None,
    }
}

/// Run post-merge `--cov-report` outputs and enforce `--cov-fail-under` (plus config-file
/// `[report] fail_under`) against `report`.
pub(crate) async fn apply_coverage_reports(
    cfg: &RunConfig,
    report: &mut RunReport,
    resolved_cov_config: Option<&Path>,
    parsed_reports: &[CoverageReportKind],
    fail_under: Option<f64>,
) -> Result<()> {
    if cfg.collect_only {
        return Ok(());
    }
    let Some(ref cov_file) = report.coverage_file else {
        if let Some(pct) = fail_under
            && report.total_collected > 0
        {
            report.coverage_threshold_error = Some(format!(
                "Coverage failure: no coverage data produced to satisfy --cov-fail-under={pct}"
            ));
            if report.exit_code == 0 {
                report.exit_code = 1;
            }
            if matches!(report.verdict, ExecVerdict::Pass | ExecVerdict::Flaky) {
                report.verdict = ExecVerdict::Failed;
            }
        }
        return Ok(());
    };

    let outcome = generate_coverage_reports_with_env(
        &cfg.python_exe,
        &cfg.project_root,
        Path::new(cov_file),
        resolved_cov_config,
        &cfg.cov_source,
        &cfg.cov_include,
        &cfg.cov_omit,
        parsed_reports,
        fail_under,
        &cfg.env_overrides,
    )
    .await?;

    report.coverage_term_report = outcome.term_report;
    report.coverage_reports = outcome.generated_reports;
    if let Some(err) = outcome.threshold_error {
        report.coverage_threshold_error = Some(err);
        if report.exit_code == 0 {
            report.exit_code = 1;
        }
        if matches!(report.verdict, ExecVerdict::Pass | ExecVerdict::Flaky) {
            report.verdict = ExecVerdict::Failed;
        }
    }
    Ok(())
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[cfg(all(test, unix))]
mod worker_group_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn item_checks_are_bounded_and_consumed_per_eligible_file() {
        let mut cfg = RunConfig {
            role: SlotRole::Verify,
            trace_granularity: "test".to_owned(),
            trace: true,
            trace_symbols: true,
            ..RunConfig::default()
        };
        let checks = BTreeMap::from([
            ("a.py::test_hit".to_owned(), "a".repeat(64)),
            ("a.py::test_new".to_owned(), "capture".to_owned()),
            ("a.py::test_excluded".to_owned(), "capture".to_owned()),
            ("a.py::test_bad".to_owned(), "A".repeat(64)),
            ("a.py::test_case[x]".to_owned(), "capture".to_owned()),
            ("b.py::test_other".to_owned(), "capture".to_owned()),
        ]);
        let mut pending = PendingItemChecks::prepare(&cfg, &checks).unwrap();
        let mut unit = WorkUnit {
            unit_id: "u".to_owned(),
            lane: ResourceLane::Hermetic,
            paths: vec!["a.py".to_owned()],
            shard_index: 0,
            shard_total: 2,
            explicit_nodeids: None,
            exclude_nodeids: Some(vec!["a.py::test_excluded".to_owned()]),
            estimated_ms: 1.0,
            retry_attempt: 0,
            priority: false,
            has_transactional_django_db: false,
            likely_mixed_django_db: false,
            speculative_custom_paths: Vec::new(),
        };
        assert!(pending.take_unit(&unit).is_empty());
        unit.shard_total = 1;
        assert_eq!(
            pending.take_unit(&unit),
            BTreeMap::from([
                ("a.py::test_hit".to_owned(), "a".repeat(64)),
                ("a.py::test_new".to_owned(), "capture".to_owned()),
            ])
        );
        assert!(pending.take_unit(&unit).is_empty());
        unit.paths = vec!["b.py".to_owned()];
        unit.retry_attempt = 1;
        assert!(pending.take_unit(&unit).is_empty());
        let too_many = (0..=crate::item_checks::MAX_ITEMS)
            .map(|i| (format!("a.py::test_{i}"), "capture".to_owned()))
            .collect();
        assert!(PendingItemChecks::prepare(&cfg, &too_many).is_none());
        cfg.reruns = 1;
        assert!(PendingItemChecks::prepare(&cfg, &checks).is_none());
        cfg.reruns = 0;
        cfg.role = SlotRole::Agent;
        assert!(PendingItemChecks::prepare(&cfg, &checks).is_none());
    }

    #[test]
    fn worker_hit_requires_a_unique_started_item_and_a_live_offer() {
        let id = "a.py::test_hit".to_owned();
        let mut hit = WorkerEvent::TestResult {
            unit_id: "u".to_owned(),
            nodeid: id.clone(),
            outcome: TestOutcome::Cached,
            setup_ms: 0.2,
            call_ms: 0.1,
            teardown_ms: 0.3,
            fast_path: false,
            longrepr: None,
            trace: Some(Box::new(DynamicTestTrace {
                nodeid: id.clone(),
                file_path: "a.py".to_owned(),
                outcome: "cached".to_owned(),
                verified_item_inputs: Some("a".repeat(64)),
                ..Default::default()
            })),
        };
        let offered = BTreeMap::from([(id.clone(), "a".repeat(64))]);
        let capture = BTreeMap::from([(id.clone(), "capture".to_owned())]);
        let roster = std::slice::from_ref(&id);
        let started = Some(id.as_str());
        let none = HashSet::new();
        assert!(valid_worker_hit(
            &hit, "u", &offered, roster, started, &none
        ));
        assert!(!valid_worker_hit(
            &hit,
            "u",
            &BTreeMap::new(),
            roster,
            started,
            &none
        ));
        assert!(!valid_worker_hit(
            &hit, "u", &capture, roster, started, &none
        ));
        assert!(!valid_worker_hit(
            &hit, "other", &offered, roster, started, &none
        ));
        assert!(!valid_worker_hit(&hit, "u", &offered, roster, None, &none));
        assert!(!valid_worker_hit(
            &hit,
            "u",
            &offered,
            &[id.clone(), id.clone()],
            started,
            &none
        ));
        assert!(!valid_worker_hit(
            &hit,
            "u",
            &offered,
            roster,
            started,
            &HashSet::from([id.clone()])
        ));
        if let WorkerEvent::TestResult { trace, .. } = &mut hit {
            *trace = Some(Box::default());
        }
        assert!(!valid_worker_hit(
            &hit, "u", &offered, roster, started, &none
        ));
    }

    #[test]
    fn utf8_stderr_tail_and_ring_trim_never_split_multibyte_chars() {
        // 1000 * '─' (3 bytes each) = 3000 bytes; 3000 - 2048 = 952 (mid-char: 952 % 3 == 1).
        let box_3k = "\u{2500}".repeat(1000);
        let tail = tail_utf8_slice(&box_3k, 2048);
        assert!(tail.len() <= 2048);
        assert!(tail.starts_with('\u{2500}'));
        assert!(tail.chars().all(|c| c == '\u{2500}'));

        // 3000 * '─' = 9000 bytes; 9000 - 4096 = 4904 (mid-char: 4904 % 3 == 2).
        let mut ring = "\u{2500}".repeat(3000);
        trim_utf8_ring_buffer(&mut ring, 8192, 4096);
        assert!(ring.len() <= 4096);
        assert!(ring.chars().all(|c| c == '\u{2500}'));

        // 4-byte emoji boundary check.
        let mut emoji_ring = "a".to_owned() + &"\u{1F680}".repeat(2500);
        trim_utf8_ring_buffer(&mut emoji_ring, 8192, 4096);
        assert!(emoji_ring.len() <= 4096);
        assert!(emoji_ring.chars().all(|c| c == '\u{1F680}'));

        assert_eq!(tail_utf8_slice("", 2048), "");
        assert_eq!(tail_utf8_slice("short", 2048), "short");
    }

    fn test_pid_is_alive(pid: u32) -> bool {
        #[cfg(windows)]
        {
            let pid_s = pid.to_string();
            std::process::Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/NH"])
                .stdin(Stdio::null())
                .output()
                .ok()
                .is_some_and(|out| {
                    String::from_utf8_lossy(&out.stdout)
                        .split_whitespace()
                        .any(|tok| tok == pid_s)
                })
        }
        #[cfg(not(windows))]
        {
            std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_worker_job_stops_grandchild_after_launcher_exit() {
        let Ok(python) = std::env::var("PYRN_TEST_PYTHON") else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let sandbox = WorkerSandbox::create(tmp.path(), 0, "w0", None).unwrap();
        let mut launcher = Command::new(python)
            .args([
                "-c",
                concat!(
                    "import subprocess, sys\n",
                    "assert sys.stdin.buffer.read(1) == b'R'\n",
                    "subprocess.Popen([sys.executable, '-c', ",
                    "\"import time; print('A', flush=True); time.sleep(30)\"])\n"
                ),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let sandbox = sandbox.attach_worker(&launcher);
        assert!(sandbox.worker_job.is_some());
        let mut output = launcher.stdout.take().unwrap();
        launcher
            .stdin
            .take()
            .unwrap()
            .write_all(b"R")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            assert!(launcher.wait().await.unwrap().success());
            let mut line = String::new();
            BufReader::new(&mut output)
                .read_line(&mut line)
                .await
                .unwrap();
            assert_eq!(line.trim(), "A");
        })
        .await
        .expect("launcher exit and grandchild readiness");
        // A PID-based walk can no longer find grandchildren of a reaped launcher.
        drop(sandbox);
        let mut byte = [0];
        let n = tokio::time::timeout(Duration::from_secs(5), output.read(&mut byte))
            .await
            .expect("grandchild still owns stdout after job close")
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn cold_interrupt_watcher_kills_and_reaps_worker_and_grandchild_process_groups() {
        let Some(python) = std::env::var("PYRN_TEST_PYTHON")
            .ok()
            .filter(|s| !s.trim().is_empty())
        else {
            return;
        };
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo = tmp.path().join("interrupt_pg_repo");
        let cache_dir = tmp.path().join("cache");
        let pid_file = tmp.path().join("pids.txt");
        fs::create_dir_all(repo.join("tests")).expect("tests dir");
        fs::write(
            repo.join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
        )
        .expect("pyproject");
        fs::write(
            repo.join("tests/test_grandchild.py"),
            format!(
                concat!(
                    "import os, pathlib, subprocess, sys, time\n",
                    "def test_spawn_grandchild():\n",
                    "    p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n",
                    "    pathlib.Path({:?}).write_text(f'{{os.getpid()}},{{p.pid}}', encoding='utf-8')\n",
                    "    time.sleep(60)\n",
                ),
                pid_file.to_string_lossy()
            ),
        )
        .expect("test file");

        let cfg = RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.clone()),
            test_timeout_secs: 60,
            ..RunConfig::default()
        };
        let layout = CacheLayout::prepare(
            Some(&cache_dir),
            SlotRole::Agent,
            &repo,
            &python,
            "0000000000000000",
        )
        .expect("cache layout");
        let discovered = DiscoveredFile {
            rel_path: "tests/test_grandchild.py".to_owned(),
            abs_path: repo.join("tests/test_grandchild.py"),
            lane: ResourceLane::Hermetic,
            line_count: 5,
            estimated_tests: 1,
            has_module_fixture: false,
            has_transactional_django_db: false,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        let (queue, _, _) = AffinityWorkQueue::build(
            &[discovered],
            &TimingHistory::default(),
            1,
            false,
            None,
            None,
        );
        let spec = WorkerSpawnSpec {
            project_root: repo.clone(),
            python_exe: python,
            worker_script: layout.worker_script.clone(),
            sandbox_parent: short_sandbox_root(),
            host: "127.0.0.1".to_owned(),
            port: 0,
            auth_token: generate_auth_token(),
            config_file: Some(repo.join("pyproject.toml")),
            conftest_seed_dir: Some(repo.join("pyproject.toml")),
            extra_conftest_seeds: Vec::new(),
            markers: None,
            sqlite_template_path: None,
            cov_sysmon: false,
            cov_branch: false,
            cov_shard_dir: None,
            cov_config: None,
            cov_source: Vec::new(),
            cov_include: Vec::new(),
            cov_omit: Vec::new(),
            pure_autouse_guards: Vec::new(),
            pure_collection_hooks: Vec::new(),
            pure_static_collection_files: Vec::new(),
            tainted_markers: Vec::new(),
            tainted_fixtures: Vec::new(),
            extra_pytest_args: Vec::new(),
            env_addopts_forwarded: false,
            xdist_worker_id: false,
            follow_python_children: false,
            capture_boot_trace: false,
            metadata_root_watch: false,
            reflect_symbol_lines: None,
            env_overrides: BTreeMap::new(),
            passthrough_stdout: false,
        };

        let cancel = Arc::new(Notify::new());
        let cancel_trigger = Arc::clone(&cancel);
        let pid_file_watch = pid_file.clone();
        let trigger_task = tokio::spawn(async move {
            for _ in 0..200 {
                if let Ok(raw) = fs::read_to_string(&pid_file_watch)
                    && raw.contains(',')
                {
                    cancel_trigger.notify_waiters();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            cancel_trigger.notify_waiters();
        });

        let t0 = Instant::now();
        let res = spawn_and_execute_cold_streaming_with_cancel(
            &spec,
            &[ResourceLane::Hermetic],
            None,
            queue,
            &cfg,
            1,
            "explicit_cli",
            0,
            t0,
            t0,
            None,
            ColdCache::default(),
            Some(cancel),
            None,
        )
        .await;
        let _ = trigger_task.await;

        assert!(res.is_err(), "expected signal cancellation error, got Ok");
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "interrupted cold run should terminate promptly (took {:?})",
            t0.elapsed()
        );

        let raw = fs::read_to_string(&pid_file).expect("worker should have written pid file");
        let mut parts = raw.trim().split(',');
        let worker_pid: u32 = parts.next().unwrap().parse().expect("worker pid");
        let grandchild_pid: u32 = parts.next().unwrap().parse().expect("grandchild pid");

        let mut both_dead = false;
        for _ in 0..40 {
            if !test_pid_is_alive(worker_pid) && !test_pid_is_alive(grandchild_pid) {
                both_dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            both_dead,
            "worker ({worker_pid}, alive={}) and grandchild ({grandchild_pid}, alive={}) must both be terminated and reaped on interrupt",
            test_pid_is_alive(worker_pid),
            test_pid_is_alive(grandchild_pid)
        );
    }

    fn force_kill_test_pid(pid: u32) {
        if pid == 0 {
            return;
        }
        #[cfg(windows)]
        {
            let _ = std::process::Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(not(windows))]
        {
            let _ = std::process::Command::new("kill")
                .args(["-9", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    struct PidCleanupGuard(Vec<u32>);

    impl Drop for PidCleanupGuard {
        fn drop(&mut self) {
            for &pid in &self.0 {
                if test_pid_is_alive(pid) {
                    force_kill_test_pid(pid);
                }
            }
        }
    }

    #[tokio::test]
    async fn partial_worker_pool_spawn_failure_kills_worker_and_grandchild_trees() {
        let python = std::env::var("PYRN_TEST_PYTHON")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .into_iter()
            .chain(["python".to_owned(), "python3".to_owned()])
            .find(|cand| {
                std::process::Command::new(cand)
                    .args(["-c", "import sys; assert sys.version_info >= (3, 12)"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            });
        let Some(python) = python else {
            return;
        };

        let tmp = tempfile::tempdir().expect("tempdir");
        let repo = tmp.path().join("repo");
        let pid_dir = tmp.path().join("pids");
        let worker_dir = tmp.path().join("worker_dir");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&pid_dir).unwrap();
        fs::create_dir_all(&worker_dir).unwrap();
        let script = worker_dir.join("spawn_grandchild_worker.py");
        fs::write(
            &script,
            concat!(
                "import json, os, pathlib, subprocess, sys, time\n",
                "cfg = json.loads(sys.argv[1])\n",
                "wid = cfg['worker_id']\n",
                "slot = wid.split('-', 1)[0]\n",
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n",
                "out = pathlib.Path(os.environ['PYRN_GC_PID_DIR']) / f'{slot}.pid'\n",
                "tmp_out = out.with_suffix('.tmp')\n",
                "tmp_out.write_text(f'{os.getpid()},{gc.pid}', encoding='utf-8')\n",
                "os.replace(tmp_out, out)\n",
                "time.sleep(60)\n",
            ),
        )
        .unwrap();

        // Exercise both the sequential fallback (`lanes=2`, fail at slot 1) and the parallel
        // scoped-thread pool (`lanes=4`, fail at slot 1 so both `ordered` [slot 0] and remaining
        // `slots` [slots 2, 3] must run `LaunchedProcess::drop`).
        for (case_name, lane_count, fail_slot, gc_slots) in [
            ("sequential", 2usize, 1usize, vec![0usize]),
            ("parallel", 4usize, 1usize, vec![0usize, 2usize, 3usize]),
        ] {
            let case_pid_dir = pid_dir.join(case_name);
            let sandbox_parent = tmp.path().join(format!("sb_{case_name}"));
            fs::create_dir_all(&case_pid_dir).unwrap();
            let mut env_overrides = BTreeMap::new();
            env_overrides.insert(
                "PYRN_GC_PID_DIR".to_owned(),
                case_pid_dir.to_string_lossy().into_owned(),
            );
            let spec = WorkerSpawnSpec {
                project_root: repo.clone(),
                python_exe: python.clone(),
                worker_script: script.clone(),
                config_file: None,
                conftest_seed_dir: None,
                extra_conftest_seeds: Vec::new(),
                markers: None,
                sqlite_template_path: None,
                sandbox_parent: sandbox_parent.clone(),
                cov_shard_dir: None,
                cov_sysmon: false,
                cov_branch: false,
                cov_source: Vec::new(),
                cov_include: Vec::new(),
                cov_omit: Vec::new(),
                cov_config: None,
                pure_autouse_guards: Vec::new(),
                pure_collection_hooks: Vec::new(),
                pure_static_collection_files: Vec::new(),
                tainted_markers: Vec::new(),
                tainted_fixtures: Vec::new(),
                extra_pytest_args: Vec::new(),
                env_addopts_forwarded: false,
                xdist_worker_id: false,
                follow_python_children: false,
                capture_boot_trace: false,
                metadata_root_watch: false,
                reflect_symbol_lines: None,
                env_overrides,
                passthrough_stdout: false,
                host: "127.0.0.1".to_owned(),
                port: 1,
                auth_token: "test-token".to_owned(),
            };
            let lanes = vec![ResourceLane::Hermetic; lane_count];
            let recorded_pids = std::sync::Mutex::new(Vec::<(usize, u32, u32, u32)>::new());

            let res = launch_worker_processes_with(&spec, &lanes, |slot_index, lane| {
                if slot_index == fail_slot {
                    anyhow::bail!("injected {case_name} spawn failure on slot {slot_index}");
                }
                let spawned = spawn_single_worker_slot(&spec, slot_index, lane, None, false)?;
                if gc_slots.contains(&slot_index) {
                    let pid_file = case_pid_dir.join(format!("w{slot_index}.pid"));
                    let deadline = Instant::now() + Duration::from_secs(15);
                    let raw = loop {
                        if let Ok(text) = fs::read_to_string(&pid_file)
                            && text.contains(',')
                        {
                            break text;
                        }
                        assert!(
                            Instant::now() < deadline,
                            "{case_name}: timed out waiting for slot {slot_index} grandchild pid"
                        );
                        std::thread::sleep(Duration::from_millis(25));
                    };
                    let mut parts = raw.trim().split(',');
                    let py_pid: u32 = parts.next().unwrap().parse().expect("py pid");
                    let gc_pid: u32 = parts.next().unwrap().parse().expect("grandchild pid");
                    recorded_pids
                        .lock()
                        .unwrap()
                        .push((slot_index, spawned.3, py_pid, gc_pid));
                }
                Ok(spawned)
            });

            let pids = recorded_pids.into_inner().unwrap();
            let _cleanup = PidCleanupGuard(
                pids.iter()
                    .flat_map(|&(_, child_pid, py_pid, gc_pid)| [gc_pid, py_pid, child_pid])
                    .collect(),
            );
            assert!(
                res.is_err(),
                "{case_name}: expected partial spawn failure error"
            );
            assert_eq!(pids.len(), gc_slots.len(), "{case_name}: missing pid logs");

            for (slot_index, child_pid, py_pid, gc_pid) in pids {
                let mut all_dead = false;
                for _ in 0..80 {
                    if !test_pid_is_alive(child_pid)
                        && !test_pid_is_alive(py_pid)
                        && !test_pid_is_alive(gc_pid)
                    {
                        all_dead = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                assert!(
                    all_dead,
                    "{case_name} slot {slot_index}: expected worker/grandchild terminated \
                     (child={child_pid} alive={}, py={py_pid} alive={}, gc={gc_pid} alive={})",
                    test_pid_is_alive(child_pid),
                    test_pid_is_alive(py_pid),
                    test_pid_is_alive(gc_pid),
                );
            }

            let leftover_sandboxes: Vec<_> = fs::read_dir(&sandbox_parent)
                .map(|rd| rd.filter_map(Result::ok).map(|e| e.path()).collect())
                .unwrap_or_default();
            assert!(
                leftover_sandboxes.is_empty(),
                "{case_name}: leaked sandboxes on partial spawn failure: {leftover_sandboxes:?}"
            );
        }
    }

    #[test]
    fn pr93_build_merged_normalized_env_applies_overrides_and_removals() {
        let mut overrides = BTreeMap::new();
        overrides.insert(
            "PYRN_TEST_OVERRIDE_KEY".to_owned(),
            "override_value".to_owned(),
        );
        overrides.insert("PATH".to_owned(), "/custom/venv/bin".to_owned());
        overrides.insert(
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(),
            ENV_REMOVE_SENTINEL.to_owned(),
        );
        let merged = build_merged_normalized_env(&overrides);
        assert_eq!(
            crate::env_fp::env_get(&merged, "PYRN_TEST_OVERRIDE_KEY"),
            Some("override_value")
        );
        assert_eq!(
            crate::env_fp::env_get(&merged, "PATH"),
            Some("/custom/venv/bin")
        );
        assert_eq!(
            crate::env_fp::env_get(&merged, "PYTEST_DISABLE_PLUGIN_AUTOLOAD"),
            None
        );
    }

    #[test]
    fn unit_explicit_init_paths_preserves_empty_small_and_filters_large_lists() {
        assert_eq!(
            unit_explicit_init_paths(None, &["tests/a.py".to_owned()]),
            None
        );
        assert_eq!(
            unit_explicit_init_paths(Some(&[]), &["tests/a.py".to_owned()]),
            Some(Vec::new())
        );

        let small = vec!["tests/a.py".to_owned(), "tests/b.py".to_owned()];
        assert_eq!(
            unit_explicit_init_paths(Some(&small), &["tests/a.py".to_owned()]),
            Some(small)
        );

        let mut large: Vec<String> = (0..40).map(|i| format!("tests/other_{i}.py")).collect();
        large.push("tests/sub".to_owned());
        large.push("tests/target.py".to_owned());
        assert_eq!(
            unit_explicit_init_paths(
                Some(&large),
                &[
                    "tests/sub/test_nested.py".to_owned(),
                    "tests/target.py::test_fn".to_owned()
                ]
            ),
            Some(vec!["tests/sub".to_owned(), "tests/target.py".to_owned()])
        );

        // If no entry matches lexically (e.g. symlink alias), fall back to full list rather than
        // returning an empty list that the worker would interpret as "no CLI targets".
        assert_eq!(
            unit_explicit_init_paths(Some(&large), &["alias_dir/test_x.py".to_owned()]),
            Some(large)
        );
    }
}
