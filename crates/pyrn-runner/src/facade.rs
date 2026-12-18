//! Thin, value-typed embeddable Rust execution facade for `pyrn-runner`.
//!
//! External Rust tools, CI orchestrators, and IDEs can embed PyRN test execution and
//! differential qualification through this module without assembling low-level
//! [`crate::RunConfig`] structs or spawning `pyrn-cli`.
//!
//! # Example
//!
//! ```no_run
//! use pyrn_runner::facade::{
//!     BackendMode, ExecutionEvent, ExecutionRequest, execute_with_events, qualify,
//! };
//!
//! # async fn run() -> anyhow::Result<()> {
//! let request = ExecutionRequest::new(".")
//!     .backend(BackendMode::Auto)
//!     .pytest_files(["tests/legacy/*.py"])
//!     .workers(2)
//!     .junitxml("target/junit.xml");
//!
//! let summary = execute_with_events(&request, &mut |event: ExecutionEvent| match event {
//!     ExecutionEvent::BackendSelected { backend, reason, .. } => {
//!         println!("selected backend={backend:?} ({reason})");
//!     }
//!     ExecutionEvent::TestFinished { nodeid, outcome, duration_ms, .. } => {
//!         println!("{nodeid}: {} ({duration_ms:.1}ms)", outcome.as_str());
//!     }
//!     ExecutionEvent::RunFinished { verdict, exit_code, passed, failed, .. } => {
//!         println!("finished verdict={} exit={exit_code} passed={passed} failed={failed}", verdict.as_str());
//!     }
//!     _ => {}
//! })
//! .await?;
//!
//! println!("ok={} failures={}", summary.ok, summary.failures.len());
//! let parity = qualify(&request).await?;
//! println!("qualify ok={} matched_nodes={}", parity.ok, parity.matched_nodes);
//! # Ok(())
//! # }
//! ```

use crate::diagnostics::write_junit_xml;
use crate::env_fp::{INVOCATION_DIR_KEY, resolve_python_exe_for_project, strip_prefix_portable};
use crate::isolation::clean_canonical_path;
use crate::protocol::{HybridLaneSummary, RunReport, StreamEvent};
use crate::supervisor::{
    FacadeStreamMsg, RunConfig, build_merged_normalized_env, scope_stream_observer,
};
use crate::{UnifiedRunOptions, UnifiedRunOutcome};
use anyhow::{Context, Result, bail};
use pyrn_core::config::PyrnConfig;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub use crate::protocol::{ConfidenceTier, ExecVerdict, SlotRole, TestOutcome};
pub use crate::qualify::{
    QualifyDivergence, QualifyDivergenceKind, QualifyFileCandidate, QualifyLegSummary,
    QualifyReport, QualifyTiming,
};
pub use pyrn_core::BackendMode;

/// Value-typed request configuring a programmatic `pyrn-runner` execution or qualification run.
///
/// Target paths, ignore filters, and `pytest_files` patterns are interpreted relative to
/// `repo_root` (or as absolute paths). [`ExecutionRequest::invocation_dir`] optionally selects a
/// nested directory inside `repo_root` as the execution working directory.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExecutionRequest {
    repo_root: PathBuf,
    invocation_dir: Option<PathBuf>,
    targets: Vec<String>,
    backend: Option<BackendMode>,
    pytest_files: Vec<String>,
    workers: Option<usize>,
    python: Option<String>,
    config_file: Option<PathBuf>,
    markers: Option<String>,
    keyword: Option<String>,
    cache_dir: Option<PathBuf>,
    role: SlotRole,
    tier: ConfidenceTier,
    test_timeout_secs: u64,
    reruns: u32,
    maxfail: Option<usize>,
    collect_only: bool,
    ignore: Vec<String>,
    ignore_globs: Vec<String>,
    coverage: bool,
    coverage_branch: bool,
    coverage_out: Option<PathBuf>,
    coverage_source: Vec<String>,
    coverage_report: Vec<String>,
    coverage_fail_under: Option<f64>,
    junitxml: Option<PathBuf>,
    junit_suite_name: String,
    tia: bool,
    base_ref: Option<String>,
    changed_files: Vec<String>,
    cache: bool,
    allow_partial_coverage: bool,
    daemon: bool,
    extra_pytest_args: Vec<String>,
    env: BTreeMap<String, String>,
    empty_exit_code: u8,
}

impl ExecutionRequest {
    /// Create a request rooted at `repo_root` with conservative defaults (`Auto` backend,
    /// automatic physical-core worker sizing, 60s test timeout, exit code `5` on unexpected empty
    /// test selection).
    #[must_use]
    pub fn new(repo_root: impl Into<PathBuf>) -> Self {
        Self {
            repo_root: repo_root.into(),
            invocation_dir: None,
            targets: Vec::new(),
            backend: None,
            pytest_files: Vec::new(),
            workers: None,
            python: None,
            config_file: None,
            markers: None,
            keyword: None,
            cache_dir: None,
            role: SlotRole::Agent,
            tier: ConfidenceTier::StrictImpacted,
            test_timeout_secs: 60,
            reruns: 0,
            maxfail: None,
            collect_only: false,
            ignore: Vec::new(),
            ignore_globs: Vec::new(),
            coverage: false,
            coverage_branch: false,
            coverage_out: None,
            coverage_source: Vec::new(),
            coverage_report: Vec::new(),
            coverage_fail_under: None,
            junitxml: None,
            junit_suite_name: "pyrn".to_owned(),
            tia: false,
            base_ref: None,
            changed_files: Vec::new(),
            cache: false,
            allow_partial_coverage: false,
            daemon: false,
            extra_pytest_args: Vec::new(),
            env: BTreeMap::new(),
            empty_exit_code: 5,
        }
    }

    #[must_use]
    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    /// Set a nested invocation directory inside `repo_root` (repo-relative or absolute path).
    #[must_use]
    pub fn invocation_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.invocation_dir = Some(dir.into());
        self
    }

    /// Append a single test file, directory, or node ID target.
    #[must_use]
    pub fn target(mut self, target: impl Into<String>) -> Self {
        self.targets.push(target.into());
        self
    }

    /// Replace explicit test targets (paths or node IDs).
    #[must_use]
    pub fn targets(mut self, targets: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.targets = targets.into_iter().map(Into::into).collect();
        self
    }

    /// Override the execution backend (`Auto`, `Pyrn`, or `Pytest`).
    #[must_use]
    pub const fn backend(mut self, backend: BackendMode) -> Self {
        self.backend = Some(backend);
        self
    }

    /// Append a path or glob quarantined to native `pytest` in hybrid mode.
    #[must_use]
    pub fn pytest_file(mut self, pattern: impl Into<String>) -> Self {
        self.pytest_files.push(pattern.into());
        self
    }

    /// Set paths or globs quarantined to native `pytest` in hybrid mode (bypassed by [`qualify`]).
    #[must_use]
    pub fn pytest_files(mut self, patterns: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.pytest_files = patterns.into_iter().map(Into::into).collect();
        self
    }

    /// Set an explicit worker count (must be `>= 1`).
    #[must_use]
    pub const fn workers(mut self, workers: usize) -> Self {
        self.workers = Some(workers);
        self
    }

    /// Override the Python interpreter command or path.
    #[must_use]
    pub fn python(mut self, python: impl Into<String>) -> Self {
        self.python = Some(python.into());
        self
    }

    /// Specify an explicit pytest configuration file (`-c <path>`).
    #[must_use]
    pub fn config_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_file = Some(path.into());
        self
    }

    /// Filter tests with a pytest marker expression (`-m <expr>`).
    #[must_use]
    pub fn markers(mut self, expr: impl Into<String>) -> Self {
        self.markers = Some(expr.into());
        self
    }

    /// Filter tests with a pytest keyword expression (`-k <expr>`).
    #[must_use]
    pub fn keyword(mut self, expr: impl Into<String>) -> Self {
        self.keyword = Some(expr.into());
        self
    }

    /// Override the PyRN runtime/cache directory.
    #[must_use]
    pub fn cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cache_dir = Some(dir.into());
        self
    }

    /// Select the cache/slot isolation role (`SlotRole::Agent` or `SlotRole::Verify`).
    #[must_use]
    pub const fn role(mut self, role: SlotRole) -> Self {
        self.role = role;
        self
    }

    /// Select the TIA confidence tier.
    #[must_use]
    pub const fn tier(mut self, tier: ConfidenceTier) -> Self {
        self.tier = tier;
        self
    }

    /// Set the per-test watchdog timeout in seconds (`0` disables the watchdog).
    #[must_use]
    pub const fn test_timeout_secs(mut self, secs: u64) -> Self {
        self.test_timeout_secs = secs;
        self
    }

    /// Configure automatic flake verification reruns for failing tests.
    #[must_use]
    pub const fn reruns(mut self, reruns: u32) -> Self {
        self.reruns = reruns;
        self
    }

    /// Stop after `maxfail` test failures (`0` disables).
    #[must_use]
    pub const fn maxfail(mut self, maxfail: usize) -> Self {
        self.maxfail = Some(maxfail);
        self
    }

    /// Collect tests without executing test bodies (`--collect-only`).
    #[must_use]
    pub const fn collect_only(mut self, enabled: bool) -> Self {
        self.collect_only = enabled;
        self
    }

    /// Set discovery ignore paths (`--ignore`).
    #[must_use]
    pub fn ignore(mut self, paths: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.ignore = paths.into_iter().map(Into::into).collect();
        self
    }

    /// Set discovery ignore globs (`--ignore-glob`).
    #[must_use]
    pub fn ignore_globs(mut self, globs: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.ignore_globs = globs.into_iter().map(Into::into).collect();
        self
    }

    /// Enable or disable built-in `coverage.py` (`sys.monitoring`) capture.
    #[must_use]
    pub const fn coverage(mut self, enabled: bool) -> Self {
        self.coverage = enabled;
        self
    }

    /// Enable branch coverage capture alongside `coverage.py`.
    #[must_use]
    pub const fn coverage_branch(mut self, enabled: bool) -> Self {
        self.coverage_branch = enabled;
        self
    }

    /// Set the output `.coverage` database path.
    #[must_use]
    pub fn coverage_out(mut self, path: impl Into<PathBuf>) -> Self {
        self.coverage_out = Some(path.into());
        self
    }

    /// Restrict coverage measurement to specific packages or source paths.
    #[must_use]
    pub fn coverage_source(mut self, sources: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.coverage_source = sources.into_iter().map(Into::into).collect();
        self
    }

    /// Configure generated coverage reports (e.g. `"term"`, `"xml:coverage.xml"`).
    #[must_use]
    pub fn coverage_report(mut self, specs: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.coverage_report = specs.into_iter().map(Into::into).collect();
        self
    }

    /// Enforce a minimum total coverage percentage (`--cov-fail-under`).
    #[must_use]
    pub const fn coverage_fail_under(mut self, threshold: f64) -> Self {
        self.coverage_fail_under = Some(threshold);
        self
    }

    /// Write a standard JUnit XML report to `path` after execution completes.
    #[must_use]
    pub fn junitxml(mut self, path: impl Into<PathBuf>) -> Self {
        self.junitxml = Some(path.into());
        self
    }

    /// Set the `<testsuite name="...">` attribute used when writing JUnit XML.
    #[must_use]
    pub fn junit_suite_name(mut self, name: impl Into<String>) -> Self {
        self.junit_suite_name = name.into();
        self
    }

    /// Enable or disable Test Impact Analysis (`--tia`).
    #[must_use]
    pub const fn tia(mut self, enabled: bool) -> Self {
        self.tia = enabled;
        self
    }

    /// Set the Git base ref used by TIA diffing (e.g. `"origin/main"`).
    #[must_use]
    pub fn base_ref(mut self, base_ref: impl Into<String>) -> Self {
        self.base_ref = Some(base_ref.into());
        self
    }

    /// Provide explicit changed file paths for TIA (overrides `base_ref` when non-empty).
    #[must_use]
    pub fn changed_files(mut self, files: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.changed_files = files.into_iter().map(Into::into).collect();
        self
    }

    /// Enable or disable content-addressed SQLite test result caching (`--cache`).
    #[must_use]
    pub const fn cache(mut self, enabled: bool) -> Self {
        self.cache = enabled;
        self
    }

    /// Explicitly allow combining coverage capture with `--tia` or `--cache`.
    #[must_use]
    pub const fn allow_partial_coverage(mut self, enabled: bool) -> Self {
        self.allow_partial_coverage = enabled;
        self
    }

    /// Route execution through an already-running warm persistent daemon (`--daemon`).
    #[must_use]
    pub const fn daemon(mut self, enabled: bool) -> Self {
        self.daemon = enabled;
        self
    }

    /// Append a single passthrough pytest CLI argument.
    #[must_use]
    pub fn extra_pytest_arg(mut self, arg: impl Into<String>) -> Self {
        self.extra_pytest_args.push(arg.into());
        self
    }

    /// Replace passthrough pytest CLI arguments.
    #[must_use]
    pub fn extra_pytest_args(mut self, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.extra_pytest_args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Add or override an environment variable passed to worker/pytest subprocesses.
    #[must_use]
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Treat an unexpected zero-test collection as exit code `0` (`true`) or `5` (`false`).
    #[must_use]
    pub const fn allow_empty(mut self, allow: bool) -> Self {
        self.empty_exit_code = if allow { 0 } else { 5 };
        self
    }

    /// Set the exact exit code returned on an unexpected zero-test collection.
    #[must_use]
    pub const fn empty_exit_code(mut self, code: u8) -> Self {
        self.empty_exit_code = code;
        self
    }
}

/// Summary of active execution lanes for a run (PyRN worker pool and/or native `pytest` lane).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionLaneSummary {
    pub mode: String,
    pub pyrn_files: usize,
    pub pytest_files: usize,
    pub hybrid_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hybrid_skipped_reason: Option<String>,
}

/// Structured record of a test failure, error, timeout, crash, collection error, or coverage
/// threshold failure surfaced by an execution run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExecutionFailure {
    pub nodeid: String,
    pub outcome: TestOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    #[serde(default)]
    pub duration_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Normalized value-typed summary returned by [`execute`] and [`execute_with_events`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExecutionSummary {
    pub ok: bool,
    pub verdict: ExecVerdict,
    pub exit_code: i32,
    pub backend: BackendMode,
    pub lanes: ExecutionLaneSummary,
    pub workers: usize,
    pub wall_ms: u64,
    pub total_collected: usize,
    pub tests_selected: usize,
    pub passed: usize,
    pub failed: usize,
    pub errors: usize,
    pub skipped: usize,
    pub xfailed: usize,
    pub xpassed: usize,
    pub timed_out: usize,
    pub crashed: usize,
    pub flaky: usize,
    pub cached: usize,
    pub deselected: usize,
    pub cache_seeded: usize,
    pub zero_impact: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<ExecutionFailure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collection_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_threshold_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub junitxml: Option<PathBuf>,
    pub env_fingerprint: String,
}

/// Structured streaming event delivered to an [`EventSink`] during [`execute_with_events`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExecutionEvent {
    RunStarted {
        repo_root: PathBuf,
        requested_backend: BackendMode,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        targets: Vec<String>,
    },
    BackendSelected {
        backend: BackendMode,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lanes: Option<ExecutionLaneSummary>,
    },
    TestFinished {
        nodeid: String,
        outcome: TestOutcome,
        duration_ms: f64,
        worker_id: String,
        fast_path: bool,
    },
    WorkerFault {
        worker_id: String,
        kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nodeid: Option<String>,
        requeued: usize,
    },
    RunFinished {
        verdict: ExecVerdict,
        exit_code: i32,
        backend: BackendMode,
        wall_ms: u64,
        total_collected: usize,
        passed: usize,
        failed: usize,
        errors: usize,
        skipped: usize,
        xfailed: usize,
        xpassed: usize,
        timed_out: usize,
        crashed: usize,
        flaky: usize,
        cached: usize,
        collection_errors: usize,
    },
}

/// Callback sink receiving [`ExecutionEvent`]s from [`execute_with_events`].
pub trait EventSink {
    fn on_event(&mut self, event: ExecutionEvent);
}

impl<F: FnMut(ExecutionEvent)> EventSink for F {
    fn on_event(&mut self, event: ExecutionEvent) {
        self(event);
    }
}

struct ResolvedRequestContext {
    repo_root: PathBuf,
    python_exe: String,
    env_overrides: BTreeMap<String, String>,
    config_file: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    coverage_out: Option<PathBuf>,
    junitxml: Option<PathBuf>,
}

fn resolve_path_against(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn resolve_python_for_request(
    requested: Option<&str>,
    repo_root: &Path,
    exec_cwd: &Path,
    env_overrides: &BTreeMap<String, String>,
) -> String {
    let merged_env = build_merged_normalized_env(env_overrides);
    if let Some(py) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        let raw = Path::new(py);
        if !raw.is_absolute() && (py.contains('/') || py.contains('\\')) {
            return resolve_python_exe_for_project(py, repo_root, &merged_env)
                .or_else(|| resolve_python_exe_for_project(py, exec_cwd, &merged_env))
                .unwrap_or_else(|| repo_root.join(raw))
                .to_string_lossy()
                .into_owned();
        }
        return py.to_owned();
    }
    resolve_python_exe_for_project("python", repo_root, &merged_env)
        .or_else(|| resolve_python_exe_for_project("python3", repo_root, &merged_env))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "python".to_owned())
}

fn resolve_request_context(request: &ExecutionRequest) -> Result<ResolvedRequestContext> {
    if request.workers == Some(0) {
        bail!("workers must be at least 1");
    }

    let repo_root = clean_canonical_path(
        fs::canonicalize(&request.repo_root)
            .with_context(|| format!("resolve repo_root '{}'", request.repo_root.display()))?,
    );
    if !repo_root.is_dir() {
        bail!("repo_root '{}' is not a directory", repo_root.display());
    }

    let invocation_dir = match request.invocation_dir.as_deref() {
        Some(raw) => {
            let canon = clean_canonical_path(
                fs::canonicalize(resolve_path_against(&repo_root, raw))
                    .with_context(|| format!("resolve invocation_dir '{}'", raw.display()))?,
            );
            if !canon.is_dir() {
                bail!("invocation_dir '{}' is not a directory", canon.display());
            }
            match strip_prefix_portable(&canon, &repo_root) {
                Some(rel) if rel.is_empty() => None,
                Some(rel) => Some(rel),
                None => bail!(
                    "invocation_dir '{}' must reside inside repo_root '{}'",
                    canon.display(),
                    repo_root.display()
                ),
            }
        }
        None => None,
    };

    let exec_cwd = invocation_dir
        .as_deref()
        .map_or_else(|| repo_root.clone(), |rel| repo_root.join(rel));

    let mut env_overrides: BTreeMap<String, String> = request
        .env
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case(INVOCATION_DIR_KEY))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if let Some(rel) = invocation_dir {
        env_overrides.insert(INVOCATION_DIR_KEY.to_owned(), rel);
    }

    let python_exe = resolve_python_for_request(
        request.python.as_deref(),
        &repo_root,
        &exec_cwd,
        &env_overrides,
    );
    let config_file = request.config_file.as_deref().map(|p| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            let from_cwd = exec_cwd.join(p);
            if from_cwd.exists() {
                from_cwd
            } else {
                repo_root.join(p)
            }
        }
    });

    Ok(ResolvedRequestContext {
        repo_root,
        python_exe,
        env_overrides,
        config_file,
        cache_dir: request
            .cache_dir
            .as_deref()
            .map(|p| resolve_path_against(&exec_cwd, p)),
        coverage_out: request
            .coverage_out
            .as_deref()
            .map(|p| resolve_path_against(&exec_cwd, p)),
        junitxml: request
            .junitxml
            .as_deref()
            .map(|p| resolve_path_against(&exec_cwd, p)),
    })
}

fn build_run_config(
    request: &ExecutionRequest,
    ctx: &ResolvedRequestContext,
    stream_events: bool,
    for_qualify: bool,
) -> RunConfig {
    let mut report_outputs = Vec::new();
    if !for_qualify {
        if let Some(ref junit) = ctx.junitxml {
            report_outputs.push(junit.clone());
        }
        if let Some(ref cov) = ctx.coverage_out
            && !report_outputs.contains(cov)
        {
            report_outputs.push(cov.clone());
        }
    }

    RunConfig {
        project_root: ctx.repo_root.clone(),
        python_exe: ctx.python_exe.clone(),
        targets: request.targets.clone(),
        markers: request.markers.clone(),
        keyword: request.keyword.clone(),
        config_file: ctx.config_file.clone(),
        workers: request.workers,
        role: if for_qualify {
            SlotRole::Verify
        } else {
            request.role
        },
        tier: if for_qualify {
            ConfidenceTier::FullVerified
        } else {
            request.tier
        },
        cache_dir: (!for_qualify).then(|| ctx.cache_dir.clone()).flatten(),
        test_timeout_secs: request.test_timeout_secs,
        reruns: if for_qualify { 0 } else { request.reruns },
        maxfail: request.maxfail,
        ignore: request.ignore.clone(),
        ignore_globs: request.ignore_globs.clone(),
        collect_only: request.collect_only,
        ndjson: stream_events && !for_qualify,
        live_progress: false,
        log_progress: None,
        cov_sysmon: !for_qualify && request.coverage,
        cov_branch: !for_qualify && request.coverage_branch,
        cov_out: (!for_qualify).then(|| ctx.coverage_out.clone()).flatten(),
        cov_source: if for_qualify {
            Vec::new()
        } else {
            request.coverage_source.clone()
        },
        cov_report: if for_qualify {
            Vec::new()
        } else {
            request.coverage_report.clone()
        },
        cov_fail_under: (!for_qualify)
            .then_some(request.coverage_fail_under)
            .flatten(),
        report_outputs,
        extra_pytest_args: request.extra_pytest_args.clone(),
        env_overrides: ctx.env_overrides.clone(),
        ..RunConfig::default()
    }
}

fn build_unified_options(
    request: &ExecutionRequest,
    ctx: &ResolvedRequestContext,
    stream_events: bool,
) -> UnifiedRunOptions {
    UnifiedRunOptions {
        run: build_run_config(request, ctx, stream_events, false),
        backend: request.backend,
        daemon: request.daemon,
        tia: request.tia,
        cache: request.cache,
        allow_partial_cov: request.allow_partial_coverage,
        base_ref: request.base_ref.clone(),
        changed_files: request.changed_files.clone(),
        pytest_files: request.pytest_files.clone(),
        disable_hybrid_lane: false,
        ..UnifiedRunOptions::default()
    }
}

fn extract_collection_error_nodeid(err: &str) -> String {
    let first_line = err.lines().next().map(str::trim).unwrap_or_default();
    if let Some((prefix, _)) = first_line.split_once(": ") {
        let trimmed = prefix.trim();
        if !trimmed.is_empty() && !trimmed.chars().any(char::is_whitespace) {
            return trimmed.to_owned();
        }
    }
    "<collection>".to_owned()
}

fn count_report_files(report: &RunReport) -> usize {
    let files: BTreeSet<&str> = report
        .results
        .iter()
        .map(|r| r.nodeid.as_str())
        .chain(report.collected_nodeids.iter().map(String::as_str))
        .filter_map(|nid| nid.split("::").next())
        .filter(|file| !file.is_empty() && !file.starts_with('<'))
        .collect();
    if !files.is_empty() {
        files.len()
    } else {
        report
            .schedule_diagnostics
            .as_ref()
            .map_or(0, |s| s.files_scheduled)
    }
}

fn build_lane_summary(report: &RunReport, backend: BackendMode) -> ExecutionLaneSummary {
    if let Some(ref hybrid) = report.hybrid_lane
        && hybrid.skipped_reason.is_none()
    {
        return ExecutionLaneSummary {
            mode: report.mode.clone(),
            pyrn_files: hybrid.pyrn_files,
            pytest_files: hybrid.pytest_files,
            hybrid_active: true,
            hybrid_skipped_reason: None,
        };
    }

    let file_count = count_report_files(report);
    let (pyrn_files, pytest_files) = match backend {
        BackendMode::Pytest => (0, file_count),
        BackendMode::Pyrn | BackendMode::Auto => (file_count, 0),
    };
    ExecutionLaneSummary {
        mode: report.mode.clone(),
        pyrn_files,
        pytest_files,
        hybrid_active: false,
        hybrid_skipped_reason: report
            .hybrid_lane
            .as_ref()
            .and_then(|h| h.skipped_reason.clone()),
    }
}

fn lanes_from_hybrid_selection(mode: &str, hybrid: HybridLaneSummary) -> ExecutionLaneSummary {
    if hybrid.skipped_reason.is_none() {
        ExecutionLaneSummary {
            mode: mode.to_owned(),
            pyrn_files: hybrid.pyrn_files,
            pytest_files: hybrid.pytest_files,
            hybrid_active: true,
            hybrid_skipped_reason: None,
        }
    } else {
        ExecutionLaneSummary {
            mode: mode.to_owned(),
            pyrn_files: 0,
            pytest_files: 0,
            hybrid_active: false,
            hybrid_skipped_reason: hybrid.skipped_reason,
        }
    }
}

fn summarize_outcome(outcome: UnifiedRunOutcome, junitxml: Option<PathBuf>) -> ExecutionSummary {
    let zero_impact = outcome.is_tia_zero_impact();
    let UnifiedRunOutcome {
        report,
        env_fingerprint,
        cache_seeded,
        backend,
        ..
    } = outcome;

    let lanes = build_lane_summary(&report, backend);
    let mut failures: Vec<ExecutionFailure> = report
        .results
        .iter()
        .filter(|rec| rec.outcome.is_failure())
        .map(|rec| ExecutionFailure {
            nodeid: rec.nodeid.clone(),
            outcome: rec.outcome,
            worker_id: (!rec.worker_id.is_empty()).then(|| rec.worker_id.clone()),
            duration_ms: rec.total_ms,
            message: rec.longrepr.clone().filter(|s| !s.is_empty()),
        })
        .collect();
    for err in &report.collection_errors {
        failures.push(ExecutionFailure {
            nodeid: extract_collection_error_nodeid(err),
            outcome: TestOutcome::Error,
            worker_id: None,
            duration_ms: 0.0,
            message: Some(err.clone()),
        });
    }
    if let Some(ref cov_err) = report.coverage_threshold_error {
        failures.push(ExecutionFailure {
            nodeid: "<coverage>".to_owned(),
            outcome: TestOutcome::Failed,
            worker_id: None,
            duration_ms: 0.0,
            message: Some(cov_err.clone()),
        });
    }

    ExecutionSummary {
        ok: report.exit_code == 0,
        verdict: report.verdict,
        exit_code: report.exit_code,
        backend,
        lanes,
        workers: report.workers_requested,
        wall_ms: report.wall_ms,
        total_collected: report.total_collected,
        tests_selected: report.tests_selected,
        passed: report.passed,
        failed: report.failed,
        errors: report.errors,
        skipped: report.skipped,
        xfailed: report.xfailed,
        xpassed: report.xpassed,
        timed_out: report.timed_out,
        crashed: report.crashed,
        flaky: report.flaky,
        cached: report.tests_cached,
        deselected: report.deselected,
        cache_seeded,
        zero_impact,
        failures,
        collection_errors: report.collection_errors,
        coverage_file: report.coverage_file.map(PathBuf::from),
        coverage_threshold_error: report.coverage_threshold_error,
        junitxml,
        env_fingerprint,
    }
}

fn map_stream_event(ev: StreamEvent) -> Option<ExecutionEvent> {
    match ev {
        StreamEvent::RunStarted { .. } | StreamEvent::RunFinished { .. } => None,
        StreamEvent::TestFinished {
            nodeid,
            outcome,
            duration_ms,
            worker_id,
            fast_path,
        } => Some(ExecutionEvent::TestFinished {
            nodeid,
            outcome,
            duration_ms,
            worker_id,
            fast_path,
        }),
        StreamEvent::WorkerFault {
            worker_id,
            kind,
            nodeid,
            requeued,
        } => Some(ExecutionEvent::WorkerFault {
            worker_id,
            kind,
            nodeid,
            requeued,
        }),
    }
}

fn dispatch_stream_msg(
    msg: FacadeStreamMsg,
    sink: &mut dyn EventSink,
    backend_selected_emitted: &mut bool,
) {
    match msg {
        FacadeStreamMsg::BackendSelected {
            backend,
            reason,
            hybrid_lane,
        } => {
            if !*backend_selected_emitted {
                *backend_selected_emitted = true;
                sink.on_event(ExecutionEvent::BackendSelected {
                    backend,
                    lanes: hybrid_lane.map(|h| lanes_from_hybrid_selection(&reason, h)),
                    reason,
                });
            }
        }
        FacadeStreamMsg::Stream(ev) => {
            if let Some(mapped) = map_stream_event(ev) {
                sink.on_event(mapped);
            }
        }
    }
}

fn finish_event_from_summary(summary: &ExecutionSummary) -> ExecutionEvent {
    ExecutionEvent::RunFinished {
        verdict: summary.verdict,
        exit_code: summary.exit_code,
        backend: summary.backend,
        wall_ms: summary.wall_ms,
        total_collected: summary.total_collected,
        passed: summary.passed,
        failed: summary.failed,
        errors: summary.errors,
        skipped: summary.skipped,
        xfailed: summary.xfailed,
        xpassed: summary.xpassed,
        timed_out: summary.timed_out,
        crashed: summary.crashed,
        flaky: summary.flaky,
        cached: summary.cached,
        collection_errors: summary.collection_errors.len(),
    }
}

/// Execute tests configured by `request` through PyRN's unified execution pipeline and return a
/// normalized [`ExecutionSummary`].
pub async fn execute(request: &ExecutionRequest) -> Result<ExecutionSummary> {
    let ctx = resolve_request_context(request)?;
    let opts = build_unified_options(request, &ctx, false);
    let outcome = Box::pin(crate::execute_unified_run_with_empty_exit_code(
        &opts,
        None,
        request.empty_exit_code,
    ))
    .await?;

    if let Some(ref junit_path) = ctx.junitxml {
        write_junit_xml(junit_path, &outcome.report, &request.junit_suite_name)
            .with_context(|| format!("write JUnit XML '{}'", junit_path.display()))?;
    }

    Ok(summarize_outcome(outcome, ctx.junitxml))
}

/// Execute tests configured by `request` while streaming ordered [`ExecutionEvent`]s to `sink`
/// without writing NDJSON to `stdout`.
pub async fn execute_with_events(
    request: &ExecutionRequest,
    sink: &mut dyn EventSink,
) -> Result<ExecutionSummary> {
    let ctx = resolve_request_context(request)?;
    let requested_backend = match request.backend {
        Some(b) => b,
        None => PyrnConfig::try_load_from_dir(&ctx.repo_root)?.backend,
    };
    let opts = build_unified_options(request, &ctx, true);

    sink.on_event(ExecutionEvent::RunStarted {
        repo_root: ctx.repo_root.clone(),
        requested_backend,
        targets: request.targets.clone(),
    });

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<FacadeStreamMsg>();
    let observer = Arc::new(move |msg: FacadeStreamMsg| {
        let _ = tx.send(msg);
    });

    let mut backend_selected_emitted = false;
    let outcome = {
        let mut run_fut = std::pin::pin!(scope_stream_observer(
            observer,
            crate::execute_unified_run_with_empty_exit_code(&opts, None, request.empty_exit_code),
        ));
        loop {
            tokio::select! {
                biased;
                Some(msg) = rx.recv() => {
                    dispatch_stream_msg(msg, sink, &mut backend_selected_emitted);
                }
                res = &mut run_fut => break res,
            }
        }
    }?;

    while let Ok(msg) = rx.try_recv() {
        dispatch_stream_msg(msg, sink, &mut backend_selected_emitted);
    }

    if !backend_selected_emitted {
        sink.on_event(ExecutionEvent::BackendSelected {
            backend: outcome.backend,
            reason: outcome.report.mode.clone(),
            lanes: outcome
                .report
                .hybrid_lane
                .clone()
                .map(|h| lanes_from_hybrid_selection(&outcome.report.mode, h)),
        });
    }

    if let Some(ref junit_path) = ctx.junitxml {
        write_junit_xml(junit_path, &outcome.report, &request.junit_suite_name)
            .with_context(|| format!("write JUnit XML '{}'", junit_path.display()))?;
    }

    let summary = summarize_outcome(outcome, ctx.junitxml);
    sink.on_event(finish_event_from_summary(&summary));
    Ok(summary)
}

/// Run differential parity qualification comparing pure native `pytest` against pure `pyrn`
/// workers on the selection described by `request`.
///
/// Qualification always bypasses `pytest_files` hybrid lanes (`disable_hybrid_lane = true`),
/// TIA, CAS caching, daemon mode, reruns, coverage capture, and report outputs so both legs test
/// pure `pytest` vs pure `pyrn` in isolated temporary cache directories.
pub async fn qualify(request: &ExecutionRequest) -> Result<QualifyReport> {
    let ctx = resolve_request_context(request)?;
    let run_cfg = build_run_config(request, &ctx, false, true);
    crate::qualify::run_qualify(&run_cfg).await
}

fn block_on_facade<F, T>(fn_name: &str, fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        bail!(
            "{fn_name} cannot be called from inside an active Tokio runtime; await the async entry point instead"
        );
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .with_context(|| format!("create Tokio runtime for {fn_name}"))?;
    rt.block_on(fut)
}

/// Synchronous wrapper around [`execute`] for non-async callers.
pub fn execute_blocking(request: &ExecutionRequest) -> Result<ExecutionSummary> {
    block_on_facade("execute_blocking", execute(request))
}

/// Synchronous wrapper around [`execute_with_events`] for non-async callers.
pub fn execute_with_events_blocking(
    request: &ExecutionRequest,
    sink: &mut dyn EventSink,
) -> Result<ExecutionSummary> {
    block_on_facade(
        "execute_with_events_blocking",
        execute_with_events(request, sink),
    )
}

/// Synchronous wrapper around [`qualify`] for non-async callers.
pub fn qualify_blocking(request: &ExecutionRequest) -> Result<QualifyReport> {
    block_on_facade("qualify_blocking", qualify(request))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ResourceLane, TestRecord};
    use crate::resources::detect_worker_budget;
    use crate::supervisor::empty_report;

    #[test]
    fn request_context_canonicalizes_root_and_validates_invocation_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let sub = repo.join("pkg/tests");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let req = ExecutionRequest::new(repo.join("."))
            .invocation_dir("pkg/tests")
            .env(INVOCATION_DIR_KEY, "forged/dir")
            .env("CUSTOM_FLAG", "1")
            .junitxml("reports/junit.xml");
        let ctx = resolve_request_context(&req).unwrap();
        let expected_root = clean_canonical_path(fs::canonicalize(&repo).unwrap());
        assert_eq!(ctx.repo_root, expected_root);
        assert_eq!(
            ctx.env_overrides
                .get(INVOCATION_DIR_KEY)
                .map(String::as_str),
            Some("pkg/tests")
        );
        assert_eq!(
            ctx.env_overrides.get("CUSTOM_FLAG").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            ctx.junitxml,
            Some(expected_root.join("pkg/tests").join("reports/junit.xml"))
        );

        let escape_err =
            resolve_request_context(&ExecutionRequest::new(&repo).invocation_dir(&outside))
                .err()
                .expect("outside invocation_dir must fail");
        assert!(escape_err.to_string().contains("must reside inside"));

        let zero_workers_err = resolve_request_context(&ExecutionRequest::new(&repo).workers(0))
            .err()
            .expect("zero workers must fail");
        assert!(zero_workers_err.to_string().contains("workers"));
    }

    #[test]
    fn summarize_outcome_preserves_all_failure_sources_and_roundtrips_json() {
        let mut rep = empty_report(
            "hybrid",
            SlotRole::Verify,
            ConfidenceTier::StrictImpacted,
            2,
            "explicit_cli",
            42,
            5,
        );
        rep.verdict = ExecVerdict::Failed;
        rep.exit_code = 1;
        rep.total_collected = 4;
        rep.tests_selected = 4;
        rep.passed = 1;
        rep.failed = 1;
        rep.timed_out = 1;
        rep.errors = 1;
        rep.collection_errors
            .push("tests/test_broken.py: SyntaxError: invalid syntax".to_owned());
        rep.coverage_threshold_error = Some("coverage 40.0% < 80.0%".to_owned());
        rep.hybrid_lane = Some(HybridLaneSummary::active(2, 1));
        rep.results = vec![
            TestRecord {
                nodeid: "tests/test_ok.py::test_pass".to_owned(),
                outcome: TestOutcome::Passed,
                setup_ms: 0.5,
                call_ms: 1.0,
                teardown_ms: 0.2,
                total_ms: 1.7,
                worker_id: "w0".to_owned(),
                lane: ResourceLane::Hermetic,
                fast_path: false,
                attempts: 1,
                longrepr: None,
            },
            TestRecord {
                nodeid: "tests/test_bad.py::test_fail".to_owned(),
                outcome: TestOutcome::Failed,
                setup_ms: 0.5,
                call_ms: 2.0,
                teardown_ms: 0.2,
                total_ms: 2.7,
                worker_id: "pytest".to_owned(),
                lane: ResourceLane::Hermetic,
                fast_path: false,
                attempts: 1,
                longrepr: Some("AssertionError: boom".to_owned()),
            },
            TestRecord {
                nodeid: "tests/test_bad.py::test_timeout".to_owned(),
                outcome: TestOutcome::TimedOut,
                setup_ms: 0.0,
                call_ms: 1000.0,
                teardown_ms: 0.0,
                total_ms: 1000.0,
                worker_id: "w1".to_owned(),
                lane: ResourceLane::Hermetic,
                fast_path: false,
                attempts: 1,
                longrepr: Some("timed out".to_owned()),
            },
            TestRecord {
                nodeid: "<session teardown:w0>".to_owned(),
                outcome: TestOutcome::Error,
                setup_ms: 0.0,
                call_ms: 0.0,
                teardown_ms: 0.0,
                total_ms: 0.0,
                worker_id: "w0".to_owned(),
                lane: ResourceLane::Hermetic,
                fast_path: false,
                attempts: 1,
                longrepr: Some("session teardown error".to_owned()),
            },
        ];

        let outcome = UnifiedRunOutcome {
            report: rep,
            impact: None,
            env_fingerprint: "abc123".to_owned(),
            cache_seeded: 0,
            resource_budget: detect_worker_budget(None, Some(2), None),
            cas_reads_bypassed: false,
            tia_zero_impact: false,
            backend: BackendMode::Pyrn,
        };
        let summary = summarize_outcome(outcome, Some(PathBuf::from("junit.xml")));
        assert!(!summary.ok);
        assert_eq!(summary.exit_code, 1);
        assert_eq!(summary.lanes.pyrn_files, 2);
        assert_eq!(summary.lanes.pytest_files, 1);
        assert!(summary.lanes.hybrid_active);
        assert_eq!(summary.failures.len(), 5);
        assert_eq!(summary.failures[0].nodeid, "tests/test_bad.py::test_fail");
        assert_eq!(summary.failures[1].outcome, TestOutcome::TimedOut);
        assert_eq!(summary.failures[2].nodeid, "<session teardown:w0>");
        assert_eq!(summary.failures[3].nodeid, "tests/test_broken.py");
        assert_eq!(summary.failures[4].nodeid, "<coverage>");

        let encoded = serde_json::to_string(&summary).unwrap();
        let decoded: ExecutionSummary = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, summary);
    }

    #[test]
    fn stream_event_mapping_handles_every_variant() {
        assert!(
            map_stream_event(StreamEvent::RunStarted {
                mode: "cold".to_owned(),
                role: SlotRole::Agent,
                tier: ConfidenceTier::StrictImpacted,
                project_root: ".".to_owned(),
                workers: 2,
                files_discovered: 1,
                units_scheduled: 1,
                tests_cached: 0,
            })
            .is_none()
        );
        assert_eq!(
            map_stream_event(StreamEvent::TestFinished {
                nodeid: "tests/test_a.py::test_x".to_owned(),
                outcome: TestOutcome::Passed,
                duration_ms: 1.5,
                worker_id: "w0".to_owned(),
                fast_path: true,
            }),
            Some(ExecutionEvent::TestFinished {
                nodeid: "tests/test_a.py::test_x".to_owned(),
                outcome: TestOutcome::Passed,
                duration_ms: 1.5,
                worker_id: "w0".to_owned(),
                fast_path: true,
            })
        );
        assert_eq!(
            map_stream_event(StreamEvent::WorkerFault {
                worker_id: "w0".to_owned(),
                kind: "crashed".to_owned(),
                nodeid: Some("tests/test_a.py::test_crash".to_owned()),
                requeued: 2,
            }),
            Some(ExecutionEvent::WorkerFault {
                worker_id: "w0".to_owned(),
                kind: "crashed".to_owned(),
                nodeid: Some("tests/test_a.py::test_crash".to_owned()),
                requeued: 2,
            })
        );
        assert!(
            map_stream_event(StreamEvent::RunFinished {
                verdict: ExecVerdict::Pass,
                exit_code: 0,
                wall_ms: 10,
                passed: 1,
                cached: 0,
                failed: 0,
                skipped: 0,
                flaky: 0,
                timed_out: 0,
                crashed: 0,
            })
            .is_none()
        );
    }

    #[tokio::test]
    async fn blocking_wrappers_fail_cleanly_inside_tokio_runtime() {
        let req = ExecutionRequest::new(".");
        let err = execute_blocking(&req).unwrap_err();
        assert!(err.to_string().contains("active Tokio runtime"));
    }

    #[test]
    fn summarize_outcome_marks_tia_narrowed_filtered_empty_as_zero_impact() {
        let mut rep = empty_report(
            "cold",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "requested",
            12,
            1,
        );
        rep.deselected = 2;
        let outcome = UnifiedRunOutcome {
            report: rep,
            impact: None,
            env_fingerprint: "abc123".to_owned(),
            cache_seeded: 0,
            resource_budget: detect_worker_budget(None, Some(1), None),
            cas_reads_bypassed: false,
            tia_zero_impact: true,
            backend: BackendMode::Pyrn,
        };
        let summary = summarize_outcome(outcome, None);
        assert!(summary.ok);
        assert_eq!(summary.exit_code, 0);
        assert_eq!(summary.deselected, 2);
        assert!(summary.zero_impact);
    }
}
