#![forbid(unsafe_code)]

//! `pyrn` — Unified Rust CLI for Python/pytest Test Impact Analysis (`pyrn-core`),
//! content-addressed test caching (`CasTestCache`), and isolated warm-pool execution (`pyrn-runner`).
//!
//! Exit code contract:
//! - `0`: All tests passed (or passed on rerun as `flaky`), or informational command succeeded.
//! - `1`: Deterministic test failure, timeout, or crash (`failed` / `timed_out`).
//! - `2`: Configuration, CLI argument, or operational/runtime error.
//! - `5`: Unexpected empty selection (overridable with `--no-tests-exit-code`).

mod completion;
mod pre_push;
mod presentation;
mod report_options;
mod run_location;
mod self_manage;

use anyhow::{Context, Result, bail};
use clap::{
    ArgAction, Args, CommandFactory, Parser, Subcommand, ValueEnum, ValueHint, error::ErrorKind,
};
use clap_complete::Shell;
use presentation::{RichOutput, TracebackStyle};
use pyrn_core::git_replay::{
    GitBaseConfigSnapshot, git_changed_specs_with_deletion_base,
    git_paths_indicated_django_at_base, load_git_base_config_snapshot,
};
use pyrn_core::graph::is_django_synthetic_path_for_tree;
use pyrn_core::{
    ChangedFileSpec, ConfidenceTier, DEFAULT_METRICS_PREFIX, DependencyGraph, DynamicTraceIndex,
    ExecVerdict, GraphConfig, ImpactResult, InMemoryTree, PlanOptions, PyrnConfig, SlotRole,
    TreeSource, plan_python_tests, replay_git_history,
};
use pyrn_runner::{
    BackendMode, CacheLayout, DaemonResponse, DaemonServeConfig, LastFailedNoFailures,
    LastFailedStore, NativePytestPassthroughConfig, RunConfig, RunReport, TimingHistory,
    UnifiedRunOptions, UnifiedRunOutcome, analyze_plan_bottlenecks, build_compact_receipt,
    clean_canonical_path, collect_doctor_report, daemon_status, daemon_stop,
    detect_live_progress_enabled, emit_metrics_kv, execute_native_pytest_passthrough,
    execute_unified_run_with_empty_exit_code, format_metrics_kv, normalize_ignore_entries,
    open_cas_cache_recovering, remove_cas_db_files, resolve_python_exe_for_project, run_qualify,
    serve_daemon, write_junit_xml,
};
use self_manage::{inspect_self_status, run_self_update};
use serde_json::json;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufWriter, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// The x86-64 musl release spends substantial time in concurrent allocations during analysis.
#[cfg(all(target_os = "linux", target_env = "musl", target_arch = "x86_64"))]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser, Debug)]
#[command(
    name = "pyrn",
    version,
    override_usage = "pyrn [run] [OPTIONS] [TARGETS]... [-- <PYTEST_ARGS>...]\n       pyrn [--plain] <COMMAND>",
    about = "Rust-powered Python/pytest TIA, CAS test cache, and isolated warm execution engine"
)]
struct Cli {
    /// Disable ANSI styling and Unicode box borders in human-readable output.
    #[arg(long, global = true)]
    plain: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Execute tests using isolated cold or warm-daemon workers with optional TIA and CAS caching.
    Run(Box<RunArgs>),
    /// Compare `pyrn` against native `pytest` on the same test selection and report parity/speedup.
    Qualify(QualifyArgs),
    /// Validate outgoing commits using pre-commit metadata or native Git pre-push input.
    PrePush(pre_push::PrePushArgs),
    /// Run pure in-memory symbol-level Python Test Impact Analysis without executing tests.
    Plan(PlanArgs),
    /// Manage the persistent warm Python worker pool daemon (`start`, `status`, `stop`).
    Daemon(DaemonArgs),
    /// Inspect or prune the multi-process SQLite WAL content-addressed test cache.
    Cache(CacheArgs),
    /// Inspect effective `.pyrn.toml` / `pyproject.toml` settings or scaffold a starter `.pyrn.toml`.
    Config(ConfigArgs),
    /// Diagnose host/container worker budget, Python/sysmon environment, cache, and slow-test history.
    Doctor(DoctorArgs),
    /// Replay recent Git commit history (read-only) to measure TIA recall and duration-weighted speedup.
    ReplayGit(ReplayGitArgs),
    /// Inspect installation channel (`status`) or update `pyrn` in place (`update`).
    #[command(name = "self")]
    SelfCmd(SelfArgs),
    /// Generate, install, or uninstall shell completion scripts (`bash`, `zsh`, `fish`, `powershell`, `elvish`).
    Completion(CompletionArgs),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum ProgressArg {
    #[default]
    Auto,
    Log,
    Off,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum BackendArg {
    Auto,
    Pyrn,
    Pytest,
}

impl From<BackendArg> for BackendMode {
    fn from(value: BackendArg) -> Self {
        match value {
            BackendArg::Auto => Self::Auto,
            BackendArg::Pyrn => Self::Pyrn,
            BackendArg::Pytest => Self::Pytest,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum LfnfArg {
    #[default]
    All,
    None,
}

impl From<LfnfArg> for LastFailedNoFailures {
    fn from(value: LfnfArg) -> Self {
        match value {
            LfnfArg::All => Self::All,
            LfnfArg::None => Self::None,
        }
    }
}

#[derive(Args, Debug)]
struct RunArgs {
    /// Project root. By default, search upward while selecting tests from the current directory.
    #[arg(long, aliases = ["project", "rootdir"], value_hint = ValueHint::DirPath)]
    repo: Option<PathBuf>,

    /// Python interpreter executable. Defaults to an active or project environment with pytest.
    #[arg(long, env = "PYRN_PYTHON", value_hint = ValueHint::ExecutablePath)]
    python: Option<String>,

    /// Enable symbol-level Test Impact Analysis (`pyrn-core`) to run only impacted tests.
    #[arg(long)]
    tia: bool,

    /// Git base ref for TIA symbol diffing (e.g., `HEAD`, `main`, `origin/main`). Implies `--tia`.
    #[arg(long)]
    base: Option<String>,

    /// Explicit changed repository-relative paths for TIA (repeatable or comma-separated). Implies `--tia`.
    #[arg(long = "changed", value_delimiter = ',', value_hint = ValueHint::AnyPath)]
    changed: Vec<String>,

    /// Enable experimental, best-effort SQLite WAL content-addressed test result caching (`CasTestCache`); declines reuse when suites mutate plugins, read `os.getcwd()`/`os.environ` at startup, or require session finalization.
    #[arg(long)]
    cache: bool,

    /// Route test execution through a running warm persistent daemon (`pyrn daemon start`).
    #[arg(long)]
    daemon: bool,

    /// Execution backend (`auto`, `pyrn`, or `pytest`). Defaults to `[runner].backend` in `.pyrn.toml` (`auto`).
    #[arg(long, value_enum)]
    backend: Option<BackendArg>,

    /// Test file path or glob pattern quarantined to native `pytest` while remaining files run in PyRN (repeatable).
    #[arg(long = "pytest-files", value_name = "PATTERN")]
    pytest_files: Vec<String>,

    /// Cache & daemon isolation role (`agent` or `verify`).
    #[arg(long, default_value = "agent")]
    role: String,

    /// Confidence tier (`strict`, `transitive`, or `full`).
    #[arg(long, default_value = "strict")]
    tier: String,

    /// Worker count: `auto` (physical cores + cgroup CPU/memory OOM budget) or explicit integer `N` (short alias `-n`).
    #[arg(
        short = 'w',
        short_alias = 'n',
        long = "workers",
        default_value = "auto"
    )]
    workers: String,

    /// Enable built-in Python 3.12+ `COVERAGE_CORE=sysmon` coverage capture + shard merge.
    #[arg(long)]
    cov_sysmon: bool,

    /// Enable branch coverage measurement (`branch=True`). Implies `--cov-sysmon`.
    #[arg(long = "cov-branch")]
    cov_branch: bool,

    /// Append newly measured coverage shards into an existing `.coverage` file (`coverage combine --append`). Implies `--cov-sysmon`.
    #[arg(long = "cov-append")]
    cov_append: bool,

    /// Disable coverage collection even if `--cov` / `--cov-*` flags are also present.
    #[arg(long = "no-cov")]
    no_cov: bool,

    /// Clear coverage sources supplied by addopts or earlier --cov flags.
    #[arg(long = "cov-reset")]
    cov_reset: bool,

    /// Output path for merged `--cov-sysmon` `.coverage` file (falls back to `COVERAGE_FILE` when coverage is active). Implies `--cov-sysmon`.
    #[arg(long, value_hint = ValueHint::FilePath)]
    cov_out: Option<PathBuf>,

    /// Enable coverage (bare `--cov`, `--cov PKG` or `--cov=PKG[,PKG2]`, repeatable). Use `=` for ambiguous source paths.
    #[arg(
        long = "cov",
        num_args = 0..=1,
        default_missing_value = report_options::BARE_COV,
        require_equals = true,
        value_delimiter = ','
    )]
    cov: Vec<String>,

    /// Module/package names or paths to measure under `--cov-sysmon` (repeatable or comma-separated). Implies `--cov-sysmon`.
    #[arg(long = "cov-source", value_delimiter = ',')]
    cov_source: Vec<String>,

    /// Filename glob patterns to include under `--cov-sysmon` (repeatable or comma-separated). Implies `--cov-sysmon`.
    #[arg(long = "cov-include", value_delimiter = ',')]
    cov_include: Vec<String>,

    /// Filename glob patterns to omit under `--cov-sysmon` (repeatable or comma-separated). Implies `--cov-sysmon`.
    #[arg(long = "cov-omit", value_delimiter = ',')]
    cov_omit: Vec<String>,

    /// Explicit `coverage.py` configuration file (`.coveragerc` / `pyproject.toml`) for `--cov-sysmon`. Implies `--cov-sysmon`.
    #[arg(long = "cov-config", value_hint = ValueHint::FilePath)]
    cov_config: Option<PathBuf>,

    /// Post-merge coverage report format (`""`/`none`, `term`, `term-missing`, `xml[:PATH]`, `json[:PATH]`, `html[:DIR]`; repeatable). Implies `--cov-sysmon`.
    #[arg(long = "cov-report")]
    cov_report: Vec<String>,

    /// Fail with exit code `1` when total coverage percentage is below `PCT` (`0..=100`). Implies `--cov-sysmon`.
    #[arg(long = "cov-fail-under")]
    cov_fail_under: Option<f64>,

    /// Explicitly allow combining `--cache` with coverage capture even though cached tests skip Python execution.
    #[arg(long = "allow-partial-cov")]
    allow_partial_cov: bool,

    /// Emit `<PREFIX> key=<i64>` metrics line to stdout for CI telemetry parsers.
    #[arg(long)]
    metrics_kv: bool,

    /// Prefix used for `--metrics-kv` key-value metrics output.
    #[arg(long, default_value = DEFAULT_METRICS_PREFIX, env = "PYRN_METRICS_PREFIX")]
    metrics_prefix: String,

    /// Write bounded `<= 2,048 B` `CompactReceipt` JSON to this path.
    #[arg(long, value_hint = ValueHint::FilePath)]
    receipt_out: Option<PathBuf>,

    /// Write full `RunReport` JSON to this path.
    #[arg(long, value_hint = ValueHint::FilePath)]
    json_out: Option<PathBuf>,

    /// Write standard JUnit XML test report to this path (creates parent directories).
    #[arg(long = "junitxml", alias = "junit-xml", value_hint = ValueHint::FilePath)]
    junitxml: Option<PathBuf>,

    /// Suite name recorded in `--junitxml` output.
    #[arg(long = "junit-suite-name", default_value = "pyrn")]
    junit_suite_name: String,

    /// Print structured JSON summary (receipt + budget + metrics) to stdout instead of human output.
    #[arg(long)]
    json: bool,

    /// Stream structured `StreamEvent` NDJSON lines to stdout.
    #[arg(long)]
    ndjson: bool,

    /// Auto-rerun failing tests up to N times to detect flakes (`ExecVerdict::Flaky`).
    #[arg(long, default_value_t = 0)]
    reruns: u32,

    /// Exit instantly on first error or failed test (equivalent to `--maxfail=1`).
    #[arg(short = 'x', long = "exitfirst")]
    exitfirst: bool,

    /// Stop execution after `N` deterministic failures (`0` disables the limit).
    #[arg(long = "maxfail")]
    maxfail: Option<usize>,

    /// Re-run only the tests that failed on the previous run (`--lf` / `--last-failed`).
    #[arg(long = "lf", alias = "last-failed")]
    last_failed: bool,

    /// Behavior for `--lf` when no prior failures are recorded (`all` or `none`).
    #[arg(long = "lfnf", value_enum, default_value_t = LfnfArg::All)]
    lfnf: LfnfArg,

    /// Run previously failed test files first, followed by the rest of the suite (`--ff` / `--failed-first`).
    #[arg(long = "ff", alias = "failed-first")]
    failed_first: bool,

    /// Hard per-test watchdog timeout in seconds (kills hung worker process tree & respawns).
    #[arg(long, default_value_t = 60)]
    test_timeout: u64,

    /// Pytest marker expression (`-m` or `--markers EXPR`). Bare `--markers` lists markers.
    #[arg(short = 'm', long = "markers")]
    markers: Option<String>,

    #[arg(long, hide = true)]
    list_pytest_markers: bool,

    #[arg(long = "fixtures", hide = true)]
    list_pytest_fixtures: bool,

    #[arg(long = "fixtures-per-test", hide = true)]
    list_pytest_fixtures_per_test: bool,

    /// Load a pytest plugin or disable it with no:NAME (repeatable).
    #[arg(short = 'p', value_name = "PLUGIN")]
    plugins: Vec<String>,

    /// Include local variables in pytest tracebacks.
    #[arg(short = 'l', long = "showlocals")]
    showlocals: bool,

    /// Pass pytest's short summary selection to reporting plugins.
    #[arg(short = 'r', value_name = "CHARS")]
    report_chars: Option<String>,

    /// Select pytest color handling.
    #[arg(long, value_parser = ["yes", "no", "auto"])]
    color: Option<String>,

    #[arg(long, hide = true)]
    pdb: bool,

    #[arg(skip)]
    pytest_interactive_debug: bool,

    /// Pytest keyword expression (`-k`).
    #[arg(short = 'k', long = "keyword")]
    keyword: Option<String>,

    /// Deselect a specific pytest nodeid during collection (repeatable, forwarded to pytest).
    #[arg(long = "deselect")]
    deselect: Vec<String>,

    /// Exclude a test file or directory from discovery and TIA (repeatable).
    #[arg(long = "ignore", value_hint = ValueHint::AnyPath)]
    ignore: Vec<String>,

    /// Exclude test paths matching a glob pattern from discovery and TIA (repeatable).
    #[arg(long = "ignore-glob")]
    ignore_glob: Vec<String>,

    /// Exclude changed or deleted paths/globs from TIA impact triggering (repeatable).
    #[arg(long = "tia-exclude")]
    tia_exclude: Vec<String>,

    /// Exempt a module path, dotted module name, or glob from speculative `dynamic_import_suspect` fan-out (repeatable).
    #[arg(long = "exempt-dynamic-import")]
    exempt_dynamic_import: Vec<String>,

    /// Collect matching tests inside pytest workers without executing any test bodies.
    #[arg(long = "collect-only", alias = "co")]
    collect_only: bool,

    /// Fail on unexpected empty selection (the default, retained for compatibility).
    #[arg(long = "fail-on-empty")]
    fail_on_empty: bool,

    /// Accept a run that collected no tests (same as --no-tests-exit-code 0).
    #[arg(long, conflicts_with_all = ["fail_on_empty", "no_tests_exit_code"])]
    allow_empty: bool,

    /// Exit code for unexpected empty selection (default: 5, use 0 to allow it).
    #[arg(long = "no-tests-exit-code")]
    no_tests_exit_code: Option<u8>,

    /// Explicit pytest config file (`-c`).
    #[arg(short = 'c', long = "config-file", value_hint = ValueHint::FilePath)]
    config_file: Option<PathBuf>,

    /// Override base cache directory for CAS DB, daemon state, timing history, and SQLite templates.
    #[arg(long, env = "PYRN_CACHE_DIR", value_hint = ValueHint::DirPath)]
    cache_dir: Option<PathBuf>,

    /// Collect PEP 669 + PEP 578 + `os.environ` dynamic traces inside workers.
    #[arg(long)]
    trace: bool,

    /// Pre-existing dynamic trace JSON file to refine TIA edges & cache keys.
    #[arg(long, value_hint = ValueHint::FilePath)]
    trace_in: Option<PathBuf>,

    /// Write collected dynamic trace JSON to this path (implies `--trace`).
    #[arg(long, value_hint = ValueHint::FilePath)]
    trace_out: Option<PathBuf>,

    /// Remove environment variable names from traces in `--trace-out` and `--json-out`.
    /// Replaying the exported trace reruns tests that read the environment.
    #[arg(long)]
    redact_trace_env: bool,

    /// Dynamic tracing granularity (`file`, `test`, or `symbol`).
    #[arg(long, default_value = "file")]
    trace_granularity: String,

    /// Enable per-symbol tracing when `--trace` is active (implied by `--trace-granularity symbol`).
    #[arg(long)]
    trace_symbols: bool,

    /// Commit SHA metadata recorded when seeding CAS cache entries.
    #[arg(long)]
    commit_sha: Option<String>,

    /// Compatibility flag. Every executed item uses the full pytest protocol.
    #[arg(long)]
    no_fast_path: bool,

    /// Disable heavy-file sharding in the affinity LPT scheduler.
    #[arg(long)]
    no_shard_heavy: bool,

    /// Disable SQLite `:memory:` and file-backed migration template cloning.
    #[arg(long)]
    no_sqlite_template: bool,

    /// Show the slowest tests and files. Defaults to 5, or 0 under `-q`. Use 0 to disable.
    #[arg(long = "top-slow")]
    top_slow: Option<usize>,

    /// Show the slowest tests and files. Use 0 to show all durations.
    #[arg(long, overrides_with = "top_slow")]
    durations: Option<usize>,

    /// Maximum failures/flakes to display in human diagnostics.
    #[arg(long, default_value_t = 20)]
    show_failures: usize,

    /// Failure traceback format (`auto`, `short`, `long`/`full`, `line`, `no`).
    #[arg(long = "tb", value_enum, default_value_t = TracebackStyle::Auto)]
    tb: TracebackStyle,

    /// Use `-v --progress log` to stream each test as it finishes. `auto` redraws in a terminal and logs in CI. `off` hides progress.
    #[arg(long, value_enum, value_name = "MODE", default_value_t = ProgressArg::Auto)]
    progress: ProgressArg,

    /// Show each test result. Add `--progress log` for live results in a terminal. `-vv` adds full tracebacks.
    #[arg(short = 'v', long = "verbose", action = ArgAction::Count)]
    verbose: u8,

    /// Decrease output verbosity (suppresses the Diagnostics panel unless `--top-slow`/`--durations` is set).
    #[arg(short = 'q', long = "quiet", action = ArgAction::Count)]
    quiet: u8,

    /// Disable pytest output capture (`-s` / `--capture=no`) and stream live worker stdout in human mode.
    #[arg(short = 's', long = "no-capture")]
    no_capture: bool,

    /// Pytest output capturing method (`fd`, `sys`, `no`, or `tee-sys`).
    #[arg(long = "capture")]
    capture: Option<String>,

    /// Override a pytest ini option (`-o KEY=VAL`, repeatable).
    #[arg(short = 'o', long = "override-ini")]
    override_ini: Vec<String>,

    /// Forward a Python warning filter to pytest workers (`-W SPEC`, repeatable).
    #[arg(short = 'W', long = "pythonwarnings")]
    pythonwarnings: Vec<String>,

    /// Show only the pytest warning count. Preserve filters, errors and JSON details.
    #[arg(long, alias = "disable-pytest-warnings")]
    disable_warnings: bool,

    /// Target test files, directories, or pytest nodeids (`file.py::TestCls::test_fn[param]`).
    #[arg(value_hint = ValueHint::AnyPath)]
    targets: Vec<String>,

    /// Extra pytest arguments after `--`. Coverage and JUnit reports are merged across workers.
    #[arg(last = true)]
    extra_pytest_args: Vec<String>,
}

#[derive(Args, Debug)]
struct QualifyArgs {
    /// Project root. By default, search upward while selecting tests from the current directory.
    #[arg(long, aliases = ["project", "rootdir"], value_hint = ValueHint::DirPath)]
    repo: Option<PathBuf>,

    /// Python interpreter executable. Defaults to an active or project environment with pytest.
    #[arg(long, env = "PYRN_PYTHON", value_hint = ValueHint::ExecutablePath)]
    python: Option<String>,

    /// Worker count for `pyrn`: `auto` (physical cores + cgroup budget) or explicit integer `N` (short alias `-n`).
    #[arg(
        short = 'w',
        short_alias = 'n',
        long = "workers",
        default_value = "auto"
    )]
    workers: String,

    /// Print structured JSON qualification report to stdout instead of human output.
    #[arg(long)]
    json: bool,

    /// Target test files, directories, or pytest nodeids (`file.py::TestCls::test_fn[param]`).
    #[arg(value_hint = ValueHint::AnyPath)]
    targets: Vec<String>,

    /// Extra pytest arguments passed identically to both `pytest` and `pyrn` after `--`.
    #[arg(last = true)]
    extra_pytest_args: Vec<String>,
}

#[derive(Args, Debug)]
struct PlanArgs {
    /// Inspect this Python environment for installed pytest plugins without running it.
    #[arg(long, value_hint = ValueHint::ExecutablePath)]
    python: Option<String>,

    /// Target repository root directory.
    #[arg(long, alias = "project", value_hint = ValueHint::DirPath)]
    repo: Option<PathBuf>,

    /// Git base ref to diff working tree against (e.g., `HEAD`, `main`).
    #[arg(long)]
    base: Option<String>,

    /// Explicit changed repository-relative paths (repeatable or comma-separated).
    #[arg(long = "changed", value_delimiter = ',', value_hint = ValueHint::AnyPath)]
    changed: Vec<String>,

    /// Confidence tier (`strict`, `transitive`, or `full`).
    #[arg(long, default_value = "strict")]
    tier: String,

    /// Slot role recorded in the plan receipt (`agent` or `verify`).
    #[arg(long, default_value = "agent")]
    role: String,

    /// Optional dynamic trace JSON file to include runtime asset/import/env edges.
    #[arg(long, value_hint = ValueHint::FilePath)]
    trace_in: Option<PathBuf>,

    /// Exclude a test file or directory from planning (repeatable).
    #[arg(long = "ignore", value_hint = ValueHint::AnyPath)]
    ignore: Vec<String>,

    /// Exclude test paths matching a glob pattern from planning (repeatable).
    #[arg(long = "ignore-glob")]
    ignore_glob: Vec<String>,

    /// Exclude changed or deleted paths/globs from TIA impact triggering (repeatable).
    #[arg(long = "tia-exclude")]
    tia_exclude: Vec<String>,

    /// Exempt a module path, dotted module name, or glob from speculative `dynamic_import_suspect` fan-out (repeatable).
    #[arg(long = "exempt-dynamic-import")]
    exempt_dynamic_import: Vec<String>,

    /// Emit structured JSON plan to stdout.
    #[arg(long)]
    json: bool,

    /// Emit `<PREFIX> key=<i64>` metrics line to stdout.
    #[arg(long)]
    metrics_kv: bool,

    /// Prefix used for `--metrics-kv` key-value metrics output.
    #[arg(long, default_value = DEFAULT_METRICS_PREFIX, env = "PYRN_METRICS_PREFIX")]
    metrics_prefix: String,

    /// Write bounded `<= 2,048 B` `CompactReceipt` JSON to this path.
    #[arg(long, value_hint = ValueHint::FilePath)]
    receipt_out: Option<PathBuf>,

    /// Print every selected test file in human mode (default prints up to 30).
    #[arg(long)]
    all_files: bool,
}

#[derive(Args, Debug)]
struct DaemonArgs {
    #[command(subcommand)]
    action: DaemonAction,
}

#[derive(Subcommand, Debug)]
enum DaemonAction {
    /// Start the persistent warm worker pool daemon in the foreground (until `pyrn daemon stop` or Ctrl-C).
    Start {
        #[arg(long, alias = "project", value_hint = ValueHint::DirPath)]
        repo: Option<PathBuf>,
        #[arg(long, env = "PYRN_PYTHON", value_hint = ValueHint::ExecutablePath)]
        python: Option<String>,
        #[arg(
            short = 'w',
            short_alias = 'n',
            long = "workers",
            default_value = "auto"
        )]
        workers: String,
        #[arg(long, default_value = "agent")]
        role: String,
        #[arg(long, env = "PYRN_CACHE_DIR", value_hint = ValueHint::DirPath)]
        cache_dir: Option<PathBuf>,
        #[arg(short = 'm', long = "markers")]
        markers: Option<String>,
        #[arg(short = 'c', long = "config-file", value_hint = ValueHint::FilePath)]
        config_file: Option<PathBuf>,
        #[arg(long)]
        no_sqlite_template: bool,
        #[arg(last = true)]
        extra_pytest_args: Vec<String>,
    },
    /// Query status of the active warm daemon for this `(role, repo, python)`.
    Status {
        #[arg(long, alias = "project", value_hint = ValueHint::DirPath)]
        repo: Option<PathBuf>,
        #[arg(long, env = "PYRN_PYTHON", value_hint = ValueHint::ExecutablePath)]
        python: Option<String>,
        #[arg(long, default_value = "agent")]
        role: String,
        #[arg(long, env = "PYRN_CACHE_DIR", value_hint = ValueHint::DirPath)]
        cache_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Gracefully stop the active warm daemon and terminate all its Python workers.
    Stop {
        #[arg(long, alias = "project", value_hint = ValueHint::DirPath)]
        repo: Option<PathBuf>,
        #[arg(long, env = "PYRN_PYTHON", value_hint = ValueHint::ExecutablePath)]
        python: Option<String>,
        #[arg(long, default_value = "agent")]
        role: String,
        #[arg(long, env = "PYRN_CACHE_DIR", value_hint = ValueHint::DirPath)]
        cache_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug)]
struct CacheArgs {
    #[command(subcommand)]
    action: CacheAction,
}

#[derive(Subcommand, Debug)]
enum CacheAction {
    /// Show SQLite WAL content-addressed test cache statistics and disk footprint.
    #[command(alias = "stats")]
    Status {
        #[arg(long, alias = "project", value_hint = ValueHint::DirPath)]
        repo: Option<PathBuf>,
        #[arg(long, env = "PYRN_PYTHON", value_hint = ValueHint::ExecutablePath)]
        python: Option<String>,
        #[arg(long, default_value = "agent")]
        role: String,
        #[arg(long, env = "PYRN_CACHE_DIR", value_hint = ValueHint::DirPath)]
        cache_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Prune stale cache entries older than `--max-age-days` (`0` clears all matching entries).
    Prune {
        #[arg(long, alias = "project", value_hint = ValueHint::DirPath)]
        repo: Option<PathBuf>,
        #[arg(long, env = "PYRN_PYTHON", value_hint = ValueHint::ExecutablePath)]
        python: Option<String>,
        #[arg(long, default_value = "agent")]
        role: String,
        #[arg(long, env = "PYRN_CACHE_DIR", value_hint = ValueHint::DirPath)]
        cache_dir: Option<PathBuf>,
        /// Maximum entry age in days (`0` deletes all matching entries).
        #[arg(long, default_value_t = 30)]
        max_age_days: u64,
        /// Restrict pruning strictly to `--role` (`agent` or `verify`) instead of all roles.
        #[arg(long)]
        only_role: bool,
        #[arg(long)]
        json: bool,
    },
    /// Remove the SQLite CAS cache database (and WAL/SHM sidecars), recovering even corrupt databases.
    Clear {
        #[arg(long, alias = "project", value_hint = ValueHint::DirPath)]
        repo: Option<PathBuf>,
        #[arg(long, env = "PYRN_PYTHON", value_hint = ValueHint::ExecutablePath)]
        python: Option<String>,
        #[arg(long, default_value = "agent")]
        role: String,
        #[arg(long, env = "PYRN_CACHE_DIR", value_hint = ValueHint::DirPath)]
        cache_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug)]
struct DoctorArgs {
    /// Target repository root directory.
    #[arg(long, alias = "project", value_hint = ValueHint::DirPath)]
    repo: Option<PathBuf>,
    /// Python interpreter executable (auto-detects `.venv` when omitted).
    #[arg(long, env = "PYRN_PYTHON", value_hint = ValueHint::ExecutablePath)]
    python: Option<String>,
    /// Cache & daemon isolation role (`agent` or `verify`).
    #[arg(long, default_value = "agent")]
    role: String,
    /// Override base cache directory.
    #[arg(long, env = "PYRN_CACHE_DIR", value_hint = ValueHint::DirPath)]
    cache_dir: Option<PathBuf>,
    /// Number of slowest historical test files to report from timing history.
    #[arg(long, default_value_t = 10)]
    top_slow: usize,
    /// Emit structured JSON diagnostics to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct ReplayGitArgs {
    /// Target Git repository root directory (strictly read-only).
    #[arg(long, alias = "project", default_value = ".", value_hint = ValueHint::DirPath)]
    repo: PathBuf,
    /// Number of recent non-merge commits to replay.
    #[arg(long, default_value_t = 30)]
    limit: usize,
    /// Confidence tier (`strict`, `transitive`, or `full`).
    #[arg(long, default_value = "strict")]
    tier: String,
    /// Optional dynamic trace JSON file to enrich static TIA edges.
    #[arg(long, value_hint = ValueHint::FilePath)]
    trace_in: Option<PathBuf>,
    /// Optional `per_file_timings.csv` (`file_path,duration_s` or `file,total_ms`) for duration-weighted speedup.
    #[arg(long, value_hint = ValueHint::FilePath)]
    durations_csv: Option<PathBuf>,
    /// Emit full `ReplaySummary` JSON to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct ConfigArgs {
    #[command(subcommand)]
    action: ConfigAction,
}

#[derive(Subcommand, Debug)]
enum ConfigAction {
    /// Show effective merged configuration from `pyproject.toml` and `.pyrn.toml`.
    Show {
        /// Target repository root directory.
        #[arg(long, alias = "project", value_hint = ValueHint::DirPath)]
        repo: Option<PathBuf>,
        /// Emit structured JSON configuration to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Scaffold a documented starter `.pyrn.toml` in the repository root.
    Init {
        /// Target repository root directory.
        #[arg(long, alias = "project", value_hint = ValueHint::DirPath)]
        repo: Option<PathBuf>,
        /// Overwrite an existing `.pyrn.toml`.
        #[arg(long)]
        force: bool,
        /// Emit structured JSON confirmation to stdout.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug)]
struct SelfArgs {
    #[command(subcommand)]
    action: SelfAction,
}

#[derive(Subcommand, Debug)]
enum SelfAction {
    /// Show the installed `pyrn` version, executable path, target triple, and install channel.
    Status {
        /// Emit structured JSON status to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Update `pyrn` using the detected installation channel (standalone, `uv tool`, or Cargo).
    Update {
        /// Print the update command that would be executed without modifying the installation.
        #[arg(long)]
        dry_run: bool,
        /// Target release version (e.g., `0.2.0` or `v0.2.0`). Defaults to latest release.
        #[arg(long)]
        version: Option<String>,
        /// Emit structured JSON update result to stdout.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug)]
struct CompletionArgs {
    /// Target shell (`bash`, `zsh`, `fish`, `powershell`, or `elvish`).
    /// Optional when `--install` or `--uninstall` is set (auto-detected from the environment).
    #[arg(value_enum, required_unless_present_any = ["install", "uninstall"])]
    shell: Option<Shell>,

    /// Install completions into the standard user-level directory for the target or detected shell.
    #[arg(long, conflicts_with = "uninstall")]
    install: bool,

    /// Uninstall previously installed user-level completions for the target or detected shell.
    #[arg(long, conflicts_with = "install")]
    uninstall: bool,
}

fn resolve_repo_root(repo: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(repo)
        .with_context(|| format!("failed to resolve repository path '{}'", repo.display()))?;
    Ok(clean_canonical_path(canonical))
}

fn normalize_fs_compare_path(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let unified = resolved.to_string_lossy().replace('\\', "/");
    let trimmed = if unified.len() > 1 {
        unified.trim_end_matches('/').to_owned()
    } else {
        unified
    };
    if cfg!(windows) {
        trimmed
            .strip_prefix("//?/")
            .unwrap_or(&trimmed)
            .to_ascii_lowercase()
    } else {
        trimmed
    }
}

fn path_is_inside_or_equal(candidate: &Path, ancestor: &Path) -> bool {
    let cand_norm = normalize_fs_compare_path(candidate);
    let ancestor_norm = normalize_fs_compare_path(ancestor);
    cand_norm == ancestor_norm
        || cand_norm
            .strip_prefix(&ancestor_norm)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn site_packages_dir_has_pytest(dir: &Path) -> bool {
    dir.join("pytest").join("__init__.py").is_file() || dir.join("pytest.py").is_file()
}

fn venv_has_pytest(venv_root: &Path, venv_python: &Path) -> bool {
    let win_sp = venv_root.join("Lib").join("site-packages");
    if win_sp.is_dir() && site_packages_dir_has_pytest(&win_sp) {
        return true;
    }
    for lib_name in ["lib", "lib64"] {
        let lib_dir = venv_root.join(lib_name);
        let Ok(entries) = fs::read_dir(&lib_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else {
                continue;
            };
            let lower = s.to_ascii_lowercase();
            if lower.starts_with("python") || lower.starts_with("pypy") {
                for sp_name in ["site-packages", "dist-packages"] {
                    let sp = entry.path().join(sp_name);
                    if sp.is_dir() && site_packages_dir_has_pytest(&sp) {
                        return true;
                    }
                }
            }
        }
    }
    // An active uv overlay or inherited site-packages can expose pytest through a
    // .pth hook. Probe only the ambiguous case and exclude the caller's directory.
    python_can_find_pytest(venv_python)
}

fn python_can_find_pytest(venv_python: &Path) -> bool {
    std::process::Command::new(venv_python)
        .args([
            "-c",
            "import importlib.util, os, sys; \
             cwd = os.path.abspath(os.getcwd()); \
             sys.path[:] = [p for p in sys.path if p and os.path.abspath(p) != cwd]; \
             spec = importlib.util.find_spec('pytest'); \
             sys.exit(0 if spec is not None and spec.loader is not None else 1)",
        ])
        .env("PYTHONSAFEPATH", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn find_venv_python_binary(venv_root: &Path) -> Option<PathBuf> {
    let candidates = if cfg!(windows) {
        ["Scripts/python.exe", "python.exe"] // Conda uses the environment root.
    } else {
        ["bin/python", "bin/python3"]
    };
    candidates.into_iter().find_map(|rel| {
        let cand = venv_root.join(rel);
        if !cand.is_file() || is_windows_store_app_exec_alias(&cand) {
            return None;
        }
        resolve_python_exe_for_project(cand.to_str()?, venv_root, &BTreeMap::new())
    })
}

fn is_windows_store_app_exec_alias(path: &Path) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if !norm.contains("/microsoft/windowsapps/") {
        return false;
    }
    fs::symlink_metadata(path).is_ok_and(|m| m.len() == 0)
}

fn find_python_on_path(project_root: &Path, skipped: &[PathBuf]) -> Result<String> {
    let names = if cfg!(windows) {
        ["python.exe", "python3.exe"]
    } else {
        ["python3", "python"]
    };
    let mut store_alias = false;
    let mut checked = std::collections::HashSet::new();
    for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let dir = project_root.join(dir);
        if skipped
            .iter()
            .any(|base| path_is_inside_or_equal(&dir, base))
        {
            continue;
        }
        for name in names {
            let cand = dir.join(name);
            if is_windows_store_app_exec_alias(&cand) {
                store_alias = true;
            } else if cand.is_file()
                && checked.insert(cand.clone())
                && let Some(py) = resolve_python_exe_for_project(
                    &cand.to_string_lossy(),
                    project_root,
                    &BTreeMap::new(),
                )
                && python_can_find_pytest(&py)
            {
                return Ok(py.to_string_lossy().into_owned());
            }
        }
    }
    if store_alias {
        bail!(
            "only Windows Store Python aliases were found. Use --python with an interpreter that has pytest installed"
        );
    }
    bail!(
        "no Python interpreter with pytest found. Activate the project environment or use --python with an interpreter that has pytest installed"
    )
}

fn resolve_python_exe(project_root: &Path, explicit: Option<&str>) -> Result<String> {
    if let Some(py) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        // Resolve explicit relative `--python` paths (containing a path separator) into an
        // absolute path upfront so Windows `CreateProcessW` (which resolves relative paths
        // against the parent CWD rather than `current_dir(project_root)`) behaves identically
        // across `run`, `doctor`, `daemon`, and `cache` regardless of caller CWD (`R2-33`).
        let raw = Path::new(py);
        let has_sep = py.contains('/') || py.contains('\\');
        if !raw.is_absolute() && has_sep {
            let env_map = collect_env_map();
            if let Some(resolved) = resolve_python_exe_for_project(py, project_root, &env_map) {
                return Ok(resolved.to_string_lossy().into_owned());
            }
            if let Ok(cwd) = std::env::current_dir()
                && let Some(resolved) = resolve_python_exe_for_project(py, &cwd, &env_map)
            {
                return Ok(resolved.to_string_lossy().into_owned());
            }
        }
        return Ok(py.to_owned());
    }
    let configured = ["VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT", "CONDA_PREFIX"]
        .into_iter()
        .filter_map(|key| std::env::var_os(key).filter(|v| !v.is_empty()))
        .map(|path| project_root.join(path));
    let local = [".venv", "venv", "env"].map(|name| project_root.join(name));
    let mut skipped = Vec::new();
    for root in configured.chain(local) {
        if skipped.contains(&root) {
            continue;
        }
        if let Some(python) = find_venv_python_binary(&root) {
            if venv_has_pytest(&root, &python) {
                return Ok(python.to_string_lossy().into_owned());
            }
            // A sterile environment (including pre-commit hooks) can also lead PATH.
            skipped.push(root);
        }
    }
    find_python_on_path(project_root, &skipped)
}

fn parse_workers(raw: &str) -> Result<Option<usize>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    let parsed: usize = trimmed.parse().map_err(|_| {
        anyhow::anyhow!("invalid --workers '{raw}' (expected 'auto' or positive integer >= 1)")
    })?;
    if parsed == 0 {
        bail!("--workers must be >= 1 (or 'auto')");
    }
    Ok(Some(parsed))
}

fn validate_capture_method(raw: &str) -> Result<String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "fd" | "sys" | "no" | "tee-sys" => Ok(norm),
        _ => bail!("invalid --capture '{raw}' (expected 'fd', 'sys', 'no', or 'tee-sys')"),
    }
}

fn validate_trace_granularity(raw: &str) -> Result<String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "file" | "test" | "symbol" => Ok(norm),
        _ => bail!("invalid --trace-granularity '{raw}' (expected 'file', 'test', or 'symbol')"),
    }
}

fn extra_pytest_args_disables_capture(extra: &[String]) -> bool {
    let mut iter = extra.iter();
    while let Some(arg) = iter.next() {
        if arg == "-s" || arg.eq_ignore_ascii_case("--capture=no") {
            return true;
        }
        if arg == "--capture" && iter.next().is_some_and(|v| v.eq_ignore_ascii_case("no")) {
            return true;
        }
    }
    false
}

fn collect_env_map() -> BTreeMap<String, String> {
    std::env::vars().collect()
}

fn create_output_parents(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("create parent dir '{}'", parent.display()))?;
    }
    Ok(())
}

fn write_bytes_creating_parents(path: &Path, bytes: &[u8]) -> Result<()> {
    create_output_parents(path)?;
    fs::write(path, bytes).with_context(|| format!("write '{}'", path.display()))
}

const JSON_REPORT_MEMORY_LIMIT: usize = 8 * 1024 * 1024;

fn write_json_report(
    path: &Path,
    report: &impl serde::Serialize,
    stage: tempfile::SpooledTempFile,
) -> Result<()> {
    // Complete serialization before opening the output, including when it already exists.
    let mut writer = BufWriter::with_capacity(64 * 1024, stage);
    let staged = serde_json::to_writer_pretty(&mut writer, report)
        .and_then(|()| writer.flush().map_err(serde_json::Error::io));
    let (stage, _) = writer.into_parts();

    if let Err(error) = staged {
        if !error.is_io() {
            return Err(error.into());
        }
        // A restricted or full temporary directory should not prevent publishing a report.
        drop(stage);
        return write_bytes_creating_parents(path, &serde_json::to_vec_pretty(report)?);
    }

    match stage.into_inner() {
        tempfile::SpooledData::InMemory(bytes) => {
            write_bytes_creating_parents(path, bytes.get_ref())
        }
        tempfile::SpooledData::OnDisk(mut source) => {
            if source.rewind().is_err() {
                drop(source);
                return write_bytes_creating_parents(path, &serde_json::to_vec_pretty(report)?);
            }
            create_output_parents(path)?;
            let mut destination =
                fs::File::create(path).with_context(|| format!("write '{}'", path.display()))?;
            // Open the requested path as before so existing permissions and links are preserved.
            io::copy(&mut source, &mut destination)
                .with_context(|| format!("write '{}'", path.display()))?;
            Ok(())
        }
    }
}

#[derive(serde::Serialize)]
struct DetailedRunReport<'a> {
    #[serde(flatten)]
    report: &'a RunReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    impact: Option<&'a ImpactResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    full_fallback_reasons: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cas_reads_bypassed: Option<bool>,
}

fn write_detailed_run_report(
    path: &Path,
    outcome: &mut UnifiedRunOutcome,
    cache: bool,
    redact_trace_env: bool,
) -> Result<()> {
    // Daemon parity checks have finished. Drop their raw values before any serialization,
    // including staging the report in a temporary file.
    outcome.report.daemon_startup_env = None;
    if redact_trace_env {
        for trace in &mut outcome.report.traces {
            trace.redact_env_reads();
        }
    }
    let impact = outcome.impact.as_ref();
    let report = DetailedRunReport {
        report: &outcome.report,
        impact,
        full_fallback_reasons: impact.map(|impact| impact.full_fallback_reasons.as_slice()),
        cas_reads_bypassed: (cache || outcome.cas_reads_bypassed)
            .then_some(outcome.cas_reads_bypassed),
    };
    write_json_report(
        path,
        &report,
        tempfile::spooled_tempfile(JSON_REPORT_MEMORY_LIMIT),
    )
}

fn load_file_durations_csv(path: &Path) -> Result<BTreeMap<String, f64>> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("read durations CSV '{}'", path.display()))?;
    let mut map = BTreeMap::new();
    let mut lines = text.lines();
    let header = lines.next().unwrap_or("");
    let cols: Vec<&str> = header.split(',').map(str::trim).collect();
    let file_idx = cols
        .iter()
        .position(|c| matches!(*c, "file" | "file_path" | "test_file" | "path"))
        .unwrap_or(0);
    let dur_idx = cols
        .iter()
        .position(|c| {
            matches!(
                *c,
                "total_ms" | "duration_ms" | "wall_ms" | "total_s" | "duration_s" | "seconds"
            )
        })
        .unwrap_or(1);
    let is_seconds = cols
        .get(dur_idx)
        .is_some_and(|c| c.ends_with("_s") || *c == "seconds");

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        let (Some(f), Some(v_str)) = (parts.get(file_idx), parts.get(dur_idx)) else {
            continue;
        };
        if let Ok(v) = v_str.parse::<f64>() {
            let norm = pyrn_core::normalize_rel_path(f);
            let ms = if is_seconds { v * 1000.0 } else { v };
            map.insert(norm, ms);
        }
    }
    Ok(map)
}

async fn cmd_run(mut args: RunArgs, plain: bool) -> Result<i32> {
    let plain = plain || args.color.as_deref() == Some("no");
    let env_addopts = std::env::var("PYTEST_ADDOPTS").ok();
    if args.trace && !args.json && !args.ndjson {
        eprintln!(
            "pyrn: --trace records dependencies. Use python -m pytest --trace for the debugger."
        );
    }
    pyrn_runner::discovery::normalize_run_config_file(
        &mut args.config_file,
        &mut args.extra_pytest_args,
        env_addopts.as_deref(),
    )?;
    // Interactive and inspection invocations run pytest in the original invocation directory,
    // while worker targets and ignores are made project-relative during resolution.
    let original_targets = args.targets.clone();
    let original_ignore = args.ignore.clone();
    let original_ignore_glob = args.ignore_glob.clone();
    let (project_root, invocation_dir) = run_location::resolve(&mut args)?;
    let report_dir = invocation_dir
        .as_ref()
        .map_or_else(|| project_root.clone(), |dir| project_root.join(dir));
    // Capture explicit CLI coverage/JUnit intent before `apply_configured_reports` merges
    // `pytest.ini` / `PYTEST_ADDOPTS` defaults so passthrough runs reject explicit incompatible
    // CLI flags without breaking repos whose `addopts` configure `--cov` or `--junitxml`.
    let explicit_cli_junit = args.junitxml.is_some()
        || args
            .extra_pytest_args
            .iter()
            .take_while(|a| a.as_str() != "--")
            .any(|a| {
                matches!(a.as_str(), "--junitxml" | "--junit-xml")
                    || a.starts_with("--junitxml=")
                    || a.starts_with("--junit-xml=")
            });
    let explicit_cli_cov = !args.no_cov
        && (args.cov_sysmon
            || args.cov_branch
            || args.cov_append
            || args.cov_out.is_some()
            || !args.cov.is_empty()
            || !args.cov_source.is_empty()
            || !args.cov_include.is_empty()
            || !args.cov_omit.is_empty()
            || args.cov_config.is_some()
            || !args.cov_report.is_empty()
            || args.cov_fail_under.is_some()
            || args
                .extra_pytest_args
                .iter()
                .take_while(|a| a.as_str() != "--")
                .any(|a| {
                    a != "--cov-reset"
                        && (a == "--cov" || a.starts_with("--cov=") || a.starts_with("--cov-"))
                }));
    report_options::apply_configured_reports(
        &mut args,
        &project_root,
        &report_dir,
        env_addopts.as_deref(),
    )?;
    let project_pyrn_cfg = PyrnConfig::try_load_from_dir(&project_root)?;
    let requested_backend = args
        .backend
        .map(BackendMode::from)
        .unwrap_or(project_pyrn_cfg.backend);
    let wants_markers = args.list_pytest_markers;
    let wants_fixtures = args.list_pytest_fixtures || args.list_pytest_fixtures_per_test;
    let wants_debug = args.pdb || args.pytest_interactive_debug;
    if wants_markers || wants_fixtures || wants_debug {
        if requested_backend == BackendMode::Pyrn {
            if wants_debug {
                bail!(
                    "interactive debugging requires a foreground terminal and native pytest. Use --backend=auto, --backend=pytest, or python -m pytest --pdb / --trace"
                );
            }
            bail!(
                "pytest --markers / --fixtures requires native pytest. Use --backend=auto or --backend=pytest"
            );
        }
        if args.json
            || args.ndjson
            || args.json_out.is_some()
            || args.receipt_out.is_some()
            || args.metrics_kv
        {
            if wants_debug {
                bail!(
                    "interactive debugging (--pdb / --trace) requires a foreground terminal and cannot be combined with structured JSON/NDJSON/receipt/metrics output"
                );
            }
            bail!(
                "pytest --markers / --fixtures produces text. Remove structured JSON/NDJSON/receipt/metrics output options to list markers or fixtures"
            );
        }
        if explicit_cli_cov {
            bail!(
                "interactive debugging or pytest inspection flags cannot be combined with explicit coverage options"
            );
        }
        if !wants_debug && explicit_cli_junit {
            bail!(
                "pytest --markers / --fixtures lists metadata without running tests and cannot be combined with --junitxml"
            );
        }
        if args.daemon
            || args.cache
            || args.tia
            || args.base.is_some()
            || !args.changed.is_empty()
            || args.trace
            || args.trace_out.is_some()
            || args.reruns > 0
        {
            bail!(
                "interactive debugging or pytest inspection flags cannot be combined with --daemon, --cache, --tia, --trace, or --reruns"
            );
        }
        let python = resolve_python_exe(&project_root, args.python.as_deref())?;
        if requested_backend != BackendMode::Pytest
            && let Err(error) =
                pyrn_runner::diagnostics::check_runtime(&project_root, &python).await
        {
            return Ok(runtime_error("run", false, &error));
        }
        let capture_method = match args.capture.as_deref() {
            Some(raw) => Some(validate_capture_method(raw)?),
            None => None,
        };
        let mut passthrough_args = Vec::new();
        if wants_markers && !args.extra_pytest_args.iter().any(|a| a == "--markers") {
            passthrough_args.push("--markers".to_owned());
        }
        if args.list_pytest_fixtures && !args.extra_pytest_args.iter().any(|a| a == "--fixtures") {
            passthrough_args.push("--fixtures".to_owned());
        }
        if args.list_pytest_fixtures_per_test
            && !args
                .extra_pytest_args
                .iter()
                .any(|a| a == "--fixtures-per-test")
        {
            passthrough_args.push("--fixtures-per-test".to_owned());
        }
        if args.pdb && !args.extra_pytest_args.iter().any(|a| a == "--pdb") {
            passthrough_args.push("--pdb".to_owned());
        }
        if let Some(markers) = args.markers {
            passthrough_args.extend(["-m".to_owned(), markers]);
        }
        if let Some(keyword) = args.keyword {
            passthrough_args.extend(["-k".to_owned(), keyword]);
        }
        if args.exitfirst {
            passthrough_args.push("-x".to_owned());
        } else if let Some(maxfail) = args.maxfail.filter(|&n| n > 0) {
            passthrough_args.push(format!("--maxfail={maxfail}"));
        }
        let mut last_failed_nodeids: Option<Vec<String>> = None;
        if wants_debug {
            if args.last_failed || args.failed_first {
                let cacheprovider_disabled =
                    args.plugins.iter().any(|p| p.trim() == "no:cacheprovider")
                        || args
                            .extra_pytest_args
                            .iter()
                            .take_while(|a| a.as_str() != "--")
                            .any(|a| a == "no:cacheprovider" || a == "-pno:cacheprovider");
                if cacheprovider_disabled {
                    bail!(
                        "interactive debugging with --lf / --ff cannot be combined with -p no:cacheprovider"
                    );
                }
                let role = SlotRole::parse(&args.role)?;
                let layout = CacheLayout::prepare(
                    args.cache_dir.as_deref(),
                    role,
                    &project_root,
                    &python,
                    "",
                )?;
                let lf_store =
                    LastFailedStore::load_existing(&layout.last_failed_path, &project_root);
                if args.last_failed {
                    if lf_store.is_empty() {
                        if matches!(args.lfnf, LfnfArg::None) {
                            return Ok(0);
                        }
                    } else {
                        let mut nids: Vec<String> = lf_store
                            .failed_by_file
                            .values()
                            .flatten()
                            .cloned()
                            .collect();
                        nids.sort();
                        nids.dedup();
                        last_failed_nodeids = Some(nids);
                        passthrough_args.push("--lf".to_owned());
                        passthrough_args.push(match args.lfnf {
                            LfnfArg::All => "--lfnf=all".to_owned(),
                            LfnfArg::None => "--lfnf=none".to_owned(),
                        });
                    }
                } else if args.failed_first && !lf_store.is_empty() {
                    let mut nids: Vec<String> = lf_store
                        .failed_by_file
                        .values()
                        .flatten()
                        .cloned()
                        .collect();
                    nids.sort();
                    nids.dedup();
                    last_failed_nodeids = Some(nids);
                    passthrough_args.push("--ff".to_owned());
                }
            }
            if let Some(junit_path) = args.junitxml
                && !args
                    .extra_pytest_args
                    .iter()
                    .take_while(|a| a.as_str() != "--")
                    .any(|a| {
                        matches!(a.as_str(), "--junitxml" | "--junit-xml")
                            || a.starts_with("--junitxml=")
                            || a.starts_with("--junit-xml=")
                    })
            {
                let dest = if junit_path.is_absolute() {
                    junit_path
                } else {
                    report_dir.join(junit_path)
                };
                passthrough_args.push(format!("--junitxml={}", dest.display()));
                if args.junit_suite_name != "pyrn"
                    && !args
                        .override_ini
                        .iter()
                        .any(|p| p.trim_start().starts_with("junit_suite_name="))
                {
                    passthrough_args.extend([
                        "-o".to_owned(),
                        format!("junit_suite_name={}", args.junit_suite_name),
                    ]);
                }
            }
            if let Some(durations) = args.durations {
                passthrough_args.push(format!("--durations={durations}"));
            }
        }
        if args.collect_only {
            passthrough_args.push("--collect-only".to_owned());
        }
        for plugin in args.plugins {
            passthrough_args.extend(["-p".to_owned(), plugin]);
        }
        if args.showlocals {
            passthrough_args.push("--showlocals".to_owned());
        }
        if let Some(chars) = args.report_chars {
            passthrough_args.push(format!("-r{chars}"));
        }
        if let Some(color) = args.color {
            passthrough_args.push(format!("--color={color}"));
        }
        if args.tb == TracebackStyle::Native {
            passthrough_args.push("--tb=native".to_owned());
        }
        passthrough_args.extend(std::iter::repeat_n(
            "-q".to_owned(),
            usize::from(args.quiet),
        ));
        passthrough_args.extend(std::iter::repeat_n(
            "-v".to_owned(),
            usize::from(args.verbose),
        ));
        for item in args.deselect {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                passthrough_args.extend(["--deselect".to_owned(), trimmed.to_owned()]);
            }
        }
        for pair in args.override_ini {
            let trimmed = pair.trim();
            if !trimmed.is_empty() {
                passthrough_args.extend(["-o".to_owned(), trimmed.to_owned()]);
            }
        }
        for item in args.pythonwarnings {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                passthrough_args.extend(["-W".to_owned(), trimmed.to_owned()]);
            }
        }
        if let Some(method) = capture_method {
            passthrough_args.push(format!("--capture={method}"));
        }
        if args.no_capture {
            passthrough_args.push("-s".to_owned());
        }
        for item in original_ignore {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                passthrough_args.push(format!("--ignore={trimmed}"));
            }
        }
        for item in original_ignore_glob {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                passthrough_args.push(format!("--ignore-glob={trimmed}"));
            }
        }
        passthrough_args.extend(args.extra_pytest_args);
        passthrough_args.extend(original_targets);
        return execute_native_pytest_passthrough(&NativePytestPassthroughConfig {
            project_root,
            cwd: report_dir,
            python_exe: python,
            config_file: args.config_file,
            args: passthrough_args,
            env_overrides: BTreeMap::new(),
            interactive_tty: wants_debug,
            pin_rootdir: invocation_dir.is_none(),
            last_failed_nodeids,
        })
        .await;
    }
    let role = SlotRole::parse(&args.role)?;
    let tier = ConfidenceTier::parse(&args.tier)?;
    let workers = parse_workers(&args.workers)?;
    let capture_method = match args.capture.as_deref() {
        Some(raw) => Some(validate_capture_method(raw)?),
        None => None,
    };
    let trace_granularity = validate_trace_granularity(&args.trace_granularity)?;
    let trace_enabled = args.trace || args.trace_out.is_some();
    let (worker_trace_granularity, trace_symbols) = if trace_granularity == "symbol" {
        ("test".to_owned(), true)
    } else {
        (trace_granularity, args.trace_symbols)
    };
    let changed_files: Vec<String> = args
        .changed
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let targets = args.targets;
    let mut extra_pytest_args = Vec::new();
    for plugin in args.plugins {
        extra_pytest_args.extend(["-p".to_owned(), plugin]);
    }
    if args.showlocals {
        extra_pytest_args.push("--showlocals".to_owned());
    }
    if let Some(chars) = args.report_chars {
        extra_pytest_args.push(format!("-r{chars}"));
    }
    if let Some(color) = args.color {
        extra_pytest_args.push(format!("--color={color}"));
    }
    if args.tb == TracebackStyle::Native {
        extra_pytest_args.push("--tb=native".to_owned());
    }
    extra_pytest_args.extend(std::iter::repeat_n(
        "-q".to_owned(),
        usize::from(args.quiet),
    ));
    for item in args.deselect {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            extra_pytest_args.push("--deselect".to_owned());
            extra_pytest_args.push(trimmed.to_owned());
        }
    }
    for item in args.override_ini {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            extra_pytest_args.push("-o".to_owned());
            extra_pytest_args.push(trimmed.to_owned());
        }
    }
    for item in args.pythonwarnings {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            extra_pytest_args.push("-W".to_owned());
            extra_pytest_args.push(trimmed.to_owned());
        }
    }
    if let Some(ref method) = capture_method {
        extra_pytest_args.push(format!("--capture={method}"));
    }
    if args.no_capture {
        extra_pytest_args.push("-s".to_owned());
    }
    // Forward the count so pytest plugins and assertion explanations see the
    // same verbosity as the CLI, including on a warm worker.
    extra_pytest_args.extend(std::iter::repeat_n(
        "-v".to_owned(),
        usize::from(args.verbose),
    ));
    extra_pytest_args.extend(args.extra_pytest_args);
    let capture_disabled = args.no_capture
        || capture_method.as_deref() == Some("no")
        || extra_pytest_args_disables_capture(&extra_pytest_args);
    let passthrough_stdout = capture_disabled && !args.json && !args.ndjson;
    let tia_enabled = args.tia || args.base.is_some() || !changed_files.is_empty();
    let (
        cov_sysmon,
        cov_branch,
        cov_append,
        cov_out,
        cov_source,
        cov_include,
        cov_omit,
        cov_config,
        cov_report,
        cov_fail_under,
    ) = if args.no_cov {
        (
            false,
            false,
            false,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
            Vec::new(),
            None,
        )
    } else {
        let cov_flag_passed = !args.cov.is_empty();
        let cov_source: Vec<String> = args
            .cov
            .into_iter()
            .chain(args.cov_source)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        let cov_include: Vec<String> = args
            .cov_include
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        let cov_omit: Vec<String> = args
            .cov_omit
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        // Preserve empty strings (`--cov-report=`) so `parse_cov_report_spec` maps them
        // to `CoverageReportKind::None` (suppressing the default terminal table).
        let cov_report: Vec<String> = args
            .cov_report
            .into_iter()
            .map(|s| s.trim().to_owned())
            .collect();
        let cov_sysmon = args.cov_sysmon
            || cov_flag_passed
            || args.cov_branch
            || args.cov_append
            || args.cov_out.is_some()
            || !cov_source.is_empty()
            || !cov_include.is_empty()
            || !cov_omit.is_empty()
            || args.cov_config.is_some()
            || !cov_report.is_empty()
            || args.cov_fail_under.is_some();
        let cov_out = args
            .cov_out
            .or_else(|| {
                if !cov_sysmon {
                    return None;
                }
                std::env::var_os("COVERAGE_FILE")
                    .map(PathBuf::from)
                    .filter(|p| !p.to_string_lossy().trim().is_empty())
            })
            .map(|path| report_dir.join(path));
        (
            cov_sysmon,
            args.cov_branch,
            args.cov_append,
            cov_out,
            cov_source,
            cov_include,
            cov_omit,
            args.cov_config.map(|path| report_dir.join(path)),
            cov_report,
            args.cov_fail_under,
        )
    };
    let maxfail = if args.exitfirst {
        Some(1)
    } else {
        args.maxfail.filter(|&n| n > 0)
    };

    let cli_cwd = std::env::current_dir().ok();
    let mut report_outputs = Vec::new();
    for out in [
        args.receipt_out.as_ref(),
        args.json_out.as_ref(),
        args.junitxml.as_ref(),
        args.trace_out.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        let resolved = if out.is_absolute() {
            out.clone()
        } else if let Some(ref cwd) = cli_cwd {
            cwd.join(out)
        } else {
            out.clone()
        };
        if !report_outputs.contains(&resolved) {
            report_outputs.push(resolved);
        }
    }

    let empty_exit_code = if args.allow_empty {
        0
    } else {
        args.no_tests_exit_code.unwrap_or(5)
    };
    let human_progress = args.quiet == 0 && !args.json && !args.ndjson && !passthrough_stdout;
    let live_progress = human_progress
        && args.progress == ProgressArg::Auto
        && detect_live_progress_enabled(plain, args.json, args.ndjson);
    let log_progress = (human_progress
        && ((live_progress && args.daemon && args.verbose > 0)
            || match args.progress {
                ProgressArg::Auto => pyrn_runner::detect_log_progress_enabled(),
                ProgressArg::Log => true,
                ProgressArg::Off => false,
            }))
    .then(|| pyrn_runner::LogProgress::for_cli(args.verbose > 0, plain));

    let python_exe = match resolve_python_exe(&project_root, args.python.as_deref()) {
        Ok(python) => python,
        Err(error) => {
            // Prefer a malformed or missing target over an interpreter error.
            // The runner already resolves these on the normal execution path.
            pyrn_runner::resolve_targets(&project_root, &targets)?;
            return Err(error);
        }
    };
    let has_hybrid_pytest_files = !pyrn_runner::collect_effective_pytest_files(
        &project_root,
        &project_pyrn_cfg.pytest_files,
        &args.pytest_files,
    )
    .is_empty();
    let defer_auto_runtime_check = pyrn_runner::BackendSelectionInputs {
        requested: requested_backend,
        daemon: args.daemon,
        cache: args.cache,
        tia: tia_enabled,
        trace: trace_enabled,
        reruns: args.reruns,
        last_failed: args.last_failed,
        failed_first: args.failed_first,
        workers,
        interactive_or_inspection: false,
        requires_pyrn_runtime: project_pyrn_cfg.xdist_worker_id
            || project_pyrn_cfg.follow_python_children
            || project_pyrn_cfg.django_settings_module.is_some(),
        extra_pytest_args: &extra_pytest_args,
    }
    .can_defer_auto_runtime_check(has_hybrid_pytest_files);
    if requested_backend != BackendMode::Pytest
        && !defer_auto_runtime_check
        && let Err(error) =
            pyrn_runner::diagnostics::check_runtime(&project_root, &python_exe).await
    {
        return Ok(runtime_error("run", args.json || args.ndjson, &error));
    }
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: project_root.clone(),
            python_exe,
            targets,
            markers: args.markers,
            keyword: args.keyword,
            config_file: args.config_file,
            workers,
            role,
            tier,
            cache_dir: args.cache_dir,
            test_timeout_secs: args.test_timeout,
            reruns: args.reruns,
            maxfail,
            last_failed: args.last_failed,
            last_failed_no_failures: args.lfnf.into(),
            failed_first: args.failed_first,
            ignore: args.ignore,
            ignore_globs: args.ignore_glob,
            collect_only: args.collect_only,
            fast_path: !args.no_fast_path,
            shard_heavy: !args.no_shard_heavy,
            sqlite_template: !args.no_sqlite_template,
            ndjson: args.ndjson,
            live_progress,
            log_progress,
            passthrough_stdout,
            trace: trace_enabled,
            trace_granularity: worker_trace_granularity,
            trace_symbols,
            metadata_root_watch: false,
            reflect_symbol_lines: None,
            cov_sysmon,
            cov_branch,
            cov_append,
            cov_out,
            cov_source,
            cov_include,
            cov_omit,
            cov_config,
            cov_report,
            cov_fail_under,
            report_outputs,
            extra_pytest_args,
            env_overrides: invocation_dir
                .map(|dir| (pyrn_runner::env_fp::INVOCATION_DIR_KEY.to_owned(), dir))
                .into_iter()
                .collect(),
            explicit_nodeids_by_file: None,
            pure_static_collection_files: None,
            priority_empty_candidates: None,
            speculative_custom_files: None,
            explicit_init_paths: None,
        },
        backend: args.backend.map(BackendMode::from),
        daemon: args.daemon,
        tia: tia_enabled,
        cache: args.cache,
        allow_partial_cov: args.allow_partial_cov,
        base_ref: args.base,
        changed_files,
        trace_in: args.trace_in,
        trace_out: args.trace_out,
        redact_trace_env: args.redact_trace_env,
        commit_sha: args.commit_sha,
        tia_exclude: args.tia_exclude,
        exempt_dynamic_imports: args.exempt_dynamic_import,
        pytest_files: args.pytest_files,
        disable_hybrid_lane: false,
    };

    let mut outcome = match Box::pin(execute_unified_run_with_empty_exit_code(
        &opts,
        None,
        empty_exit_code,
    ))
    .await
    {
        Ok(outcome) => outcome,
        Err(error) if error.is::<pyrn_runner::diagnostics::UnsupportedRuntime>() => {
            return Ok(runtime_error("run", args.json || args.ndjson, &error));
        }
        Err(error) => return Err(error),
    };
    // A presentation preference need not restart a warm worker or change its filters.
    if !outcome.report.warnings.is_empty() || outcome.report.warnings_dropped > 0 {
        outcome.report.warnings_suppressed |= args.disable_warnings;
    }
    let is_tia_zero_impact = outcome.is_tia_zero_impact();
    let is_empty_selection = outcome.report.exit_code == i32::from(empty_exit_code)
        && outcome.is_unexpected_empty_selection();

    let (receipt, receipt_bytes) = build_compact_receipt(&outcome.report, &outcome.env_fingerprint);

    if let Some(ref receipt_path) = args.receipt_out {
        write_bytes_creating_parents(receipt_path, &receipt_bytes)?;
    }
    if let Some(ref json_path) = args.json_out {
        write_detailed_run_report(json_path, &mut outcome, args.cache, args.redact_trace_env)?;
    }
    if let Some(ref junit_path) = args.junitxml {
        write_junit_xml(junit_path, &outcome.report, &args.junit_suite_name)
            .with_context(|| format!("write JUnit XML '{}'", junit_path.display()))?;
    }

    if args.json {
        let mut envelope = json!({
            "schema_version": "pyrn.v1",
            "command": "run",
            "backend": outcome.backend.as_str(),
            "ok": outcome.report.exit_code == 0,
            "exit_code": outcome.report.exit_code,
            "empty_selection": is_empty_selection,
            "receipt": receipt,
            "receipt_bytes": receipt_bytes.len(),
            "cache_seeded": outcome.cache_seeded,
            "resource_budget": outcome.resource_budget,
            "metrics_kv": format_metrics_kv(&outcome.report, &args.metrics_prefix),
            "impact": outcome.impact,
        });
        if args.collect_only
            && let Some(obj) = envelope.as_object_mut()
        {
            obj.insert("collect_only".to_owned(), json!(true));
            obj.insert(
                "collected_nodeids".to_owned(),
                json!(outcome.report.collected_nodeids),
            );
        }
        if let Some(obj) = envelope.as_object_mut() {
            if let Some(ref hybrid) = outcome.report.hybrid_lane {
                obj.insert("hybrid_lane".to_owned(), json!(hybrid));
            }
            if outcome.cas_reads_bypassed {
                obj.insert("cas_reads_bypassed".to_owned(), json!(true));
            }
            if !outcome.report.coverage_reports.is_empty() {
                obj.insert(
                    "coverage_reports".to_owned(),
                    json!(outcome.report.coverage_reports),
                );
            }
            if let Some(ref cov_err) = outcome.report.coverage_threshold_error {
                obj.insert("coverage_threshold_error".to_owned(), json!(cov_err));
            }
            if let Some(ref term_rep) = outcome.report.coverage_term_report {
                obj.insert("coverage_term_report".to_owned(), json!(term_rep));
            }
            if !outcome.report.bottlenecks.is_empty() {
                obj.insert("bottlenecks".to_owned(), json!(outcome.report.bottlenecks));
            }
            if !outcome.report.warnings.is_empty() || outcome.report.warnings_dropped > 0 {
                obj.insert("warnings".to_owned(), json!(outcome.report.warnings));
                obj.insert(
                    "warnings_dropped".to_owned(),
                    json!(outcome.report.warnings_dropped),
                );
                obj.insert(
                    "warnings_suppressed".to_owned(),
                    json!(outcome.report.warnings_suppressed),
                );
            }
        }
        println!("{}", serde_json::to_string_pretty(&envelope)?);
    } else if !args.ndjson {
        let mut out = RichOutput::new(false, plain);
        out.streamed = opts.run.log_progress.clone();
        let effective_verbose = if args.quiet > 0 { 0 } else { args.verbose };
        if args.collect_only {
            out.render_collect_only(
                &outcome.report,
                is_tia_zero_impact,
                args.show_failures,
                effective_verbose,
                args.tb,
            );
        } else {
            let effective_top_slow = match args.durations {
                Some(0) => usize::MAX,
                Some(count) => count,
                None => args.top_slow.unwrap_or(if args.quiet > 0 { 0 } else { 5 }),
            };
            out.render_run_report(
                &outcome.report,
                outcome.cache_seeded,
                effective_top_slow,
                args.show_failures,
                effective_verbose,
                args.tb,
                is_tia_zero_impact,
            );
        }
        print!("{}", out.finish());
    }

    if args.metrics_kv && !args.json && !args.ndjson {
        emit_metrics_kv(&outcome.report, &args.metrics_prefix);
    }

    Ok(outcome.report.exit_code)
}

// A plan must never run a candidate interpreter to inspect its plugins.
fn plan_interpreter(root: &Path) -> Option<String> {
    ["VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT", "CONDA_PREFIX"]
        .into_iter()
        .filter_map(|key| std::env::var_os(key).filter(|v| !v.is_empty()))
        .map(|path| root.join(path))
        .chain([".venv", "venv", "env"].map(|name| root.join(name)))
        .find_map(|path| find_venv_python_binary(&path))
        .map(|path| path.to_string_lossy().into_owned())
}

fn cmd_plan(args: PlanArgs, plain: bool) -> Result<i32> {
    let project_root = run_location::command_root(args.repo.as_deref())?;
    let role = SlotRole::parse(&args.role)?;
    let tier = ConfidenceTier::parse(&args.tier)?;

    let tree = InMemoryTree::load_from_fs(&project_root)
        .with_context(|| format!("load repo snapshot '{}'", project_root.display()))?;
    let cand_cfg = PyrnConfig::try_from_tree(&tree)?;

    let dynamic = match args.trace_in {
        Some(ref p) => Some(
            DynamicTraceIndex::load_json(p)
                .with_context(|| format!("load dynamic traces '{}'", p.display()))?,
        ),
        None => None,
    };

    let changed_files: Vec<String> = args
        .changed
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let mut authoritative_config: Option<PyrnConfig> = None;
    let mut trusted_is_django_project = false;
    let plan_cwd = std::env::current_dir().ok();
    let mut deletion_base = None;
    let mut explicit_changed: Option<Vec<ChangedFileSpec>> = if !changed_files.is_empty() {
        let mut specs: Vec<ChangedFileSpec> = changed_files
            .iter()
            .map(|p| {
                pyrn_core::resolve_changed_file_spec_for_repo(
                    &project_root,
                    plan_cwd.as_deref(),
                    p,
                    &tree,
                )
            })
            .filter(|s| !s.path.is_empty())
            .collect();
        let norm_changed_paths: Vec<String> = specs.iter().map(|s| s.path.clone()).collect();
        let content_only_regular = pyrn_core::git_content_only_regular_paths(
            &project_root,
            args.base.as_deref(),
            &norm_changed_paths,
        );
        for spec in &mut specs {
            if content_only_regular.contains(&spec.path) {
                spec.is_content_only_regular_edit =
                    !matches!(spec.symbols, pyrn_core::ChangedSymbols::Deleted);
            }
        }
        let has_django_semantic_change = specs
            .iter()
            .any(|s| is_django_synthetic_path_for_tree(&s.path, tree.paths()));
        if let Some(base) = args.base.as_deref() {
            let eff_cfg = match load_git_base_config_snapshot(&project_root, base)? {
                GitBaseConfigSnapshot::Commit(bt) => {
                    let auth = PyrnConfig::try_from_tree(&bt)?;
                    authoritative_config = Some(auth.clone());
                    auth
                }
                GitBaseConfigSnapshot::EmptyTree | GitBaseConfigSnapshot::UnresolvableBase(_) => {
                    cand_cfg.clone()
                }
            };
            match git_paths_indicated_django_at_base(
                &project_root,
                base,
                &norm_changed_paths,
                &eff_cfg,
            ) {
                Ok(true) => trusted_is_django_project = true,
                Ok(false) => {}
                Err(_) if has_django_semantic_change => trusted_is_django_project = true,
                Err(_) => {}
            }
        } else if has_django_semantic_change {
            trusted_is_django_project = true;
        }
        Some(specs)
    } else if let Some(ref base_ref) = args.base {
        let eff_cfg = match load_git_base_config_snapshot(&project_root, base_ref)? {
            GitBaseConfigSnapshot::Commit(bt) => {
                let auth = PyrnConfig::try_from_tree(&bt)?;
                authoritative_config = Some(auth.clone());
                auth
            }
            GitBaseConfigSnapshot::EmptyTree => cand_cfg.clone(),
            GitBaseConfigSnapshot::UnresolvableBase(msg) => anyhow::bail!("{msg}"),
        };
        let (diff, base) =
            git_changed_specs_with_deletion_base(&project_root, base_ref, &eff_cfg, &tree)?;
        trusted_is_django_project = diff.base_indicated_django;
        if pyrn_core::git_replay::git_sibling_imports_changed(
            &project_root,
            base_ref,
            std::env::var("PYTHONPATH").ok().as_deref(),
            &eff_cfg.source_roots,
        )
        .unwrap_or(true)
        {
            // No project-relative change set describes this dependency.
            None
        } else {
            deletion_base = base;
            Some(diff.specs)
        }
    } else {
        None
    };

    let env_values = collect_env_map();
    // A source-only plan has no interpreter inventory. Never infer that the
    // worker's plugin environment matches whichever Python is on PATH.
    let mut runtime_plugin = false;
    if std::env::var_os("PYTEST_DISABLE_PLUGIN_AUTOLOAD").is_none_or(|v| v.is_empty()) {
        let cfg = authoritative_config.get_or_insert(cand_cfg);
        let interpreter = args
            .python
            .clone()
            .or_else(|| plan_interpreter(&project_root));
        let possible_autoload = interpreter.as_deref().is_some_and(|python| {
            !pyrn_runner::verified_empty_pytest_plugins(
                &project_root,
                python,
                &env_values,
                &cfg.source_roots,
            )
        });
        cfg.implicit_fixture_requests |= args.python.is_none() || possible_autoload;
        runtime_plugin = possible_autoload
            && args.base.is_some()
            && changed_files.is_empty()
            && interpreter.as_deref().is_some_and(|python| {
                !pyrn_runner::discovery::installed_pytest_plugins(
                    &project_root,
                    python,
                    &env_values,
                    &cfg.source_roots,
                )
                .is_empty()
            });
    }
    if args.base.is_some() && changed_files.is_empty() {
        let (config, env) = pyrn_runner::discovery::configured_pytest_args(
            &project_root,
            None,
            &[],
            std::env::var("PYTEST_ADDOPTS").ok().as_deref(),
        );
        // A static Git diff (even an empty one) cannot attest to the runtime
        // inputs of installed hooks. Explicit --changed remains source-only.
        if runtime_plugin
            || pyrn_runner::discovery::requests_plugin(&config)
            || pyrn_runner::discovery::requests_plugin(&env)
            || ["PYTEST_PLUGINS", "DJANGO_SETTINGS_MODULE"]
                .iter()
                .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
        {
            explicit_changed = None;
            deletion_base = None;
        }
    }
    let mut opts = PlanOptions {
        tier,
        role,
        env_values,
        explicit_changed,
        extra_ignore: normalize_ignore_entries(&project_root, &args.ignore),
        extra_ignore_globs: args.ignore_glob,
        trusted_is_django_project,
        extra_tia_exclude: normalize_ignore_entries(&project_root, &args.tia_exclude),
        extra_exempt_dynamic_imports: normalize_ignore_entries(
            &project_root,
            &args.exempt_dynamic_import,
        ),
        include_cache_keys: false,
        authoritative_config,
        ..PlanOptions::default()
    };
    if let Ok(dsm) = std::env::var("DJANGO_SETTINGS_MODULE")
        && !dsm.is_empty()
    {
        opts.django_settings_module = dsm;
    }

    let plan = plan_python_tests(
        deletion_base.as_ref().map(|b| b as &dyn TreeSource),
        &tree,
        dynamic.as_ref(),
        &opts,
    );
    let receipt_bytes = plan.receipt.to_bounded_json();

    if let Some(ref receipt_path) = args.receipt_out {
        write_bytes_creating_parents(receipt_path, &receipt_bytes)?;
    }

    if args.json {
        let bottlenecks = analyze_plan_bottlenecks(&plan.impact);
        let mut out = json!({
            "schema_version": "pyrn.v1",
            "command": "plan",
            "ok": true,
            "env_fingerprint": plan.env_fingerprint,
            "project_fingerprint": plan.project_fingerprint,
            "parse_and_hash_ms": plan.parse_and_hash_ms,
            "graph_build_ms": plan.graph_build_ms,
            "impact": plan.impact,
            "selected_files": plan.selected_files,
            "selected_nodeids_count": plan.selected_nodeids.len(),
            "cache_keys_count": if opts.include_cache_keys {
                plan.cache_keys.len()
            } else {
                plan.impact.total_test_nodes
            },
            "metrics_kv": plan.metrics.to_kv_line(&args.metrics_prefix),
            "receipt": plan.receipt,
            "receipt_bytes": receipt_bytes.len(),
        });
        if !bottlenecks.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("bottlenecks".to_owned(), json!(bottlenecks));
        }
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        let mut out = RichOutput::new(false, plain);
        out.render_plan_report(&plan, role, args.all_files);
        print!("{}", out.finish());
        if args.metrics_kv {
            println!("{}", plan.metrics.to_kv_line(&args.metrics_prefix));
        }
    }

    Ok(ExecVerdict::Pass.exit_code())
}

async fn cmd_daemon(args: DaemonArgs) -> Result<i32> {
    match args.action {
        DaemonAction::Start {
            repo,
            python,
            workers,
            role,
            cache_dir,
            markers,
            config_file,
            no_sqlite_template,
            extra_pytest_args,
        } => {
            let project_root = run_location::command_root(repo.as_deref())?;
            let _ = PyrnConfig::try_load_from_dir(&project_root)?;
            let python_exe = resolve_python_exe(&project_root, python.as_deref())?;
            pyrn_runner::diagnostics::check_runtime(&project_root, &python_exe).await?;
            let role = SlotRole::parse(&role)?;
            let workers = parse_workers(&workers)?;
            serve_daemon(DaemonServeConfig {
                project_root,
                python_exe,
                config_file,
                markers,
                workers,
                role,
                cache_dir,
                sqlite_template: !no_sqlite_template,
                extra_pytest_args,
            })
            .await?;
            Ok(0)
        }
        DaemonAction::Status {
            repo,
            python,
            role,
            cache_dir,
            json: as_json,
        } => {
            let project_root = run_location::command_root(repo.as_deref())?;
            let python_exe = resolve_python_exe(&project_root, python.as_deref())?;
            let role = SlotRole::parse(&role)?;
            match daemon_status(&project_root, &python_exe, role, cache_dir.as_deref()).await {
                Ok(resp) => {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "schema_version": "pyrn.v1",
                                "command": "daemon.status",
                                "running": true,
                                "daemon": resp,
                            }))?
                        );
                    } else if let DaemonResponse::Status {
                        pid,
                        project_root,
                        role,
                        workers_total,
                        workers_hermetic,
                        workers_sqlite,
                        code_epoch,
                        migrations_hash,
                        runs_served,
                        ..
                    } = resp
                    {
                        println!(
                            "pyrn daemon RUNNING: pid={pid} role={} workers={workers_total} (hermetic={workers_hermetic}, sqlite={workers_sqlite}) runs_served={runs_served}",
                            role.as_str()
                        );
                        println!(
                            "  project={project_root} epoch={} migrations={}",
                            &code_epoch[..12.min(code_epoch.len())],
                            &migrations_hash[..12.min(migrations_hash.len())]
                        );
                    }
                    Ok(0)
                }
                Err(err) => {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "schema_version": "pyrn.v1",
                                "command": "daemon.status",
                                "running": false,
                                "detail": err.to_string(),
                            }))?
                        );
                    } else {
                        println!("pyrn daemon STOPPED ({err})");
                    }
                    Ok(1)
                }
            }
        }
        DaemonAction::Stop {
            repo,
            python,
            role,
            cache_dir,
            json: as_json,
        } => {
            let project_root = run_location::command_root(repo.as_deref())?;
            let python_exe = resolve_python_exe(&project_root, python.as_deref())?;
            let role = SlotRole::parse(&role)?;
            let resp = daemon_stop(&project_root, &python_exe, role, cache_dir.as_deref()).await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "schema_version": "pyrn.v1",
                        "command": "daemon.stop",
                        "ok": true,
                        "response": resp,
                    }))?
                );
            } else {
                println!("pyrn daemon stopped cleanly.");
            }
            Ok(0)
        }
    }
}

fn cmd_cache(args: CacheArgs, plain: bool) -> Result<i32> {
    match args.action {
        CacheAction::Status {
            repo,
            python: _,
            role,
            cache_dir,
            json: as_json,
        } => {
            let project_root = run_location::command_root(repo.as_deref())?;
            let role = SlotRole::parse(&role)?;
            let cas_db_path =
                CacheLayout::prepare_cas_db_path(cache_dir.as_deref(), role, &project_root)?;
            let cas = open_cas_cache_recovering(&cas_db_path)?;
            let stats = cas.stats()?;
            let db_bytes = fs::metadata(&cas_db_path).map(|m| m.len()).unwrap_or(0);
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "schema_version": "pyrn.v1",
                        "command": "cache.status",
                        "ok": true,
                        "cas_db_path": cas_db_path,
                        "db_size_bytes": db_bytes,
                        "role": role,
                        "stats": stats,
                    }))?
                );
            } else {
                let mut out = RichOutput::new(false, plain);
                out.render_cache_status(role, &cas_db_path, db_bytes, &stats);
                print!("{}", out.finish());
            }
            Ok(0)
        }
        CacheAction::Prune {
            repo,
            python: _,
            role,
            cache_dir,
            max_age_days,
            only_role,
            json: as_json,
        } => {
            let project_root = run_location::command_root(repo.as_deref())?;
            let role = SlotRole::parse(&role)?;
            let cas_db_path =
                CacheLayout::prepare_cas_db_path(cache_dir.as_deref(), role, &project_root)?;
            let mut cas = open_cas_cache_recovering(&cas_db_path)?;
            let role_filter = only_role.then_some(role);
            let removed = cas.prune_older_than_days(max_age_days, role_filter)?;
            let stats = cas.stats()?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "schema_version": "pyrn.v1",
                        "command": "cache.prune",
                        "ok": true,
                        "cas_db_path": cas_db_path,
                        "max_age_days": max_age_days,
                        "role_filter": role_filter,
                        "removed": removed,
                        "remaining_stats": stats,
                    }))?
                );
            } else {
                println!(
                    "Pruned {removed} CAS cache entries (max_age_days={max_age_days}, role_filter={:?}); {} remaining.",
                    role_filter.map(SlotRole::as_str),
                    stats.total_entries
                );
            }
            Ok(0)
        }
        CacheAction::Clear {
            repo,
            python: _,
            role,
            cache_dir,
            json: as_json,
        } => {
            let project_root = run_location::command_root(repo.as_deref())?;
            let role = SlotRole::parse(&role)?;
            let cas_db_path =
                CacheLayout::prepare_cas_db_path(cache_dir.as_deref(), role, &project_root)?;
            let cleared = remove_cas_db_files(&cas_db_path)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "schema_version": "pyrn.v1",
                        "command": "cache.clear",
                        "ok": true,
                        "cas_db_path": cas_db_path,
                        "cleared": cleared,
                    }))?
                );
            } else if cleared {
                println!("Cleared CAS cache database at {}", cas_db_path.display());
            } else {
                println!(
                    "CAS cache database already absent at {}",
                    cas_db_path.display()
                );
            }
            Ok(0)
        }
    }
}

fn describe_config_sources(project_root: &Path, cfg: &PyrnConfig) -> String {
    let mut found: Vec<&str> = Vec::new();
    if let Some(ref src) = cfg.pytest_config_source {
        found.push(src.as_str());
    }
    for name in ["pyproject.toml", ".pyrn.toml", "pyrn.toml"] {
        if project_root.join(name).is_file() && !found.contains(&name) {
            found.push(name);
        }
    }
    if found.is_empty() {
        "defaults (no pytest config, pyproject.toml, or .pyrn.toml found)".to_owned()
    } else {
        found.join(" + ")
    }
}

fn cmd_config(args: ConfigArgs, plain: bool) -> Result<i32> {
    match args.action {
        ConfigAction::Show {
            repo,
            json: as_json,
        } => {
            let project_root = run_location::command_root(repo.as_deref())?;
            let cfg = PyrnConfig::try_load_from_dir(&project_root)?;
            let sources = describe_config_sources(&project_root, &cfg);
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "schema_version": "pyrn.v1",
                        "command": "config.show",
                        "ok": true,
                        "project_root": project_root,
                        "sources": sources,
                        "config": cfg,
                    }))?
                );
            } else {
                let mut out = RichOutput::new(false, plain);
                out.render_config_show(&project_root, &sources, &cfg);
                print!("{}", out.finish());
            }
            Ok(0)
        }
        ConfigAction::Init {
            repo,
            force,
            json: as_json,
        } => {
            let project_root = run_location::command_root(repo.as_deref())?;
            let target = project_root.join(".pyrn.toml");
            if target.exists() && !force {
                bail!(
                    "'{}' already exists (pass --force to overwrite)",
                    target.display()
                );
            }
            // Only an explicit overwrite can recover the file we are about to
            // replace. An invalid pyproject or pyrn.toml still needs repair.
            let existing = PyrnConfig::load_from_dir(&project_root);
            if !existing.config_errors.is_empty()
                && !(force
                    && target.is_file()
                    && existing
                        .config_errors
                        .iter()
                        .all(|error| error.starts_with(".pyrn.toml:")))
            {
                bail!(
                    "invalid pyrn configuration: {}",
                    existing.config_errors.join("; ")
                );
            }
            let testpaths = if existing.testpaths.is_empty() {
                vec!["tests".to_owned()]
            } else {
                existing.testpaths
            };
            let testpaths_toml = testpaths
                .iter()
                .map(|p| format!("{p:?}"))
                .collect::<Vec<_>>()
                .join(", ");
            let python_files = if existing.python_files.is_empty() {
                vec!["test_*.py".to_owned(), "*_test.py".to_owned()]
            } else {
                existing.python_files
            };
            let python_files_toml = python_files
                .iter()
                .map(|p| format!("{p:?}"))
                .collect::<Vec<_>>()
                .join(", ");
            let starter = format!(
                "# pyrn configuration — https://dariuszpanas.github.io/pyrn/configuration.html\n\
testpaths = [{testpaths_toml}]\n\
python_files = [{python_files_toml}]\n\
ignore = []\n\
ignore_globs = []\n\
\n\
[tia]\n\
symbol_level_tia = true\n\
conftest_policy = \"smart_fixture_scoped\"\n\
unknown_path_policy = \"full\"\n\
env_allowlist_prefixes = [\"DJANGO_\"]\n\
extra_full_triggers = []\n\
tia_exclude = []\n\
exempt_dynamic_imports = []\n\
tainted_markers = []\n\
tainted_fixtures = [\"live_server\"]\n\
\n\
[runner]\n\
# backend = \"auto\"  # Execution backend: \"auto\", \"pyrn\", or \"pytest\"\n\
# pytest_files = []  # Test file paths or globs quarantined to native pytest lane\n\
worker_mem_mb = 300\n\
# xdist_worker_id = true  # Export PYTEST_XDIST_WORKER=gw<slot> for per-worker resources\n\
# follow_python_children = true  # Verify inputs from supported pyrn.child calls\n\
pure_autouse_guards = []\n\
serial_markers = []\n"
            );
            let mut output = tempfile::NamedTempFile::new_in(&project_root)?;
            std::io::Write::write_all(&mut output, starter.as_bytes())?;
            if force {
                output.persist(&target)
            } else {
                output.persist_noclobber(&target)
            }
            .with_context(|| format!("write '{}'", target.display()))?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "schema_version": "pyrn.v1",
                        "command": "config.init",
                        "ok": true,
                        "path": target,
                        "overwritten": force,
                    }))?
                );
            } else {
                println!("Wrote starter configuration to {}", target.display());
            }
            Ok(0)
        }
    }
}

fn cmd_self(args: SelfArgs, plain: bool) -> Result<i32> {
    match args.action {
        SelfAction::Status { json: as_json } => {
            let status = inspect_self_status()?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "schema_version": "pyrn.v1",
                        "command": "self.status",
                        "ok": true,
                        "status": status,
                    }))?
                );
            } else {
                let mut out = RichOutput::new(false, plain);
                out.render_self_status(&status);
                print!("{}", out.finish());
            }
            Ok(0)
        }
        SelfAction::Update {
            dry_run,
            version,
            json: as_json,
        } => {
            let status = inspect_self_status()?;
            let message = run_self_update(dry_run, version.as_deref())?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "schema_version": "pyrn.v1",
                        "command": "self.update",
                        "ok": true,
                        "dry_run": dry_run,
                        "requested_version": version,
                        "install_owner": status.install_owner,
                        "message": message,
                    }))?
                );
            } else {
                println!("{message}");
            }
            Ok(0)
        }
    }
}

fn cmd_completion(args: CompletionArgs) -> Result<i32> {
    let mut cmd = Cli::command();
    if args.install {
        let env = completion::CompletionEnv::from_process();
        let shell = completion::resolve_shell(args.shell, &env)?;
        let outcome = completion::install_completion(shell, &mut cmd, &env)?;
        println!(
            "Installed {} completions to {}",
            completion::shell_cli_name(outcome.shell),
            outcome.script_path.display()
        );
        if let Some(profile) = &outcome.profile_path {
            println!("Updated PowerShell profile at {}", profile.display());
        }
        if let Some(note) = &outcome.note {
            println!("{note}");
        }
        return Ok(0);
    }
    if args.uninstall {
        let env = completion::CompletionEnv::from_process();
        let shell = completion::resolve_shell(args.shell, &env)?;
        let outcome = completion::uninstall_completion(shell, &env)?;
        if outcome.removed_script || !outcome.updated_profiles.is_empty() {
            println!(
                "Removed {} completions from {}",
                completion::shell_cli_name(outcome.shell),
                outcome.script_path.display()
            );
            for profile in &outcome.updated_profiles {
                println!("Cleaned PowerShell profile at {}", profile.display());
            }
        } else {
            println!(
                "No {} completions installed at {}",
                completion::shell_cli_name(outcome.shell),
                outcome.script_path.display()
            );
        }
        return Ok(0);
    }

    let shell = args.shell.ok_or_else(|| {
        anyhow::anyhow!("missing target shell (pass <SHELL> or --install / --uninstall)")
    })?;
    let mut stdout = std::io::stdout();
    clap_complete::generate(shell, &mut cmd, "pyrn", &mut stdout);
    stdout.flush().context("flush completion output")?;
    Ok(0)
}

fn runtime_error(command: &str, json: bool, error: &dyn std::fmt::Display) -> i32 {
    let code = if command == "doctor" { 1 } else { 2 };
    if json {
        println!(
            "{}",
            json!({
                "schema_version": "pyrn.v1",
                "command": command,
                "ok": false,
                "error": error.to_string(),
                "exit_code": code,
            })
        );
    } else {
        eprintln!("{error}");
    }
    code
}

async fn cmd_doctor(args: DoctorArgs, plain: bool) -> Result<i32> {
    let project_root = run_location::command_root(args.repo.as_deref())?;
    let python_exe = match resolve_python_exe(&project_root, args.python.as_deref()) {
        Ok(python) => python,
        Err(error) => return Ok(runtime_error("doctor", args.json, &error)),
    };
    let role = SlotRole::parse(&args.role)?;

    let report =
        match collect_doctor_report(&project_root, &python_exe, role, args.cache_dir.as_deref())
            .await
        {
            Ok(report) => report,
            Err(error) if error.is::<pyrn_runner::diagnostics::UnsupportedRuntime>() => {
                return Ok(runtime_error("doctor", args.json, &error));
            }
            Err(error) => return Err(error),
        };

    let history = TimingHistory::load(Path::new(&report.timings_path));
    let mut slowest_files: Vec<(String, f64)> = history
        .file_ms
        .iter()
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    slowest_files.sort_by(|a, b| b.1.total_cmp(&a.1));
    let top_slow_files: Vec<(String, f64)> =
        slowest_files.into_iter().take(args.top_slow).collect();

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": "pyrn.v1",
                "command": "doctor",
                "ok": true,
                "doctor": report,
                "slowest_historical_files_ms": top_slow_files,
            }))?
        );
    } else {
        let mut out = RichOutput::new(false, plain);
        out.render_doctor_report(&report, &top_slow_files);
        print!("{}", out.finish());
    }

    Ok(0)
}

fn cmd_replay_git(args: ReplayGitArgs, plain: bool) -> Result<i32> {
    let project_root = resolve_repo_root(&args.repo)?;
    let tier = ConfidenceTier::parse(&args.tier)?;

    let tree = InMemoryTree::load_from_fs(&project_root)
        .with_context(|| format!("load repo snapshot '{}'", project_root.display()))?;
    let cfg = PyrnConfig::try_from_tree(&tree)?;

    let dynamic = match args.trace_in {
        Some(ref p) => Some(
            DynamicTraceIndex::load_json(p)
                .with_context(|| format!("load dynamic traces '{}'", p.display()))?,
        ),
        None => None,
    };

    let (eff_cfg, _) = GraphConfig::from_project(cfg).effective_for_tier(tier);
    let mut graph = DependencyGraph::build(&tree, dynamic.as_ref(), eff_cfg);
    if let Some(ref csv_path) = args.durations_csv {
        graph.file_durations_ms = load_file_durations_csv(csv_path)?;
    }

    let summary = replay_git_history(&project_root, &graph, args.limit, tier)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        let mut out = RichOutput::new(false, plain);
        out.render_replay_git(&summary);
        print!("{}", out.finish());
    }

    Ok(0)
}

#[derive(serde::Serialize)]
struct QualifyJsonOutput<'a> {
    schema_version: &'static str,
    command: &'static str,
    #[serde(flatten)]
    report: &'a pyrn_runner::QualifyReport,
}

async fn cmd_qualify(mut args: QualifyArgs, plain: bool) -> Result<i32> {
    let as_json = args.json;
    let env_addopts = std::env::var("PYTEST_ADDOPTS").ok();
    let mut config_file: Option<PathBuf> = None;
    if let Err(error) = pyrn_runner::discovery::normalize_run_config_file(
        &mut config_file,
        &mut args.extra_pytest_args,
        env_addopts.as_deref(),
    ) {
        return if as_json {
            Ok(runtime_error("qualify", true, &error))
        } else {
            Err(error)
        };
    }
    let (project_root, invocation_dir) = match run_location::resolve_paths(
        args.repo.as_deref(),
        &mut config_file,
        &mut args.python,
        &mut args.targets,
        &mut [],
        &mut [],
        &mut [],
    ) {
        Ok(resolved) => resolved,
        Err(error) => {
            return if as_json {
                Ok(runtime_error("qualify", true, &error))
            } else {
                Err(error)
            };
        }
    };
    let workers = match parse_workers(&args.workers) {
        Ok(w) => w,
        Err(error) => {
            return if as_json {
                Ok(runtime_error("qualify", true, &error))
            } else {
                Err(error)
            };
        }
    };
    let python_exe = match resolve_python_exe(&project_root, args.python.as_deref()) {
        Ok(python) => python,
        Err(error) => return Ok(runtime_error("qualify", as_json, &error)),
    };
    if let Err(error) = pyrn_runner::diagnostics::check_runtime(&project_root, &python_exe).await {
        return Ok(runtime_error("qualify", as_json, &error));
    }

    let run_cfg = RunConfig {
        project_root,
        python_exe,
        targets: args.targets,
        config_file,
        workers,
        role: SlotRole::Verify,
        tier: ConfidenceTier::FullVerified,
        extra_pytest_args: args.extra_pytest_args,
        env_overrides: invocation_dir
            .map(|dir| (pyrn_runner::env_fp::INVOCATION_DIR_KEY.to_owned(), dir))
            .into_iter()
            .collect(),
        ..RunConfig::default()
    };

    let report = match run_qualify(&run_cfg).await {
        Ok(report) => report,
        Err(error) => return Ok(runtime_error("qualify", as_json, &error)),
    };

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&QualifyJsonOutput {
                schema_version: "pyrn.v1",
                command: "qualify",
                report: &report,
            })?
        );
    } else {
        let mut out = RichOutput::new(false, plain);
        out.render_qualify_report(&report);
        print!("{}", out.finish());
    }

    Ok(report.exit_code)
}

async fn run_cli(cli: Cli) -> Result<i32> {
    let plain = cli.plain;
    match cli.command {
        Commands::Run(args) => Box::pin(cmd_run(*args, plain)).await,
        Commands::Qualify(args) => Box::pin(cmd_qualify(args, plain)).await,
        Commands::PrePush(args) => {
            let Some(run_args) = pre_push::run_arguments(args)? else {
                return Ok(0);
            };
            let parsed = Cli::try_parse_from(run_args)?;
            let Commands::Run(args) = parsed.command else {
                unreachable!("pre-push builds a run invocation")
            };
            // Heap-allocate the large `cmd_run` state machine so debug builds never overflow the
            // 1 MiB Windows main-thread stack that `#[tokio::main]` polls on.
            Box::pin(cmd_run(*args, plain)).await
        }
        Commands::Plan(args) => cmd_plan(args, plain),
        Commands::Daemon(args) => cmd_daemon(args).await,
        Commands::Cache(args) => cmd_cache(args, plain),
        Commands::Config(args) => cmd_config(args, plain),
        Commands::Doctor(args) => cmd_doctor(args, plain).await,
        Commands::ReplayGit(args) => cmd_replay_git(args, plain),
        Commands::SelfCmd(args) => cmd_self(args, plain),
        Commands::Completion(args) => cmd_completion(args),
    }
}

/// Route a bare invocation, test targets and run flags through the same parser
/// as an explicit `run`. Only inspect the first token after global options:
/// a later command name may be a test path, keyword expression or plugin value.
fn normalize_run_args(mut args: Vec<OsString>) -> Vec<OsString> {
    let index = args
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, arg)| *arg != "--plain")
        .map_or(args.len(), |(index, _)| index);
    let explicit = args
        .get(index)
        .and_then(|arg| arg.to_str())
        .is_some_and(|arg| {
            matches!(arg, "help" | "-h" | "--help" | "-V" | "--version")
                || Commands::has_subcommand(arg)
        });
    if !explicit {
        args.insert(index, "run".into());
    }
    if args.get(index).is_some_and(|cmd| cmd == "run") {
        for i in index + 1..args.len() {
            if args[i] == "--" {
                break;
            }
            if args[i] == "--markers"
                && args
                    .get(i + 1)
                    .is_none_or(|v| v.to_string_lossy().starts_with('-'))
            {
                args[i] = "--list-pytest-markers".into();
            }
        }
    }
    args
}

fn raw_args_want_plain(args: &[OsString]) -> bool {
    for arg in args.iter().skip(1) {
        if arg == "--" {
            break;
        }
        if arg == "--plain" {
            return true;
        }
    }
    false
}

fn find_help_target(root: &clap::Command, raw_args: &[OsString]) -> clap::Command {
    let mut current = root.clone();
    for token in raw_args {
        if token == "--" {
            break;
        }
        if token.as_encoded_bytes().starts_with(b"-") || token == "help" {
            continue;
        }
        let next = current.find_subcommand(token).cloned();
        if let Some(sub) = next {
            current = sub;
        } else {
            break;
        }
    }
    current.build();
    current
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = normalize_run_args(std::env::args_os().collect());
    report_options::normalize_coverage_args(&mut args);
    let raw_plain = raw_args_want_plain(&args);
    let cli = match Cli::try_parse_from(&args) {
        Ok(c) => c,
        Err(err) => {
            if err.kind() == ErrorKind::DisplayVersion {
                let _ = err.print();
                return ExitCode::SUCCESS;
            }
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            ) {
                let mut root = Cli::command();
                root.build();
                let target = find_help_target(&root, &args[1..]);
                let is_stderr = err.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand;
                let mut out = RichOutput::new(is_stderr, raw_plain);
                out.render_help(&target);
                if is_stderr {
                    eprint!("{}", out.finish());
                } else {
                    print!("{}", out.finish());
                }
                return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
            }
            let rendered = err.to_string();
            let mut out = RichOutput::new(true, raw_plain);
            out.render_error("Error", rendered.trim());
            eprint!("{}", out.finish());
            return ExitCode::from(2);
        }
    };

    let plain = cli.plain;
    match run_cli(cli).await {
        Ok(code) => ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(2)),
        Err(err) => {
            if plain {
                eprintln!("pyrn error: {err:#}");
            } else {
                let mut out = RichOutput::new(true, false);
                out.render_error("Error", &format!("pyrn error: {err:#}"));
                eprint!("{}", out.finish());
            }
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn implicit_run_preserves_commands_global_flags_aliases_and_passthrough() {
        let normalize =
            |args: &[&str]| normalize_run_args(args.iter().map(OsString::from).collect());
        assert_eq!(normalize(&["pyrn"]), ["pyrn", "run"]);
        assert_eq!(normalize(&["pyrn", "--plain"]), ["pyrn", "--plain", "run"]);
        assert_eq!(
            normalize(&["pyrn", "--plain", "-k", "plan", "--", "--tb=short"]),
            ["pyrn", "--plain", "run", "-k", "plan", "--", "--tb=short"]
        );
        assert_eq!(normalize(&["pyrn", "./plan"]), ["pyrn", "run", "./plan"]);
        for name in ["help", "-h", "--help", "-V", "--version"] {
            let args = ["pyrn", "--plain", name];
            assert_eq!(normalize(&args), args);
        }
        let mut command = Cli::command();
        command.build();
        for sub in command.get_subcommands() {
            let args = ["pyrn", "--plain", sub.get_name(), "--help"];
            assert_eq!(normalize(&args), args);
        }
        let alias = normalize(&["pyrn", "--plain", "cache", "stats", "--help"]);
        assert_eq!(find_help_target(&command, &alias[1..]).get_name(), "status");
        let target = normalize(&["pyrn", "tests/case.py", "--help"]);
        assert_eq!(find_help_target(&command, &target[1..]).get_name(), "run");
        let pre_push = normalize(&["pyrn", "pre-push", "--git-hook", "origin", "project"]);
        assert!(matches!(
            Cli::try_parse_from(pre_push).unwrap().command,
            Commands::PrePush(_)
        ));
    }

    #[test]
    fn redact_trace_env_always_omits_daemon_startup_values_from_json_out() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("report.json");
        let mut report = pyrn_runner::empty_report(
            "warm-daemon",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "test",
            1,
            0,
        );
        report.traces.push(pyrn_runner::DynamicTestTrace {
            env_vars_read: ["DYNAMIC_NAME".to_owned()].into(),
            ..Default::default()
        });
        let mut outcome = UnifiedRunOutcome {
            report,
            impact: None,
            env_fingerprint: String::new(),
            cache_seeded: 0,
            resource_budget: pyrn_runner::detect_worker_budget(None, Some(1), None),
            cas_reads_bypassed: false,
            tia_zero_impact: false,
            backend: BackendMode::Pyrn,
        };
        for redact in [false, true] {
            outcome.report.daemon_startup_env = Some(BTreeMap::from([(
                "DYNAMIC_NAME".to_owned(),
                Some("private-value".to_owned()),
            )]));
            write_detailed_run_report(&path, &mut outcome, true, redact).unwrap();
            let text = fs::read_to_string(&path).unwrap();
            assert!(!text.contains("daemon_startup_env"));
            assert!(!text.contains("private-value"));
            assert_eq!(text.contains("DYNAMIC_NAME"), !redact);
            assert_eq!(text.contains("dynamic:redacted_env_v1"), redact);
        }
    }

    #[test]
    fn staged_json_report_preserves_existing_links_and_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("report.json");
        let link = temp.path().join("report-link.json");
        let report = json!({"results": ["ready", "changed"]});
        let expected = serde_json::to_vec_pretty(&report).unwrap();
        fs::write(&path, "previous report").unwrap();
        fs::hard_link(&path, &link).unwrap();

        let stages = [
            tempfile::spooled_tempfile(JSON_REPORT_MEMORY_LIMIT),
            tempfile::spooled_tempfile(0),
            tempfile::spooled_tempfile_in(0, temp.path().join("missing-temp-dir")),
        ];
        for stage in stages {
            fs::write(&path, "longer previous report".repeat(20)).unwrap();
            write_json_report(&path, &report, stage).unwrap();
            assert_eq!(fs::read(&path).unwrap(), expected);
            assert_eq!(fs::read(&link).unwrap(), expected);
        }
    }

    #[test]
    fn report_serialization_failure_keeps_the_destination() {
        use serde::ser::{Error, SerializeSeq};

        struct FailingReport;

        impl serde::Serialize for FailingReport {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut values = serializer.serialize_seq(None)?;
                values.serialize_element(&"a".repeat(128 * 1024))?;
                Err(S::Error::custom("failed after staging output"))
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("report.json");
        let error = write_json_report(&path, &FailingReport, tempfile::spooled_tempfile(0));
        assert!(error.is_err());
        assert!(!path.exists());
        fs::write(&path, "previous report").unwrap();
        let error = write_json_report(&path, &FailingReport, tempfile::spooled_tempfile(0));
        assert!(error.is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "previous report");
    }

    #[test]
    fn parses_unified_run_flags_and_metrics_prefix() {
        let cli = Cli::try_parse_from([
            "pyrn",
            "run",
            "--repo",
            ".",
            "--tia",
            "--base",
            "HEAD",
            "--cache",
            "--daemon",
            "--role",
            "verify",
            "--tier",
            "strict",
            "-w",
            "auto",
            "--cov-sysmon",
            "--cov-branch",
            "--cov-source",
            "pkg.mod_a,pkg.mod_b",
            "--cov-omit",
            "*/migrations/*",
            "--cov-config",
            ".coveragerc",
            "--cov-report",
            "term-missing",
            "--cov-report",
            "xml:reports/cov.xml",
            "--cov-fail-under",
            "90.5",
            "--allow-partial-cov",
            "--metrics-kv",
            "--metrics-prefix",
            "CUSTOM_METRIC",
            "--receipt-out",
            "receipt.json",
            "--ndjson",
            "--reruns",
            "2",
            "--test-timeout",
            "30",
            "-m",
            "not slow",
            "-k",
            "leasing",
            "tests/unit/test_leasing.py",
        ])
        .expect("parse pyrn run");

        match cli.command {
            Commands::Run(r) => {
                assert!(r.tia);
                assert_eq!(r.base.as_deref(), Some("HEAD"));
                assert!(r.cache);
                assert!(r.daemon);
                assert_eq!(r.role, "verify");
                assert_eq!(r.tier, "strict");
                assert_eq!(parse_workers(&r.workers).unwrap(), None);
                assert!(r.cov_sysmon);
                assert!(r.cov_branch);
                assert_eq!(r.cov_source, vec!["pkg.mod_a", "pkg.mod_b"]);
                assert_eq!(r.cov_omit, vec!["*/migrations/*"]);
                assert_eq!(r.cov_config, Some(PathBuf::from(".coveragerc")));
                assert_eq!(
                    r.cov_report,
                    vec!["term-missing".to_owned(), "xml:reports/cov.xml".to_owned()]
                );
                assert_eq!(r.cov_fail_under, Some(90.5));
                assert!(r.allow_partial_cov);
                assert!(r.metrics_kv);
                assert_eq!(r.metrics_prefix, "CUSTOM_METRIC");
                assert!(r.ndjson);
                assert_eq!(r.reruns, 2);
                assert_eq!(r.test_timeout, 30);
                assert_eq!(r.markers.as_deref(), Some("not slow"));
                assert_eq!(r.keyword.as_deref(), Some("leasing"));
                assert_eq!(r.targets, vec!["tests/unit/test_leasing.py"]);
                assert!(r.extra_pytest_args.is_empty());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Clap definition invariants + pytest-style interspersed flags after targets.
        Cli::command().debug_assert();
        let interspersed = Cli::try_parse_from([
            "pyrn",
            "run",
            "tests/a.py",
            "tests/b.py",
            "-m",
            "not slow",
            "-n",
            "4",
            "--cov=pkg",
            "--cov-report=term",
            "--durations=20",
            "-vv",
            "-q",
            "-s",
            "-o",
            "faulthandler_timeout=90",
            "-W",
            "error",
            "--",
            "--setup-show",
        ])
        .expect("parse pytest-style interspersed flags");
        match interspersed.command {
            Commands::Run(r) => {
                assert_eq!(r.targets, vec!["tests/a.py", "tests/b.py"]);
                assert_eq!(r.markers.as_deref(), Some("not slow"));
                assert_eq!(parse_workers(&r.workers).unwrap(), Some(4));
                assert_eq!(r.cov, vec!["pkg"]);
                assert!(r.cov_source.is_empty());
                assert_eq!(r.cov_report, vec!["term"]);
                assert_eq!(r.durations, Some(20));
                assert_eq!(r.top_slow, None);
                assert_eq!(r.verbose, 2);
                assert_eq!(r.quiet, 1);
                assert!(r.no_capture);
                assert_eq!(r.override_ini, vec!["faulthandler_timeout=90"]);
                assert_eq!(r.pythonwarnings, vec!["error"]);
                assert_eq!(r.extra_pytest_args, vec!["--setup-show"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Bare `--cov` does not swallow positional targets, and `--deselect` is first-class.
        let bare_cov = Cli::try_parse_from([
            "pyrn",
            "run",
            "--cov",
            "tests/test_only.py",
            "--deselect",
            "tests/test_only.py::test_skip_me",
        ])
        .expect("parse bare --cov and --deselect");
        match bare_cov.command {
            Commands::Run(r) => {
                assert_eq!(r.cov, vec![report_options::BARE_COV]);
                assert_eq!(r.targets, vec!["tests/test_only.py"]);
                assert_eq!(r.deselect, vec!["tests/test_only.py::test_skip_me"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Default prefix when `--metrics-prefix` is omitted
        let default_cli = Cli::try_parse_from(["pyrn", "run", "--metrics-kv"])
            .expect("parse default metrics prefix");
        match default_cli.command {
            Commands::Run(r) => {
                assert!(r.metrics_kv);
                assert_eq!(r.metrics_prefix, DEFAULT_METRICS_PREFIX);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_plan_daemon_cache_doctor_replay_subcommands() {
        let plan_cli = Cli::try_parse_from([
            "pyrn",
            "plan",
            "--changed",
            "src/a.py,src/b.py",
            "--metrics-kv",
            "--metrics-prefix",
            "CUSTOM_METRIC",
            "--json",
        ])
        .expect("parse pyrn plan");
        match plan_cli.command {
            Commands::Plan(p) => {
                assert!(p.metrics_kv);
                assert_eq!(p.metrics_prefix, "CUSTOM_METRIC");
                assert_eq!(p.changed, vec!["src/a.py", "src/b.py"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        assert!(
            Cli::try_parse_from(["pyrn", "daemon", "start", "-w", "auto", "--role", "verify"])
                .is_ok()
        );
        assert!(Cli::try_parse_from(["pyrn", "daemon", "status", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["pyrn", "daemon", "stop"]).is_ok());
        assert!(Cli::try_parse_from(["pyrn", "cache", "status", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["pyrn", "cache", "stats", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["pyrn", "cache", "clear", "--json"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "pyrn",
                "cache",
                "prune",
                "--max-age-days",
                "7",
                "--only-role"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["pyrn", "doctor", "--json"]).is_ok());
        assert!(
            Cli::try_parse_from(["pyrn", "replay-git", "--limit", "30", "--tier", "strict"])
                .is_ok()
        );
        let qualify_cli = Cli::try_parse_from([
            "pyrn",
            "qualify",
            "--repo",
            ".",
            "--python",
            "python3",
            "-w",
            "2",
            "--json",
            "tests/test_a.py",
            "--",
            "-k",
            "smoke",
        ])
        .expect("parse pyrn qualify");
        match qualify_cli.command {
            Commands::Qualify(q) => {
                assert_eq!(q.repo, Some(PathBuf::from(".")));
                assert_eq!(q.python.as_deref(), Some("python3"));
                assert_eq!(parse_workers(&q.workers).unwrap(), Some(2));
                assert!(q.json);
                assert_eq!(q.targets, vec!["tests/test_a.py"]);
                assert_eq!(q.extra_pytest_args, vec!["-k", "smoke"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn workers_validation_rejects_zero_and_garbage() {
        assert_eq!(parse_workers("auto").unwrap(), None);
        assert_eq!(parse_workers("AUTO").unwrap(), None);
        assert_eq!(parse_workers("8").unwrap(), Some(8));
        assert!(parse_workers("0").is_err());
        assert!(parse_workers("abc").is_err());
    }

    #[test]
    fn plan_command_and_metrics_kv_prefixes_work_end_to_end() {
        let repo = tempfile::tempdir().expect("temp repo");
        fs::create_dir_all(repo.path().join("src")).unwrap();
        fs::create_dir_all(repo.path().join("tests")).unwrap();
        fs::write(
            repo.path().join(".pyrn.toml"),
            "testpaths = [\"tests\"]\nsymbol_level_tia = true\nworker_mem_mb = 300\n",
        )
        .unwrap();
        fs::write(
            repo.path().join("src/app.py"),
            "def alpha():\n    return 1\n\ndef beta():\n    return 2\n",
        )
        .unwrap();
        fs::write(
            repo.path().join("tests/test_alpha.py"),
            "from src.app import alpha\n\ndef test_a():\n    assert alpha() == 1\n",
        )
        .unwrap();
        fs::write(
            repo.path().join("tests/test_beta.py"),
            "from src.app import beta\n\ndef test_b():\n    assert beta() == 2\n",
        )
        .unwrap();

        // Exercise pure in-memory tree diff + planning + custom metrics prefix
        let mut base = InMemoryTree::load_from_fs(repo.path()).expect("load base tree");
        let mut cand = base.clone();
        cand.insert(
            "src/app.py",
            b"def alpha():\n    return 42\n\ndef beta():\n    return 2\n".to_vec(),
        );
        let plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
        assert_eq!(plan.selected_files, vec!["tests/test_alpha.py".to_owned()]);
        assert_eq!(plan.receipt.verdict, ExecVerdict::Pass);
        assert!(plan.receipt.to_bounded_json().len() <= pyrn_core::MAX_RECEIPT_BYTES);
        assert!(
            plan.metrics
                .to_kv_line(DEFAULT_METRICS_PREFIX)
                .starts_with("PYRN_METRIC ")
        );
        assert!(
            plan.metrics
                .to_kv_line("CUSTOM_METRIC")
                .starts_with("CUSTOM_METRIC ")
        );

        // Confirm PyrnConfig loaded `.pyrn.toml` cleanly from tree
        let cfg = PyrnConfig::from_tree(&base);
        assert!(cfg.symbol_level_tia);
        assert_eq!(cfg.worker_mem_mb, Some(300));
        assert_eq!(cfg.testpaths, vec!["tests".to_owned()]);
        base.remove("nonexistent");

        // Exercise `cmd_plan` writing a bounded receipt file with custom metrics prefix
        let receipt_path = repo.path().join("out/receipt.json");
        let code = cmd_plan(
            PlanArgs {
                python: None,
                repo: Some(repo.path().to_path_buf()),
                base: None,
                changed: vec!["src/app.py".to_owned()],
                tier: "strict".to_owned(),
                role: "verify".to_owned(),
                trace_in: None,
                ignore: Vec::new(),
                ignore_glob: Vec::new(),
                tia_exclude: Vec::new(),
                exempt_dynamic_import: Vec::new(),
                json: false,
                metrics_kv: true,
                metrics_prefix: "CUSTOM_METRIC".to_owned(),
                receipt_out: Some(receipt_path.clone()),
                all_files: true,
            },
            true,
        )
        .expect("cmd_plan");
        assert_eq!(code, 0);
        let written = fs::read(&receipt_path).expect("read receipt");
        assert!(written.len() <= pyrn_core::MAX_RECEIPT_BYTES);
        let parsed: serde_json::Value = serde_json::from_slice(&written).expect("valid json");
        assert_eq!(parsed["verdict"], "pass");
        assert_eq!(parsed["role"], "verify");
    }

    #[tokio::test]
    async fn doctor_command_succeeds_on_temp_repo() {
        let repo = tempfile::tempdir().expect("temp repo");
        let cache = tempfile::tempdir().expect("temp cache");
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
        )
        .unwrap();

        let test_python = std::env::var("PYRN_TEST_PYTHON")
            .ok()
            .filter(|p| !p.trim().is_empty())
            .or_else(|| {
                for cand in ["python", "python3"] {
                    let ok = std::process::Command::new(cand)
                        .args(["-c", "import pytest"])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success());
                    if ok {
                        return Some(cand.to_owned());
                    }
                }
                None
            });
        let code = cmd_doctor(
            DoctorArgs {
                repo: Some(repo.path().to_path_buf()),
                python: test_python.clone(),
                role: "agent".to_owned(),
                cache_dir: Some(cache.path().to_path_buf()),
                top_slow: 5,
                json: true,
            },
            true,
        )
        .await
        .expect("cmd_doctor");
        if test_python.is_some() {
            assert_eq!(code, 0);
        } else {
            assert!(code == 0 || code == 1);
        }

        let missing_code = cmd_doctor(
            DoctorArgs {
                repo: Some(repo.path().to_path_buf()),
                python: Some("definitely_not_a_python_binary_xyz".to_owned()),
                role: "agent".to_owned(),
                cache_dir: Some(cache.path().to_path_buf()),
                top_slow: 5,
                json: true,
            },
            true,
        )
        .await
        .expect("cmd_doctor missing python");
        assert_eq!(missing_code, 1);
    }

    #[test]
    fn parses_config_self_completion_and_plain_flag() {
        let cfg_cli =
            Cli::try_parse_from(["pyrn", "--plain", "config", "show", "--json"]).expect("config");
        assert!(cfg_cli.plain);
        assert!(matches!(cfg_cli.command, Commands::Config(_)));
        assert!(Cli::try_parse_from(["pyrn", "config", "init", "--force"]).is_ok());
        assert!(Cli::try_parse_from(["pyrn", "self", "status", "--json"]).is_ok());
        assert!(
            Cli::try_parse_from(["pyrn", "self", "update", "--dry-run", "--version", "0.2.0"])
                .is_ok()
        );
        assert!(Cli::try_parse_from(["pyrn", "completion", "bash"]).is_ok());
        assert!(Cli::try_parse_from(["pyrn", "completion", "powershell"]).is_ok());
        assert!(Cli::try_parse_from(["pyrn", "completion", "--install"]).is_ok());
        assert!(Cli::try_parse_from(["pyrn", "completion", "--install", "zsh"]).is_ok());
        assert!(Cli::try_parse_from(["pyrn", "completion", "--uninstall"]).is_ok());
        assert!(Cli::try_parse_from(["pyrn", "completion", "--uninstall", "fish"]).is_ok());
        assert!(Cli::try_parse_from(["pyrn", "completion"]).is_err());
        assert!(Cli::try_parse_from(["pyrn", "completion", "--install", "--uninstall"]).is_err());

        // Verify ValueHint metadata generates smart path/dir/command completions.
        let mut cmd = Cli::command();
        let zsh = String::from_utf8(completion::generate_script(Shell::Zsh, &mut cmd)).unwrap();
        assert!(
            zsh.contains("_files -/"),
            "expected directory completion hint in zsh script"
        );
        assert!(
            zsh.contains("_absolute_command_paths"),
            "expected executable completion hint in zsh script"
        );
        assert!(
            zsh.contains("_files"),
            "expected file completion hint in zsh script"
        );
    }

    #[test]
    fn config_init_and_show_and_rich_help_work() {
        let repo = tempfile::tempdir().expect("temp repo");
        let code = cmd_config(
            ConfigArgs {
                action: ConfigAction::Init {
                    repo: Some(repo.path().to_path_buf()),
                    force: false,
                    json: true,
                },
            },
            true,
        )
        .expect("config init");
        assert_eq!(code, 0);
        assert!(repo.path().join(".pyrn.toml").is_file());

        // Second init without --force must fail cleanly
        assert!(
            cmd_config(
                ConfigArgs {
                    action: ConfigAction::Init {
                        repo: Some(repo.path().to_path_buf()),
                        force: false,
                        json: false,
                    },
                },
                true,
            )
            .is_err()
        );

        let show_code = cmd_config(
            ConfigArgs {
                action: ConfigAction::Show {
                    repo: Some(repo.path().to_path_buf()),
                    json: false,
                },
            },
            true,
        )
        .expect("config show");
        assert_eq!(show_code, 0);

        // Rich help renders Options and Commands panels cleanly
        let mut root = Cli::command();
        root.build();
        let mut out = RichOutput::new(false, false);
        out.render_help(&root);
        let rendered = out.finish();
        assert!(rendered.contains("Options"));
        assert!(rendered.contains("Commands"));
        assert!(rendered.contains("completion"));
        assert!(rendered.contains("config"));
        assert!(rendered.contains("self"));

        // Install-owner detection covers cargo, uv-tool, cargo-build, and standalone
        assert_eq!(
            self_manage::detect_install_owner(Path::new("/home/u/.cargo/bin/pyrn")).0,
            "cargo"
        );
        assert_eq!(
            self_manage::detect_install_owner(Path::new(
                "/home/u/.local/share/uv/tools/pyrn/bin/pyrn"
            ))
            .0,
            "uv-tool"
        );
        assert_eq!(
            self_manage::detect_install_owner(Path::new("C:\\repo\\target\\release\\pyrn.exe")).0,
            "cargo-build"
        );
        assert_eq!(
            self_manage::detect_install_owner(Path::new("/opt/pyrn-standalone/bin/pyrn")).0,
            "standalone"
        );
    }

    #[test]
    fn parses_tb_and_verbose_flags_and_formats_failure_output() {
        let cli_vv = Cli::try_parse_from([
            "pyrn",
            "run",
            "-vv",
            "--tb=full",
            "tests/test_sample.py::test_fail",
        ])
        .expect("parse -vv --tb=full");
        match cli_vv.command {
            Commands::Run(r) => {
                assert_eq!(r.verbose, 2);
                assert_eq!(r.tb, TracebackStyle::Long);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_line =
            Cli::try_parse_from(["pyrn", "run", "-v", "--tb", "line"]).expect("parse -v --tb line");
        match cli_line.command {
            Commands::Run(r) => {
                assert_eq!(r.verbose, 1);
                assert_eq!(r.tb, TracebackStyle::Line);
                assert!(!r.exitfirst);
                assert_eq!(r.maxfail, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_x =
            Cli::try_parse_from(["pyrn", "run", "-x", "tests/test_sample.py"]).expect("parse -x");
        match cli_x.command {
            Commands::Run(r) => {
                assert!(r.exitfirst);
                assert_eq!(r.maxfail, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_mf =
            Cli::try_parse_from(["pyrn", "run", "--maxfail", "3"]).expect("parse --maxfail 3");
        match cli_mf.command {
            Commands::Run(r) => {
                assert!(!r.exitfirst);
                assert_eq!(r.maxfail, Some(3));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_lf = Cli::try_parse_from(["pyrn", "run", "--lf", "--lfnf", "none"])
            .expect("parse --lf --lfnf none");
        match cli_lf.command {
            Commands::Run(r) => {
                assert!(r.last_failed);
                assert_eq!(r.lfnf, LfnfArg::None);
                assert!(!r.failed_first);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_ff =
            Cli::try_parse_from(["pyrn", "run", "--failed-first"]).expect("parse --failed-first");
        match cli_ff.command {
            Commands::Run(r) => {
                assert!(!r.last_failed);
                assert!(r.failed_first);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_co = Cli::try_parse_from([
            "pyrn",
            "run",
            "--co",
            "--ignore",
            "tests/vendor",
            "--ignore-glob",
            "*_slow.py",
        ])
        .expect("parse --co --ignore --ignore-glob");
        match cli_co.command {
            Commands::Run(r) => {
                assert!(r.collect_only);
                assert_eq!(r.ignore, vec!["tests/vendor"]);
                assert_eq!(r.ignore_glob, vec!["*_slow.py"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let mut co_report = pyrn_runner::empty_report(
            "cold",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "test",
            8,
            1,
        );
        co_report.total_collected = 2;
        co_report.collected_nodeids = vec![
            "tests/test_a.py::test_one".to_owned(),
            "tests/test_a.py::test_two[p1]".to_owned(),
        ];
        let mut co_out = RichOutput::new(false, true);
        co_out.render_collect_only(&co_report, false, 20, 0, TracebackStyle::Auto);
        let co_s = co_out.finish();
        assert!(co_s.contains("tests/test_a.py::test_one"));
        assert!(co_s.contains("tests/test_a.py::test_two[p1]"));
        assert!(co_s.contains("2 test(s)"));

        // Empty-selection flags and diagnostic rendering.
        let cli_empty =
            Cli::try_parse_from(["pyrn", "run", "--fail-on-empty"]).expect("parse --fail-on-empty");
        match cli_empty.command {
            Commands::Run(r) => {
                assert!(r.fail_on_empty);
                assert_eq!(r.no_tests_exit_code, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli_code5 = Cli::try_parse_from(["pyrn", "run", "--no-tests-exit-code", "5"])
            .expect("parse --no-tests-exit-code 5");
        match cli_code5.command {
            Commands::Run(r) => {
                assert!(!r.fail_on_empty);
                assert_eq!(r.no_tests_exit_code, Some(5));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_junit = Cli::try_parse_from([
            "pyrn",
            "run",
            "--junitxml",
            "reports/junit.xml",
            "--junit-suite-name",
            "backend",
        ])
        .expect("parse --junitxml");
        match cli_junit.command {
            Commands::Run(r) => {
                assert_eq!(r.junitxml, Some(PathBuf::from("reports/junit.xml")));
                assert_eq!(r.junit_suite_name, "backend");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let mut empty_rep = pyrn_runner::empty_report(
            "cold",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "test",
            5,
            1,
        );
        empty_rep.deselected = 3;
        empty_rep.exit_code = 5;
        let mut out_empty = RichOutput::new(false, true);
        out_empty.render_run_report(&empty_rep, 0, 0, 20, 0, TracebackStyle::Auto, false);
        let empty_s = out_empty.finish();
        assert!(empty_s.contains("NO TESTS COLLECTED"));
        assert!(empty_s.contains("no tests collected"));

        let mut out_tia_zero = RichOutput::new(false, true);
        empty_rep.exit_code = 0;
        out_tia_zero.render_run_report(&empty_rep, 0, 0, 20, 0, TracebackStyle::Auto, true);
        let tia_s = out_tia_zero.finish();
        assert!(tia_s.contains("0 impacted tests"));
        assert!(!tia_s.contains("no tests collected"));

        let mut long_tb = String::new();
        for i in 1..=25 {
            long_tb.push_str(&format!("frame_line_{i:02}\n"));
        }
        long_tb.push_str(">       assert 1 == 2\n");
        long_tb.push_str("E       assert 1 == 2\n\n");
        long_tb.push_str("tests/test_demo.py:30: AssertionError\n");
        long_tb.push_str("--- Captured stdout call ---\n");
        long_tb.push_str("stdout-marker-line\n");
        long_tb.push_str("--- Captured log call ---\n");
        long_tb.push_str("WARNING  demo:test_demo.py:29 log-marker-line");

        let mut report = pyrn_runner::empty_report(
            "cold",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "test",
            12,
            1,
        );
        report.verdict = ExecVerdict::Failed;
        report.exit_code = 1;
        report.total_collected = 4;
        report.passed = 1;
        report.failed = 1;
        report.skipped = 1;
        report.xfailed = 1;
        report.results = vec![
            pyrn_runner::TestRecord {
                nodeid: "tests/test_demo.py::test_pass".to_owned(),
                outcome: pyrn_runner::TestOutcome::Passed,
                setup_ms: 0.1,
                call_ms: 0.4,
                teardown_ms: 0.0,
                total_ms: 0.5,
                worker_id: "w0".to_owned(),
                lane: pyrn_runner::ResourceLane::Hermetic,
                fast_path: true,
                attempts: 1,
                longrepr: None,
            },
            pyrn_runner::TestRecord {
                nodeid: "tests/test_demo.py::test_fail".to_owned(),
                outcome: pyrn_runner::TestOutcome::Failed,
                setup_ms: 0.1,
                call_ms: 1.0,
                teardown_ms: 0.1,
                total_ms: 1.2,
                worker_id: "w0".to_owned(),
                lane: pyrn_runner::ResourceLane::Hermetic,
                fast_path: false,
                attempts: 1,
                longrepr: Some(long_tb),
            },
            pyrn_runner::TestRecord {
                nodeid: "tests/test_demo.py::test_skip".to_owned(),
                outcome: pyrn_runner::TestOutcome::Skipped,
                setup_ms: 0.1,
                call_ms: 0.0,
                teardown_ms: 0.0,
                total_ms: 0.1,
                worker_id: "w0".to_owned(),
                lane: pyrn_runner::ResourceLane::Hermetic,
                fast_path: false,
                attempts: 1,
                longrepr: None,
            },
            pyrn_runner::TestRecord {
                nodeid: "tests/test_demo.py::test_xf".to_owned(),
                outcome: pyrn_runner::TestOutcome::Xfailed,
                setup_ms: 0.1,
                call_ms: 0.2,
                teardown_ms: 0.0,
                total_ms: 0.3,
                worker_id: "w0".to_owned(),
                lane: pyrn_runner::ResourceLane::Hermetic,
                fast_path: false,
                attempts: 1,
                longrepr: None,
            },
        ];

        // Default auto + verbose=0 truncates early frames but keeps captured sections.
        let mut out_auto = RichOutput::new(false, true);
        out_auto.render_run_report(&report, 0, 0, 20, 0, TracebackStyle::Auto, false);
        let auto_s = out_auto.finish();
        assert!(!auto_s.contains("frame_line_01"));
        assert!(auto_s.contains("earlier lines omitted"));
        assert!(auto_s.contains("stdout-marker-line"));
        assert!(auto_s.contains("log-marker-line"));
        assert!(!auto_s.contains("tests/test_demo.py::test_pass PASSED"));

        // `-v` prints per-test outcome lines.
        let mut out_v = RichOutput::new(false, true);
        out_v.render_run_report(&report, 0, 0, 20, 1, TracebackStyle::Auto, false);
        let v_s = out_v.finish();
        assert!(v_s.contains("tests/test_demo.py::test_pass PASSED"));
        assert!(v_s.contains("tests/test_demo.py::test_fail FAILED"));
        assert!(v_s.contains("tests/test_demo.py::test_skip SKIPPED"));
        assert!(v_s.contains("tests/test_demo.py::test_xf XFAIL"));

        // `-vv` upgrades `--tb=auto` to complete untruncated output.
        let mut out_vv = RichOutput::new(false, true);
        out_vv.render_run_report(&report, 0, 0, 20, 2, TracebackStyle::Auto, false);
        let vv_s = out_vv.finish();
        assert!(vv_s.contains("frame_line_01"));
        assert!(vv_s.contains("stdout-marker-line"));
        assert!(!vv_s.contains("earlier lines omitted"));

        // `--tb=long` prints complete untruncated output even without `-vv`.
        let mut out_long = RichOutput::new(false, true);
        out_long.render_run_report(&report, 0, 0, 20, 0, TracebackStyle::Long, false);
        let long_s = out_long.finish();
        assert!(long_s.contains("frame_line_01"));
        assert!(long_s.contains("log-marker-line"));

        // `--tb=line` shows one-line summary without frame stack or captured sections.
        let mut out_line = RichOutput::new(false, true);
        out_line.render_run_report(&report, 0, 0, 20, 0, TracebackStyle::Line, false);
        let line_s = out_line.finish();
        assert!(line_s.contains("tests/test_demo.py:30: AssertionError"));
        assert!(line_s.contains("assert 1 == 2"));
        assert!(!line_s.contains("frame_line_25"));
        assert!(!line_s.contains("stdout-marker-line"));

        // `--tb=no` suppresses tracebacks and sections completely.
        let mut out_no = RichOutput::new(false, true);
        out_no.render_run_report(&report, 0, 0, 20, 0, TracebackStyle::No, false);
        let no_s = out_no.finish();
        assert!(no_s.contains("[Failed] tests/test_demo.py::test_fail"));
        assert!(!no_s.contains("AssertionError"));
        assert!(!no_s.contains("stdout-marker-line"));
    }

    #[test]
    fn plan_avoids_negative_zero() {
        // Zero reduction in `pyrn plan` renders `0.0% reduction`, never `-0.0% reduction`.
        let mut tree = InMemoryTree::default();
        tree.insert("app.py", b"def a(): return 1\n".to_vec());
        tree.insert(
            "tests/test_a.py",
            b"import app\ndef test_a(): assert app.a() == 1\n".to_vec(),
        );
        tree.insert("tests/test_b.py", b"def test_b(): assert True\n".to_vec());
        let full_plan = plan_python_tests(
            None,
            &tree,
            None,
            &PlanOptions {
                tier: ConfidenceTier::FullVerified,
                ..PlanOptions::default()
            },
        );
        let mut plan_out = RichOutput::new(false, true);
        plan_out.render_plan_report(&full_plan, SlotRole::Agent, false);
        let plan_s = plan_out.finish();
        assert!(plan_s.contains("0.0% reduction"), "got:\n{plan_s}");
        assert!(!plan_s.contains("-0.0% reduction"), "got:\n{plan_s}");

        let partial_plan = plan_python_tests(
            None,
            &tree,
            None,
            &PlanOptions {
                tier: ConfidenceTier::StrictImpacted,
                explicit_changed: Some(vec![ChangedFileSpec::all("app.py")]),
                ..PlanOptions::default()
            },
        );
        let mut partial_out = RichOutput::new(false, true);
        partial_out.render_plan_report(&partial_plan, SlotRole::Agent, false);
        let partial_s = partial_out.finish();
        assert!(partial_s.contains("-50.0% reduction"), "got:\n{partial_s}");
    }

    #[test]
    fn parses_backend_and_inspection_flags_on_run() {
        for (raw, expected) in [
            ("auto", BackendArg::Auto),
            ("pyrn", BackendArg::Pyrn),
            ("pytest", BackendArg::Pytest),
        ] {
            let cli =
                Cli::try_parse_from(["pyrn", "run", "--backend", raw]).expect("parse backend");
            let Commands::Run(run) = cli.command else {
                unreachable!();
            };
            assert_eq!(run.backend, Some(expected));
        }

        let default_cli = Cli::try_parse_from(["pyrn", "run"]).expect("parse default backend");
        let Commands::Run(run) = default_cli.command else {
            unreachable!();
        };
        assert_eq!(run.backend, None);

        let inspect = Cli::try_parse_from(["pyrn", "run", "--fixtures", "--pdb"])
            .expect("parse inspection flags");
        let Commands::Run(run) = inspect.command else {
            unreachable!();
        };
        assert!(run.list_pytest_fixtures);
        assert!(run.pdb);

        let hybrid = Cli::try_parse_from([
            "pyrn",
            "run",
            "--pytest-files",
            "tests/legacy/*.py",
            "--pytest-files",
            "tests/test_old.py",
        ])
        .expect("parse repeatable --pytest-files");
        let Commands::Run(run) = hybrid.command else {
            unreachable!();
        };
        assert_eq!(
            run.pytest_files,
            vec!["tests/legacy/*.py", "tests/test_old.py"]
        );
    }
}
