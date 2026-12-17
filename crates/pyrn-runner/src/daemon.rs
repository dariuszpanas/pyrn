//! Persistent Warm Worker Pool Daemon (`pyrn daemon start|stop|status`, `pyrn run --daemon`).
//!
//! Keeps pre-booted, affinity-partitioned Python workers alive across runs, segregated by
//! `(SlotRole, project_fp, runtime_fp)`:
//! - Zero Python startup, zero `django.setup()`, zero `conftest.py` reload on warm runs.
//! - Content-hashed BLAKE3 `core_epoch` detection: if `src/`, `conftest.py`, `pyproject.toml`,
//!   `.pyrn.toml`, or migrations change, workers are transparently recycled.
//! - If only test files change (including same-second, same-size edits OR deletions), broadcasts
//!   `WorkerCommand::Invalidate` to EVERY worker (busy or idle) before dispatch.
//! - Supports `SerialExternal` (`serial_markers`) lanes lazily, client env/flag forwarding,
//!   non-blocking `daemon status`, per-request error isolation, `--trace`, `--cov-sysmon`, and
//!   unified `--tia --cache` explicit nodeid subsets.

use crate::compute_runtime_env_fingerprint;
use crate::discovery::{
    DiscoveredFile, DiscoveryEnv, DiscoveryEnvWithCache, DiscoveryOptions, RepoFingerprint,
    collect_configured_report_output_paths_with_env, collect_file_conftest_scopes,
    compute_migrations_hash, detect_pytest_supports_isolated_subdir_conftests,
    diff_changed_test_files, discover_test_files_with_config_root_and_cache,
    merge_explicit_allowlists, normalize_ignore_entries, resolve_effective_discovery_for_root,
    resolve_run_targets, scan_daemon_repo_fingerprint, to_rel_posix,
};
use crate::env_fp::{self, resolve_python_exe_for_project};
use crate::isolation::{
    CacheLayout, clean_canonical_path, extract_config_file_from_addopts,
    extract_config_file_from_args, generate_auth_token, has_non_empty_cov_filters,
    invalidate_pycache_for_dirs, invalidate_pycache_for_rel_paths,
    merge_and_report_coverage_shards_with_env, path_is_within, prepare_pycache_prefix,
    prepare_short_sandbox_root, resolve_cov_config, short_sandbox_root, validate_cov_fail_under,
    validate_cov_filters, validate_cov_report_specs, write_private_file_atomic,
};
use crate::progress::{
    DAEMON_STREAM_CHANNEL_CAPACITY, DaemonStreamSender, LiveProgress, daemon_stream_channel,
};
use crate::protocol::{
    ConfidenceTier, CoverageFilterOptions, DaemonOutputStream, DaemonRequest, DaemonResponse,
    DaemonRunOverrides, DaemonStreamEvent, ExecVerdict, IgnoreFilterOptions, LastFailedNoFailures,
    ResourceLane, RunReport, SlotRole, StreamEvent, TestRecord, WorkerCommand, WorkerEvent,
};
use crate::resources::{ResourceBudget, detect_worker_budget};
use crate::scheduler::{
    AffinityWorkQueue, LastFailedStore, MODULE_FIXTURE_SHARDING_ENV, TimingHistory,
    compute_unfiltered_whole_files, module_fixture_sharding_enabled,
};
use crate::supervisor::{
    ENV_REMOVE_SENTINEL, LiveWorker, RunConfig, SharedStdoutSink, WorkerSpawnSpec,
    apply_coverage_reports, empty_report, execute_on_pool_with_daemon_stream,
    finalize_worker_sessions, find_daemon_root_seed_anchor, spawn_worker_pool_with_sink,
    spawn_worker_with_generation_and_sink,
};
use anyhow::{Context, Result, anyhow, bail};
use pyrn_core::config::PyrnConfig;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify};

/// Hard cap on a single RPC request line (16 MiB) to guard against malformed/runaway clients.
const MAX_DAEMON_REQUEST_BYTES: usize = 16 * 1024 * 1024;
// A run report can include captured output and tracing for the entire suite.
const MAX_DAEMON_RESPONSE_BYTES: u64 = 256 * 1024 * 1024;
/// Bound per-frame writes so a frozen/stalled client cannot block daemon cleanup indefinitely.
const DAEMON_STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonStateFile {
    pub pid: u32,
    pub host: String,
    pub port: u16,
    pub auth_token: String,
    pub project_root: String,
    pub role: SlotRole,
    pub workers: usize,
}

#[derive(Clone, Debug)]
pub struct DaemonServeConfig {
    pub project_root: PathBuf,
    pub python_exe: String,
    pub config_file: Option<PathBuf>,
    pub markers: Option<String>,
    /// `None` uses container-aware physical-core auto-sizing (`-w auto`).
    pub workers: Option<usize>,
    pub role: SlotRole,
    pub cache_dir: Option<PathBuf>,
    pub sqlite_template: bool,
    pub extra_pytest_args: Vec<String>,
}

/// RAII guard ensuring `daemon.json` is cleaned up whenever `serve_daemon` exits.
struct DaemonStateFileGuard(Option<PathBuf>);

impl DaemonStateFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn cleanup_now(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

impl Drop for DaemonStateFileGuard {
    fn drop(&mut self) {
        self.cleanup_now();
    }
}

fn absolutize_runtime_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        clean_canonical_path(path.to_path_buf())
    } else if let Ok(cwd) = std::env::current_dir() {
        clean_canonical_path(cwd.join(path))
    } else {
        path.to_path_buf()
    }
}

/// Collect `pyrn`-owned runtime/state directories (configured `cache_dir`, resolved
/// `CacheLayout` project/runtime directories, worker sandbox root, and effective
/// `PYRN_CACHE_DIR` / `PYTHONPYCACHEPREFIX`) plus Hypothesis's runtime storage directory
/// (`.hypothesis` and effective `HYPOTHESIS_STORAGE_DIRECTORY`, which Hypothesis writes to during
/// normal test runs via `constants/`, `examples/`, `tmp/`, `unicode_data/`, and `patches/`) so
/// `scan_daemon_repo_fingerprint` ignores them whenever they lie strictly inside the repository
/// (while `normalize_excluded_repo_rel_paths` guarantees the repository root itself is never
/// excluded).
fn collect_pyrn_runtime_excluded_paths(
    cache_dir: Option<&Path>,
    cache: &CacheLayout,
    sandbox_parent: &Path,
    env_map: &BTreeMap<String, String>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(dir) = cache_dir {
        push_unique(absolutize_runtime_path(dir));
    }
    push_unique(absolutize_runtime_path(&cache.project_dir));
    push_unique(absolutize_runtime_path(&cache.runtime_dir));
    if let Some(cas_parent) = cache.cas_db_path.parent() {
        push_unique(absolutize_runtime_path(cas_parent));
    }
    push_unique(absolutize_runtime_path(sandbox_parent));
    for path in crate::discovery::hypothesis_storage_paths(env_map) {
        push_unique(path);
    }
    for env_key in ["PYRN_CACHE_DIR", "PYTHONPYCACHEPREFIX"] {
        if let Some(raw) = env_fp::env_get(env_map, env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let p = Path::new(trimmed);
                if p.is_absolute() {
                    push_unique(clean_canonical_path(p.to_path_buf()));
                } else {
                    // Relative env paths may be resolved against `project_root` (worker CWD)
                    // or daemon CWD; record both so either layout is safely excluded.
                    push_unique(p.to_path_buf());
                    push_unique(absolutize_runtime_path(p));
                }
            }
        }
    }
    out
}

#[derive(Clone, Debug)]
struct DaemonStatusSnapshot {
    workers_total: usize,
    workers_hermetic: usize,
    workers_sqlite: usize,
    code_epoch: String,
    migrations_hash: String,
    runs_served: u64,
    markers: Option<String>,
    config_file: Option<String>,
    extra_pytest_args: Vec<String>,
    daemon_runtime_env_fp: Option<String>,
}

fn verified_daemon_runtime_fp(
    fp: Option<&str>,
    opaque_startup: bool,
    workers: &[LiveWorker],
) -> Option<String> {
    fp.filter(|_| {
        !opaque_startup
            && !workers.is_empty()
            && workers
                .iter()
                .all(|worker| worker.unverified_audit_callback == Some(false))
    })
    .map(str::to_owned)
}

impl DaemonStatusSnapshot {
    fn from_runtime(rt: &DaemonRuntime) -> Self {
        let workers_hermetic = rt
            .pool
            .iter()
            .filter(|w| w.lane == ResourceLane::Hermetic)
            .count();
        let workers_sqlite = rt
            .pool
            .iter()
            .filter(|w| w.lane == ResourceLane::SqliteDjango)
            .count();
        Self {
            workers_total: rt.pool.len(),
            workers_hermetic,
            workers_sqlite,
            code_epoch: rt.repo_fp.core_epoch.clone(),
            migrations_hash: rt.current_migrations_hash.clone(),
            runs_served: rt.runs_served,
            markers: rt.cfg.markers.clone(),
            config_file: rt
                .cfg
                .config_file
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            extra_pytest_args: rt.cfg.extra_pytest_args.clone(),
            daemon_runtime_env_fp: verified_daemon_runtime_fp(
                rt.daemon_runtime_env_fp.as_deref(),
                rt.opaque_startup,
                &rt.pool,
            ),
        }
    }
}

struct DaemonRuntime {
    cfg: DaemonServeConfig,
    canon_root: PathBuf,
    cache: CacheLayout,
    budget: ResourceBudget,
    base_lanes: Vec<ResourceLane>,
    worker_listener: Arc<Mutex<TcpListener>>,
    spawn_spec: WorkerSpawnSpec,
    pool: Vec<LiveWorker>,
    pyrn_cfg: PyrnConfig,
    repo_fp: RepoFingerprint,
    current_migrations_hash: String,
    history: TimingHistory,
    runs_served: u64,
    /// Raw process environment at daemon start (excluding volatile sandbox/shell keys).
    daemon_base_env: BTreeMap<String, String>,
    /// Canonicalized active worker pool environment (for change detection).
    active_env_canon: BTreeMap<String, String>,
    /// Normalized active environment map (matches `collect_normalized_env` for `env_fp::env_get`).
    active_env_normalized: BTreeMap<String, String>,
    daemon_runtime_env_fp: Option<String>,
    opaque_startup: bool,
    /// Effective `(config_file, extra_pytest_args, passthrough_stdout)` currently booted on `pool`.
    active_config_file: Option<PathBuf>,
    active_extra_pytest_args: Vec<String>,
    active_passthrough_stdout: bool,
    /// Subdirectory `conftest.py` anchors seeded at boot (`_prepareconfig`) on `pool` because they
    /// declare `pytest_plugins` or early startup hooks (e.g. `pytest_addoption`).
    active_initial_conftests: Vec<PathBuf>,
    /// Explicitly configured report/coverage output paths excluded from repository fingerprinting.
    excluded_report_outputs: BTreeSet<PathBuf>,
    /// True once at least one run executed on the current warm pool (so subsequent `--cov` runs
    /// recycle fresh workers to measure module import-time definitions accurately).
    pool_has_executed_runs: bool,
    /// An empty pool may be claimed by the next plain request before idle refill starts.
    retired_targets: Option<Vec<String>>,
    /// Shared swappable sink forwarding `-s` / `--capture=no` worker stdout to an active streaming client.
    stdout_sink: SharedStdoutSink,
}

struct StdoutSinkGuard(Option<SharedStdoutSink>);

impl StdoutSinkGuard {
    fn install(slot: &SharedStdoutSink, emitter: &DaemonStreamSender) -> Self {
        let tx = emitter.clone();
        let cb: crate::supervisor::StdoutChunkFn = Arc::new(move |text: &str| {
            tx.emit_output(DaemonOutputStream::Stdout, text);
        });
        if let Ok(mut guard) = slot.write() {
            *guard = Some(cb);
        }
        Self(Some(Arc::clone(slot)))
    }

    fn clear(&mut self) {
        if let Some(slot) = self.0.take()
            && let Ok(mut guard) = slot.write()
        {
            *guard = None;
        }
    }
}

impl Drop for StdoutSinkGuard {
    fn drop(&mut self) {
        self.clear();
    }
}

enum RunReplyChannel {
    Direct(tokio::net::tcp::OwnedWriteHalf),
    Streaming {
        emitter: Option<DaemonStreamSender>,
        writer: tokio::task::JoinHandle<Option<tokio::net::tcp::OwnedWriteHalf>>,
    },
}

impl RunReplyChannel {
    fn start(w_half: tokio::net::tcp::OwnedWriteHalf, stream_events: bool) -> Self {
        if !stream_events {
            return Self::Direct(w_half);
        }
        let (emitter, mut rx) = daemon_stream_channel(DAEMON_STREAM_CHANNEL_CAPACITY);
        let writer = tokio::spawn(async move {
            let mut w = w_half;
            while let Some(event) = rx.recv().await {
                match tokio::time::timeout(
                    DAEMON_STREAM_WRITE_TIMEOUT,
                    write_daemon_resp(&mut w, &DaemonResponse::Event { event }),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    _ => {
                        drop(rx);
                        return None;
                    }
                }
            }
            Some(w)
        });
        Self::Streaming {
            emitter: Some(emitter),
            writer,
        }
    }

    fn emitter(&self) -> Option<DaemonStreamSender> {
        match self {
            Self::Direct(_) => None,
            Self::Streaming { emitter, .. } => emitter.clone(),
        }
    }

    async fn finish_and_send(self, resp: &DaemonResponse) {
        match self {
            Self::Direct(mut w) => {
                let _ = write_daemon_resp(&mut w, resp).await;
                let _ = w.shutdown().await;
            }
            Self::Streaming { emitter, writer } => {
                drop(emitter);
                if let Ok(Some(mut w)) = writer.await {
                    let _ = tokio::time::timeout(
                        DAEMON_STREAM_WRITE_TIMEOUT,
                        write_daemon_resp(&mut w, resp),
                    )
                    .await;
                    let _ = w.shutdown().await;
                }
            }
        }
    }
}

struct ProgressTickerGuard {
    progress: Arc<LiveProgress>,
    ticker: Option<tokio::task::JoinHandle<()>>,
}

impl ProgressTickerGuard {
    fn start(progress: Arc<LiveProgress>) -> Self {
        let ticker = if progress.is_enabled() {
            let interval = progress.tick_interval();
            let weak = Arc::downgrade(&progress);
            Some(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    let Some(p) = weak.upgrade() else {
                        break;
                    };
                    p.tick_render();
                }
            }))
        } else {
            None
        };
        Self { progress, ticker }
    }

    fn finish(&mut self) {
        if let Some(handle) = self.ticker.take() {
            handle.abort();
        }
        self.progress.finish();
    }
}

impl Drop for ProgressTickerGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

const INITIAL_BOOT_CONFTEST_HOOKS: &[&str] = &[
    "pytest_addoption",
    "pytest_sessionstart",
    "pytest_load_initial_conftests",
    "pytest_cmdline_parse",
    "pytest_cmdline_main",
];

fn mentions_initial_boot_symbol(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    text.contains("pytest_plugins")
        || INITIAL_BOOT_CONFTEST_HOOKS
            .iter()
            .any(|hook| text.contains(hook))
}

fn conftest_requires_initial_boot_seed(conftest_path: &Path) -> bool {
    let Ok(bytes) = fs::read(conftest_path) else {
        return false;
    };
    let parsed =
        pyrn_core::parser::parse_python_file("conftest.py", &bytes, "", &PyrnConfig::default());
    if parsed.parse_fallback {
        return false;
    }
    !parsed.pytest_plugins.is_empty()
        || parsed.module_bound_names.contains("pytest_plugins")
        || parsed
            .top_level_runtime_bound_names
            .contains("pytest_plugins")
        || parsed
            .hook_symbols
            .iter()
            .any(|h| INITIAL_BOOT_CONFTEST_HOOKS.contains(&h.as_str()))
        || INITIAL_BOOT_CONFTEST_HOOKS
            .iter()
            .any(|h| parsed.module_bound_names.contains(*h))
        || parsed
            .imports
            .iter()
            .any(|imp| !imp.is_local && imp.is_wildcard)
        || parsed.defines_module_getattr
        || (parsed.uses_unresolved_namespace && mentions_initial_boot_symbol(&bytes))
}

fn clean_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn is_test_subdir_name(name: &std::ffi::OsStr) -> bool {
    let s = name.to_string_lossy();
    #[cfg(windows)]
    {
        s.to_ascii_lowercase().starts_with("test")
    }
    #[cfg(not(windows))]
    {
        s.starts_with("test")
    }
}

fn is_dir_ignored_for_seed(
    canon_root: &Path,
    dir: &Path,
    norm_ignores: &[String],
    ignore_globs: &[String],
) -> bool {
    if norm_ignores.is_empty() && ignore_globs.is_empty() {
        return false;
    }
    let canon_dir =
        clean_canonical_path(fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()));
    let rel = to_rel_posix(canon_root, &canon_dir);
    let rel = rel.trim_end_matches('/');
    if rel.is_empty() || rel == "." {
        return false;
    }
    if norm_ignores.iter().any(|raw| {
        let ig = raw.trim_end_matches('/');
        !ig.is_empty()
            && (rel == ig
                || (rel.len() > ig.len()
                    && rel.starts_with(ig)
                    && rel.as_bytes()[ig.len()] == b'/'))
    }) {
        return true;
    }
    ignore_globs
        .iter()
        .any(|pat| pyrn_core::config::simple_glob_match(pat, rel))
}

fn push_anchor_and_test_children(
    anchor: PathBuf,
    canon_root: &Path,
    norm_ignores: &[String],
    ignore_globs: &[String],
    anchors: &mut Vec<PathBuf>,
) {
    if !anchor.exists() {
        return;
    }
    let is_dir = anchor.is_dir();
    anchors.push(anchor.clone());
    if !is_dir {
        return;
    }
    let Ok(entries) = fs::read_dir(&anchor) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|entry| {
            let p = entry.path();
            (is_test_subdir_name(&entry.file_name())
                && p.is_dir()
                && !is_dir_ignored_for_seed(canon_root, &p, norm_ignores, ignore_globs))
            .then_some(p)
        })
        .collect();
    children.sort();
    anchors.extend(children);
}

fn has_noconftest_arg(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "--noconftest" {
            return true;
        }
    }
    false
}

struct InitialConftestQuery<'a> {
    project_root: &'a Path,
    canon_root: &'a Path,
    raw_targets: &'a [String],
    explicit_init_paths: Option<&'a BTreeSet<String>>,
    effective_pyrn_cfg: &'a PyrnConfig,
    effective_config_file: Option<&'a Path>,
    effective_raw_extra_args: &'a [String],
    effective_env_addopts: Option<&'a str>,
    effective_worker_args: &'a [String],
    norm_ignores: &'a [String],
    ignore_globs: &'a [String],
    discovered_files: &'a [DiscoveredFile],
}

/// Mirror pytest's `_set_initial_conftests` anchor rules to collect every subdirectory
/// `conftest.py` that MUST be seeded during `_prepareconfig` (before `pm._configured = True`),
/// specifically those declaring `pytest_plugins` or pre-collection startup hooks such as
/// `pytest_addoption`. Root `conftest.py` is already handled by `find_daemon_root_seed_anchor`.
fn collect_required_initial_conftests(query: &InitialConftestQuery<'_>) -> Vec<PathBuf> {
    if has_noconftest_arg(query.effective_worker_args) {
        return Vec::new();
    }

    let lexical_root = if query.project_root.is_absolute() {
        clean_lexical_path(query.project_root)
    } else {
        clean_lexical_path(&absolutize_runtime_path(query.project_root))
    };
    let mut anchors: Vec<PathBuf> = Vec::new();

    // TIA and cache filtering can rewrite targets to individual files. Only
    // original user selections qualify as explicit pytest startup anchors.
    let original = query.explicit_init_paths.map(|paths| {
        paths
            .iter()
            .map(|p| {
                if p.is_empty() {
                    ".".to_owned()
                } else {
                    p.clone()
                }
            })
            .collect::<Vec<_>>()
    });
    let targets = original.as_deref().unwrap_or(query.raw_targets);
    if !targets.is_empty() {
        for raw in targets {
            let path_part = raw.split_once("::").map_or(raw.as_str(), |(p, _)| p);
            if path_part.is_empty() {
                continue;
            }
            let p = Path::new(path_part);
            let joined = if p.is_absolute() {
                clean_lexical_path(p)
            } else {
                clean_lexical_path(&lexical_root.join(p))
            };
            push_anchor_and_test_children(
                joined,
                query.canon_root,
                query.norm_ignores,
                query.ignore_globs,
                &mut anchors,
            );
        }
    } else {
        let effective = resolve_effective_discovery_for_root(
            query.project_root,
            query.effective_pyrn_cfg,
            query.effective_config_file,
            query.effective_raw_extra_args,
            query.effective_env_addopts,
            false,
        );
        if effective.explicit_testpaths && !effective.config.testpaths.is_empty() {
            let mut matched_glob_rels: BTreeSet<String> = BTreeSet::new();
            for tp in &effective.config.testpaths {
                let norm_tp = pyrn_core::normalize_rel_path(tp);
                let norm_tp = norm_tp.trim_end_matches('/');
                if norm_tp.is_empty() {
                    continue;
                }
                if norm_tp.contains(['*', '?', '[']) {
                    for f in query.discovered_files {
                        let rel = f.rel_path.trim_end_matches('/');
                        let mut cur = Some(rel);
                        while let Some(cand) = cur {
                            if !cand.is_empty()
                                && pyrn_core::config::simple_glob_match(norm_tp, cand)
                            {
                                matched_glob_rels.insert(cand.to_owned());
                            }
                            cur = cand.rsplit_once('/').map(|(parent, _)| parent);
                        }
                    }
                } else {
                    let p = Path::new(tp);
                    let joined = if p.is_absolute() {
                        clean_lexical_path(p)
                    } else {
                        clean_lexical_path(&lexical_root.join(p))
                    };
                    push_anchor_and_test_children(
                        joined,
                        query.canon_root,
                        query.norm_ignores,
                        query.ignore_globs,
                        &mut anchors,
                    );
                }
            }
            for rel in matched_glob_rels {
                push_anchor_and_test_children(
                    clean_lexical_path(&lexical_root.join(rel)),
                    query.canon_root,
                    query.norm_ignores,
                    query.ignore_globs,
                    &mut anchors,
                );
            }
        }
        if anchors.is_empty() {
            push_anchor_and_test_children(
                lexical_root.clone(),
                query.canon_root,
                query.norm_ignores,
                query.ignore_globs,
                &mut anchors,
            );
        }
    }

    let mut cache: HashMap<PathBuf, bool> = HashMap::new();
    let mut raw_seeds: BTreeSet<PathBuf> = BTreeSet::new();
    let mut inspect_ancestors = |start: &Path, stop_root: &Path| {
        let mut cur = if start.is_dir() {
            Some(start)
        } else {
            start.parent()
        };
        while let Some(dir) = cur {
            if dir == stop_root || !path_is_within(dir, stop_root) {
                break;
            }
            let cf = dir.join("conftest.py");
            if cf.is_file() {
                let canon_cf = clean_canonical_path(fs::canonicalize(&cf).unwrap_or(cf));
                if canon_cf.parent() != Some(query.canon_root)
                    && path_is_within(&canon_cf, query.canon_root)
                {
                    let needed = *cache
                        .entry(canon_cf.clone())
                        .or_insert_with(|| conftest_requires_initial_boot_seed(&canon_cf));
                    if needed {
                        raw_seeds.insert(canon_cf);
                    }
                }
            }
            cur = dir.parent();
        }
    };

    for anchor in &anchors {
        let canon_anchor =
            clean_canonical_path(fs::canonicalize(anchor).unwrap_or_else(|_| anchor.clone()));
        inspect_ancestors(&canon_anchor, query.canon_root);
        if *anchor != canon_anchor {
            inspect_ancestors(anchor, &lexical_root);
        }
    }

    // Pytest walks upward from each concrete seed file to `rootpath`, so any seed whose parent
    // directory is a proper ancestor of a deeper seed is redundant.
    let all_seeds: Vec<PathBuf> = raw_seeds.into_iter().collect();
    all_seeds
        .iter()
        .filter(|cand| {
            let Some(cand_dir) = cand.parent() else {
                return true;
            };
            !all_seeds.iter().any(|other| {
                other != *cand
                    && other.parent().is_some_and(|other_dir| {
                        other_dir != cand_dir && path_is_within(other_dir, cand_dir)
                    })
            })
        })
        .cloned()
        .collect()
}

// These conftests already live in every worker. Recycling workers between
// sibling branches cannot isolate hooks that are active at boot.
fn exclude_seeded_conftests(
    canon_root: &Path,
    initial: &[PathBuf],
    file_conftest_scopes: &mut HashMap<String, crate::discovery::FileConftestScope>,
) {
    if !initial.is_empty() {
        let mut seeded_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        for seed_cf in initial {
            let mut cur = seed_cf.parent();
            while let Some(dir) = cur {
                if dir == canon_root || !path_is_within(dir, canon_root) {
                    break;
                }
                if !seeded_dirs.insert(dir.to_path_buf()) {
                    break;
                }
                cur = dir.parent();
            }
        }
        if !seeded_dirs.is_empty() {
            for scope in file_conftest_scopes.values_mut() {
                scope
                    .non_isolated_conftests
                    .retain(|d| !seeded_dirs.contains(d));
            }
        }
    }
}

pub(crate) fn cold_initial_conftests(
    cfg: &RunConfig,
    pyrn_cfg: &PyrnConfig,
    env_addopts: Option<&str>,
    worker_args: &[String],
    norm_ignores: &[String],
    files: &[DiscoveredFile],
    file_conftest_scopes: &mut HashMap<String, crate::discovery::FileConftestScope>,
) -> Vec<PathBuf> {
    let canon_root = clean_canonical_path(
        fs::canonicalize(&cfg.project_root).unwrap_or_else(|_| cfg.project_root.clone()),
    );
    let initial = collect_required_initial_conftests(&InitialConftestQuery {
        project_root: &cfg.project_root,
        canon_root: &canon_root,
        raw_targets: &cfg.targets,
        explicit_init_paths: cfg.explicit_init_paths.as_ref(),
        effective_pyrn_cfg: pyrn_cfg,
        effective_config_file: cfg.config_file.as_deref(),
        effective_raw_extra_args: &cfg.extra_pytest_args,
        effective_env_addopts: env_addopts,
        effective_worker_args: worker_args,
        norm_ignores,
        ignore_globs: &cfg.ignore_globs,
        discovered_files: files,
    });
    exclude_seeded_conftests(&canon_root, &initial, file_conftest_scopes);
    initial
}

/// Compute default initial subdirectory `conftest.py` anchors for `daemon start` so the first
/// default or in-tree warm run does not recycle a freshly booted pool when `testpaths` contains a
/// `conftest.py` declaring `pytest_plugins` or pre-collection startup hooks (`pytest_addoption`).
///
/// Returns empty when `--noconftest` is active or configured `testpaths` contain glob patterns
/// (which require discovered file paths and stay lazily seeded on the first run).
fn collect_default_boot_initial_conftests(
    project_root: &Path,
    canon_root: &Path,
    pyrn_cfg: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_addopts: Option<&str>,
    worker_args: &[String],
) -> Vec<PathBuf> {
    if has_noconftest_arg(worker_args) {
        return Vec::new();
    }
    let effective = resolve_effective_discovery_for_root(
        project_root,
        pyrn_cfg,
        config_file,
        extra_pytest_args,
        env_addopts,
        false,
    );
    if effective.explicit_testpaths
        && effective
            .config
            .testpaths
            .iter()
            .any(|tp| tp.contains(['*', '?', '[']))
    {
        return Vec::new();
    }
    collect_required_initial_conftests(&InitialConftestQuery {
        project_root,
        canon_root,
        raw_targets: &[],
        explicit_init_paths: None,
        effective_pyrn_cfg: pyrn_cfg,
        effective_config_file: config_file,
        effective_raw_extra_args: extra_pytest_args,
        effective_env_addopts: env_addopts,
        effective_worker_args: worker_args,
        norm_ignores: &[],
        ignore_globs: &[],
        discovered_files: &[],
    })
}

fn is_volatile_daemon_env_key(key: &str) -> bool {
    const VOLATILE: &[&str] = &[
        "_",
        "SHLVL",
        "OLDPWD",
        "PWD",
        "PYTEST_CURRENT_TEST",
        "PYTEST_XDIST_WORKER",
        "PYTEST_XDIST_WORKER_COUNT",
        "PYTEST_XDIST_TESTRUNUID",
        "PYRN_WORKER_ID",
        "PYRN_PORT_START",
        "PYRN_PORT_END",
        "TMP",
        "TEMP",
        "TMPDIR",
        "PYTHONPYCACHEPREFIX",
        "COVERAGE_FILE",
        "COV_CORE_SOURCE",
        "COV_CORE_CONFIG",
        "COV_CORE_DATAFILE",
        "FORCE_COLOR",
        "CLICOLOR_FORCE",
    ];
    VOLATILE.iter().any(|v| key.eq_ignore_ascii_case(v))
}

fn collect_raw_env_filtered() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in std::env::vars() {
        if !is_volatile_daemon_env_key(&k) && !k.eq_ignore_ascii_case(env_fp::INVOCATION_DIR_KEY) {
            map.insert(k, v);
        }
    }
    map
}

fn collect_client_env_for_daemon(overrides: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut map = collect_raw_env_filtered();
    for (k, v) in overrides {
        if is_volatile_daemon_env_key(k) {
            continue;
        }
        #[cfg(windows)]
        {
            let existing: Vec<String> = map
                .keys()
                .filter(|ek| ek.eq_ignore_ascii_case(k))
                .cloned()
                .collect();
            for ek in existing {
                map.remove(&ek);
            }
        }
        if v == ENV_REMOVE_SENTINEL {
            map.remove(k);
            continue;
        }
        map.insert(k.clone(), v.clone());
    }
    map
}

fn canonicalize_env_for_compare(raw: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        if is_volatile_daemon_env_key(k) {
            continue;
        }
        #[cfg(windows)]
        let key = k.to_ascii_uppercase();
        #[cfg(not(windows))]
        let key = k.clone();
        out.insert(key, v.clone());
    }
    out
}

fn build_normalized_env_map(raw: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in raw {
        if v == ENV_REMOVE_SENTINEL {
            continue;
        }
        #[cfg(windows)]
        {
            map.insert(k.to_ascii_uppercase(), v.clone());
        }
        map.insert(k.clone(), v.clone());
    }
    map
}

fn build_env_overrides_for_pool(
    daemon_base: &BTreeMap<String, String>,
    client_raw: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let base_canon = canonicalize_env_for_compare(daemon_base);
    let client_canon = canonicalize_env_for_compare(client_raw);
    let mut overrides = BTreeMap::new();

    for (k, v) in client_raw {
        if is_volatile_daemon_env_key(k) {
            continue;
        }
        #[cfg(windows)]
        let lookup = k.to_ascii_uppercase();
        #[cfg(not(windows))]
        let lookup = k.clone();
        if base_canon.get(&lookup) != Some(v) {
            overrides.insert(k.clone(), v.clone());
        }
    }
    for k in daemon_base.keys() {
        if is_volatile_daemon_env_key(k) {
            continue;
        }
        #[cfg(windows)]
        let lookup = k.to_ascii_uppercase();
        #[cfg(not(windows))]
        let lookup = k.clone();
        if !client_canon.contains_key(&lookup) {
            overrides.insert(k.clone(), ENV_REMOVE_SENTINEL.to_owned());
        }
    }
    overrides
}

async fn recycle_incompatible_pool_workers(
    pool: &mut Vec<LiveWorker>,
    queue: &AffinityWorkQueue,
    spawn_spec: &WorkerSpawnSpec,
    listener: &Arc<Mutex<TcpListener>>,
    stdout_sink: &SharedStdoutSink,
) -> Result<u64> {
    let mut rec_ms = 0u64;

    if queue.has_serial_external()
        && let Some(pos) = pool
            .iter()
            .position(|w| w.lane == ResourceLane::SerialExternal)
        && queue.serial_worker_needs_recycle(
            &pool[pos].loaded_subdir_conftests,
            pool[pos].tainted_dynamic_plugin,
        )
    {
        let t0 = Instant::now();
        let old = pool.remove(pos);
        old.graceful_shutdown().await;
        rec_ms += t0.elapsed().as_millis() as u64;
    }

    let any_tainted_general = pool.iter().any(|w| {
        w.lane != ResourceLane::SerialExternal
            && (!w.loaded_subdir_conftests.is_empty() || w.tainted_dynamic_plugin)
    });
    if !any_tainted_general {
        return Ok(rec_ms);
    }

    let worker_tuples: Vec<(ResourceLane, BTreeSet<PathBuf>, bool)> = pool
        .iter()
        .map(|w| {
            (
                w.lane,
                w.loaded_subdir_conftests.clone(),
                w.tainted_dynamic_plugin,
            )
        })
        .collect();
    let uncovered = queue.count_uncovered_general_scopes(&worker_tuples);
    if uncovered == 0 {
        return Ok(rec_ms);
    }

    // 1. Prefer recycling tainted workers that have zero compatible units in this run.
    let mut recycle_indices: Vec<usize> = Vec::new();
    for (idx, w) in pool.iter().enumerate() {
        if recycle_indices.len() >= uncovered {
            break;
        }
        if w.lane != ResourceLane::SerialExternal
            && (!w.loaded_subdir_conftests.is_empty() || w.tainted_dynamic_plugin)
            && !queue.general_worker_has_compatible_work(
                &w.loaded_subdir_conftests,
                w.tainted_dynamic_plugin,
            )
        {
            recycle_indices.push(idx);
        }
    }

    // 2. If still uncovered, recycle duplicate owners sharing the exact same non-empty conftest
    //    scope while keeping at least one warm owner per active scope.
    if recycle_indices.len() < uncovered {
        let mut seen_scopes: BTreeSet<BTreeSet<PathBuf>> = BTreeSet::new();
        for (idx, w) in pool.iter().enumerate() {
            if recycle_indices.contains(&idx) || w.lane == ResourceLane::SerialExternal {
                continue;
            }
            if w.tainted_dynamic_plugin {
                if recycle_indices.len() < uncovered {
                    recycle_indices.push(idx);
                }
                continue;
            }
            if !w.loaded_subdir_conftests.is_empty()
                && !seen_scopes.insert(w.loaded_subdir_conftests.clone())
                && recycle_indices.len() < uncovered
            {
                recycle_indices.push(idx);
            }
        }
    }

    if recycle_indices.is_empty() {
        return Ok(rec_ms);
    }

    let t0 = Instant::now();
    recycle_indices.sort_unstable_by(|a, b| b.cmp(a));
    let mut handles = Vec::with_capacity(recycle_indices.len());
    for idx in recycle_indices {
        let old = pool.swap_remove(idx);
        let slot = old.slot_index;
        let lane = old.lane;
        let next_gen = old.generation.saturating_add(1);
        let spec = spawn_spec.clone();
        let lst = Arc::clone(listener);
        let sink = Arc::clone(stdout_sink);
        handles.push(tokio::spawn(async move {
            old.graceful_shutdown().await;
            let (rspec, rlst) = match TcpListener::bind("127.0.0.1:0").await {
                Ok(l) => match l.local_addr() {
                    Ok(addr) => {
                        let mut s = spec.clone();
                        s.port = addr.port();
                        (s, Arc::new(Mutex::new(l)))
                    }
                    Err(_) => (spec, lst),
                },
                Err(_) => (spec, lst),
            };
            spawn_worker_with_generation_and_sink(
                &rspec,
                &rlst,
                slot,
                lane,
                0,
                next_gen,
                Some(sink),
            )
            .await
        }));
    }
    for h in handles {
        let fresh = h
            .await
            .context("selective daemon worker recycle panicked")??;
        pool.push(fresh);
    }
    pool.sort_by_key(|w| w.slot_index);
    rec_ms += t0.elapsed().as_millis() as u64;
    Ok(rec_ms)
}

/// Start the warm persistent daemon server (runs until `daemon stop` or Ctrl-C).
pub async fn serve_daemon(cfg: DaemonServeConfig) -> Result<()> {
    Box::pin(serve_daemon_inner(cfg)).await
}

async fn serve_daemon_inner(cfg: DaemonServeConfig) -> Result<()> {
    let canon_root = clean_canonical_path(
        fs::canonicalize(&cfg.project_root).unwrap_or_else(|_| cfg.project_root.clone()),
    );
    let pyrn_cfg = PyrnConfig::load_from_dir(&cfg.project_root);
    let needs_sqlite_template = cfg.sqlite_template
        && crate::discovery::project_needs_django_sqlite_template(&cfg.project_root, None);
    let migrations_hash = if needs_sqlite_template {
        compute_migrations_hash(&cfg.project_root, &cfg.python_exe)
    } else {
        "no-django-sqlite".to_owned()
    };
    let cache = CacheLayout::prepare(
        cfg.cache_dir.as_deref(),
        cfg.role,
        &cfg.project_root,
        &cfg.python_exe,
        &migrations_hash,
    )?;

    // Refuse duplicate `daemon start` if an active daemon already serves this `(role, repo, python)`;
    // automatically clean up stale `daemon.json` files left behind by killed processes.
    if cache.daemon_state_path.is_file() {
        match send_daemon_request_with_timeout(
            &cache.daemon_state_path,
            Duration::from_secs(2),
            |auth_token| DaemonRequest::Status { auth_token },
        )
        .await
        {
            Ok(DaemonResponse::Status { pid, .. }) => {
                bail!(
                    "warm daemon is already running for {} (pid={pid}, state={}); stop it first with `pyrn daemon stop`",
                    cfg.project_root.display(),
                    cache.daemon_state_path.display()
                );
            }
            // Only definitive connection failures and corrupt state remove the
            // file. A slow daemon may still own a live pool.
            Err(_) if !cache.daemon_state_path.try_exists()? => {}
            Err(err) => return Err(err.context("could not verify existing daemon state")),
            Ok(_) => bail!("unexpected response from existing daemon during startup"),
        }
    }

    let worker_listener = TcpListener::bind("127.0.0.1:0").await?;
    let worker_port = worker_listener.local_addr()?.port();
    let mut worker_listener = Arc::new(Mutex::new(worker_listener));
    let worker_token = generate_auth_token();

    let root_seed_anchor = find_daemon_root_seed_anchor(&cfg.project_root);

    let daemon_base_env = collect_raw_env_filtered();
    let active_env_canon = canonicalize_env_for_compare(&daemon_base_env);
    let active_env_normalized = build_normalized_env_map(&daemon_base_env);
    let initial_env_addopts = env_fp::env_get(&active_env_normalized, "PYTEST_ADDOPTS");
    let config_file = cfg
        .config_file
        .clone()
        .or_else(|| extract_config_file_from_args(&cfg.extra_pytest_args, &cfg.project_root))
        .or_else(|| {
            initial_env_addopts
                .and_then(|raw| extract_config_file_from_addopts(raw, &cfg.project_root))
        })
        .or_else(|| PyrnConfig::detect_pytest_config_in_dir(&cfg.project_root));

    let initial_runtime_env = compute_runtime_env_fingerprint(
        &cfg.project_root,
        &cfg.python_exe,
        cfg.config_file.as_deref(),
        &cfg.extra_pytest_args,
        &active_env_normalized,
        None,
    );
    let resolved_python = initial_runtime_env
        .as_ref()
        .map(|(evidence, _)| {
            evidence
                .interpreter
                .resolved_python_exe
                .to_string_lossy()
                .into_owned()
        })
        .or_else(|| {
            resolve_python_exe_for_project(
                &cfg.python_exe,
                &cfg.project_root,
                &active_env_normalized,
            )
            .map(|p| p.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| cfg.python_exe.clone());
    let opaque_startup = initial_runtime_env
        .as_ref()
        .is_some_and(|(evidence, _)| evidence.opaque_startup);
    let daemon_runtime_env_fp = initial_runtime_env.map(|(_, fp)| fp);

    let initial_worker_args = crate::discovery::effective_worker_pytest_args_with_env(
        &cfg.project_root,
        &pyrn_cfg,
        config_file.as_deref(),
        &cfg.extra_pytest_args,
        initial_env_addopts,
    );

    // Pre-seed default initial subdirectory `conftest.py` anchors declaring `pytest_plugins` or
    // early startup hooks (e.g. `pytest_addoption`) so the first default/in-tree warm run avoids
    // an immediate full-pool recycle. If pre-seeding fails (e.g. broken `tests/conftest.py`),
    // fall back to `root_seed_anchor` so daemon boot and unrelated sibling targets stay unblocked.
    let default_initial_conftests = collect_default_boot_initial_conftests(
        &cfg.project_root,
        &canon_root,
        &pyrn_cfg,
        config_file.as_deref(),
        &cfg.extra_pytest_args,
        initial_env_addopts,
        &initial_worker_args,
    );
    let (conftest_seed_dir, extra_conftest_seeds) =
        if let Some((first_seed, rest_seeds)) = default_initial_conftests.split_first() {
            (Some(first_seed.clone()), rest_seeds.to_vec())
        } else {
            (root_seed_anchor.clone(), Vec::new())
        };

    // Keep `spawn_spec.markers = None` so `pyrn_worker.py` preserves `pyproject.toml` `addopts -m`
    // as `default_markexpr`; `cfg.markers` is applied per run as the fallback when requests omit `-m`.
    // Keep `cov_sysmon: true` so `apply_env_with_cov_branch` preserves explicit `COVERAGE_CORE`
    // overrides on all Python versions while injecting default `sysmon` only on Python >= 3.12.
    let mut spawn_spec = WorkerSpawnSpec {
        project_root: cfg.project_root.clone(),
        python_exe: resolved_python,
        worker_script: cache.worker_script.clone(),
        config_file: config_file.clone(),
        conftest_seed_dir,
        extra_conftest_seeds,
        markers: None,
        sqlite_template_path: needs_sqlite_template.then_some(cache.sqlite_template_path.clone()),
        sandbox_parent: short_sandbox_root(),
        cov_shard_dir: None,
        cov_sysmon: true,
        cov_branch: false,
        cov_source: Vec::new(),
        cov_include: Vec::new(),
        cov_omit: Vec::new(),
        cov_config: None,
        pure_autouse_guards: pyrn_cfg.pure_autouse_guards.clone(),
        pure_collection_hooks: pyrn_cfg.pure_collection_hooks.clone(),
        pure_static_collection_files: Vec::new(),
        tainted_markers: pyrn_cfg.tainted_markers.clone(),
        tainted_fixtures: pyrn_cfg.tainted_fixtures.clone(),
        extra_pytest_args: initial_worker_args,
        env_addopts_forwarded: true,
        xdist_worker_id: pyrn_cfg.xdist_worker_id,
        follow_python_children: pyrn_cfg.follow_python_children,
        capture_boot_trace: true,
        metadata_root_watch: false,
        reflect_symbol_lines: None,
        env_overrides: BTreeMap::new(),
        passthrough_stdout: false,
        host: "127.0.0.1".to_owned(),
        port: worker_port,
        auth_token: worker_token,
    };

    // Bind the file versions before workers can import from the worktree.
    let initial_env_cov_file = env_fp::env_get(&active_env_normalized, "COVERAGE_FILE");
    let initial_runtime_exclusions = collect_pyrn_runtime_excluded_paths(
        cfg.cache_dir.as_deref(),
        &cache,
        &spawn_spec.sandbox_parent,
        &active_env_normalized,
    );
    let initial_excluded_outputs = collect_configured_report_output_paths_with_env(
        &cfg.project_root,
        &pyrn_cfg,
        config_file.as_deref(),
        &cfg.extra_pytest_args,
        initial_env_addopts,
        initial_env_cov_file,
        &initial_runtime_exclusions,
        &[],
    );
    let repo_fp: RepoFingerprint =
        scan_daemon_repo_fingerprint(&cfg.project_root, &pyrn_cfg, &initial_excluded_outputs);
    let excluded_report_outputs: BTreeSet<PathBuf> = initial_excluded_outputs.into_iter().collect();

    // Use the inventory we already took, never the first request's filter.
    // Keep an explicit pool size and allow non-Python collections to start
    // normally when the fingerprint has no test files to estimate from.
    let file_cap = (cfg.workers.unwrap_or(0) == 0 && !repo_fp.test_files.is_empty())
        .then_some(repo_fp.test_files.len());
    let budget = detect_worker_budget(Some(&cfg.project_root), cfg.workers, file_cap);
    let w = budget.selected_workers.max(1);
    let sqlite_w = if w == 1 { 1 } else { ((w * 2) / 5).max(1) };
    let herm_w = w - sqlite_w;
    let mut base_lanes = vec![ResourceLane::SqliteDjango; sqlite_w];
    base_lanes.resize(w, ResourceLane::Hermetic);

    let stdout_sink: SharedStdoutSink = Arc::new(StdRwLock::new(None));
    let t_boot = Instant::now();
    let (pool, active_initial_conftests) = if default_initial_conftests.is_empty() {
        (
            spawn_worker_pool_with_sink(
                &spawn_spec,
                &worker_listener,
                &base_lanes,
                Some(Arc::clone(&stdout_sink)),
            )
            .await?,
            Vec::new(),
        )
    } else {
        match spawn_worker_pool_with_sink(
            &spawn_spec,
            &worker_listener,
            &base_lanes,
            Some(Arc::clone(&stdout_sink)),
        )
        .await
        {
            Ok(pool) => (pool, default_initial_conftests),
            Err(err) => {
                eprintln!(
                    "[pyrn daemon] default initial conftest pre-seed failed (falling back to root anchor): {err}"
                );
                // Rebind listener and rotate auth token so late connections from aborted pre-seed
                // workers can never race into the root-anchor fallback pool.
                let fallback_listener = TcpListener::bind("127.0.0.1:0").await?;
                spawn_spec.port = fallback_listener.local_addr()?.port();
                spawn_spec.auth_token = generate_auth_token();
                spawn_spec.conftest_seed_dir = root_seed_anchor;
                spawn_spec.extra_conftest_seeds.clear();
                worker_listener = Arc::new(Mutex::new(fallback_listener));
                (
                    spawn_worker_pool_with_sink(
                        &spawn_spec,
                        &worker_listener,
                        &base_lanes,
                        Some(Arc::clone(&stdout_sink)),
                    )
                    .await?,
                    Vec::new(),
                )
            }
        }
    };
    let history = TimingHistory::load(&cache.timings_path);

    let rpc_listener = TcpListener::bind("127.0.0.1:0").await?;
    let rpc_port = rpc_listener.local_addr()?.port();
    let rpc_token = Arc::new(generate_auth_token());

    let state = DaemonStateFile {
        pid: std::process::id(),
        host: "127.0.0.1".to_owned(),
        port: rpc_port,
        auth_token: (*rpc_token).clone(),
        project_root: cfg.project_root.to_string_lossy().into_owned(),
        role: cfg.role,
        workers: pool.len(),
    };
    write_daemon_state(&cache.daemon_state_path, &state)?;
    let state_guard = Arc::new(Mutex::new(DaemonStateFileGuard::new(
        cache.daemon_state_path.clone(),
    )));

    eprintln!(
        "[pyrn daemon] READY pid={} role={} {} (hermetic={}, sqlite={}) port={} boot={}ms state={}",
        state.pid,
        cfg.role.as_str(),
        budget.explain(),
        herm_w,
        sqlite_w,
        rpc_port,
        t_boot.elapsed().as_millis(),
        cache.daemon_state_path.display()
    );

    let project_root_str = Arc::new(cfg.project_root.to_string_lossy().into_owned());
    let daemon_role = cfg.role;
    let active_extra_pytest_args = cfg.extra_pytest_args.clone();
    let runtime = DaemonRuntime {
        cfg,
        canon_root,
        cache,
        budget,
        base_lanes,
        worker_listener,
        spawn_spec,
        pool,
        pyrn_cfg,
        repo_fp,
        current_migrations_hash: migrations_hash,
        history,
        runs_served: 0,
        daemon_base_env,
        active_env_canon,
        active_env_normalized,
        daemon_runtime_env_fp,
        opaque_startup,
        active_config_file: config_file,
        active_extra_pytest_args,
        active_passthrough_stdout: false,
        active_initial_conftests,
        excluded_report_outputs,
        pool_has_executed_runs: false,
        retired_targets: None,
        stdout_sink,
    };
    let status_snapshot = Arc::new(StdRwLock::new(DaemonStatusSnapshot::from_runtime(&runtime)));
    let runtime = Arc::new(Mutex::new(runtime));
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());
    let stop_requested = Arc::new(AtomicBool::new(false));
    let refill_cancel = Arc::new(Notify::new());

    loop {
        if shutdown_flag.load(Ordering::Acquire) {
            break;
        }
        let notified = shutdown_notify.notified();
        let stream = tokio::select! {
            res = rpc_listener.accept() => match res {
                Ok((s, _)) => s,
                Err(err) => {
                    eprintln!("[pyrn daemon] accept error: {err}");
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                }
            },
            _ = tokio::signal::ctrl_c() => {
                stop_requested.store(true, Ordering::Release);
                refill_cancel.notify_waiters();
                break;
            }
            () = notified => {
                break;
            }
        };

        let rt = Arc::clone(&runtime);
        let snap = Arc::clone(&status_snapshot);
        let tok = Arc::clone(&rpc_token);
        let proj_str = Arc::clone(&project_root_str);
        let guard = Arc::clone(&state_guard);
        let shut_flag = Arc::clone(&shutdown_flag);
        let shut_notify = Arc::clone(&shutdown_notify);
        let stop_req = Arc::clone(&stop_requested);
        let ref_cancel = Arc::clone(&refill_cancel);

        tokio::spawn(async move {
            handle_daemon_connection(
                stream,
                rt,
                snap,
                tok,
                proj_str,
                daemon_role,
                guard,
                shut_flag,
                shut_notify,
                stop_req,
                ref_cancel,
            )
            .await;
        });
    }

    {
        let mut rt = runtime.lock().await;
        shutdown_pool_parallel(&mut rt.pool).await;
    }
    state_guard.lock().await.cleanup_now();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_daemon_connection(
    stream: TcpStream,
    runtime: Arc<Mutex<DaemonRuntime>>,
    status_snapshot: Arc<StdRwLock<DaemonStatusSnapshot>>,
    rpc_token: Arc<String>,
    project_root_str: Arc<String>,
    daemon_role: SlotRole,
    state_guard: Arc<Mutex<DaemonStateFileGuard>>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    stop_requested: Arc<AtomicBool>,
    refill_cancel: Arc<Notify>,
) {
    let _ = stream.set_nodelay(true);
    let (r_half, mut w_half) = stream.into_split();
    let mut reader = BufReader::new(r_half);

    // Read raw bytes so invalid UTF-8 or abrupt client resets NEVER crash the daemon server.
    let mut raw_buf = Vec::new();
    let read_res = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                break;
            }
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if raw_buf.len() + take > MAX_DAEMON_REQUEST_BYTES {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        "request exceeds maximum size",
                    ));
                }
                raw_buf.extend_from_slice(&chunk[..take]);
                reader.consume(take);
                break;
            }
            let len = chunk.len();
            if raw_buf.len() + len > MAX_DAEMON_REQUEST_BYTES {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    "request exceeds maximum size",
                ));
            }
            raw_buf.extend_from_slice(chunk);
            reader.consume(len);
        }
        Ok::<usize, std::io::Error>(raw_buf.len())
    })
    .await;

    let n = match read_res {
        Ok(Ok(n)) => n,
        Ok(Err(err)) => {
            if err.kind() == ErrorKind::InvalidData {
                let _ = write_daemon_resp(
                    &mut w_half,
                    &DaemonResponse::Error {
                        message: format!("invalid request: {err}"),
                    },
                )
                .await;
            }
            return;
        }
        Err(_) => return,
    };
    if n == 0 {
        return;
    }

    let line = match String::from_utf8(raw_buf) {
        Ok(s) => s,
        Err(_) => {
            let _ = write_daemon_resp(
                &mut w_half,
                &DaemonResponse::Error {
                    message: "invalid UTF-8 request".to_owned(),
                },
            )
            .await;
            return;
        }
    };

    let req: DaemonRequest = match serde_json::from_str(line.trim_end()) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_daemon_resp(
                &mut w_half,
                &DaemonResponse::Error {
                    message: format!("invalid request: {e}"),
                },
            )
            .await;
            return;
        }
    };

    let check_audit_callbacks = matches!(&req, DaemonRequest::AuditStatus { .. });
    match req {
        DaemonRequest::Status { auth_token } | DaemonRequest::AuditStatus { auth_token } => {
            if auth_token != *rpc_token {
                let _ = write_daemon_resp(
                    &mut w_half,
                    &DaemonResponse::Error {
                        message: "unauthorized".to_owned(),
                    },
                )
                .await;
                return;
            }
            // Ordinary status remains nonblocking. An all-hit admission can wait
            // briefly for the previous request's worker reset before probing.
            let mut runtime_guard = if check_audit_callbacks {
                tokio::time::timeout(Duration::from_secs(1), runtime.lock())
                    .await
                    .ok()
            } else {
                None
            };
            let s = status_snapshot
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|e| e.into_inner().clone());
            let daemon_runtime_env_fp = if check_audit_callbacks {
                if let Some(rt) = runtime_guard.as_mut() {
                    let fp = verified_daemon_runtime_fp(
                        rt.daemon_runtime_env_fp.as_deref(),
                        rt.opaque_startup,
                        &rt.pool,
                    );
                    if fp.is_some() && confirm_idle_worker_audit_callbacks(&mut rt.pool).await {
                        fp
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                s.daemon_runtime_env_fp.clone()
            };
            drop(runtime_guard);
            let startup_contract = crate::protocol::DaemonStartupContract {
                markers: s.markers.clone(),
                config_file: s.config_file.clone(),
                extra_pytest_args: s.extra_pytest_args.clone(),
            };
            let _ = write_daemon_resp(
                &mut w_half,
                &DaemonResponse::Status {
                    pid: std::process::id(),
                    project_root: (*project_root_str).clone(),
                    role: daemon_role,
                    workers_total: s.workers_total,
                    workers_hermetic: s.workers_hermetic,
                    workers_sqlite: s.workers_sqlite,
                    code_epoch: s.code_epoch,
                    migrations_hash: s.migrations_hash,
                    runs_served: s.runs_served,
                    marker_selection: Some(crate::protocol::DaemonMarkerSelection {
                        markers: s.markers,
                    }),
                    config_file: s.config_file,
                    extra_pytest_args: Box::new(s.extra_pytest_args),
                    daemon_runtime_env_fp,
                    startup_contract: Some(Box::new(startup_contract)),
                },
            )
            .await;
        }
        DaemonRequest::Stop { auth_token } => {
            if auth_token != *rpc_token {
                let _ = write_daemon_resp(
                    &mut w_half,
                    &DaemonResponse::Error {
                        message: "unauthorized".to_owned(),
                    },
                )
                .await;
                return;
            }
            stop_requested.store(true, Ordering::Release);
            refill_cancel.notify_waiters();
            {
                let mut rt = runtime.lock().await;
                shutdown_pool_parallel(&mut rt.pool).await;
                update_snapshot(&status_snapshot, &rt);
            }
            state_guard.lock().await.cleanup_now();
            let _ = write_daemon_resp(&mut w_half, &DaemonResponse::Stopped).await;
            shutdown_flag.store(true, Ordering::Release);
            shutdown_notify.notify_waiters();
        }
        DaemonRequest::Run {
            auth_token,
            paths,
            markers,
            keyword,
            test_timeout_secs,
            reruns,
            fast_path,
            shard_heavy,
            trace,
            trace_granularity,
            trace_symbols,
            cov_sysmon,
            cov_out,
            cov_filters,
            explicit_nodeids_by_file,
            exclude_nodeids_by_file,
            maxfail,
            last_failed,
            last_failed_no_failures,
            failed_first,
            ignore_filters,
            collect_only,
            run_overrides,
        } => {
            if auth_token != *rpc_token {
                let _ = write_daemon_resp(
                    &mut w_half,
                    &DaemonResponse::Error {
                        message: "unauthorized".to_owned(),
                    },
                )
                .await;
                return;
            }

            let DaemonRunOverrides {
                config_file,
                extra_pytest_args,
                client_env,
                passthrough_stdout,
                cov_report,
                cov_fail_under,
                report_outputs,
                speculative_custom_files,
                explicit_init_paths,
                reflect_symbol_lines,
                speculative_cache_hits,
                stream_events,
            } = *run_overrides;

            let reply = RunReplyChannel::start(w_half, stream_events);
            let queued = Instant::now();
            let mut rt = match runtime.try_lock() {
                Ok(guard) => guard,
                Err(_) => {
                    if let Some(em) = reply.emitter() {
                        em.emit(DaemonStreamEvent::Phase {
                            label: "waiting for warm daemon".to_owned(),
                        });
                    }
                    runtime.lock().await
                }
            };
            let queue_ms = queued.elapsed().as_millis() as u64;
            if stop_requested.load(Ordering::Acquire) {
                reply
                    .finish_and_send(&DaemonResponse::Error {
                        message: "daemon is stopping".to_owned(),
                    })
                    .await;
                return;
            }
            let effective_markers_contract = markers.clone().or_else(|| rt.cfg.markers.clone());
            let effective_cfg_contract = config_file
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| rt.cfg.config_file.clone());
            let effective_extra_contract = crate::merge_daemon_and_client_extra_args(
                &rt.cfg.extra_pytest_args,
                &extra_pytest_args,
                config_file.is_some(),
            );
            let marker_selection = crate::protocol::DaemonMarkerSelection {
                markers: effective_markers_contract.clone(),
            };
            let startup_contract = crate::protocol::DaemonStartupContract {
                markers: effective_markers_contract,
                config_file: crate::normalize_contract_config_path(
                    &rt.cfg.project_root,
                    effective_cfg_contract.as_deref(),
                ),
                extra_pytest_args: effective_extra_contract,
            };
            let run_params = DaemonRunParams {
                paths,
                markers,
                keyword,
                test_timeout_secs,
                reruns,
                fast_path,
                shard_heavy,
                trace,
                trace_granularity,
                trace_symbols,
                cov_sysmon,
                cov_out,
                cov_filters: *cov_filters,
                explicit_nodeids_by_file: explicit_nodeids_by_file.map(|b| *b),
                exclude_nodeids_by_file: exclude_nodeids_by_file.map(|b| *b),
                maxfail,
                last_failed,
                last_failed_no_failures,
                failed_first,
                ignore_filters: *ignore_filters,
                collect_only,
                config_file,
                extra_pytest_args,
                client_env,
                passthrough_stdout,
                cov_report,
                cov_fail_under,
                report_outputs,
                speculative_custom_files,
                explicit_init_paths,
                reflect_symbol_lines,
                speculative_cache_hits,
            };

            let stream_emitter = reply.emitter();
            match Box::pin(execute_daemon_run_locked(
                &mut rt,
                run_params,
                stream_emitter,
            ))
            .await
            {
                Ok((mut resp, post_action)) => {
                    if let DaemonResponse::RunResult { report } = &mut resp {
                        report.daemon_queue_ms = Some(queue_ms);
                        report.wall_ms = queued.elapsed().as_millis() as u64;
                        report.daemon_marker_selection = Some(marker_selection);
                        report.daemon_startup_contract = Some(startup_contract);
                    }
                    update_snapshot(&status_snapshot, &rt);
                    // Flush before housekeeping. Keep the lock until every worker has
                    // either reset successfully or left the pool.
                    reply.finish_and_send(&resp).await;
                    drop(resp);
                    let plain_targets = match post_action {
                        Some(PostRunPoolAction::Reset {
                            surviving,
                            plain_targets,
                        }) => {
                            match broadcast_invalidate_all(
                                surviving,
                                &[],
                                &rt.spawn_spec,
                                &rt.worker_listener,
                                plain_targets.is_some(),
                                &rt.stdout_sink,
                            )
                            .await
                            {
                                Ok(refreshed)
                                    if refreshed.is_empty() && plain_targets.is_some() =>
                                {
                                    plain_targets
                                }
                                Ok(refreshed) => {
                                    rt.pool = refreshed;
                                    update_snapshot(&status_snapshot, &rt);
                                    return;
                                }
                                Err(err) => {
                                    eprintln!(
                                        "[pyrn daemon] post-run worker reset failed (will respawn on next run): {err}"
                                    );
                                    rt.pool.clear();
                                    rt.pool_has_executed_runs = false;
                                    rt.active_initial_conftests.clear();
                                    update_snapshot(&status_snapshot, &rt);
                                    return;
                                }
                            }
                        }
                        Some(PostRunPoolAction::RefillAfterFinalization { plain_targets }) => {
                            plain_targets
                        }
                        None => return,
                    };
                    if let Some(targets) = plain_targets {
                        // A queued run can claim the empty pool and start ordinary
                        // fresh workers, avoiding a speculative traced boot. Never
                        // start project code in parallel with the previous session.
                        let run = rt.runs_served;
                        rt.pool_has_executed_runs = false;
                        rt.retired_targets = Some(targets);
                        drop(rt);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        rt = runtime.lock().await;
                        if run != rt.runs_served || rt.retired_targets.take().is_none() {
                            return;
                        }
                    }
                    refill_idle_pool(&mut rt, &stop_requested, &refill_cancel).await;
                    update_snapshot(&status_snapshot, &rt);
                }
                Err(err) => {
                    if rt.pool.is_empty() {
                        rt.retired_targets = None;
                        rt.pool_has_executed_runs = false;
                        rt.active_initial_conftests.clear();
                    }
                    update_snapshot(&status_snapshot, &rt);
                    reply
                        .finish_and_send(&DaemonResponse::Error {
                            message: err.to_string(),
                        })
                        .await;
                }
            }
        }
    }
}

async fn refill_idle_pool(rt: &mut DaemonRuntime, stop_requested: &AtomicBool, cancel: &Notify) {
    debug_assert!(rt.pool.is_empty());
    rt.pool_has_executed_runs = false;
    let cancelled = cancel.notified();
    tokio::pin!(cancelled);
    cancelled.as_mut().enable();
    if !stop_requested.load(Ordering::Acquire) {
        tokio::select! {
            biased;
            () = &mut cancelled => {}
            result = spawn_worker_pool_with_sink(
                &rt.spawn_spec,
                &rt.worker_listener,
                &rt.base_lanes,
                Some(Arc::clone(&rt.stdout_sink)),
            ) => {
                match result {
                    Ok(mut pool) if stop_requested.load(Ordering::Acquire) => {
                        shutdown_pool_parallel(&mut pool).await;
                    }
                    Ok(pool) => {
                        rt.pool = pool;
                        return;
                    }
                    Err(err) => eprintln!(
                        "[pyrn daemon] post-run worker refill failed (will respawn on next run): {err}"
                    ),
                }
            }
        }
    }
    rt.active_initial_conftests.clear();
}

fn update_snapshot(snap: &StdRwLock<DaemonStatusSnapshot>, rt: &DaemonRuntime) {
    let next = DaemonStatusSnapshot::from_runtime(rt);
    if let Ok(mut guard) = snap.write() {
        *guard = next;
    }
}

struct DaemonRunParams {
    paths: Vec<String>,
    markers: Option<String>,
    keyword: Option<String>,
    test_timeout_secs: u64,
    reruns: u32,
    fast_path: bool,
    shard_heavy: bool,
    trace: bool,
    trace_granularity: String,
    trace_symbols: bool,
    cov_sysmon: bool,
    cov_out: Option<String>,
    cov_filters: CoverageFilterOptions,
    explicit_nodeids_by_file: Option<BTreeMap<String, Vec<String>>>,
    exclude_nodeids_by_file: Option<BTreeMap<String, Vec<String>>>,
    maxfail: Option<u32>,
    last_failed: bool,
    last_failed_no_failures: LastFailedNoFailures,
    failed_first: bool,
    ignore_filters: IgnoreFilterOptions,
    collect_only: bool,
    config_file: Option<String>,
    extra_pytest_args: Vec<String>,
    client_env: BTreeMap<String, String>,
    passthrough_stdout: bool,
    cov_report: Vec<String>,
    cov_fail_under: Option<f64>,
    report_outputs: Vec<String>,
    speculative_custom_files: Option<BTreeSet<String>>,
    explicit_init_paths: Option<BTreeSet<String>>,
    reflect_symbol_lines: Option<BTreeMap<String, Vec<(u32, u32)>>>,
    speculative_cache_hits: bool,
}

fn record_generated_coverage_outputs(
    excluded: &mut BTreeSet<PathBuf>,
    coverage_file: Option<&str>,
    coverage_reports: &[String],
) {
    if let Some(cov_file) = coverage_file
        && !cov_file.trim().is_empty()
    {
        excluded.insert(PathBuf::from(cov_file));
    }
    for entry in coverage_reports {
        if let Some((_, path_str)) = entry.split_once(" -> ") {
            let trimmed = path_str.trim();
            if !trimmed.is_empty() {
                excluded.insert(PathBuf::from(trimmed));
            }
        }
    }
}

enum PostRunPoolAction {
    /// Broadcast an empty `Invalidate` reset to surviving warm workers after flushing the reply.
    Reset {
        surviving: Vec<LiveWorker>,
        plain_targets: Option<Vec<String>>,
    },
    /// Pre-warm replacement workers after `finalize_worker_sessions` drained the pool so the next
    /// steady-state warm run does not pay a synchronous cold respawn penalty.
    RefillAfterFinalization { plain_targets: Option<Vec<String>> },
}

async fn execute_daemon_run_locked(
    rt: &mut DaemonRuntime,
    params: DaemonRunParams,
    stream_emitter: Option<DaemonStreamSender>,
) -> Result<(DaemonResponse, Option<PostRunPoolAction>)> {
    if let Some(ref em) = stream_emitter {
        em.emit(DaemonStreamEvent::Phase {
            label: "discovering".to_owned(),
        });
    }
    let CoverageFilterOptions {
        cov_source,
        cov_include,
        cov_omit,
        cov_config,
        cov_branch,
        cov_append,
    } = params.cov_filters;
    let IgnoreFilterOptions {
        ignore,
        ignore_globs,
    } = params.ignore_filters;

    validate_cov_filters(&cov_source, &cov_include)?;
    let parsed_cov_reports = validate_cov_report_specs(&params.cov_report)?;
    let validated_fail_under = validate_cov_fail_under(params.cov_fail_under)?;
    let resolved_cov_config =
        resolve_cov_config(&rt.cfg.project_root, cov_config.as_deref().map(Path::new))?;
    let effective_cov_sysmon = params.cov_sysmon
        || cov_branch
        || cov_append
        || params.cov_out.is_some()
        || has_non_empty_cov_filters(&cov_source, &cov_include, &cov_omit)
        || resolved_cov_config.is_some()
        || !parsed_cov_reports.is_empty()
        || validated_fail_under.is_some();
    let plain = !params.trace
        && !effective_cov_sysmon
        && !params.collect_only
        && !params.speculative_cache_hits
        && params.exclude_nodeids_by_file.is_none()
        && params.reflect_symbol_lines.is_none();

    let t_run = Instant::now();
    let t_disc = Instant::now();
    rt.pyrn_cfg = PyrnConfig::load_from_dir(&rt.cfg.project_root);
    let mut changed_tests = Vec::new();
    let mut pool_ready_ms = 0u64;

    // Resolve effective client environment, config file, and extra pytest args before scanning
    // the repository fingerprint so explicitly configured in-repo report/coverage outputs are
    // excluded from `core_epoch`.
    let effective_raw_env = if params.client_env.is_empty() {
        rt.daemon_base_env.clone()
    } else {
        params.client_env.clone()
    };
    let effective_env_canon = canonicalize_env_for_compare(&effective_raw_env);
    let effective_env_normalized = build_normalized_env_map(&effective_raw_env);
    let allow_module_fixture_sharding =
        env_fp::env_get(&effective_env_normalized, MODULE_FIXTURE_SHARDING_ENV)
            .is_some_and(module_fixture_sharding_enabled);
    let env_changed = effective_env_canon != rt.active_env_canon;

    let effective_raw_extra_args = crate::merge_daemon_and_client_extra_args(
        &rt.cfg.extra_pytest_args,
        &params.extra_pytest_args,
        params.config_file.is_some(),
    );
    let effective_env_addopts = env_fp::env_get(&effective_env_normalized, "PYTEST_ADDOPTS");
    let effective_env_plugins = env_fp::env_get(&effective_env_normalized, "PYTEST_PLUGINS");
    let explicit_req_config = params.config_file.as_deref().map(|raw| {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            p
        } else {
            rt.cfg.project_root.join(p)
        }
    });
    let explicit_config_for_fp = explicit_req_config
        .clone()
        .or_else(|| rt.cfg.config_file.clone());
    let effective_config_file = explicit_config_for_fp
        .clone()
        .or_else(|| extract_config_file_from_args(&effective_raw_extra_args, &rt.cfg.project_root))
        .or_else(|| {
            effective_env_addopts
                .and_then(|raw| extract_config_file_from_addopts(raw, &rt.cfg.project_root))
        })
        .or_else(|| PyrnConfig::detect_pytest_config_in_dir(&rt.cfg.project_root));

    let effective_markers = params.markers.or_else(|| rt.cfg.markers.clone());

    let mut req_report_outputs: Vec<PathBuf> =
        params.report_outputs.iter().map(PathBuf::from).collect();
    if let Some(ref cov_out) = params.cov_out {
        req_report_outputs.push(PathBuf::from(cov_out));
    }
    req_report_outputs.extend(collect_pyrn_runtime_excluded_paths(
        rt.cfg.cache_dir.as_deref(),
        &rt.cache,
        &rt.spawn_spec.sandbox_parent,
        &effective_env_normalized,
    ));
    let effective_env_cov_file = env_fp::env_get(&effective_env_normalized, "COVERAGE_FILE");
    let configured_outputs = collect_configured_report_output_paths_with_env(
        &rt.cfg.project_root,
        &rt.pyrn_cfg,
        effective_config_file.as_deref(),
        &effective_raw_extra_args,
        effective_env_addopts,
        effective_env_cov_file,
        &req_report_outputs,
        &params.cov_report,
    );
    rt.excluded_report_outputs.extend(configured_outputs);
    let excluded_outputs: Vec<PathBuf> = rt.excluded_report_outputs.iter().cloned().collect();
    let new_fp =
        scan_daemon_repo_fingerprint(&rt.cfg.project_root, &rt.pyrn_cfg, &excluded_outputs);

    let new_runtime_env = compute_runtime_env_fingerprint(
        &rt.cfg.project_root,
        &rt.cfg.python_exe,
        explicit_config_for_fp.as_deref(),
        &effective_raw_extra_args,
        &effective_env_normalized,
        None,
    );
    let opaque_startup = new_runtime_env
        .as_ref()
        .is_some_and(|(evidence, _)| evidence.opaque_startup);
    let new_runtime_env_fp = new_runtime_env.as_ref().map(|(_, fp)| fp.clone());
    let runtime_env_changed = new_runtime_env_fp != rt.daemon_runtime_env_fp;

    // Discover targets first so we can check subdirectory `conftest.py` compatibility before
    // deciding whether the warm pool must be recycled.
    let mut effective_pyrn_cfg = rt.pyrn_cfg.clone();
    let norm_ignores = normalize_ignore_entries(&rt.cfg.project_root, &ignore);
    effective_pyrn_cfg.extend_ignores(&norm_ignores, &ignore_globs);
    let effective_disable_autoload =
        env_fp::env_get(&effective_env_normalized, "PYTEST_DISABLE_PLUGIN_AUTOLOAD")
            .is_some_and(|v| !v.is_empty());
    let effective_pythonpath = env_fp::env_get(&effective_env_normalized, "PYTHONPATH");
    let effective_python_exe = new_runtime_env
        .as_ref()
        .map(|(evidence, _)| {
            evidence
                .interpreter
                .resolved_python_exe
                .to_string_lossy()
                .into_owned()
        })
        .unwrap_or_else(|| rt.spawn_spec.python_exe.clone());
    let discovery_env = DiscoveryEnv {
        addopts: effective_env_addopts,
        plugins: effective_env_plugins,
        disable_plugin_autoload: effective_disable_autoload,
        pythonpath: effective_pythonpath,
        python_exe: Some(effective_python_exe.as_str()),
        env_map: Some(&effective_env_normalized),
    };
    let (discovered_files, resolved_targets, grouping) =
        discover_test_files_with_config_root_and_cache(
            &rt.cfg.project_root,
            None,
            &params.paths,
            effective_markers.as_deref(),
            &effective_pyrn_cfg,
            &DiscoveryOptions {
                config_file: effective_config_file.as_deref(),
                extra_pytest_args: &effective_raw_extra_args,
                doctest_modules: false,
            },
            &DiscoveryEnvWithCache {
                env: &discovery_env,
                cache_dir: rt.cfg.cache_dir.as_deref(),
                disable_plugin_cache: false,
                disable_shared_discovery_cache: false,
            },
        )?;

    let mut last_failed_store =
        LastFailedStore::load_existing(&rt.cache.last_failed_path, &rt.cfg.project_root);
    let effective_caller_explicit = if params.last_failed {
        if last_failed_store.is_empty() {
            if params.last_failed_no_failures == LastFailedNoFailures::None {
                let rep = empty_report(
                    "warm-daemon",
                    rt.cfg.role,
                    ConfidenceTier::StrictImpacted,
                    rt.pool.len(),
                    "last_failed_none",
                    t_run.elapsed().as_millis() as u64,
                    t_disc.elapsed().as_millis() as u64,
                );
                return Ok((
                    DaemonResponse::RunResult {
                        report: Box::new(rep),
                    },
                    None,
                ));
            }
            params.explicit_nodeids_by_file.clone()
        } else {
            Some(merge_explicit_allowlists(
                params.explicit_nodeids_by_file.as_ref(),
                &last_failed_store.failed_by_file,
            ))
        }
    } else {
        params.explicit_nodeids_by_file.clone()
    };
    let priority_files = (params.failed_first && !last_failed_store.is_empty())
        .then(|| last_failed_store.failed_files());

    let (mut files, nodeid_filters_by_file) = resolved_targets
        .filter_discovered_files(discovered_files, effective_caller_explicit.as_ref());
    if let Some(ref spec_override) = params.speculative_custom_files {
        for f in &mut files {
            f.speculative_custom_file = spec_override.contains(&f.rel_path);
        }
    }
    let discovery_ms = t_disc.elapsed().as_millis() as u64;

    let build_empty_cov_append_report = |rt: &DaemonRuntime, discovery_ms: u64| -> RunReport {
        let mut rep = empty_report(
            "warm-daemon",
            rt.cfg.role,
            ConfidenceTier::StrictImpacted,
            rt.pool.len(),
            &rt.budget.limiting_factor,
            t_run.elapsed().as_millis() as u64,
            discovery_ms,
        );
        if cov_append {
            let target_cov = params
                .cov_out
                .as_deref()
                .map(PathBuf::from)
                .unwrap_or_else(|| rt.cache.default_cov_out_path.clone());
            let resolved_target = if target_cov.is_absolute() {
                target_cov
            } else {
                rt.cfg.project_root.join(target_cov)
            };
            if resolved_target.is_file() {
                rep.coverage_file = Some(resolved_target.to_string_lossy().into_owned());
            }
        }
        rep
    };

    let req_env_overrides = if params.client_env.is_empty() {
        BTreeMap::new()
    } else {
        build_env_overrides_for_pool(&rt.daemon_base_env, &effective_raw_env)
    };

    if files.is_empty() {
        let mut rep = build_empty_cov_append_report(rt, discovery_ms);
        if rep.coverage_file.is_some() {
            let cov_cfg_run = RunConfig {
                project_root: rt.cfg.project_root.clone(),
                python_exe: rt.spawn_spec.python_exe.clone(),
                collect_only: params.collect_only,
                cov_source: cov_source.clone(),
                cov_include: cov_include.clone(),
                cov_omit: cov_omit.clone(),
                env_overrides: req_env_overrides.clone(),
                ..RunConfig::default()
            };
            apply_coverage_reports(
                &cov_cfg_run,
                &mut rep,
                resolved_cov_config.as_deref(),
                &parsed_cov_reports,
                validated_fail_under,
            )
            .await?;
            record_generated_coverage_outputs(
                &mut rt.excluded_report_outputs,
                rep.coverage_file.as_deref(),
                &rep.coverage_reports,
            );
        }
        return Ok((
            DaemonResponse::RunResult {
                report: Box::new(rep),
            },
            None,
        ));
    }

    let mut conftest_pythonpath = effective_pyrn_cfg.source_roots.clone();
    if let Some(raw_pp) = effective_pythonpath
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
        &rt.canon_root,
        &effective_python_exe,
        effective_pythonpath,
        Some(&effective_env_normalized),
    );
    let mut file_conftest_scopes = collect_file_conftest_scopes(
        &rt.canon_root,
        &files,
        pytest_supports_isolated_conftests,
        &conftest_pythonpath,
    );

    let effective_worker_args = crate::discovery::effective_worker_pytest_args_with_env(
        &rt.cfg.project_root,
        &rt.pyrn_cfg,
        effective_config_file.as_deref(),
        &effective_raw_extra_args,
        effective_env_addopts,
    );
    let mut required_initial_conftests =
        collect_required_initial_conftests(&InitialConftestQuery {
            project_root: &rt.cfg.project_root,
            canon_root: &rt.canon_root,
            raw_targets: &params.paths,
            explicit_init_paths: params.explicit_init_paths.as_ref(),
            effective_pyrn_cfg: &effective_pyrn_cfg,
            effective_config_file: effective_config_file.as_deref(),
            effective_raw_extra_args: &effective_raw_extra_args,
            effective_env_addopts,
            effective_worker_args: &effective_worker_args,
            norm_ignores: &norm_ignores,
            ignore_globs: &ignore_globs,
            discovered_files: &files,
        });
    // Only seed the common ancestor of this request, just as in a cold
    // run. Sibling conftests must remain isolated. Changes to the seed
    // follow the existing worker recycle path. A single-file request in
    // the same package needs the same seed even though it cannot be split.
    if rt.base_lanes.len() > 1
        && grouping.needs_common_seed(&files)
        && required_initial_conftests.is_empty()
        && !effective_worker_args
            .iter()
            .any(|arg| arg == "--noconftest")
        && let Some(seed) = crate::supervisor::find_conftest_seed_dir(&rt.canon_root, &files)
        && seed.file_name().is_some_and(|name| name == "conftest.py")
        && seed.parent() != Some(rt.canon_root.as_path())
        && path_is_within(&seed, &rt.canon_root)
    {
        required_initial_conftests.push(seed);
    }
    let initial_conftests_changed = required_initial_conftests != rt.active_initial_conftests;

    let base_parallel_count = rt
        .pool
        .iter()
        .filter(|w| w.lane != ResourceLane::SerialExternal)
        .count();
    let flags_changed = effective_config_file != rt.active_config_file
        || effective_raw_extra_args != rt.active_extra_pytest_args
        || rt.pyrn_cfg.xdist_worker_id != rt.spawn_spec.xdist_worker_id
        || rt.pyrn_cfg.follow_python_children != rt.spawn_spec.follow_python_children
        || params.passthrough_stdout != rt.active_passthrough_stdout;
    // When `--cov` is requested on a pool that already imported repo modules in an earlier run,
    // recycle fresh workers so module-level `def`/`class`/import lines are accurately measured.
    let cov_needs_fresh_imports = effective_cov_sysmon && rt.pool_has_executed_runs;
    // An explicit directory can override pytest's norecursedirs. If a test
    // is absent from the daemon's normal scan, we cannot see edits to its
    // neighboring imports either. Never reuse a live session for that case.
    let untracked_selection = files.iter().any(|file| {
        file.rel_path.ends_with(".py") && !new_fp.test_files.contains_key(&file.rel_path)
    });
    let boot_absence_changed = rt.pool.iter().any(|worker| {
        worker.boot_absent_assets.as_ref().is_none_or(|assets| {
            assets
                .iter()
                .any(|asset| !crate::is_boot_asset_absent(&rt.cfg.project_root, asset))
        })
    });

    let must_recycle = new_fp.core_epoch != rt.repo_fp.core_epoch
        || runtime_env_changed
        || boot_absence_changed
        || env_changed
        || flags_changed
        || initial_conftests_changed
        || cov_needs_fresh_imports
        || (untracked_selection && rt.pool_has_executed_runs)
        || base_parallel_count < rt.base_lanes.len();

    // A one-shot worker has no need to collect startup evidence for future
    // requests. Only skip this work after a complete retirement, and only for
    // the same plain invocation. It can never enter the reusable pool.
    let disposable = must_recycle
        && rt
            .retired_targets
            .take()
            .is_some_and(|previous| previous == params.paths)
        && plain
        && !env_changed
        && !flags_changed
        && !runtime_env_changed
        && !initial_conftests_changed
        && new_fp.core_epoch == rt.repo_fp.core_epoch;
    let mut stdout_guard: Option<StdoutSinkGuard> = None;
    if must_recycle {
        if let Some(ref em) = stream_emitter {
            em.emit(DaemonStreamEvent::Phase {
                label: "recycling workers".to_owned(),
            });
        }
        let t_rec = Instant::now();
        shutdown_pool_parallel(&mut rt.pool).await;
        rt.pool_has_executed_runs = false;
        rt.active_initial_conftests.clear();
        if params.passthrough_stdout {
            stdout_guard = stream_emitter
                .as_ref()
                .map(|em| StdoutSinkGuard::install(&rt.stdout_sink, em));
        }

        if let Some((ref evidence, _)) = new_runtime_env {
            let interp_fp = &evidence.interpreter;
            rt.spawn_spec.python_exe = interp_fp.resolved_python_exe.to_string_lossy().into_owned();
            if runtime_env_changed
                && let Ok(pycache_prefix) =
                    prepare_pycache_prefix(&rt.spawn_spec.python_exe, &rt.spawn_spec.project_root)
            {
                let _ = invalidate_pycache_for_dirs(&pycache_prefix, &interp_fp.site_dirs);
            }
        }
        rt.spawn_spec.pure_autouse_guards = rt.pyrn_cfg.pure_autouse_guards.clone();
        rt.spawn_spec.pure_collection_hooks = rt.pyrn_cfg.pure_collection_hooks.clone();
        rt.spawn_spec.tainted_markers = rt.pyrn_cfg.tainted_markers.clone();
        rt.spawn_spec.tainted_fixtures = rt.pyrn_cfg.tainted_fixtures.clone();
        if let Some((first_seed, rest_seeds)) = required_initial_conftests.split_first() {
            rt.spawn_spec.conftest_seed_dir = Some(first_seed.clone());
            rt.spawn_spec.extra_conftest_seeds = rest_seeds.to_vec();
        } else {
            rt.spawn_spec.conftest_seed_dir = find_daemon_root_seed_anchor(&rt.cfg.project_root);
            rt.spawn_spec.extra_conftest_seeds.clear();
        }
        rt.spawn_spec.config_file = effective_config_file.clone();
        rt.spawn_spec.extra_pytest_args = effective_worker_args;
        rt.spawn_spec.env_addopts_forwarded = true;
        rt.spawn_spec.xdist_worker_id = rt.pyrn_cfg.xdist_worker_id;
        rt.spawn_spec.follow_python_children = rt.pyrn_cfg.follow_python_children;
        rt.spawn_spec.cov_branch = cov_branch;
        rt.spawn_spec.passthrough_stdout = params.passthrough_stdout;
        rt.spawn_spec.env_overrides = req_env_overrides.clone();
        rt.spawn_spec.reflect_symbol_lines = params.reflect_symbol_lines.clone();

        let needs_sqlite_template = rt.cfg.sqlite_template
            && crate::discovery::project_needs_django_sqlite_template(
                &rt.cfg.project_root,
                Some(&effective_env_normalized),
            );
        let new_mig = if needs_sqlite_template {
            compute_migrations_hash(&rt.cfg.project_root, &rt.spawn_spec.python_exe)
        } else {
            "no-django-sqlite".to_owned()
        };
        if new_mig != rt.current_migrations_hash {
            rt.current_migrations_hash = new_mig;
            let new_cache = CacheLayout::prepare(
                rt.cfg.cache_dir.as_deref(),
                rt.cfg.role,
                &rt.cfg.project_root,
                &rt.cfg.python_exe,
                &rt.current_migrations_hash,
            )?;
            rt.excluded_report_outputs
                .extend(collect_pyrn_runtime_excluded_paths(
                    rt.cfg.cache_dir.as_deref(),
                    &new_cache,
                    &rt.spawn_spec.sandbox_parent,
                    &effective_env_normalized,
                ));
            rt.spawn_spec.sqlite_template_path =
                needs_sqlite_template.then_some(new_cache.sqlite_template_path);
        }

        let once;
        let spec = if disposable {
            once = WorkerSpawnSpec {
                capture_boot_trace: false,
                ..rt.spawn_spec.clone()
            };
            &once
        } else {
            &rt.spawn_spec
        };
        rt.pool = spawn_worker_pool_with_sink(
            spec,
            &rt.worker_listener,
            &rt.base_lanes,
            Some(Arc::clone(&rt.stdout_sink)),
        )
        .await?;
        rt.repo_fp = new_fp;
        rt.active_env_canon = effective_env_canon;
        rt.active_env_normalized = effective_env_normalized;
        rt.daemon_runtime_env_fp = new_runtime_env_fp;
        rt.opaque_startup = opaque_startup;
        rt.active_config_file = effective_config_file.clone();
        rt.active_extra_pytest_args = effective_raw_extra_args.clone();
        rt.active_passthrough_stdout = params.passthrough_stdout;
        rt.active_initial_conftests = required_initial_conftests;
        pool_ready_ms = t_rec.elapsed().as_millis() as u64;
    } else {
        if params.passthrough_stdout {
            stdout_guard = stream_emitter
                .as_ref()
                .map(|em| StdoutSinkGuard::install(&rt.stdout_sink, em));
        }
        changed_tests = diff_changed_test_files(&rt.repo_fp, &new_fp);
        rt.repo_fp = new_fp;
        if !changed_tests.is_empty() {
            if let Some(ref em) = stream_emitter {
                em.emit(DaemonStreamEvent::Phase {
                    label: "invalidating changed tests".to_owned(),
                });
            }
            let taken = std::mem::take(&mut rt.pool);
            rt.pool = broadcast_invalidate_all(
                taken,
                &changed_tests,
                &rt.spawn_spec,
                &rt.worker_listener,
                false,
                &rt.stdout_sink,
            )
            .await?;
            changed_tests.clear();
        }
    }

    exclude_seeded_conftests(
        &rt.canon_root,
        &rt.active_initial_conftests,
        &mut file_conftest_scopes,
    );

    let (worker_groups, inventory_groups) = crate::supervisor::worker_groups_for_run(
        &rt.canon_root,
        &files,
        &conftest_pythonpath,
        &rt.spawn_spec.extra_pytest_args,
        grouping.collection,
        params.collect_only,
    );
    grouping.verify(&mut files, &rt.pool);
    let (mut queue, _, _) = AffinityWorkQueue::build_with_worker_groups(
        &files,
        &rt.history,
        rt.base_lanes.len(),
        params.shard_heavy,
        &nodeid_filters_by_file,
        params.exclude_nodeids_by_file.as_ref(),
        priority_files.as_ref(),
        None,
        file_conftest_scopes,
        &worker_groups,
        inventory_groups.as_ref(),
        allow_module_fixture_sharding,
        None,
    );
    queue.set_package_grouping(&files, &grouping);
    queue.collection_nodeids = resolved_targets.explicit_nodeids_by_file.clone();

    if queue.remaining() == 0 {
        let mut rep = build_empty_cov_append_report(rt, discovery_ms);
        if rep.coverage_file.is_some() {
            let cov_cfg_run = RunConfig {
                project_root: rt.cfg.project_root.clone(),
                python_exe: rt.spawn_spec.python_exe.clone(),
                collect_only: params.collect_only,
                cov_source: cov_source.clone(),
                cov_include: cov_include.clone(),
                cov_omit: cov_omit.clone(),
                env_overrides: req_env_overrides.clone(),
                ..RunConfig::default()
            };
            apply_coverage_reports(
                &cov_cfg_run,
                &mut rep,
                resolved_cov_config.as_deref(),
                &parsed_cov_reports,
                validated_fail_under,
            )
            .await?;
            record_generated_coverage_outputs(
                &mut rt.excluded_report_outputs,
                rep.coverage_file.as_deref(),
                &rep.coverage_reports,
            );
        }
        return Ok((
            DaemonResponse::RunResult {
                report: Box::new(rep),
            },
            None,
        ));
    }

    if !must_recycle {
        pool_ready_ms += recycle_incompatible_pool_workers(
            &mut rt.pool,
            &queue,
            &rt.spawn_spec,
            &rt.worker_listener,
            &rt.stdout_sink,
        )
        .await?;
    }

    // Lazily spawn a dedicated `ResourceLane::SerialExternal` worker whenever `serial_markers`
    // units are scheduled so `--daemon` never drops `serial_external` tests.
    if queue.has_serial_external()
        && !rt
            .pool
            .iter()
            .any(|w| w.lane == ResourceLane::SerialExternal)
    {
        if let Some(ref em) = stream_emitter {
            em.emit(DaemonStreamEvent::Phase {
                label: "preparing workers".to_owned(),
            });
        }
        let serial_listener = TcpListener::bind("127.0.0.1:0").await?;
        let serial_port = serial_listener.local_addr()?.port();
        let serial_listener = Arc::new(Mutex::new(serial_listener));
        let mut serial_spec = rt.spawn_spec.clone();
        serial_spec.port = serial_port;
        let serial_slot = rt.base_lanes.len();
        let serial_worker = spawn_worker_with_generation_and_sink(
            &serial_spec,
            &serial_listener,
            serial_slot,
            ResourceLane::SerialExternal,
            0,
            0,
            Some(Arc::clone(&rt.stdout_sink)),
        )
        .await?;
        rt.pool.push(serial_worker);
    }

    let cov_shard_dir = if effective_cov_sysmon {
        let sandbox_root = prepare_short_sandbox_root()?;
        let d = sandbox_root.join(format!(
            "dcov-{}-{}",
            std::process::id(),
            &generate_auth_token()[..12]
        ));
        #[cfg(unix)]
        {
            crate::isolation::create_private_dir_recursive(&d)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(&d)?;
        }
        Some(d)
    } else {
        None
    };

    let run_cfg = RunConfig {
        project_root: rt.cfg.project_root.clone(),
        python_exe: rt.spawn_spec.python_exe.clone(),
        targets: params.paths,
        markers: effective_markers,
        keyword: params.keyword,
        config_file: effective_config_file,
        workers: Some(rt.pool.len()),
        role: rt.cfg.role,
        tier: ConfidenceTier::StrictImpacted,
        cache_dir: rt.cfg.cache_dir.clone(),
        test_timeout_secs: params.test_timeout_secs,
        reruns: params.reruns,
        maxfail: params.maxfail.map(|n| n as usize).filter(|&n| n > 0),
        last_failed: params.last_failed,
        last_failed_no_failures: params.last_failed_no_failures,
        failed_first: params.failed_first,
        ignore,
        ignore_globs,
        collect_only: params.collect_only,
        fast_path: params.fast_path,
        shard_heavy: params.shard_heavy,
        sqlite_template: rt.cfg.sqlite_template,
        ndjson: false,
        live_progress: false,
        log_progress: None,
        passthrough_stdout: params.passthrough_stdout,
        trace: params.trace,
        trace_granularity: params.trace_granularity,
        trace_symbols: params.trace_symbols,
        metadata_root_watch: false,
        reflect_symbol_lines: params.reflect_symbol_lines,
        cov_sysmon: effective_cov_sysmon,
        cov_branch,
        cov_append,
        cov_out: params.cov_out.map(PathBuf::from),
        cov_source: cov_source.clone(),
        cov_include: cov_include.clone(),
        cov_omit: cov_omit.clone(),
        cov_config: resolved_cov_config.clone(),
        cov_report: params.cov_report,
        cov_fail_under: validated_fail_under,
        report_outputs: params.report_outputs.iter().map(PathBuf::from).collect(),
        extra_pytest_args: rt.spawn_spec.extra_pytest_args.clone(),
        env_overrides: rt.spawn_spec.env_overrides.clone(),
        explicit_nodeids_by_file: params.explicit_nodeids_by_file,
        pure_static_collection_files: None,
        priority_empty_candidates: None,
        speculative_custom_files: params.speculative_custom_files,
        explicit_init_paths: Some(params.explicit_init_paths.unwrap_or_else(|| {
            crate::supervisor::explicit_init_paths_from_resolved(&resolved_targets)
        })),
    };

    if stream_emitter.is_some() && !params.collect_only {
        queue.prepare_progress_estimates(&files);
    }
    if let Some(ref em) = stream_emitter {
        em.emit(DaemonStreamEvent::RunPlan {
            workers: rt.pool.len(),
            total_units: queue.remaining(),
            files_discovered: files.len(),
            estimated_tests: if params.collect_only {
                0
            } else {
                queue.progress_estimates_total()
            },
        });
    }

    rt.spawn_spec.reflect_symbol_lines = run_cfg.reflect_symbol_lines.clone();
    for w in &mut rt.pool {
        w.restarts = 0;
    }
    let taken_pool: Vec<LiveWorker> = std::mem::take(&mut rt.pool);
    let (mut report, mut surviving, finalized_sessions) =
        Box::pin(execute_on_pool_with_daemon_stream(
            taken_pool,
            queue,
            &rt.spawn_spec,
            &rt.worker_listener,
            &run_cfg,
            &changed_tests,
            "warm-daemon",
            &rt.budget.limiting_factor,
            discovery_ms,
            pool_ready_ms,
            t_run,
            cov_shard_dir.as_deref(),
            stream_emitter.clone(),
            Some(Arc::clone(&rt.stdout_sink)),
        ))
        .await?;

    rt.pool_has_executed_runs = true;

    let mut acknowledged_runtime_fp = verified_daemon_runtime_fp(
        rt.daemon_runtime_env_fp.as_deref(),
        rt.opaque_startup,
        &surviving,
    );
    let has_exclusions = params
        .exclude_nodeids_by_file
        .as_ref()
        .is_some_and(|exclusions| !exclusions.is_empty());
    if (params.speculative_cache_hits || has_exclusions)
        && !report.unverified_audit_callback
        && acknowledged_runtime_fp.is_some()
        && !confirm_idle_worker_audit_callbacks(&mut surviving).await
    {
        acknowledged_runtime_fp = None;
    }

    // An untracked import can also be used by the next, unrelated request.
    // One-shot workers never enter the pool. Their fixture teardown, errors
    // and warnings belong to this request, just as in a cold run.
    if disposable {
        report.session_finalization_required = Some(true);
    }
    let finalized_sessions = finalized_sessions || untracked_selection || disposable;
    if (finalized_sessions || cov_shard_dir.is_some())
        && let Some(ref em) = stream_emitter
    {
        em.emit(DaemonStreamEvent::Phase {
            label: "finalizing".to_owned(),
        });
    }
    // Custom completion validation must run before the client sees success. Such
    // sessions cannot stay warm; once the reply flushes, the daemon pre-warms a
    // fresh replacement pool using the active `spawn_spec` and `base_lanes`.
    if finalized_sessions {
        finalize_worker_sessions(std::mem::take(&mut surviving), &mut report, &run_cfg).await;
        rt.pool_has_executed_runs = false;
    }
    if let Some(mut guard) = stdout_guard.take() {
        // Give worker stdout pipe drainers a brief window to forward trailing `-s` output before
        // closing the event stream and sending `RunResult`.
        tokio::time::sleep(Duration::from_millis(15)).await;
        guard.clear();
    }

    if let Some(ref shard_dir) = cov_shard_dir {
        let target_cov = run_cfg
            .cov_out
            .clone()
            .unwrap_or_else(|| rt.cache.default_cov_out_path.clone());
        match merge_and_report_coverage_shards_with_env(
            &rt.spawn_spec.python_exe,
            &rt.cfg.project_root,
            shard_dir,
            &target_cov,
            resolved_cov_config.as_deref(),
            run_cfg.cov_append,
            &cov_source,
            &cov_include,
            &cov_omit,
            &parsed_cov_reports,
            validated_fail_under,
            params.collect_only,
            &req_env_overrides,
        )
        .await
        {
            Ok((Some(merged), cov_outcome)) => {
                report.coverage_file = Some(merged.to_string_lossy().into_owned());
                report.coverage_term_report = cov_outcome.term_report;
                report.coverage_reports = cov_outcome.generated_reports;
                record_generated_coverage_outputs(
                    &mut rt.excluded_report_outputs,
                    report.coverage_file.as_deref(),
                    &report.coverage_reports,
                );
                if let Some(err) = cov_outcome.threshold_error {
                    report.coverage_threshold_error = Some(err);
                    if report.exit_code == 0 {
                        report.exit_code = 1;
                    }
                    if matches!(report.verdict, ExecVerdict::Pass | ExecVerdict::Flaky) {
                        report.verdict = ExecVerdict::Failed;
                    }
                }
            }
            Ok((None, _)) => {
                if !params.collect_only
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
            Err(err) => {
                // Return the error to the client while handing surviving workers to the post-run
                // `broadcast_invalidate_all` reset path so per-run pytest abort state (such as
                // `session.shouldfail` / `session_exited` from `-x` / `PYTEST_ADDOPTS=-x`) is
                // always cleared before the next request reuses the pool.
                return Ok((
                    DaemonResponse::Error {
                        message: err.to_string(),
                    },
                    if finalized_sessions {
                        rt.active_initial_conftests.clear();
                        None
                    } else {
                        Some(PostRunPoolAction::Reset {
                            surviving,
                            plain_targets: None,
                        })
                    },
                ));
            }
        }
    }

    report.wall_ms = t_run.elapsed().as_millis() as u64;
    report.daemon_runtime_env_fp = if report.unverified_audit_callback {
        None
    } else {
        acknowledged_runtime_fp
    };
    let mut startup_env: BTreeMap<String, Option<String>> = BTreeMap::new();
    for tr in &report.traces {
        for k in &tr.env_vars_read {
            startup_env.entry(k.clone()).or_insert_with(|| {
                env_fp::env_get(&rt.active_env_normalized, k).map(str::to_owned)
            });
        }
    }
    startup_env
        .entry("DJANGO_SETTINGS_MODULE".to_owned())
        .or_insert_with(|| {
            env_fp::env_get(&rt.active_env_normalized, "DJANGO_SETTINGS_MODULE").map(str::to_owned)
        });
    report.daemon_startup_env = Some(startup_env);
    if !params.collect_only {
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
            params.exclude_nodeids_by_file.as_ref(),
            run_cfg.markers.as_deref(),
            run_cfg.keyword.as_deref(),
            &run_cfg.extra_pytest_args,
            run_cfg.maxfail,
            report.deselected,
            report.total_collected,
            &real_results,
            &report.collection_errors,
            total_failures_and_errors,
        );
        rt.history.update_and_save_for_whole_files(
            &rt.cache.timings_path,
            &real_results,
            &whole_files,
        );
        let ran_partial_subset = !run_cfg.targets.is_empty()
            || run_cfg.markers.is_some()
            || run_cfg.keyword.is_some()
            || run_cfg.last_failed
            || run_cfg.maxfail.is_some_and(|n| n > 0)
            || run_cfg.explicit_nodeids_by_file.is_some()
            || params
                .exclude_nodeids_by_file
                .as_ref()
                .is_some_and(|m| !m.is_empty());
        last_failed_store.update_from_results_and_collection_errors(
            &real_results,
            &report.collection_errors,
            ran_partial_subset,
        );
        if ran_partial_subset && !report.zero_test_files.is_empty() {
            last_failed_store
                .clear_clean_empty_files(&report.zero_test_files, &report.collection_errors);
        }
        last_failed_store.save(&rt.cache.last_failed_path);
    }
    rt.runs_served += 1;

    let post_action = if finalized_sessions {
        Some(PostRunPoolAction::RefillAfterFinalization {
            plain_targets: disposable.then_some(run_cfg.targets),
        })
    } else {
        Some(PostRunPoolAction::Reset {
            surviving,
            plain_targets: plain.then_some(run_cfg.targets),
        })
    };
    Ok((
        DaemonResponse::RunResult {
            report: Box::new(report),
        },
        post_action,
    ))
}

async fn shutdown_pool_parallel(pool: &mut Vec<LiveWorker>) {
    let mut handles = Vec::with_capacity(pool.len());
    for w in pool.drain(..) {
        handles.push(tokio::spawn(async move {
            w.graceful_shutdown().await;
        }));
    }
    for h in handles {
        let _ = h.await;
    }
}

async fn broadcast_invalidate_all(
    pool: Vec<LiveWorker>,
    changed_paths: &[String],
    spawn_spec: &WorkerSpawnSpec,
    listener: &Arc<Mutex<TcpListener>>,
    defer_full_refill: bool,
    stdout_sink: &SharedStdoutSink,
) -> Result<Vec<LiveWorker>> {
    // Unlink persistent `.pyc` / `*-pytest-*.pyc` entries for edited test files BEFORE warm
    // workers evict `sys.modules` and re-collect, preventing same-second same-size bytecode hits.
    if !changed_paths.is_empty() {
        let mut prefixes = BTreeSet::new();
        for w in &pool {
            if let Some(ref p) = w.sandbox.pycache_prefix {
                prefixes.insert(p.clone());
            }
        }
        if let Ok(p) = prepare_pycache_prefix(&spawn_spec.python_exe, &spawn_spec.project_root) {
            prefixes.insert(p);
        }
        for prefix in prefixes {
            let _ =
                invalidate_pycache_for_rel_paths(&prefix, &spawn_spec.project_root, changed_paths);
        }
    }

    let mut handles = Vec::with_capacity(pool.len());
    for mut w in pool {
        let changed = changed_paths.to_vec();
        handles.push(tokio::spawn(async move {
            for p in &changed {
                w.warm_files.remove(p);
            }
            let cmd = WorkerCommand::Invalidate {
                changed_paths: changed,
            };
            let ok = if w.send_cmd(&cmd).await.is_ok() {
                match tokio::time::timeout(Duration::from_secs(10), w.read_event()).await {
                    Ok(Ok(Some(WorkerEvent::Invalidated {
                        unverified_audit_callback,
                        ..
                    }))) => {
                        if unverified_audit_callback {
                            w.unverified_audit_callback = Some(true);
                        }
                        true
                    }
                    _ => false,
                }
            } else {
                false
            };
            if ok {
                Ok(w)
            } else {
                let slot = w.slot_index;
                let lane = w.lane;
                let next_gen = w.generation.saturating_add(1);
                w.hard_kill().await;
                Err((slot, lane, next_gen))
            }
        }));
    }
    let mut refreshed = Vec::with_capacity(handles.len());
    let mut retired = Vec::new();
    // Await every sibling before returning an error. Dropping a JoinHandle
    // detaches the task and can leave an old boot racing the next request.
    let mut failure = None;
    for h in handles {
        match h.await.context("invalidate task panicked") {
            Ok(Ok(w)) => refreshed.push(w),
            Ok(Err(slot)) => retired.push(slot),
            Err(err) => {
                failure.get_or_insert(err);
            }
        }
    }
    if let Some(err) = failure.take() {
        shutdown_pool_parallel(&mut refreshed).await;
        return Err(err);
    }
    if defer_full_refill && refreshed.is_empty() {
        return Ok(refreshed);
    }
    let mut respawns = Vec::with_capacity(retired.len());
    for (slot, lane, next_gen) in retired {
        let spec = spawn_spec.clone();
        let lst = Arc::clone(listener);
        let sink = Arc::clone(stdout_sink);
        respawns.push(tokio::spawn(async move {
            let (respawn_spec, respawn_lst) = match TcpListener::bind("127.0.0.1:0").await {
                Ok(l) => match l.local_addr() {
                    Ok(addr) => {
                        let mut s = spec.clone();
                        s.port = addr.port();
                        (s, Arc::new(Mutex::new(l)))
                    }
                    Err(_) => (spec, lst),
                },
                Err(_) => (spec, lst),
            };
            spawn_worker_with_generation_and_sink(
                &respawn_spec,
                &respawn_lst,
                slot,
                lane,
                0,
                next_gen,
                Some(sink),
            )
            .await
        }));
    }
    for h in respawns {
        match h
            .await
            .context("replacement task panicked")
            .and_then(|result| result)
        {
            Ok(w) => refreshed.push(w),
            Err(err) => {
                failure.get_or_insert(err);
            }
        }
    }
    if let Some(err) = failure {
        shutdown_pool_parallel(&mut refreshed).await;
        return Err(err);
    }
    refreshed.sort_by_key(|w| w.slot_index);
    Ok(refreshed)
}

fn resolve_daemon_connection(
    state_path: &Path,
    state: &DaemonStateFile,
    connection: Result<std::io::Result<TcpStream>, tokio::time::error::Elapsed>,
) -> Result<TcpStream> {
    match connection {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(err))
            if matches!(
                err.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::AddrNotAvailable
            ) =>
        {
            let _ = fs::remove_file(state_path);
            bail!(
                "cleaned up stale daemon state file at {} (daemon pid={} on {}:{} is not running): {err}",
                state_path.display(),
                state.pid,
                state.host,
                state.port
            );
        }
        Ok(Err(err)) => Err(err)
            .with_context(|| format!("connect to warm daemon on {}:{}", state.host, state.port)),
        Err(_) => bail!(
            "timed out connecting to warm daemon on {}:{} (pid={})",
            state.host,
            state.port,
            state.pid
        ),
    }
}

async fn send_daemon_request_with_timeout(
    state_path: &Path,
    connect_timeout: Duration,
    make_req: impl FnOnce(String) -> DaemonRequest,
) -> Result<DaemonResponse> {
    send_daemon_request_streaming(state_path, connect_timeout, make_req, |_| {}).await
}

async fn send_daemon_request_streaming<F>(
    state_path: &Path,
    connect_timeout: Duration,
    make_req: impl FnOnce(String) -> DaemonRequest,
    mut on_event: F,
) -> Result<DaemonResponse>
where
    F: FnMut(DaemonStreamEvent),
{
    let state_meta = fs::symlink_metadata(state_path).with_context(|| {
        format!(
            "no active warm daemon found at {} (start one with `pyrn daemon start`)",
            state_path.display()
        )
    })?;
    if state_meta.file_type().is_symlink() || !state_meta.is_file() {
        bail!(
            "refusing to read symlink or non-file daemon state path {}",
            state_path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = crate::isolation::current_unix_uid()
            .ok_or_else(|| anyhow!("unable to determine current Unix UID"))?;
        if state_meta.uid() != expected_uid || (state_meta.mode() & 0o002) != 0 {
            bail!(
                "refusing to read untrusted daemon state file {} (uid={}, mode={:#o})",
                state_path.display(),
                state_meta.uid(),
                state_meta.mode() & 0o777
            );
        }
    }
    let raw = fs::read_to_string(state_path).with_context(|| {
        format!(
            "no active warm daemon found at {} (start one with `pyrn daemon start`)",
            state_path.display()
        )
    })?;
    let state: DaemonStateFile = match serde_json::from_str(&raw) {
        Ok(s) => s,
        Err(err) => {
            let _ = fs::remove_file(state_path);
            bail!(
                "removed corrupt daemon state file at {}: {err} (start a new daemon with `pyrn daemon start`)",
                state_path.display()
            );
        }
    };
    if state.host != "127.0.0.1" {
        bail!(
            "refusing non-loopback daemon host '{}' in {}",
            state.host,
            state_path.display()
        );
    }
    let connection = tokio::time::timeout(
        connect_timeout,
        TcpStream::connect((state.host.as_str(), state.port)),
    )
    .await;
    let stream = resolve_daemon_connection(state_path, &state, connection)?;
    let req = make_req(state.auth_token.clone());
    let response_timeout = match &req {
        DaemonRequest::Run { .. } => Duration::from_secs(
            std::env::var("PYRN_DAEMON_RUN_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|n| *n > 0)
                .unwrap_or(6 * 60 * 60),
        ),
        DaemonRequest::Stop { .. } => Duration::from_secs(30),
        _ => connect_timeout,
    };
    let saw_event = Arc::new(AtomicBool::new(false));
    let saw_event_cb = Arc::clone(&saw_event);
    let exchange = exchange_daemon_stream(stream, &req, MAX_DAEMON_RESPONSE_BYTES, move |ev| {
        saw_event_cb.store(true, Ordering::Release);
        on_event(ev);
    });
    let response = async {
        if !matches!(req, DaemonRequest::Run { .. }) {
            return exchange.await;
        }
        // If no event or reply has arrived after 10s (e.g. older single-shot daemon or a
        // silent reused port), probe the daemon's nonblocking status handler once without
        // interrupting the active run socket.
        tokio::pin!(exchange);
        let probe = async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            if saw_event.load(Ordering::Acquire) {
                return Ok(());
            }
            tokio::time::timeout(connect_timeout, async {
                let probe = TcpStream::connect((state.host.as_str(), state.port)).await?;
                let status = DaemonRequest::Status {
                    auth_token: state.auth_token,
                };
                match exchange_daemon_frame(probe, &status, MAX_DAEMON_RESPONSE_BYTES).await? {
                    DaemonResponse::Status { pid, .. } if pid == state.pid => Ok(()),
                    _ => bail!("unexpected daemon status during run"),
                }
            })
            .await
            .context("timed out checking daemon status during run")?
        };
        tokio::select! {
            result = &mut exchange => result,
            status = probe => {
                status.context("cannot verify the warm daemon, tests may still be running")?;
                exchange.await
            }
        }
    };
    tokio::time::timeout(response_timeout, response)
        .await
        .with_context(|| format!("timed out waiting for a warm daemon response after {response_timeout:?}, check `pyrn daemon status` before retrying"))?
}

async fn read_bounded_daemon_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: u64,
    raw: &mut Vec<u8>,
) -> Result<usize> {
    raw.clear();
    let max_len = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            break;
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if raw.len().saturating_add(take) > max_len {
                bail!("warm daemon response exceeds {max_bytes} bytes");
            }
            raw.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            break;
        }
        let len = chunk.len();
        if raw.len().saturating_add(len) > max_len {
            bail!("warm daemon response exceeds {max_bytes} bytes");
        }
        raw.extend_from_slice(chunk);
        reader.consume(len);
    }
    if raw.is_empty() {
        bail!("warm daemon closed connection unexpectedly");
    }
    if !raw.ends_with(b"\n") {
        bail!("warm daemon closed connection before completing its response");
    }
    Ok(raw.len())
}

async fn exchange_daemon_frame(
    stream: TcpStream,
    req: &DaemonRequest,
    max_bytes: u64,
) -> Result<DaemonResponse> {
    exchange_daemon_stream(stream, req, max_bytes, |_| {}).await
}

async fn exchange_daemon_stream<F>(
    mut stream: TcpStream,
    req: &DaemonRequest,
    max_frame_bytes: u64,
    mut on_event: F,
) -> Result<DaemonResponse>
where
    F: FnMut(DaemonStreamEvent),
{
    let _ = stream.set_nodelay(true);
    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    stream.write_all(line.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut raw_line = Vec::new();
    loop {
        let _ = read_bounded_daemon_line(&mut reader, max_frame_bytes, &mut raw_line).await?;
        let resp_line = std::str::from_utf8(&raw_line)
            .map_err(|e| anyhow!("decode daemon response UTF-8: {e}"))?;
        let resp: DaemonResponse = serde_json::from_str(resp_line.trim_end())
            .map_err(|e| anyhow!("decode daemon response: {e}"))?;
        match resp {
            DaemonResponse::Event { event } => on_event(event),
            terminal => return Ok(terminal),
        }
    }
}

/// Client helper: connect to a running daemon for `(role, project_root, runtime_fp)` and execute a request.
pub async fn send_daemon_request(
    state_path: &Path,
    make_req: impl FnOnce(String) -> DaemonRequest,
) -> Result<DaemonResponse> {
    send_daemon_request_with_timeout(state_path, Duration::from_secs(5), make_req).await
}

/// Query status of a running warm daemon.
pub async fn daemon_status(
    project_root: &Path,
    python_exe: &str,
    role: SlotRole,
    cache_dir: Option<&Path>,
) -> Result<DaemonResponse> {
    let cache = CacheLayout::prepare(cache_dir, role, project_root, python_exe, "")?;
    send_daemon_request(&cache.daemon_state_path, |auth_token| {
        DaemonRequest::Status { auth_token }
    })
    .await
}

async fn confirm_idle_worker_audit_callbacks(pool: &mut Vec<LiveWorker>) -> bool {
    // Only the cache-admission request probes workers. Normal daemon status and
    // uncached runs do not pay for these authenticated loopback round trips.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    for index in 0..pool.len() {
        let worker = &mut pool[index];
        if worker.unverified_audit_callback != Some(false) {
            return false;
        }
        let receipt = tokio::time::timeout_at(deadline, async {
            worker.send_cmd(&WorkerCommand::Ping).await?;
            worker.read_event().await
        })
        .await;
        match receipt {
            Ok(Ok(Some(WorkerEvent::Pong {
                worker_id,
                unverified_audit_callback: Some(false),
            }))) if worker_id == worker.worker_id => {}
            Ok(Ok(Some(WorkerEvent::Pong { worker_id, .. }))) if worker_id == worker.worker_id => {
                if worker.unverified_audit_callback != Some(true) {
                    worker.unverified_audit_callback = None;
                }
                return false;
            }
            _ => {
                // A late reply or a partial frame cannot acknowledge a later probe.
                pool.remove(index).hard_kill().await;
                return false;
            }
        }
    }
    !pool.is_empty()
}

pub(crate) async fn daemon_audit_status(
    project_root: &Path,
    python_exe: &str,
    role: SlotRole,
    cache_dir: Option<&Path>,
) -> Result<DaemonResponse> {
    let cache = CacheLayout::prepare(cache_dir, role, project_root, python_exe, "")?;
    send_daemon_request(&cache.daemon_state_path, |auth_token| {
        DaemonRequest::AuditStatus { auth_token }
    })
    .await
}

/// Stop a running warm daemon cleanly (waits for parallel worker shutdown).
pub async fn daemon_stop(
    project_root: &Path,
    python_exe: &str,
    role: SlotRole,
    cache_dir: Option<&Path>,
) -> Result<DaemonResponse> {
    let cache = CacheLayout::prepare(cache_dir, role, project_root, python_exe, "")?;
    send_daemon_request(&cache.daemon_state_path, |auth_token| DaemonRequest::Stop {
        auth_token,
    })
    .await
}

/// Run a test request against an already-running warm daemon.
pub async fn execute_via_daemon(cfg: &RunConfig) -> Result<RunReport> {
    execute_via_daemon_with_exclusions(cfg, None).await
}

/// Run a test request against a warm daemon with an optional per-file negative CAS skip-list.
pub async fn execute_via_daemon_with_exclusions(
    cfg: &RunConfig,
    exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
) -> Result<RunReport> {
    let (report, streamed_live) =
        execute_via_daemon_with_cache_hits_defer_finish(cfg, exclude_nodeids_by_file, false)
            .await?;
    if cfg.ndjson {
        crate::finish_ndjson_stream(&report, &cfg.project_root, streamed_live);
    }
    Ok(report)
}

pub(crate) async fn execute_via_daemon_with_cache_hits_defer_finish(
    cfg: &RunConfig,
    exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
    speculative_cache_hits: bool,
) -> Result<(RunReport, bool)> {
    Box::pin(execute_via_daemon_inner(
        cfg,
        exclude_nodeids_by_file,
        speculative_cache_hits,
    ))
    .await
}

async fn execute_via_daemon_inner(
    cfg: &RunConfig,
    exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
    speculative_cache_hits: bool,
) -> Result<(RunReport, bool)> {
    let started = Instant::now();
    validate_cov_filters(&cfg.cov_source, &cfg.cov_include)?;
    let _parsed_cov_reports = validate_cov_report_specs(&cfg.cov_report)?;
    let validated_fail_under = validate_cov_fail_under(cfg.cov_fail_under)?;
    let resolved_cov_config = resolve_cov_config(&cfg.project_root, cfg.cov_config.as_deref())?;
    let _ = resolve_run_targets(&cfg.project_root, &cfg.targets)?;
    let effective_cov_sysmon = cfg.coverage_enabled();

    let cache = CacheLayout::prepare(
        cfg.cache_dir.as_deref(),
        cfg.role,
        &cfg.project_root,
        &cfg.python_exe,
        "",
    )?;

    let client_env = collect_client_env_for_daemon(&cfg.env_overrides);
    let wants_ndjson = cfg.ndjson;
    let wants_progress = !cfg.ndjson && (cfg.live_progress || cfg.log_progress.is_some());
    let wants_passthrough = cfg.passthrough_stdout && !cfg.ndjson;
    let stream_events = wants_ndjson || wants_progress || wants_passthrough;

    let progress = Arc::new(LiveProgress::for_daemon_client(cfg, started));
    let mut ticker_guard = ProgressTickerGuard::start(Arc::clone(&progress));
    let mut emitted_run_started = false;
    let mut emitted_nodeids: HashSet<String> = HashSet::new();
    let emit_run_started_if_needed =
        |emitted: &mut bool, workers: usize, files_discovered: usize, units_scheduled: usize| {
            if wants_ndjson && !*emitted {
                *emitted = true;
                crate::supervisor::emit_stream(&StreamEvent::RunStarted {
                    mode: "warm-daemon".to_owned(),
                    role: cfg.role,
                    tier: cfg.tier,
                    project_root: cfg.project_root.to_string_lossy().into_owned(),
                    workers,
                    files_discovered,
                    units_scheduled,
                    tests_cached: 0,
                });
            }
        };

    let resp = send_daemon_request_streaming(
        &cache.daemon_state_path,
        Duration::from_secs(5),
        |auth_token| DaemonRequest::Run {
            auth_token,
            paths: cfg.targets.clone(),
            markers: cfg.markers.clone(),
            keyword: cfg.keyword.clone(),
            test_timeout_secs: cfg.test_timeout_secs,
            reruns: cfg.reruns,
            fast_path: cfg.fast_path,
            shard_heavy: cfg.shard_heavy,
            trace: cfg.trace,
            trace_granularity: cfg.trace_granularity.clone(),
            trace_symbols: cfg.trace_symbols,
            cov_sysmon: effective_cov_sysmon,
            cov_out: cfg
                .cov_out
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            cov_filters: Box::new(CoverageFilterOptions {
                cov_source: cfg.cov_source.clone(),
                cov_include: cfg.cov_include.clone(),
                cov_omit: cfg.cov_omit.clone(),
                cov_config: resolved_cov_config
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                cov_branch: cfg.cov_branch,
                cov_append: cfg.cov_append,
            }),
            explicit_nodeids_by_file: cfg.explicit_nodeids_by_file.clone().map(Box::new),
            exclude_nodeids_by_file: exclude_nodeids_by_file.cloned().map(Box::new),
            maxfail: cfg
                .maxfail
                .filter(|&n| n > 0)
                .map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
            last_failed: cfg.last_failed,
            last_failed_no_failures: cfg.last_failed_no_failures,
            failed_first: cfg.failed_first,
            ignore_filters: Box::new(IgnoreFilterOptions {
                ignore: cfg.ignore.clone(),
                ignore_globs: cfg.ignore_globs.clone(),
            }),
            collect_only: cfg.collect_only,
            run_overrides: Box::new(DaemonRunOverrides {
                config_file: cfg
                    .config_file
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                extra_pytest_args: cfg.extra_pytest_args.clone(),
                client_env,
                passthrough_stdout: cfg.passthrough_stdout,
                cov_report: cfg.cov_report.clone(),
                cov_fail_under: validated_fail_under,
                report_outputs: cfg
                    .report_outputs
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect(),
                speculative_custom_files: cfg.speculative_custom_files.clone(),
                explicit_init_paths: cfg.explicit_init_paths.clone(),
                reflect_symbol_lines: cfg.reflect_symbol_lines.clone(),
                speculative_cache_hits,
                stream_events,
            }),
        },
        |event| {
            if wants_progress || wants_passthrough {
                progress.apply_daemon_event(&event);
            }
            if wants_ndjson {
                match event {
                    DaemonStreamEvent::RunPlan {
                        workers,
                        total_units,
                        files_discovered,
                        ..
                    } => {
                        emit_run_started_if_needed(
                            &mut emitted_run_started,
                            workers,
                            files_discovered,
                            total_units,
                        );
                    }
                    DaemonStreamEvent::TestFinished {
                        nodeid,
                        outcome,
                        duration_ms,
                        worker_id,
                        fast_path,
                        deferred,
                        ..
                    } if !deferred => {
                        emit_run_started_if_needed(&mut emitted_run_started, 0, 0, 0);
                        if emitted_nodeids.insert(nodeid.clone()) {
                            crate::supervisor::emit_stream(&StreamEvent::TestFinished {
                                nodeid,
                                outcome,
                                duration_ms,
                                worker_id,
                                fast_path,
                            });
                        }
                    }
                    DaemonStreamEvent::WorkerFault {
                        worker_id,
                        kind,
                        nodeid,
                        requeued,
                    } => {
                        emit_run_started_if_needed(&mut emitted_run_started, 0, 0, 0);
                        crate::supervisor::emit_stream(&StreamEvent::WorkerFault {
                            worker_id,
                            kind,
                            nodeid,
                            requeued,
                        });
                    }
                    _ => {}
                }
            }
        },
    )
    .await?;
    ticker_guard.finish();

    match resp {
        DaemonResponse::RunResult { mut report } => {
            if report.session_finalization_required.is_none() {
                bail!(
                    "daemon does not verify pytest session completion; restart the daemon before running tests"
                );
            }
            report.tier = cfg.tier;
            // A direct client sees validation, transport and queueing too.
            report.wall_ms = started.elapsed().as_millis() as u64;
            if wants_ndjson && emitted_run_started {
                // Reconcile any late synthetic errors or results dropped under backpressure.
                for rec in &report.results {
                    if emitted_nodeids.insert(rec.nodeid.clone()) {
                        crate::supervisor::emit_stream(&StreamEvent::TestFinished {
                            nodeid: rec.nodeid.clone(),
                            outcome: rec.outcome,
                            duration_ms: rec.total_ms,
                            worker_id: rec.worker_id.clone(),
                            fast_path: rec.fast_path,
                        });
                    }
                }
            }
            Ok((*report, emitted_run_started))
        }
        DaemonResponse::Error { message } => bail!("daemon error: {message}"),
        other => bail!("unexpected daemon response: {other:?}"),
    }
}

fn write_daemon_state(path: &Path, state: &DaemonStateFile) -> Result<()> {
    if let Some(parent) = path.parent() {
        #[cfg(unix)]
        {
            crate::isolation::create_private_dir_recursive(parent)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent)?;
        }
    }
    let payload = serde_json::to_vec_pretty(state)?;
    write_private_file_atomic(path, &payload)
}

async fn write_daemon_resp<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &DaemonResponse,
) -> Result<()> {
    let mut s = serde_json::to_string(resp)?;
    s.push('\n');
    writer.write_all(s.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::scan_repo_fingerprint_excluding;

    #[tokio::test]
    async fn daemon_response_timeout_preserves_state_on_a_silent_port() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("daemon.json");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = DaemonStateFile {
            pid: std::process::id(),
            host: "127.0.0.1".to_owned(),
            port: listener.local_addr().unwrap().port(),
            auth_token: "test".to_owned(),
            project_root: tmp.path().to_string_lossy().into_owned(),
            role: SlotRole::Agent,
            workers: 1,
        };
        let contents = serde_json::to_vec(&state).unwrap();
        fs::write(&path, &contents).unwrap();
        // The listener accepts connections but never replies, as can happen
        // when another application has reused the daemon's loopback port.
        let request =
            send_daemon_request_with_timeout(&path, Duration::from_millis(250), |auth_token| {
                DaemonRequest::Status { auth_token }
            });
        let err = tokio::time::timeout(Duration::from_secs(3), request)
            .await
            .expect("silent daemon must not hang the client")
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("waiting for a warm daemon response"),
            "{err:#}"
        );
        assert_eq!(fs::read(&path).unwrap(), contents);
    }

    #[tokio::test]
    async fn daemon_response_requires_a_bounded_complete_line() {
        for (reply, expected) in [("0123456789", "exceeds"), ("{}", "before completing")] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            peer.write_all(reply.as_bytes()).await.unwrap();
            peer.shutdown().await.unwrap();
            let request = DaemonRequest::Status {
                auth_token: "test".into(),
            };
            let err = exchange_daemon_frame(client, &request, 8)
                .await
                .unwrap_err();
            assert!(err.to_string().contains(expected), "{err:#}");
        }
    }

    #[tokio::test]
    async fn daemon_cleans_up_only_definitive_connection_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("daemon.json");
        let state = DaemonStateFile {
            pid: 999_999,
            host: "127.0.0.1".to_owned(),
            port: 12345,
            auth_token: "dead".to_owned(),
            project_root: tmp.path().to_string_lossy().into_owned(),
            role: SlotRole::Agent,
            workers: 1,
        };
        let contents = serde_json::to_vec(&state).unwrap();
        // A closed loopback port can time out under load. Exercise both outcomes directly.
        for kind in [ErrorKind::ConnectionRefused, ErrorKind::AddrNotAvailable] {
            fs::write(&path, &contents).unwrap();
            let err = resolve_daemon_connection(&path, &state, Ok(Err(kind.into()))).unwrap_err();
            assert!(
                err.to_string().contains("cleaned up stale daemon state"),
                "{err:#}"
            );
            assert!(!path.try_exists().unwrap(), "{kind:?}");
        }

        fs::write(&path, &contents).unwrap();
        for kind in [ErrorKind::TimedOut, ErrorKind::ConnectionReset] {
            let err = resolve_daemon_connection(&path, &state, Ok(Err(kind.into()))).unwrap_err();
            assert_eq!(err.downcast_ref::<std::io::Error>().unwrap().kind(), kind);
            assert_eq!(fs::read(&path).unwrap(), contents);
        }
        let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending()).await;
        let err = resolve_daemon_connection(&path, &state, elapsed).unwrap_err();
        assert!(err.to_string().contains("timed out connecting"), "{err:#}");
        assert_eq!(fs::read(&path).unwrap(), contents);
    }

    #[test]
    fn pr94_in_repo_cache_dir_and_runtime_env_paths_are_excluded_without_excluding_repo_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::create_dir_all(root.join("data")).unwrap();
        fs::write(
            root.join("tests/test_ok.py"),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(root.join("data/app.json"), "{\"v\": 1}\n").unwrap();

        let cfg = PyrnConfig::load_from_dir(root);
        let in_repo_cache = root.join("run-cache");
        let layout = CacheLayout::prepare(
            Some(&in_repo_cache),
            SlotRole::Agent,
            root,
            "python",
            "0000000000000000",
        )
        .expect("prepare in-repo cache layout");

        let mut env_map = BTreeMap::new();
        env_map.insert(
            "PYTHONPYCACHEPREFIX".to_owned(),
            root.join(".pyrn-pycache").to_string_lossy().into_owned(),
        );
        env_map.insert("PYRN_CACHE_DIR".to_owned(), "env-cache".to_owned());
        env_map.insert(
            "HYPOTHESIS_STORAGE_DIRECTORY".to_owned(),
            "custom-hyp".to_owned(),
        );

        let excluded = collect_pyrn_runtime_excluded_paths(
            Some(&in_repo_cache),
            &layout,
            &short_sandbox_root(),
            &env_map,
        );
        let fp0 = scan_repo_fingerprint_excluding(root, &cfg, &excluded);

        // Simulate daemon state + timings + last_failed + CAS + pycache + Hypothesis writes inside the repo.
        fs::write(&layout.daemon_state_path, "{\"pid\": 1}\n").unwrap();
        fs::write(&layout.timings_path, "{\"tests/test_ok.py\": 12.5}\n").unwrap();
        fs::write(&layout.last_failed_path, "[]\n").unwrap();
        fs::write(&layout.cas_db_path, b"sqlite-bytes").unwrap();
        fs::create_dir_all(root.join(".pyrn-pycache")).unwrap();
        fs::write(root.join(".pyrn-pycache/mod.dat"), b"cache").unwrap();
        fs::create_dir_all(root.join("env-cache")).unwrap();
        fs::write(root.join("env-cache/state.json"), "{}\n").unwrap();
        fs::create_dir_all(root.join(".hypothesis/tmp")).unwrap();
        fs::create_dir_all(root.join(".hypothesis/constants")).unwrap();
        fs::write(root.join(".hypothesis/tmp/tmp_codec_1"), b"gzip-bytes").unwrap();
        fs::write(root.join(".hypothesis/constants/abc123"), b"const-bytes").unwrap();
        fs::create_dir_all(root.join("custom-hyp/tmp")).unwrap();
        fs::write(root.join("custom-hyp/tmp/tmp_codec_2"), b"gzip-bytes").unwrap();

        let fp1 = scan_repo_fingerprint_excluding(root, &cfg, &excluded);
        assert_eq!(
            fp1.core_epoch, fp0.core_epoch,
            "writes inside in-repo cache_dir / PYRN_CACHE_DIR / PYTHONPYCACHEPREFIX / .hypothesis / HYPOTHESIS_STORAGE_DIRECTORY must not change core_epoch"
        );

        // Even if someone passes `cache_dir = Some(repo_root)` or `HYPOTHESIS_STORAGE_DIRECTORY=.`,
        // repo root MUST NOT be excluded: unrelated repo files remain tracked.
        let root_layout = CacheLayout::prepare(
            Some(root),
            SlotRole::Agent,
            root,
            "python",
            "0000000000000000",
        )
        .expect("prepare repo-root cache layout");
        let mut dot_hyp_env = BTreeMap::new();
        dot_hyp_env.insert("HYPOTHESIS_STORAGE_DIRECTORY".to_owned(), ".".to_owned());
        let root_excluded = collect_pyrn_runtime_excluded_paths(
            Some(root),
            &root_layout,
            &short_sandbox_root(),
            &dot_hyp_env,
        );
        let fp_root0 = scan_repo_fingerprint_excluding(root, &cfg, &root_excluded);
        fs::write(&root_layout.timings_path, "{\"v\": 2}\n").unwrap();
        fs::write(&root_layout.cas_db_path, b"sqlite-bytes").unwrap();
        let fp_root1 = scan_repo_fingerprint_excluding(root, &cfg, &root_excluded);
        assert_eq!(
            fp_root1.core_epoch, fp_root0.core_epoch,
            "writes inside project_dir or shared_cas under repo-root cache_dir must not change core_epoch"
        );
        fs::write(root.join("data/app.json"), "{\"v\": 2}\n").unwrap();
        let fp_root2 = scan_repo_fingerprint_excluding(root, &cfg, &root_excluded);
        assert_ne!(
            fp_root2.core_epoch, fp_root0.core_epoch,
            "passing cache_dir = repo_root must NEVER exclude unrelated repo files"
        );
    }

    fn minimal_run_request(stream_events: bool) -> DaemonRequest {
        DaemonRequest::Run {
            auth_token: "tok".to_owned(),
            paths: vec!["tests/test_a.py".to_owned()],
            markers: None,
            keyword: None,
            test_timeout_secs: 30,
            reruns: 0,
            fast_path: true,
            shard_heavy: true,
            trace: false,
            trace_granularity: "file".to_owned(),
            trace_symbols: true,
            cov_sysmon: false,
            cov_out: None,
            cov_filters: Box::new(CoverageFilterOptions::default()),
            explicit_nodeids_by_file: None,
            exclude_nodeids_by_file: None,
            maxfail: None,
            last_failed: false,
            last_failed_no_failures: LastFailedNoFailures::All,
            failed_first: false,
            ignore_filters: Box::new(IgnoreFilterOptions::default()),
            collect_only: false,
            run_overrides: Box::new(DaemonRunOverrides {
                stream_events,
                ..DaemonRunOverrides::default()
            }),
        }
    }

    #[tokio::test]
    async fn streaming_client_handles_legacy_single_shot_daemon_and_multi_frame_streams() {
        // 1. Legacy daemon ignores `stream_events: true` and replies with only `RunResult`.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (r, mut w) = sock.split();
            let mut line = String::new();
            BufReader::new(r).read_line(&mut line).await.unwrap();
            let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(v["stream_events"], serde_json::json!(true));
            let mut rep = empty_report(
                "warm-daemon",
                SlotRole::Agent,
                ConfidenceTier::StrictImpacted,
                1,
                "explicit",
                5,
                1,
            );
            rep.session_finalization_required = Some(false);
            write_daemon_resp(
                &mut w,
                &DaemonResponse::RunResult {
                    report: Box::new(rep),
                },
            )
            .await
            .unwrap();
        });

        let client = TcpStream::connect(addr).await.unwrap();
        let mut legacy_events = Vec::new();
        let resp = exchange_daemon_stream(
            client,
            &minimal_run_request(true),
            MAX_DAEMON_RESPONSE_BYTES,
            |ev| legacy_events.push(ev),
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert!(legacy_events.is_empty());
        assert!(matches!(resp, DaemonResponse::RunResult { .. }));

        // 2. Streaming daemon emits multiple `Event` frames followed by `RunResult`, and per-frame
        //    byte limits apply to each individual frame rather than cumulatively.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let server2 = tokio::spawn(async move {
            let (mut sock, _) = listener2.accept().await.unwrap();
            let (r, mut w) = sock.split();
            let mut line = String::new();
            BufReader::new(r).read_line(&mut line).await.unwrap();
            for label in ["discovering", "running", "finalizing"] {
                write_daemon_resp(
                    &mut w,
                    &DaemonResponse::Event {
                        event: DaemonStreamEvent::Phase {
                            label: label.to_owned(),
                        },
                    },
                )
                .await
                .unwrap();
            }
            write_daemon_resp(&mut w, &DaemonResponse::Stopped)
                .await
                .unwrap();
        });

        let client2 = TcpStream::connect(addr2).await.unwrap();
        let mut received = Vec::new();
        // Each frame is ~60 bytes; 128-byte per-frame cap allows 4 frames (~220 bytes total).
        let resp2 = exchange_daemon_stream(client2, &minimal_run_request(true), 128, |ev| {
            received.push(ev);
        })
        .await
        .unwrap();
        server2.await.unwrap();
        assert!(matches!(resp2, DaemonResponse::Stopped));
        assert_eq!(
            received,
            vec![
                DaemonStreamEvent::Phase {
                    label: "discovering".to_owned(),
                },
                DaemonStreamEvent::Phase {
                    label: "running".to_owned(),
                },
                DaemonStreamEvent::Phase {
                    label: "finalizing".to_owned(),
                },
            ]
        );
    }

    #[tokio::test]
    async fn run_reply_channel_drains_burst_stdout_before_run_result_and_survives_disconnect() {
        // 1. Burst far beyond `DAEMON_STREAM_CHANNEL_CAPACITY` (both progress events and `-s`
        //    stdout chunks): 100% of stdout bytes must arrive intact before `RunResult`.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let expected_stdout: String = (0..3000)
            .map(|i| format!("STDOUT_BURST_LINE_{i:04}\n"))
            .collect();
        let expected_for_server = expected_stdout.clone();

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (_r, w) = sock.into_split();
            let reply = RunReplyChannel::start(w, true);
            let em = reply.emitter().unwrap();
            for i in 0..(DAEMON_STREAM_CHANNEL_CAPACITY + 512) {
                em.emit(DaemonStreamEvent::TestStarted {
                    worker_id: "w0".to_owned(),
                    nodeid: format!("tests/test_burst.py::test_{i}"),
                });
                em.emit(DaemonStreamEvent::TestFinished {
                    nodeid: format!("tests/test_burst.py::test_{i}"),
                    outcome: crate::protocol::TestOutcome::Passed,
                    duration_ms: 0.1,
                    worker_id: "w0".to_owned(),
                    fast_path: false,
                    deferred: false,
                    resolved_retry: false,
                });
            }
            for line in expected_for_server.split_inclusive('\n') {
                em.emit_output(DaemonOutputStream::Stdout, line);
            }
            drop(em);
            let report = empty_report(
                "warm-daemon",
                SlotRole::Agent,
                ConfidenceTier::StrictImpacted,
                1,
                "explicit",
                0,
                0,
            );
            reply
                .finish_and_send(&DaemonResponse::RunResult {
                    report: Box::new(report),
                })
                .await;
        });

        let client = TcpStream::connect(addr).await.unwrap();
        // Delay reading briefly so the server's bounded progress channel saturates under burst.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut reader = BufReader::new(client);
        let mut received_stdout = String::new();
        let mut saw_run_result = false;
        let mut raw = Vec::new();
        loop {
            let n = read_bounded_daemon_line(&mut reader, MAX_DAEMON_RESPONSE_BYTES, &mut raw)
                .await
                .unwrap();
            if n == 0 {
                break;
            }
            let resp: DaemonResponse = serde_json::from_slice(&raw).unwrap();
            match resp {
                DaemonResponse::Event {
                    event:
                        DaemonStreamEvent::OutputChunk {
                            stream: DaemonOutputStream::Stdout,
                            text,
                        },
                } => received_stdout.push_str(&text),
                DaemonResponse::Event { .. } => {}
                DaemonResponse::RunResult { .. } => {
                    saw_run_result = true;
                    break;
                }
                other => panic!("unexpected response: {other:?}"),
            }
        }
        server.await.unwrap();
        assert!(saw_run_result, "expected RunResult after stdout burst");
        assert_eq!(received_stdout, expected_stdout);

        // 2. Client disconnecting mid-burst must let `finish_and_send` complete promptly without
        //    blocking or panicking.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let client2 = TcpStream::connect(addr2).await.unwrap();
        let (sock2, _) = listener2.accept().await.unwrap();
        drop(client2);
        let (_r2, w2) = sock2.into_split();
        let reply2 = RunReplyChannel::start(w2, true);
        let em2 = reply2.emitter().unwrap();
        for i in 0..4000 {
            em2.emit_output(
                DaemonOutputStream::Stdout,
                &format!("DISCONNECTED_CLIENT_LINE_{i:04}_payload_padding_0123456789\n"),
            );
        }
        drop(em2);
        let report2 = empty_report(
            "warm-daemon",
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            1,
            "explicit",
            0,
            0,
        );
        tokio::time::timeout(
            Duration::from_secs(5),
            reply2.finish_and_send(&DaemonResponse::RunResult {
                report: Box::new(report2),
            }),
        )
        .await
        .expect("finish_and_send must not hang when client disconnects mid-burst");
    }
}
