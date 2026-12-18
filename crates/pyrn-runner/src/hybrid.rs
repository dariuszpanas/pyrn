//! Per-file hybrid `pytest` quarantine lane (`[runner].pytest_files` / `--pytest-files`).
//!
//! Partitions discovered test files (normalized repo-relative POSIX paths) into a PyRN parallel
//! worker lane and a native `pytest` quarantine lane, executing each lane through the existing
//! runner/backend implementations and merging normalized `RunReport`s, `LastFailedStore`, and
//! `coverage.py` data cleanly while failing closed whenever whole-suite collection or incompatible
//! execution modes are active.

use crate::diagnostics::{RunBottleneckContext, analyze_run_bottlenecks};
use crate::discovery::{DiscoveredFile, ResolvedTargets, normalize_ignore_entries};
use crate::env_fp::{INVOCATION_DIR_KEY, env_get, resolve_python_exe_for_project};
use crate::isolation::{
    CacheLayout, clean_canonical_path, merge_and_report_coverage_shards_with_env,
    resolve_cov_config, validate_cov_fail_under, validate_cov_filters, validate_cov_report_specs,
};
use crate::protocol::{
    CollectionScope, ExecVerdict, HybridLaneSummary, LastFailedNoFailures, RunReport, TestRecord,
};
use crate::pytest_backend::{
    NativePytestReason, compute_sanitized_addopts, execute_native_pytest_run_defer_finish,
    execute_native_pytest_run_for_hybrid_lane, has_interactive_or_inspection_flag,
    resolve_effective_python, tokens_have_partial_selection_flag,
};
use crate::resources::ResourceBudget;
use crate::scheduler::{LastFailedStore, is_synthetic_teardown_nodeid};
use crate::supervisor::{
    RunConfig, build_merged_normalized_env, compute_verdict, discover_run_files,
    emit_backend_selected, empty_report, execute_cold_run_for_hybrid_lane,
    explicit_init_paths_from_resolved, has_active_stream_observer,
};
use crate::warnings::WarningSummary;
use crate::{
    UnifiedRunOutcome, apply_empty_exit_code, finish_ndjson_stream,
    normalize_report_exit_code_and_errors,
};
use anyhow::{Context, Result};
use pyrn_core::config::{BackendMode, PyrnConfig};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

/// Diagnostic message when `--backend=pytest` is active alongside `pytest_files`.
pub const HYBRID_SKIP_BACKEND_PYTEST: &str =
    "--backend=pytest already executes all tests via native pytest";

/// Partition of discovered repo-relative POSIX test file paths into PyRN and native `pytest` lanes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HybridPartition {
    pub pyrn_files: Vec<String>,
    pub pytest_files: Vec<String>,
}

/// Normalize a repository-relative path or glob pattern to clean POSIX form (no leading `./`,
/// no trailing `/`, no duplicate slashes, backslashes replaced by `/`).
#[must_use]
pub fn normalize_posix_rel_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." {
        return String::new();
    }
    let replaced = trimmed.replace('\\', "/");
    let mut segs: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        segs.push(seg);
    }
    segs.join("/")
}

fn lexically_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn paths_equal_portable(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        if a == b {
            return true;
        }
        let a_str = a
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        let b_str = b
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        a_str == b_str
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn strip_repo_root_posix(root_canon: &Path, candidate: &Path) -> Option<String> {
    if let Ok(rel) = candidate.strip_prefix(root_canon) {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let clean = normalize_posix_rel_path(&rel_str);
        return (!clean.is_empty()).then_some(clean);
    }
    #[cfg(windows)]
    {
        let root_str = root_canon
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_owned();
        let cand_str = candidate
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_owned();
        let root_low = root_str.to_ascii_lowercase();
        let cand_low = cand_str.to_ascii_lowercase();
        if cand_low.len() > root_low.len()
            && cand_low.starts_with(&root_low)
            && cand_str.as_bytes()[root_str.len()] == b'/'
        {
            let tail = normalize_posix_rel_path(&cand_str[root_str.len() + 1..]);
            if !tail.is_empty() {
                return Some(tail);
            }
        }
    }
    None
}

enum RepoPathResolution {
    Root,
    Subpath(String),
    Outside,
}

fn resolve_existing_path_preserving_symlinks(
    root_canon: &Path,
    raw_path: &Path,
    full: &Path,
    deref_canon: &Path,
) -> PathBuf {
    let same_target = |cand: &Path| {
        fs::canonicalize(cand)
            .map(clean_canonical_path)
            .is_ok_and(|c| c == deref_canon)
    };
    let lexical = if raw_path.is_absolute() {
        lexically_normalize_path(&clean_canonical_path(raw_path.to_path_buf()))
    } else {
        lexically_normalize_path(&root_canon.join(raw_path))
    };
    if (paths_equal_portable(&lexical, root_canon)
        || strip_repo_root_posix(root_canon, &lexical).is_some())
        && same_target(&lexical)
    {
        return lexical;
    }
    if raw_path.is_absolute()
        && fs::symlink_metadata(full).is_ok_and(|m| m.file_type().is_symlink())
        && let (Some(parent), Some(name)) = (full.parent(), full.file_name())
        && let Ok(parent_canon) = fs::canonicalize(parent)
    {
        let joined = clean_canonical_path(parent_canon).join(name);
        if strip_repo_root_posix(root_canon, &joined).is_some() {
            return joined;
        }
    }
    deref_canon.to_path_buf()
}

fn classify_repo_path(root_canon: &Path, resolved: &Path) -> RepoPathResolution {
    if paths_equal_portable(resolved, root_canon) {
        RepoPathResolution::Root
    } else if let Some(rel) = strip_repo_root_posix(root_canon, resolved) {
        RepoPathResolution::Subpath(rel)
    } else {
        RepoPathResolution::Outside
    }
}

/// Resolve a concrete (non-glob) path relative to `root_canon`, collapsing `..` while preserving
/// filesystem symlink semantics for existing paths and existing ancestor prefixes.
fn resolve_concrete_repo_path(root_canon: &Path, raw_path: &Path) -> RepoPathResolution {
    let full = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        root_canon.join(raw_path)
    };
    if let Ok(canon) = fs::canonicalize(&full) {
        let deref_canon = clean_canonical_path(canon);
        let resolved =
            resolve_existing_path_preserving_symlinks(root_canon, raw_path, &full, &deref_canon);
        return classify_repo_path(root_canon, &resolved);
    }

    // Target does not exist on disk: resolve the deepest existing ancestor so `..` after an
    // existing directory symlink still follows real filesystem semantics, then lexically apply
    // the remaining non-existent tail.
    let mut cur = full.clone();
    let mut tail_rev: Vec<std::ffi::OsString> = Vec::new();
    let mut resolved_base: Option<PathBuf> = None;
    while let Some(last) = cur.components().next_back() {
        let piece = match last {
            Component::Normal(seg) => seg.to_os_string(),
            Component::ParentDir => std::ffi::OsString::from(".."),
            Component::CurDir => {
                if !cur.pop() {
                    break;
                }
                continue;
            }
            Component::RootDir | Component::Prefix(_) => break,
        };
        if !cur.pop() {
            break;
        }
        tail_rev.push(piece);
        if let Ok(canon) = fs::canonicalize(&cur) {
            let deref_canon = clean_canonical_path(canon);
            let rel_cur = cur.strip_prefix(root_canon).unwrap_or(&cur);
            resolved_base = Some(resolve_existing_path_preserving_symlinks(
                root_canon,
                rel_cur,
                &cur,
                &deref_canon,
            ));
            break;
        }
    }

    let rebuilt = match resolved_base {
        Some(mut base) => {
            for seg in tail_rev.into_iter().rev() {
                base.push(seg);
            }
            base
        }
        None if raw_path.is_absolute() => clean_canonical_path(raw_path.to_path_buf()),
        None => root_canon.join(raw_path),
    };
    let final_path = lexically_normalize_path(&rebuilt);
    classify_repo_path(root_canon, &final_path)
}

/// Split a path or glob pattern (with `\` already normalized to `/`) into its static non-glob
/// prefix path and trailing glob segments starting at the first glob-meta component.
fn split_glob_static_prefix(posix_raw: &str) -> (PathBuf, Vec<String>) {
    let mut prefix = PathBuf::new();
    let mut suffix = Vec::new();
    let mut in_glob = false;
    for comp in Path::new(posix_raw).components() {
        if !in_glob {
            if let Component::Normal(seg) = comp
                && has_glob_meta(&seg.to_string_lossy())
            {
                in_glob = true;
                suffix.push(seg.to_string_lossy().into_owned());
            } else {
                prefix.push(comp.as_os_str());
            }
        } else {
            match comp {
                Component::Normal(seg) => suffix.push(seg.to_string_lossy().into_owned()),
                Component::ParentDir => suffix.push("..".to_owned()),
                Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            }
        }
    }
    (prefix, suffix)
}

fn normalize_effective_pytest_pattern(root_canon: &Path, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "./" || trimmed == ".\\" {
        return None;
    }
    let posix_raw = trimmed.replace('\\', "/");
    if !has_glob_meta(&posix_raw) {
        return match resolve_concrete_repo_path(root_canon, Path::new(&posix_raw)) {
            RepoPathResolution::Subpath(rel) => Some(rel),
            RepoPathResolution::Root => Some("**".to_owned()),
            RepoPathResolution::Outside => None,
        };
    }

    let (prefix, suffix) = split_glob_static_prefix(&posix_raw);
    if prefix.as_os_str().is_empty() {
        let norm = normalize_posix_rel_path(&posix_raw);
        return (!norm.is_empty()).then_some(norm);
    }
    let suffix_str = suffix.join("/");
    if suffix_str.is_empty() {
        return None;
    }
    match resolve_concrete_repo_path(root_canon, &prefix) {
        RepoPathResolution::Subpath(rel) => Some(format!("{rel}/{suffix_str}")),
        RepoPathResolution::Root => Some(suffix_str),
        RepoPathResolution::Outside => None,
    }
}

/// Merge configured `[runner].pytest_files` and CLI `--pytest-files` patterns, resolving
/// relative parent components (`..`), in-repo absolute paths, and static glob prefixes against
/// `project_root` while preserving filesystem symlink semantics and deduplicating entries in order.
#[must_use]
pub fn collect_effective_pytest_files(
    project_root: &Path,
    config_patterns: &[String],
    cli_patterns: &[String],
) -> Vec<String> {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let mut out = Vec::new();
    for raw in config_patterns.iter().chain(cli_patterns.iter()) {
        if let Some(normalized) = normalize_effective_pytest_pattern(&root_canon, raw)
            && !out.iter().any(|existing| existing == &normalized)
        {
            out.push(normalized);
        }
    }
    out
}

fn has_glob_meta(pattern: &str) -> bool {
    pattern.contains(['*', '?', '['])
}

fn parse_char_class(pat: &[char], open_idx: usize) -> Option<(usize, bool, usize)> {
    let len = pat.len();
    let mut start = open_idx + 1;
    if start >= len {
        return None;
    }
    let negate = pat[start] == '!';
    if negate {
        start += 1;
    }
    let mut scan = start;
    if scan < len && pat[scan] == ']' {
        scan += 1;
    }
    while scan < len && pat[scan] != ']' {
        scan += 1;
    }
    (scan < len).then_some((start, negate, scan))
}

fn char_class_matches(pat: &[char], start: usize, close: usize, negate: bool, ch: char) -> bool {
    let mut matched = false;
    let mut i = start;
    while i < close {
        if i + 2 < close && pat[i + 1] == '-' {
            if pat[i] <= ch && ch <= pat[i + 2] {
                matched = true;
                break;
            }
            i += 3;
        } else {
            if pat[i] == ch {
                matched = true;
                break;
            }
            i += 1;
        }
    }
    if negate { !matched } else { matched }
}

/// Match a single POSIX path segment against a single pattern segment (`*`, `?`, `[seq]`/`[!seq]`).
fn segment_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if pi < p.len() && p[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < p.len()
            && p[pi] == '['
            && let Some((start, negate, close)) = parse_char_class(&p, pi)
        {
            if char_class_matches(&p, start, close, negate, t[ti]) {
                pi = close + 1;
                ti += 1;
            } else if let Some(sp) = star_p {
                pi = sp + 1;
                star_t += 1;
                ti = star_t;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Polynomial-time (`O(P * N)`) segment-aware glob matching where `**` matches 0 or more segments.
fn segments_match(pat_segs: &[&str], path_segs: &[&str]) -> bool {
    let plen = pat_segs.len();
    let tlen = path_segs.len();
    let mut prev = vec![false; tlen + 1];
    let mut curr = vec![false; tlen + 1];
    prev[0] = true;

    for &pseg in pat_segs {
        curr.fill(false);
        if pseg == "**" {
            let mut seen = false;
            for j in 0..=tlen {
                if prev[j] {
                    seen = true;
                }
                curr[j] = seen;
            }
        } else {
            for j in 0..tlen {
                if prev[j] && segment_matches(pseg, path_segs[j]) {
                    curr[j + 1] = true;
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    let _ = plen;
    prev[tlen]
}

/// Return `true` when normalized repo-relative POSIX path `rel_path` matches `raw_pattern`
/// by exact path, directory prefix, basename glob (when pattern has no `/`), or segment-aware
/// path glob (with `**` matching zero or more path segments).
#[must_use]
pub fn matches_pytest_file_pattern(rel_path: &str, raw_pattern: &str) -> bool {
    let norm = normalize_posix_rel_path(rel_path);
    let pat = normalize_posix_rel_path(raw_pattern);
    if norm.is_empty() || pat.is_empty() {
        return false;
    }
    if !has_glob_meta(&pat) {
        return norm == pat || norm.starts_with(&format!("{pat}/"));
    }
    if !pat.contains('/') {
        if pat == "**" {
            return true;
        }
        let fname = norm.rsplit('/').next().unwrap_or(&norm);
        return segment_matches(&pat, fname);
    }
    let pat_segs: Vec<&str> = pat.split('/').collect();
    let path_segs: Vec<&str> = norm.split('/').collect();
    segments_match(&pat_segs, &path_segs)
}

/// Partition discovered test files (normalized repo-relative POSIX paths) into
/// `(pyrn_files, pytest_files)` while preserving deterministic order and deduplicating inputs.
#[must_use]
pub fn partition_test_files<S: AsRef<str>>(
    discovered_files: &[S],
    patterns: &[String],
) -> HybridPartition {
    let mut partition = HybridPartition::default();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for raw in discovered_files {
        let norm = normalize_posix_rel_path(raw.as_ref());
        if norm.is_empty() || !seen.insert(norm.clone()) {
            continue;
        }
        if !patterns.is_empty()
            && patterns
                .iter()
                .any(|pat| matches_pytest_file_pattern(&norm, pat))
        {
            partition.pytest_files.push(norm);
        } else {
            partition.pyrn_files.push(norm);
        }
    }
    partition
}

/// Check mode-level flags before discovery; returns `Some(reason)` when hybrid splitting must be
/// skipped fail-closed.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub(crate) fn check_hybrid_mode_eligibility(
    requested_backend: BackendMode,
    daemon: bool,
    cache: bool,
    tia: bool,
    trace: bool,
    reruns: u32,
    stepwise: bool,
    interactive_or_inspection: bool,
    has_caller_explicit_nodeids: bool,
) -> Option<String> {
    if requested_backend == BackendMode::Pytest {
        return Some(HYBRID_SKIP_BACKEND_PYTEST.to_owned());
    }
    if interactive_or_inspection {
        return Some(
            "interactive/inspection pytest flags require native pytest; skipping hybrid splitting"
                .to_owned(),
        );
    }
    if daemon {
        return Some(
            "--daemon cannot be combined with hybrid pytest_files splitting; running all tests via PyRN"
                .to_owned(),
        );
    }
    if cache {
        return Some(
            "--cache cannot be combined with hybrid pytest_files splitting; running all tests via PyRN"
                .to_owned(),
        );
    }
    if tia {
        return Some(
            "--tia cannot be combined with hybrid pytest_files splitting; running all tests via PyRN"
                .to_owned(),
        );
    }
    if trace {
        return Some(
            "--trace/--trace-out cannot be combined with hybrid pytest_files splitting; running all tests via PyRN"
                .to_owned(),
        );
    }
    if reruns > 0 {
        return Some(
            "--reruns cannot be combined with hybrid pytest_files splitting; running all tests via PyRN"
                .to_owned(),
        );
    }
    if stepwise {
        return Some(
            "--stepwise requires a single session; refusing to split across two runners".to_owned(),
        );
    }
    if has_caller_explicit_nodeids {
        return Some(
            "caller explicit nodeid allowlist requires PyRN runtime; skipping hybrid pytest_files splitting"
                .to_owned(),
        );
    }
    None
}

/// Check split-level safety boundaries when both `pyrn_files` and `pytest_files` are non-empty.
/// Returns `Some(reason)` when splitting across two runners must be refused fail-closed.
#[must_use]
pub(crate) fn check_hybrid_split_safety(
    collection_scope: CollectionScope,
    resolved_targets: &ResolvedTargets,
    caller_explicit_nodeids: Option<&BTreeMap<String, Vec<String>>>,
    has_configured_addopts_targets: bool,
) -> Option<String> {
    match collection_scope {
        CollectionScope::Independent => {}
        CollectionScope::PerWorker => {
            return Some(
                "suite requires whole-suite collection (CollectionScope::PerWorker); refusing to split across two runners"
                    .to_owned(),
            );
        }
        CollectionScope::Serial => {
            return Some(
                "suite requires whole-suite serial collection (CollectionScope::Serial); refusing to split across two runners"
                    .to_owned(),
            );
        }
    }
    if !resolved_targets.explicit_nodeids_by_file.is_empty()
        || caller_explicit_nodeids.is_some_and(|m| !m.is_empty())
    {
        return Some(
            "non-file nodeid selectors span hybrid lanes; refusing to split across two runners"
                .to_owned(),
        );
    }
    if has_configured_addopts_targets {
        return Some(
            "configured addopts/extra positional test targets cannot be split safely across two runners"
                .to_owned(),
        );
    }
    None
}

fn strip_maxfail_flags(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let tok = &args[i];
        if tok == "--" {
            out.extend(args[i..].iter().cloned());
            break;
        }
        if matches!(
            tok.as_str(),
            "-c" | "--config-file"
                | "-k"
                | "--keyword"
                | "-m"
                | "-o"
                | "--override-ini"
                | "-r"
                | "-W"
                | "--pythonwarnings"
                | "-p"
        ) {
            out.push(tok.clone());
            if i + 1 < args.len() {
                out.push(args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if tok == "--maxfail" {
            i += if i + 1 < args.len() { 2 } else { 1 };
            continue;
        }
        if tok.starts_with("--maxfail=") {
            i += 1;
            continue;
        }
        out.push(tok.clone());
        i += 1;
    }
    out
}

fn is_empty_exit(code: i32, empty_exit_code: u8) -> bool {
    code == 5 || (empty_exit_code != 0 && code == i32::from(empty_exit_code))
}

fn lane_is_genuinely_empty(lane: &RunReport, empty_exit_code: u8) -> bool {
    is_empty_exit(lane.exit_code, empty_exit_code)
        && lane.total_collected == 0
        && lane.tests_cached == 0
        && lane.results.is_empty()
        && lane.collection_errors.is_empty()
}

fn lane_nonempty_nonzero_exit(lane: &RunReport, empty_exit_code: u8) -> Option<i32> {
    (lane.exit_code != 0 && !lane_is_genuinely_empty(lane, empty_exit_code))
        .then_some(lane.exit_code)
}

/// Merge normalized `RunReport`s produced by the PyRN worker lane and the native `pytest` lane.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn merge_hybrid_reports(
    mut pyrn: RunReport,
    mut pytest: RunReport,
    pyrn_files: usize,
    pytest_files: usize,
    empty_exit_code: u8,
    discovery_ms: u64,
    trace_load_ms: u64,
    wall_ms: u64,
) -> RunReport {
    let pyrn_nonzero = lane_nonempty_nonzero_exit(&pyrn, empty_exit_code);
    let pytest_nonzero = lane_nonempty_nonzero_exit(&pytest, empty_exit_code);

    let mut warnings = WarningSummary::take(&mut pyrn);
    warnings.merge(WarningSummary::take(&mut pytest));

    let mut collection_errors = pyrn.collection_errors;
    collection_errors.extend(pytest.collection_errors);

    let mut collection_skips = pyrn.collection_skips;
    collection_skips.extend(pytest.collection_skips);

    let mut worker_stats = pyrn.worker_stats;
    worker_stats.extend(pytest.worker_stats);

    let mut results = pyrn.results;
    results.extend(pytest.results);

    let mut collected_nodeids = pyrn.collected_nodeids;
    collected_nodeids.extend(pytest.collected_nodeids);

    let mut empty_collected_files = pyrn.empty_collected_files;
    empty_collected_files.extend(pytest.empty_collected_files);

    let mut zero_test_files = pyrn.zero_test_files;
    for f in pytest.zero_test_files {
        if !zero_test_files.contains(&f) {
            zero_test_files.push(f);
        }
    }

    let total_collected = pyrn.total_collected.saturating_add(pytest.total_collected);
    let tests_selected = pyrn.tests_selected.saturating_add(pytest.tests_selected);
    let tests_cached = pyrn.tests_cached.saturating_add(pytest.tests_cached);
    let tests_tainted = pyrn.tests_tainted.saturating_add(pytest.tests_tainted);
    let deselected = pyrn.deselected.saturating_add(pytest.deselected);
    let passed = pyrn.passed.saturating_add(pytest.passed);
    let failed = pyrn.failed.saturating_add(pytest.failed);
    let skipped = pyrn.skipped.saturating_add(pytest.skipped);
    let xfailed = pyrn.xfailed.saturating_add(pytest.xfailed);
    let xpassed = pyrn.xpassed.saturating_add(pytest.xpassed);
    let errors = pyrn.errors.saturating_add(pytest.errors);
    let timed_out = pyrn.timed_out.saturating_add(pytest.timed_out);
    let crashed = pyrn.crashed.saturating_add(pytest.crashed);
    let flaky = pyrn.flaky.saturating_add(pytest.flaky);
    let fast_path_tests = pyrn.fast_path_tests.saturating_add(pytest.fast_path_tests);
    let full_pytest_tests = pyrn
        .full_pytest_tests
        .saturating_add(pytest.full_pytest_tests);

    let has_usage_error = pyrn.exit_code == 4 || pytest.exit_code == 4;
    let has_config_or_collect_error = !collection_errors.is_empty()
        || matches!(pyrn.exit_code, 2 | 3)
        || matches!(pytest.exit_code, 2 | 3);

    let (verdict, exit_code) = if has_usage_error {
        (ExecVerdict::ConfigError, 4)
    } else if has_config_or_collect_error {
        (ExecVerdict::ConfigError, 2)
    } else if failed > 0 || errors > 0 || timed_out > 0 || crashed > 0 {
        let v = compute_verdict(failed, errors, timed_out, crashed, flaky, false);
        (v, 1)
    } else if let Some(nonzero) = pyrn_nonzero.or(pytest_nonzero) {
        (ExecVerdict::Failed, nonzero)
    } else if total_collected == 0 && tests_cached == 0 {
        if empty_exit_code == 0 {
            (ExecVerdict::Pass, 0)
        } else {
            (ExecVerdict::Failed, i32::from(empty_exit_code))
        }
    } else {
        let v = compute_verdict(0, 0, 0, 0, flaky, false);
        (v, v.exit_code())
    };

    let schedule_diagnostics = match (pyrn.schedule_diagnostics, pytest.schedule_diagnostics) {
        (Some(mut a), Some(b)) => {
            a.files_scheduled = a.files_scheduled.saturating_add(b.files_scheduled);
            a.scheduled_units = a.scheduled_units.saturating_add(b.scheduled_units);
            Some(a)
        }
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let mut report = empty_report(
        "hybrid",
        pyrn.role,
        pyrn.tier,
        pyrn.workers_requested.max(1),
        &pyrn.worker_limit_reason,
        wall_ms,
        discovery_ms,
    );
    report.pool_ready_ms = pyrn.pool_ready_ms;
    report.trace_load_ms = trace_load_ms;
    report.collect_total_ms = pyrn.collect_total_ms + pytest.collect_total_ms;
    report.db_setup_total_ms = pyrn.db_setup_total_ms + pytest.db_setup_total_ms;
    report.db_template_hits = pyrn
        .db_template_hits
        .saturating_add(pytest.db_template_hits);
    report.total_collected = total_collected;
    report.tests_selected = tests_selected;
    report.tests_cached = tests_cached;
    report.tests_tainted = tests_tainted;
    report.deselected = deselected;
    report.passed = passed;
    report.failed = failed;
    report.skipped = skipped;
    report.xfailed = xfailed;
    report.xpassed = xpassed;
    report.errors = errors;
    report.timed_out = timed_out;
    report.crashed = crashed;
    report.flaky = flaky;
    report.fast_path_tests = fast_path_tests;
    report.full_pytest_tests = full_pytest_tests;
    report.worker_restarts = pyrn.worker_restarts.saturating_add(pytest.worker_restarts);
    report.collection_errors = collection_errors;
    report.collection_skips = collection_skips;
    report.warnings = warnings.records;
    report.warnings_dropped = warnings.dropped;
    report.warnings_suppressed = warnings.suppressed;
    report.verdict = verdict;
    report.exit_code = exit_code;
    report.worker_stats = worker_stats;
    report.results = results;
    report.collected_nodeids = collected_nodeids;
    report.empty_collected_files = empty_collected_files;
    report.zero_test_files = zero_test_files;
    report.dynamic_plugin_registered =
        pyrn.dynamic_plugin_registered || pytest.dynamic_plugin_registered;
    report.unverified_audit_callback =
        pyrn.unverified_audit_callback || pytest.unverified_audit_callback;
    report.schedule_diagnostics = schedule_diagnostics;
    report.hybrid_lane = Some(HybridLaneSummary::active(pyrn_files, pytest_files));
    report
}

fn finalize_single_lane_hybrid_report(
    mut report: RunReport,
    pyrn_files: usize,
    pytest_files: usize,
    empty_exit_code: u8,
    discovery_ms: u64,
    trace_load_ms: u64,
    wall_ms: u64,
) -> RunReport {
    report.mode = "hybrid".to_owned();
    report.discovery_ms = discovery_ms;
    report.trace_load_ms = trace_load_ms;
    report.wall_ms = wall_ms;
    report.hybrid_lane = Some(HybridLaneSummary::active(pyrn_files, pytest_files));
    apply_empty_exit_code(&mut report, None, false, empty_exit_code);
    report
}

/// Result of evaluating and optionally executing the hybrid quarantine lane.
pub(crate) enum HybridDispatchOutcome {
    /// Continue on the normal execution path, optionally attaching a fail-closed skip diagnostic.
    ContinueNormal {
        skipped_reason: Option<String>,
        force_pyrn: bool,
    },
    /// Hybrid execution (Case (b) all-quarantined or Case (d) split run) completed.
    Completed(Box<UnifiedRunOutcome>),
}

/// Inputs for [`try_execute_hybrid`], boxed at the call site to keep `execute_unified_run`'s
/// async state machine compact on small Windows thread stacks.
pub(crate) struct HybridDispatchContext<'a> {
    pub(crate) project_root: &'a Path,
    pub(crate) run_cfg: &'a RunConfig,
    pub(crate) cand_pyrn_cfg: &'a PyrnConfig,
    pub(crate) requested_backend: BackendMode,
    pub(crate) daemon: bool,
    pub(crate) cache: bool,
    pub(crate) tia: bool,
    pub(crate) trace_out_enabled: bool,
    pub(crate) wants_stepwise: bool,
    pub(crate) has_configured_addopts_targets: bool,
    pub(crate) effective_pytest_files: &'a [String],
    pub(crate) combined_overrides: &'a BTreeMap<String, String>,
    pub(crate) invocation_dir: Option<&'a str>,
    pub(crate) original_targets: &'a [String],
    pub(crate) layout: &'a CacheLayout,
    pub(crate) resource_budget: &'a ResourceBudget,
    pub(crate) empty_exit_code: u8,
    pub(crate) trace_in_load_ms: u64,
    pub(crate) t_total: Instant,
}

/// Evaluate hybrid quarantine rules and execute Case (b) or Case (d) when eligible, or return
/// `ContinueNormal` for Case (a) (0 matched) and Case (c) (fail-closed refusal with diagnostic).
pub(crate) async fn try_execute_hybrid(
    ctx: HybridDispatchContext<'_>,
) -> Result<HybridDispatchOutcome> {
    let has_caller_explicit_nodeids = ctx.run_cfg.explicit_nodeids_by_file.is_some();
    if let Some(reason) = check_hybrid_mode_eligibility(
        ctx.requested_backend,
        ctx.daemon,
        ctx.cache,
        ctx.tia,
        ctx.run_cfg.trace || ctx.trace_out_enabled,
        ctx.run_cfg.reruns,
        ctx.wants_stepwise,
        has_interactive_or_inspection_flag(&ctx.run_cfg.extra_pytest_args),
        has_caller_explicit_nodeids,
    ) {
        eprintln!("pyrn warning: hybrid pytest_files lane skipped: {reason}");
        return Ok(HybridDispatchOutcome::ContinueNormal {
            skipped_reason: Some(reason),
            force_pyrn: ctx.wants_stepwise || has_caller_explicit_nodeids,
        });
    }

    let t_hybrid_disc = Instant::now();
    let mut disc_pyrn_cfg = ctx.cand_pyrn_cfg.clone();
    let norm_ignores = normalize_ignore_entries(ctx.project_root, &ctx.run_cfg.ignore);
    disc_pyrn_cfg.extend_ignores(&norm_ignores, &ctx.run_cfg.ignore_globs);
    let merged_env = build_merged_normalized_env(ctx.combined_overrides);
    let effective_python_exe =
        resolve_python_exe_for_project(&ctx.run_cfg.python_exe, ctx.project_root, &merged_env)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| ctx.run_cfg.python_exe.clone());
    let mut disc_cfg = ctx.run_cfg.clone();
    disc_cfg.env_overrides = ctx.combined_overrides.clone();
    let (discovered_files, disc_resolved_targets, grouping) = discover_run_files(
        &disc_cfg,
        &disc_pyrn_cfg,
        None,
        &merged_env,
        &effective_python_exe,
    )?;
    let (selected_files, _) = disc_resolved_targets.filter_discovered_files(
        discovered_files,
        ctx.run_cfg.explicit_nodeids_by_file.as_ref(),
    );
    let selected_rel_paths: Vec<String> =
        selected_files.iter().map(|f| f.rel_path.clone()).collect();
    let partition = partition_test_files(&selected_rel_paths, ctx.effective_pytest_files);
    let hybrid_disc_ms = t_hybrid_disc.elapsed().as_millis() as u64;

    if partition.pytest_files.is_empty() {
        // Case (a): zero discovered files matched `pytest_files` -> normal path untouched.
        return Ok(HybridDispatchOutcome::ContinueNormal {
            skipped_reason: None,
            force_pyrn: false,
        });
    }

    if partition.pyrn_files.is_empty() {
        // Case (b): 100% of discovered files matched `pytest_files` -> delegate directly to native
        // `pytest` without spawning an empty PyRN worker pool.
        let quarantined_count = partition.pytest_files.len();
        let emit_ndjson = ctx.run_cfg.ndjson;
        emit_backend_selected(
            BackendMode::Pytest,
            NativePytestReason::HybridAllQuarantined {
                quarantined_files: quarantined_count,
            }
            .limit_reason(),
            Some(HybridLaneSummary::active(0, quarantined_count)),
        );
        let case_b_targets = if ctx.original_targets.is_empty()
            && ctx.invocation_dir.is_some()
            && !ctx.has_configured_addopts_targets
        {
            &ctx.run_cfg.targets[..]
        } else {
            ctx.original_targets
        };
        let mut exec_cfg = ctx.run_cfg.clone();
        exec_cfg.env_overrides = ctx.combined_overrides.clone();
        if has_active_stream_observer() {
            exec_cfg.ndjson = false;
        }
        let (mut report, streamed_live) = Box::pin(execute_native_pytest_run_defer_finish(
            &exec_cfg,
            ctx.cand_pyrn_cfg,
            case_b_targets,
            ctx.layout,
            ctx.resource_budget,
            NativePytestReason::HybridAllQuarantined {
                quarantined_files: quarantined_count,
            },
            ctx.empty_exit_code,
            hybrid_disc_ms,
        ))
        .await?;
        report.trace_load_ms = ctx.trace_in_load_ms;
        let executed_quarantined = if report.worker_limit_reason == "last_failed_none" {
            0
        } else {
            quarantined_count
        };
        report.hybrid_lane = Some(HybridLaneSummary::active(0, executed_quarantined));
        report.bottlenecks = analyze_run_bottlenecks(
            &report,
            &RunBottleneckContext {
                impact: None,
                cache_enabled: false,
                collect_only: ctx.run_cfg.collect_only,
                available_workers: Some(ctx.resource_budget.selected_workers),
                static_tests_total: None,
                post_trace_tainted: None,
                cache_seeded: 0,
                top_taint_reasons: &[],
                extra_pytest_args: &ctx.run_cfg.extra_pytest_args,
            },
        );
        if emit_ndjson {
            finish_ndjson_stream(&report, ctx.project_root, streamed_live);
        }
        let mut final_budget = ctx.resource_budget.clone();
        if let Some(schedule) = &report.schedule_diagnostics {
            final_budget.scheduled_units = Some(schedule.scheduled_units);
            final_budget.selected_workers = report.workers_requested;
            final_budget
                .limiting_factor
                .clone_from(&report.worker_limit_reason);
        }
        return Ok(HybridDispatchOutcome::Completed(Box::new(
            UnifiedRunOutcome {
                report,
                impact: None,
                env_fingerprint: ctx.layout.env_fingerprint.clone(),
                cache_seeded: 0,
                resource_budget: final_budget,
                cas_reads_bypassed: false,
                tia_zero_impact: false,
                backend: BackendMode::Pytest,
            },
        )));
    }

    if let Some(reason) = check_hybrid_split_safety(
        grouping.collection,
        &disc_resolved_targets,
        ctx.run_cfg.explicit_nodeids_by_file.as_ref(),
        ctx.has_configured_addopts_targets,
    ) {
        // Case (c): fail closed safely without splitting across two runners.
        eprintln!("pyrn warning: hybrid pytest_files lane skipped: {reason}");
        return Ok(HybridDispatchOutcome::ContinueNormal {
            skipped_reason: Some(reason),
            force_pyrn: true,
        });
    }

    // Case (d): CollectionScope::Independent with both lanes non-empty -> split run.
    let outcome = Box::pin(execute_hybrid_run(HybridRunContext {
        project_root: ctx.project_root,
        run_cfg: ctx.run_cfg,
        cand_pyrn_cfg: ctx.cand_pyrn_cfg,
        combined_overrides: ctx.combined_overrides,
        original_targets: ctx.original_targets,
        resolved_targets: &disc_resolved_targets,
        discovered_files: &selected_files,
        partition,
        layout: ctx.layout,
        resource_budget: ctx.resource_budget,
        empty_exit_code: ctx.empty_exit_code,
        discovery_ms: hybrid_disc_ms,
        trace_in_load_ms: ctx.trace_in_load_ms,
        t_total: ctx.t_total,
    }))
    .await?;
    Ok(HybridDispatchOutcome::Completed(Box::new(outcome)))
}

/// Parameters for executing a split hybrid run across PyRN workers and native `pytest`.
pub(crate) struct HybridRunContext<'a> {
    pub(crate) project_root: &'a Path,
    pub(crate) run_cfg: &'a RunConfig,
    pub(crate) cand_pyrn_cfg: &'a PyrnConfig,
    pub(crate) combined_overrides: &'a BTreeMap<String, String>,
    pub(crate) original_targets: &'a [String],
    pub(crate) resolved_targets: &'a ResolvedTargets,
    pub(crate) discovered_files: &'a [DiscoveredFile],
    pub(crate) partition: HybridPartition,
    pub(crate) layout: &'a CacheLayout,
    pub(crate) resource_budget: &'a ResourceBudget,
    pub(crate) empty_exit_code: u8,
    pub(crate) discovery_ms: u64,
    pub(crate) trace_in_load_ms: u64,
    pub(crate) t_total: Instant,
}

/// Execute both lanes (`pyrn_files` via PyRN workers, `pytest_files` via native `pytest`),
/// merge normalized reports, combine `.coverage` shards, and update `LastFailedStore` atomically.
pub(crate) async fn execute_hybrid_run(ctx: HybridRunContext<'_>) -> Result<UnifiedRunOutcome> {
    let HybridRunContext {
        project_root,
        run_cfg,
        cand_pyrn_cfg,
        combined_overrides,
        original_targets,
        resolved_targets,
        discovered_files,
        partition,
        layout,
        resource_budget,
        empty_exit_code,
        discovery_ms,
        trace_in_load_ms,
        t_total,
    } = ctx;

    let emit_ndjson = run_cfg.ndjson;
    validate_cov_filters(&run_cfg.cov_source, &run_cfg.cov_include)?;
    let parsed_cov_reports = validate_cov_report_specs(&run_cfg.cov_report)?;
    let validated_fail_under = validate_cov_fail_under(run_cfg.cov_fail_under)?;
    let resolved_cov_config = resolve_cov_config(project_root, run_cfg.cov_config.as_deref())?;
    let effective_cov = run_cfg.coverage_enabled() && !run_cfg.collect_only;
    let invocation_dir = env_get(combined_overrides, INVOCATION_DIR_KEY);
    let exec_cwd = match invocation_dir {
        Some(rel) if !rel.is_empty() => project_root.join(rel),
        _ => project_root.to_path_buf(),
    };

    // Snapshot LastFailedStore once before either lane mutates disk state.
    let mut combined_lf = LastFailedStore::load_existing(&layout.last_failed_path, project_root);

    let (pyrn_exec_files, pytest_exec_files, apply_lf_filter) = if run_cfg.last_failed {
        if combined_lf.is_empty() {
            if run_cfg.last_failed_no_failures == LastFailedNoFailures::None {
                emit_backend_selected(
                    BackendMode::Pyrn,
                    "hybrid",
                    Some(HybridLaneSummary::active(0, 0)),
                );
                let mut report = empty_report(
                    "hybrid",
                    run_cfg.role,
                    run_cfg.tier,
                    resource_budget.selected_workers,
                    "last_failed_none",
                    t_total.elapsed().as_millis() as u64,
                    discovery_ms,
                );
                report.trace_load_ms = trace_in_load_ms;
                report.hybrid_lane = Some(HybridLaneSummary::active(0, 0));
                if emit_ndjson {
                    finish_ndjson_stream(&report, project_root, false);
                }
                return Ok(UnifiedRunOutcome {
                    report,
                    impact: None,
                    env_fingerprint: layout.env_fingerprint.clone(),
                    cache_seeded: 0,
                    resource_budget: resource_budget.clone(),
                    cas_reads_bypassed: false,
                    tia_zero_impact: false,
                    backend: BackendMode::Pyrn,
                });
            }
            (partition.pyrn_files, partition.pytest_files, false)
        } else {
            let pyrn_lf: Vec<String> = partition
                .pyrn_files
                .iter()
                .filter(|f| combined_lf.failed_by_file.contains_key(f.as_str()))
                .cloned()
                .collect();
            let pytest_lf: Vec<String> = partition
                .pytest_files
                .iter()
                .filter(|f| combined_lf.failed_by_file.contains_key(f.as_str()))
                .cloned()
                .collect();
            if pyrn_lf.is_empty() && pytest_lf.is_empty() {
                if run_cfg.last_failed_no_failures == LastFailedNoFailures::None {
                    emit_backend_selected(
                        BackendMode::Pyrn,
                        "hybrid",
                        Some(HybridLaneSummary::active(0, 0)),
                    );
                    let mut report = empty_report(
                        "hybrid",
                        run_cfg.role,
                        run_cfg.tier,
                        resource_budget.selected_workers,
                        "last_failed_none",
                        t_total.elapsed().as_millis() as u64,
                        discovery_ms,
                    );
                    report.trace_load_ms = trace_in_load_ms;
                    report.hybrid_lane = Some(HybridLaneSummary::active(0, 0));
                    if emit_ndjson {
                        finish_ndjson_stream(&report, project_root, false);
                    }
                    return Ok(UnifiedRunOutcome {
                        report,
                        impact: None,
                        env_fingerprint: layout.env_fingerprint.clone(),
                        cache_seeded: 0,
                        resource_budget: resource_budget.clone(),
                        cas_reads_bypassed: false,
                        tia_zero_impact: false,
                        backend: BackendMode::Pyrn,
                    });
                }
                (partition.pyrn_files, partition.pytest_files, false)
            } else {
                (pyrn_lf, pytest_lf, true)
            }
        }
    } else {
        (partition.pyrn_files, partition.pytest_files, false)
    };

    emit_backend_selected(
        BackendMode::Pyrn,
        "hybrid",
        Some(HybridLaneSummary::active(
            pyrn_exec_files.len(),
            pytest_exec_files.len(),
        )),
    );

    let hybrid_temp = tempfile::Builder::new()
        .prefix("pyrn-hybrid-")
        .tempdir()
        .context("create temporary directory for hybrid lane execution")?;

    // Isolate coverage shards per lane and combine once after both lanes finish.
    let (hybrid_cov_dir, final_cov_target) = if effective_cov {
        let shard_dir = hybrid_temp.path().join("cov-shards");
        fs::create_dir_all(&shard_dir).context("create hybrid coverage shard dir")?;
        let target_cov = run_cfg
            .cov_out
            .clone()
            .unwrap_or_else(|| layout.default_cov_out_path.clone());
        let resolved_target = if target_cov.is_absolute() {
            target_cov
        } else {
            exec_cwd.join(target_cov)
        };
        (Some(shard_dir), Some(resolved_target))
    } else {
        (None, None)
    };

    // Give the pytest lane a private copy of the pre-run LastFailedStore so Lane 1 cannot alter
    // what Lane 2 reads or overwrite disk state prematurely.
    let mut pytest_layout = layout.clone();
    pytest_layout.last_failed_path = hybrid_temp.path().join("pytest_last_failed.json");
    if !combined_lf.is_empty() {
        combined_lf.save(&pytest_layout.last_failed_path);
    }

    let speculative_custom: BTreeSet<String> = discovered_files
        .iter()
        .filter(|f| f.speculative_custom_file)
        .map(|f| f.rel_path.clone())
        .collect();
    let explicit_init = explicit_init_paths_from_resolved(resolved_targets);

    let mut pyrn_report_opt: Option<RunReport> = None;
    let mut pytest_report_opt: Option<RunReport> = None;
    let mut skipped_second_lane = false;
    let mut executed_pytest_files = pytest_exec_files.len();

    if !pyrn_exec_files.is_empty() {
        let mut pyrn_lane_cfg = run_cfg.clone();
        pyrn_lane_cfg.env_overrides = combined_overrides.clone();
        pyrn_lane_cfg.targets = pyrn_exec_files.clone();
        pyrn_lane_cfg.ndjson = false;
        pyrn_lane_cfg.last_failed = apply_lf_filter;
        pyrn_lane_cfg.explicit_init_paths = Some(explicit_init.clone());
        if !speculative_custom.is_empty() {
            pyrn_lane_cfg.speculative_custom_files = Some(speculative_custom);
        }
        if let Some(ref shard_dir) = hybrid_cov_dir {
            pyrn_lane_cfg.cov_out = Some(shard_dir.join(".coverage.pyrn"));
            pyrn_lane_cfg.cov_append = false;
            pyrn_lane_cfg.cov_report = Vec::new();
            pyrn_lane_cfg.cov_fail_under = None;
        }
        let rep = Box::pin(execute_cold_run_for_hybrid_lane(
            &pyrn_lane_cfg,
            effective_cov,
        ))
        .await?;
        pyrn_report_opt = Some(rep);
    }

    let effective_option_tokens = crate::collect_effective_pytest_option_tokens(run_cfg);
    let mut remaining_maxfail = run_cfg
        .maxfail
        .filter(|&n| n > 0)
        .or_else(|| crate::extra_args_maxfail_limit(&effective_option_tokens));
    let mut maxfail_decremented = false;
    if let Some(ref pyrn_rep) = pyrn_report_opt {
        if pyrn_rep.exit_code == 4 {
            skipped_second_lane = true;
            executed_pytest_files = 0;
        } else if let Some(limit) = remaining_maxfail {
            let pyrn_faults = pyrn_rep
                .failed
                .saturating_add(pyrn_rep.errors)
                .saturating_add(pyrn_rep.timed_out)
                .saturating_add(pyrn_rep.crashed)
                .saturating_add(pyrn_rep.collection_errors.len());
            if pyrn_faults >= limit {
                skipped_second_lane = true;
                executed_pytest_files = 0;
            } else {
                remaining_maxfail = Some(limit - pyrn_faults);
                maxfail_decremented = pyrn_faults > 0;
            }
        }
    }

    if !pytest_exec_files.is_empty() && !skipped_second_lane {
        let mut pytest_lane_cfg = run_cfg.clone();
        pytest_lane_cfg.env_overrides = combined_overrides.clone();
        pytest_lane_cfg.targets = pytest_exec_files.clone();
        pytest_lane_cfg.ndjson = false;
        pytest_lane_cfg.last_failed = apply_lf_filter;
        pytest_lane_cfg.explicit_init_paths = Some(explicit_init);
        pytest_lane_cfg.maxfail = remaining_maxfail;
        if maxfail_decremented {
            pytest_lane_cfg.extra_pytest_args =
                strip_maxfail_flags(&pytest_lane_cfg.extra_pytest_args);
        }
        if let Some(ref shard_dir) = hybrid_cov_dir {
            pytest_lane_cfg.cov_out = Some(shard_dir.join(".coverage.pytest"));
            pytest_lane_cfg.cov_append = false;
            pytest_lane_cfg.cov_report = Vec::new();
            pytest_lane_cfg.cov_fail_under = None;
        }
        let rep = Box::pin(execute_native_pytest_run_for_hybrid_lane(
            &pytest_lane_cfg,
            cand_pyrn_cfg,
            &pytest_exec_files,
            &pytest_layout,
            resource_budget,
            NativePytestReason::HybridLane {
                quarantined_files: pytest_exec_files.len(),
            },
            empty_exit_code,
            0,
            effective_cov,
        ))
        .await?;
        pytest_report_opt = Some(rep);
    }

    let wall_ms = t_total.elapsed().as_millis() as u64;
    let mut report = match (pyrn_report_opt, pytest_report_opt) {
        (Some(pyrn_rep), Some(pytest_rep)) => merge_hybrid_reports(
            pyrn_rep,
            pytest_rep,
            pyrn_exec_files.len(),
            executed_pytest_files,
            empty_exit_code,
            discovery_ms,
            trace_in_load_ms,
            wall_ms,
        ),
        (Some(pyrn_rep), None) => finalize_single_lane_hybrid_report(
            pyrn_rep,
            pyrn_exec_files.len(),
            0,
            empty_exit_code,
            discovery_ms,
            trace_in_load_ms,
            wall_ms,
        ),
        (None, Some(pytest_rep)) => finalize_single_lane_hybrid_report(
            pytest_rep,
            0,
            executed_pytest_files,
            empty_exit_code,
            discovery_ms,
            trace_in_load_ms,
            wall_ms,
        ),
        (None, None) => {
            let mut empty = empty_report(
                "hybrid",
                run_cfg.role,
                run_cfg.tier,
                resource_budget.selected_workers,
                &resource_budget.limiting_factor,
                wall_ms,
                discovery_ms,
            );
            empty.trace_load_ms = trace_in_load_ms;
            empty.hybrid_lane = Some(HybridLaneSummary::active(0, 0));
            apply_empty_exit_code(&mut empty, None, false, empty_exit_code);
            empty
        }
    };

    normalize_report_exit_code_and_errors(&mut report, resolved_targets, run_cfg, false);

    // Combine `.coverage.pyrn` and `.coverage.pytest` into the final target and run reports +
    // `--cov-fail-under` exactly once over the combined dataset.
    if effective_cov
        && let (Some(shard_dir), Some(resolved_target)) =
            (hybrid_cov_dir.as_ref(), final_cov_target.as_ref())
    {
        let effective_python_exe =
            resolve_effective_python(project_root, &run_cfg.python_exe, combined_overrides);
        let (merged_opt, cov_outcome) = merge_and_report_coverage_shards_with_env(
            &effective_python_exe,
            project_root,
            shard_dir,
            resolved_target,
            resolved_cov_config.as_deref(),
            run_cfg.cov_append,
            &run_cfg.cov_source,
            &run_cfg.cov_include,
            &run_cfg.cov_omit,
            &parsed_cov_reports,
            validated_fail_under,
            false,
            combined_overrides,
        )
        .await?;
        if let Some(merged_path) = merged_opt {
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
        } else if let Some(pct) = validated_fail_under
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

    // Atomically update LastFailedStore across BOTH lanes from the pre-run snapshot so neither
    // lane wipes the other's recorded failures.
    if !run_cfg.collect_only {
        let addopts = compute_sanitized_addopts(
            project_root,
            run_cfg.config_file.as_deref(),
            &run_cfg.extra_pytest_args,
            combined_overrides,
            false,
        );
        let ran_partial = skipped_second_lane
            || !original_targets.is_empty()
            || invocation_dir.is_some()
            || run_cfg.markers.is_some()
            || run_cfg.keyword.is_some()
            || run_cfg.last_failed
            || run_cfg.maxfail.is_some_and(|n| n > 0)
            || !run_cfg.ignore.is_empty()
            || !run_cfg.ignore_globs.is_empty()
            || run_cfg.explicit_nodeids_by_file.is_some()
            || report.deselected > 0
            || tokens_have_partial_selection_flag(&addopts.config_tokens)
            || tokens_have_partial_selection_flag(&addopts.env_tokens)
            || tokens_have_partial_selection_flag(&run_cfg.extra_pytest_args);
        let real_results: Vec<TestRecord> = report
            .results
            .iter()
            .filter(|r| !is_synthetic_teardown_nodeid(&r.nodeid))
            .cloned()
            .collect();
        combined_lf.update_from_results_and_collection_errors(
            &real_results,
            &report.collection_errors,
            ran_partial,
        );
        if ran_partial && !report.zero_test_files.is_empty() {
            combined_lf.clear_clean_empty_files(&report.zero_test_files, &report.collection_errors);
        }
        combined_lf.save(&layout.last_failed_path);
    }

    report.wall_ms = t_total.elapsed().as_millis() as u64;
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
        finish_ndjson_stream(&report, project_root, false);
    }

    let mut final_budget = resource_budget.clone();
    if let Some(schedule) = &report.schedule_diagnostics {
        final_budget.scheduled_units = Some(schedule.scheduled_units);
        final_budget.selected_workers = report.workers_requested;
        final_budget
            .limiting_factor
            .clone_from(&report.worker_limit_reason);
    }

    Ok(UnifiedRunOutcome {
        report,
        impact: None,
        env_fingerprint: layout.env_fingerprint.clone(),
        cache_seeded: 0,
        resource_budget: final_budget,
        cas_reads_bypassed: false,
        tia_zero_impact: false,
        backend: BackendMode::Pyrn,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ConfidenceTier, ResourceLane, SlotRole, TestOutcome};

    fn make_report(mode: &str) -> RunReport {
        empty_report(
            mode,
            SlotRole::Agent,
            ConfidenceTier::StrictImpacted,
            2,
            "auto_physical_cores",
            10,
            2,
        )
    }

    #[test]
    fn matches_exact_paths_directories_and_globs_portably() {
        // Exact file path (POSIX, leading ./, Windows backslashes).
        assert!(matches_pytest_file_pattern(
            "tests/test_legacy.py",
            "tests/test_legacy.py"
        ));
        assert!(matches_pytest_file_pattern(
            "tests/test_legacy.py",
            "./tests/test_legacy.py"
        ));
        assert!(matches_pytest_file_pattern(
            "tests\\test_legacy.py",
            "tests\\test_legacy.py"
        ));
        assert!(!matches_pytest_file_pattern(
            "tests/sub/test_legacy.py",
            "tests/test_legacy.py"
        ));

        // Directory prefix match.
        assert!(matches_pytest_file_pattern(
            "tests/legacy/test_a.py",
            "tests/legacy"
        ));
        assert!(matches_pytest_file_pattern(
            "tests/legacy/sub/test_b.py",
            "tests/legacy/"
        ));
        assert!(!matches_pytest_file_pattern(
            "tests/legacy_extra/test_a.py",
            "tests/legacy"
        ));

        // Single-segment path glob vs recursive `**` glob.
        assert!(matches_pytest_file_pattern(
            "tests/legacy/test_a.py",
            "tests/legacy/*.py"
        ));
        assert!(!matches_pytest_file_pattern(
            "tests/legacy/deep/test_a.py",
            "tests/legacy/*.py"
        ));
        assert!(matches_pytest_file_pattern(
            "tests/legacy/test_a.py",
            "tests/legacy/**/*.py"
        ));
        assert!(matches_pytest_file_pattern(
            "tests/legacy/deep/test_a.py",
            "tests/legacy/**/*.py"
        ));
        assert!(matches_pytest_file_pattern(
            "test_root.py",
            "**/test_root.py"
        ));
        assert!(matches_pytest_file_pattern(
            "a/b/test_root.py",
            "**/test_root.py"
        ));

        // Basename globs & character classes.
        assert!(matches_pytest_file_pattern(
            "tests/unit/test_db_legacy.py",
            "*_legacy.py"
        ));
        assert!(matches_pytest_file_pattern(
            "tests/test_1.py",
            "tests/test_[12].py"
        ));
        assert!(!matches_pytest_file_pattern(
            "tests/test_3.py",
            "tests/test_[12].py"
        ));
        assert!(!matches_pytest_file_pattern("tests/test_a.py", ""));
        assert!(!matches_pytest_file_pattern("tests/test_a.py", "."));
    }

    #[test]
    fn partitions_discovered_files_and_deduplicates_deterministically() {
        let files = [
            "tests/test_fast.py",
            "./tests/test_fast.py",
            "tests/legacy/test_old.py",
            "tests\\test_slow_legacy.py",
            "tests/test_unit.py",
        ];
        let patterns = vec!["tests/legacy/*.py".to_owned(), "*_legacy.py".to_owned()];
        let part = partition_test_files(&files, &patterns);
        assert_eq!(
            part.pyrn_files,
            vec!["tests/test_fast.py", "tests/test_unit.py"]
        );
        assert_eq!(
            part.pytest_files,
            vec!["tests/legacy/test_old.py", "tests/test_slow_legacy.py"]
        );

        // Empty pattern list leaves all files in pyrn_files.
        let empty = partition_test_files(&files, &[]);
        assert_eq!(empty.pyrn_files.len(), 4);
        assert!(empty.pytest_files.is_empty());

        // 100% matched leaves pyrn_files empty.
        let all = partition_test_files(&files, &["**/*.py".to_owned()]);
        assert!(all.pyrn_files.is_empty());
        assert_eq!(all.pytest_files.len(), 4);
    }

    #[test]
    fn fail_closed_guards_reject_unsafe_modes_and_scopes() {
        assert!(
            check_hybrid_mode_eligibility(
                BackendMode::Auto,
                false,
                false,
                false,
                false,
                0,
                false,
                false,
                false,
            )
            .is_none()
        );
        assert!(
            check_hybrid_mode_eligibility(
                BackendMode::Pyrn,
                false,
                false,
                false,
                false,
                0,
                false,
                false,
                false,
            )
            .is_none()
        );
        assert!(
            check_hybrid_mode_eligibility(
                BackendMode::Pytest,
                false,
                false,
                false,
                false,
                0,
                false,
                false,
                false,
            )
            .is_some()
        );
        assert!(
            check_hybrid_mode_eligibility(
                BackendMode::Auto,
                true,
                false,
                false,
                false,
                0,
                false,
                false,
                false,
            )
            .is_some()
        );
        assert!(
            check_hybrid_mode_eligibility(
                BackendMode::Auto,
                false,
                true,
                false,
                false,
                0,
                false,
                false,
                false,
            )
            .is_some()
        );
        assert!(
            check_hybrid_mode_eligibility(
                BackendMode::Auto,
                false,
                false,
                true,
                false,
                0,
                false,
                false,
                false,
            )
            .is_some()
        );
        assert!(
            check_hybrid_mode_eligibility(
                BackendMode::Auto,
                false,
                false,
                false,
                true,
                0,
                false,
                false,
                false,
            )
            .is_some()
        );
        assert!(
            check_hybrid_mode_eligibility(
                BackendMode::Auto,
                false,
                false,
                false,
                false,
                1,
                false,
                false,
                false,
            )
            .is_some()
        );
        assert!(
            check_hybrid_mode_eligibility(
                BackendMode::Auto,
                false,
                false,
                false,
                false,
                0,
                true,
                false,
                false,
            )
            .is_some()
        );
        assert!(
            check_hybrid_mode_eligibility(
                BackendMode::Auto,
                false,
                false,
                false,
                false,
                0,
                false,
                true,
                false,
            )
            .is_some()
        );
        assert!(
            check_hybrid_mode_eligibility(
                BackendMode::Auto,
                false,
                false,
                false,
                false,
                0,
                false,
                false,
                true,
            )
            .unwrap()
            .contains("allowlist")
        );

        let clean_targets = ResolvedTargets::default();
        assert!(
            check_hybrid_split_safety(CollectionScope::Independent, &clean_targets, None, false)
                .is_none()
        );
        assert!(
            check_hybrid_split_safety(CollectionScope::PerWorker, &clean_targets, None, false)
                .unwrap()
                .contains("PerWorker")
        );
        assert!(
            check_hybrid_split_safety(CollectionScope::Serial, &clean_targets, None, false)
                .unwrap()
                .contains("Serial")
        );
        let mut with_nodeids = ResolvedTargets::default();
        with_nodeids
            .explicit_nodeids_by_file
            .insert("tests/test_a.py".into(), vec!["tests/test_a.py::t1".into()]);
        assert!(
            check_hybrid_split_safety(CollectionScope::Independent, &with_nodeids, None, false)
                .unwrap()
                .contains("nodeid")
        );
        assert!(
            check_hybrid_split_safety(CollectionScope::Independent, &clean_targets, None, true)
                .unwrap()
                .contains("addopts")
        );
    }

    #[test]
    fn merge_hybrid_reports_enforces_exact_counts_and_exit_code_matrix() {
        // 1. Pass in pyrn + empty (exit 5) in pytest -> exit 0 (NOT 5).
        let mut pyrn = make_report("cold");
        pyrn.total_collected = 2;
        pyrn.passed = 2;
        pyrn.exit_code = 0;
        let mut pytest = make_report("pytest");
        pytest.total_collected = 0;
        pytest.deselected = 1;
        pytest.exit_code = 5;
        let merged = merge_hybrid_reports(pyrn, pytest, 1, 1, 5, 3, 0, 42);
        assert_eq!(merged.mode, "hybrid");
        assert_eq!(merged.exit_code, 0);
        assert_eq!(merged.verdict, ExecVerdict::Pass);
        assert_eq!(merged.total_collected, 2);
        assert_eq!(merged.passed, 2);
        assert_eq!(merged.deselected, 1);
        assert_eq!(
            merged.hybrid_lane.as_ref().unwrap().format_summary(),
            "1 file via pyrn, 1 file via pytest lane"
        );

        // 2. Empty in BOTH lanes -> exit 5 (or 0 when empty_exit_code == 0).
        let mut empty_a = make_report("cold");
        empty_a.exit_code = 5;
        let mut empty_b = make_report("pytest");
        empty_b.exit_code = 5;
        let merged_empty =
            merge_hybrid_reports(empty_a.clone(), empty_b.clone(), 1, 1, 5, 1, 0, 10);
        assert_eq!(merged_empty.exit_code, 5);
        assert_eq!(merged_empty.verdict, ExecVerdict::Failed);
        let merged_allowed = merge_hybrid_reports(empty_a, empty_b, 1, 1, 0, 1, 0, 10);
        assert_eq!(merged_allowed.exit_code, 0);
        assert_eq!(merged_allowed.verdict, ExecVerdict::Pass);

        // 3. Timeout in pytest lane + pass in pyrn -> exit 1 + TimedOut.
        let mut pass_pyrn = make_report("cold");
        pass_pyrn.total_collected = 1;
        pass_pyrn.passed = 1;
        let mut to_pytest = make_report("pytest");
        to_pytest.total_collected = 1;
        to_pytest.timed_out = 1;
        to_pytest.exit_code = 1;
        to_pytest.results.push(TestRecord {
            nodeid: "tests/test_slow.py::test_hang".into(),
            outcome: TestOutcome::TimedOut,
            setup_ms: 0.0,
            call_ms: 1000.0,
            teardown_ms: 0.0,
            total_ms: 1000.0,
            worker_id: "pytest".into(),
            lane: ResourceLane::Hermetic,
            fast_path: false,
            attempts: 1,
            longrepr: Some("timed out".into()),
        });
        let merged_to = merge_hybrid_reports(pass_pyrn, to_pytest, 2, 1, 5, 1, 0, 1005);
        assert_eq!(merged_to.exit_code, 1);
        assert_eq!(merged_to.verdict, ExecVerdict::TimedOut);
        assert_eq!(merged_to.timed_out, 1);
        assert_eq!(merged_to.passed, 1);

        // 4. Collection error in pytest lane -> exit 2 + ConfigError.
        let mut pass_pyrn = make_report("cold");
        pass_pyrn.total_collected = 1;
        pass_pyrn.passed = 1;
        let mut cerr_pytest = make_report("pytest");
        cerr_pytest
            .collection_errors
            .push("tests/test_broken.py: SyntaxError".into());
        cerr_pytest.exit_code = 2;
        let merged_cerr = merge_hybrid_reports(pass_pyrn, cerr_pytest, 1, 1, 5, 1, 0, 20);
        assert_eq!(merged_cerr.exit_code, 2);
        assert_eq!(merged_cerr.verdict, ExecVerdict::ConfigError);

        // 5. Nonempty pytest lane exiting 5 (e.g. `pytest.exit(returncode=5)`) must NOT be masked.
        let mut pass_pyrn = make_report("cold");
        pass_pyrn.total_collected = 1;
        pass_pyrn.passed = 1;
        pass_pyrn.exit_code = 0;
        let mut spoofed_pytest = make_report("pytest");
        spoofed_pytest.total_collected = 1;
        spoofed_pytest.exit_code = 5;
        let merged_spoof =
            merge_hybrid_reports(pass_pyrn.clone(), spoofed_pytest.clone(), 1, 1, 5, 1, 0, 20);
        assert_eq!(merged_spoof.exit_code, 5);
        assert_eq!(merged_spoof.verdict, ExecVerdict::Failed);
        let merged_spoof_allow_empty =
            merge_hybrid_reports(pass_pyrn, spoofed_pytest, 1, 1, 0, 1, 0, 20);
        assert_eq!(merged_spoof_allow_empty.exit_code, 5);
        assert_eq!(merged_spoof_allow_empty.verdict, ExecVerdict::Failed);
    }

    #[test]
    fn strip_maxfail_flags_preserves_other_args_and_values() {
        let args: Vec<String> = vec![
            "-v",
            "--maxfail=3",
            "-k",
            "--maxfail",
            "--maxfail",
            "2",
            "--",
            "--maxfail=9",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(
            strip_maxfail_flags(&args),
            vec!["-v", "-k", "--maxfail", "--", "--maxfail=9"]
        );
    }

    #[test]
    fn collect_effective_pytest_files_resolves_parent_dirs_globs_and_escapes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("tests/unit")).unwrap();
        fs::create_dir_all(root.join("tests/legacy")).unwrap();
        fs::write(
            root.join("tests/legacy/test_old.py"),
            "def test_a(): pass\n",
        )
        .unwrap();

        let effective = collect_effective_pytest_files(
            root,
            &[
                "tests/unit/../legacy/test_old.py".to_owned(),
                "tests/unit/../legacy/*.py".to_owned(),
                "tests/unit/../legacy/**/*.py".to_owned(),
                "tests/unit/../missing/test_future.py".to_owned(),
                "tests/unit/../../../outside/test_escape.py".to_owned(),
                "tests/unit/../../../outside/*.py".to_owned(),
                "*_legacy.py".to_owned(),
                "**/test_slow.py".to_owned(),
            ],
            &[
                // Duplicate of first entry via canonical absolute path -> deduplicated.
                root.join("tests/unit/../legacy/test_old.py")
                    .to_string_lossy()
                    .into_owned(),
                // Directory parent pointing to repo root -> matches all files.
                "tests/..".to_owned(),
            ],
        );

        assert_eq!(
            effective,
            vec![
                "tests/legacy/test_old.py",
                "tests/legacy/*.py",
                "tests/legacy/**/*.py",
                "tests/missing/test_future.py",
                "*_legacy.py",
                "**/test_slow.py",
                "**",
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn collect_effective_pytest_files_preserves_symlink_semantics_for_parent_paths() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("tests/other/nested")).unwrap();
        fs::write(root.join("tests/test_x.py"), "def test_top(): pass\n").unwrap();
        fs::write(
            root.join("tests/other/test_x.py"),
            "def test_other(): pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/other/nested/test_y.py"),
            "def test_y(): pass\n",
        )
        .unwrap();
        symlink(root.join("tests/other/nested"), root.join("tests/link")).unwrap();

        let effective = collect_effective_pytest_files(
            root,
            &[
                // Following `tests/link/..` on disk reaches `tests/other`, NOT `tests`.
                "tests/link/../test_x.py".to_owned(),
                "tests/link/../*.py".to_owned(),
                // Direct symlink alias without misleading `..` stays preserved.
                "tests/link/test_y.py".to_owned(),
            ],
            &[],
        );

        assert_eq!(
            effective,
            vec![
                "tests/other/test_x.py",
                "tests/other/*.py",
                "tests/link/test_y.py",
            ]
        );
    }
}
