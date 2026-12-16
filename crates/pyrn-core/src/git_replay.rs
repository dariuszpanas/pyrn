//! Read-only Git history replay and working-tree symbol diffing (`feature = "process"`).
//!
//! Computes exact symbol-level AST diffs (`ChangedFileSpec` with `ChangedSymbols::{None, Some, All}`)
//! between `sha^` and `sha` (or between `--base <ref>` and current working tree) without ever
//! modifying the target repository.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::config::{PyrnConfig, is_non_test_config_edit};
use crate::graph::{
    ChangedFileSpec, DependencyGraph, is_django_marker_candidate_path,
    parsed_file_indicates_django, path_blob_indicates_django_marker,
};
use crate::parser::{ChangedSymbols, diff_python_symbols, parse_python_file};
use crate::receipt::ConfidenceTier;
use crate::tree::{
    DOMAIN_RAW_BLOB, InMemoryTree, TreeSource, blake3_domain_hex, normalize_rel_path,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitReplayRow {
    pub sha: String,
    pub subject: String,
    pub changed_files: Vec<String>,
    pub prod_changed_files: Vec<String>,
    pub test_changed_files: Vec<String>,
    pub comment_or_format_only: Vec<String>,
    pub symbol_pruned_edges: usize,
    pub effective_tier: ConfidenceTier,
    pub full_fallback_reasons: Vec<String>,
    pub total_test_files: usize,
    pub impacted_test_files: usize,
    pub total_test_nodes: usize,
    pub impacted_test_nodes: usize,
    pub reduction_pct: f64,
    pub estimated_speedup: f64,
    pub duration_weighted_speedup: Option<f64>,
    pub eval_ms: f64,
    /// Co-change soundness check: when ONLY non-test diffs are fed into TIA,
    /// how many existing co-changed test files were predicted as impacted?
    pub cochange_existing_tests: usize,
    pub cochange_predicted_tests: usize,
    pub cochange_missed_tests: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplaySummary {
    pub commits_analyzed: usize,
    pub tier: ConfidenceTier,
    pub symbol_level_tia: bool,
    pub has_dynamic_traces: bool,
    pub total_test_files: usize,
    pub total_test_nodes: usize,
    pub mean_impacted_files_pct: f64,
    pub median_impacted_nodes_pct: f64,
    pub mean_reduction_pct: f64,
    pub median_speedup: f64,
    pub median_duration_speedup: Option<f64>,
    pub mean_duration_reduction_pct: Option<f64>,
    pub total_suite_duration_ms: Option<f64>,
    pub full_fallback_commits: usize,
    pub zero_impact_commits: usize,
    pub total_cochange_existing_tests: usize,
    pub total_cochange_predicted_tests: usize,
    pub cochange_recall_pct: f64,
    pub rows: Vec<CommitReplayRow>,
}

/// Changed-file specs plus base-commit classification signals derived from the resolved git base.
#[derive(Debug, Clone)]
pub struct GitChangedSpecsWithBase {
    pub specs: Vec<ChangedFileSpec>,
    /// True when any modified or deleted file at the resolved git base indicates a Django
    /// project (`manage.py`, config `DJANGO_SETTINGS_MODULE`, or a `.py` file with Django
    /// imports/usage), ensuring candidate-side removals of the last Django marker or import
    /// cannot disable Django classification or deletion recovery.
    pub base_indicated_django: bool,
}

fn resolve_git_base_ref(repo_root: &Path, base_ref: &str) -> Result<String> {
    if base_ref == "HEAD" {
        let rev_out = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
            .output()
            .context("failed to run git rev-parse --verify HEAD^{commit}")?;
        if !rev_out.status.success() {
            anyhow::bail!(
                "git rev-parse HEAD failed: {}",
                String::from_utf8_lossy(&rev_out.stderr).trim()
            );
        }
        let sha = String::from_utf8_lossy(&rev_out.stdout).trim().to_owned();
        if sha.is_empty() {
            anyhow::bail!("git rev-parse HEAD returned empty output");
        }
        return Ok(sha);
    }
    let mb_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["merge-base", base_ref, "HEAD"])
        .output()
        .with_context(|| format!("failed to run git merge-base {base_ref} HEAD"))?;
    if !mb_out.status.success() {
        anyhow::bail!(
            "git merge-base {base_ref} HEAD failed: {}",
            String::from_utf8_lossy(&mb_out.stderr).trim()
        );
    }
    let sha = String::from_utf8_lossy(&mb_out.stdout).trim().to_owned();
    if sha.is_empty() {
        anyhow::bail!("git merge-base {base_ref} HEAD returned empty output");
    }
    Ok(sha)
}

fn blob_indicates_django(path: &str, bytes: &[u8], config: &PyrnConfig) -> bool {
    if path_blob_indicates_django_marker(path, bytes) {
        return true;
    }
    if path.ends_with(".py") && !config.is_ignored(path) {
        let parsed = parse_python_file(path, bytes, "", config);
        if parsed_file_indicates_django(&parsed) {
            return true;
        }
    }
    false
}

/// If `sub_rel` is a gitlink (mode `160000`) at `resolved_base`, returns its recorded commit SHA.
fn resolve_gitlink_commit_at_base(
    repo_root: &Path,
    resolved_base: &str,
    git_prefix: &str,
    sub_rel: &str,
) -> Option<String> {
    let tree_path = format!("{git_prefix}{sub_rel}");
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["ls-tree", resolved_base, "--", &tree_path])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        // Format: "<mode> <type> <object>\t<path>"
        let Some((meta, _)) = line.split_once('\t') else {
            continue;
        };
        let mut parts = meta.split_whitespace();
        let mode = parts.next()?;
        let obj_type = parts.next()?;
        let sha = parts.next()?;
        if mode == "160000" && obj_type == "commit" && !sha.is_empty() {
            return Some(sha.to_owned());
        }
    }
    None
}

/// Returns `true` if any path in `paths` was a submodule gitlink (`160000`) at `resolved_base`.
fn any_path_was_gitlink_at_base(
    repo_root: &Path,
    resolved_base: &str,
    git_prefix: &str,
    paths: &[String],
) -> bool {
    if paths.is_empty() {
        return false;
    }
    let tree_paths: Vec<String> = paths.iter().map(|p| format!("{git_prefix}{p}")).collect();
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .arg("ls-tree")
        .arg(resolved_base)
        .arg("--")
        .args(&tree_paths)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
    else {
        return true;
    };
    if !out.status.success() {
        return true;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .any(|line| line.starts_with("160000 commit "))
}

/// Root configuration files consulted by [`PyrnConfig`] and test discovery.
pub const AUTHORITATIVE_CONFIG_PATHS: &[&str] = &[
    "pytest.toml",
    ".pytest.toml",
    "pytest.ini",
    ".pytest.ini",
    "pyproject.toml",
    "tox.ini",
    "setup.cfg",
    "pyrn.toml",
    ".pyrn.toml",
];

/// Snapshot of root configuration blobs read from a resolved Git base revision.
#[derive(Debug, Clone)]
pub enum GitBaseConfigSnapshot {
    /// Non-empty base commit; holds whichever of [`AUTHORITATIVE_CONFIG_PATHS`] existed at base.
    Commit(InMemoryTree),
    /// Resolved base commit (or monorepo subdirectory) had an empty tree at base.
    EmptyTree,
    /// `base_ref` itself could not be resolved (e.g. non-git archive or missing shallow-clone ref).
    UnresolvableBase(String),
}

/// Read authoritative root configuration blobs at `base_ref` (via `git merge-base <base_ref> HEAD`
/// when `base_ref != "HEAD"`) in a single read-only `git cat-file --batch` call.
pub fn load_git_base_config_snapshot(
    repo_root: &Path,
    base_ref: &str,
) -> Result<GitBaseConfigSnapshot> {
    let resolved_base = match resolve_git_base_ref(repo_root, base_ref) {
        Ok(sha) => sha,
        Err(err) => return Ok(GitBaseConfigSnapshot::UnresolvableBase(err.to_string())),
    };
    let git_prefix = git_repo_prefix(repo_root);
    let tree_spec = if git_prefix.is_empty() {
        format!("{resolved_base}^{{tree}}")
    } else {
        let trimmed = git_prefix.trim_end_matches('/');
        format!("{resolved_base}:{trimmed}")
    };
    let tree_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--verify", &tree_spec])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .with_context(|| format!("failed to inspect base tree {tree_spec}"))?;
    if !tree_out.status.success() {
        return Ok(GitBaseConfigSnapshot::EmptyTree);
    }
    let tree_sha = String::from_utf8_lossy(&tree_out.stdout).trim().to_owned();
    if tree_sha == "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        || tree_sha == "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
    {
        return Ok(GitBaseConfigSnapshot::EmptyTree);
    }
    let ls_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["ls-tree", "--full-tree", "-z", &tree_sha])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .with_context(|| format!("failed to list base tree {tree_sha}"))?;
    if !ls_out.status.success() {
        anyhow::bail!(
            "git ls-tree failed for {tree_sha}: {}",
            String::from_utf8_lossy(&ls_out.stderr).trim()
        );
    }
    let mut root_modes: BTreeMap<String, String> = BTreeMap::new();
    for entry in ls_out.stdout.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        if let Some(tab_idx) = entry.iter().position(|&b| b == b'\t') {
            let meta = String::from_utf8_lossy(&entry[..tab_idx]);
            let name = String::from_utf8_lossy(&entry[tab_idx + 1..]);
            if let Some(mode) = meta.split_whitespace().next() {
                root_modes.insert(name.into_owned(), mode.to_owned());
            }
        }
    }

    let mut regular_paths: Vec<&str> = Vec::new();
    let mut regular_specs: Vec<String> = Vec::new();
    let mut symlink_paths: Vec<&str> = Vec::new();
    for &p in AUTHORITATIVE_CONFIG_PATHS {
        match root_modes.get(p).map(String::as_str) {
            Some("100644" | "100755") => {
                regular_paths.push(p);
                regular_specs.push(format!("{resolved_base}:{git_prefix}{p}"));
            }
            Some("120000") => {
                symlink_paths.push(p);
            }
            _ => {}
        }
    }

    let mut tree = InMemoryTree::default();
    if !regular_specs.is_empty() {
        let blobs = git_cat_file_batch_strict(repo_root, &regular_specs)?;
        for (path, blob_opt) in regular_paths.into_iter().zip(blobs) {
            if let Some(bytes) = blob_opt {
                tree.insert(path, bytes);
            }
        }
    }
    for path in symlink_paths {
        let start_git_rel = format!("{git_prefix}{path}");
        if let Some(bytes) =
            resolve_git_symlink_config_blob(repo_root, &resolved_base, &start_git_rel)?
        {
            tree.insert(path, bytes);
        }
    }
    Ok(GitBaseConfigSnapshot::Commit(tree))
}

/// Look up the Git tree-entry mode (`100644`, `100755`, `120000`, `040000`, `160000`) of the
/// repository-root-relative path `git_rel` at `resolved_base`, or `None` when no entry exists.
fn git_tree_entry_mode(
    repo_root: &Path,
    resolved_base: &str,
    git_rel: &str,
) -> Result<Option<String>> {
    let ls_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["ls-tree", "--full-tree", "-z", resolved_base, "--", git_rel])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .with_context(|| format!("failed to inspect base tree entry {git_rel}"))?;
    if !ls_out.status.success() {
        anyhow::bail!(
            "git ls-tree failed for {git_rel}: {}",
            String::from_utf8_lossy(&ls_out.stderr).trim()
        );
    }
    for entry in ls_out.stdout.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        if let Some(tab_idx) = entry.iter().position(|&b| b == b'\t') {
            let name = String::from_utf8_lossy(&entry[tab_idx + 1..]);
            if name == git_rel {
                let meta = String::from_utf8_lossy(&entry[..tab_idx]);
                return Ok(meta.split_whitespace().next().map(str::to_owned));
            }
        }
    }
    Ok(None)
}

/// Resolve a symlinked authoritative configuration file at `resolved_base`, following Git
/// symlinks (`120000`) in EVERY path component (including symlinked parent directories such as
/// `pytest.ini -> config_alias/pytest.ini` with `config_alias -> config`). Returns `Ok(None)` only
/// for genuinely dangling targets, and errors on escapes, cycles, or excessive hops so callers
/// never silently fall back to candidate-controlled configuration.
fn resolve_git_symlink_config_blob(
    repo_root: &Path,
    resolved_base: &str,
    start_git_rel: &str,
) -> Result<Option<Vec<u8>>> {
    const MAX_SYMLINK_HOPS: usize = 16;
    let mut parts: Vec<String> = start_git_rel
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_owned)
        .collect();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut hops = 0usize;

    'restart: loop {
        if parts.is_empty() {
            return Ok(None);
        }
        if !visited.insert(parts.join("/")) {
            anyhow::bail!(
                "symlink cycle detected resolving authoritative config '{start_git_rel}'"
            );
        }
        for idx in 0..parts.len() {
            let prefix = parts[..=idx].join("/");
            let is_last = idx + 1 == parts.len();
            match git_tree_entry_mode(repo_root, resolved_base, &prefix)?.as_deref() {
                None => return Ok(None),
                Some("040000") if !is_last => {}
                Some("100644" | "100755") if is_last => {
                    let blob_spec = format!("{resolved_base}:{prefix}");
                    let mut resolved = git_cat_file_batch_strict(repo_root, &[blob_spec])?;
                    return Ok(resolved.pop().flatten());
                }
                Some("120000") => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        anyhow::bail!(
                            "symlink hop limit exceeded resolving authoritative config '{start_git_rel}'"
                        );
                    }
                    let link_spec = format!("{resolved_base}:{prefix}");
                    let mut blobs = git_cat_file_batch_strict(repo_root, &[link_spec])?;
                    let Some(Some(target_bytes)) = blobs.pop() else {
                        anyhow::bail!("unreadable symlink '{prefix}' in authoritative config path");
                    };
                    let target_raw = std::str::from_utf8(&target_bytes)
                        .with_context(|| {
                            format!("non-UTF-8 symlink target for authoritative config {prefix}")
                        })?
                        .trim_end_matches(['\r', '\n']);
                    if target_raw.is_empty() || target_raw.contains('\0') {
                        anyhow::bail!(
                            "invalid empty/NUL symlink target for authoritative config {prefix}"
                        );
                    }
                    let target_norm = target_raw.replace('\\', "/");
                    if target_norm.starts_with('/')
                        || target_norm.as_bytes().get(1).is_some_and(|&b| b == b':')
                    {
                        anyhow::bail!(
                            "authoritative config symlink '{prefix}' points outside repository ('{target_raw}')"
                        );
                    }
                    // Splice the link target relative to the link's parent directory, then append
                    // the remaining unresolved components and restart resolution from the root.
                    let mut next: Vec<String> = parts[..idx].to_vec();
                    for seg in target_norm.split('/') {
                        if seg.is_empty() || seg == "." {
                            continue;
                        }
                        if seg == ".." {
                            if next.pop().is_none() {
                                anyhow::bail!(
                                    "authoritative config symlink '{prefix}' escapes repository root ('{target_raw}')"
                                );
                            }
                        } else {
                            next.push(seg.to_owned());
                        }
                    }
                    next.extend(parts[idx + 1..].iter().cloned());
                    parts = next;
                    continue 'restart;
                }
                // Submodule gitlinks, files used as directories, or directories at the leaf.
                Some(_) => return Ok(None),
            }
        }
        return Ok(None);
    }
}

/// Inspect whether any of `paths` indicated Django at `base_ref` (via `merge-base` when
/// `base_ref != "HEAD"`), using a single batched `git cat-file --batch` call and resolving
/// submodule gitlinks when a path resides inside a git submodule.
pub fn git_paths_indicated_django_at_base(
    repo_root: &Path,
    base_ref: &str,
    paths: &[String],
    config: &PyrnConfig,
) -> Result<bool> {
    let resolved_base = resolve_git_base_ref(repo_root, base_ref)?;
    let git_prefix = git_repo_prefix(repo_root);
    let check_paths: Vec<String> = paths
        .iter()
        .map(|p| normalize_rel_path(p))
        .filter(|p| {
            !p.is_empty()
                && (is_django_marker_candidate_path(p)
                    || (p.ends_with(".py") && !config.is_ignored(p)))
        })
        .collect();
    if check_paths.is_empty() {
        return Ok(false);
    }
    let batch_specs: Vec<String> = check_paths
        .iter()
        .map(|p| format!("{resolved_base}:{git_prefix}{p}"))
        .collect();
    let blobs = git_cat_file_batch_strict(repo_root, &batch_specs)?;
    let mut gitlink_cache: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (path, blob_opt) in check_paths.iter().zip(blobs) {
        if let Some(bytes) = blob_opt {
            if blob_indicates_django(path, &bytes, config) {
                return Ok(true);
            }
            continue;
        }
        // Path was absent from the superproject tree at `resolved_base`; check whether any
        // ancestor directory is a recorded submodule gitlink and inspect the blob inside it.
        let mut cursor = path.as_str();
        while let Some((parent, _)) = cursor.rsplit_once('/') {
            let sub_base = gitlink_cache
                .entry(parent.to_owned())
                .or_insert_with(|| {
                    resolve_gitlink_commit_at_base(repo_root, &resolved_base, &git_prefix, parent)
                })
                .clone();
            if let Some(sub_sha) = sub_base {
                let inner = &path[parent.len() + 1..];
                let sub_root = repo_root.join(parent);
                let sub_blobs =
                    git_cat_file_batch_strict(&sub_root, &[format!("{sub_sha}:{inner}")])?;
                if let Some(Some(bytes)) = sub_blobs.into_iter().next()
                    && blob_indicates_django(path, &bytes, config)
                {
                    return Ok(true);
                }
                break;
            }
            cursor = parent;
        }
    }
    Ok(false)
}

/// Compute symbol-level `ChangedFileSpec`s for working-tree changes relative to `base_ref`
/// (e.g. `HEAD`, `main`, `origin/main`) in a strictly read-only manner.
///
/// When `base_ref != "HEAD"`, resolves the exact common ancestor via `git merge-base <base_ref> HEAD`
/// so branches behind `base_ref` (including GitHub Actions PR merge commits) diff only their own
/// changes rather than unrelated upstream commits on `base_ref`.
pub fn git_changed_specs_against_base(
    repo_root: &Path,
    base_ref: &str,
    config: &PyrnConfig,
) -> Result<Vec<ChangedFileSpec>> {
    git_changed_specs_with_base_signals(repo_root, base_ref, config).map(|r| r.specs)
}

/// Compute symbol-level `ChangedFileSpec`s together with base-commit Django classification signals.
pub fn git_changed_specs_with_base_signals(
    repo_root: &Path,
    base_ref: &str,
    config: &PyrnConfig,
) -> Result<GitChangedSpecsWithBase> {
    changed_specs_and_preimages(repo_root, base_ref, config, None).map(|(diff, _)| diff)
}

/// Overlay historical inputs needed by the deletion or workspace proof without
/// checking out or copying the unchanged candidate blobs.
pub struct GitDeletionBase<'a> {
    candidate: &'a dyn TreeSource,
    previous: InMemoryTree,
    added: BTreeSet<String>,
    paths: Vec<String>,
}

impl TreeSource for GitDeletionBase<'_> {
    fn paths(&self) -> &[String] {
        &self.paths
    }
    fn get(&self, path: &str) -> Option<&[u8]> {
        if self.added.contains(path) {
            return None;
        }
        self.previous.get(path).or_else(|| self.candidate.get(path))
    }
    fn contains(&self, path: &str) -> bool {
        !self.added.contains(path)
            && (self.candidate.contains(path) || self.previous.contains(path))
    }
    fn raw_blob_hash(&self, path: &str) -> Option<String> {
        if self.added.contains(path) {
            return None;
        }
        self.previous
            .raw_blob_hash(path)
            .or_else(|| self.candidate.raw_blob_hash(path))
    }
}

/// Return the normal diff and the preimages needed to prove an isolated
/// workspace edit or a complete mixed test/source deletion.
pub fn git_changed_specs_with_deletion_base<'a>(
    repo_root: &Path,
    base_ref: &str,
    config: &PyrnConfig,
    candidate: &'a dyn TreeSource,
) -> Result<(GitChangedSpecsWithBase, Option<GitDeletionBase<'a>>)> {
    changed_specs_and_preimages(repo_root, base_ref, config, Some(candidate))
}

/// A subproject's relative diff cannot see imports from sibling packages in
/// the same checkout. Limit the extra Git queries to actual search roots.
/// A positive result requires a full run because the project tree cannot
/// resolve module or data dependencies inside those packages.
pub fn git_sibling_imports_changed(
    project_root: &Path,
    base_ref: &str,
    pythonpath: Option<&str>,
    configured_paths: &[String],
) -> Result<bool> {
    let roots = git_import_roots(project_root, pythonpath, configured_paths)?;
    // Source-only plans have no previous snapshot of external files.
    Ok(!roots.external.is_empty() || roots.siblings_changed(project_root, base_ref)?)
}

#[derive(Default)]
pub struct GitImportRoots {
    checkout: std::path::PathBuf,
    paths: BTreeSet<String>,
    pub external: Vec<std::path::PathBuf>,
}

/// Separate files covered by a Git diff from external interpreter inputs.
pub fn git_import_roots(
    project_root: &Path,
    pythonpath: Option<&str>,
    configured_paths: &[String],
) -> Result<GitImportRoots> {
    let mut roots = GitImportRoots::default();
    if pythonpath.is_none_or(str::is_empty) && configured_paths.is_empty() {
        return Ok(roots);
    }
    let prefix = git_repo_prefix(project_root);
    let project = strip_windows_verbatim_prefix(&project_root.canonicalize()?);
    let checkout = project
        .ancestors()
        .nth(Path::new(&prefix).components().count())
        .context("resolve Git worktree for sibling imports")?;
    for entry in pythonpath
        .into_iter()
        .flat_map(std::env::split_paths)
        .chain(configured_paths.iter().map(std::path::PathBuf::from))
    {
        let path = project.join(entry);
        // The import root itself may have been removed by the change.
        let mut ancestor = path.as_path();
        let resolved = loop {
            match ancestor.canonicalize() {
                Ok(real) => {
                    break strip_windows_verbatim_prefix(&real).join(path.strip_prefix(ancestor)?);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    ancestor = ancestor.parent().context("resolve missing import root")?;
                }
                Err(e) => return Err(e.into()),
            }
        };
        let Ok(relative) = resolved.strip_prefix(checkout) else {
            roots.external.push(resolved);
            continue;
        };
        if !resolved.starts_with(&project) {
            let rel = relative
                .to_str()
                .context("non-UTF8 sibling path")?
                .replace('\\', "/");
            roots.paths.insert(format!(
                ":(literal){}",
                if rel.is_empty() { "." } else { &rel }
            ));
        }
    }
    if !roots.paths.is_empty() {
        roots.checkout = checkout.to_owned();
        // PYTHONPATH=.. can include both the project and siblings.
        roots.paths.insert(format!(
            ":(exclude,literal){}",
            prefix.trim_end_matches('/')
        ));
    }
    Ok(roots)
}

impl GitImportRoots {
    pub fn siblings_changed(&self, project_root: &Path, base_ref: &str) -> Result<bool> {
        let paths = &self.paths;
        let checkout = &self.checkout;
        if paths.is_empty() {
            return Ok(false);
        }
        let base = resolve_git_base_ref(project_root, base_ref)?;
        let diff = Command::new("git")
            .arg("-C")
            .arg(checkout)
            .args([
                "diff",
                "--quiet",
                "--no-ext-diff",
                "--no-renames",
                &base,
                "--",
            ])
            .args(paths)
            .output()?;
        if !diff.status.success() {
            return Ok(true);
        }
        let untracked = Command::new("git")
            .arg("-C")
            .arg(checkout)
            .args(["ls-files", "--others", "--exclude-standard", "-z", "--"])
            .args(paths)
            .output()?;
        Ok(!untracked.status.success()
            || std::str::from_utf8(&untracked.stdout)?
                .split_terminator('\0')
                .any(|p| !is_untracked_build_or_cache_noise(p)))
    }
}

fn workspace_preimages(
    repo_root: &Path,
    resolved_base: &str,
    git_prefix: &str,
    config: &PyrnConfig,
    specs: &[ChangedFileSpec],
) -> Option<InMemoryTree> {
    let policy = config.workspace.as_ref()?;
    if !policy.isolated
        || !specs
            .iter()
            .any(|spec| crate::workspace::is_manifest(&spec.path))
        || specs.iter().any(|spec| {
            (crate::workspace::is_manifest(&spec.path) && !spec.is_content_only_regular_edit)
                || matches!(spec.path.as_str(), "pyrn.toml" | ".pyrn.toml")
                || spec.path.ends_with("/pyproject.toml")
        })
    {
        return None;
    }
    let paths: Vec<_> = ["uv.lock", "pyproject.toml", ".pyrn.toml", "pyrn.toml"]
        .into_iter()
        .map(str::to_owned)
        .chain(policy.members.keys().map(|p| format!("{p}/pyproject.toml")))
        .collect();
    let batch = paths
        .iter()
        .map(|p| format!("{resolved_base}:{git_prefix}{p}"))
        .collect::<Vec<_>>();
    let blobs = git_cat_file_batch_strict(repo_root, &batch).ok()?;
    let mut tree = InMemoryTree::default();
    for (path, blob) in paths.into_iter().zip(blobs) {
        match blob {
            Some(bytes) => tree.insert(path, bytes),
            None if matches!(path.as_str(), ".pyrn.toml" | "pyrn.toml") => {}
            None => return None,
        }
    }
    (PyrnConfig::from_tree(&tree).workspace.as_ref() == Some(policy)).then_some(tree)
}

fn changed_specs_and_preimages<'a>(
    repo_root: &Path,
    base_ref: &str,
    config: &PyrnConfig,
    candidate: Option<&'a dyn TreeSource>,
) -> Result<(GitChangedSpecsWithBase, Option<GitDeletionBase<'a>>)> {
    let resolved_base = resolve_git_base_ref(repo_root, base_ref)?;

    let git_prefix = git_repo_prefix(repo_root);

    let diff_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "-c",
            "core.quotepath=false",
            "diff",
            "--raw",
            "--relative",
            &resolved_base,
        ])
        .output()
        .with_context(|| format!("failed to run git diff against {resolved_base}"))?;
    if !diff_out.status.success() {
        anyhow::bail!(
            "git diff --raw {resolved_base} failed: {}",
            String::from_utf8_lossy(&diff_out.stderr)
        );
    }

    let staged_mode_changed = git_staged_mode_changed_paths(repo_root, &resolved_base, &[]);

    let untracked_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "-c",
            "core.quotepath=false",
            "ls-files",
            "--others",
            "--exclude-standard",
        ])
        .output()
        .context("failed to run git ls-files")?;

    let mut modified_paths: BTreeSet<String> = BTreeSet::new();
    let mut added_paths: BTreeSet<String> = BTreeSet::new();
    let mut deleted_paths: BTreeSet<String> = BTreeSet::new();
    let mut content_only_regular: BTreeSet<String> = BTreeSet::new();
    let mut submodule_base_indicated_django = false;
    let mut regular_changes = std::str::from_utf8(&diff_out.stdout).is_ok()
        && untracked_out.status.success()
        && std::str::from_utf8(&untracked_out.stdout).is_ok();

    for line in String::from_utf8_lossy(&diff_out.stdout).lines() {
        let Some(entry) = parse_git_raw_diff_line(line) else {
            regular_changes = false;
            continue;
        };
        let status = entry.status.as_str();
        let norm1 = normalize_rel_path(&entry.path1);
        regular_changes &= norm1 == entry.path1
            && ((status == "D"
                && norm1.ends_with(".py")
                && is_regular_file_git_mode(&entry.old_mode))
                || (status == "A" && is_regular_file_git_mode(&entry.new_mode))
                || is_regular_same_mode_edit(&entry));
        if norm1.is_empty() {
            continue;
        }
        if status.starts_with('D') {
            if exact_case_path_exists(repo_root, &norm1) {
                modified_paths.insert(norm1);
            } else {
                deleted_paths.insert(norm1);
            }
        } else if status.starts_with('R') {
            let norm2_opt = entry
                .path2
                .as_deref()
                .map(normalize_rel_path)
                .filter(|s| !s.is_empty());
            let is_case_only_rename = norm2_opt
                .as_deref()
                .is_some_and(|n2| n2 != norm1 && n2.eq_ignore_ascii_case(&norm1));
            if is_case_only_rename || !exact_case_path_exists(repo_root, &norm1) {
                deleted_paths.insert(norm1);
            } else {
                modified_paths.insert(norm1);
            }
            if let Some(norm2) = norm2_opt {
                added_paths.insert(norm2);
            }
        } else if status.starts_with('C') {
            if let Some(p2) = entry.path2.as_deref() {
                let norm2 = normalize_rel_path(p2);
                if !norm2.is_empty() {
                    added_paths.insert(norm2);
                }
            } else {
                added_paths.insert(norm1);
            }
        } else if status.starts_with('A') {
            added_paths.insert(norm1);
        } else if repo_root.join(&norm1).is_dir() {
            // Dirty git submodule gitlink: expand concrete dirty/committed files inside the
            // submodule against the recorded gitlink SHA at `resolved_base` when available; fall
            // back to keeping the gitlink directory path so `DependencyGraph` expands all indexed
            // nodes under `<submodule>/`.
            let sub_diff = collect_dirty_submodule_paths(
                repo_root,
                &resolved_base,
                &git_prefix,
                &norm1,
                config,
            );
            submodule_base_indicated_django |= sub_diff.base_indicated_django;
            if !sub_diff.exact_diff_ok {
                modified_paths.insert(norm1);
            } else {
                modified_paths.extend(sub_diff.modified);
                added_paths.extend(sub_diff.added);
                deleted_paths.extend(sub_diff.deleted);
            }
        } else {
            if is_regular_same_mode_edit(&entry)
                && staged_mode_changed
                    .as_ref()
                    .is_some_and(|bad| !bad.contains(&norm1))
                && std::fs::symlink_metadata(repo_root.join(&norm1))
                    .is_ok_and(|m| m.file_type().is_file())
            {
                content_only_regular.insert(norm1.clone());
            }
            modified_paths.insert(norm1);
        }
    }
    if untracked_out.status.success() {
        for raw_line in String::from_utf8_lossy(&untracked_out.stdout).lines() {
            let trimmed = raw_line.trim();
            // Skip untracked nested `.git` directories (git emits them with a trailing `/`).
            if trimmed.is_empty() || trimmed.ends_with('/') || trimmed.ends_with('\\') {
                continue;
            }
            let norm = normalize_rel_path(trimmed);
            if norm.is_empty()
                || repo_root.join(&norm).is_dir()
                || is_untracked_build_or_cache_noise(&norm)
            {
                continue;
            }
            regular_changes &= norm == raw_line;
            added_paths.insert(norm);
        }
    }

    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    all_paths.extend(modified_paths.iter().cloned());
    all_paths.extend(added_paths.iter().cloned());
    all_paths.extend(deleted_paths.iter().cloned());

    let mut deleted_only: Vec<String> = Vec::new();
    let mut diff_candidates: Vec<String> = Vec::new();
    let mut direct_all: Vec<String> = Vec::new();

    for path in all_paths {
        if deleted_paths.contains(&path)
            && !added_paths.contains(&path)
            && !modified_paths.contains(&path)
        {
            deleted_only.push(path);
        } else if !added_paths.contains(&path)
            && (path.ends_with(".py") || path == "pyproject.toml" || path == "setup.cfg")
        {
            diff_candidates.push(path);
        } else {
            direct_all.push(path);
        }
    }

    // A surviving file may have removed its last import of a deleted module.
    // Overlay all regular edits so that we can check both versions for consumers.
    let check_deletions = regular_changes
        && deleted_only.len() >= 2
        && modified_paths == content_only_regular
        // Workspace manifests require their own policy and preimage checks.
        && !modified_paths.iter().chain(&added_paths).any(|p| crate::workspace::is_manifest(p))
        && deleted_only.iter().any(|p| config.matches_test_filename(p))
        && deleted_only
            .iter()
            .any(|p| !config.matches_test_filename(p))
        && candidate.is_some_and(|tree| {
            deleted_only
                .iter()
                .all(|p| !tree.contains(p) && !config.is_ignored(p))
                && modified_paths.iter().all(|p| tree.get(p).is_some())
                && added_paths.iter().all(|p| {
                    tree.get(p).is_some()
                        && std::fs::symlink_metadata(repo_root.join(p)).is_ok_and(|m| m.is_file())
                })
        });

    // Also inspect deleted or modified Django markers/modules at `resolved_base` in the same
    // batched `git cat-file --batch` call so removing the last Django marker or import in the
    // candidate tree cannot disable Django edges or deletion recovery.
    let extra_django_check_paths: Vec<String> = deleted_only
        .iter()
        .chain(direct_all.iter().filter(|p| !added_paths.contains(*p)))
        .filter(|p| {
            check_deletions
                || is_django_marker_candidate_path(p)
                || (p.ends_with(".py") && !config.is_ignored(p))
        })
        .cloned()
        .collect();

    // Batch-fetch all base blobs in a single `git cat-file --batch` subprocess, then
    // read working-tree files and compute symbol-level AST diffs in parallel via Rayon.
    let diff_count = diff_candidates.len();
    let batch_specs: Vec<String> = diff_candidates
        .iter()
        .chain(extra_django_check_paths.iter())
        .map(|p| format!("{resolved_base}:{git_prefix}{p}"))
        .collect();
    let (mut all_base_blobs, base_cat_failed) =
        match git_cat_file_batch_strict(repo_root, &batch_specs) {
            Ok(blobs) => (blobs, false),
            Err(_) => (vec![None; batch_specs.len()], true),
        };
    let extra_base_blobs = all_base_blobs.split_off(diff_count);
    let base_blobs = all_base_blobs;

    let diff_results: Vec<(ChangedFileSpec, bool)> = diff_candidates
        .into_par_iter()
        .zip(base_blobs.par_iter())
        .map(|(path, before_opt)| {
            let mut base_django = before_opt
                .as_ref()
                .is_some_and(|before| path_blob_indicates_django_marker(&path, before));
            if let (Some(before), Ok(after)) = (before_opt, std::fs::read(repo_root.join(&path))) {
                if path.ends_with(".py") {
                    if before == &after {
                        return (
                            ChangedFileSpec::with_symbols(path, ChangedSymbols::None),
                            base_django,
                        );
                    }
                    let raw_b = blake3_domain_hex(DOMAIN_RAW_BLOB, before);
                    let raw_a = blake3_domain_hex(DOMAIN_RAW_BLOB, &after);
                    let pb = parse_python_file(&path, before, &raw_b, config);
                    if !config.is_ignored(&path) && parsed_file_indicates_django(&pb) {
                        base_django = true;
                    }
                    let pa = parse_python_file(&path, &after, &raw_a, config);
                    return (ChangedFileSpec::python_edit(&path, &pb, &pa), base_django);
                }
                if (path == "pyproject.toml" || path == "setup.cfg")
                    && is_non_test_config_edit(&path, before, &after, config)
                {
                    return (
                        ChangedFileSpec::with_symbols(path, ChangedSymbols::NonGlobalAssetOnly),
                        base_django,
                    );
                }
            }
            (ChangedFileSpec::all(path), base_django)
        })
        .collect();

    let mut base_indicated_django = base_cat_failed
        || submodule_base_indicated_django
        || diff_results.iter().any(|(_, is_dj)| *is_dj)
        || any_path_was_gitlink_at_base(repo_root, &resolved_base, &git_prefix, &deleted_only);
    if !base_indicated_django {
        for (path, blob_opt) in extra_django_check_paths.iter().zip(&extra_base_blobs) {
            let Some(bytes) = blob_opt else {
                continue;
            };
            if blob_indicates_django(path, bytes, config) {
                base_indicated_django = true;
                break;
            }
        }
    }

    let deletion_preimages = if check_deletions && !base_indicated_django {
        diff_results
            .iter()
            .map(|(spec, _)| spec.path.clone())
            .chain(extra_django_check_paths)
            .zip(base_blobs.into_iter().chain(extra_base_blobs))
            .map(|(path, bytes)| bytes.map(|bytes| (path, bytes)))
            .collect::<Option<BTreeMap<_, _>>>()
            .map(InMemoryTree::from_map)
    } else {
        None
    };
    let mut specs = Vec::with_capacity(deleted_only.len() + diff_results.len() + direct_all.len());
    for path in deleted_only {
        specs.push(ChangedFileSpec::deleted(path));
    }
    specs.extend(diff_results.into_iter().map(|(spec, _)| {
        let is_cor = content_only_regular.contains(&spec.path)
            && !added_paths.contains(&spec.path)
            && !deleted_paths.contains(&spec.path);
        spec.with_content_only_regular_edit(is_cor)
    }));
    for path in direct_all {
        let is_cor = content_only_regular.contains(&path)
            && !added_paths.contains(&path)
            && !deleted_paths.contains(&path);
        specs.push(ChangedFileSpec::all(path).with_content_only_regular_edit(is_cor));
    }
    specs.sort_by(|a, b| a.path.cmp(&b.path));
    let previous = candidate.and_then(|candidate| {
        let (previous, added) = if let Some(previous) = deletion_preimages {
            (previous, added_paths)
        } else {
            let previous =
                workspace_preimages(repo_root, &resolved_base, &git_prefix, config, &specs)?;
            (previous, BTreeSet::new())
        };
        let mut paths = candidate.paths().to_vec();
        if !added.is_empty() {
            paths.retain(|p| !added.contains(p));
        }
        paths.extend_from_slice(previous.paths());
        paths.sort_unstable();
        paths.dedup();
        Some(GitDeletionBase {
            candidate,
            previous,
            added,
            paths,
        })
    });
    Ok((
        GitChangedSpecsWithBase {
            specs,
            base_indicated_django,
        },
        previous,
    ))
}

/// Replay the latest `limit` non-merge commits in `repo_root` against `graph` (read-only!),
/// performing exact symbol-level AST diffing between `sha^` and `sha`.
pub fn replay_git_history(
    repo_root: &Path,
    graph: &DependencyGraph,
    limit: usize,
    tier: ConfidenceTier,
) -> Result<ReplaySummary> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "log",
            "--no-merges",
            &format!("-n{limit}"),
            "--pretty=format:%H\t%s",
        ])
        .output()
        .with_context(|| format!("failed to invoke git log in {}", repo_root.display()))?;

    if !output.status.success() {
        anyhow::bail!(
            "git log failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let git_prefix = git_repo_prefix(repo_root);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut rows = Vec::new();
    let total_known_duration_ms: f64 = graph.file_durations_ms.values().sum();

    for line in stdout.lines() {
        let Some((sha, subject)) = line.split_once('\t') else {
            continue;
        };
        let (changed_files, added_files, deleted_files, content_only_regular) =
            git_commit_files(repo_root, sha)?;
        if changed_files.is_empty() {
            continue;
        }

        // Compute exact symbol-level AST diff between `sha^:f` and `sha:f` using a single
        // `git cat-file --batch` invocation + Rayon parallel parsing.
        let mut diff_indices: Vec<usize> = Vec::new();
        let mut batch_queries: Vec<String> = Vec::new();
        for (idx, f) in changed_files.iter().enumerate() {
            let is_deleted_only = deleted_files.contains(f) && !added_files.contains(f);
            if !is_deleted_only
                && !added_files.contains(f)
                && (f.ends_with(".py") || f == "pyproject.toml" || f == "setup.cfg")
            {
                diff_indices.push(idx);
                batch_queries.push(format!("{sha}^:{git_prefix}{f}"));
                batch_queries.push(format!("{sha}:{git_prefix}{f}"));
            }
        }
        let fetched = git_cat_file_batch(repo_root, &batch_queries);
        let proj_cfg = &graph.config.project;
        let diff_pairs: Vec<(usize, ChangedFileSpec, bool)> = diff_indices
            .into_par_iter()
            .enumerate()
            .map(|(pair_idx, file_idx)| {
                let f = &changed_files[file_idx];
                let before_opt = fetched.get(pair_idx * 2).and_then(Option::as_ref);
                let after_opt = fetched.get(pair_idx * 2 + 1).and_then(Option::as_ref);
                if f.ends_with(".py") {
                    let syms = match (before_opt, after_opt) {
                        (Some(before), Some(after)) => {
                            if before == after {
                                ChangedSymbols::None
                            } else {
                                let raw_before = blake3_domain_hex(DOMAIN_RAW_BLOB, before);
                                let raw_after = blake3_domain_hex(DOMAIN_RAW_BLOB, after);
                                let p_before = parse_python_file(f, before, &raw_before, proj_cfg);
                                if let Some(cached_after) =
                                    graph.py_files.get(f).filter(|p| p.raw_hash == raw_after)
                                {
                                    diff_python_symbols(&p_before, cached_after)
                                } else {
                                    let p_after = parse_python_file(f, after, &raw_after, proj_cfg);
                                    diff_python_symbols(&p_before, &p_after)
                                }
                            }
                        }
                        _ => ChangedSymbols::All,
                    };
                    let is_comment_only = syms == ChangedSymbols::None;
                    (
                        file_idx,
                        ChangedFileSpec::with_symbols(f.clone(), syms),
                        is_comment_only,
                    )
                } else if (f == "pyproject.toml" || f == "setup.cfg")
                    && let (Some(before), Some(after)) = (before_opt, after_opt)
                    && is_non_test_config_edit(f, before, after, proj_cfg)
                {
                    (
                        file_idx,
                        ChangedFileSpec::with_symbols(
                            f.clone(),
                            ChangedSymbols::NonGlobalAssetOnly,
                        ),
                        false,
                    )
                } else {
                    (file_idx, ChangedFileSpec::all(f.clone()), false)
                }
            })
            .collect();

        let mut diff_map: std::collections::HashMap<usize, (ChangedFileSpec, bool)> = diff_pairs
            .into_iter()
            .map(|(i, s, c)| (i, (s, c)))
            .collect();
        let mut specs = Vec::with_capacity(changed_files.len());
        let mut comment_only = Vec::new();
        for (idx, f) in changed_files.iter().enumerate() {
            let is_cor = content_only_regular.contains(f)
                && !added_files.contains(f)
                && !deleted_files.contains(f);
            if let Some((spec, is_comment_only)) = diff_map.remove(&idx) {
                if is_comment_only {
                    comment_only.push(f.clone());
                }
                specs.push(spec.with_content_only_regular_edit(is_cor));
            } else if deleted_files.contains(f) && !added_files.contains(f) {
                specs.push(ChangedFileSpec::deleted(f.clone()));
            } else {
                specs.push(ChangedFileSpec::all(f.clone()).with_content_only_regular_edit(is_cor));
            }
        }

        let impact = graph.compute_impact_with_symbols(&specs, tier);

        let is_test_path = |p: &str| -> bool {
            graph.tests_by_file.contains_key(p)
                || (p.ends_with(".py") && graph.config.project.matches_test_filename(p))
        };
        let prod_specs: Vec<ChangedFileSpec> = specs
            .iter()
            .filter(|s| !is_test_path(&s.path))
            .cloned()
            .collect();
        let prod_changed: Vec<String> = prod_specs.iter().map(|s| s.path.clone()).collect();
        let test_changed: Vec<String> = changed_files
            .iter()
            .filter(|f| is_test_path(f))
            .cloned()
            .collect();

        // Co-change soundness check: feed ONLY non-test symbol diffs into TIA!
        let mut cochange_existing = 0usize;
        let mut cochange_predicted = 0usize;
        let mut cochange_missed = Vec::new();
        if !prod_specs.is_empty() && !test_changed.is_empty() {
            let prod_impact = graph.compute_impact_with_symbols(&prod_specs, tier);
            let predicted_set: BTreeSet<&str> = prod_impact
                .impacted
                .iter()
                .map(|i| i.test_file.as_str())
                .collect();
            for tf in &test_changed {
                if !added_files.contains(tf) && graph.tests_by_file.contains_key(tf) {
                    cochange_existing += 1;
                    if predicted_set.contains(tf.as_str()) {
                        cochange_predicted += 1;
                    } else {
                        cochange_missed.push(tf.clone());
                    }
                }
            }
        }

        let estimated_speedup = if impact.impacted_test_nodes == 0 {
            impact.total_test_nodes.max(1) as f64
        } else {
            impact.total_test_nodes as f64 / impact.impacted_test_nodes as f64
        };

        let duration_weighted_speedup = if total_known_duration_ms > 0.0 {
            let impacted_dur: f64 = impact
                .impacted
                .iter()
                .filter_map(|i| graph.file_durations_ms.get(&i.test_file))
                .sum();
            let effective_ms = if impact.impacted_test_nodes == 0 {
                136.0
            } else {
                impacted_dur + 136.0 + 810.0
            };
            Some(total_known_duration_ms / effective_ms.max(1.0))
        } else {
            None
        };

        rows.push(CommitReplayRow {
            sha: sha[..sha.len().min(8)].to_string(),
            subject: subject.to_string(),
            changed_files,
            prod_changed_files: prod_changed,
            test_changed_files: test_changed,
            comment_or_format_only: comment_only,
            symbol_pruned_edges: impact.symbol_pruned_edges,
            effective_tier: impact.effective_tier,
            full_fallback_reasons: impact.full_fallback_reasons,
            total_test_files: impact.total_test_files,
            impacted_test_files: impact.impacted_test_files,
            total_test_nodes: impact.total_test_nodes,
            impacted_test_nodes: impact.impacted_test_nodes,
            reduction_pct: impact.reduction_pct,
            estimated_speedup,
            duration_weighted_speedup,
            eval_ms: impact.eval_ms,
            cochange_existing_tests: cochange_existing,
            cochange_predicted_tests: cochange_predicted,
            cochange_missed_tests: cochange_missed,
        });
    }

    let n = rows.len().max(1) as f64;
    let mean_impacted_files_pct = rows
        .iter()
        .map(|r| {
            if r.total_test_files == 0 {
                0.0
            } else {
                (r.impacted_test_files as f64 / r.total_test_files as f64) * 100.0
            }
        })
        .sum::<f64>()
        / n;
    let mean_reduction_pct = rows.iter().map(|r| r.reduction_pct).sum::<f64>() / n;

    let mut node_pcts: Vec<f64> = rows
        .iter()
        .map(|r| {
            if r.total_test_nodes == 0 {
                0.0
            } else {
                (r.impacted_test_nodes as f64 / r.total_test_nodes as f64) * 100.0
            }
        })
        .collect();
    node_pcts.sort_by(f64::total_cmp);
    let median_impacted_nodes_pct = node_pcts.get(node_pcts.len() / 2).copied().unwrap_or(0.0);

    let mut speedups: Vec<f64> = rows.iter().map(|r| r.estimated_speedup).collect();
    speedups.sort_by(f64::total_cmp);
    let median_speedup = speedups.get(speedups.len() / 2).copied().unwrap_or(1.0);

    let full_fallback_commits = rows
        .iter()
        .filter(|r| r.effective_tier == ConfidenceTier::FullVerified)
        .count();
    let zero_impact_commits = rows.iter().filter(|r| r.impacted_test_nodes == 0).count();
    let total_cochange_existing: usize = rows.iter().map(|r| r.cochange_existing_tests).sum();
    let total_cochange_predicted: usize = rows.iter().map(|r| r.cochange_predicted_tests).sum();
    let cochange_recall_pct = if total_cochange_existing == 0 {
        100.0
    } else {
        (total_cochange_predicted as f64 / total_cochange_existing as f64) * 100.0
    };

    let (median_duration_speedup, mean_duration_reduction_pct, total_suite_duration_ms) =
        if total_known_duration_ms > 0.0 {
            let mut d_speedups: Vec<f64> = rows
                .iter()
                .filter_map(|r| r.duration_weighted_speedup)
                .collect();
            d_speedups.sort_by(f64::total_cmp);
            let med = d_speedups.get(d_speedups.len() / 2).copied();
            let mean_red = d_speedups
                .iter()
                .map(|&sp| (1.0 - (1.0 / sp.max(1.0))) * 100.0)
                .sum::<f64>()
                / d_speedups.len().max(1) as f64;
            (med, Some(mean_red), Some(total_known_duration_ms))
        } else {
            (None, None, None)
        };

    Ok(ReplaySummary {
        commits_analyzed: rows.len(),
        tier,
        symbol_level_tia: graph.config.symbol_level_tia,
        has_dynamic_traces: graph.has_dynamic_traces,
        total_test_files: graph.tests_by_file.len(),
        total_test_nodes: graph.tests.len(),
        mean_impacted_files_pct,
        median_impacted_nodes_pct,
        mean_reduction_pct,
        median_speedup,
        median_duration_speedup,
        mean_duration_reduction_pct,
        total_suite_duration_ms,
        full_fallback_commits,
        zero_impact_commits,
        total_cochange_existing_tests: total_cochange_existing,
        total_cochange_predicted_tests: total_cochange_predicted,
        cochange_recall_pct,
        rows,
    })
}

fn strip_windows_verbatim_prefix(path: &Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return std::path::PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\")
            && rest.len() >= 2
            && rest.as_bytes()[1] == b':'
        {
            return std::path::PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn canonicalize_existing_dir(path: &Path) -> Option<std::path::PathBuf> {
    let canon = std::fs::canonicalize(path).ok()?;
    if !canon.is_dir() {
        return None;
    }
    Some(strip_windows_verbatim_prefix(&canon))
}

fn is_plausible_git_common_dir(dir: &Path) -> bool {
    dir.is_dir()
        && (dir.join("HEAD").is_file() || dir.join("objects").is_dir() || dir.join("refs").is_dir())
}

fn resolve_commondir_from_gitdir(gitdir: &Path) -> Option<std::path::PathBuf> {
    let commondir_file = gitdir.join("commondir");
    let raw_common = if commondir_file.is_file() {
        let bytes = std::fs::read(&commondir_file).ok()?;
        if bytes.len() > 8192 {
            return None;
        }
        let text = std::str::from_utf8(&bytes)
            .ok()?
            .trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            return None;
        }
        let rel = std::path::PathBuf::from(text);
        if rel.is_absolute() {
            rel
        } else {
            gitdir.join(rel)
        }
    } else {
        gitdir.to_path_buf()
    };
    let canon = canonicalize_existing_dir(&raw_common)?;
    is_plausible_git_common_dir(&canon).then_some(canon)
}

/// Fast pure-Rust `.git` directory / `gitdir:` worktree gitfile resolver (`gitrepository-layout(5)`).
/// Returns `(Some((canonical_common_dir, subdir_prefix)), true)` when resolved directly from disk,
/// `(None, true)` when an ancestor `.git` entry exists and requires `git rev-parse` fallback, or
/// `(None, false)` when no `.git` entry exists in any ancestor (avoiding subprocess spawns on non-Git paths).
fn resolve_git_shared_identity_fast(
    repo_root: &Path,
) -> (Option<(std::path::PathBuf, String)>, bool) {
    let Ok(canon_start_raw) = std::fs::canonicalize(repo_root) else {
        return (None, false);
    };
    let canon_start = strip_windows_verbatim_prefix(&canon_start_raw);
    if !canon_start.is_dir() {
        return (None, false);
    }

    let mut cur: &Path = &canon_start;
    loop {
        let dot_git = cur.join(".git");
        if let Ok(meta) = std::fs::symlink_metadata(&dot_git) {
            let prefix = canon_start
                .strip_prefix(cur)
                .ok()
                .map(|rel| normalize_rel_path(&rel.to_string_lossy()))
                .unwrap_or_default();
            if meta.is_dir() {
                if let Some(common) = resolve_commondir_from_gitdir(&dot_git) {
                    return (Some((common, prefix)), true);
                }
                return (None, true);
            }
            if meta.is_file() {
                if let Ok(bytes) = std::fs::read(&dot_git)
                    && bytes.len() <= 8192
                    && let Ok(text) = std::str::from_utf8(&bytes)
                    && let Some(raw_gitdir) = text
                        .trim_end_matches(['\r', '\n'])
                        .strip_prefix("gitdir:")
                        .map(|s| s.trim_start_matches([' ', '\t']))
                    && !raw_gitdir.is_empty()
                {
                    let gitdir_path = std::path::PathBuf::from(raw_gitdir);
                    let resolved_gitdir = if gitdir_path.is_absolute() {
                        gitdir_path
                    } else {
                        cur.join(gitdir_path)
                    };
                    if let Some(common) = resolve_commondir_from_gitdir(&resolved_gitdir) {
                        return (Some((common, prefix)), true);
                    }
                }
                return (None, true);
            }
            return (None, true);
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        cur = parent;
    }

    (None, false)
}

/// Resolve `(canonical_git_common_dir, normalized_repo_subdir_prefix)` for a Git repository or
/// linked `git worktree` so sibling worktrees share one content-addressed cache bucket while
/// monorepo subdirectories remain partitioned cleanly.
pub fn git_shared_repo_identity(repo_root: &Path) -> Option<(std::path::PathBuf, String)> {
    let (fast, saw_dot_git) = resolve_git_shared_identity_fast(repo_root);
    if fast.is_some() {
        return fast;
    }
    if !saw_dot_git {
        return None;
    }

    let compat_root = strip_windows_verbatim_prefix(repo_root);
    let out = Command::new("git")
        .arg("-C")
        .arg(&compat_root)
        .args([
            "-c",
            "core.quotepath=false",
            "rev-parse",
            "--git-common-dir",
            "--show-prefix",
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut lines = stdout.lines();
    let raw_common = lines.next()?.trim_end_matches('\r');
    if raw_common.is_empty() {
        return None;
    }
    let raw_prefix = lines.next().unwrap_or("").trim_end_matches('\r');
    let p = std::path::PathBuf::from(raw_common);
    let joined = if p.is_absolute() {
        p
    } else {
        compat_root.join(p)
    };
    let canon_common = canonicalize_existing_dir(&joined)?;
    Some((canon_common, normalize_rel_path(raw_prefix)))
}

/// Resolve the canonicalized shared Git common directory (so all Git worktrees share one cache dir).
pub fn git_common_dir(repo_root: &Path) -> Option<std::path::PathBuf> {
    git_shared_repo_identity(repo_root).map(|(common, _)| common)
}

fn git_repo_prefix(repo_root: &Path) -> String {
    // Callers join this prefix directly with repo-relative paths (`{prefix}{path}`), so always
    // return `""` at the repository root or a `/`-terminated subdirectory prefix (`pkg/`),
    // matching `git rev-parse --show-prefix` regardless of which resolver produced it.
    let raw = match git_shared_repo_identity(repo_root) {
        Some((_, prefix)) => prefix,
        None => git_repo_prefix_via_rev_parse(repo_root),
    };
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

fn git_repo_prefix_via_rev_parse(repo_root: &Path) -> String {
    let compat_root = strip_windows_verbatim_prefix(repo_root);
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(&compat_root)
        .args(["-c", "core.quotepath=false", "rev-parse", "--show-prefix"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .output()
    else {
        return String::new();
    };
    if !out.status.success() {
        return String::new();
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    normalize_rel_path(&raw)
}

struct RawGitDiffEntry {
    old_mode: String,
    new_mode: String,
    status: String,
    path1: String,
    path2: Option<String>,
}

fn is_regular_file_git_mode(mode: &str) -> bool {
    matches!(mode, "100644" | "100755")
}

fn is_regular_same_mode_edit(entry: &RawGitDiffEntry) -> bool {
    entry.status == "M"
        && entry.old_mode == entry.new_mode
        && is_regular_file_git_mode(&entry.old_mode)
}

/// Parse one line of `git diff --raw` / `git diff-tree --raw`:
/// `:<old_mode> <new_mode> <old_oid> <new_oid> <status>\t<path1>[\t<path2>]`.
fn parse_git_raw_diff_line(line: &str) -> Option<RawGitDiffEntry> {
    let body = line.strip_prefix(':')?;
    let (meta, paths_part) = body.split_once('\t')?;
    let mut meta_parts = meta.split_whitespace();
    let old_mode = meta_parts.next()?.to_owned();
    let new_mode = meta_parts.next()?.to_owned();
    let _old_oid = meta_parts.next()?;
    let _new_oid = meta_parts.next()?;
    let status = meta_parts.next()?.to_owned();
    let mut path_parts = paths_part.split('\t');
    let path1 = path_parts.next()?.to_owned();
    let path2 = path_parts.next().map(ToOwned::to_owned);
    Some(RawGitDiffEntry {
        old_mode,
        new_mode,
        status,
        path1,
        path2,
    })
}

fn git_staged_mode_changed_paths(
    repo_root: &Path,
    base_ref: &str,
    paths: &[String],
) -> Option<BTreeSet<String>> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_root).args([
        "-c",
        "core.quotepath=false",
        "diff",
        "--cached",
        "--raw",
        "--relative",
        base_ref,
    ]);
    if !paths.is_empty() {
        cmd.arg("--").args(paths);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let mut bad = BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(entry) = parse_git_raw_diff_line(line)
            && !is_regular_same_mode_edit(&entry)
        {
            let p1 = normalize_rel_path(&entry.path1);
            if !p1.is_empty() {
                bad.insert(p1);
            }
            if let Some(p2) = entry.path2.as_deref() {
                let n2 = normalize_rel_path(p2);
                if !n2.is_empty() {
                    bad.insert(n2);
                }
            }
        }
    }
    Some(bad)
}

/// Return the subset of `paths` proven by Git to be in-place content-only edits to existing
/// regular non-symlink files (`100644`/`100755` with identical mode before and after).
///
/// - When `base_ref` is `Some(base)`: checks `git diff --raw --relative <base> -- <paths>`; paths
///   unmodified vs `<base>` are also accepted only when `git ls-tree <base>` proves regular mode
///   `100644`/`100755` and the working-tree entry is a regular file (never symlink/dir).
/// - When `base_ref` is `None`: accepts ONLY paths that are actively modified (`M`) in the working
///   tree vs `HEAD` with identical `100644`/`100755` mode and regular `symlink_metadata` (clean
///   paths without `--base` stay fail-closed `false` so newly committed files passed via
///   `--changed` cannot bypass existence/kind probes).
#[must_use]
pub fn git_content_only_regular_paths(
    repo_root: &Path,
    base_ref: Option<&str>,
    paths: &[String],
) -> BTreeSet<String> {
    let mut result = BTreeSet::new();
    if paths.is_empty() {
        return result;
    }
    let (resolved_base, allow_clean_at_base) = match base_ref {
        Some(base) => match resolve_git_base_ref(repo_root, base) {
            Ok(r) => (r, true),
            Err(_) => return result,
        },
        None => ("HEAD".to_owned(), false),
    };
    let diff_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "-c",
            "core.quotepath=false",
            "diff",
            "--raw",
            "--relative",
            &resolved_base,
            "--",
        ])
        .args(paths)
        .output();
    let Ok(diff_out) = diff_out else {
        return result;
    };
    if !diff_out.status.success() {
        return result;
    }
    let Some(staged_bad) = git_staged_mode_changed_paths(repo_root, &resolved_base, paths) else {
        return result;
    };
    let mut seen_in_diff: BTreeSet<String> = BTreeSet::new();
    for line in String::from_utf8_lossy(&diff_out.stdout).lines() {
        let Some(entry) = parse_git_raw_diff_line(line) else {
            continue;
        };
        let norm1 = normalize_rel_path(&entry.path1);
        if !norm1.is_empty() {
            seen_in_diff.insert(norm1.clone());
        }
        if let Some(p2) = entry.path2.as_deref() {
            let n2 = normalize_rel_path(p2);
            if !n2.is_empty() {
                seen_in_diff.insert(n2);
            }
        }
        if !norm1.is_empty()
            && is_regular_same_mode_edit(&entry)
            && !staged_bad.contains(&norm1)
            && std::fs::symlink_metadata(repo_root.join(&norm1))
                .is_ok_and(|m| m.file_type().is_file())
        {
            result.insert(norm1);
        }
    }
    if allow_clean_at_base {
        let clean_paths: Vec<String> = paths
            .iter()
            .map(|p| normalize_rel_path(p))
            .filter(|p| {
                !p.is_empty()
                    && !seen_in_diff.contains(p)
                    && !staged_bad.contains(p)
                    && std::fs::symlink_metadata(repo_root.join(p))
                        .is_ok_and(|m| m.file_type().is_file())
            })
            .collect();
        if !clean_paths.is_empty() {
            let clean_set: BTreeSet<&str> = clean_paths.iter().map(String::as_str).collect();
            let git_prefix = git_repo_prefix(repo_root);
            let ls_out = Command::new("git")
                .arg("-C")
                .arg(repo_root)
                .args([
                    "-c",
                    "core.quotepath=false",
                    "ls-tree",
                    "--full-name",
                    &resolved_base,
                    "--",
                ])
                .args(&clean_paths)
                .output();
            if let Ok(ls_out) = ls_out
                && ls_out.status.success()
            {
                for line in String::from_utf8_lossy(&ls_out.stdout).lines() {
                    let Some((meta, raw_path)) = line.split_once('\t') else {
                        continue;
                    };
                    let mut mp = meta.split_whitespace();
                    let (Some(mode), Some(kind)) = (mp.next(), mp.next()) else {
                        continue;
                    };
                    if kind == "blob" && is_regular_file_git_mode(mode) {
                        let norm = normalize_rel_path(raw_path);
                        let Some(rel) = norm.strip_prefix(&git_prefix) else {
                            continue;
                        };
                        if !rel.is_empty()
                            && clean_set.contains(rel)
                            && !seen_in_diff.contains(rel)
                            && !staged_bad.contains(rel)
                        {
                            result.insert(rel.to_owned());
                        }
                    }
                }
            }
        }
    }
    result
}

type GitCommitFileSets = (
    Vec<String>,
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<String>,
);

fn git_commit_files(repo_root: &Path, sha: &str) -> Result<GitCommitFileSets> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "-c",
            "core.quotepath=false",
            "diff-tree",
            "--no-commit-id",
            "--raw",
            "--relative",
            "--root",
            "-r",
            sha,
        ])
        .output()
        .with_context(|| format!("git diff-tree failed for {sha}"))?;

    let mut changed = Vec::new();
    let mut added = BTreeSet::new();
    let mut deleted = BTreeSet::new();
    let mut content_only_regular = BTreeSet::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some(entry) = parse_git_raw_diff_line(line) else {
            continue;
        };
        let status = entry.status.as_str();
        let p = normalize_rel_path(&entry.path1);
        if p.is_empty() {
            continue;
        }
        if status.starts_with('A') {
            added.insert(p.clone());
            changed.push(p);
        } else if status.starts_with('D') {
            deleted.insert(p.clone());
            changed.push(p);
        } else if status.starts_with('R') {
            deleted.insert(p.clone());
            changed.push(p);
            if let Some(path2) = entry.path2.as_deref() {
                let p2 = normalize_rel_path(path2);
                if !p2.is_empty() {
                    added.insert(p2.clone());
                    changed.push(p2);
                }
            }
        } else if status.starts_with('C') {
            if let Some(path2) = entry.path2.as_deref() {
                let p2 = normalize_rel_path(path2);
                if !p2.is_empty() {
                    added.insert(p2.clone());
                    changed.push(p2);
                }
            } else {
                added.insert(p.clone());
                changed.push(p);
            }
        } else {
            if is_regular_same_mode_edit(&entry) {
                content_only_regular.insert(p.clone());
            }
            changed.push(p);
        }
    }
    changed.sort();
    changed.dedup();
    Ok((changed, added, deleted, content_only_regular))
}

/// Parse a `git cat-file --batch` header line `<oid> <type> <size>` (returning `None` for
/// `<spec> missing` / `<spec> ambiguous` lines).
fn parse_cat_file_header(line: &str) -> Option<(&str, usize)> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split(' ');
    let oid = parts.next()?;
    let obj_type = parts.next()?;
    let size_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if oid.len() < 40 || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if !matches!(obj_type, "blob" | "tree" | "commit" | "tag") {
        return None;
    }
    let size = size_str.parse::<usize>().ok()?;
    Some((obj_type, size))
}

/// Fetch raw blob bytes for many Git object specs in a single `git cat-file --batch` subprocess.
///
/// Writes queries to `stdin` on a scoped worker thread while simultaneously streaming responses
/// from `stdout` so large batches never deadlock on full OS pipe buffers.
fn git_cat_file_batch(repo_root: &Path, specs: &[String]) -> Vec<Option<Vec<u8>>> {
    if specs.is_empty() {
        return Vec::new();
    }
    let mut results = vec![None; specs.len()];
    let valid_indices: Vec<usize> = specs
        .iter()
        .enumerate()
        .filter_map(|(idx, s)| (!s.contains('\n') && !s.contains('\r')).then_some(idx))
        .collect();
    if valid_indices.is_empty() {
        return results;
    }
    let valid_specs: Vec<String> = valid_indices.iter().map(|&i| specs[i].clone()).collect();
    if let Ok(batch_blobs) = git_cat_file_batch_strict(repo_root, &valid_specs) {
        for (&orig_idx, blob) in valid_indices.iter().zip(batch_blobs) {
            results[orig_idx] = blob;
        }
    }
    results
}

fn git_cat_file_batch_strict(repo_root: &Path, specs: &[String]) -> Result<Vec<Option<Vec<u8>>>> {
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    if specs.iter().any(|s| s.contains('\n') || s.contains('\r')) {
        anyhow::bail!("git cat-file spec contains newline");
    }

    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["cat-file", "--batch"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn git cat-file --batch")?;

    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        anyhow::bail!("git cat-file --batch stdin unavailable");
    };
    let Some(stdout) = child.stdout.take() else {
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        anyhow::bail!("git cat-file --batch stdout unavailable");
    };

    let (write_res, read_res) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || -> std::io::Result<()> {
            for spec in specs {
                stdin.write_all(spec.as_bytes())?;
                stdin.write_all(b"\n")?;
            }
            stdin.flush()?;
            drop(stdin);
            Ok(())
        });

        let mut reader = BufReader::with_capacity(64 * 1024, stdout);
        let mut header = String::new();
        let mut out: Vec<Option<Vec<u8>>> = Vec::with_capacity(specs.len());
        let mut read_err: Option<anyhow::Error> = None;
        for _ in 0..specs.len() {
            header.clear();
            match reader.read_line(&mut header) {
                Ok(0) => {
                    read_err = Some(anyhow::anyhow!(
                        "git cat-file --batch truncated response stream"
                    ));
                    break;
                }
                Err(e) => {
                    read_err = Some(e.into());
                    break;
                }
                Ok(_) => {}
            }
            if let Some((obj_type, size)) = parse_cat_file_header(&header) {
                let mut buf = vec![0u8; size];
                if let Err(e) = reader.read_exact(&mut buf) {
                    read_err = Some(e.into());
                    break;
                }
                let mut trailing_nl = [0u8; 1];
                if let Err(e) = reader.read_exact(&mut trailing_nl) {
                    read_err = Some(e.into());
                    break;
                }
                if obj_type == "blob" {
                    out.push(Some(buf));
                } else {
                    out.push(None);
                }
            } else {
                out.push(None);
            }
        }
        drop(reader);
        let w = writer
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("git cat-file writer panicked")));
        let r = match read_err {
            Some(e) => Err(e),
            None => Ok(out),
        };
        (w, r)
    });

    let output = child
        .wait_with_output()
        .context("failed to wait for git cat-file --batch")?;
    if !output.status.success() {
        anyhow::bail!(
            "git cat-file --batch failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    write_res.context("failed to write specs to git cat-file --batch")?;
    let batch_blobs = read_res?;
    if batch_blobs.len() != specs.len() {
        anyhow::bail!(
            "git cat-file --batch returned {} responses for {} specs",
            batch_blobs.len(),
            specs.len()
        );
    }
    Ok(batch_blobs)
}

/// Check whether `norm_rel` exists on disk under `repo_root` with **exact path casing**.
///
/// On case-insensitive filesystems (Windows NTFS, macOS APFS), `Path::exists()` returns `true`
/// for the old path of a case-only rename (`git mv src/helper.py src/Helper.py`), whereas Python
/// module imports are case-sensitive. Verifying each segment against its parent directory listing
/// guarantees case-only renames are properly classified as `Deleted` for the old-case path.
fn exact_case_path_exists(repo_root: &Path, norm_rel: &str) -> bool {
    let abs = repo_root.join(norm_rel);
    if !abs.exists() {
        return false;
    }
    if !cfg!(any(windows, target_os = "macos")) {
        return true;
    }
    let mut cur = repo_root.to_path_buf();
    for seg in norm_rel.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&cur) else {
            return false;
        };
        let mut matched = false;
        for entry in entries.flatten() {
            if entry.file_name() == std::ffi::OsStr::new(seg) {
                matched = true;
                break;
            }
        }
        if !matched {
            return false;
        }
        cur.push(seg);
    }
    true
}

/// Return `true` for untracked paths excluded from `InMemoryTree` indexing (such as
/// `__pycache__/`, `*.pyc`, `.pytest_cache/`, `.pyrn-cache/`, `.venv/`, etc.) so untracked
/// bytecode/cache artifacts in repos without `.gitignore` do not force false `full_verified`
/// TIA fallbacks while keeping all indexed files (including `*.egg-info/` / `*.dist-info/`
/// metadata that tests may read) visible to Git TIA.
fn is_untracked_build_or_cache_noise(norm: &str) -> bool {
    !crate::tree::should_index_file(norm)
}

/// Inspect a dirty Git submodule directory `sub_rel` under `repo_root` against the recorded
/// gitlink commit at `resolved_base` and return `(modified, added, deleted, diff_succeeded)`
/// repository-relative paths prefixed with `sub_rel/`.
struct SubmoduleDiffResult {
    modified: Vec<String>,
    added: Vec<String>,
    deleted: Vec<String>,
    exact_diff_ok: bool,
    base_indicated_django: bool,
}

/// Expand a changed or dirty git submodule gitlink into concrete repo-relative modified, added,
/// and deleted paths, while also checking whether any modified/deleted file at the submodule's
/// recorded base commit indicated Django (failing closed if the submodule base is unreadable).
fn collect_dirty_submodule_paths(
    repo_root: &Path,
    resolved_base: &str,
    git_prefix: &str,
    sub_rel: &str,
    config: &PyrnConfig,
) -> SubmoduleDiffResult {
    let sub_root = repo_root.join(sub_rel);
    let mut modified = Vec::new();
    let mut added = Vec::new();
    let mut deleted = Vec::new();
    let mut sub_check_pairs: Vec<(String, String)> = Vec::new(); // (full_path, sub_path)
    let mut sub_deleted_rel: Vec<String> = Vec::new();
    let mut nested_gitlink_touched = false;

    // Resolve the superproject's recorded gitlink commit at `resolved_base` so both committed
    // submodule pointer updates and uncommitted working-tree edits inside `sub_rel` are diffed.
    let sub_base_opt = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "rev-parse",
            &format!("{resolved_base}:{git_prefix}{sub_rel}"),
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty());

    let Some(sub_base) = sub_base_opt else {
        return SubmoduleDiffResult {
            modified,
            added,
            deleted,
            exact_diff_ok: false,
            base_indicated_django: true,
        };
    };

    let diff_ok = if let Ok(diff_out) = Command::new("git")
        .arg("-C")
        .arg(&sub_root)
        .args([
            "-c",
            "core.quotepath=false",
            "diff",
            "--name-status",
            &sub_base,
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        && diff_out.status.success()
    {
        for line in String::from_utf8_lossy(&diff_out.stdout).lines() {
            let mut parts = line.split('\t');
            let Some(status) = parts.next() else {
                continue;
            };
            let Some(p1) = parts.next() else {
                continue;
            };
            let sub1 = normalize_rel_path(p1);
            if sub1.is_empty() {
                continue;
            }
            let full1 = format!("{sub_rel}/{sub1}");
            let mut existed_at_base = true;
            if status.starts_with('D') {
                if exact_case_path_exists(&sub_root, &sub1) {
                    modified.push(full1.clone());
                } else {
                    deleted.push(full1.clone());
                    sub_deleted_rel.push(sub1.clone());
                }
            } else if status.starts_with('R') {
                let sub2_opt = parts
                    .next()
                    .map(normalize_rel_path)
                    .filter(|s| !s.is_empty());
                let is_case_only_rename = sub2_opt
                    .as_deref()
                    .is_some_and(|s2| s2 != sub1 && s2.eq_ignore_ascii_case(&sub1));
                if is_case_only_rename || !exact_case_path_exists(&sub_root, &sub1) {
                    deleted.push(full1.clone());
                    sub_deleted_rel.push(sub1.clone());
                } else {
                    modified.push(full1.clone());
                }
                if let Some(sub2) = sub2_opt {
                    added.push(format!("{sub_rel}/{sub2}"));
                }
            } else if status.starts_with('A') {
                existed_at_base = false;
                added.push(full1.clone());
            } else {
                if sub_root.join(&sub1).is_dir() {
                    nested_gitlink_touched = true;
                }
                modified.push(full1.clone());
            }
            if existed_at_base
                && (is_django_marker_candidate_path(&full1)
                    || (full1.ends_with(".py") && !config.is_ignored(&full1)))
            {
                sub_check_pairs.push((full1, sub1));
            }
        }
        true
    } else {
        false
    };

    let base_indicated_django = if !diff_ok
        || nested_gitlink_touched
        || any_path_was_gitlink_at_base(&sub_root, &sub_base, "", &sub_deleted_rel)
    {
        true
    } else if sub_check_pairs.is_empty() {
        false
    } else {
        let sub_specs: Vec<String> = sub_check_pairs
            .iter()
            .map(|(_, sub_p)| format!("{sub_base}:{sub_p}"))
            .collect();
        match git_cat_file_batch_strict(&sub_root, &sub_specs) {
            Ok(blobs) => sub_check_pairs
                .iter()
                .zip(blobs)
                .any(|((full_p, _), blob_opt)| {
                    blob_opt.is_some_and(|bytes| blob_indicates_django(full_p, &bytes, config))
                }),
            Err(_) => true,
        }
    };

    if let Ok(untracked_out) = Command::new("git")
        .arg("-C")
        .arg(&sub_root)
        .args([
            "-c",
            "core.quotepath=false",
            "ls-files",
            "--others",
            "--exclude-standard",
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        && untracked_out.status.success()
    {
        for raw_line in String::from_utf8_lossy(&untracked_out.stdout).lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.ends_with('/') || trimmed.ends_with('\\') {
                continue;
            }
            let sub = normalize_rel_path(trimmed);
            if sub.is_empty() || sub_root.join(&sub).is_dir() {
                continue;
            }
            let full = format!("{sub_rel}/{sub}");
            if !is_untracked_build_or_cache_noise(&full) {
                added.push(full);
            }
        }
    }

    SubmoduleDiffResult {
        modified,
        added,
        deleted,
        exact_diff_ok: diff_ok,
        base_indicated_django,
    }
}

#[cfg(all(test, feature = "process"))]
mod staged_mode_tests {
    use super::git_staged_mode_changed_paths;
    use std::path::PathBuf;
    use std::process::Command;

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn git_staged_mode_changed_paths_fails_closed_on_error() {
        let base = std::env::temp_dir().join(format!(
            "pyrn_staged_mode_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let non_git = base.join("not_a_repo");
        let repo = base.join("repo");
        std::fs::create_dir_all(&non_git).expect("create non_git dir");
        std::fs::create_dir_all(&repo).expect("create repo dir");
        let _guard = TempDirGuard(base);

        let paths = vec!["a.txt".to_string()];
        assert!(
            git_staged_mode_changed_paths(&non_git, "HEAD", &paths).is_none(),
            "non-git directory must fail closed with None"
        );

        let init = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["init", "--quiet"])
            .output()
            .expect("spawn git init");
        assert!(init.status.success(), "git init failed");

        let commit = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["commit", "--allow-empty", "--quiet", "-m", "init"])
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("spawn git commit");
        assert!(commit.status.success(), "git commit failed");

        assert_eq!(
            git_staged_mode_changed_paths(&repo, "HEAD", &paths),
            Some(std::collections::BTreeSet::new()),
            "valid base ref with no staged mode change must return Some(empty)"
        );
        assert!(
            git_staged_mode_changed_paths(&repo, "nonexistent-ref-0000000", &paths).is_none(),
            "invalid base ref must fail closed with None"
        );
    }
}
