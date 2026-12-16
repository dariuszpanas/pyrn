//! Pure-Rust abstract tree/blob source for zero-checkout in-memory TIA evaluation.
//!
//! All core AST analysis, symbol-level dependency graph construction, and BLAKE3
//! closure hashing operate strictly over `TreeSource` (`rel_path -> &[u8]`) with no
//! direct filesystem coupling.

use std::collections::BTreeMap;

/// Pure read-only view of a repository snapshot (filesystem, git tree, or in-memory Merkle tree).
pub trait TreeSource: Sync {
    /// Sorted repository-relative POSIX paths (e.g. `src/myapp/admin.py`).
    fn paths(&self) -> &[String];

    /// Return raw bytes for a repository-relative POSIX path, if present.
    fn get(&self, rel_path: &str) -> Option<&[u8]>;

    /// Whether a repository-relative POSIX path exists in this tree.
    fn contains(&self, rel_path: &str) -> bool {
        self.get(rel_path).is_some()
    }

    /// Return the domain-separated raw content BLAKE3 digest (`DOMAIN_RAW_BLOB`) for `rel_path`,
    /// including oversized non-Python assets hashed via streaming I/O without loading full bytes
    /// into memory.
    fn raw_blob_hash(&self, rel_path: &str) -> Option<String> {
        self.get(rel_path)
            .map(|bytes| blake3_domain_hex(DOMAIN_RAW_BLOB, bytes))
    }
}

/// In-memory repository snapshot suitable for embedded adapters, CLI runs, and tests.
#[derive(Debug, Clone, Default)]
pub struct InMemoryTree {
    paths: Vec<String>,
    blobs: BTreeMap<String, Vec<u8>>,
    /// Precomputed `DOMAIN_RAW_BLOB` digests for oversized non-Python assets hashed via streaming
    /// I/O so TIA/CAS detect edits without holding multi-megabyte fixture blobs in RAM.
    streamed_hashes: BTreeMap<String, String>,
}

impl InMemoryTree {
    #[must_use]
    pub fn from_map(blobs: BTreeMap<String, Vec<u8>>) -> Self {
        let mut normalized = BTreeMap::new();
        for (k, v) in blobs {
            normalized.insert(normalize_rel_path(&k), v);
        }
        let paths = normalized.keys().cloned().collect();
        Self {
            paths,
            blobs: normalized,
            streamed_hashes: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, rel_path: impl Into<String>, bytes: Vec<u8>) {
        let key = normalize_rel_path(&rel_path.into());
        let had_path = self.blobs.contains_key(&key) || self.streamed_hashes.contains_key(&key);
        self.streamed_hashes.remove(&key);
        self.blobs.insert(key.clone(), bytes);
        if !had_path {
            if self.paths.last().is_none_or(|last| last < &key) {
                self.paths.push(key);
            } else if let Err(pos) = self.paths.binary_search(&key) {
                self.paths.insert(pos, key);
            }
        }
    }

    /// Record a precomputed `DOMAIN_RAW_BLOB` digest for an oversized non-Python asset without
    /// storing its raw bytes in memory.
    pub fn insert_streamed_hash(&mut self, rel_path: impl Into<String>, raw_hash: String) {
        let key = normalize_rel_path(&rel_path.into());
        let had_path = self.blobs.contains_key(&key) || self.streamed_hashes.contains_key(&key);
        self.blobs.remove(&key);
        self.streamed_hashes.insert(key.clone(), raw_hash);
        if !had_path {
            if self.paths.last().is_none_or(|last| last < &key) {
                self.paths.push(key);
            } else if let Err(pos) = self.paths.binary_search(&key) {
                self.paths.insert(pos, key);
            }
        }
    }

    pub fn remove(&mut self, rel_path: &str) -> Option<Vec<u8>> {
        let key = normalize_rel_path(rel_path);
        let removed_blob = self.blobs.remove(&key);
        let removed_streamed = self.streamed_hashes.remove(&key).is_some();
        if removed_blob.is_some() || removed_streamed {
            self.paths.retain(|p| p != &key);
        }
        removed_blob
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.paths.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Walk a repository root on disk, respecting `.gitignore` and skipping virtualenvs/caches,
    /// and load relevant source/test/config/asset files in parallel.
    #[cfg(feature = "fs")]
    pub fn load_from_fs(root: &std::path::Path) -> anyhow::Result<Self> {
        Ok(Self::load_fs_tree(root, false)?.0)
    }

    /// Load the tree used for cache keys and record file versions around each read.
    #[cfg(feature = "fs")]
    pub fn load_from_fs_with_versions(
        root: &std::path::Path,
    ) -> anyhow::Result<(Self, FsTreeVersions)> {
        Self::load_fs_tree(root, true)
    }

    #[cfg(feature = "fs")]
    fn load_fs_tree(
        root: &std::path::Path,
        capture_versions: bool,
    ) -> anyhow::Result<(Self, FsTreeVersions)> {
        use anyhow::Context;
        use ignore::WalkBuilder;
        use rayon::prelude::*;

        let canonical_root = root
            .canonicalize()
            .with_context(|| format!("failed to canonicalize repo root {}", root.display()))?;

        let mut candidate_paths = Vec::new();
        let mut seen_rel = std::collections::HashSet::new();
        let walker = WalkBuilder::new(&canonical_root)
            .hidden(false)
            .git_ignore(true)
            .git_global(false)
            .git_exclude(true)
            .filter_entry(|entry| {
                if entry.depth() > 0 && entry.file_name() == ".git" {
                    return false;
                }
                if !entry.file_type().is_some_and(|ft| ft.is_dir()) {
                    return true;
                }
                let name = entry.file_name().to_string_lossy();
                !should_skip_repo_dir(entry.path(), name.as_ref(), entry.depth())
            })
            .build();

        enum LoadedEntry {
            Blob(Vec<u8>),
            StreamedHash(String),
        }

        for entry in walker.flatten() {
            if !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
                continue;
            }
            let path = entry.path();
            let rel = match path.strip_prefix(&canonical_root) {
                Ok(r) => normalize_rel_path(&r.to_string_lossy()),
                Err(_) => continue,
            };
            if should_index_file(&rel) && seen_rel.insert(rel.clone()) {
                let is_python = rel.ends_with(".py") || rel.ends_with(".pyi");
                let stream_only = !is_python
                    && (is_stream_only_asset(&rel)
                        || entry
                            .metadata()
                            .map(|m| m.len() > MAX_INDEXED_ASSET_BYTES)
                            .unwrap_or(false));
                candidate_paths.push((rel, path.to_path_buf(), stream_only));
            }
        }

        // Supplement explicitly configured `testpaths` directories whose ancestor was skipped by
        // `should_skip_repo_dir` (for example `testpaths = ["build/tests"]` without `build/__init__.py`)
        // while keeping zero extra walks for normal `testpaths` (`"."`, `"tests"`, etc.).
        if let Ok(repo_cfg) = crate::config::PyrnConfig::try_load_from_dir(&canonical_root) {
            for raw_tp in &repo_cfg.testpaths {
                let norm_tp = normalize_rel_path(raw_tp);
                let norm_tp = norm_tp.trim_end_matches('/');
                if norm_tp.is_empty()
                    || norm_tp == "."
                    || norm_tp.split('/').any(|s| s == ".." || s == ".git")
                {
                    continue;
                }
                let mut cur = canonical_root.clone();
                let mut depth = 0usize;
                let mut skipped_by_default_walk = false;
                for seg in norm_tp.split('/').filter(|s| !s.is_empty() && *s != ".") {
                    cur.push(seg);
                    depth += 1;
                    if should_skip_repo_dir(&cur, seg, depth) {
                        skipped_by_default_walk = true;
                    }
                }
                if !skipped_by_default_walk || !cur.is_dir() {
                    continue;
                }
                let tp_base_depth = depth;
                let tp_walker = WalkBuilder::new(&cur)
                    .hidden(false)
                    .git_ignore(true)
                    .git_global(false)
                    .git_exclude(true)
                    .filter_entry(move |entry| {
                        if !entry.file_type().is_some_and(|ft| ft.is_dir()) {
                            return true;
                        }
                        if entry.depth() == 0 {
                            return true;
                        }
                        let name = entry.file_name().to_string_lossy();
                        !should_skip_repo_dir(
                            entry.path(),
                            name.as_ref(),
                            tp_base_depth + entry.depth(),
                        )
                    })
                    .build();
                for entry in tp_walker.flatten() {
                    if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                        continue;
                    }
                    let path = entry.path();
                    let rel = match path.strip_prefix(&canonical_root) {
                        Ok(r) => normalize_rel_path(&r.to_string_lossy()),
                        Err(_) => continue,
                    };
                    if should_index_file(&rel) && seen_rel.insert(rel.clone()) {
                        let is_python = rel.ends_with(".py") || rel.ends_with(".pyi");
                        let stream_only = !is_python
                            && (is_stream_only_asset(&rel)
                                || entry
                                    .metadata()
                                    .map(|m| m.len() > MAX_INDEXED_ASSET_BYTES)
                                    .unwrap_or(false));
                        candidate_paths.push((rel, path.to_path_buf(), stream_only));
                    }
                }
            }
        }

        // Preserve parity with Git: tracked files matched by
        // `.gitignore` (e.g. `git add -f generated/gen_mod.py` or `git add -f tests/gen/test_x.py`)
        // MUST still be indexed so TIA and CAS never miss edits to tracked files.
        for tracked_rel in load_git_tracked_rel_paths(&canonical_root) {
            if !should_index_file(&tracked_rel) || !seen_rel.insert(tracked_rel.clone()) {
                continue;
            }
            let abs = canonical_root.join(&tracked_rel);
            let Ok(meta) = std::fs::symlink_metadata(&abs) else {
                continue;
            };
            // Only index regular on-disk files (skip deleted-in-worktree entries, submodule dirs,
            // and symlinks, keeping symlinked external targets handled via dynamic taint).
            if !meta.file_type().is_file() {
                continue;
            }
            let is_python = tracked_rel.ends_with(".py") || tracked_rel.ends_with(".pyi");
            let stream_only = !is_python
                && (is_stream_only_asset(&tracked_rel) || meta.len() > MAX_INDEXED_ASSET_BYTES);
            candidate_paths.push((tracked_rel, abs, stream_only));
        }

        // Editable installs commonly leave ignored *.egg-info directories
        // beside the sources. Pluggy reads their entry points. Include only
        // those regular files in the versioned cache snapshot, so a traced
        // read gets the normal raw asset hash and post-run stability check.
        if capture_versions {
            for dir in [canonical_root.clone(), canonical_root.join("src")] {
                if dir.canonicalize().ok().as_ref() != Some(&dir) {
                    continue;
                }
                let Ok(entries) = std::fs::read_dir(dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if !name
                        .to_str()
                        .is_some_and(crate::graph::is_root_metadata_candidate_path)
                        || !entry.file_type().is_ok_and(|kind| kind.is_dir())
                    {
                        continue;
                    }
                    let path = entry.path().join("entry_points.txt");
                    if path.canonicalize().ok().as_ref() != Some(&path)
                        || !path
                            .symlink_metadata()
                            .is_ok_and(|m| m.is_file() && m.len() <= MAX_INDEXED_ASSET_BYTES)
                    {
                        continue;
                    }
                    let Ok(relative) = path.strip_prefix(&canonical_root) else {
                        continue;
                    };
                    let rel = normalize_rel_path(&relative.to_string_lossy());
                    if seen_rel.insert(rel.clone()) {
                        candidate_paths.push((rel, path, false));
                    }
                }
            }
        }
        let loaded: Vec<_> = candidate_paths
            .into_par_iter()
            .filter_map(|(rel, abs, stream_only)| {
                let before = capture_versions
                    .then(|| FsFileVersion::read(&abs))
                    .flatten();
                let data = if stream_only {
                    blake3_domain_file_hex(DOMAIN_RAW_BLOB, &abs)
                        .ok()
                        .map(LoadedEntry::StreamedHash)
                } else {
                    std::fs::read(&abs).ok().map(LoadedEntry::Blob)
                };
                let version = before.filter(|before| {
                    data.is_some() && FsFileVersion::read(&abs).as_ref() == Some(before)
                });
                (capture_versions || data.is_some()).then_some((rel, data, version))
            })
            .collect();

        let mut blobs = BTreeMap::new();
        let mut streamed_hashes = BTreeMap::new();
        let mut versions = BTreeMap::new();
        for (rel, item, version) in loaded {
            if capture_versions {
                versions.insert(rel.clone(), version);
            }
            match item {
                Some(LoadedEntry::Blob(bytes)) => {
                    blobs.insert(rel, bytes);
                }
                Some(LoadedEntry::StreamedHash(digest)) => {
                    streamed_hashes.insert(rel, digest);
                }
                None => {}
            }
        }

        let mut paths: Vec<String> = blobs
            .keys()
            .chain(streamed_hashes.keys())
            .cloned()
            .collect();
        paths.sort();
        paths.dedup();
        Ok((
            Self {
                paths,
                blobs,
                streamed_hashes,
            },
            FsTreeVersions(versions),
        ))
    }
}

/// The indexed file versions observed while taking a filesystem tree snapshot.
#[cfg(feature = "fs")]
pub struct FsTreeVersions(BTreeMap<String, Option<FsFileVersion>>);

#[cfg(feature = "fs")]
impl FsTreeVersions {
    /// Return a changed or unreadable indexed path, including paths added since the initial read.
    /// Rewalk with the same indexing rules so new inputs and changes to ignore rules are visible.
    /// Compare contents as well as versions to catch writes that preserve size and timestamps.
    pub fn first_changed_path(
        &self,
        root: &std::path::Path,
        before: &InMemoryTree,
        ignore_output: impl Fn(&str) -> bool,
    ) -> anyhow::Result<Option<String>> {
        let (after, versions) = InMemoryTree::load_from_fs_with_versions(root)?;
        for (path, version) in &self.0 {
            if (version.is_none()
                || versions.0.get(path) != Some(version)
                || before.get(path) != after.get(path)
                || before.streamed_hashes.get(path) != after.streamed_hashes.get(path))
                && !ignore_output(path)
            {
                return Ok(Some(path.clone()));
            }
        }
        Ok(versions
            .0
            .keys()
            .find(|path| !self.0.contains_key(*path) && !ignore_output(path))
            .cloned())
    }
}

#[cfg(feature = "fs")]
#[derive(PartialEq, Eq)]
struct FsFileVersion {
    len: u64,
    modified: std::time::SystemTime,
    #[cfg(windows)]
    creation_time: u64,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(unix)]
    changed: (i64, i64),
}

#[cfg(feature = "fs")]
impl FsFileVersion {
    fn read(path: &std::path::Path) -> Option<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        #[cfg(windows)]
        use std::os::windows::fs::MetadataExt;

        let metadata = std::fs::symlink_metadata(path).ok()?;
        if !metadata.is_file() {
            return None;
        }
        Some(Self {
            len: metadata.len(),
            modified: metadata.modified().ok()?,
            #[cfg(windows)]
            creation_time: metadata.creation_time(),
            #[cfg(unix)]
            identity: (metadata.dev(), metadata.ino()),
            #[cfg(unix)]
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
}

/// Return `true` if a repository directory entry should be skipped when indexing or scanning.
///
/// Always skips VCS, virtualenv, editor, and tool cache directories at any depth `> 0`.
/// Build-output directory names (`target`, `build`, `dist`, `site`, `tmp`, `artifacts`) are
/// skipped ONLY at the repository root (`depth_from_repo_root == 1`, unless they are Python
/// packages with `__init__.py`), so nested Python packages (`src/<pkg>/target/`), nested test
/// directories (`tests/target/`, `tests/site/`), and directories next to candidate-added marker
/// files (`mkdocs.yml`, `Cargo.toml`, etc.) are never silently pruned.
#[cfg(feature = "fs")]
#[must_use]
pub fn should_skip_repo_dir(
    path: &std::path::Path,
    name: &str,
    depth_from_repo_root: usize,
) -> bool {
    if depth_from_repo_root == 0 {
        return false;
    }
    if is_protected_repo_dir(name) {
        return true;
    }
    if depth_from_repo_root == 1
        && matches!(
            name,
            "site" | "dist" | "build" | "target" | "tmp" | "artifacts"
        )
    {
        return !path.join("__init__.py").is_file();
    }
    false
}

#[cfg(feature = "fs")]
pub(crate) fn is_protected_repo_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | ".venv"
            | ".venv-min"
            | "venv"
            | "node_modules"
            | "__pycache__"
            | ".pytest_cache"
            | ".pyrn-cache"
            | ".ruff_cache"
            | ".mypy_cache"
            | ".tox"
            | "htmlcov"
            | ".cache"
            | ".vault"
            | ".idea"
            | ".vscode"
    )
}

#[cfg(feature = "fs")]
fn root_has_git_ancestor(root: &std::path::Path) -> bool {
    let mut cur = Some(root);
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return true;
        }
        cur = dir.parent();
    }
    false
}

#[cfg(feature = "fs")]
fn git_compatible_root(root: &std::path::Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let s = root.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\")
            && !stripped.starts_with("UNC\\")
            && stripped.len() < 240
        {
            return std::path::PathBuf::from(stripped);
        }
    }
    root.to_path_buf()
}

/// Return repository-relative POSIX paths for Git-tracked files under `root`, so force-added
/// tracked files (`git add -f`) matching `.gitignore` are never omitted from `InMemoryTree`.
#[cfg(feature = "fs")]
fn load_git_tracked_rel_paths(root: &std::path::Path) -> Vec<String> {
    if !root_has_git_ancestor(root) {
        return Vec::new();
    }
    let git_root = git_compatible_root(root);
    let Ok(output) = std::process::Command::new("git")
        .arg("-C")
        .arg(&git_root)
        .args(["ls-files", "--cached", "-z"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .stdin(std::process::Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw in output.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let norm = normalize_rel_path(&String::from_utf8_lossy(raw));
        if !norm.is_empty() {
            out.push(norm);
        }
    }
    out
}

/// Type alias matching the filesystem-loaded `TreeSource` name expected by host consumers.
#[cfg(feature = "fs")]
pub type FsTreeSource = InMemoryTree;

impl TreeSource for InMemoryTree {
    fn paths(&self) -> &[String] {
        &self.paths
    }

    fn get(&self, rel_path: &str) -> Option<&[u8]> {
        self.blobs.get(rel_path).map(Vec::as_slice)
    }

    fn contains(&self, rel_path: &str) -> bool {
        self.blobs.contains_key(rel_path) || self.streamed_hashes.contains_key(rel_path)
    }

    fn raw_blob_hash(&self, rel_path: &str) -> Option<String> {
        if let Some(digest) = self.streamed_hashes.get(rel_path) {
            return Some(digest.clone());
        }
        self.blobs
            .get(rel_path)
            .map(|bytes| blake3_domain_hex(DOMAIN_RAW_BLOB, bytes))
    }
}

/// Normalize path separators to POSIX `/`, collapse duplicate `/` separators, and strip `.`
/// path segments (`./`, `/./`, trailing `/.`) while preserving `..` segments fail-closed.
#[must_use]
pub fn normalize_rel_path(path: &str) -> String {
    if path == "." {
        return ".".to_string();
    }
    if !path.contains('\\')
        && !path.contains("//")
        && !path.starts_with("./")
        && !path.contains("/./")
        && !path.ends_with("/.")
    {
        return path.to_string();
    }
    let s = path.replace('\\', "/");
    let leading_slash = s.starts_with('/');
    let trailing_slash = s.len() > 1 && s.ends_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return if leading_slash {
            "/".to_string()
        } else {
            String::new()
        };
    }
    let mut out = String::with_capacity(s.len());
    if leading_slash {
        out.push('/');
    }
    out.push_str(&parts.join("/"));
    if trailing_slash {
        out.push('/');
    }
    out
}

/// Maximum byte size for non-Python repository assets loaded verbatim into `InMemoryTree::blobs`.
/// Larger non-Python assets are hashed via streaming I/O into `streamed_hashes` so TIA and CAS
/// detect edits and deletions without retaining multi-megabyte fixture blobs in memory.
pub const MAX_INDEXED_ASSET_BYTES: u64 = 4 * 1024 * 1024;

/// Filter deciding which repository files are indexed into `InMemoryTree::load_from_fs`.
///
/// Indexes all non-ignored Python and non-Python repo files (including root-level files such as
/// `VERSION`, `config.ini`, `schema.sql`, `.env.example`, `alembic.ini`, `CHANGELOG.md`,
/// `requirements.txt`, `templates/`, flat package data files, and native/binary assets via
/// streaming BLAKE3) while excluding VCS/cache/venv paths, Python bytecode (`.pyc`/`.pyo`),
/// coverage outputs, and OS metadata files.
#[must_use]
pub fn should_index_file(rel: &str) -> bool {
    if rel.is_empty() {
        return false;
    }

    // Reject files inside VCS, cache, or virtualenv directory segments (defense-in-depth when
    // `should_index_file` is called outside `WalkBuilder`'s `should_skip_repo_dir` filter).
    let mut segments = rel.split('/').peekable();
    while let Some(seg) = segments.next() {
        if segments.peek().is_some()
            && matches!(
                seg,
                ".git"
                    | ".venv"
                    | ".venv-min"
                    | "venv"
                    | "node_modules"
                    | "__pycache__"
                    | ".pytest_cache"
                    | ".pyrn-cache"
                    | ".ruff_cache"
                    | ".mypy_cache"
                    | ".tox"
                    | "htmlcov"
                    | ".cache"
                    | ".vault"
                    | ".idea"
                    | ".vscode"
            )
        {
            return false;
        }
    }

    let file_name = rel.rsplit('/').next().unwrap_or(rel);
    if file_name.is_empty() || file_name == ".git" {
        return false;
    }
    if rel.ends_with(".py") || rel.ends_with(".pyi") {
        return true;
    }

    // Skip linked-worktree/submodule `.git` gitlink files, OS metadata, and transient Python
    // coverage / bytecode outputs; non-ignored repository fixtures (including `.tmp`, `.swp`, or
    // binary files) remain indexed so explicit test reads never suffer stale cache hits or missed
    // tree diffs.
    if matches!(
        file_name,
        ".DS_Store" | "Thumbs.db" | "desktop.ini" | ".coverage"
    ) || file_name.starts_with(".coverage.")
    {
        return false;
    }

    let lower = file_name.to_ascii_lowercase();
    !(lower.ends_with(".pyc") || lower.ends_with(".pyo"))
}

/// Return `true` for binary/native/archive/compiled asset extensions that should be
/// fingerprinted via streaming BLAKE3 I/O (`streamed_hashes`) without loading raw bytes
/// into memory.
#[must_use]
pub fn is_stream_only_asset(rel: &str) -> bool {
    let file_name = rel.rsplit('/').next().unwrap_or(rel);
    let lower = file_name.to_ascii_lowercase();
    if lower.split_once(".so.").is_some_and(|(_, tail)| {
        !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    }) {
        return true;
    }
    lower.ends_with(".so")
        || lower.ends_with(".dll")
        || lower.ends_with(".dylib")
        || lower.ends_with(".pyd")
        || lower.ends_with(".exe")
        || lower.ends_with(".o")
        || lower.ends_with(".obj")
        || lower.ends_with(".a")
        || lower.ends_with(".lib")
        || lower.ends_with(".class")
        || lower.ends_with(".jar")
        || lower.ends_with(".whl")
        || lower.ends_with(".wasm")
        || lower.ends_with(".zip")
        || lower.ends_with(".tar")
        || lower.ends_with(".gz")
        || lower.ends_with(".bz2")
        || lower.ends_with(".xz")
        || lower.ends_with(".zst")
        || lower.ends_with(".7z")
}

/// Compute a domain-separated 64-hex BLAKE3 digest.
#[must_use]
pub fn blake3_domain_hex(domain: &str, data: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(data);
    hasher.finalize().to_hex().to_string()
}

/// Compute the exact same domain-separated 64-hex BLAKE3 digest as [`blake3_domain_hex`] by
/// streaming a file in fixed-size chunks without loading it into memory.
#[cfg(feature = "fs")]
pub fn blake3_domain_file_hex(domain: &str, path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

#[cfg(feature = "fs")]
fn clean_fs_path(path: std::path::PathBuf) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return std::path::PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return std::path::PathBuf::from(rest);
        }
    }
    path
}

#[cfg(feature = "fs")]
fn lexically_clean_fs_path(path: &std::path::Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut out = std::path::PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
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

#[cfg(feature = "fs")]
fn resolve_via_existing_fs_ancestor(path: &std::path::Path) -> std::path::PathBuf {
    use std::path::Component;
    let comps: Vec<Component<'_>> = path.components().collect();
    let mut split_idx = comps.len();
    while split_idx > 0 {
        let prefix: std::path::PathBuf = comps[..split_idx].iter().collect();
        if let Ok(canon_prefix) = std::fs::canonicalize(&prefix) {
            let mut base = clean_fs_path(canon_prefix);
            for comp in &comps[split_idx..] {
                base.push(comp.as_os_str());
            }
            return lexically_clean_fs_path(&base);
        }
        split_idx -= 1;
    }
    lexically_clean_fs_path(&clean_fs_path(path.to_path_buf()))
}

#[cfg(feature = "fs")]
fn strip_repo_root_rel(
    root_canon: &std::path::Path,
    candidate: &std::path::Path,
) -> Option<String> {
    if let Ok(rel) = candidate.strip_prefix(root_canon) {
        let clean = normalize_rel_path(&rel.to_string_lossy())
            .trim_end_matches('/')
            .to_string();
        if clean == "." {
            return None;
        }
        return (!clean.is_empty()).then_some(clean);
    }
    // Handle case-insensitive root prefixes on Windows/macOS/case-insensitive mounts when the
    // candidate path resolves into the canonical repository root.
    let root_str = root_canon
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    let cand_str = candidate
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    let root_low = root_str.to_lowercase();
    for (slash_idx, _) in cand_str.match_indices('/') {
        let cand_root = &cand_str[..slash_idx];
        if cand_root.to_lowercase() != root_low {
            continue;
        }
        let cand_root_probe = if cand_root.ends_with(':') {
            &cand_str[..=slash_idx]
        } else {
            cand_root
        };
        if std::fs::symlink_metadata(cand_root_probe).is_ok_and(|_| {
            std::fs::canonicalize(cand_root_probe)
                .map(clean_fs_path)
                .is_ok_and(|c| c == root_canon)
        }) {
            let tail = normalize_rel_path(&cand_str[slash_idx + 1..])
                .trim_end_matches('/')
                .to_string();
            if !tail.is_empty() {
                return Some(tail);
            }
        }
    }
    None
}

#[cfg(feature = "fs")]
fn resolve_exact_on_disk_casing(root_canon: &std::path::Path, rel: &str) -> String {
    let mut cur = root_canon.to_path_buf();
    let mut resolved_segs: Vec<String> = Vec::new();
    let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    for (idx, &seg) in segs.iter().enumerate() {
        let next_probe = cur.join(seg);
        if std::fs::symlink_metadata(&next_probe).is_err() {
            // Segment does not exist on disk (even case-insensitively on case-insensitive FS):
            // preserve remaining segments verbatim so case-sensitive deletions stay untouched.
            for &rem in &segs[idx..] {
                resolved_segs.push(rem.to_string());
            }
            return resolved_segs.join("/");
        }
        let mut matched_exact: Option<String> = None;
        let mut matched_ci: Option<String> = None;
        let seg_low = seg.to_lowercase();
        if let Ok(entries) = std::fs::read_dir(&cur) {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let Some(name_str) = fname.to_str() else {
                    continue;
                };
                if name_str == seg {
                    matched_exact = Some(name_str.to_string());
                    break;
                }
                if matched_ci.is_none() && name_str.to_lowercase() == seg_low {
                    matched_ci = Some(name_str.to_string());
                }
            }
        }
        let chosen = matched_exact
            .or(matched_ci)
            .unwrap_or_else(|| seg.to_string());
        cur.push(&chosen);
        resolved_segs.push(chosen);
    }
    resolved_segs.join("/")
}

/// Normalize an explicit `--changed` path relative to `project_root` (collapsing `\`, `//`, `/./`,
/// stripping `project_root` or `cwd` prefixes, and resolving exact on-disk casing on
/// case-insensitive filesystems).
#[cfg(feature = "fs")]
#[must_use]
pub fn normalize_changed_path_for_repo(
    project_root: &std::path::Path,
    cwd: Option<&std::path::Path>,
    raw: &str,
    tree: &dyn TreeSource,
) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let root_canon = clean_fs_path(
        std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let raw_path = std::path::Path::new(trimmed);
    let mut norm = if raw_path.is_absolute() {
        let cleaned = clean_fs_path(raw_path.to_path_buf());
        let lexical = lexically_clean_fs_path(&cleaned);
        let uncollapsed_target = resolve_via_existing_fs_ancestor(&cleaned);
        let lexical_same_target = resolve_via_existing_fs_ancestor(&lexical) == uncollapsed_target;
        if uncollapsed_target == root_canon && (!lexical_same_target || lexical == root_canon) {
            String::new()
        } else {
            lexical_same_target
                .then(|| strip_repo_root_rel(&root_canon, &lexical))
                .flatten()
                .or_else(|| strip_repo_root_rel(&root_canon, &uncollapsed_target))
                .unwrap_or_else(|| {
                    normalize_rel_path(trimmed)
                        .trim_end_matches('/')
                        .to_string()
                })
        }
    } else {
        let raw_rel = normalize_rel_path(trimmed);
        let direct_lex = lexically_clean_fs_path(std::path::Path::new(&raw_rel));
        let direct = normalize_rel_path(&direct_lex.to_string_lossy())
            .trim_end_matches('/')
            .to_string();
        let starts_parent = direct == ".." || direct.starts_with("../");
        let root_raw = root_canon.join(&raw_rel);
        let root_uncollapsed = resolve_via_existing_fs_ancestor(&root_raw);
        let root_cand = if !starts_parent
            && !direct.is_empty()
            && resolve_via_existing_fs_ancestor(&root_canon.join(&direct)) == root_uncollapsed
        {
            Some(direct.clone())
        } else {
            strip_repo_root_rel(&root_canon, &root_uncollapsed)
        };
        if let Some(ref cand) = root_cand
            && (tree.raw_blob_hash(cand).is_some()
                || std::fs::symlink_metadata(root_canon.join(cand)).is_ok())
        {
            cand.clone()
        } else if let Some(cwd_dir) = cwd {
            let cwd_clean = clean_fs_path(
                std::fs::canonicalize(cwd_dir).unwrap_or_else(|_| cwd_dir.to_path_buf()),
            );
            if cwd_clean != root_canon {
                let cwd_raw = cwd_clean.join(&raw_rel);
                let joined = lexically_clean_fs_path(&cwd_raw);
                let cwd_uncollapsed = resolve_via_existing_fs_ancestor(&cwd_raw);
                let cwd_lex_same = resolve_via_existing_fs_ancestor(&joined) == cwd_uncollapsed;
                if let Some(from_cwd) = cwd_lex_same
                    .then(|| strip_repo_root_rel(&root_canon, &joined))
                    .flatten()
                    .or_else(|| strip_repo_root_rel(&root_canon, &cwd_uncollapsed))
                {
                    if starts_parent
                        || root_canon.starts_with(&cwd_clean)
                        || tree.raw_blob_hash(&from_cwd).is_some()
                        || std::fs::symlink_metadata(root_canon.join(&from_cwd)).is_ok()
                    {
                        from_cwd
                    } else {
                        root_cand.unwrap_or(direct)
                    }
                } else {
                    root_cand.unwrap_or(direct)
                }
            } else {
                root_cand.unwrap_or(direct)
            }
        } else {
            root_cand.unwrap_or(direct)
        }
    };

    if norm == "." {
        return String::new();
    }
    if !norm.is_empty() && tree.raw_blob_hash(&norm).is_none() {
        norm = resolve_exact_on_disk_casing(&root_canon, &norm);
    }
    norm
}

/// Resolve an explicit `--changed` path to a [`crate::graph::ChangedFileSpec`], checking both the
/// indexed [`TreeSource`] and on-disk `symlink_metadata` so existing gitignored or unindexed files
/// are never misclassified as `ChangedSymbols::Deleted`.
#[cfg(feature = "fs")]
#[must_use]
pub fn resolve_changed_file_spec_for_repo(
    project_root: &std::path::Path,
    cwd: Option<&std::path::Path>,
    raw: &str,
    tree: &dyn TreeSource,
) -> crate::graph::ChangedFileSpec {
    let norm = normalize_changed_path_for_repo(project_root, cwd, raw, tree);
    if tree.raw_blob_hash(&norm).is_some() {
        return crate::graph::ChangedFileSpec::all(&norm);
    }
    let root_canon = clean_fs_path(
        std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    if !norm.is_empty() && std::fs::symlink_metadata(root_canon.join(&norm)).is_ok() {
        crate::graph::ChangedFileSpec::all(&norm)
    } else {
        crate::graph::ChangedFileSpec::deleted(&norm)
    }
}

/// Domain prefix for raw file content blobs.
pub const DOMAIN_RAW_BLOB: &str = "pyrn.blob.raw.v1";
/// Domain prefix for AST-canonicalized Python files (comment/whitespace invariant).
pub const DOMAIN_AST_BLOB: &str = "pyrn.blob.ast.v3";
/// Domain prefix for AST-canonicalized top-level symbols.
pub const DOMAIN_AST_SYMBOL: &str = "pyrn.symbol.ast.v3";
/// Domain prefix for AST-canonicalized module preambles.
pub const DOMAIN_AST_PREAMBLE: &str = "pyrn.preamble.ast.v3";
/// Domain prefix for per-test content-addressed cache keys.
pub const DOMAIN_TEST_KEY: &str = "pyrn.test-key.v3";
/// Domain prefix for per-file empty-collection content-addressed cache keys.
pub const DOMAIN_COLLECTION_KEY: &str = "pyrn.collection-key.v3";
/// Domain prefix for environment fingerprint.
pub const DOMAIN_ENV_FP: &str = "pyrn.env-fp.v1";
/// Domain prefix for project fingerprint.
pub const DOMAIN_PROJECT_FP: &str = "pyrn.project-fp.v1";
