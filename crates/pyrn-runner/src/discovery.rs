//! Fast Rust test discovery, static resource-affinity classification,
//! BLAKE3 schema/code epoch fingerprinting, and content-hash + deletion invalidation.

use crate::isolation::clean_canonical_path;
use crate::protocol::ResourceLane;
use anyhow::{Context, Result, bail};
use pyrn_core::config::PyrnConfig;
use pyrn_core::tree::normalize_rel_path;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use walkdir::WalkDir;

/// Discovered Python test file with static affinity and weight heuristics.
#[derive(Clone, Debug)]
pub struct DiscoveredFile {
    /// Repository-relative POSIX path (e.g. `tests/unit/test_settings.py`).
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub lane: ResourceLane,
    pub estimated_tests: usize,
    pub line_count: usize,
    pub has_module_fixture: bool,
}

const DB_INDICATORS: &[&str] = &[
    "django_db",
    "transactional_db",
    "django_db_reset_sequences",
    "django_db_serialized_rollback",
    "admin_client",
    "admin_user",
    "live_server",
    "MigrationExecutor",
    "TransactionTestCase",
    "TestCase)",
    "(TestCase",
    "(db)",
    "(db,",
    ", db)",
    ", db,",
    "db:",
];

const MODULE_FIXTURE_INDICATORS: &[&str] = &[
    "scope=\"module\"",
    "scope='module'",
    "scope=\"package\"",
    "scope='package'",
    "def setup_module",
    "def teardown_module",
    "def setUpModule",
    "def tearDownModule",
];

const STRICT_MODULE_HOOK_INDICATORS: &[&str] = &[
    "scope=\"package\"",
    "scope='package'",
    "def setup_module",
    "def teardown_module",
    "def setUpModule",
    "def tearDownModule",
];

const BLOCKING_IO_INDICATORS: &[&str] = &[
    "time.sleep(",
    "asyncio.sleep(",
    "requests.",
    "httpx.",
    "aiohttp",
    "urllib.request",
    "subprocess.",
    "socket.",
    "psycopg",
    "pymysql",
    "redis.",
    "testcontainers",
    "grpc.",
];

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FileHints {
    pub has_strict_module_hook: bool,
    pub has_blocking_io: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct ProjectWorkloadHints {
    pub file_count: usize,
    pub io_heavy_files: usize,
    pub cold_work_ms: f64,
    pub is_auto_mode: Option<bool>,
    pub planned_auto_workers: Option<usize>,
}

const MAX_CACHED_FILE_HINTS: usize = 8192;
const MAX_CACHED_PROJECT_HINTS: usize = 128;

fn file_hints_cache() -> &'static RwLock<HashMap<PathBuf, FileHints>> {
    static CACHE: OnceLock<RwLock<HashMap<PathBuf, FileHints>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn project_hints_cache() -> &'static RwLock<HashMap<PathBuf, ProjectWorkloadHints>> {
    static CACHE: OnceLock<RwLock<HashMap<PathBuf, ProjectWorkloadHints>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn detect_file_hints(content: &str) -> FileHints {
    let has_strict_module_hook = STRICT_MODULE_HOOK_INDICATORS
        .iter()
        .any(|pat| content.contains(pat));
    let has_blocking_io = BLOCKING_IO_INDICATORS
        .iter()
        .any(|pat| content.contains(pat))
        || (content.contains("from time import") && content.contains("sleep("));
    FileHints {
        has_strict_module_hook,
        has_blocking_io,
    }
}

fn record_file_hints(entries: &[(PathBuf, FileHints)]) {
    if let Ok(mut guard) = file_hints_cache().write() {
        if guard.len() + entries.len() > MAX_CACHED_FILE_HINTS {
            guard.clear();
        }
        for (path, hints) in entries {
            guard.insert(path.clone(), *hints);
        }
    }
}

pub(crate) fn record_project_workload_hints(root_canon: PathBuf, hints: ProjectWorkloadHints) {
    if let Ok(mut guard) = project_hints_cache().write() {
        if guard.len() >= MAX_CACHED_PROJECT_HINTS {
            guard.clear();
        }
        guard.insert(root_canon, hints);
    }
}

pub(crate) fn get_project_workload_hints(project_root: &Path) -> Option<ProjectWorkloadHints> {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    project_hints_cache()
        .read()
        .ok()
        .and_then(|g| g.get(&root_canon).cloned())
}

pub(crate) fn set_project_auto_mode(project_root: &Path, is_auto: bool) {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    if let Ok(mut guard) = project_hints_cache().write()
        && let Some(entry) = guard.get_mut(&root_canon)
    {
        entry.is_auto_mode = Some(is_auto);
        if !is_auto {
            entry.planned_auto_workers = None;
        }
    }
}

pub(crate) fn record_project_auto_plan_for_files(files: &[DiscoveredFile], auto_workers: usize) {
    let Some(first) = files.first() else {
        return;
    };
    let Ok(mut guard) = project_hints_cache().write() else {
        return;
    };
    let best_root = guard
        .keys()
        .filter(|root| first.abs_path.starts_with(root))
        .max_by_key(|root| root.as_os_str().len())
        .cloned();
    if let Some(root) = best_root
        && let Some(entry) = guard.get_mut(&root)
        && entry.is_auto_mode == Some(true)
    {
        entry.planned_auto_workers = Some(auto_workers);
    }
}

pub(crate) fn project_is_auto_mode_for_files(files: &[DiscoveredFile]) -> bool {
    let Some(first) = files.first() else {
        return false;
    };
    let Ok(guard) = project_hints_cache().read() else {
        return false;
    };
    guard
        .iter()
        .filter(|(root, _)| first.abs_path.starts_with(root))
        .max_by_key(|(root, _)| root.as_os_str().len())
        .is_some_and(|(_, entry)| entry.is_auto_mode == Some(true))
}

fn lookup_file_hints(path: &Path) -> FileHints {
    if let Ok(guard) = file_hints_cache().read()
        && let Some(&hints) = guard.get(path)
    {
        return hints;
    }
    let Ok(bytes) = fs::read(path) else {
        return FileHints::default();
    };
    let content = String::from_utf8_lossy(&bytes);
    detect_file_hints(&content)
}

/// Returns `true` if `path` defines imperative module hooks (`setUpModule`, `tearDownModule`,
/// `setup_module`, `teardown_module`) or a `scope="package"` fixture that must never be split
/// across parallel shards.
#[must_use]
pub fn has_strict_module_hook(path: &Path) -> bool {
    lookup_file_hints(path).has_strict_module_hook
}

pub(crate) fn file_has_blocking_io(path: &Path) -> bool {
    lookup_file_hints(path).has_blocking_io
}

/// Normalize path to forward-slash repository-relative string.
#[must_use]
pub fn to_rel_posix(project_root: &Path, abs_path: &Path) -> String {
    let rel = abs_path.strip_prefix(project_root).unwrap_or(abs_path);
    rel.to_string_lossy().replace('\\', "/")
}

/// Normalize CLI/caller `--ignore` paths relative to `project_root` (preserving relative POSIX
/// paths and resolving absolute paths inside `project_root` to repository-relative POSIX strings).
#[must_use]
pub fn normalize_ignore_entries(project_root: &Path, raw_ignores: &[String]) -> Vec<String> {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    raw_ignores
        .iter()
        .filter_map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            let p = Path::new(trimmed);
            if p.is_absolute() {
                let canon =
                    clean_canonical_path(fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
                Some(to_rel_posix(&root_canon, &canon))
            } else {
                Some(normalize_rel_path(trimmed))
            }
        })
        .collect()
}

/// Resolved representation of CLI/runner target specifications (`file`, `dir`, or `file::nodeid`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedTargets {
    /// Filesystem targets (files or directories) to discover tests from.
    pub file_targets: Vec<String>,
    /// Per-file nodeid filters derived from `file::nodeid` targets.
    ///
    /// Only files targeted exclusively via `file::nodeid` appear here. If a file is also
    /// targeted directly as a whole file or lies inside a targeted directory, the union selects
    /// the whole file and no restriction is recorded here.
    pub explicit_nodeids_by_file: BTreeMap<String, Vec<String>>,
    /// Files explicitly targeted as whole files (repo-relative POSIX paths).
    pub whole_files: BTreeSet<String>,
    /// Directories explicitly targeted (repo-relative POSIX paths; `""` means repository root).
    pub whole_dirs: BTreeSet<String>,
}

impl ResolvedTargets {
    /// Returns `true` if no explicit targets were supplied (default `testpaths` apply).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.file_targets.is_empty()
    }

    /// Returns `true` if `rel_file` matches the resolved explicit targets (or if no explicit
    /// targets were supplied).
    #[must_use]
    pub fn matches_file(&self, rel_file: &str) -> bool {
        if self.is_empty() {
            return true;
        }
        let norm = normalize_rel_path(rel_file);
        if self.whole_files.contains(&norm) || self.explicit_nodeids_by_file.contains_key(&norm) {
            return true;
        }
        self.whole_dirs.iter().any(|dir| {
            let trimmed = dir.trim_end_matches('/');
            trimmed.is_empty()
                || trimmed == "."
                || norm == trimmed
                || norm.starts_with(&format!("{trimmed}/"))
        })
    }

    /// Returns `true` if a static AST base `nodeid` in `file_path` is covered by the resolved
    /// targets for CAS lookup/seeding.
    ///
    /// Parametrized-slice selectors (containing `[`) intentionally return `false` unless another
    /// non-parametrized selector in the same file covers the full family, ensuring partial
    /// parametrized runs never poison or misreport full-family CAS cache entries.
    #[must_use]
    pub fn allows_static_nodeid(&self, file_path: &str, static_nodeid: &str) -> bool {
        let norm = normalize_rel_path(file_path);
        let Some(selectors) = self.explicit_nodeids_by_file.get(&norm) else {
            return true;
        };
        selectors
            .iter()
            .any(|sel| !sel.contains('[') && nodeid_matches_selector(static_nodeid, sel))
    }

    /// Returns `true` if a dynamically observed base nodeid in `file_path` overlaps the resolved
    /// targets for that file.
    #[must_use]
    pub fn matches_dynamic_base(&self, file_path: &str, dynamic_base: &str) -> bool {
        let norm = normalize_rel_path(file_path);
        let Some(selectors) = self.explicit_nodeids_by_file.get(&norm) else {
            return true;
        };
        selectors.iter().any(|sel| {
            nodeid_matches_selector(dynamic_base, sel) || nodeid_matches_selector(sel, dynamic_base)
        })
    }

    /// Combine discovered files, resolved target `::nodeid` filters, and an optional caller-supplied
    /// `explicit_nodeids_by_file` allowlist into `(selected_files, per_file_nodeid_filters)`.
    ///
    /// Files present in `selected_files` without an entry in `per_file_nodeid_filters` run as whole
    /// files; files with an entry run only those nodeid selectors.
    #[must_use]
    pub fn filter_discovered_files(
        &self,
        files: Vec<DiscoveredFile>,
        caller_explicit: Option<&BTreeMap<String, Vec<String>>>,
    ) -> (Vec<DiscoveredFile>, BTreeMap<String, Vec<String>>) {
        let mut selected = Vec::with_capacity(files.len());
        let mut filters = BTreeMap::new();

        for f in files {
            let target_sels = self.explicit_nodeids_by_file.get(&f.rel_path);
            let caller_sels = match caller_explicit {
                Some(map) => match map.get(&f.rel_path) {
                    Some(v) if !v.is_empty() => Some(v),
                    _ => continue,
                },
                None => None,
            };

            match (target_sels, caller_sels) {
                (None, None) => selected.push(f),
                (Some(t), None) => {
                    if !t.is_empty() {
                        filters.insert(f.rel_path.clone(), t.clone());
                        selected.push(f);
                    }
                }
                (None, Some(c)) => {
                    filters.insert(f.rel_path.clone(), c.clone());
                    selected.push(f);
                }
                (Some(t), Some(c)) => {
                    let merged = intersect_nodeid_selectors(t, c);
                    if !merged.is_empty() {
                        filters.insert(f.rel_path.clone(), merged);
                        selected.push(f);
                    }
                }
            }
        }

        (selected, filters)
    }
}

/// Return `true` if a pytest `nodeid` (or static base nodeid) is selected by `selector`.
///
/// Matches:
/// - Exact match: `tests/test_a.py::test_one` matches `tests/test_a.py::test_one`
/// - Parametrized item against base selector: `tests/test_a.py::test_one[p1]` matches `tests/test_a.py::test_one`
/// - Class/collector prefix: `tests/test_a.py::TestCls::test_m[p1]` matches `tests/test_a.py::TestCls`
#[must_use]
pub fn nodeid_matches_selector(nodeid: &str, selector: &str) -> bool {
    if nodeid == selector {
        return true;
    }
    if let Some((base, _)) = nodeid.split_once('[')
        && base == selector
    {
        return true;
    }
    nodeid
        .strip_prefix(selector)
        .is_some_and(|rest| rest.starts_with("::"))
}

/// Intersect two sets of hierarchical pytest nodeid selectors for the same file, keeping the
/// narrower matching selector(s) in deterministic deduplicated order.
#[must_use]
pub fn intersect_nodeid_selectors(target_sels: &[String], caller_sels: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for c in caller_sels {
        if target_sels.iter().any(|t| nodeid_matches_selector(c, t)) && seen.insert(c.clone()) {
            out.push(c.clone());
        }
    }
    for t in target_sels {
        if caller_sels.iter().any(|c| nodeid_matches_selector(t, c)) && seen.insert(t.clone()) {
            out.push(t.clone());
        }
    }
    out
}

/// Intersect an optional existing per-file allowlist with another per-file allowlist (such as
/// persisted `--lf` last-failed nodeids), preserving only overlapping files and narrower selectors.
#[must_use]
pub fn merge_explicit_allowlists(
    existing: Option<&BTreeMap<String, Vec<String>>>,
    overlay: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, Vec<String>> {
    match existing {
        None => overlay.clone(),
        Some(base) => {
            let mut merged = BTreeMap::new();
            for (file, base_sels) in base {
                if let Some(overlay_sels) = overlay.get(file) {
                    let inter = intersect_nodeid_selectors(overlay_sels, base_sels);
                    if !inter.is_empty() {
                        merged.insert(file.clone(), inter);
                    }
                }
            }
            merged
        }
    }
}

/// Parse and validate explicit target arguments (`file`, `dir`, or `file::nodeid`) against
/// `project_root`.
///
/// Empty `targets` returns an empty [`ResolvedTargets`] (signaling default `config.testpaths`).
/// Non-empty `targets` fail fast with an error if any target path does not exist on disk or uses
/// a malformed `::nodeid` selector.
pub fn resolve_targets(project_root: &Path, targets: &[String]) -> Result<ResolvedTargets> {
    if targets.is_empty() {
        return Ok(ResolvedTargets::default());
    }

    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );

    let mut file_targets = Vec::new();
    let mut seen_file_targets = BTreeSet::new();
    let mut raw_nodeids_by_file: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut whole_files = BTreeSet::new();
    let mut whole_dirs = BTreeSet::new();

    for raw in targets {
        if raw.trim().is_empty() {
            bail!("invalid empty test target");
        }
        let (raw_path, selector_opt) = match raw.split_once("::") {
            Some((path_part, sel_part)) => (path_part, Some(sel_part)),
            None => (raw.as_str(), None),
        };
        if raw_path.trim().is_empty() {
            bail!("invalid target '{raw}': missing test file path before '::'");
        }
        if let Some(selector) = selector_opt {
            let base_sel = selector.split('[').next().unwrap_or(selector);
            if selector.trim().is_empty()
                || base_sel.is_empty()
                || base_sel.split("::").any(|seg| seg.trim().is_empty())
            {
                bail!("invalid target '{raw}': empty nodeid selector after '::'");
            }
        }

        let p = PathBuf::from(raw_path);
        let full = if p.is_absolute() {
            p
        } else {
            project_root.join(&p)
        };
        if !full.exists() {
            bail!("target path does not exist: '{raw_path}'");
        }

        let canon = clean_canonical_path(
            fs::canonicalize(&full).with_context(|| format!("resolve target path '{raw_path}'"))?,
        );
        let is_inside_root = canon.strip_prefix(&root_canon).is_ok();
        let rel = to_rel_posix(&root_canon, &canon);

        if canon.is_dir() {
            if selector_opt.is_some() {
                bail!(
                    "invalid nodeid target '{raw}': '{raw_path}' is a directory, expected a Python test file"
                );
            }
            whole_dirs.insert(rel.clone());
            let target_str = if rel.is_empty() {
                ".".to_owned()
            } else {
                rel.clone()
            };
            if seen_file_targets.insert(target_str.clone()) {
                file_targets.push(target_str);
            }
        } else if canon.is_file() {
            if let Some(selector) = selector_opt {
                if canon.extension().and_then(|e| e.to_str()) != Some("py") {
                    bail!("invalid nodeid target '{raw}': '{raw_path}' is not a Python (.py) file");
                }
                if !is_inside_root {
                    bail!(
                        "invalid nodeid target '{raw}': target file must be inside the repository root"
                    );
                }
                let canonical_nodeid = format!("{rel}::{selector}");
                let entry = raw_nodeids_by_file.entry(rel.clone()).or_default();
                if !entry.contains(&canonical_nodeid) {
                    entry.push(canonical_nodeid);
                }
                if seen_file_targets.insert(rel.clone()) {
                    file_targets.push(rel);
                }
            } else {
                whole_files.insert(rel.clone());
                if seen_file_targets.insert(rel.clone()) {
                    file_targets.push(rel);
                }
            }
        } else {
            bail!("target path is neither a file nor a directory: '{raw_path}'");
        }
    }

    let mut explicit_nodeids_by_file = BTreeMap::new();
    for (file_rel, nodeids) in raw_nodeids_by_file {
        let covered_by_whole = whole_files.contains(&file_rel)
            || whole_dirs.iter().any(|dir| {
                let trimmed = dir.trim_end_matches('/');
                trimmed.is_empty()
                    || trimmed == "."
                    || file_rel == trimmed
                    || file_rel.starts_with(&format!("{trimmed}/"))
            });
        if !covered_by_whole {
            explicit_nodeids_by_file.insert(file_rel, nodeids);
        }
    }

    Ok(ResolvedTargets {
        file_targets,
        explicit_nodeids_by_file,
        whole_files,
        whole_dirs,
    })
}

/// Optional CLI/config overrides applied during Rust test discovery.
#[derive(Clone, Debug, Default)]
pub struct DiscoveryOptions<'a> {
    /// Explicit pytest config file (`-c <path>` / `--config-file=<path>`).
    pub config_file: Option<&'a Path>,
    /// Extra passthrough pytest CLI arguments (inspected for `-c`, `-o`, `--doctest-modules`).
    pub extra_pytest_args: &'a [String],
    /// Force `--doctest-modules` file discovery (include non-`test_*.py` `.py` modules).
    pub doctest_modules: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct EffectiveDiscoveryConfig {
    pub(crate) config: PyrnConfig,
    pub(crate) doctest_modules: bool,
    pub(crate) explicit_testpaths: bool,
}

fn read_text_lossy(path: &Path) -> Option<String> {
    fs::read(path)
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

fn split_shell_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if ch == '\\'
                    && q == '"'
                    && let Some(&next) = chars.peek()
                    && (next == '"' || next == '\\')
                {
                    cur.push(chars.next().unwrap_or(ch));
                } else {
                    cur.push(ch);
                }
            }
            None => match ch {
                '\'' | '"' => quote = Some(ch),
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(ch),
            },
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn split_ini_values(raw: &str) -> Vec<String> {
    raw.split(|c: char| c.is_whitespace() || c == ',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_ini_section_entries(text: &str, target_section: &str) -> Option<BTreeMap<String, String>> {
    let mut in_section = false;
    let mut found = false;
    let mut entries = BTreeMap::<String, String>::new();
    let mut current_key: Option<String> = None;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let sec = trimmed[1..trimmed.len() - 1].trim();
            in_section = sec == target_section;
            if in_section {
                found = true;
            }
            current_key = None;
            continue;
        }
        if !in_section {
            continue;
        }
        let is_continuation = raw_line.starts_with(' ') || raw_line.starts_with('\t');
        if is_continuation && let Some(ref key) = current_key {
            if let Some(existing) = entries.get_mut(key) {
                if !existing.is_empty() {
                    existing.push(' ');
                }
                existing.push_str(trimmed);
            }
            continue;
        }
        let sep_pos = raw_line.find('=').or_else(|| raw_line.find(':'));
        if let Some(pos) = sep_pos {
            let key = raw_line[..pos].trim().to_ascii_lowercase();
            let val = raw_line[pos + 1..].trim().to_owned();
            if !key.is_empty() {
                entries.insert(key.clone(), val);
                current_key = Some(key);
            }
        }
    }

    found.then_some(entries)
}

fn extract_toml_str_list(val: Option<&toml::Value>) -> Option<Vec<String>> {
    match val? {
        toml::Value::Array(arr) => {
            let items: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            (!items.is_empty()).then_some(items)
        }
        toml::Value::String(s) => {
            let items = split_ini_values(s);
            (!items.is_empty()).then_some(items)
        }
        _ => None,
    }
}

fn extract_toml_addopts_tokens(val: Option<&toml::Value>) -> Vec<String> {
    match val {
        Some(toml::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .flat_map(split_shell_tokens)
            .collect(),
        Some(toml::Value::String(s)) => split_shell_tokens(s),
        _ => Vec::new(),
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct PyrnDiscoveryOverrides {
    testpaths: bool,
    python_files: bool,
    python_classes: bool,
    python_functions: bool,
    norecursedirs: bool,
}

impl PyrnDiscoveryOverrides {
    fn record_from_pyrn_table(&mut self, table: &toml::Value) {
        if extract_toml_str_list(table.get("testpaths")).is_some() {
            self.testpaths = true;
        }
        if extract_toml_str_list(table.get("python_files")).is_some() {
            self.python_files = true;
        }
        if extract_toml_str_list(table.get("python_classes")).is_some() {
            self.python_classes = true;
        }
        if extract_toml_str_list(table.get("python_functions")).is_some() {
            self.python_functions = true;
        }
        if extract_toml_str_list(table.get("norecursedirs")).is_some()
            || extract_toml_str_list(table.get("runner").and_then(|r| r.get("norecursedirs")))
                .is_some()
        {
            self.norecursedirs = true;
        }
    }
}

fn apply_toml_pytest_table(
    cfg: &mut PyrnConfig,
    table: &toml::Value,
    explicit_testpaths: &mut bool,
    config_addopts_tokens: &mut Vec<String>,
    pyrn_overrides: PyrnDiscoveryOverrides,
) {
    if let Some(v) = extract_toml_str_list(table.get("testpaths")) {
        if !pyrn_overrides.testpaths {
            cfg.testpaths = v;
        }
        *explicit_testpaths = true;
    }
    if !pyrn_overrides.python_files
        && let Some(v) = extract_toml_str_list(table.get("python_files"))
    {
        cfg.python_files = v;
    }
    if !pyrn_overrides.python_classes
        && let Some(v) = extract_toml_str_list(table.get("python_classes"))
    {
        cfg.python_classes = v;
    }
    if !pyrn_overrides.python_functions
        && let Some(v) = extract_toml_str_list(table.get("python_functions"))
    {
        cfg.python_functions = v;
    }
    if !pyrn_overrides.norecursedirs
        && let Some(v) = extract_toml_str_list(table.get("norecursedirs"))
    {
        cfg.norecursedirs = v;
    }
    let tokens = extract_toml_addopts_tokens(table.get("addopts"));
    if !tokens.is_empty() {
        *config_addopts_tokens = tokens;
    }
}

fn apply_ini_pytest_entries(
    cfg: &mut PyrnConfig,
    entries: &BTreeMap<String, String>,
    explicit_testpaths: &mut bool,
    config_addopts_tokens: &mut Vec<String>,
) {
    if let Some(raw) = entries.get("testpaths") {
        let v = split_ini_values(raw);
        if !v.is_empty() {
            cfg.testpaths = v;
            *explicit_testpaths = true;
        }
    }
    if let Some(raw) = entries.get("python_files") {
        let v = split_ini_values(raw);
        if !v.is_empty() {
            cfg.python_files = v;
        }
    }
    if let Some(raw) = entries.get("python_classes") {
        let v = split_ini_values(raw);
        if !v.is_empty() {
            cfg.python_classes = v;
        }
    }
    if let Some(raw) = entries.get("python_functions") {
        let v = split_ini_values(raw);
        if !v.is_empty() {
            cfg.python_functions = v;
        }
    }
    if let Some(raw) = entries.get("norecursedirs") {
        let v = split_ini_values(raw);
        if !v.is_empty() {
            cfg.norecursedirs = v;
        }
    }
    if let Some(raw) = entries.get("addopts") {
        *config_addopts_tokens = split_shell_tokens(raw);
    }
}

fn load_explicit_pytest_config_file(
    cfg: &mut PyrnConfig,
    cfg_path: &Path,
    explicit_testpaths: &mut bool,
    config_addopts_tokens: &mut Vec<String>,
) {
    let Some(text) = read_text_lossy(cfg_path) else {
        return;
    };
    let is_toml = cfg_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));

    // Reset pytest discovery fields to defaults before applying explicit `-c` config so unrelated
    // root pyproject/pytest.ini settings do not leak into `-c <file>`.
    let defaults = PyrnConfig::default();
    cfg.testpaths = defaults.testpaths;
    cfg.python_files = defaults.python_files;
    cfg.python_classes = defaults.python_classes;
    cfg.python_functions = defaults.python_functions;
    cfg.norecursedirs = defaults.norecursedirs;
    *explicit_testpaths = false;
    config_addopts_tokens.clear();

    let no_overrides = PyrnDiscoveryOverrides::default();
    if is_toml {
        if let Ok(val) = toml::from_str::<toml::Value>(&text) {
            if let Some(tbl) = val.get("pytest").filter(|v| v.is_table()) {
                apply_toml_pytest_table(
                    cfg,
                    tbl,
                    explicit_testpaths,
                    config_addopts_tokens,
                    no_overrides,
                );
            } else if let Some(tbl) = val
                .get("tool")
                .and_then(|t| t.get("pytest"))
                .and_then(|p| p.get("ini_options"))
                .filter(|v| v.is_table())
            {
                apply_toml_pytest_table(
                    cfg,
                    tbl,
                    explicit_testpaths,
                    config_addopts_tokens,
                    no_overrides,
                );
            } else if let Some(tbl) = val
                .get("tool")
                .and_then(|t| t.get("pytest"))
                .filter(|v| v.is_table())
            {
                apply_toml_pytest_table(
                    cfg,
                    tbl,
                    explicit_testpaths,
                    config_addopts_tokens,
                    no_overrides,
                );
            }
        }
    } else if let Some(entries) = parse_ini_section_entries(&text, "pytest")
        .or_else(|| parse_ini_section_entries(&text, "tool:pytest"))
    {
        apply_ini_pytest_entries(cfg, &entries, explicit_testpaths, config_addopts_tokens);
    }
}

fn inspect_project_pytest_configs(
    root_canon: &Path,
    cfg: &mut PyrnConfig,
    explicit_testpaths: &mut bool,
    config_addopts_tokens: &mut Vec<String>,
) {
    // Record discovery fields explicitly overridden by `.pyrn.toml`, `pyrn.toml`, or `[tool.pyrn]`
    // so lower-precedence native `pytest.toml` / `[tool.pytest]` defaults never clobber them.
    let mut pyrn_overrides = PyrnDiscoveryOverrides::default();
    if let Some(text) = read_text_lossy(&root_canon.join("pyproject.toml"))
        && let Ok(val) = toml::from_str::<toml::Value>(&text)
        && let Some(tbl) = val
            .get("tool")
            .and_then(|t| t.get("pyrn"))
            .filter(|v| v.is_table())
    {
        pyrn_overrides.record_from_pyrn_table(tbl);
    }
    for pyrn_file in ["pyrn.toml", ".pyrn.toml"] {
        if let Some(text) = read_text_lossy(&root_canon.join(pyrn_file))
            && let Ok(val) = toml::from_str::<toml::Value>(&text)
        {
            pyrn_overrides.record_from_pyrn_table(&val);
        }
    }
    if pyrn_overrides.testpaths {
        *explicit_testpaths = true;
    }

    // Check pytest config files in pytest 9 precedence order, staying strictly aligned with
    // `cfg.pytest_config_source` when `PyrnConfig` already selected an active config file (so
    // discovery and workers never mix `addopts` from an inactive file with settings from another):
    // `pytest.toml` / `.pytest.toml` (native TOML), `pytest.ini`, `.pytest.ini`,
    // `pyproject.toml` (`[tool.pytest.ini_options]` or `[tool.pytest]`), `tox.ini`, `setup.cfg`.
    let active_source = cfg.pytest_config_source.clone();
    let apply_missing = active_source.is_none();
    let matches_active = |name: &str| active_source.as_deref().is_none_or(|src| src == name);

    for native_toml in ["pytest.toml", ".pytest.toml"] {
        if matches_active(native_toml)
            && let Some(text) = read_text_lossy(&root_canon.join(native_toml))
            && let Ok(val) = toml::from_str::<toml::Value>(&text)
            && let Some(tbl) = val.get("pytest").filter(|v| v.is_table())
        {
            if apply_missing {
                apply_toml_pytest_table(
                    cfg,
                    tbl,
                    explicit_testpaths,
                    config_addopts_tokens,
                    pyrn_overrides,
                );
                cfg.pytest_config_source = Some(native_toml.to_owned());
            } else {
                if extract_toml_str_list(tbl.get("testpaths")).is_some() {
                    *explicit_testpaths = true;
                }
                let toks = extract_toml_addopts_tokens(tbl.get("addopts"));
                if !toks.is_empty() {
                    *config_addopts_tokens = toks;
                }
            }
            return;
        }
    }

    for ini_name in ["pytest.ini", ".pytest.ini"] {
        if matches_active(ini_name)
            && let Some(text) = read_text_lossy(&root_canon.join(ini_name))
            && let Some(entries) = parse_ini_section_entries(&text, "pytest")
        {
            if entries
                .get("testpaths")
                .is_some_and(|raw| !split_ini_values(raw).is_empty())
            {
                *explicit_testpaths = true;
            }
            if let Some(raw) = entries.get("addopts") {
                *config_addopts_tokens = split_shell_tokens(raw);
            }
            return;
        }
    }

    if matches_active("pyproject.toml")
        && let Some(text) = read_text_lossy(&root_canon.join("pyproject.toml"))
        && let Ok(val) = toml::from_str::<toml::Value>(&text)
    {
        if let Some(tbl) = val
            .get("tool")
            .and_then(|t| t.get("pytest"))
            .and_then(|p| p.get("ini_options"))
            .filter(|v| v.is_table())
        {
            if extract_toml_str_list(tbl.get("testpaths")).is_some() {
                *explicit_testpaths = true;
            }
            let toks = extract_toml_addopts_tokens(tbl.get("addopts"));
            if !toks.is_empty() {
                *config_addopts_tokens = toks;
            }
            return;
        }
        if let Some(tbl) = val
            .get("tool")
            .and_then(|t| t.get("pytest"))
            .filter(|v| v.is_table())
        {
            if apply_missing {
                apply_toml_pytest_table(
                    cfg,
                    tbl,
                    explicit_testpaths,
                    config_addopts_tokens,
                    pyrn_overrides,
                );
                cfg.pytest_config_source = Some("pyproject.toml".to_owned());
            } else {
                if extract_toml_str_list(tbl.get("testpaths")).is_some() {
                    *explicit_testpaths = true;
                }
                let toks = extract_toml_addopts_tokens(tbl.get("addopts"));
                if !toks.is_empty() {
                    *config_addopts_tokens = toks;
                }
            }
            return;
        }
    }

    for (fname, sec) in [("tox.ini", "pytest"), ("setup.cfg", "tool:pytest")] {
        if matches_active(fname)
            && let Some(text) = read_text_lossy(&root_canon.join(fname))
            && let Some(entries) = parse_ini_section_entries(&text, sec)
        {
            if entries
                .get("testpaths")
                .is_some_and(|raw| !split_ini_values(raw).is_empty())
            {
                *explicit_testpaths = true;
            }
            if let Some(raw) = entries.get("addopts") {
                *config_addopts_tokens = split_shell_tokens(raw);
            }
            return;
        }
    }
}

fn parse_pytest_override_args(
    args: &[String],
    out_config_file: &mut Option<PathBuf>,
    out_overrides: &mut Vec<(String, String)>,
    out_doctest_modules: &mut bool,
) {
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--doctest-modules" {
            *out_doctest_modules = true;
            i += 1;
            continue;
        }
        if tok == "-c" || tok == "--config-file" {
            if let Some(val) = args.get(i + 1) {
                *out_config_file = Some(PathBuf::from(val));
                i += 2;
                continue;
            }
        } else if let Some(rest) = tok
            .strip_prefix("--config-file=")
            .or_else(|| tok.strip_prefix("-c").filter(|s| !s.is_empty()))
        {
            *out_config_file = Some(PathBuf::from(rest));
            i += 1;
            continue;
        }
        if tok == "-o" || tok == "--override-ini" {
            if let Some(val) = args.get(i + 1)
                && let Some((k, v)) = val.split_once('=')
            {
                out_overrides.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
                i += 2;
                continue;
            }
        } else if let Some(rest) = tok
            .strip_prefix("--override-ini=")
            .or_else(|| tok.strip_prefix("-o").filter(|s| s.contains('=')))
            && let Some((k, v)) = rest.split_once('=')
        {
            out_overrides.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
            i += 1;
            continue;
        }
        i += 1;
    }
}

fn resolve_effective_discovery_config_with_env(
    root_canon: &Path,
    base: &PyrnConfig,
    options: &DiscoveryOptions<'_>,
    env_addopts: Option<&str>,
) -> EffectiveDiscoveryConfig {
    let mut cfg = base.clone();
    let mut explicit_testpaths = base.testpaths != vec!["tests".to_owned()];
    let mut config_addopts_tokens = Vec::new();

    let mut cli_config_file: Option<PathBuf> = None;
    let mut cli_overrides = Vec::new();
    let mut cli_doctest_modules = options.doctest_modules;

    // Apply `PYTEST_ADDOPTS` before explicit CLI `-c` / passthrough args (matching pytest).
    if let Some(env_addopts) = env_addopts {
        let env_tokens = split_shell_tokens(env_addopts);
        parse_pytest_override_args(
            &env_tokens,
            &mut cli_config_file,
            &mut cli_overrides,
            &mut cli_doctest_modules,
        );
    }

    if let Some(explicit_cfg) = options.config_file {
        cli_config_file = Some(explicit_cfg.to_path_buf());
    }

    parse_pytest_override_args(
        options.extra_pytest_args,
        &mut cli_config_file,
        &mut cli_overrides,
        &mut cli_doctest_modules,
    );

    if let Some(ref cfg_file) = cli_config_file {
        let full = if cfg_file.is_absolute() {
            cfg_file.clone()
        } else {
            let under_root = root_canon.join(cfg_file);
            if under_root.is_file() {
                under_root
            } else {
                cfg_file.clone()
            }
        };
        load_explicit_pytest_config_file(
            &mut cfg,
            &full,
            &mut explicit_testpaths,
            &mut config_addopts_tokens,
        );
    } else {
        inspect_project_pytest_configs(
            root_canon,
            &mut cfg,
            &mut explicit_testpaths,
            &mut config_addopts_tokens,
        );
    }

    let mut addopts_doctest = config_addopts_tokens
        .iter()
        .any(|t| t == "--doctest-modules");

    // Apply `-o key=val` overrides in CLI order (last wins, matching pytest).
    for (key, val) in cli_overrides {
        match key.as_str() {
            "testpaths" => {
                cfg.testpaths = split_ini_values(&val);
                explicit_testpaths = !cfg.testpaths.is_empty();
            }
            "python_files" => {
                let v = split_ini_values(&val);
                if !v.is_empty() {
                    cfg.python_files = v;
                }
            }
            "python_classes" => {
                let v = split_ini_values(&val);
                if !v.is_empty() {
                    cfg.python_classes = v;
                }
            }
            "python_functions" => {
                let v = split_ini_values(&val);
                if !v.is_empty() {
                    cfg.python_functions = v;
                }
            }
            "norecursedirs" => {
                cfg.norecursedirs = split_ini_values(&val);
            }
            "addopts" => {
                let toks = split_shell_tokens(&val);
                addopts_doctest = toks.iter().any(|t| t == "--doctest-modules");
            }
            _ => {}
        }
    }

    EffectiveDiscoveryConfig {
        config: cfg,
        doctest_modules: cli_doctest_modules || addopts_doctest,
        explicit_testpaths,
    }
}

pub(crate) fn resolve_effective_discovery_for_root(
    project_root: &Path,
    base: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_addopts: Option<&str>,
) -> EffectiveDiscoveryConfig {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    resolve_effective_discovery_config_with_env(
        &root_canon,
        base,
        &DiscoveryOptions {
            config_file,
            extra_pytest_args,
            doctest_modules: false,
        },
        env_addopts,
    )
}

pub(crate) fn resolve_effective_discovery_targets(
    root_canon: &Path,
    resolved: &ResolvedTargets,
    effective: &EffectiveDiscoveryConfig,
) -> Vec<String> {
    let cfg = &effective.config;
    if resolved.is_empty() {
        if cfg.testpaths.is_empty() {
            vec![".".to_owned()]
        } else if effective.doctest_modules && !effective.explicit_testpaths {
            // `--doctest-modules` without explicit `testpaths` searches the whole repo root so
            // source packages (e.g. `src/`) are discovered alongside `tests/`.
            vec![".".to_owned()]
        } else if !effective.explicit_testpaths
            && cfg.testpaths.len() == 1
            && cfg.testpaths[0] == "tests"
            && !root_canon.join("tests").exists()
        {
            // Default `["tests"]` falls back to repo root `.` when no `tests/` directory exists.
            vec![".".to_owned()]
        } else {
            cfg.testpaths.clone()
        }
    } else {
        resolved.file_targets.clone()
    }
}

/// Apply `-c <config>`, `-o <key=val>`, `--doctest-modules`, and pytest 9 native TOML fallbacks
/// on top of `base`, returning `(effective_config, doctest_modules_enabled)`.
#[must_use]
pub fn apply_pytest_cli_overrides(
    project_root: &Path,
    base: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
) -> (PyrnConfig, bool) {
    let env_addopts = std::env::var("PYTEST_ADDOPTS").ok();
    apply_pytest_cli_overrides_with_env_addopts(
        project_root,
        base,
        config_file,
        extra_pytest_args,
        env_addopts.as_deref(),
    )
}

/// Deterministic variant of [`apply_pytest_cli_overrides`] accepting an explicit `PYTEST_ADDOPTS`
/// value instead of reading the process environment.
#[must_use]
pub fn apply_pytest_cli_overrides_with_env_addopts(
    project_root: &Path,
    base: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_addopts: Option<&str>,
) -> (PyrnConfig, bool) {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let eff = resolve_effective_discovery_config_with_env(
        &root_canon,
        base,
        &DiscoveryOptions {
            config_file,
            extra_pytest_args,
            doctest_modules: false,
        },
        env_addopts,
    );
    (eff.config, eff.doctest_modules)
}

/// Build the effective `extra_pytest_args` forwarded to Python workers, propagating config-derived
/// `--doctest-modules` (e.g. from `addopts` in `pyproject.toml`, `pytest.toml`, `pytest.ini`,
/// `tox.ini`, `setup.cfg`, or `-c <file>`) so workers collect and execute doctests consistently
/// with Rust discovery even when worker boot clears raw `addopts`.
#[must_use]
pub fn effective_worker_pytest_args(
    project_root: &Path,
    base: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
) -> Vec<String> {
    let env_addopts = std::env::var("PYTEST_ADDOPTS").ok();
    effective_worker_pytest_args_with_env(
        project_root,
        base,
        config_file,
        extra_pytest_args,
        env_addopts.as_deref(),
    )
}

#[must_use]
pub(crate) fn effective_worker_pytest_args_with_env(
    project_root: &Path,
    base: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_addopts: Option<&str>,
) -> Vec<String> {
    let (_eff_cfg, doctest_modules) = apply_pytest_cli_overrides_with_env_addopts(
        project_root,
        base,
        config_file,
        extra_pytest_args,
        env_addopts,
    );
    let mut out = extra_pytest_args.to_vec();
    if doctest_modules && !out.iter().any(|arg| arg == "--doctest-modules") {
        out.push("--doctest-modules".to_owned());
    }
    out
}

/// Extract `-c`/`--config-file`, `-o`/`--override-ini`, and post-`--` passthrough pytest args
/// from a `pyrn run` CLI argument vector so callers using `discover_test_files_with_targets`
/// automatically stay in sync with pytest config/flag overrides.
#[must_use]
pub fn parse_pyrn_run_cli_discovery_args(
    argv: &[String],
) -> Option<(Option<PathBuf>, Vec<String>)> {
    if argv.len() < 2 {
        return None;
    }
    let is_pyrn_bin = Path::new(&argv[0])
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("pyrn"));
    if !is_pyrn_bin {
        return None;
    }

    // Skip global flags (such as `--plain`) before the subcommand name.
    let mut i = 1usize;
    while i < argv.len() && argv[i].starts_with('-') {
        if argv[i] == "--" {
            return None;
        }
        i += 1;
    }
    if argv.get(i).map(String::as_str) != Some("run") {
        return None;
    }
    i += 1;

    let mut config_file: Option<PathBuf> = None;
    let mut extra: Vec<String> = Vec::new();
    let mut after_sep = false;
    while i < argv.len() {
        let tok = argv[i].as_str();
        if after_sep {
            extra.push(tok.to_owned());
            i += 1;
            continue;
        }
        if tok == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if tok == "-c" || tok == "--config-file" {
            if let Some(val) = argv.get(i + 1) {
                config_file = Some(PathBuf::from(val));
                i += 2;
                continue;
            }
        } else if let Some(rest) = tok.strip_prefix("--config-file=") {
            if !rest.is_empty() {
                config_file = Some(PathBuf::from(rest));
            }
            i += 1;
            continue;
        } else if tok.starts_with("-c") && !tok.starts_with("--") && tok.len() > 2 {
            config_file = Some(PathBuf::from(&tok[2..]));
            i += 1;
            continue;
        }
        if tok == "-o" || tok == "--override-ini" {
            if let Some(val) = argv.get(i + 1) {
                extra.push("-o".to_owned());
                extra.push(val.clone());
                i += 2;
                continue;
            }
        } else if tok.starts_with("--override-ini=")
            || (tok.starts_with("-o") && !tok.starts_with("--") && tok.contains('='))
        {
            extra.push(tok.to_owned());
            i += 1;
            continue;
        }
        if tok == "--cov" {
            if argv.get(i + 1).is_some_and(|next| !next.starts_with('-')) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if matches!(
            tok,
            "--repo"
                | "--project"
                | "--rootdir"
                | "--python"
                | "--base"
                | "--changed"
                | "--role"
                | "--tier"
                | "-w"
                | "-n"
                | "--workers"
                | "--cov-out"
                | "--cov-source"
                | "--cov-include"
                | "--cov-omit"
                | "--cov-config"
                | "--cov-report"
                | "--cov-fail-under"
                | "--metrics-prefix"
                | "--receipt-out"
                | "--json-out"
                | "--junitxml"
                | "--junit-suite-name"
                | "--reruns"
                | "--maxfail"
                | "--lfnf"
                | "--test-timeout"
                | "-m"
                | "--markers"
                | "-k"
                | "--keyword"
                | "--ignore"
                | "--ignore-glob"
                | "--deselect"
                | "--no-tests-exit-code"
                | "--cache-dir"
                | "--trace-in"
                | "--trace-out"
                | "--trace-granularity"
                | "--commit-sha"
                | "--top-slow"
                | "--durations"
                | "--show-failures"
                | "--tb"
                | "--capture"
                | "-W"
                | "--pythonwarnings"
        ) {
            i += 2;
            continue;
        }
        i += 1;
    }

    if config_file.is_none() && extra.is_empty() {
        None
    } else {
        Some((config_file, extra))
    }
}

fn process_cli_discovery_args() -> Option<(Option<PathBuf>, Vec<String>)> {
    let argv: Vec<String> = std::env::args().collect();
    parse_pyrn_run_cli_discovery_args(&argv)
}

#[derive(Clone, Debug)]
struct GitIgnoreRule {
    pattern: String,
    anchored: bool,
    dir_only: bool,
    negated: bool,
}

fn find_git_root_and_dirs(start: &Path) -> Option<(PathBuf, PathBuf, Option<PathBuf>)> {
    for ancestor in start.ancestors() {
        let dot_git = ancestor.join(".git");
        if dot_git.is_dir() {
            let root = clean_canonical_path(
                fs::canonicalize(ancestor).unwrap_or_else(|_| ancestor.to_path_buf()),
            );
            let git_dir = clean_canonical_path(fs::canonicalize(&dot_git).unwrap_or(dot_git));
            return Some((root, git_dir, None));
        }
        if dot_git.is_file()
            && let Some(text) = read_text_lossy(&dot_git)
        {
            for line in text.lines() {
                if let Some(raw) = line.trim().strip_prefix("gitdir:") {
                    let raw_path = PathBuf::from(raw.trim());
                    let resolved = if raw_path.is_absolute() {
                        raw_path
                    } else {
                        ancestor.join(raw_path)
                    };
                    let git_dir =
                        clean_canonical_path(fs::canonicalize(&resolved).unwrap_or(resolved));
                    let common_dir = read_text_lossy(&git_dir.join("commondir")).and_then(|c| {
                        let trimmed = c.trim();
                        if trimmed.is_empty() {
                            return None;
                        }
                        let cp = PathBuf::from(trimmed);
                        let abs = if cp.is_absolute() {
                            cp
                        } else {
                            git_dir.join(cp)
                        };
                        Some(clean_canonical_path(fs::canonicalize(&abs).unwrap_or(abs)))
                    });
                    let root = clean_canonical_path(
                        fs::canonicalize(ancestor).unwrap_or_else(|_| ancestor.to_path_buf()),
                    );
                    return Some((root, git_dir, common_dir));
                }
            }
        }
    }
    None
}

fn strip_unescaped_trailing_spaces(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b' ' | b'\t') {
        let mut backslashes = 0usize;
        let mut idx = end - 1;
        while idx > 0 && bytes[idx - 1] == b'\\' {
            backslashes += 1;
            idx -= 1;
        }
        if backslashes % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &line[..end]
}

fn parse_gitignore_content(text: &str) -> Vec<GitIgnoreRule> {
    let mut rules = Vec::new();
    for raw_line in text.lines() {
        let no_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line = strip_unescaped_trailing_spaces(no_cr);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (negated, rest) = if let Some(after) = line.strip_prefix('!') {
            (true, after)
        } else {
            (false, line)
        };
        let rest = if let Some(after) = rest.strip_prefix("\\#") {
            format!("#{after}")
        } else if let Some(after) = rest.strip_prefix("\\!") {
            format!("!{after}")
        } else {
            rest.to_owned()
        };
        let mut pat = rest.as_str();
        let dir_only = pat.ends_with('/') && !pat.ends_with("\\/");
        while pat.ends_with('/') && !pat.ends_with("\\/") {
            pat = &pat[..pat.len() - 1];
        }
        if pat.is_empty() {
            continue;
        }
        let anchored = pat.contains('/');
        let pat = pat.strip_prefix('/').unwrap_or(pat);
        if pat.is_empty() {
            continue;
        }
        rules.push(GitIgnoreRule {
            pattern: pat.to_owned(),
            anchored,
            dir_only,
            negated,
        });
    }
    rules
}

fn match_char_class(pat: &[char], open_idx: usize, ch: char) -> Option<(usize, bool)> {
    let len = pat.len();
    let mut i = open_idx + 1;
    if i >= len {
        return None;
    }
    let negate = matches!(pat[i], '!' | '^');
    if negate {
        i += 1;
    }
    let start = i;
    let mut matched = false;
    while i < len {
        if pat[i] == ']' && i > start {
            return Some((i + 1, if negate { !matched } else { matched }));
        }
        let c1 = if pat[i] == '\\' && i + 1 < len {
            i += 1;
            pat[i]
        } else {
            pat[i]
        };
        if i + 2 < len && pat[i + 1] == '-' && pat[i + 2] != ']' {
            let mut end_idx = i + 2;
            let c2 = if pat[end_idx] == '\\' && end_idx + 1 < len {
                end_idx += 1;
                pat[end_idx]
            } else {
                pat[end_idx]
            };
            if c1 <= ch && ch <= c2 {
                matched = true;
            }
            i = end_idx + 1;
        } else {
            if ch == c1 {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

fn gitignore_glob_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    let plen = pat.len();
    let tlen = txt.len();
    let cols = tlen + 1;
    let mut memo = vec![0u8; (plen + 1) * cols];

    fn rec(pat: &[char], txt: &[char], pi: usize, ti: usize, cols: usize, memo: &mut [u8]) -> bool {
        let key = pi * cols + ti;
        if memo[key] != 0 {
            return memo[key] == 2;
        }
        let res = if pi == pat.len() {
            ti == txt.len()
        } else if pi + 2 < pat.len()
            && pat[pi] == '*'
            && pat[pi + 1] == '*'
            && pat[pi + 2] == '/'
            && (pi == 0 || pat[pi - 1] == '/')
        {
            let at_boundary = ti == 0 || txt[ti - 1] == '/';
            (at_boundary && rec(pat, txt, pi + 3, ti, cols, memo))
                || (ti < txt.len() && rec(pat, txt, pi, ti + 1, cols, memo))
        } else if pi + 2 == pat.len()
            && pat[pi] == '*'
            && pat[pi + 1] == '*'
            && (pi == 0 || pat[pi - 1] == '/')
        {
            // Standalone trailing `/**` or bare `**` matches everything remaining across `/`.
            // Any other `**` adjacent to non-`/` characters (e.g. `tests/test**.py` or `***`)
            // falls through to ordinary `*` so it never crosses `/`.
            true
        } else if pat[pi] == '*' {
            rec(pat, txt, pi + 1, ti, cols, memo)
                || (ti < txt.len() && txt[ti] != '/' && rec(pat, txt, pi, ti + 1, cols, memo))
        } else if pat[pi] == '?' {
            ti < txt.len() && txt[ti] != '/' && rec(pat, txt, pi + 1, ti + 1, cols, memo)
        } else if pat[pi] == '[' {
            if ti < txt.len()
                && txt[ti] != '/'
                && let Some((next_pi, ok)) = match_char_class(pat, pi, txt[ti])
            {
                ok && rec(pat, txt, next_pi, ti + 1, cols, memo)
            } else if match_char_class(pat, pi, 'a').is_some() {
                false
            } else {
                ti < txt.len() && txt[ti] == '[' && rec(pat, txt, pi + 1, ti + 1, cols, memo)
            }
        } else if pat[pi] == '\\' && pi + 1 < pat.len() {
            ti < txt.len() && txt[ti] == pat[pi + 1] && rec(pat, txt, pi + 2, ti + 1, cols, memo)
        } else {
            ti < txt.len() && txt[ti] == pat[pi] && rec(pat, txt, pi + 1, ti + 1, cols, memo)
        };
        memo[key] = if res { 2 } else { 1 };
        res
    }

    rec(&pat, &txt, 0, 0, cols, &mut memo)
}

fn tracked_lookup_key(rel: &str) -> String {
    let norm = normalize_rel_path(rel);
    #[cfg(windows)]
    {
        norm.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        norm
    }
}

fn load_git_tracked_paths(git_root: &Path) -> Option<(HashSet<String>, HashSet<String>)> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(git_root)
        .args(["ls-files", "--cached", "-z"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut tracked_files = HashSet::new();
    let mut tracked_dirs = HashSet::new();
    for raw in output.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(raw);
        let key = tracked_lookup_key(&s);
        if key.is_empty() {
            continue;
        }
        let mut search_from = 0usize;
        while let Some(slash_offset) = key[search_from..].find('/') {
            let dir_end = search_from + slash_offset;
            tracked_dirs.insert(key[..dir_end].to_owned());
            search_from = dir_end + 1;
        }
        tracked_files.insert(key);
    }
    Some((tracked_files, tracked_dirs))
}

struct GitIgnoreMatcher {
    git_root: PathBuf,
    tracked_files: HashSet<String>,
    tracked_dirs: HashSet<String>,
    exclude_rules: Vec<GitIgnoreRule>,
    dir_rules: RefCell<HashMap<String, Vec<GitIgnoreRule>>>,
}

impl GitIgnoreMatcher {
    fn for_repo(root_canon: &Path) -> Option<Self> {
        let (git_root, git_dir, common_dir) = find_git_root_and_dirs(root_canon)?;
        // Fail closed: if tracked Git index state cannot be loaded, disable `.gitignore`
        // suppression so untrusted `.gitignore` edits can never hide tracked tests.
        let (tracked_files, tracked_dirs) = load_git_tracked_paths(&git_root)?;
        let mut exclude_rules = Vec::new();
        if let Some(ref common) = common_dir
            && common != &git_dir
            && let Some(text) = read_text_lossy(&common.join("info").join("exclude"))
        {
            exclude_rules.extend(parse_gitignore_content(&text));
        }
        if let Some(text) = read_text_lossy(&git_dir.join("info").join("exclude")) {
            exclude_rules.extend(parse_gitignore_content(&text));
        }
        Some(Self {
            git_root,
            tracked_files,
            tracked_dirs,
            exclude_rules,
            dir_rules: RefCell::new(HashMap::new()),
        })
    }

    fn ensure_dir_loaded(&self, dir_rel: &str) {
        if self.dir_rules.borrow().contains_key(dir_rel) {
            return;
        }
        let gi_path = if dir_rel.is_empty() {
            self.git_root.join(".gitignore")
        } else {
            self.git_root.join(dir_rel).join(".gitignore")
        };
        let rules = read_text_lossy(&gi_path)
            .map(|text| parse_gitignore_content(&text))
            .unwrap_or_default();
        self.dir_rules
            .borrow_mut()
            .insert(dir_rel.to_owned(), rules);
    }

    fn eval_rules(rules: &[GitIgnoreRule], sub_rel: &str, is_dir: bool, ignored: &mut bool) {
        let basename = sub_rel.rsplit('/').next().unwrap_or(sub_rel);
        for rule in rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let matched = if rule.anchored {
                gitignore_glob_match(&rule.pattern, sub_rel)
            } else {
                gitignore_glob_match(&rule.pattern, basename)
            };
            if matched {
                *ignored = !rule.negated;
            }
        }
    }

    fn is_single_path_ignored(&self, rel: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        Self::eval_rules(&self.exclude_rules, rel, is_dir, &mut ignored);

        self.ensure_dir_loaded("");
        if let Some(root_rules) = self.dir_rules.borrow().get("") {
            Self::eval_rules(root_rules, rel, is_dir, &mut ignored);
        }

        let mut search_from = 0usize;
        while let Some(slash_offset) = rel[search_from..].find('/') {
            let dir_end = search_from + slash_offset;
            let dir_rel = &rel[..dir_end];
            let sub_rel = &rel[dir_end + 1..];
            if !sub_rel.is_empty() {
                self.ensure_dir_loaded(dir_rel);
                if let Some(rules) = self.dir_rules.borrow().get(dir_rel) {
                    Self::eval_rules(rules, sub_rel, is_dir, &mut ignored);
                }
            }
            search_from = dir_end + 1;
        }

        ignored
    }

    fn is_ignored(&self, abs_path: &Path, is_dir: bool) -> bool {
        let Ok(rel_os) = abs_path.strip_prefix(&self.git_root) else {
            return false;
        };
        let rel = normalize_rel_path(&rel_os.to_string_lossy());
        if rel.is_empty() {
            return false;
        }
        let key = tracked_lookup_key(&rel);
        // Git never ignores tracked files or ancestor directories containing tracked files; keep
        // them discoverable even if a candidate `.gitignore` edit matches them.
        if is_dir {
            if self.tracked_dirs.contains(&key) || self.tracked_files.contains(&key) {
                return false;
            }
        } else if self.tracked_files.contains(&key) {
            return false;
        }
        // Check ancestor directories first (matching git's directory-pruning semantics).
        let mut search_from = 0usize;
        while let Some(slash_offset) = rel[search_from..].find('/') {
            let dir_end = search_from + slash_offset;
            let ancestor_rel = &rel[..dir_end];
            if self.is_single_path_ignored(ancestor_rel, true) {
                return true;
            }
            search_from = dir_end + 1;
        }
        self.is_single_path_ignored(&rel, is_dir)
    }
}

/// Discover test files under `targets` (files, directories, or `file::nodeid` targets) honoring
/// `PyrnConfig` (`testpaths` and `python_files`, e.g. `test_*.py` AND `*_test.py`), returning both
/// discovered files and the resolved target restrictions.
pub fn discover_test_files_with_targets(
    project_root: &Path,
    targets: &[String],
    exclude_markers: Option<&str>,
    config: &PyrnConfig,
) -> Result<(Vec<DiscoveredFile>, ResolvedTargets)> {
    if let Some((cli_cfg, cli_extra)) = process_cli_discovery_args() {
        return discover_test_files_with_options(
            project_root,
            targets,
            exclude_markers,
            config,
            &DiscoveryOptions {
                config_file: cli_cfg.as_deref(),
                extra_pytest_args: &cli_extra,
                doctest_modules: false,
            },
        );
    }
    discover_test_files_with_options(
        project_root,
        targets,
        exclude_markers,
        config,
        &DiscoveryOptions::default(),
    )
}

/// Discover test files with explicit CLI/config discovery overrides (`-c`, `-o`,
/// `--doctest-modules`, pytest 9 `pytest.toml`/`[tool.pytest]`, and missing-`tests/` root
/// fallback).
pub fn discover_test_files_with_options(
    project_root: &Path,
    targets: &[String],
    exclude_markers: Option<&str>,
    config: &PyrnConfig,
    options: &DiscoveryOptions<'_>,
) -> Result<(Vec<DiscoveredFile>, ResolvedTargets)> {
    let env_addopts = std::env::var("PYTEST_ADDOPTS").ok();
    discover_test_files_with_options_and_env(
        project_root,
        targets,
        exclude_markers,
        config,
        options,
        env_addopts.as_deref(),
    )
}

pub(crate) fn collect_matching_test_paths(
    root_canon: &Path,
    resolved: &ResolvedTargets,
    effective: &EffectiveDiscoveryConfig,
) -> BTreeMap<String, PathBuf> {
    let cfg = &effective.config;
    let doctest_modules = effective.doctest_modules;
    let gitignore = GitIgnoreMatcher::for_repo(root_canon);

    let mut seen = BTreeMap::<String, PathBuf>::new();
    let effective_targets = resolve_effective_discovery_targets(root_canon, resolved, effective);

    for raw in &effective_targets {
        let p = PathBuf::from(raw);
        let full = if p.is_absolute() {
            p
        } else {
            root_canon.join(&p)
        };
        if full.is_file() {
            let canon = clean_canonical_path(fs::canonicalize(&full).unwrap_or(full));
            let rel = to_rel_posix(root_canon, &canon);
            if canon.extension().and_then(|e| e.to_str()) == Some("py") && !cfg.is_ignored(&rel) {
                seen.insert(rel, canon);
            }
            continue;
        }
        if full.is_dir() {
            let full = clean_canonical_path(fs::canonicalize(&full).unwrap_or(full));
            let dir_rel = to_rel_posix(root_canon, &full);
            if !dir_rel.is_empty()
                && (cfg.is_ignored(&dir_rel)
                    || gitignore
                        .as_ref()
                        .is_some_and(|gi| gi.is_ignored(&full, true)))
            {
                continue;
            }
            for entry in WalkDir::new(&full)
                .into_iter()
                .filter_entry(|e| {
                    if should_skip_walk_dir(root_canon, e) {
                        return false;
                    }
                    let name = e.file_name().to_str().unwrap_or("");
                    if e.depth() > 0 && e.file_type().is_dir() {
                        let rel = to_rel_posix(root_canon, e.path());
                        if cfg.is_ignored(&rel)
                            || cfg.is_norecursedir(name, Some(&rel))
                            || gitignore
                                .as_ref()
                                .is_some_and(|gi| gi.is_ignored(e.path(), true))
                        {
                            return false;
                        }
                    }
                    true
                })
                .flatten()
            {
                if entry.file_type().is_file() {
                    let rel = to_rel_posix(root_canon, entry.path());
                    let matches_file = cfg.matches_test_filename(&rel)
                        || (doctest_modules && rel.ends_with(".py"));
                    if matches_file
                        && !cfg.is_ignored(&rel)
                        && !cfg.has_norecursedir_ancestor(&rel)
                        && !gitignore
                            .as_ref()
                            .is_some_and(|gi| gi.is_ignored(entry.path(), false))
                    {
                        seen.insert(rel, entry.path().to_path_buf());
                    }
                }
            }
        }
    }
    seen
}

pub(crate) fn discover_test_files_with_options_and_env(
    project_root: &Path,
    targets: &[String],
    exclude_markers: Option<&str>,
    config: &PyrnConfig,
    options: &DiscoveryOptions<'_>,
    env_addopts: Option<&str>,
) -> Result<(Vec<DiscoveredFile>, ResolvedTargets)> {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let resolved = resolve_targets(&root_canon, targets)?;
    let effective =
        resolve_effective_discovery_config_with_env(&root_canon, config, options, env_addopts);
    let cfg = &effective.config;
    let seen = collect_matching_test_paths(&root_canon, &resolved, &effective);

    let expr_forces_serial =
        exclude_markers.is_some_and(|expr| expr_requires_serial_marker(expr, &cfg.serial_markers));

    let mut out = Vec::with_capacity(seen.len());
    let mut hint_entries = Vec::with_capacity(seen.len());
    let mut io_heavy_files = 0usize;
    let mut cold_work_ms = 0.0f64;

    for (rel_path, abs_path) in seen {
        // PEP 263 allows Latin-1 / CP1252 / non-UTF-8 source encodings in valid Python files;
        // decode lossily so static classification never crashes on non-UTF-8 test files.
        let raw_bytes = fs::read(&abs_path)
            .with_context(|| format!("read discovered test file {}", abs_path.display()))?;
        let content = String::from_utf8_lossy(&raw_bytes);
        let line_count = content.lines().count();
        let estimated_tests = estimate_test_count(&content);
        let has_module_fixture = MODULE_FIXTURE_INDICATORS
            .iter()
            .any(|pat| content.contains(pat));
        let file_hints = detect_file_hints(&content);

        let has_serial = expr_forces_serial
            || cfg.serial_markers.iter().any(|marker| {
                let m = marker.trim();
                !m.is_empty()
                    && marker_used_in_source(&content, m)
                    && !exclude_markers.is_some_and(|expr| marker_excluded_by_expr(expr, m))
            });
        let has_db = DB_INDICATORS.iter().any(|pat| content.contains(pat));

        let lane = if has_serial {
            ResourceLane::SerialExternal
        } else if has_db {
            ResourceLane::SqliteDjango
        } else {
            ResourceLane::Hermetic
        };

        if lane != ResourceLane::SerialExternal {
            if file_hints.has_blocking_io {
                io_heavy_files += 1;
            }
            if lane == ResourceLane::SqliteDjango {
                cold_work_ms += (estimated_tests as f64) * 22.0 + (line_count as f64) * 0.08 + 20.0;
            } else if file_hints.has_blocking_io {
                cold_work_ms += (estimated_tests as f64) * 120.0 + (line_count as f64) * 0.08;
            } else {
                cold_work_ms += (estimated_tests as f64) * 1.5 + (line_count as f64) * 0.08 + 9.0;
            }
        }

        hint_entries.push((abs_path.clone(), file_hints));
        out.push(DiscoveredFile {
            rel_path,
            abs_path,
            lane,
            estimated_tests,
            line_count,
            has_module_fixture,
        });
    }

    record_file_hints(&hint_entries);
    record_project_workload_hints(
        root_canon,
        ProjectWorkloadHints {
            file_count: out.len(),
            io_heavy_files,
            cold_work_ms,
            is_auto_mode: None,
            planned_auto_workers: None,
        },
    );

    Ok((out, resolved))
}

/// Discover test files under `targets` (files, directories, or `file::nodeid` targets) honoring
/// `PyrnConfig` (`testpaths` and `python_files`, e.g. `test_*.py` AND `*_test.py`), and classify
/// each statically.
pub fn discover_test_files(
    project_root: &Path,
    targets: &[String],
    exclude_markers: Option<&str>,
    config: &PyrnConfig,
) -> Result<Vec<DiscoveredFile>> {
    discover_test_files_with_targets(project_root, targets, exclude_markers, config)
        .map(|(files, _)| files)
}

fn is_py_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

const MAX_MARKER_CNF_CLAUSES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
enum MarkerToken {
    Ident(String),
    And,
    Or,
    Not,
    LParen,
    RParen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MarkerExpr {
    Atom(String),
    Not(Box<MarkerExpr>),
    And(Box<MarkerExpr>, Box<MarkerExpr>),
    Or(Box<MarkerExpr>, Box<MarkerExpr>),
}

/// Return `true` when pytest `-m <expr>` contains a positive CNF clause whose markers are all
/// configured in `serial_markers`, proving every matching test requires `SerialExternal`.
fn expr_requires_serial_marker(expr: &str, serial_markers: &[String]) -> bool {
    if serial_markers.is_empty() {
        return false;
    }
    let Some(clauses) = parse_positive_marker_cnf(expr) else {
        return false;
    };
    clauses.iter().any(|clause| {
        !clause.is_empty()
            && clause
                .iter()
                .all(|m| serial_markers.iter().any(|sm| sm.trim() == m))
    })
}

fn parse_positive_marker_cnf(expr: &str) -> Option<Vec<BTreeSet<String>>> {
    let tokens = tokenize_marker_expr(expr)?;
    if tokens.is_empty() {
        return Some(Vec::new());
    }
    let mut pos = 0usize;
    let ast = parse_marker_or(&tokens, &mut pos)?;
    if pos != tokens.len() {
        return None;
    }
    Some(marker_expr_to_positive_cnf(&ast))
}

fn tokenize_marker_expr(input: &str) -> Option<Vec<MarkerToken>> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < len {
        let b = bytes[i];
        if b == b' ' || b == b'\t' {
            i += 1;
            continue;
        }
        if b == b'(' {
            out.push(MarkerToken::LParen);
            i += 1;
            continue;
        }
        if b == b')' {
            out.push(MarkerToken::RParen);
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &input[start..i];
            match word {
                "and" => out.push(MarkerToken::And),
                "or" => out.push(MarkerToken::Or),
                "not" => out.push(MarkerToken::Not),
                _ => {
                    let mut j = i;
                    while j < len && (bytes[j] == b' ' || bytes[j] == b'\t') {
                        j += 1;
                    }
                    if j < len && bytes[j] == b'(' {
                        i = validate_marker_kwargs(input, j)?;
                    }
                    out.push(MarkerToken::Ident(word.to_owned()));
                }
            }
            continue;
        }
        return None;
    }
    Some(out)
}

fn validate_marker_kwargs(input: &str, open_idx: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut i = open_idx + 1;
    let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
    loop {
        while i < len && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= len || !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            return None;
        }
        let k_start = i;
        i += 1;
        while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let key = &input[k_start..i];
        if !seen_keys.insert(key) {
            return None;
        }
        while i < len && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            return None;
        }
        i += 1;
        while i < len && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= len {
            return None;
        }
        let b = bytes[i];
        if b == b'\'' || b == b'"' {
            let quote = b;
            i += 1;
            let mut closed = false;
            while i < len {
                let c = bytes[i];
                if c == b'\\' {
                    return None;
                }
                i += 1;
                if c == quote {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return None;
            }
        } else {
            let v_start = i;
            while i < len
                && (bytes[i].is_ascii_alphanumeric()
                    || matches!(
                        bytes[i],
                        b'_' | b':' | b'+' | b'-' | b'.' | b'[' | b']' | b'\\' | b'/'
                    ))
            {
                i += 1;
            }
            let val = &input[v_start..i];
            let is_int = !val.is_empty()
                && (val.bytes().all(|c| c.is_ascii_digit())
                    || (val.starts_with('-')
                        && val.len() > 1
                        && val[1..].bytes().all(|c| c.is_ascii_digit())));
            if !is_int && !matches!(val, "True" | "False" | "None") {
                return None;
            }
        }
        while i < len && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        match bytes.get(i) {
            Some(&b',') => i += 1,
            Some(&b')') => return Some(i + 1),
            _ => return None,
        }
    }
}

fn parse_marker_or(tokens: &[MarkerToken], pos: &mut usize) -> Option<MarkerExpr> {
    let mut lhs = parse_marker_and(tokens, pos)?;
    while matches!(tokens.get(*pos), Some(MarkerToken::Or)) {
        *pos += 1;
        let rhs = parse_marker_and(tokens, pos)?;
        lhs = MarkerExpr::Or(Box::new(lhs), Box::new(rhs));
    }
    Some(lhs)
}

fn parse_marker_and(tokens: &[MarkerToken], pos: &mut usize) -> Option<MarkerExpr> {
    let mut lhs = parse_marker_not(tokens, pos)?;
    while matches!(tokens.get(*pos), Some(MarkerToken::And)) {
        *pos += 1;
        let rhs = parse_marker_not(tokens, pos)?;
        lhs = MarkerExpr::And(Box::new(lhs), Box::new(rhs));
    }
    Some(lhs)
}

fn parse_marker_not(tokens: &[MarkerToken], pos: &mut usize) -> Option<MarkerExpr> {
    if matches!(tokens.get(*pos), Some(MarkerToken::Not)) {
        *pos += 1;
        let inner = parse_marker_not(tokens, pos)?;
        return Some(MarkerExpr::Not(Box::new(inner)));
    }
    match tokens.get(*pos)? {
        MarkerToken::LParen => {
            *pos += 1;
            let inner = parse_marker_or(tokens, pos)?;
            if !matches!(tokens.get(*pos), Some(MarkerToken::RParen)) {
                return None;
            }
            *pos += 1;
            Some(inner)
        }
        MarkerToken::Ident(name) => {
            let name = name.clone();
            *pos += 1;
            Some(MarkerExpr::Atom(name))
        }
        _ => None,
    }
}

fn marker_expr_to_positive_cnf(expr: &MarkerExpr) -> Vec<BTreeSet<String>> {
    match expr {
        MarkerExpr::Atom(m) => {
            let mut c = BTreeSet::new();
            c.insert(m.clone());
            vec![c]
        }
        MarkerExpr::Not(_) => Vec::new(),
        MarkerExpr::And(lhs, rhs) => {
            let mut out = marker_expr_to_positive_cnf(lhs);
            out.extend(marker_expr_to_positive_cnf(rhs));
            out.retain(|c| !c.is_empty());
            out
        }
        MarkerExpr::Or(lhs, rhs) => {
            let left = marker_expr_to_positive_cnf(lhs);
            let right = marker_expr_to_positive_cnf(rhs);
            if left.is_empty()
                || right.is_empty()
                || left.len().saturating_mul(right.len()) > MAX_MARKER_CNF_CLAUSES
            {
                return Vec::new();
            }
            let mut combined = Vec::with_capacity(left.len() * right.len());
            for a in &left {
                for b in &right {
                    let mut u = a.clone();
                    u.extend(b.iter().cloned());
                    combined.push(u);
                }
            }
            combined
        }
    }
}

fn marker_used_in_source(content: &str, marker: &str) -> bool {
    let needle = format!("pytest.mark.{marker}");
    let mut start = 0;
    while let Some(pos) = content[start..].find(&needle) {
        let end = start + pos + needle.len();
        let next_is_ident = content[end..].chars().next().is_some_and(is_py_ident_char);
        if !next_is_ident {
            return true;
        }
        start = end;
    }
    false
}

fn marker_excluded_by_expr(expr: &str, marker: &str) -> bool {
    let bytes = expr.as_bytes();
    let needle = format!("not {marker}");
    let mut start = 0;
    while let Some(pos) = expr[start..].find(&needle) {
        let abs_start = start + pos;
        let abs_end = abs_start + needle.len();
        let prev_is_ident = abs_start > 0
            && expr[..abs_start]
                .chars()
                .next_back()
                .is_some_and(is_py_ident_char);
        let next_is_ident =
            abs_end < bytes.len() && expr[abs_end..].chars().next().is_some_and(is_py_ident_char);
        if !prev_is_ident && !next_is_ident {
            return true;
        }
        start = abs_end;
    }
    false
}

fn should_skip_walk_dir(root: &Path, entry: &walkdir::DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    let Ok(rel) = entry.path().strip_prefix(root) else {
        return false;
    };
    let mut cur = root.to_path_buf();
    let mut depth = 0usize;
    for comp in rel.components() {
        if let std::path::Component::Normal(seg) = comp {
            cur.push(seg);
            depth += 1;
            let name = seg.to_str().unwrap_or("");
            if pyrn_core::tree::should_skip_repo_dir(&cur, name, depth) {
                return true;
            }
        }
    }
    false
}

fn estimate_test_count(content: &str) -> usize {
    let mut defs = 0usize;
    let mut param_boost = 0usize;
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("def test_") || trimmed.starts_with("async def test_") {
            defs += 1;
        } else if trimmed.starts_with("@pytest.mark.parametrize") {
            param_boost += 4;
        }
    }
    (defs + param_boost).max(1)
}

/// Compute deterministic BLAKE3 fingerprint of Django migrations, models, settings, and conftest
/// to safely key both `:memory:` and file-backed SQLite template snapshots.
#[must_use]
pub fn compute_migrations_hash(project_root: &Path, python_exe: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pyrn.sqlite-template.v2\0");
    hasher.update(python_exe.as_bytes());
    hasher.update(b"\0");

    let mut files = Vec::new();
    for entry in WalkDir::new(project_root)
        .max_depth(6)
        .into_iter()
        .filter_entry(|e| !should_skip_walk_dir(project_root, e))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let rel = to_rel_posix(project_root, path);
        let relevant = rel.contains("/migrations/") && rel.ends_with(".py")
            || rel.ends_with("/models.py")
            || rel.ends_with("conftest.py")
            || rel.ends_with("pyproject.toml")
            || rel == "pytest.ini"
            || rel == ".pytest.ini"
            || rel == "tox.ini"
            || rel == "setup.cfg"
            || rel.ends_with(".pyrn.toml")
            || rel.ends_with("settings.py");
        if relevant {
            files.push((rel, path.to_path_buf()));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    for (rel, abs) in files {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        if let Ok(bytes) = fs::read(&abs) {
            hasher.update(&bytes);
        }
        hasher.update(b"\0");
    }

    hasher.finalize().to_hex().to_string()
}

/// Per-file metadata + BLAKE3 content digest so even same-second, same-size edits are caught 100%.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileContentSig {
    pub mtime_ns: u128,
    pub size: u64,
    pub content_hash: [u8; 32],
}

/// Snapshot across source, config, and test `.py` files to detect edits and deletions
/// for warm daemon module invalidation vs full worker recycle.
#[derive(Clone, Debug, Default)]
pub struct RepoFingerprint {
    /// Content-hashed core epoch covering non-test `.py` files, `conftest.py`, `pyproject.toml`,
    /// `.pyrn.toml`, `pytest.ini`, and lockfiles. Any change forces warm worker pool recycle.
    pub core_epoch: String,
    /// Per-test-file `(mtime_ns, size, content_blake3)` map for incremental module invalidation.
    pub test_files: BTreeMap<String, FileContentSig>,
}

/// Scan the repository with BLAKE3 content verification (catches equal-`(mtime_ns, size)` edits
/// and respects `PyrnConfig.python_files` globs like `test_*.py` and `*_test.py`).
#[must_use]
pub fn scan_repo_fingerprint(project_root: &Path, config: &PyrnConfig) -> RepoFingerprint {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let mut core_entries: Vec<(String, [u8; 32])> = Vec::new();
    let mut test_files = BTreeMap::new();

    for entry in WalkDir::new(&root_canon)
        .max_depth(7)
        .into_iter()
        .filter_entry(|e| !should_skip_walk_dir(&root_canon, e))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let rel = to_rel_posix(&root_canon, path);
        let is_py = rel.ends_with(".py");
        let is_cfg = rel == "pyproject.toml"
            || rel == ".pyrn.toml"
            || rel == "pyrn.toml"
            || rel == "pytest.toml"
            || rel == ".pytest.toml"
            || rel == "pytest.ini"
            || rel == ".pytest.ini"
            || rel == "tox.ini"
            || rel == "setup.cfg"
            || rel == "uv.lock";
        if !is_py && !is_cfg {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        let size = meta.len();
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        let content_hash = *blake3::hash(&bytes).as_bytes();

        let is_conftest = rel == "conftest.py" || rel.ends_with("/conftest.py");
        let is_test_case_file = is_py && !is_conftest && config.matches_test_filename(&rel);

        if is_test_case_file {
            // Keep all test files (including gitignored files runnable via explicit file targets)
            // in `test_files` so warm daemon invalidation always detects edits to them.
            test_files.insert(
                rel,
                FileContentSig {
                    mtime_ns,
                    size,
                    content_hash,
                },
            );
        } else {
            // Keep runtime Python modules (including gitignored generated modules imported by
            // tracked tests), conftest files, and configs in `core_epoch` so warm daemon pools
            // recycle instead of serving stale `sys.modules` code.
            core_entries.push((rel, content_hash));
        }
    }

    core_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = blake3::Hasher::new();
    h.update(b"pyrn.core-epoch.v2\0");
    for (rel, digest) in core_entries {
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(&digest);
    }

    RepoFingerprint {
        core_epoch: h.finalize().to_hex().to_string(),
        test_files,
    }
}

/// Return repository-relative test paths that were **added**, **content-modified** (even with
/// identical `(mtime_ns, size)`), or **deleted** between snapshots.
#[must_use]
pub fn diff_changed_test_files(prev: &RepoFingerprint, curr: &RepoFingerprint) -> Vec<String> {
    let mut changed = Vec::new();
    for (path, sig) in &curr.test_files {
        match prev.test_files.get(path) {
            Some(old) if old.content_hash == sig.content_hash => {}
            _ => changed.push(path.clone()),
        }
    }
    for path in prev.test_files.keys() {
        if !curr.test_files.contains_key(path) {
            changed.push(path.clone());
        }
    }
    changed.sort();
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_both_prefix_and_suffix_test_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("test_alpha.py"), "def test_a(): pass\n").unwrap();
        fs::write(dir.path().join("beta_test.py"), "def test_b(): pass\n").unwrap();
        fs::write(dir.path().join("helper.py"), "def util(): pass\n").unwrap();

        let cfg = PyrnConfig {
            testpaths: vec![".".to_owned()],
            python_files: vec!["test_*.py".to_owned(), "*_test.py".to_owned()],
            ..PyrnConfig::default()
        };
        let files = discover_test_files(dir.path(), &[], None, &cfg).expect("discover");
        let names: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(names, vec!["beta_test.py", "test_alpha.py"]);
    }

    #[test]
    fn diff_detects_same_size_same_mtime_edit_and_deletion() {
        let mut prev = RepoFingerprint::default();
        let mut curr = RepoFingerprint::default();

        let h1 = *blake3::hash(b"assert 1 == 1").as_bytes();
        let h2 = *blake3::hash(b"assert 1 == 2").as_bytes();
        let h3 = *blake3::hash(b"assert True").as_bytes();

        prev.test_files.insert(
            "tests/test_edit.py".to_owned(),
            FileContentSig {
                mtime_ns: 12345,
                size: 13,
                content_hash: h1,
            },
        );
        prev.test_files.insert(
            "tests/deleted_test.py".to_owned(),
            FileContentSig {
                mtime_ns: 12345,
                size: 11,
                content_hash: h3,
            },
        );

        // Same mtime_ns and same size, different content hash!
        curr.test_files.insert(
            "tests/test_edit.py".to_owned(),
            FileContentSig {
                mtime_ns: 12345,
                size: 13,
                content_hash: h2,
            },
        );

        let diff = diff_changed_test_files(&prev, &curr);
        assert_eq!(
            diff,
            vec![
                "tests/deleted_test.py".to_owned(),
                "tests/test_edit.py".to_owned()
            ]
        );
    }

    #[test]
    fn resolve_targets_parses_nodeids_classes_params_and_mixed_targets() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("tests/unit")).unwrap();
        fs::write(
            dir.path().join("tests/unit/test_alpha.py"),
            "def test_one(): pass\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("tests/unit/test_beta.py"),
            "def test_two(): pass\n",
        )
        .unwrap();

        // Single function, class, parametrized with `::` inside brackets, `./` and absolute paths.
        let abs_alpha = dir.path().join("tests/unit/test_alpha.py");
        let resolved = resolve_targets(
            dir.path(),
            &[
                "./tests/unit/test_alpha.py::test_one".to_owned(),
                format!("{}::TestCls::test_m[a::b]", abs_alpha.display()),
                "tests/unit/test_beta.py".to_owned(),
            ],
        )
        .expect("resolve mixed targets");

        assert_eq!(
            resolved.file_targets,
            vec![
                "tests/unit/test_alpha.py".to_owned(),
                "tests/unit/test_beta.py".to_owned()
            ]
        );
        assert_eq!(
            resolved
                .explicit_nodeids_by_file
                .get("tests/unit/test_alpha.py"),
            Some(&vec![
                "tests/unit/test_alpha.py::test_one".to_owned(),
                "tests/unit/test_alpha.py::TestCls::test_m[a::b]".to_owned(),
            ])
        );
        // Whole sibling file is NOT restricted.
        assert!(
            !resolved
                .explicit_nodeids_by_file
                .contains_key("tests/unit/test_beta.py")
        );
        assert!(resolved.whole_files.contains("tests/unit/test_beta.py"));

        // Whole file or enclosing directory collapses nodeid restrictions for that file.
        let collapsed_file = resolve_targets(
            dir.path(),
            &[
                "tests/unit/test_alpha.py::test_one".to_owned(),
                "tests/unit/test_alpha.py".to_owned(),
            ],
        )
        .expect("collapse same file");
        assert!(collapsed_file.explicit_nodeids_by_file.is_empty());

        let collapsed_dir = resolve_targets(
            dir.path(),
            &[
                "tests/unit/test_alpha.py::test_one".to_owned(),
                "tests/unit".to_owned(),
            ],
        )
        .expect("collapse enclosing dir");
        assert!(collapsed_dir.explicit_nodeids_by_file.is_empty());
    }

    #[test]
    fn resolve_targets_rejects_missing_and_malformed_targets() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("tests")).unwrap();
        fs::write(dir.path().join("tests/test_ok.py"), "def test_a(): pass\n").unwrap();
        fs::write(dir.path().join("README.md"), "# docs\n").unwrap();

        let outside = tempfile::tempdir().expect("outside dir");
        let outside_file = outside.path().join("test_ext.py");
        fs::write(&outside_file, "def test_ext(): pass\n").unwrap();

        let bad_cases = vec![
            vec!["".to_owned()],
            vec!["tests/does_not_exist.py".to_owned()],
            vec!["tests/does_not_exist.py::test_one".to_owned()],
            vec!["::test_one".to_owned()],
            vec!["tests/test_ok.py::".to_owned()],
            vec!["tests/test_ok.py::TestCls::".to_owned()],
            vec!["tests/test_ok.py::::test_a".to_owned()],
            vec!["tests/test_ok.py::[p1]".to_owned()],
            vec!["tests::test_a".to_owned()],
            vec!["README.md::test_a".to_owned()],
            vec![format!("{}::test_ext", outside_file.display())],
        ];
        for case in bad_cases {
            assert!(
                resolve_targets(dir.path(), &case).is_err(),
                "expected error for invalid target {case:?}"
            );
        }
    }

    #[test]
    fn nodeid_selector_matching_and_intersection_respect_boundaries() {
        assert!(nodeid_matches_selector(
            "tests/test_a.py::test_one",
            "tests/test_a.py::test_one"
        ));
        assert!(nodeid_matches_selector(
            "tests/test_a.py::test_one[a::b]",
            "tests/test_a.py::test_one"
        ));
        assert!(nodeid_matches_selector(
            "tests/test_a.py::TestCls::test_m[p1]",
            "tests/test_a.py::TestCls"
        ));
        assert!(!nodeid_matches_selector(
            "tests/test_a.py::TestClsExtra::test_m",
            "tests/test_a.py::TestCls"
        ));
        assert!(!nodeid_matches_selector(
            "tests/test_a.py::test_one_more",
            "tests/test_a.py::test_one"
        ));
        assert!(!nodeid_matches_selector(
            "tests/test_a.py::test_one[p2]",
            "tests/test_a.py::test_one[p1]"
        ));

        let inter = intersect_nodeid_selectors(
            &["tests/test_a.py::TestCls".to_owned()],
            &[
                "tests/test_a.py::TestCls::test_m[p1]".to_owned(),
                "tests/test_a.py::test_other".to_owned(),
            ],
        );
        assert_eq!(
            inter,
            vec!["tests/test_a.py::TestCls::test_m[p1]".to_owned()]
        );

        let reverse_inter = intersect_nodeid_selectors(
            &["tests/test_a.py::TestCls::test_m[p1]".to_owned()],
            &["tests/test_a.py::TestCls".to_owned()],
        );
        assert_eq!(
            reverse_inter,
            vec!["tests/test_a.py::TestCls::test_m[p1]".to_owned()]
        );
    }

    #[test]
    fn custom_serial_markers_route_to_serial_lane_and_respect_marker_exclusion() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tests_dir = dir.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            tests_dir.join("test_gpu.py"),
            "import pytest\n\n@pytest.mark.gpu\ndef test_cuda():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_gpu_v2.py"),
            "import pytest\n\n@pytest.mark.gpu_v2\ndef test_other():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_plain.py"),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();

        // With default empty `serial_markers`, all three files stay Hermetic.
        let default_cfg = PyrnConfig::default();
        let default_files =
            discover_test_files(dir.path(), &["tests".to_owned()], None, &default_cfg).unwrap();
        assert!(
            default_files
                .iter()
                .all(|f| f.lane == ResourceLane::Hermetic)
        );

        // With configured `serial_markers = ["gpu"]`, ONLY exact `gpu` (not `gpu_v2`) routes to SerialExternal.
        let custom_cfg = PyrnConfig {
            serial_markers: vec!["gpu".to_owned(), "live_hardware".to_owned()],
            ..PyrnConfig::default()
        };
        let custom_files =
            discover_test_files(dir.path(), &["tests".to_owned()], None, &custom_cfg).unwrap();
        let lane_of = |name: &str| {
            custom_files
                .iter()
                .find(|f| f.rel_path.ends_with(name))
                .expect(name)
                .lane
        };
        assert_eq!(lane_of("test_gpu.py"), ResourceLane::SerialExternal);
        assert_eq!(lane_of("test_gpu_v2.py"), ResourceLane::Hermetic);
        assert_eq!(lane_of("test_plain.py"), ResourceLane::Hermetic);

        // Excluding `-m "not gpu"` demotes `test_gpu.py` back to Hermetic without requiring `not live_hardware`.
        let excl_files = discover_test_files(
            dir.path(),
            &["tests".to_owned()],
            Some("not gpu"),
            &custom_cfg,
        )
        .unwrap();
        assert!(excl_files.iter().all(|f| f.lane == ResourceLane::Hermetic));

        // Positive marker expressions whose required markers are all in `serial_markers`
        // route every candidate directly to `SerialExternal` (even when markers are inherited
        // from helper base classes), whereas mixed `gpu or unit` and malformed expressions stay normal.
        let forced_files = discover_test_files(
            dir.path(),
            &["tests".to_owned()],
            Some("gpu and not slow"),
            &custom_cfg,
        )
        .unwrap();
        assert!(
            forced_files
                .iter()
                .all(|f| f.lane == ResourceLane::SerialExternal)
        );
        let forced_or = discover_test_files(
            dir.path(),
            &["tests".to_owned()],
            Some("gpu or live_hardware"),
            &custom_cfg,
        )
        .unwrap();
        assert!(
            forced_or
                .iter()
                .all(|f| f.lane == ResourceLane::SerialExternal)
        );
        let mixed_or = discover_test_files(
            dir.path(),
            &["tests".to_owned()],
            Some("gpu or unit"),
            &custom_cfg,
        )
        .unwrap();
        assert_eq!(
            mixed_or
                .iter()
                .find(|f| f.rel_path.ends_with("test_plain.py"))
                .unwrap()
                .lane,
            ResourceLane::Hermetic
        );
        let malformed = discover_test_files(
            dir.path(),
            &["tests".to_owned()],
            Some("gpu(broken)"),
            &custom_cfg,
        )
        .unwrap();
        assert_eq!(
            malformed
                .iter()
                .find(|f| f.rel_path.ends_with("test_plain.py"))
                .unwrap()
                .lane,
            ResourceLane::Hermetic
        );
    }

    #[test]
    fn discovery_migrations_and_fingerprint_preserve_target_packages_and_skip_root_build_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let write = |rel: &str, body: &str| {
            let p = root.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&p, body).unwrap();
        };

        write("src/demo/__init__.py", "");
        write("src/demo/target/__init__.py", "");
        write(
            "src/demo/target/models.py",
            "class TargetModel:\n    v = 1\n",
        );
        write(
            "tests/target/test_attestation.py",
            "def test_ok():\n    assert True\n",
        );
        // Candidate-added doc/build markers MUST NOT hide nested `tests/site/` suites!
        write("tests/mkdocs.yml", "site_name: marker\n");
        write("tests/zensical.toml", "title = \"marker\"\n");
        write(
            "tests/site/test_site.py",
            "def test_site():\n    assert True\n",
        );
        // Root build directories (without `__init__.py`) MUST be skipped everywhere, including
        // when targeted explicitly at walk depth 0 (staying in sync with `scan_repo_fingerprint`).
        write("target/debug/test_ignored.py", "def test_bad(): pass\n");
        write("build/test_build_ignored.py", "def test_bad(): pass\n");
        write("build/sub/test_sub_ignored.py", "def test_bad(): pass\n");

        let cfg = PyrnConfig::default();
        for targets in [vec!["tests".to_owned()], vec![".".to_owned()]] {
            let files = discover_test_files(root, &targets, None, &cfg).unwrap();
            let rels: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
            assert_eq!(
                rels,
                vec![
                    "tests/site/test_site.py",
                    "tests/target/test_attestation.py"
                ],
                "targets={targets:?} should discover tests/target and tests/site while skipping root build/target dirs"
            );
        }
        let target_only =
            discover_test_files(root, &["tests/target".to_owned()], None, &cfg).unwrap();
        assert_eq!(
            target_only
                .iter()
                .map(|f| f.rel_path.as_str())
                .collect::<Vec<_>>(),
            vec!["tests/target/test_attestation.py"]
        );
        for skipped_target in ["build", "build/sub", "target"] {
            let skipped =
                discover_test_files(root, &[skipped_target.to_owned()], None, &cfg).unwrap();
            assert!(
                skipped.is_empty(),
                "explicit root build target '{skipped_target}' must stay skipped to match scan_repo_fingerprint"
            );
        }

        let mig_v1 = compute_migrations_hash(root, "python3");
        let fp_v1 = scan_repo_fingerprint(root, &cfg);
        assert!(
            fp_v1
                .test_files
                .contains_key("tests/target/test_attestation.py")
        );
        assert!(fp_v1.test_files.contains_key("tests/site/test_site.py"));
        assert!(!fp_v1.test_files.contains_key("build/test_build_ignored.py"));

        write(
            "src/demo/target/models.py",
            "class TargetModel:\n    v = 2\n",
        );
        let mig_v2 = compute_migrations_hash(root, "python3");
        let fp_v2 = scan_repo_fingerprint(root, &cfg);
        assert_ne!(
            mig_v1, mig_v2,
            "compute_migrations_hash must include src/demo/target/models.py"
        );
        assert_ne!(
            fp_v1.core_epoch, fp_v2.core_epoch,
            "scan_repo_fingerprint must include src/demo/target/models.py"
        );
    }
}
