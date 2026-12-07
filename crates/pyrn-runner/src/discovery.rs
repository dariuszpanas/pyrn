//! Fast Rust test discovery, static resource-affinity classification,
//! BLAKE3 schema/code epoch fingerprinting, and content-hash + deletion invalidation.

use crate::isolation::clean_canonical_path;
pub use crate::plugin_cache::PluginCacheCounters;
use crate::plugin_cache::{
    DistDirListing, EntryPointsCachePayload, FileProof, PluginProbeRecorder,
    PluginSummaryCachePayload, current_time_ns, entry_points_cache_file, lookup_entry_points_cache,
    lookup_plugin_summary_cache, plugin_summary_cache_file, read_file_with_proof,
    resolve_plugin_cache_dir, scan_dist_dir_listing, store_entry_points_cache,
    store_plugin_summary_cache,
};
use crate::protocol::ResourceLane;
use anyhow::{Context, Result, bail};
use pyrn_core::config::PyrnConfig;
use pyrn_core::tree::normalize_rel_path;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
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
    /// Enclosing pytest `Package` directories (`<dir>/__init__.py`) whose `scope="package"`
    /// fixtures (directly, transitively, or via fail-closed dynamic/autouse conftest definitions)
    /// are active for this test file. Files sharing any package root are scheduled as a
    /// lifecycle-aware group so package fixtures set up and tear down once per package.
    pub package_fixture_roots: Vec<String>,
    /// `true` strictly when this non-`.py` file was included speculatively by Rust directory
    /// traversal under an ancestor `pytest_collect_file` hook rather than targeted explicitly as a
    /// file or `file::nodeid`.
    pub speculative_custom_file: bool,
}

const UNAMBIGUOUS_DJANGO_DB_INDICATORS: &[&str] = &[
    "django_db",
    "transactional_db",
    "django_db_reset_sequences",
    "django_db_serialized_rollback",
    "admin_client",
    "admin_user",
    "MigrationExecutor",
    "TransactionTestCase",
    "LiveServerTestCase",
    "StaticLiveServerTestCase",
    "APITestCase",
    "APITransactionTestCase",
    "django.test.TestCase",
];

const CONTEXTUAL_DJANGO_DB_INDICATORS: &[&str] =
    &["(db)", "(db,", ", db)", ", db,", "db:", "live_server"];

fn file_mentions_django(content: &str) -> bool {
    content.contains("from django")
        || content.contains("import django")
        || content.contains("django.test")
        || content.contains("django.db")
        || content.contains("rest_framework.test")
        || content.contains("pytest_django")
}

fn has_django_db_indicator(content: &str, project_uses_django: bool) -> bool {
    if UNAMBIGUOUS_DJANGO_DB_INDICATORS
        .iter()
        .any(|pat| content.contains(pat))
    {
        return true;
    }
    let django_context = project_uses_django || file_mentions_django(content);
    if django_context
        && CONTEXTUAL_DJANGO_DB_INDICATORS
            .iter()
            .any(|pat| content.contains(pat))
    {
        return true;
    }
    // Distinguish Django `TestCase` subclasses from plain stdlib `unittest.TestCase`.
    (content.contains("TestCase)") || content.contains("(TestCase"))
        && file_mentions_django(content)
}

pub(crate) fn detect_django_project_on_disk(
    root_canon: &Path,
    env_map: Option<&BTreeMap<String, String>>,
    explicit_active_plugins: &[String],
    testpaths: &[String],
) -> bool {
    let has_dsm_env = env_map
        .and_then(|m| crate::env_fp::env_get(m, "DJANGO_SETTINGS_MODULE"))
        .is_some_and(|v| !v.trim().is_empty())
        || (env_map.is_none()
            && std::env::var("DJANGO_SETTINGS_MODULE")
                .ok()
                .is_some_and(|v| !v.trim().is_empty()));
    if has_dsm_env {
        return true;
    }

    if explicit_active_plugins.iter().any(|p| {
        let low = p.to_ascii_lowercase();
        low == "django" || low == "pytest_django" || low.starts_with("pytest_django.")
    }) {
        return true;
    }

    let manage_py = root_canon.join("manage.py");
    if manage_py.is_file()
        && let Some(text) = read_text_lossy(&manage_py)
        && (text.contains("DJANGO_SETTINGS_MODULE") || text.contains("django"))
    {
        return true;
    }

    for cfg_name in [
        "pyproject.toml",
        "pytest.ini",
        ".pytest.ini",
        "setup.cfg",
        "tox.ini",
    ] {
        let cfg_path = root_canon.join(cfg_name);
        if cfg_path.is_file()
            && let Some(text) = read_text_lossy(&cfg_path)
            && text.lines().any(|line| {
                let trimmed = line.trim();
                !trimmed.starts_with('#')
                    && !trimmed.starts_with(';')
                    && (trimmed.contains("DJANGO_SETTINGS_MODULE")
                        || trimmed.contains("pytest-django")
                        || trimmed.contains("pytest_django"))
            })
        {
            return true;
        }
    }

    let mut conftest_candidates: Vec<PathBuf> = vec![
        root_canon.join("conftest.py"),
        root_canon.join("tests").join("conftest.py"),
    ];
    for tp in testpaths {
        let trimmed = tp.trim();
        if !trimmed.is_empty() {
            let p = Path::new(trimmed);
            let abs = if p.is_absolute() {
                p.join("conftest.py")
            } else {
                root_canon.join(p).join("conftest.py")
            };
            if !conftest_candidates.contains(&abs) {
                conftest_candidates.push(abs);
            }
        }
    }
    for cf_path in conftest_candidates {
        if cf_path.is_file()
            && let Some(text) = read_text_lossy(&cf_path)
            && (file_mentions_django(&text) || text.contains("django_db"))
        {
            return true;
        }
    }

    false
}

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

fn contains_scope_assignment(content: &str, scope_name: &str) -> bool {
    let dq = format!("\"{scope_name}\"");
    let sq = format!("'{scope_name}'");
    if content.contains(&format!("scope={dq}"))
        || content.contains(&format!("scope={sq}"))
        || content.contains(&format!("fixture({dq}"))
        || content.contains(&format!("fixture({sq}"))
    {
        return true;
    }
    if !content.contains(scope_name) {
        return false;
    }
    // Whitespace-tolerant `scope = "module"` or `fixture( "module"` check.
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains(&format!("scope={dq}"))
            || compact.contains(&format!("scope={sq}"))
            || compact.contains(&format!("fixture({dq}"))
            || compact.contains(&format!("fixture({sq}"))
        {
            return true;
        }
    }
    false
}

fn contains_module_or_package_fixture(content: &str) -> bool {
    MODULE_FIXTURE_INDICATORS
        .iter()
        .any(|pat| content.contains(pat))
        || contains_scope_assignment(content, "module")
        || contains_scope_assignment(content, "package")
}

fn contains_strict_module_hook(content: &str) -> bool {
    STRICT_MODULE_HOOK_INDICATORS
        .iter()
        .any(|pat| content.contains(pat))
        || contains_scope_assignment(content, "package")
}

const STATEFUL_CLASS_INDICATORS: &[&str] = &[
    "def setup_class(",
    "def teardown_class(",
    "def setUpClass(",
    "def tearDownClass(",
    "@pytest.fixture(\"class\"",
    "@pytest.fixture('class'",
    "@fixture(\"class\"",
    "@fixture('class'",
];

fn contains_class_fixture(content: &str) -> bool {
    content.contains("@pytest.fixture(\"class\"")
        || content.contains("@pytest.fixture('class'")
        || content.contains("@fixture(\"class\"")
        || content.contains("@fixture('class'")
        || contains_scope_assignment(content, "class")
}

fn contains_stateful_class_hook(content: &str) -> bool {
    if STATEFUL_CLASS_INDICATORS
        .iter()
        .any(|pat| content.contains(pat))
        || contains_scope_assignment(content, "class")
    {
        return true;
    }
    for line in content.lines() {
        let trimmed = line.split('#').next().unwrap_or(line).trim_start();
        if let Some(rest) = trimmed
            .strip_prefix("def ")
            .or_else(|| trimmed.strip_prefix("async def "))
        {
            let name = rest
                .trim_start()
                .split(|c: char| !is_py_ident_char(c))
                .next()
                .unwrap_or("");
            if matches!(
                name,
                "setup_class" | "teardown_class" | "setUpClass" | "tearDownClass"
            ) {
                return true;
            }
        }
    }
    false
}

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
    pub has_stateful_class: bool,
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

fn is_module_hook_name(name: &str) -> bool {
    matches!(
        name,
        "setup_module" | "teardown_module" | "setUpModule" | "tearDownModule"
    )
}

fn contains_imported_or_assigned_module_hook(content: &str) -> bool {
    if !content.contains("setup_module")
        && !content.contains("teardown_module")
        && !content.contains("setUpModule")
        && !content.contains("tearDownModule")
    {
        return false;
    }
    let mut scope_tracker = ModuleScopeTracker::default();
    for (indent, stmt) in split_python_logical_lines(content) {
        let code = stmt.trim();
        if code.is_empty() || !scope_tracker.step(indent, code) {
            continue;
        }
        for part in module_level_simple_stmts(code) {
            if let Some((lhs, _)) = find_top_level_assign(part)
                && is_module_hook_name(lhs)
            {
                return true;
            }
            if let Some((_, _, ParsedFromImportItems::Named(pairs))) = parse_from_import_stmt(part)
                && pairs.iter().any(|(_, alias)| is_module_hook_name(alias))
            {
                return true;
            }
        }
    }
    false
}

fn contains_assigned_class_hook(content: &str) -> bool {
    if !content.contains("class ")
        || (!content.contains("setup_class")
            && !content.contains("teardown_class")
            && !content.contains("setUpClass")
            && !content.contains("tearDownClass"))
    {
        return false;
    }
    parse_module_classes(content, &[])
        .classes
        .values()
        .any(|cls| cls.has_own_stateful_hook)
}

fn detect_file_hints(content: &str) -> FileHints {
    let parsed_scopes = classify_parsed_fixture_scopes(content);
    let has_strict_module_hook = contains_strict_module_hook(content)
        || parsed_scopes.has_package
        || contains_imported_or_assigned_module_hook(content);
    let has_stateful_class = contains_stateful_class_hook(content)
        || parsed_scopes.has_class
        || contains_assigned_class_hook(content);
    let has_blocking_io = BLOCKING_IO_INDICATORS
        .iter()
        .any(|pat| content.contains(pat))
        || (content.contains("from time import") && content.contains("sleep("));
    FileHints {
        has_strict_module_hook,
        has_stateful_class,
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
    let canon_opt = fs::canonicalize(path).ok().map(clean_canonical_path);
    if let Ok(guard) = file_hints_cache().read() {
        if let Some(&hints) = guard.get(path) {
            return hints;
        }
        if let Some(ref canon) = canon_opt
            && let Some(&hints) = guard.get(canon)
        {
            return hints;
        }
    }
    let Ok(bytes) = fs::read(path) else {
        return FileHints::default();
    };
    let content = String::from_utf8_lossy(&bytes);
    let mut hints = detect_file_hints(&content);
    let effective_path = canon_opt.as_deref().unwrap_or(path);
    if !hints.has_stateful_class
        && effective_path.extension().and_then(|e| e.to_str()) == Some("py")
        && let Some(parent) = effective_path.parent()
    {
        if file_has_inherited_stateful_class(parent, effective_path, &content, &[], &[], &[], None)
        {
            hints.has_stateful_class = true;
        } else {
            let requested = extract_test_requested_fixtures(&content, &[], &[]);
            let mut cur = Some(parent);
            let mut hops = 0usize;
            while let Some(dir) = cur {
                if hops > 16 {
                    break;
                }
                let cf = dir.join("conftest.py");
                if cf.is_file()
                    && let Some(cf_text) = read_text_lossy(&cf)
                {
                    let summary = parse_conftest_module_fixtures(&cf_text);
                    if summary.dynamic_class_scope
                        || summary.defs.iter().any(|d| {
                            d.is_class_scope
                                && (d.autouse
                                    || requested.has_dynamic_request
                                    || requested.names.contains(&d.name)
                                    || identifier_in_source(&content, &d.name))
                        })
                    {
                        hints.has_stateful_class = true;
                        break;
                    }
                }
                if dir.join("pyproject.toml").exists()
                    || dir.join("pytest.ini").exists()
                    || dir.join(".pytest.ini").exists()
                    || dir.join("pytest.toml").exists()
                    || dir.join(".git").exists()
                {
                    break;
                }
                hops += 1;
                cur = dir.parent();
            }
        }
    }
    hints
}

/// Returns `true` if `path` defines imperative module hooks (`setUpModule`, `tearDownModule`,
/// `setup_module`, `teardown_module`) or a `scope="package"` fixture that must never be split
/// across parallel shards.
#[must_use]
pub fn has_strict_module_hook(path: &Path) -> bool {
    lookup_file_hints(path).has_strict_module_hook
}

/// Returns `true` if `path` defines stateful class lifecycle hooks (`setup_class`,
/// `teardown_class`, `setUpClass`, `tearDownClass`) or uses a `scope="class"` fixture
/// (inline or from an ancestor `conftest.py`) that must not be split across parallel shards.
#[must_use]
pub fn has_stateful_class(path: &Path) -> bool {
    lookup_file_hints(path).has_stateful_class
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

fn resolve_target_preserving_repo_symlinks(
    root_canon: &Path,
    project_root: &Path,
    raw_path: &str,
) -> Result<(PathBuf, PathBuf, bool, String)> {
    let p = PathBuf::from(raw_path);
    let full = if p.is_absolute() {
        p.clone()
    } else {
        project_root.join(&p)
    };
    if fs::metadata(&full).is_err() {
        bail!("target path does not exist: '{raw_path}'");
    }
    let deref_canon = clean_canonical_path(
        fs::canonicalize(&full).with_context(|| format!("resolve target path '{raw_path}'"))?,
    );

    // Lexical `..` collapsing after a directory symlink can redirect to a different existing file
    // (`link -> other/nested`, `link/../test_x.py`), so only accept a lexical candidate when it
    // still resolves to the same filesystem target as `deref_canon`.
    let same_target = |cand: &Path| {
        fs::canonicalize(cand)
            .map(clean_canonical_path)
            .is_ok_and(|c| c == deref_canon)
    };
    if !p.is_absolute() {
        let cand = lexically_normalize_path(&root_canon.join(&p));
        if cand == root_canon && same_target(&cand) {
            return Ok((cand, deref_canon, true, String::new()));
        }
        if let Some(rel) = strip_repo_root_posix(root_canon, &cand)
            && same_target(&cand)
        {
            return Ok((cand, deref_canon, true, rel));
        }
    } else {
        let cleaned = lexically_normalize_path(&clean_canonical_path(p));
        if cleaned == root_canon && same_target(&cleaned) {
            return Ok((cleaned, deref_canon, true, String::new()));
        }
        if let Some(rel) = strip_repo_root_posix(root_canon, &cleaned)
            && same_target(&cleaned)
        {
            return Ok((cleaned, deref_canon, true, rel));
        }
        if fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_symlink())
            && let (Some(parent), Some(name)) = (full.parent(), full.file_name())
            && let Ok(parent_canon) = fs::canonicalize(parent)
        {
            let joined = clean_canonical_path(parent_canon).join(name);
            if let Some(rel) = strip_repo_root_posix(root_canon, &joined) {
                return Ok((joined, deref_canon, true, rel));
            }
        }
    }

    let is_inside_root = deref_canon == root_canon || deref_canon.strip_prefix(root_canon).is_ok();
    let rel = to_rel_posix(root_canon, &deref_canon);
    Ok((deref_canon.clone(), deref_canon, is_inside_root, rel))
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

        let (lexical_path, deref_canon, is_inside_root, rel) =
            resolve_target_preserving_repo_symlinks(&root_canon, project_root, raw_path)?;

        if deref_canon.is_dir() {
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
        } else if deref_canon.is_file() {
            if let Some(selector) = selector_opt {
                if !is_inside_root {
                    bail!(
                        "invalid nodeid target '{raw}': target file must be inside the repository root"
                    );
                }
                let ext_lower = lexical_path
                    .extension()
                    .or_else(|| deref_canon.extension())
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase);
                let is_py_or_doctest = matches!(ext_lower.as_deref(), Some("py" | "txt" | "rst"));
                if !is_py_or_doctest
                    && !has_ancestor_custom_collector(&root_canon, &lexical_path)
                    && !has_ancestor_custom_collector(&root_canon, &deref_canon)
                {
                    bail!("invalid nodeid target '{raw}': '{raw_path}' is not a Python (.py) file");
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

/// Effective environment inputs forwarded into test discovery for `PYTEST_ADDOPTS`,
/// `PYTEST_PLUGINS`, `PYTEST_DISABLE_PLUGIN_AUTOLOAD`, `PYTHONPATH`, and `pytest11`
/// entry-point inspection.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DiscoveryEnv<'a> {
    pub(crate) addopts: Option<&'a str>,
    pub(crate) plugins: Option<&'a str>,
    pub(crate) disable_plugin_autoload: bool,
    pub(crate) pythonpath: Option<&'a str>,
    pub(crate) python_exe: Option<&'a str>,
    pub(crate) env_map: Option<&'a BTreeMap<String, String>>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct DiscoveryEnvWithCache<'a> {
    pub(crate) env: &'a DiscoveryEnv<'a>,
    pub(crate) cache_dir: Option<&'a Path>,
    pub(crate) disable_plugin_cache: bool,
    pub(crate) disable_shared_discovery_cache: bool,
}

/// Explicit environment and cache overrides for [`discover_test_files_with_cache_report`].
#[derive(Clone, Copy, Debug, Default)]
pub struct ExplicitDiscoveryEnv<'a> {
    pub addopts: Option<&'a str>,
    pub plugins: Option<&'a str>,
    pub disable_plugin_autoload: bool,
    pub pythonpath: Option<&'a str>,
    pub python_exe: Option<&'a str>,
    pub cache_dir: Option<&'a Path>,
    pub disable_plugin_cache: bool,
    pub disable_shared_discovery_cache: bool,
}

/// Output of [`discover_test_files_with_cache_report`], pairing discovered files and resolved
/// targets with per-invocation plugin-summary cache hit/miss counters.
#[derive(Clone, Debug)]
pub struct DiscoveryWithCacheReport {
    pub files: Vec<DiscoveredFile>,
    pub resolved: ResolvedTargets,
    pub cache_counters: PluginCacheCounters,
}

#[derive(Clone, Debug)]
pub(crate) struct EffectiveDiscoveryConfig {
    pub(crate) config: PyrnConfig,
    pub(crate) doctest_modules: bool,
    pub(crate) doctest_globs: Vec<String>,
    pub(crate) explicit_testpaths: bool,
    pub(crate) active_plugins: Vec<String>,
    pub(crate) disabled_plugins: BTreeSet<String>,
    pub(crate) extra_pythonpath: Vec<String>,
    pub(crate) usefixtures: Vec<String>,
    pub(crate) asyncio_stateful_loop_scope: bool,
    pub(crate) configured_report_outputs: Vec<PathBuf>,
}

fn read_text_lossy(path: &Path) -> Option<String> {
    fs::read(path)
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) fn split_shell_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' && matches!(chars.peek(), Some('"' | '\\')) {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            c if c.is_whitespace() => {
                if has_token {
                    out.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            '\\' => {
                #[cfg(not(windows))]
                if let Some(next) = chars.next() {
                    cur.push(next);
                    has_token = true;
                    continue;
                }
                cur.push(ch);
                has_token = true;
            }
            other => {
                cur.push(other);
                has_token = true;
            }
        }
    }
    if has_token {
        out.push(cur);
    }
    out
}

pub(crate) fn shlex_quote_ini_token(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| !c.is_whitespace() && !matches!(c, '\'' | '"' | '\\'))
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}

fn split_ini_values(raw: &str) -> Vec<String> {
    split_shell_tokens(raw)
        .into_iter()
        .filter(|s| !s.is_empty())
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
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && trimmed.starts_with('[') {
            let header = trimmed
                .split(['#', ';'])
                .next()
                .unwrap_or(trimmed)
                .trim_end();
            if header.ends_with(']') {
                let sec = header[1..header.len() - 1].trim();
                in_section = sec == target_section;
                if in_section {
                    found = true;
                }
                current_key = None;
                continue;
            }
        }
        if !in_section {
            continue;
        }
        let is_continuation = raw_line.starts_with(' ') || raw_line.starts_with('\t');
        if is_continuation && let Some(ref key) = current_key {
            if !trimmed.is_empty()
                && let Some(existing) = entries.get_mut(key)
            {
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

fn extract_toml_str_list_allow_empty(val: Option<&toml::Value>) -> Option<Vec<String>> {
    match val? {
        toml::Value::Array(arr) => {
            let mut items = Vec::with_capacity(arr.len());
            for v in arr {
                let s = v.as_str()?.trim();
                if !s.is_empty() {
                    items.push(s.to_owned());
                }
            }
            Some(items)
        }
        toml::Value::String(s) => Some(split_ini_values(s)),
        _ => None,
    }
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
            .flat_map(|elem| {
                if elem.is_empty() {
                    vec![String::new()]
                } else {
                    split_shell_tokens(elem)
                }
            })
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
        if extract_toml_str_list_allow_empty(table.get("norecursedirs")).is_some()
            || extract_toml_str_list_allow_empty(
                table.get("runner").and_then(|r| r.get("norecursedirs")),
            )
            .is_some()
        {
            self.norecursedirs = true;
        }
    }
}

fn extend_unique_strings(dst: &mut Vec<String>, items: Vec<String>) {
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty() && !dst.iter().any(|existing| existing == trimmed) {
            dst.push(trimmed.to_owned());
        }
    }
}

#[derive(Clone, Debug, Default)]
struct ExtraPytestDiscoveryOpts {
    usefixtures: Vec<String>,
    doctest_glob: Option<Vec<String>>,
    asyncio_fixture_loop_scope: Option<String>,
    asyncio_test_loop_scope: Option<String>,
    log_file: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
}

fn parse_optional_config_output_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

fn is_stateful_asyncio_loop_scope(raw: &str) -> bool {
    matches!(
        raw.trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_ascii_lowercase()
            .as_str(),
        "module" | "package" | "class"
    )
}

impl ExtraPytestDiscoveryOpts {
    fn clear(&mut self) {
        self.usefixtures.clear();
        self.doctest_glob = None;
        self.asyncio_fixture_loop_scope = None;
        self.asyncio_test_loop_scope = None;
        self.log_file = None;
        self.cache_dir = None;
    }

    fn apply_from_toml_table(&mut self, table: &toml::Value) {
        if let Some(v) = extract_toml_str_list(table.get("usefixtures")) {
            extend_unique_strings(&mut self.usefixtures, v);
        }
        if let Some(v) = extract_toml_str_list(table.get("doctest_glob")) {
            self.doctest_glob = Some(v);
        }
        if let Some(s) = table
            .get("asyncio_default_fixture_loop_scope")
            .and_then(toml::Value::as_str)
        {
            self.asyncio_fixture_loop_scope = Some(s.trim().to_owned());
        }
        if let Some(s) = table
            .get("asyncio_default_test_loop_scope")
            .and_then(toml::Value::as_str)
        {
            self.asyncio_test_loop_scope = Some(s.trim().to_owned());
        }
        if let Some(s) = table.get("log_file").and_then(toml::Value::as_str) {
            self.log_file = parse_optional_config_output_path(s);
        }
        if let Some(s) = table.get("cache_dir").and_then(toml::Value::as_str) {
            self.cache_dir = parse_optional_config_output_path(s);
        }
    }

    fn apply_from_ini_entries(&mut self, entries: &BTreeMap<String, String>) {
        if let Some(raw) = entries.get("usefixtures") {
            extend_unique_strings(&mut self.usefixtures, split_ini_values(raw));
        }
        if let Some(raw) = entries.get("doctest_glob") {
            let v = split_ini_values(raw);
            if !v.is_empty() {
                self.doctest_glob = Some(v);
            }
        }
        if let Some(raw) = entries.get("asyncio_default_fixture_loop_scope") {
            self.asyncio_fixture_loop_scope = Some(raw.trim().to_owned());
        }
        if let Some(raw) = entries.get("asyncio_default_test_loop_scope") {
            self.asyncio_test_loop_scope = Some(raw.trim().to_owned());
        }
        if let Some(raw) = entries.get("log_file") {
            self.log_file = parse_optional_config_output_path(raw);
        }
        if let Some(raw) = entries.get("cache_dir") {
            self.cache_dir = parse_optional_config_output_path(raw);
        }
    }

    fn has_stateful_asyncio_loop_scope(&self) -> bool {
        self.asyncio_fixture_loop_scope
            .as_deref()
            .is_some_and(is_stateful_asyncio_loop_scope)
            || self
                .asyncio_test_loop_scope
                .as_deref()
                .is_some_and(is_stateful_asyncio_loop_scope)
    }
}

fn apply_toml_pytest_table(
    cfg: &mut PyrnConfig,
    table: &toml::Value,
    explicit_testpaths: &mut bool,
    config_addopts_tokens: &mut Vec<String>,
    extra_pythonpath: &mut Vec<String>,
    extra_opts: &mut ExtraPytestDiscoveryOpts,
    pyrn_overrides: PyrnDiscoveryOverrides,
) {
    if let Some(v) = extract_toml_str_list(table.get("testpaths")) {
        if !pyrn_overrides.testpaths {
            cfg.testpaths = v;
        }
        *explicit_testpaths = true;
    }
    if !pyrn_overrides.python_files
        && let Some(v) = extract_toml_str_list_allow_empty(table.get("python_files"))
    {
        cfg.python_files = v;
    }
    if !pyrn_overrides.python_classes
        && let Some(v) = extract_toml_str_list_allow_empty(table.get("python_classes"))
    {
        cfg.python_classes = v;
    }
    if !pyrn_overrides.python_functions
        && let Some(v) = extract_toml_str_list_allow_empty(table.get("python_functions"))
    {
        cfg.python_functions = v;
    }
    if !pyrn_overrides.norecursedirs
        && let Some(v) = extract_toml_str_list_allow_empty(table.get("norecursedirs"))
    {
        cfg.norecursedirs = v;
    }
    if let Some(v) = extract_toml_str_list(table.get("pythonpath")) {
        extend_unique_strings(extra_pythonpath, v);
    }
    if let Some(addopts_val) = table.get("addopts") {
        let raw_args = pyrn_core::config::extract_toml_addopts_args(addopts_val);
        let parsed = pyrn_core::config::parse_addopts_ignore_rules(&raw_args);
        cfg.pytest_ignore = parsed.ignore;
        cfg.pytest_ignore_globs = parsed.ignore_globs;
        cfg.pytest_addopts_roots = parsed.roots;
        cfg.pytest_addopts_unresolved_roots = parsed.unresolved_roots;
    }
    let tokens = extract_toml_addopts_tokens(table.get("addopts"));
    if !tokens.is_empty() {
        *config_addopts_tokens = tokens;
    }
    extra_opts.apply_from_toml_table(table);
}

fn apply_ini_pytest_entries(
    cfg: &mut PyrnConfig,
    entries: &BTreeMap<String, String>,
    explicit_testpaths: &mut bool,
    config_addopts_tokens: &mut Vec<String>,
    extra_pythonpath: &mut Vec<String>,
    extra_opts: &mut ExtraPytestDiscoveryOpts,
    pyrn_overrides: PyrnDiscoveryOverrides,
) {
    if !pyrn_overrides.testpaths
        && let Some(raw) = entries.get("testpaths")
    {
        let v = split_ini_values(raw);
        if !v.is_empty() {
            cfg.testpaths = v;
            *explicit_testpaths = true;
        }
    }
    if !pyrn_overrides.python_files
        && let Some(raw) = entries.get("python_files")
    {
        cfg.python_files = split_ini_values(raw);
    }
    if !pyrn_overrides.python_classes
        && let Some(raw) = entries.get("python_classes")
    {
        cfg.python_classes = split_ini_values(raw);
    }
    if !pyrn_overrides.python_functions
        && let Some(raw) = entries.get("python_functions")
    {
        cfg.python_functions = split_ini_values(raw);
    }
    if !pyrn_overrides.norecursedirs
        && let Some(raw) = entries.get("norecursedirs")
    {
        cfg.norecursedirs = split_ini_values(raw);
    }
    if let Some(raw) = entries.get("pythonpath") {
        extend_unique_strings(extra_pythonpath, split_ini_values(raw));
    }
    if let Some(raw) = entries.get("addopts") {
        let raw_args = pyrn_core::config::split_addopts_args(raw);
        let parsed = pyrn_core::config::parse_addopts_ignore_rules(&raw_args);
        cfg.pytest_ignore = parsed.ignore;
        cfg.pytest_ignore_globs = parsed.ignore_globs;
        cfg.pytest_addopts_roots = parsed.roots;
        cfg.pytest_addopts_unresolved_roots = parsed.unresolved_roots;
        *config_addopts_tokens = split_shell_tokens(raw);
    }
    extra_opts.apply_from_ini_entries(entries);
}

fn load_explicit_pytest_config_file(
    cfg: &mut PyrnConfig,
    cfg_path: &Path,
    explicit_testpaths: &mut bool,
    config_addopts_tokens: &mut Vec<String>,
    extra_pythonpath: &mut Vec<String>,
    extra_opts: &mut ExtraPytestDiscoveryOpts,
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
    cfg.pytest_ignore.clear();
    cfg.pytest_ignore_globs.clear();
    cfg.pytest_addopts_roots.clear();
    cfg.pytest_addopts_unresolved_roots.clear();
    *explicit_testpaths = false;
    config_addopts_tokens.clear();
    extra_pythonpath.clear();
    extra_opts.clear();

    let no_overrides = PyrnDiscoveryOverrides::default();
    if is_toml {
        if let Ok(val) = toml::from_str::<toml::Value>(&text) {
            if let Some(tbl) = val.get("pytest").filter(|v| v.is_table()) {
                apply_toml_pytest_table(
                    cfg,
                    tbl,
                    explicit_testpaths,
                    config_addopts_tokens,
                    extra_pythonpath,
                    extra_opts,
                    no_overrides,
                );
            } else if let Some(pytest_tbl) = val
                .get("tool")
                .and_then(|t| t.get("pytest"))
                .filter(|v| v.is_table())
            {
                let native_has_keys = pytest_tbl
                    .as_table()
                    .is_some_and(|t| t.keys().any(|k| k != "ini_options"));
                let native_has_addopts = pytest_tbl.get("addopts").is_some();
                if let Some(ini) = pytest_tbl.get("ini_options").filter(|v| v.is_table()) {
                    apply_toml_pytest_table(
                        cfg,
                        ini,
                        explicit_testpaths,
                        config_addopts_tokens,
                        extra_pythonpath,
                        extra_opts,
                        no_overrides,
                    );
                    if native_has_addopts {
                        config_addopts_tokens.clear();
                        cfg.pytest_ignore.clear();
                        cfg.pytest_ignore_globs.clear();
                        cfg.pytest_addopts_roots.clear();
                        cfg.pytest_addopts_unresolved_roots.clear();
                    }
                }
                if native_has_keys {
                    apply_toml_pytest_table(
                        cfg,
                        pytest_tbl,
                        explicit_testpaths,
                        config_addopts_tokens,
                        extra_pythonpath,
                        extra_opts,
                        no_overrides,
                    );
                }
            }
        }
    } else if let Some(entries) = parse_ini_section_entries(&text, "pytest")
        .or_else(|| parse_ini_section_entries(&text, "tool:pytest"))
    {
        apply_ini_pytest_entries(
            cfg,
            &entries,
            explicit_testpaths,
            config_addopts_tokens,
            extra_pythonpath,
            extra_opts,
            PyrnDiscoveryOverrides::default(),
        );
    }
}

fn inspect_project_pytest_configs(
    root_canon: &Path,
    cfg: &mut PyrnConfig,
    explicit_testpaths: &mut bool,
    config_addopts_tokens: &mut Vec<String>,
    extra_pythonpath: &mut Vec<String>,
    extra_opts: &mut ExtraPytestDiscoveryOpts,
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
    // Apply `pyrn.toml` then `.pyrn.toml` so `.pyrn.toml` consistently takes precedence over
    // `pyrn.toml` (aligned with `pyrn_core::config::PyrnConfig`).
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
                    extra_pythonpath,
                    extra_opts,
                    pyrn_overrides,
                );
                cfg.pytest_config_source = Some(native_toml.to_owned());
            } else {
                if extract_toml_str_list(tbl.get("testpaths")).is_some() {
                    *explicit_testpaths = true;
                }
                if let Some(v) = extract_toml_str_list(tbl.get("pythonpath")) {
                    extend_unique_strings(extra_pythonpath, v);
                }
                let toks = extract_toml_addopts_tokens(tbl.get("addopts"));
                if !toks.is_empty() {
                    *config_addopts_tokens = toks;
                }
                extra_opts.apply_from_toml_table(tbl);
            }
            return;
        }
    }

    for ini_name in ["pytest.ini", ".pytest.ini"] {
        if matches_active(ini_name)
            && let Some(text) = read_text_lossy(&root_canon.join(ini_name))
            && let Some(entries) = parse_ini_section_entries(&text, "pytest")
        {
            if apply_missing {
                apply_ini_pytest_entries(
                    cfg,
                    &entries,
                    explicit_testpaths,
                    config_addopts_tokens,
                    extra_pythonpath,
                    extra_opts,
                    pyrn_overrides,
                );
                cfg.pytest_config_source = Some(ini_name.to_owned());
            } else {
                if entries
                    .get("testpaths")
                    .is_some_and(|raw| !split_ini_values(raw).is_empty())
                {
                    *explicit_testpaths = true;
                }
                if let Some(raw) = entries.get("pythonpath") {
                    extend_unique_strings(extra_pythonpath, split_ini_values(raw));
                }
                if let Some(raw) = entries.get("addopts") {
                    *config_addopts_tokens = split_shell_tokens(raw);
                }
                extra_opts.apply_from_ini_entries(&entries);
            }
            return;
        }
    }

    if matches_active("pyproject.toml")
        && let Some(text) = read_text_lossy(&root_canon.join("pyproject.toml"))
        && let Ok(val) = toml::from_str::<toml::Value>(&text)
        && let Some(pytest_tbl) = val
            .get("tool")
            .and_then(|t| t.get("pytest"))
            .filter(|v| v.is_table())
    {
        let ini_tbl = pytest_tbl.get("ini_options").filter(|v| v.is_table());
        let native_has_keys = pytest_tbl
            .as_table()
            .is_some_and(|t| t.keys().any(|k| k != "ini_options"));
        if ini_tbl.is_some() || native_has_keys {
            let native_has_addopts = pytest_tbl.get("addopts").is_some();
            if let Some(tbl) = ini_tbl {
                if apply_missing {
                    apply_toml_pytest_table(
                        cfg,
                        tbl,
                        explicit_testpaths,
                        config_addopts_tokens,
                        extra_pythonpath,
                        extra_opts,
                        pyrn_overrides,
                    );
                    cfg.pytest_config_source = Some("pyproject.toml".to_owned());
                    if native_has_addopts {
                        config_addopts_tokens.clear();
                        cfg.pytest_ignore.clear();
                        cfg.pytest_ignore_globs.clear();
                        cfg.pytest_addopts_roots.clear();
                        cfg.pytest_addopts_unresolved_roots.clear();
                    }
                } else {
                    if extract_toml_str_list(tbl.get("testpaths")).is_some() {
                        *explicit_testpaths = true;
                    }
                    if let Some(v) = extract_toml_str_list(tbl.get("pythonpath")) {
                        extend_unique_strings(extra_pythonpath, v);
                    }
                    if !native_has_addopts {
                        let toks = extract_toml_addopts_tokens(tbl.get("addopts"));
                        if !toks.is_empty() {
                            *config_addopts_tokens = toks;
                        }
                    }
                    extra_opts.apply_from_toml_table(tbl);
                }
            }
            if native_has_keys {
                if apply_missing {
                    apply_toml_pytest_table(
                        cfg,
                        pytest_tbl,
                        explicit_testpaths,
                        config_addopts_tokens,
                        extra_pythonpath,
                        extra_opts,
                        pyrn_overrides,
                    );
                    cfg.pytest_config_source = Some("pyproject.toml".to_owned());
                } else {
                    if extract_toml_str_list(pytest_tbl.get("testpaths")).is_some() {
                        *explicit_testpaths = true;
                    }
                    if let Some(v) = extract_toml_str_list(pytest_tbl.get("pythonpath")) {
                        extend_unique_strings(extra_pythonpath, v);
                    }
                    if native_has_addopts {
                        *config_addopts_tokens =
                            extract_toml_addopts_tokens(pytest_tbl.get("addopts"));
                    }
                    extra_opts.apply_from_toml_table(pytest_tbl);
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
            if apply_missing {
                apply_ini_pytest_entries(
                    cfg,
                    &entries,
                    explicit_testpaths,
                    config_addopts_tokens,
                    extra_pythonpath,
                    extra_opts,
                    pyrn_overrides,
                );
                cfg.pytest_config_source = Some(fname.to_owned());
            } else {
                if entries
                    .get("testpaths")
                    .is_some_and(|raw| !split_ini_values(raw).is_empty())
                {
                    *explicit_testpaths = true;
                }
                if let Some(raw) = entries.get("pythonpath") {
                    extend_unique_strings(extra_pythonpath, split_ini_values(raw));
                }
                if let Some(raw) = entries.get("addopts") {
                    *config_addopts_tokens = split_shell_tokens(raw);
                }
                extra_opts.apply_from_ini_entries(&entries);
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
    out_doctest_globs: &mut Vec<String>,
) {
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            break;
        }
        if tok == "--doctest-modules" {
            *out_doctest_modules = true;
            i += 1;
            continue;
        }
        if tok == "--doctest-glob" {
            if let Some(val) = args.get(i + 1) {
                let clean = val.trim();
                if !clean.is_empty() {
                    out_doctest_globs.push(clean.to_owned());
                }
                i += 2;
                continue;
            }
        } else if let Some(rest) = tok.strip_prefix("--doctest-glob=") {
            let clean = rest.trim();
            if !clean.is_empty() {
                out_doctest_globs.push(clean.to_owned());
            }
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

fn is_ignored_builtin_or_disabled_plugin(name: &str) -> bool {
    matches!(
        name,
        "pytester"
            | "_pytest.pytester"
            | "xdist"
            | "xdist.looponfail"
            | "cov"
            | "pytest_cov"
            | "cacheprovider"
            | "faulthandler"
            | "warnings"
            | "capture"
            | "terminal"
            | "logging"
            | "doctest"
            | "junitxml"
            | "pastebin"
            | "unraisableexception"
            | "threadexception"
            | "stepwise"
            | "monkeypatch"
            | "tmpdir"
            | "setuponly"
            | "setupplan"
            | "debugging"
            | "python"
            | "unittest"
    )
}

fn collect_active_plugins_from_tokens(
    tokens: &[String],
    active: &mut Vec<String>,
    disabled: &mut BTreeSet<String>,
) {
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok == "--" {
            break;
        }
        let val = if tok == "-p" {
            i += 1;
            let Some(next) = tokens.get(i) else {
                break;
            };
            next.as_str()
        } else if let Some(rest) = tok.strip_prefix("-p")
            && !rest.is_empty()
            && !tok.starts_with("--")
        {
            rest
        } else {
            i += 1;
            continue;
        };
        let clean = val.trim();
        if let Some(blocked) = clean.strip_prefix("no:") {
            let blocked_name = blocked.trim();
            if !blocked_name.is_empty() {
                disabled.insert(blocked_name.to_owned());
                active.retain(|p| p != blocked_name);
            }
        } else if !clean.is_empty()
            && !is_ignored_builtin_or_disabled_plugin(clean)
            && !disabled.contains(clean)
            && !active.iter().any(|p| p == clean)
        {
            active.push(clean.to_owned());
        }
        i += 1;
    }
}

fn collect_active_plugins_from_env(
    env_plugins: Option<&str>,
    active: &mut Vec<String>,
    disabled: &mut BTreeSet<String>,
) {
    let Some(raw) = env_plugins else {
        return;
    };
    for item in raw.split(',') {
        let clean = item.trim();
        if clean.is_empty() {
            continue;
        }
        if let Some(blocked) = clean.strip_prefix("no:") {
            let blocked_name = blocked.trim();
            if !blocked_name.is_empty() {
                disabled.insert(blocked_name.to_owned());
                active.retain(|p| p != blocked_name);
            }
        } else if !is_ignored_builtin_or_disabled_plugin(clean)
            && !disabled.contains(clean)
            && !active.iter().any(|p| p == clean)
        {
            active.push(clean.to_owned());
        }
    }
}

fn extend_pytest_ignore_entries(dst: &mut Vec<String>, src: Vec<String>) {
    for item in src {
        let dup = if cfg!(windows) {
            let lc = item.to_lowercase();
            dst.iter().any(|existing| existing.to_lowercase() == lc)
        } else {
            dst.iter().any(|existing| existing == &item)
        };
        if !dup {
            dst.push(item);
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct EffectiveDiscoveryEnv<'a> {
    pub(crate) addopts: Option<&'a str>,
    pub(crate) plugins: Option<&'a str>,
    pub(crate) pythonpath: Option<&'a str>,
}

fn resolve_effective_discovery_config_with_env(
    root_canon: &Path,
    project_root: &Path,
    base: &PyrnConfig,
    options: &DiscoveryOptions<'_>,
    env: EffectiveDiscoveryEnv<'_>,
    addopts_overrides_pythonpath: bool,
) -> EffectiveDiscoveryConfig {
    let env_addopts = env.addopts;
    let env_plugins = env.plugins;
    let env_pythonpath = env.pythonpath;
    let mut cfg = base.clone();
    let mut explicit_testpaths = base.testpaths != PyrnConfig::default().testpaths;
    let mut config_addopts_tokens = Vec::new();
    let mut extra_pythonpath = Vec::new();
    let mut extra_opts = ExtraPytestDiscoveryOpts::default();

    let mut cli_config_file: Option<PathBuf> = None;
    let mut cli_overrides = Vec::new();
    let mut cli_doctest_modules = options.doctest_modules;
    let mut cli_doctest_globs = Vec::new();
    let env_tokens: Vec<String> = env_addopts.map(split_shell_tokens).unwrap_or_default();

    // Apply `PYTEST_ADDOPTS` before explicit CLI `-c` / passthrough args (matching pytest).
    if !env_tokens.is_empty() {
        parse_pytest_override_args(
            &env_tokens,
            &mut cli_config_file,
            &mut cli_overrides,
            &mut cli_doctest_modules,
            &mut cli_doctest_globs,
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
        &mut cli_doctest_globs,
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
            &mut extra_pythonpath,
            &mut extra_opts,
        );
    } else {
        inspect_project_pytest_configs(
            root_canon,
            &mut cfg,
            &mut explicit_testpaths,
            &mut config_addopts_tokens,
            &mut extra_pythonpath,
            &mut extra_opts,
        );
    }

    let apply_addopts_ini_overrides =
        |tokens: &[String],
         source_roots: &mut Vec<String>,
         extra_pythonpath: &mut Vec<String>,
         extra_opts: &mut ExtraPytestDiscoveryOpts,
         out_addopts_doctest_globs: &mut Vec<String>| {
            out_addopts_doctest_globs.clear();
            if tokens.is_empty() {
                return;
            }
            let mut addopts_cfg = None;
            let mut addopts_overrides = Vec::new();
            let mut addopts_doc = false;
            parse_pytest_override_args(
                tokens,
                &mut addopts_cfg,
                &mut addopts_overrides,
                &mut addopts_doc,
                out_addopts_doctest_globs,
            );
            for (key, val) in addopts_overrides {
                match key.as_str() {
                    "pythonpath" if addopts_overrides_pythonpath => {
                        let next_pp = split_ini_values(&val);
                        replace_pytest_pythonpath_in_source_roots(
                            source_roots,
                            extra_pythonpath,
                            &next_pp,
                        );
                        *extra_pythonpath = next_pp;
                    }
                    "usefixtures" => {
                        extra_opts.usefixtures = split_ini_values(&val);
                    }
                    "doctest_glob" => {
                        extra_opts.doctest_glob = Some(split_ini_values(&val));
                    }
                    "asyncio_default_fixture_loop_scope" => {
                        extra_opts.asyncio_fixture_loop_scope = Some(val.trim().to_owned());
                    }
                    "asyncio_default_test_loop_scope" => {
                        extra_opts.asyncio_test_loop_scope = Some(val.trim().to_owned());
                    }
                    "log_file" => {
                        extra_opts.log_file = parse_optional_config_output_path(&val);
                    }
                    "cache_dir" => {
                        extra_opts.cache_dir = parse_optional_config_output_path(&val);
                    }
                    _ => {}
                }
            }
        };

    // Resolve the FINAL effective `addopts` before applying any `addopts`-embedded `-o` overrides:
    // pytest's `getini("addopts")` honors the last CLI / `PYTEST_ADDOPTS` `-o addopts=...`, so a
    // config `addopts = -o pythonpath=new` must not leak into discovery once `addopts` is
    // overridden. The effective `addopts` `-o`s apply once onto the config baseline, BEFORE the
    // remaining explicit `-o` overrides (which pytest appends later, so they win).
    if let Some((_, last_addopts)) = cli_overrides.iter().rev().find(|(k, _)| k == "addopts") {
        config_addopts_tokens = split_shell_tokens(last_addopts);
        let raw_args = pyrn_core::config::split_addopts_args(last_addopts);
        let parsed = pyrn_core::config::parse_addopts_ignore_rules(&raw_args);
        cfg.pytest_ignore = parsed.ignore;
        cfg.pytest_ignore_globs = parsed.ignore_globs;
        cfg.pytest_addopts_roots = parsed.roots;
        cfg.pytest_addopts_unresolved_roots = parsed.unresolved_roots;
    }
    // `PYTEST_ADDOPTS` is parsed via Python `shlex.split` and stays active even when
    // `-o addopts=...` replaces the config file's `addopts` (matching pytest `Config.parse`).
    let env_shlex_tokens: Vec<String> = env_addopts
        .map(pyrn_core::config::split_addopts_args)
        .unwrap_or_default();
    if !env_shlex_tokens.is_empty() {
        let env_parsed = pyrn_core::config::parse_addopts_ignore_rules(&env_shlex_tokens);
        extend_pytest_ignore_entries(&mut cfg.pytest_ignore, env_parsed.ignore);
        extend_pytest_ignore_entries(&mut cfg.pytest_ignore_globs, env_parsed.ignore_globs);
        extend_pytest_ignore_entries(&mut cfg.pytest_addopts_roots, env_parsed.roots);
        extend_pytest_ignore_entries(
            &mut cfg.pytest_addopts_unresolved_roots,
            env_parsed.unresolved_roots,
        );
    }
    // Preserve any positional collection targets supplied via passthrough `extra_pytest_args` as
    // fail-safe ignore exemptions (leaving passthrough `--ignore*` filtering to pytest hooks).
    if !options.extra_pytest_args.is_empty() {
        let cli_parsed = pyrn_core::config::parse_addopts_ignore_rules(options.extra_pytest_args);
        extend_pytest_ignore_entries(&mut cfg.pytest_addopts_roots, cli_parsed.roots);
        extend_pytest_ignore_entries(
            &mut cfg.pytest_addopts_unresolved_roots,
            cli_parsed.unresolved_roots,
        );
    }
    let mut addopts_doctest_globs = Vec::new();
    apply_addopts_ini_overrides(
        &config_addopts_tokens,
        &mut cfg.source_roots,
        &mut extra_pythonpath,
        &mut extra_opts,
        &mut addopts_doctest_globs,
    );

    let addopts_doctest = config_addopts_tokens
        .iter()
        .any(|t| t == "--doctest-modules");

    // Apply `-o key=val` overrides in CLI order (last wins, matching pytest).
    let mut cli_overrode_pythonpath = false;
    for (key, val) in cli_overrides {
        match key.as_str() {
            "testpaths" => {
                cfg.testpaths = split_ini_values(&val);
                explicit_testpaths = !cfg.testpaths.is_empty();
            }
            "python_files" => {
                cfg.python_files = split_ini_values(&val);
            }
            "python_classes" => {
                cfg.python_classes = split_ini_values(&val);
            }
            "python_functions" => {
                cfg.python_functions = split_ini_values(&val);
            }
            "norecursedirs" => {
                cfg.norecursedirs = split_ini_values(&val);
            }
            "pythonpath" => {
                cli_overrode_pythonpath = true;
                let next_pp = split_ini_values(&val);
                replace_pytest_pythonpath_in_source_roots(
                    &mut cfg.source_roots,
                    &extra_pythonpath,
                    &next_pp,
                );
                extra_pythonpath = next_pp;
            }
            "usefixtures" => {
                extra_opts.usefixtures = split_ini_values(&val);
            }
            "doctest_glob" => {
                extra_opts.doctest_glob = Some(split_ini_values(&val));
            }
            "asyncio_default_fixture_loop_scope" => {
                extra_opts.asyncio_fixture_loop_scope = Some(val.trim().to_owned());
            }
            "asyncio_default_test_loop_scope" => {
                extra_opts.asyncio_test_loop_scope = Some(val.trim().to_owned());
            }
            "log_file" => {
                extra_opts.log_file = parse_optional_config_output_path(&val);
            }
            "cache_dir" => {
                extra_opts.cache_dir = parse_optional_config_output_path(&val);
            }
            // Already resolved above (last `-o addopts=` wins and is applied onto the baseline).
            "addopts" => {}
            _ => {}
        }
    }

    // Expand `--pyargs` positional targets across repo root plus configured `pythonpath`,
    // `addopts` `-o pythonpath=...` (unless overridden via explicit `-o pythonpath=...`),
    // `PYTHONPATH`, and `source_roots` BEFORE resolving absolute/`..` candidates below.
    if pyrn_core::config::args_enable_pyargs(&config_addopts_tokens)
        || pyrn_core::config::args_enable_pyargs(&env_shlex_tokens)
        || pyrn_core::config::args_enable_pyargs(options.extra_pytest_args)
    {
        let mut pyargs_search_paths = Vec::new();
        extend_unique_strings(&mut pyargs_search_paths, extra_pythonpath.clone());
        if !cli_overrode_pythonpath {
            extend_unique_strings(
                &mut pyargs_search_paths,
                pyrn_core::config::extract_pythonpath_overrides_from_args(&config_addopts_tokens),
            );
        }
        if let Some(raw_pp) = env_pythonpath
            && !raw_pp.trim().is_empty()
        {
            let env_pp_entries: Vec<String> = std::env::split_paths(raw_pp)
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            extend_unique_strings(&mut pyargs_search_paths, env_pp_entries);
        }
        let stripped_outside_pp: Vec<String> = pyargs_search_paths
            .iter()
            .filter(|raw| !pyrn_core::config::is_pytest_rel_path(raw))
            .map(|raw| raw.trim().replace('\\', "/").trim_matches('/').to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        for sr in &cfg.source_roots {
            if !stripped_outside_pp.iter().any(|o| o == sr)
                && !pyargs_search_paths.iter().any(|existing| existing == sr)
            {
                pyargs_search_paths.push(sr.clone());
            }
        }
        let entry_in = |list: &[String], needle: &str| {
            if cfg!(windows) {
                let lc = needle.to_lowercase();
                list.iter().any(|item| item.to_lowercase() == lc)
            } else {
                list.iter().any(|item| item == needle)
            }
        };
        let has_positional_unresolved = cfg
            .pytest_addopts_unresolved_roots
            .iter()
            .any(|u| !entry_in(&base.testpaths, u) && !entry_in(&cfg.testpaths, u));
        if cfg.pytest_addopts_roots.is_empty() && !has_positional_unresolved {
            pyrn_core::config::expand_pyargs_candidates_with_search_paths(
                &cfg.testpaths,
                &mut cfg.pytest_addopts_roots,
                &mut cfg.pytest_addopts_unresolved_roots,
                &pyargs_search_paths,
            );
        } else {
            pyrn_core::config::expand_pyargs_roots_with_search_paths(
                &mut cfg.pytest_addopts_roots,
                &mut cfg.pytest_addopts_unresolved_roots,
                &pyargs_search_paths,
            );
        }
    }

    // Resolve any absolute or `..`-escaping positional targets (and absolute `testpaths`,
    // including `-o testpaths=...`) against the real `project_root` (not any ephemeral base-config
    // directory), keeping truly ambiguous targets unresolved so ignore pruning fails open.
    cfg.resolve_pytest_addopts_roots_in_dir(project_root);

    let mut active_plugins = Vec::new();
    let mut disabled_plugins = BTreeSet::new();
    collect_active_plugins_from_env(env_plugins, &mut active_plugins, &mut disabled_plugins);
    collect_active_plugins_from_tokens(
        &config_addopts_tokens,
        &mut active_plugins,
        &mut disabled_plugins,
    );
    collect_active_plugins_from_tokens(&env_tokens, &mut active_plugins, &mut disabled_plugins);
    collect_active_plugins_from_tokens(
        options.extra_pytest_args,
        &mut active_plugins,
        &mut disabled_plugins,
    );
    active_plugins.retain(|p| !disabled_plugins.contains(p));

    let doctest_plugin_disabled =
        disabled_plugins.contains("doctest") || disabled_plugins.contains("_pytest.doctest");
    let doctest_globs = if doctest_plugin_disabled {
        Vec::new()
    } else if !addopts_doctest_globs.is_empty() || !cli_doctest_globs.is_empty() {
        let mut combined = Vec::new();
        extend_unique_strings(&mut combined, addopts_doctest_globs);
        extend_unique_strings(&mut combined, cli_doctest_globs);
        combined
    } else if let Some(ini_globs) = extra_opts.doctest_glob.take() {
        ini_globs
    } else {
        vec!["test*.txt".to_owned()]
    };

    let mut configured_report_outputs = Vec::new();
    if let Some(ref p) = extra_opts.log_file {
        push_unique_report_path(&mut configured_report_outputs, p.clone());
    }
    if let Some(ref p) = extra_opts.cache_dir {
        push_unique_report_path(&mut configured_report_outputs, p.clone());
    }
    collect_report_outputs_from_tokens(&config_addopts_tokens, &mut configured_report_outputs);
    collect_report_outputs_from_tokens(&env_tokens, &mut configured_report_outputs);
    collect_report_outputs_from_tokens(options.extra_pytest_args, &mut configured_report_outputs);

    let asyncio_stateful_loop_scope = extra_opts.has_stateful_asyncio_loop_scope();
    EffectiveDiscoveryConfig {
        config: cfg,
        doctest_modules: cli_doctest_modules || addopts_doctest,
        doctest_globs,
        explicit_testpaths,
        active_plugins,
        disabled_plugins,
        extra_pythonpath,
        usefixtures: extra_opts.usefixtures,
        asyncio_stateful_loop_scope,
        configured_report_outputs,
    }
}

pub(crate) fn resolve_effective_discovery_for_root(
    config_root: &Path,
    base: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_addopts: Option<&str>,
    addopts_overrides_pythonpath: bool,
) -> EffectiveDiscoveryConfig {
    resolve_effective_discovery_for_project_and_config_root(
        config_root,
        config_root,
        base,
        config_file,
        extra_pytest_args,
        EffectiveDiscoveryEnv {
            addopts: env_addopts,
            plugins: None,
            pythonpath: None,
        },
        addopts_overrides_pythonpath,
    )
}

pub(crate) fn resolve_effective_discovery_for_project_and_config_root(
    project_root: &Path,
    config_root: &Path,
    base: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env: EffectiveDiscoveryEnv<'_>,
    addopts_overrides_pythonpath: bool,
) -> EffectiveDiscoveryConfig {
    let root_canon = clean_canonical_path(
        fs::canonicalize(config_root).unwrap_or_else(|_| config_root.to_path_buf()),
    );
    resolve_effective_discovery_config_with_env(
        &root_canon,
        project_root,
        base,
        &DiscoveryOptions {
            config_file,
            extra_pytest_args,
            doctest_modules: false,
        },
        env,
        addopts_overrides_pythonpath,
    )
}

fn replace_pytest_pythonpath_in_source_roots(
    source_roots: &mut Vec<String>,
    prev_pytest_pythonpath: &[String],
    new_pytest_pythonpath: &[String],
) {
    source_roots.retain(|sr| {
        let norm_sr = pyrn_core::normalize_rel_path(sr);
        let norm_sr = norm_sr.trim_end_matches('/');
        !prev_pytest_pythonpath.iter().any(|old| {
            let norm_old = pyrn_core::normalize_rel_path(old);
            norm_old.trim_end_matches('/') == norm_sr
        })
    });
    let mut updated = Vec::with_capacity(new_pytest_pythonpath.len() + source_roots.len());
    for raw in new_pytest_pythonpath {
        let p = Path::new(raw);
        if p.is_absolute() {
            continue;
        }
        let norm = pyrn_core::normalize_rel_path(raw)
            .trim_end_matches('/')
            .to_owned();
        if !norm.is_empty() && norm != "." && !updated.contains(&norm) {
            updated.push(norm);
        }
    }
    for sr in source_roots.drain(..) {
        if !updated.contains(&sr) {
            updated.push(sr);
        }
    }
    *source_roots = updated;
}

pub(crate) fn resolve_effective_discovery_targets(
    _root_canon: &Path,
    resolved: &ResolvedTargets,
    effective: &EffectiveDiscoveryConfig,
) -> Vec<String> {
    let cfg = &effective.config;
    if resolved.is_empty() {
        if cfg.testpaths.is_empty() || !effective.explicit_testpaths {
            // pytest's implicit collection root includes root, sibling and nested
            // tests regardless of whether a conventional tests/ directory exists.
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
    let env_pythonpath = std::env::var("PYTHONPATH").ok();
    apply_pytest_cli_overrides_with_env_addopts_and_pythonpath(
        project_root,
        base,
        config_file,
        extra_pytest_args,
        env_addopts.as_deref(),
        env_pythonpath.as_deref(),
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
    apply_pytest_cli_overrides_with_env_addopts_and_pythonpath(
        project_root,
        base,
        config_file,
        extra_pytest_args,
        env_addopts,
        None,
    )
}

/// Deterministic variant of [`apply_pytest_cli_overrides`] accepting explicit `PYTEST_ADDOPTS` and
/// `PYTHONPATH` values instead of reading the process environment.
#[must_use]
pub fn apply_pytest_cli_overrides_with_env_addopts_and_pythonpath(
    project_root: &Path,
    base: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_addopts: Option<&str>,
    env_pythonpath: Option<&str>,
) -> (PyrnConfig, bool) {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let eff = resolve_effective_discovery_config_with_env(
        &root_canon,
        project_root,
        base,
        &DiscoveryOptions {
            config_file,
            extra_pytest_args,
            doctest_modules: false,
        },
        EffectiveDiscoveryEnv {
            addopts: env_addopts,
            plugins: None,
            pythonpath: env_pythonpath,
        },
        false,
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

pub(crate) fn has_explicit_config_file_arg(args: &[String]) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            break;
        }
        if tok == "-c"
            || tok == "--config-file"
            || tok.starts_with("--config-file=")
            || (tok.starts_with("-c") && tok.len() > 2 && !tok.starts_with("--"))
        {
            return true;
        }
        i += 1;
    }
    false
}

pub(crate) fn strip_conflicting_short_cluster(
    tok: &str,
    next: Option<&str>,
    strip_config_file: bool,
    disabled_plugins: &[&str],
) -> Option<(Option<String>, bool, bool)> {
    // Returns `Some((rebuilt_token_opt, consume_next_as_stripped, trailing_value_flag))` when the
    // short-flag token begins with known pytest boolean short flags (`-v`, `-q`, `-x`, `-s`, `-l`,
    // `-f`, `-d`) or a directly conflicting short flag (`-n`, `-p`, or `-c` when overridden).
    // Unknown or value-taking leading short options (e.g. `-rfs`, `-kfoo`) return `None`.
    if !tok.starts_with('-') || tok.starts_with("--") || tok.len() < 2 {
        return None;
    }
    let body = &tok[1..];
    let mut kept_prefix = String::new();
    let mut modified = false;

    for (byte_idx, ch) in body.char_indices() {
        let rest = &body[byte_idx + ch.len_utf8()..];
        match ch {
            'v' | 'q' | 'x' | 's' | 'l' => kept_prefix.push(ch),
            // Disabled xdist / looponfail boolean short options (`-f` = `--looponfail`, `-d` = `--dist=load`).
            'f' | 'd' => {
                modified = true;
            }
            // Disabled xdist `-n` (`-n4`, `-n auto`, `-vn4`, `-vn auto`).
            'n' => {
                let consume_next = rest.is_empty() && next.is_some();
                let rebuilt = (!kept_prefix.is_empty()).then(|| format!("-{kept_prefix}"));
                return Some((rebuilt, consume_next, false));
            }
            // Explicit CLI `-c` overrides `-c` from `PYTEST_ADDOPTS`.
            'c' if strip_config_file => {
                let consume_next = rest.is_empty() && next.is_some();
                let rebuilt = (!kept_prefix.is_empty()).then(|| format!("-{kept_prefix}"));
                return Some((rebuilt, consume_next, false));
            }
            // Disabled plugin `-p` (`-pxdist`, `-p xdist`, `-vpxdist`, `-vp xdist`).
            'p' => {
                if !rest.is_empty() {
                    if disabled_plugins.contains(&rest) {
                        let rebuilt = (!kept_prefix.is_empty()).then(|| format!("-{kept_prefix}"));
                        return Some((rebuilt, false, false));
                    }
                    return modified
                        .then(|| (Some(format!("-{kept_prefix}p{rest}")), false, false));
                }
                if let Some(plug) = next
                    && disabled_plugins.contains(&plug)
                {
                    let rebuilt = (!kept_prefix.is_empty()).then(|| format!("-{kept_prefix}"));
                    return Some((rebuilt, true, false));
                }
                return modified.then(|| (Some(format!("-{kept_prefix}p")), false, true));
            }
            // Value-taking or unknown short option: preserve it and the remainder verbatim.
            other => {
                let trailing_value =
                    rest.is_empty() && matches!(other, 'c' | 'k' | 'm' | 'o' | 'r' | 'W');
                return modified.then(|| {
                    (
                        Some(format!("-{kept_prefix}{}", &body[byte_idx..])),
                        false,
                        trailing_value,
                    )
                });
            }
        }
    }

    modified.then(|| {
        let rebuilt = (!kept_prefix.is_empty()).then(|| format!("-{kept_prefix}"));
        (rebuilt, false, false)
    })
}

/// Sanitize `PYTEST_ADDOPTS` tokens before forwarding to Python workers: preserve user flags
/// (`-c`, `-o`, `-m`, `-k`, `-W`, `--doctest-modules`, `--strict-markers`, `--deselect`, etc.)
/// while stripping worker-owned (`--basetemp`), disabled-plugin (`xdist`, `xdist.looponfail`,
/// `pytest-cov`, `cacheprovider`), and shared-file (`--junitxml`) flags that conflict with `pyrn`.
pub(crate) fn sanitize_pytest_addopts_tokens(
    tokens: &[String],
    strip_config_file: bool,
) -> Vec<String> {
    const CONFLICTING_BOOL: &[&str] = &[
        "-f",
        "--looponfail",
        "-d",
        "--boxed",
        "--forked",
        "--loadscope-reorder",
        "--no-loadscope-reorder",
        "--worksteal",
        "--cov-reset",
        "--no-cov-on-fail",
        "--no-cov",
        "--cov-append",
        "--cov-branch",
        "--lf",
        "--last-failed",
        "--ff",
        "--failed-first",
        "--nf",
        "--new-first",
        "--cache-clear",
    ];
    const CONFLICTING_WITH_ARG: &[&str] = &[
        "--basetemp",
        "-n",
        "--numprocesses",
        "--maxprocesses",
        "--max-worker-restart",
        "--maxschedchunk",
        "--testrunuid",
        "--dist",
        "--tx",
        "--px",
        "--rsyncdir",
        "--rsyncignore",
        "--cov-report",
        "--cov-config",
        "--cov-fail-under",
        "--cov-context",
        "--cov-precision",
        "--lfnf",
        "--last-failed-no-failures",
        "--junitxml",
        "--junit-xml",
        "--junit-prefix",
        "--junitprefix",
    ];
    const CONFLICTING_OPTIONAL_ARG: &[&str] = &["--cov", "--cache-show"];
    const DISABLED_PLUGINS: &[&str] = &[
        "xdist",
        "xdist.looponfail",
        "cov",
        "pytest_cov",
        "cacheprovider",
    ];
    const KEPT_WITH_VALUE: &[&str] = &[
        "-c",
        "--config-file",
        "-k",
        "-m",
        "-o",
        "--override-ini",
        "-p",
        "-r",
        "-W",
        "--pythonwarnings",
        "--tb",
        "--capture",
        "--maxfail",
        "--deselect",
        "--ignore",
        "--ignore-glob",
        "--rootdir",
        "--confcutdir",
        "--durations",
        "--durations-min",
        "--color",
        "--code-highlight",
        "--assert",
        "--import-mode",
        "--doctest-glob",
        "--doctest-report",
        "--log-level",
        "--log-format",
        "--log-date-format",
        "--log-cli-level",
        "--log-cli-format",
        "--log-cli-date-format",
        "--log-file",
        "--log-file-level",
        "--log-file-format",
        "--log-file-date-format",
    ];

    let mut kept = Vec::with_capacity(tokens.len());
    let mut i = 0usize;
    let n = tokens.len();
    while i < n {
        let tok = tokens[i].as_str();
        if tok == "--" {
            kept.extend(tokens[i..].iter().cloned());
            break;
        }
        let (flag, has_eq) = match tok.split_once('=') {
            Some((f, _)) => (f, true),
            None => (tok, false),
        };

        if strip_config_file {
            if tok == "-c" || tok == "--config-file" {
                i += if i + 1 < n { 2 } else { 1 };
                continue;
            }
            if tok.starts_with("--config-file=")
                || (tok.starts_with("-c") && tok.len() > 2 && !tok.starts_with("--"))
            {
                i += 1;
                continue;
            }
        }

        if CONFLICTING_BOOL.contains(&tok) {
            i += 1;
            continue;
        }
        if CONFLICTING_WITH_ARG.contains(&flag) {
            if has_eq {
                i += 1;
            } else if i + 1 < n {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if CONFLICTING_OPTIONAL_ARG.contains(&flag) {
            if has_eq {
                i += 1;
            } else if i + 1 < n && !tokens[i + 1].starts_with('-') {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some((rebuilt, consume_next, trailing_value)) = strip_conflicting_short_cluster(
            tok,
            tokens.get(i + 1).map(String::as_str),
            strip_config_file,
            DISABLED_PLUGINS,
        ) {
            if let Some(out_tok) = rebuilt {
                kept.push(out_tok);
                if trailing_value && i + 1 < n {
                    kept.push(tokens[i + 1].clone());
                    i += 2;
                    continue;
                }
            }
            i += if consume_next { 2 } else { 1 };
            continue;
        }
        if !has_eq && KEPT_WITH_VALUE.contains(&tok) {
            kept.push(tok.to_owned());
            if i + 1 < n {
                kept.push(tokens[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        kept.push(tok.to_owned());
        i += 1;
    }
    kept
}

#[must_use]
pub(crate) fn effective_worker_pytest_args_with_env(
    project_root: &Path,
    base: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_addopts: Option<&str>,
) -> Vec<String> {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let eff = resolve_effective_discovery_config_with_env(
        &root_canon,
        project_root,
        base,
        &DiscoveryOptions {
            config_file,
            extra_pytest_args,
            doctest_modules: false,
        },
        EffectiveDiscoveryEnv {
            addopts: env_addopts,
            plugins: None,
            pythonpath: None,
        },
        false,
    );
    let mut out = Vec::new();
    if let Some(raw_env) = env_addopts {
        let env_tokens = split_shell_tokens(raw_env);
        let strip_cfg = config_file.is_some() || has_explicit_config_file_arg(extra_pytest_args);
        out.extend(sanitize_pytest_addopts_tokens(&env_tokens, strip_cfg));
    }
    out.extend(extra_pytest_args.iter().cloned());
    if eff.doctest_modules && !out.iter().any(|arg| arg == "--doctest-modules") {
        out.push("--doctest-modules".to_owned());
    }
    let has_cli_doctest_glob = out
        .iter()
        .any(|arg| arg == "--doctest-glob" || arg.starts_with("--doctest-glob="));
    if !has_cli_doctest_glob && !eff.doctest_globs.is_empty() && eff.doctest_globs != ["test*.txt"]
    {
        for pat in &eff.doctest_globs {
            out.push(format!("--doctest-glob={pat}"));
        }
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

    fn is_ignored_below_explicit_dir(
        &self,
        abs_path: &Path,
        explicit_dir_abs: &Path,
        is_dir: bool,
    ) -> bool {
        let Ok(base_os) = explicit_dir_abs.strip_prefix(&self.git_root) else {
            return false;
        };
        let base_rel = normalize_rel_path(&base_os.to_string_lossy())
            .trim_end_matches('/')
            .to_owned();
        if base_rel.is_empty() {
            return self.is_ignored(abs_path, is_dir);
        }
        let Ok(rel_os) = abs_path.strip_prefix(&self.git_root) else {
            return false;
        };
        let rel = normalize_rel_path(&rel_os.to_string_lossy());
        if rel.is_empty() || rel == base_rel {
            return false;
        }
        let key = tracked_lookup_key(&rel);
        if is_dir {
            if self.tracked_dirs.contains(&key) || self.tracked_files.contains(&key) {
                return false;
            }
        } else if self.tracked_files.contains(&key) {
            return false;
        }

        let eval_nested = |target_rel: &str, target_is_dir: bool| -> bool {
            let Some(sub_under_base) = target_rel
                .strip_prefix(&base_rel)
                .and_then(|s| s.strip_prefix('/'))
            else {
                return false;
            };
            let mut ignored = false;
            self.ensure_dir_loaded(&base_rel);
            if let Some(rules) = self.dir_rules.borrow().get(&base_rel) {
                Self::eval_rules(rules, sub_under_base, target_is_dir, &mut ignored);
            }
            let mut search_from = 0usize;
            while let Some(slash_offset) = sub_under_base[search_from..].find('/') {
                let sub_dir_end = search_from + slash_offset;
                let dir_rel = format!("{base_rel}/{}", &sub_under_base[..sub_dir_end]);
                let sub_rel = &sub_under_base[sub_dir_end + 1..];
                if !sub_rel.is_empty() {
                    self.ensure_dir_loaded(&dir_rel);
                    if let Some(rules) = self.dir_rules.borrow().get(&dir_rel) {
                        Self::eval_rules(rules, sub_rel, target_is_dir, &mut ignored);
                    }
                }
                search_from = sub_dir_end + 1;
            }
            ignored
        };

        let prefix_len = base_rel.len() + 1;
        if rel.len() > prefix_len
            && rel.starts_with(&base_rel)
            && rel.as_bytes()[base_rel.len()] == b'/'
        {
            let mut search_from = prefix_len;
            while let Some(slash_offset) = rel[search_from..].find('/') {
                let dir_end = search_from + slash_offset;
                let ancestor_rel = &rel[..dir_end];
                if eval_nested(ancestor_rel, true) {
                    return true;
                }
                search_from = dir_end + 1;
            }
        }
        eval_nested(&rel, is_dir)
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
    discover_test_files_with_options_and_env_addopts(
        project_root,
        targets,
        exclude_markers,
        config,
        options,
        env_addopts.as_deref(),
    )
}

/// Deterministic variant of [`discover_test_files_with_options`] accepting an explicit
/// `PYTEST_ADDOPTS` value instead of reading the process environment.
pub fn discover_test_files_with_options_and_env_addopts(
    project_root: &Path,
    targets: &[String],
    exclude_markers: Option<&str>,
    config: &PyrnConfig,
    options: &DiscoveryOptions<'_>,
    env_addopts: Option<&str>,
) -> Result<(Vec<DiscoveredFile>, ResolvedTargets)> {
    let env_plugins = std::env::var("PYTEST_PLUGINS").ok();
    let disable_plugin_autoload = std::env::var("PYTEST_DISABLE_PLUGIN_AUTOLOAD")
        .ok()
        .is_some_and(|v| !v.is_empty());
    let env_pythonpath = std::env::var("PYTHONPATH").ok();
    discover_test_files_with_options_and_env(
        project_root,
        targets,
        exclude_markers,
        config,
        options,
        &DiscoveryEnv {
            addopts: env_addopts,
            plugins: env_plugins.as_deref(),
            disable_plugin_autoload,
            pythonpath: env_pythonpath.as_deref(),
            python_exe: None,
            env_map: None,
        },
    )
}

fn identifier_in_source(content: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let mut start = 0usize;
    while let Some(pos) = content[start..].find(ident) {
        let abs_start = start + pos;
        let abs_end = abs_start + ident.len();
        let prev_ident = abs_start > 0
            && content[..abs_start]
                .chars()
                .next_back()
                .is_some_and(is_py_ident_char);
        let next_ident = content[abs_end..]
            .chars()
            .next()
            .is_some_and(is_py_ident_char);
        if !prev_ident && !next_ident {
            return true;
        }
        start = abs_end;
    }
    false
}

fn conftest_defines_custom_collector(conftest_path: &Path) -> bool {
    let Some(content) = read_text_lossy(conftest_path) else {
        return false;
    };
    if !content.contains("pytest_collect_file") {
        return false;
    }
    for line in content.lines() {
        let code = line.split('#').next().unwrap_or("");
        if identifier_in_source(code, "pytest_collect_file") {
            return true;
        }
    }
    false
}

#[derive(Clone, Debug)]
struct CustomCollectorHook {
    path_param: String,
    str_consts: HashMap<String, String>,
    seq_consts: HashMap<String, Vec<String>>,
    bool_helpers: HashMap<String, (String, String)>,
    body: Vec<CollectorStmt>,
}

#[derive(Clone, Debug)]
enum CollectorStmt {
    If {
        cond: String,
        then_body: Vec<CollectorStmt>,
        elifs: Vec<(String, Vec<CollectorStmt>)>,
        else_body: Vec<CollectorStmt>,
    },
    Assign {
        name: String,
        expr: String,
    },
    Return(String),
    Pass,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TriBool {
    True,
    False,
    Unknown,
}

#[derive(Clone, Debug)]
enum EvalVal {
    PathObj,
    Str(String),
    StrSeq(Vec<String>),
    NonNoneCollector,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockOutcome {
    ReturnsCollector,
    ReturnsNone,
    FallsThrough,
    Unknown,
}

struct CandidatePath {
    name: String,
    stem: String,
    suffix: String,
    suffixes: Vec<String>,
    posix_path: String,
    parent_name: String,
}

impl CandidatePath {
    fn from_path(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?.to_owned();
        let suffix = py_path_suffix(&name).to_owned();
        let stem = name[..name.len() - suffix.len()].to_owned();
        let suffixes = py_path_suffixes(&name);
        let posix_path = path.to_string_lossy().replace('\\', "/");
        let parent_name = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        Some(Self {
            name,
            stem,
            suffix,
            suffixes,
            posix_path,
            parent_name,
        })
    }
}

fn py_path_suffix(name: &str) -> &str {
    let stripped = name.trim_start_matches('.');
    match stripped.rfind('.') {
        Some(i) if i > 0 && i + 1 < stripped.len() => &stripped[i..],
        _ => "",
    }
}

fn py_path_suffixes(name: &str) -> Vec<String> {
    if name.ends_with('.') {
        return Vec::new();
    }
    let stripped = name.trim_start_matches('.');
    if stripped.is_empty() {
        return Vec::new();
    }
    let mut parts = stripped.split('.');
    let _first = parts.next();
    parts.map(|p| format!(".{p}")).collect()
}

fn py_fnmatch(text: &str, pattern: &str) -> bool {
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
        } else if pat[pi] == '*' {
            rec(pat, txt, pi + 1, ti, cols, memo)
                || (ti < txt.len() && rec(pat, txt, pi, ti + 1, cols, memo))
        } else if pat[pi] == '?' {
            ti < txt.len() && rec(pat, txt, pi + 1, ti + 1, cols, memo)
        } else if pat[pi] == '[' {
            if ti < txt.len()
                && let Some((next_pi, ok)) = match_char_class(pat, pi, txt[ti])
            {
                ok && rec(pat, txt, next_pi, ti + 1, cols, memo)
            } else if match_char_class(pat, pi, 'a').is_some() {
                false
            } else {
                ti < txt.len() && txt[ti] == '[' && rec(pat, txt, pi + 1, ti + 1, cols, memo)
            }
        } else {
            ti < txt.len() && txt[ti] == pat[pi] && rec(pat, txt, pi + 1, ti + 1, cols, memo)
        };
        memo[key] = if res { 2 } else { 1 };
        res
    }

    rec(&pat, &txt, 0, 0, cols, &mut memo)
}

/// Match a Python function or class identifier against pytest's `python_functions` /
/// `python_classes` patterns: glob patterns (`*`, `?`, `[`) use `fnmatch`, while plain
/// patterns match as prefixes (matching pytest's `_matches_prefix_or_glob_option`).
fn matches_pytest_name_pattern(name: &str, patterns: &[String], default_prefix: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if patterns.is_empty() {
        return name.starts_with(default_prefix);
    }
    for raw in patterns {
        let pat = raw.trim();
        if pat.is_empty() {
            continue;
        }
        if pat.contains('*') || pat.contains('?') || pat.contains('[') {
            if py_fnmatch(name, pat) {
                return true;
            }
        } else if name.starts_with(pat) {
            return true;
        }
    }
    false
}

fn extract_def_name(code: &str) -> Option<&str> {
    let rest = code
        .strip_prefix("def ")
        .or_else(|| code.strip_prefix("async def "))?
        .trim_start();
    let name = rest.split(|c: char| !is_py_ident_char(c)).next()?;
    (!name.is_empty()).then_some(name)
}

fn py_path_match(posix_path: &str, file_name: &str, pattern: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    let norm_pat = pat.replace('\\', "/");
    if !norm_pat.contains('/') {
        return py_fnmatch(file_name, &norm_pat);
    }
    let pat_segs: Vec<&str> = norm_pat.split('/').filter(|s| !s.is_empty()).collect();
    let path_segs: Vec<&str> = posix_path.split('/').filter(|s| !s.is_empty()).collect();
    if pat_segs.is_empty() || path_segs.len() < pat_segs.len() {
        return false;
    }
    let tail = &path_segs[path_segs.len() - pat_segs.len()..];
    pat_segs
        .iter()
        .zip(tail.iter())
        .all(|(p, seg)| py_fnmatch(seg, p))
}

fn strip_python_string_literal(raw: &str) -> Option<String> {
    let s = raw.trim();
    let (is_raw, body) = if let Some(rest) = s
        .strip_prefix("r\"")
        .or_else(|| s.strip_prefix("R\""))
        .or_else(|| s.strip_prefix("r'"))
        .or_else(|| s.strip_prefix("R'"))
    {
        let q = &s[1..2];
        (true, format!("{q}{rest}"))
    } else {
        (false, s.to_owned())
    };
    let bytes = body.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let q = bytes[0];
    if (q != b'"' && q != b'\'') || *bytes.last()? != q {
        return None;
    }
    // Reject concatenated/triple strings for literal extraction.
    if bytes.len() >= 6 && bytes[1] == q && bytes[2] == q {
        return None;
    }
    let inner = &body[1..body.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if !is_raw && ch == '\\' {
            let next = chars.next()?;
            match next {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                '\'' => out.push('\''),
                '"' => out.push('"'),
                other => out.push(other),
            }
        } else if ch as u32 == u32::from(q) {
            return None;
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn parse_string_sequence_literal(raw: &str) -> Option<Vec<String>> {
    let s = raw.trim();
    let (inner, require_comma_for_single) =
        if let Some(r) = s.strip_prefix('(').and_then(|x| x.strip_suffix(')')) {
            (r, true)
        } else if let Some(r) = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            (r, false)
        } else {
            let r = s.strip_prefix('{').and_then(|x| x.strip_suffix('}'))?;
            (r, false)
        };
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    let has_comma = split_top_level_args(trimmed).len() > 1 || trimmed.ends_with(',');
    if require_comma_for_single && !has_comma {
        return None;
    }
    let parts = split_top_level_args(trimmed);
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        out.push(strip_python_string_literal(&part)?);
    }
    Some(out)
}

fn find_unescaped_triple_quote(s: &str, tq: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let tq_bytes = tq.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'\\' {
            idx += 2;
            continue;
        }
        if bytes[idx..].starts_with(tq_bytes) {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

fn split_python_logical_lines(content: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_indent: Option<usize> = None;
    let mut bracket_depth = 0usize;
    let mut triple_quote: Option<&'static str> = None;

    for raw_line in content.lines() {
        let (scan_str, indent) = if let Some(tq) = triple_quote {
            let Some(pos) = find_unescaped_triple_quote(raw_line, tq) else {
                continue;
            };
            triple_quote = None;
            cur_indent.get_or_insert(0);
            cur.push_str(tq);
            (&raw_line[pos + 3..], cur_indent.unwrap_or(0))
        } else {
            let trimmed_start = raw_line.trim_start();
            if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
                continue;
            }
            let ind = raw_line[..raw_line.len() - trimmed_start.len()]
                .chars()
                .map(|c| if c == '\t' { 4 } else { 1 })
                .sum::<usize>();
            (trimmed_start, ind)
        };

        // Strip trailing comment and track brackets/triple quotes on the remaining physical line.
        let mut piece = String::new();
        let bytes = scan_str.as_bytes();
        let mut i = 0usize;
        let mut quote: Option<u8> = None;
        let mut escape = false;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                let ch = scan_str[i..].chars().next().unwrap_or(' ');
                piece.push(ch);
                if escape {
                    escape = false;
                } else if b == b'\\' {
                    escape = true;
                } else if b == q {
                    quote = None;
                }
                i += ch.len_utf8();
                continue;
            }
            if i + 2 < bytes.len()
                && (b == b'"' || b == b'\'')
                && bytes[i + 1] == b
                && bytes[i + 2] == b
            {
                let tq = if b == b'"' { "\"\"\"" } else { "'''" };
                if let Some(rel_end) = find_unescaped_triple_quote(&scan_str[i + 3..], tq) {
                    let end = i + 3 + rel_end + 3;
                    piece.push_str(&scan_str[i..end]);
                    i = end;
                    continue;
                }
                triple_quote = Some(tq);
                piece.push_str(&scan_str[i..]);
                break;
            }
            match b {
                b'#' => break,
                b'"' | b'\'' => {
                    quote = Some(b);
                    piece.push(b as char);
                }
                b'(' | b'[' | b'{' => {
                    bracket_depth += 1;
                    piece.push(b as char);
                }
                b')' | b']' | b'}' => {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    piece.push(b as char);
                }
                _ => {
                    let ch = scan_str[i..].chars().next().unwrap_or(' ');
                    piece.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
            }
            i += 1;
        }

        let trimmed_piece = piece.trim_end();
        if trimmed_piece.is_empty() && cur.is_empty() {
            continue;
        }
        let line_cont = trimmed_piece.ends_with('\\');
        let clean_piece = if line_cont {
            trimmed_piece.trim_end_matches('\\').trim_end()
        } else {
            trimmed_piece
        };

        if !clean_piece.is_empty() {
            if cur_indent.is_none() {
                cur_indent = Some(indent);
            } else if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(clean_piece);
        }

        if triple_quote.is_none() && bracket_depth == 0 && !line_cont {
            let final_stmt = cur.trim();
            if !final_stmt.is_empty() {
                out.push((cur_indent.unwrap_or(0), final_stmt.to_owned()));
            }
            cur.clear();
            cur_indent = None;
        }
    }

    if !cur.trim().is_empty() {
        out.push((cur_indent.unwrap_or(0), cur.trim().to_owned()));
    }
    out
}

fn find_top_level_colon(stmt: &str) -> Option<usize> {
    let bytes = stmt.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    for (idx, ch) in stmt.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ':' if depth == 0 && bytes.get(idx + 1) != Some(&b'=') => return Some(idx),
            _ => {}
        }
    }
    None
}

fn extract_header_inline_suite(code: &str) -> Option<&str> {
    let colon_pos = find_top_level_colon(code)?;
    let suite = code[colon_pos + 1..].trim();
    (!suite.is_empty()).then_some(suite)
}

fn is_type_checking_guard(code: &str) -> bool {
    let kw_len = if code.starts_with("elif ") || code.starts_with("elif(") {
        4
    } else if code.starts_with("if ") || code.starts_with("if(") {
        2
    } else {
        return false;
    };
    let Some(colon_pos) = find_top_level_colon(code) else {
        return false;
    };
    if colon_pos <= kw_len {
        return false;
    }
    let cond = strip_balanced_outer_parens(code[kw_len..colon_pos].trim());
    if cond == "TYPE_CHECKING" || cond == "typing.TYPE_CHECKING" {
        return true;
    }
    if let Some(after_tc) = cond
        .strip_prefix("TYPE_CHECKING")
        .or_else(|| cond.strip_prefix("typing.TYPE_CHECKING"))
    {
        let after = after_tc.trim_start();
        if after.starts_with("and ") || after.starts_with("and(") {
            return true;
        }
    }
    false
}

fn is_control_flow_header(code: &str) -> bool {
    if find_top_level_colon(code).is_none() {
        return false;
    }
    let has_hard_kw = |kw: &str| {
        code.strip_prefix(kw)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(|c: char| !is_py_ident_char(c)))
    };
    let has_soft_kw = |kw: &str| {
        code.strip_prefix(kw)
            .is_some_and(|rest| rest.starts_with([' ', '\t', '(', '[']))
    };
    has_hard_kw("if")
        || has_hard_kw("elif")
        || has_hard_kw("else")
        || has_hard_kw("try")
        || has_hard_kw("except")
        || has_hard_kw("finally")
        || has_hard_kw("with")
        || has_hard_kw("for")
        || has_hard_kw("while")
        || has_soft_kw("match")
        || has_soft_kw("case")
}

/// Tracks `if TYPE_CHECKING:` / `if typing.TYPE_CHECKING:` blocks so static scanners skip
/// typing-only statements while keeping runtime branches (`else:`, module-level `if`/`try`/etc.)
/// active.
#[derive(Default)]
struct TypeCheckingTracker {
    skip_stack: Vec<usize>,
}

impl TypeCheckingTracker {
    /// Return `true` iff `(indent, code)` is inside a `TYPE_CHECKING` guard and should be skipped.
    fn should_skip(&mut self, indent: usize, code: &str) -> bool {
        while self
            .skip_stack
            .last()
            .is_some_and(|&blk_indent| blk_indent >= indent)
        {
            self.skip_stack.pop();
        }
        if !self.skip_stack.is_empty() {
            return true;
        }
        if is_type_checking_guard(code) {
            if extract_header_inline_suite(code).is_none() {
                self.skip_stack.push(indent);
            }
            return true;
        }
        false
    }
}

/// Tracks Python module-scope statements across module-level control-flow blocks
/// (`if`/`elif`/`else`/`try`/`except`/`finally`/`with`/`match`/`case`/`for`/`while`) while
/// skipping statements nested inside `def`/`async def`/`class` bodies and `if TYPE_CHECKING:`
/// blocks.
#[derive(Default)]
struct ModuleScopeTracker {
    skip_stack: Vec<usize>,
}

impl ModuleScopeTracker {
    fn step(&mut self, indent: usize, code: &str) -> bool {
        while self
            .skip_stack
            .last()
            .is_some_and(|&blk_indent| blk_indent >= indent)
        {
            self.skip_stack.pop();
        }
        if !self.skip_stack.is_empty() {
            return false;
        }
        if is_type_checking_guard(code) {
            if extract_header_inline_suite(code).is_none() {
                self.skip_stack.push(indent);
            }
            return false;
        }
        if code.starts_with("def ") || code.starts_with("async def ") || code.starts_with("class ")
        {
            if extract_header_inline_suite(code).is_none() {
                self.skip_stack.push(indent);
            }
            return true;
        }
        true
    }
}

fn module_level_simple_stmts(code: &str) -> Vec<&str> {
    if code.starts_with("def ")
        || code.starts_with("async def ")
        || code.starts_with("class ")
        || code.starts_with('@')
    {
        return Vec::new();
    }
    let body = if is_control_flow_header(code) {
        match extract_header_inline_suite(code) {
            Some(suite) => suite,
            None => return Vec::new(),
        }
    } else {
        code
    };
    split_top_level_semicolons(body)
}

fn is_pytest_plugins_mutation(part: &str) -> bool {
    let Some(rest) = part.strip_prefix("pytest_plugins") else {
        return false;
    };
    let trimmed = rest.trim_start();
    trimmed.starts_with("+=")
        || trimmed.starts_with(".append(")
        || trimmed.starts_with(".extend(")
        || trimmed.starts_with(".insert(")
}

fn split_top_level_semicolons(suite: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    let mut start = 0usize;
    for (idx, ch) in suite.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ';' if depth == 0 => {
                let piece = suite[start..idx].trim();
                if !piece.is_empty() {
                    out.push(piece);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = suite[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn find_top_level_assign(stmt: &str) -> Option<(&str, &str)> {
    let bytes = stmt.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    for (i, ch) in stmt.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            '=' if depth == 0 => {
                let prev = i.checked_sub(1).map(|p| bytes[p]);
                let next = bytes.get(i + 1).copied();
                let is_non_assign = matches!(
                    prev,
                    Some(
                        b'=' | b'!'
                            | b'<'
                            | b'>'
                            | b':'
                            | b'+'
                            | b'-'
                            | b'*'
                            | b'/'
                            | b'%'
                            | b'&'
                            | b'|'
                            | b'^'
                    )
                ) || next == Some(b'=');
                if !is_non_assign {
                    let lhs = stmt[..i].trim();
                    let rhs = stmt[i + 1..].trim();
                    // Allow optional type annotation `name: str = expr`.
                    let lhs_name = lhs.split(':').next().unwrap_or("").trim();
                    if !lhs_name.is_empty() && lhs_name.chars().all(is_py_ident_char) {
                        return Some((lhs_name, rhs));
                    }
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_inline_simple_stmt(stmt: &str) -> CollectorStmt {
    let s = stmt.trim();
    if s.is_empty() || s == "pass" || s == "..." || strip_python_string_literal(s).is_some() {
        return CollectorStmt::Pass;
    }
    if s == "return" {
        return CollectorStmt::Return(String::new());
    }
    if let Some(rest) = s.strip_prefix("return ") {
        return CollectorStmt::Return(rest.trim().to_owned());
    }
    if let Some((name, expr)) = find_top_level_assign(s) {
        return CollectorStmt::Assign {
            name: name.to_owned(),
            expr: expr.to_owned(),
        };
    }
    CollectorStmt::Unknown
}

fn skip_indented_block(lines: &[(usize, String)], idx: &mut usize, parent_indent: usize) {
    while *idx < lines.len() && lines[*idx].0 > parent_indent {
        *idx += 1;
    }
}

fn parse_collector_block(
    lines: &[(usize, String)],
    idx: &mut usize,
    min_indent: usize,
) -> Vec<CollectorStmt> {
    let mut out = Vec::new();
    while *idx < lines.len() {
        let (indent, ref stmt) = lines[*idx];
        if indent < min_indent {
            break;
        }
        let s = stmt.trim();
        if s == "pass"
            || s == "..."
            || s.starts_with("\"\"\"")
            || s.starts_with("'''")
            || strip_python_string_literal(s).is_some()
        {
            out.push(CollectorStmt::Pass);
            *idx += 1;
            continue;
        }
        if s == "return" {
            out.push(CollectorStmt::Return(String::new()));
            *idx += 1;
            continue;
        }
        if let Some(rest) = s.strip_prefix("return ") {
            out.push(CollectorStmt::Return(rest.trim().to_owned()));
            *idx += 1;
            continue;
        }
        if let Some(after_if) = s.strip_prefix("if ")
            && let Some(colon_pos) = find_top_level_colon(after_if)
        {
            let cond = after_if[..colon_pos].trim().to_owned();
            let inline_tail = after_if[colon_pos + 1..].trim();
            *idx += 1;
            let then_body = if !inline_tail.is_empty() {
                vec![parse_inline_simple_stmt(inline_tail)]
            } else if *idx < lines.len() && lines[*idx].0 > indent {
                let child_indent = lines[*idx].0;
                parse_collector_block(lines, idx, child_indent)
            } else {
                Vec::new()
            };

            let mut elifs = Vec::new();
            let mut else_body = Vec::new();
            while *idx < lines.len() && lines[*idx].0 == indent {
                let next_s = lines[*idx].1.trim();
                if let Some(after_elif) = next_s.strip_prefix("elif ")
                    && let Some(ecolon) = find_top_level_colon(after_elif)
                {
                    let econd = after_elif[..ecolon].trim().to_owned();
                    let etail = after_elif[ecolon + 1..].trim();
                    *idx += 1;
                    let ebody = if !etail.is_empty() {
                        vec![parse_inline_simple_stmt(etail)]
                    } else if *idx < lines.len() && lines[*idx].0 > indent {
                        let child_indent = lines[*idx].0;
                        parse_collector_block(lines, idx, child_indent)
                    } else {
                        Vec::new()
                    };
                    elifs.push((econd, ebody));
                } else if let Some(after_else) = next_s.strip_prefix("else")
                    && after_else.trim_start().starts_with(':')
                {
                    let etail = after_else
                        .trim_start()
                        .strip_prefix(':')
                        .unwrap_or("")
                        .trim();
                    *idx += 1;
                    else_body = if !etail.is_empty() {
                        vec![parse_inline_simple_stmt(etail)]
                    } else if *idx < lines.len() && lines[*idx].0 > indent {
                        let child_indent = lines[*idx].0;
                        parse_collector_block(lines, idx, child_indent)
                    } else {
                        Vec::new()
                    };
                    break;
                } else {
                    break;
                }
            }

            out.push(CollectorStmt::If {
                cond,
                then_body,
                elifs,
                else_body,
            });
            continue;
        }
        if s.starts_with("import ") || s.starts_with("from ") {
            out.push(CollectorStmt::Pass);
            *idx += 1;
            continue;
        }
        if let Some((name, expr)) = find_top_level_assign(s) {
            out.push(CollectorStmt::Assign {
                name: name.to_owned(),
                expr: expr.to_owned(),
            });
            *idx += 1;
            continue;
        }
        // Any other compound/imperative statement fails closed.
        *idx += 1;
        skip_indented_block(lines, idx, indent);
        out.push(CollectorStmt::Unknown);
    }
    out
}

fn parse_custom_collector_hook(conftest_path: &Path) -> Option<CustomCollectorHook> {
    let content = read_text_lossy(conftest_path)?;
    if !content.contains("pytest_collect_file") {
        return None;
    }
    let lines = split_python_logical_lines(&content);
    let mut str_consts = HashMap::new();
    let mut seq_consts = HashMap::new();
    let mut bool_helpers = HashMap::new();

    // First pass: capture top-level constants and 1-arg pure boolean helper functions,
    // invalidating any previous binding whenever a name is reassigned (including conditional
    // module-level rebindings or unsupported dynamic expressions).
    let mut i = 0usize;
    let mut in_def_or_class = false;
    while i < lines.len() {
        let (indent, ref stmt) = lines[i];
        if indent == 0 {
            in_def_or_class = stmt.starts_with("def ")
                || stmt.starts_with("async def ")
                || stmt.starts_with("class ");
            if let Some((name, rhs)) = find_top_level_assign(stmt) {
                str_consts.remove(name);
                seq_consts.remove(name);
                bool_helpers.remove(name);
                if let Some(s) = strip_python_string_literal(rhs) {
                    str_consts.insert(name.to_owned(), s);
                } else if let Some(seq) = parse_string_sequence_literal(rhs) {
                    seq_consts.insert(name.to_owned(), seq);
                }
            } else if let Some(del_rest) = stmt.strip_prefix("del ") {
                for name in split_top_level_args(del_rest) {
                    let clean = name.trim();
                    str_consts.remove(clean);
                    seq_consts.remove(clean);
                    bool_helpers.remove(clean);
                }
            } else if stmt.starts_with("def ")
                && !stmt.starts_with("def pytest_collect_file")
                && let Some((fn_name, params)) = parse_def_name_and_params(stmt)
            {
                str_consts.remove(&fn_name);
                seq_consts.remove(&fn_name);
                bool_helpers.remove(&fn_name);
                if params.len() == 1
                    && let Some(colon_pos) = find_top_level_colon(stmt)
                {
                    let inline_tail = stmt[colon_pos + 1..].trim();
                    let mut ret_expr = None;
                    if let Some(r) = inline_tail.strip_prefix("return ") {
                        ret_expr = Some(r.trim().to_owned());
                    } else if i + 1 < lines.len() && lines[i + 1].0 > 0 {
                        let body_indent = lines[i + 1].0;
                        let mut j = i + 1;
                        let mut body_stmts = Vec::new();
                        while j < lines.len() && lines[j].0 >= body_indent {
                            let s = lines[j].1.trim();
                            if !s.starts_with("\"\"\"")
                                && !s.starts_with("'''")
                                && strip_python_string_literal(s).is_none()
                            {
                                body_stmts.push(s);
                            }
                            j += 1;
                        }
                        if body_stmts.len() == 1
                            && let Some(r) = body_stmts[0].strip_prefix("return ")
                        {
                            ret_expr = Some(r.trim().to_owned());
                        }
                    }
                    if let Some(expr) = ret_expr {
                        bool_helpers.insert(fn_name, (params[0].clone(), expr));
                    }
                }
            }
        } else if !in_def_or_class {
            // Conditional/loop module-level reassignment invalidates any previously static binding.
            if let Some((name, _)) = find_top_level_assign(stmt) {
                str_consts.remove(name);
                seq_consts.remove(name);
                bool_helpers.remove(name);
            } else if let Some(del_rest) = stmt.strip_prefix("del ") {
                for name in split_top_level_args(del_rest) {
                    let clean = name.trim();
                    str_consts.remove(clean);
                    seq_consts.remove(clean);
                    bool_helpers.remove(clean);
                }
            }
        }
        i += 1;
    }

    // Second pass: locate top-level `def pytest_collect_file(...)`.
    let mut idx = 0usize;
    while idx < lines.len() {
        let (indent, ref stmt) = lines[idx];
        if indent == 0
            && stmt.starts_with("def pytest_collect_file")
            && let Some((fn_name, params)) = parse_def_name_and_params(stmt)
            && fn_name == "pytest_collect_file"
            && let Some(colon_pos) = find_top_level_colon(stmt)
        {
            let path_param = params
                .iter()
                .find(|p| p.as_str() == "file_path")
                .or_else(|| params.iter().find(|p| p.as_str() == "path"))
                .or_else(|| {
                    params
                        .iter()
                        .find(|p| !matches!(p.as_str(), "self" | "parent" | "session" | "config"))
                })?
                .clone();

            let inline_tail = stmt[colon_pos + 1..].trim();
            idx += 1;
            let body = if !inline_tail.is_empty() {
                vec![parse_inline_simple_stmt(inline_tail)]
            } else if idx < lines.len() && lines[idx].0 > 0 {
                let body_indent = lines[idx].0;
                parse_collector_block(&lines, &mut idx, body_indent)
            } else {
                Vec::new()
            };

            return Some(CustomCollectorHook {
                path_param,
                str_consts,
                seq_consts,
                bool_helpers,
                body,
            });
        }
        idx += 1;
    }

    None
}

fn strip_balanced_outer_parens(expr: &str) -> &str {
    let mut cur = expr.trim();
    loop {
        if !(cur.starts_with('(') && cur.ends_with(')')) {
            return cur;
        }
        let inner = &cur[1..cur.len() - 1];
        let mut depth = 0usize;
        let mut quote: Option<char> = None;
        let mut escape = false;
        let mut wraps_entire = true;
        let mut has_top_level_comma = false;
        for ch in inner.chars() {
            if let Some(q) = quote {
                if escape {
                    escape = false;
                } else if ch == '\\' {
                    escape = true;
                } else if ch == q {
                    quote = None;
                }
                continue;
            }
            match ch {
                '"' | '\'' => quote = Some(ch),
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    if depth == 0 {
                        wraps_entire = false;
                        break;
                    }
                    depth -= 1;
                }
                ',' if depth == 0 => has_top_level_comma = true,
                _ => {}
            }
        }
        if wraps_entire && depth == 0 && !has_top_level_comma {
            cur = inner.trim();
        } else {
            return cur;
        }
    }
}

fn split_top_level_keyword_all<'a>(expr: &'a str, kw: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    while let Some(rel) = find_top_level_keyword(&expr[start..], kw) {
        let abs = start + rel;
        parts.push(expr[start..abs].trim());
        start = abs + kw.len();
    }
    parts.push(expr[start..].trim());
    parts
}

fn split_top_level_comparison(expr: &str) -> Option<(&str, &'static str, &str)> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    for (i, ch) in expr.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                let tail = &expr[i..];
                if let Some(rhs) = tail.strip_prefix("==") {
                    return Some((expr[..i].trim(), "==", rhs.trim()));
                }
                if let Some(rhs) = tail.strip_prefix("!=") {
                    return Some((expr[..i].trim(), "!=", rhs.trim()));
                }
                let prev_ident =
                    i > 0 && expr[..i].chars().next_back().is_some_and(is_py_ident_char);
                if !prev_ident && let Some(after_not_raw) = tail.strip_prefix("not ") {
                    let after_not = after_not_raw.trim_start();
                    if let Some(after_in) = after_not.strip_prefix("in")
                        && !after_in.chars().next().is_some_and(is_py_ident_char)
                    {
                        return Some((expr[..i].trim(), "not in", after_in.trim()));
                    }
                }
                if !prev_ident
                    && let Some(after_in) = tail.strip_prefix("in")
                    && !after_in.chars().next().is_some_and(is_py_ident_char)
                {
                    return Some((expr[..i].trim(), "in", after_in.trim()));
                }
            }
            _ => {}
        }
    }
    None
}

fn split_trailing_call(expr: &str) -> Option<(&str, &str)> {
    let s = expr.trim();
    if !s.ends_with(')') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escape = false;
    let mut open_idx = None;
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'(' => {
                if depth == 0 {
                    open_idx = Some(i);
                }
                depth += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && i != bytes.len() - 1 {
                    open_idx = None;
                }
            }
            b'[' | b'{' => depth += 1,
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    let open = open_idx?;
    let callee = s[..open].trim();
    if callee.is_empty() {
        return None;
    }
    let args = s[open + 1..s.len() - 1].trim();
    Some((callee, args))
}

fn split_top_level_last_dot(expr: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    let mut last_dot = None;
    for (idx, ch) in expr.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            '.' if depth == 0 => last_dot = Some(idx),
            _ => {}
        }
    }
    let dot = last_dot?;
    Some((expr[..dot].trim(), expr[dot + 1..].trim()))
}

fn is_definitely_non_none_expr(expr: &str, env: &HashMap<String, EvalVal>) -> bool {
    let e = strip_balanced_outer_parens(expr);
    if e.is_empty() || e == "None" {
        return false;
    }
    if matches!(env.get(e), Some(EvalVal::NonNoneCollector)) {
        return true;
    }
    if let Some((callee, _)) = split_trailing_call(e) {
        if callee.ends_with(".from_parent") {
            return true;
        }
        let last_seg = callee.rsplit('.').next().unwrap_or(callee).trim();
        if last_seg
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase())
            && last_seg.chars().all(is_py_ident_char)
        {
            return true;
        }
    }
    false
}

fn eval_collector_val(
    expr: &str,
    hook: &CustomCollectorHook,
    cand: &CandidatePath,
    env: &HashMap<String, EvalVal>,
    depth: usize,
) -> EvalVal {
    if depth > 16 {
        return EvalVal::Unknown;
    }
    let e = strip_balanced_outer_parens(expr);
    if e.is_empty() {
        return EvalVal::Unknown;
    }
    if let Some(s) = strip_python_string_literal(e) {
        return EvalVal::Str(s);
    }
    if let Some(seq) = parse_string_sequence_literal(e) {
        return EvalVal::StrSeq(seq);
    }
    if let Some(v) = env.get(e) {
        return v.clone();
    }
    if let Some(s) = hook.str_consts.get(e) {
        return EvalVal::Str(s.clone());
    }
    if let Some(seq) = hook.seq_consts.get(e) {
        return EvalVal::StrSeq(seq.clone());
    }

    // Handle `os.path.splitext(p)[1]` / `os.path.splitext(p)[0]` and `suffixes[-k:]`.
    if let Some(inner_before_bracket) = e.strip_suffix(']')
        && let Some(open_br) = inner_before_bracket.rfind('[')
    {
        let base_expr = inner_before_bracket[..open_br].trim();
        let idx_expr = inner_before_bracket[open_br + 1..].trim();
        if let Some((callee, args)) = split_trailing_call(base_expr)
            && (callee == "os.path.splitext" || callee == "splitext")
            && matches!(
                eval_collector_val(args, hook, cand, env, depth + 1),
                EvalVal::PathObj | EvalVal::Str(_)
            )
        {
            return match idx_expr {
                "1" => EvalVal::Str(cand.suffix.clone()),
                "0" => EvalVal::Str(cand.stem.clone()),
                _ => EvalVal::Unknown,
            };
        }
        if let EvalVal::StrSeq(items) = eval_collector_val(base_expr, hook, cand, env, depth + 1)
            && let Some(tail_start) = idx_expr.strip_suffix(':')
            && let Some(n_str) = tail_start.trim().strip_prefix('-')
            && let Ok(k) = n_str.trim().parse::<usize>()
        {
            let start = items.len().saturating_sub(k);
            return EvalVal::StrSeq(items[start..].to_vec());
        }
    }

    if let Some((callee, args)) = split_trailing_call(e) {
        if callee == "str" || callee == "os.fspath" || callee == "fspath" {
            return match eval_collector_val(args, hook, cand, env, depth + 1) {
                EvalVal::PathObj => EvalVal::Str(cand.posix_path.clone()),
                EvalVal::Str(s) => EvalVal::Str(s),
                _ => EvalVal::Unknown,
            };
        }
        if callee == "os.path.basename" || callee == "basename" {
            return match eval_collector_val(args, hook, cand, env, depth + 1) {
                EvalVal::PathObj => EvalVal::Str(cand.name.clone()),
                _ => EvalVal::Unknown,
            };
        }
        if args.is_empty()
            && let Some((recv, method)) = split_top_level_last_dot(callee)
        {
            match (eval_collector_val(recv, hook, cand, env, depth + 1), method) {
                (EvalVal::Str(s), "lower" | "casefold") => return EvalVal::Str(s.to_lowercase()),
                (EvalVal::Str(s), "upper") => return EvalVal::Str(s.to_uppercase()),
                (EvalVal::PathObj, "as_posix") => return EvalVal::Str(cand.posix_path.clone()),
                _ => {}
            }
        }
        if is_definitely_non_none_expr(e, env) {
            return EvalVal::NonNoneCollector;
        }
        return EvalVal::Unknown;
    }

    if let Some((base, attr)) = split_top_level_last_dot(e) {
        if attr == "name"
            && let Some((grand, parent_attr)) = split_top_level_last_dot(base)
            && parent_attr == "parent"
            && matches!(
                eval_collector_val(grand, hook, cand, env, depth + 1),
                EvalVal::PathObj
            )
        {
            return EvalVal::Str(cand.parent_name.clone());
        }
        if matches!(
            eval_collector_val(base, hook, cand, env, depth + 1),
            EvalVal::PathObj
        ) {
            return match attr {
                "name" | "basename" => EvalVal::Str(cand.name.clone()),
                "suffix" | "ext" => EvalVal::Str(cand.suffix.clone()),
                "stem" | "purebasename" => EvalVal::Str(cand.stem.clone()),
                "suffixes" => EvalVal::StrSeq(cand.suffixes.clone()),
                _ => EvalVal::Unknown,
            };
        }
    }

    EvalVal::Unknown
}

fn eval_collector_tri_bool(
    expr: &str,
    hook: &CustomCollectorHook,
    cand: &CandidatePath,
    env: &HashMap<String, EvalVal>,
    depth: usize,
) -> TriBool {
    if depth > 16 {
        return TriBool::Unknown;
    }
    let e = strip_balanced_outer_parens(expr);
    if e.is_empty() {
        return TriBool::Unknown;
    }

    // Lowest precedence: `or`.
    let or_parts = split_top_level_keyword_all(e, "or");
    if or_parts.len() > 1 {
        let mut saw_unknown = false;
        for part in or_parts {
            match eval_collector_tri_bool(part, hook, cand, env, depth + 1) {
                TriBool::True => return TriBool::True,
                TriBool::False => {}
                TriBool::Unknown => saw_unknown = true,
            }
        }
        return if saw_unknown {
            TriBool::Unknown
        } else {
            TriBool::False
        };
    }

    // Next precedence: `and`.
    let and_parts = split_top_level_keyword_all(e, "and");
    if and_parts.len() > 1 {
        let mut saw_unknown = false;
        for part in and_parts {
            match eval_collector_tri_bool(part, hook, cand, env, depth + 1) {
                TriBool::False => return TriBool::False,
                TriBool::True => {}
                TriBool::Unknown => saw_unknown = true,
            }
        }
        return if saw_unknown {
            TriBool::Unknown
        } else {
            TriBool::True
        };
    }

    // Unary `not`.
    if let Some(rest) = e.strip_prefix("not")
        && rest.starts_with(|c: char| c.is_whitespace() || c == '(')
    {
        return match eval_collector_tri_bool(rest.trim(), hook, cand, env, depth + 1) {
            TriBool::True => TriBool::False,
            TriBool::False => TriBool::True,
            TriBool::Unknown => TriBool::Unknown,
        };
    }

    if e == "True" {
        return TriBool::True;
    }
    if e == "False" {
        return TriBool::False;
    }

    // Comparisons: `==`, `!=`, `in`, `not in`.
    if let Some((lhs_s, op, rhs_s)) = split_top_level_comparison(e) {
        let lhs = eval_collector_val(lhs_s, hook, cand, env, depth + 1);
        let rhs = eval_collector_val(rhs_s, hook, cand, env, depth + 1);
        let matched = match (op, lhs, rhs) {
            ("==", EvalVal::Str(a), EvalVal::Str(b)) => Some(a == b),
            ("!=", EvalVal::Str(a), EvalVal::Str(b)) => Some(a != b),
            ("==", EvalVal::StrSeq(a), EvalVal::StrSeq(b)) => Some(a == b),
            ("!=", EvalVal::StrSeq(a), EvalVal::StrSeq(b)) => Some(a != b),
            ("in", EvalVal::Str(needle), EvalVal::Str(hay)) => Some(hay.contains(&needle)),
            ("not in", EvalVal::Str(needle), EvalVal::Str(hay)) => Some(!hay.contains(&needle)),
            ("in", EvalVal::Str(needle), EvalVal::StrSeq(seq)) => {
                Some(seq.iter().any(|x| x == &needle))
            }
            ("not in", EvalVal::Str(needle), EvalVal::StrSeq(seq)) => {
                Some(!seq.iter().any(|x| x == &needle))
            }
            _ => None,
        };
        return match matched {
            Some(true) => TriBool::True,
            Some(false) => TriBool::False,
            None => TriBool::Unknown,
        };
    }

    // Predicate calls: `.endswith(...)`, `.startswith(...)`, `.match(...)`, `fnmatch(...)`, local helpers.
    if let Some((callee, args_str)) = split_trailing_call(e) {
        if let Some((recv, method)) = split_top_level_last_dot(callee) {
            match method {
                "endswith" | "startswith" => {
                    let EvalVal::Str(target) = eval_collector_val(recv, hook, cand, env, depth + 1)
                    else {
                        return TriBool::Unknown;
                    };
                    let check = |pat: &str| {
                        if method == "endswith" {
                            target.ends_with(pat)
                        } else {
                            target.starts_with(pat)
                        }
                    };
                    return match eval_collector_val(args_str, hook, cand, env, depth + 1) {
                        EvalVal::Str(pat) => {
                            if check(&pat) {
                                TriBool::True
                            } else {
                                TriBool::False
                            }
                        }
                        EvalVal::StrSeq(pats) => {
                            if pats.iter().any(|p| check(p)) {
                                TriBool::True
                            } else {
                                TriBool::False
                            }
                        }
                        _ => TriBool::Unknown,
                    };
                }
                "match" => {
                    let EvalVal::PathObj = eval_collector_val(recv, hook, cand, env, depth + 1)
                    else {
                        return TriBool::Unknown;
                    };
                    let EvalVal::Str(glob) =
                        eval_collector_val(args_str, hook, cand, env, depth + 1)
                    else {
                        return TriBool::Unknown;
                    };
                    return if py_path_match(&cand.posix_path, &cand.name, &glob) {
                        TriBool::True
                    } else {
                        TriBool::False
                    };
                }
                _ => {}
            }
        }

        if matches!(
            callee,
            "fnmatch" | "fnmatch.fnmatch" | "fnmatch.fnmatchcase"
        ) {
            let args = split_top_level_args(args_str);
            if args.len() == 2
                && let (EvalVal::Str(text), EvalVal::Str(pat)) = (
                    eval_collector_val(&args[0], hook, cand, env, depth + 1),
                    eval_collector_val(&args[1], hook, cand, env, depth + 1),
                )
            {
                return if py_fnmatch(&text, &pat) {
                    TriBool::True
                } else {
                    TriBool::False
                };
            }
            return TriBool::Unknown;
        }

        if let Some((param_name, helper_expr)) = hook.bool_helpers.get(callee) {
            let args = split_top_level_args(args_str);
            if args.len() == 1 {
                let arg_val = eval_collector_val(&args[0], hook, cand, env, depth + 1);
                if !matches!(arg_val, EvalVal::Unknown) {
                    let mut helper_env = HashMap::new();
                    helper_env.insert(param_name.clone(), arg_val);
                    return eval_collector_tri_bool(
                        helper_expr,
                        hook,
                        cand,
                        &helper_env,
                        depth + 1,
                    );
                }
            }
        }
    }

    TriBool::Unknown
}

fn eval_collector_return(
    expr: &str,
    hook: &CustomCollectorHook,
    cand: &CandidatePath,
    env: &HashMap<String, EvalVal>,
    depth: usize,
) -> BlockOutcome {
    if depth > 16 {
        return BlockOutcome::Unknown;
    }
    let e = strip_balanced_outer_parens(expr);
    if e.is_empty() || e == "None" {
        return BlockOutcome::ReturnsNone;
    }
    // Support Python ternary return: `<then_expr> if <cond> else <else_expr>`.
    if let Some(if_pos) = find_top_level_keyword(e, "if") {
        let after_if = &e[if_pos + 2..];
        if let Some(else_rel) = find_top_level_keyword(after_if, "else") {
            let then_expr = e[..if_pos].trim();
            let cond_expr = after_if[..else_rel].trim();
            let else_expr = after_if[else_rel + 4..].trim();
            return match eval_collector_tri_bool(cond_expr, hook, cand, env, depth + 1) {
                TriBool::True => eval_collector_return(then_expr, hook, cand, env, depth + 1),
                TriBool::False => eval_collector_return(else_expr, hook, cand, env, depth + 1),
                TriBool::Unknown => BlockOutcome::Unknown,
            };
        }
    }
    if is_definitely_non_none_expr(e, env) {
        BlockOutcome::ReturnsCollector
    } else {
        BlockOutcome::Unknown
    }
}

fn eval_collector_block(
    stmts: &[CollectorStmt],
    hook: &CustomCollectorHook,
    cand: &CandidatePath,
    env: &mut HashMap<String, EvalVal>,
    depth: usize,
) -> BlockOutcome {
    if depth > 16 {
        return BlockOutcome::Unknown;
    }
    for stmt in stmts {
        match stmt {
            CollectorStmt::Pass => {}
            CollectorStmt::Assign { name, expr } => {
                let val = eval_collector_val(expr, hook, cand, env, depth + 1);
                if matches!(val, EvalVal::Unknown) {
                    return BlockOutcome::Unknown;
                }
                env.insert(name.clone(), val);
            }
            CollectorStmt::Return(expr) => {
                return eval_collector_return(expr, hook, cand, env, depth + 1);
            }
            CollectorStmt::If {
                cond,
                then_body,
                elifs,
                else_body,
            } => {
                let mut executed_branch = false;
                match eval_collector_tri_bool(cond, hook, cand, env, depth + 1) {
                    TriBool::True => {
                        let res = eval_collector_block(then_body, hook, cand, env, depth + 1);
                        if res != BlockOutcome::FallsThrough {
                            return res;
                        }
                        executed_branch = true;
                    }
                    TriBool::Unknown => return BlockOutcome::Unknown,
                    TriBool::False => {}
                }
                if !executed_branch {
                    for (econd, ebody) in elifs {
                        match eval_collector_tri_bool(econd, hook, cand, env, depth + 1) {
                            TriBool::True => {
                                let res = eval_collector_block(ebody, hook, cand, env, depth + 1);
                                if res != BlockOutcome::FallsThrough {
                                    return res;
                                }
                                executed_branch = true;
                                break;
                            }
                            TriBool::Unknown => return BlockOutcome::Unknown,
                            TriBool::False => {}
                        }
                    }
                }
                if !executed_branch && !else_body.is_empty() {
                    let res = eval_collector_block(else_body, hook, cand, env, depth + 1);
                    if res != BlockOutcome::FallsThrough {
                        return res;
                    }
                }
            }
            CollectorStmt::Unknown => return BlockOutcome::Unknown,
        }
    }
    BlockOutcome::FallsThrough
}

impl CustomCollectorHook {
    fn definitely_accepts(&self, cand: &CandidatePath) -> bool {
        let mut env = HashMap::new();
        env.insert(self.path_param.clone(), EvalVal::PathObj);
        matches!(
            eval_collector_block(&self.body, self, cand, &mut env, 0),
            BlockOutcome::ReturnsCollector | BlockOutcome::Unknown
        )
    }
}

fn has_ancestor_custom_collector(root_canon: &Path, file_canon: &Path) -> bool {
    let mut cur = file_canon.parent();
    while let Some(dir) = cur {
        let conftest = dir.join("conftest.py");
        if conftest.is_file() && conftest_defines_custom_collector(&conftest) {
            return true;
        }
        if dir == root_canon {
            break;
        }
        cur = dir.parent();
    }
    false
}

fn is_candidate_custom_collector_file(path: &Path, rel: &str) -> bool {
    const MAX_CUSTOM_COLLECT_FILE_BYTES: u64 = 2 * 1024 * 1024;
    const SKIPPED_EXTS: &[&str] = &[
        "py", "pyc", "pyo", "pyd", "so", "dll", "dylib", "exe", "o", "a", "lib", "obj", "pdb",
        "wasm", "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "pdf", "zip", "tar", "gz",
        "bz2", "xz", "7z", "whl", "egg", "sqlite", "sqlite3", "db", "lock",
    ];
    const SKIPPED_NAMES: &[&str] = &[
        "pyproject.toml",
        "pytest.toml",
        "pytest.ini",
        "tox.ini",
        "setup.cfg",
        "pyrn.toml",
        "Pipfile",
        "Cargo.toml",
        "Cargo.lock",
        "package-lock.json",
        "uv.lock",
        "poetry.lock",
        "Makefile",
        "LICENSE",
    ];

    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if file_name.starts_with('.') || SKIPPED_NAMES.contains(&file_name) {
        return false;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && SKIPPED_EXTS.iter().any(|s| s.eq_ignore_ascii_case(ext))
    {
        return false;
    }
    if rel.ends_with(".py") {
        return false;
    }
    path.metadata()
        .is_ok_and(|m| m.len() <= MAX_CUSTOM_COLLECT_FILE_BYTES)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConftestFixtureDef {
    /// Exposed pytest fixture name (from `name=...` when specified, otherwise the function name).
    name: String,
    /// Python module attribute / binding name (`def <binding_name>` or import alias).
    binding_name: String,
    /// Whether the `@pytest.fixture(name=...)` decorator explicitly fixed the pytest fixture name.
    has_explicit_name: bool,
    is_module_scope: bool,
    is_package_scope: bool,
    is_dynamic_scope: bool,
    has_dynamic_getfixturevalue: bool,
    is_class_scope: bool,
    is_async: bool,
    autouse: bool,
    /// True when imported via `pytest_plugins` (a global non-conftest plugin), which pytest
    /// attaches to `Session` rather than any enclosing `Package` collector node.
    from_session_plugin: bool,
    params: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConftestFixtureSummary {
    defs: Vec<ConftestFixtureDef>,
    dynamic_module_scope: bool,
    dynamic_package_scope: bool,
    /// Unmatched/non-decorator `scope="package"` (or `setup_module`) defined directly on this
    /// conftest module (including via wildcard imports), excluding global `pytest_plugins`.
    local_dynamic_package_scope: bool,
    has_dynamic_scope: bool,
    /// Unmatched/non-decorator dynamic `scope=<expr>` defined directly on this conftest module
    /// (including via wildcard imports), excluding global `pytest_plugins`.
    local_has_dynamic_scope: bool,
    dynamic_class_scope: bool,
    unresolved_imported_names: BTreeSet<String>,
    /// Unresolved named bindings defined directly on this conftest module (excluding global
    /// `pytest_plugins`) that could resolve to a `scope="package"` (including `autouse=True`)
    /// fixture.
    unresolved_package_names: BTreeSet<String>,
    has_unresolved_wildcard_or_plugin: bool,
    /// True when this conftest module performs an unresolved wildcard import, dynamic module
    /// namespace mutation (`globals()`, `setattr()`, `exec()`, `eval()`, `.__dict__`,
    /// `sys.modules[...] =`, `importlib.import_module`), `def __getattr__`, opaque module-level
    /// factory/call, or hits the recursion limit in a way that could attach an unseen
    /// `scope="package"` fixture directly to this module's `Package` collector.
    has_unresolved_package_fixture: bool,
    /// True when this module (including a global plugin loaded via `pytest_plugins` or an
    /// imported in-repo helper) may dynamically register a `conftest.py` provider bound to an
    /// enclosing `Package` collector (`consider_conftest`, `pluginmanager.register` without a
    /// plain non-`conftest.py` literal `name`, aliased `pluginmanager`, `_fixturemanager` /
    /// `parsefactories`, unresolved/dynamic/mutated `pytest_plugins`, unresolved wildcard import,
    /// uninspected startup-hook import/assignment/decorator/header call, dynamic namespace
    /// mutation inside a startup hook, or recursion cutoff). Propagated across `pytest_plugins`
    /// separately from the plugin's own session-scoped fixtures.
    has_conftest_plugin_registration: bool,
    /// True when a conftest or `pytest_plugins` startup hook (`pytest_configure`,
    /// `pytest_load_initial_conftests`, `pytest_addhooks`, `pytest_cmdline_main`) has a
    /// non-allowlisted body/signature. Promotes all enclosing package fixture roots into
    /// `autouse_package_roots`.
    has_dynamic_startup_hook: bool,
    has_pytest_asyncio_plugin: bool,
    has_anyio_plugin: bool,
    known_non_fixture_symbols: BTreeSet<String>,
    known_non_fixture_values: BTreeSet<String>,
    /// Top-level symbols (`def`/`async def`/`class`/aliases) defined in this module that can
    /// transitively reach a dynamic namespace mutation (`globals()`, `setattr()`, `exec()`,
    /// `eval()`, `.__dict__`, `sys.modules[...] =`, `import_module`, dynamic `builtins` import,
    /// or `getattr` on `.modules`) or an imported mutating helper.
    mutating_helper_symbols: BTreeSet<String>,
    /// Whether `mutating_helper_symbols` has been computed completely without hitting an active
    /// import cycle (done lazily when `depth > 0` so top-level `conftest.py` scans never traverse
    /// local imports of unrelated fixtures unless another module actually imports from that
    /// `conftest.py`).
    mutating_helper_symbols_computed: bool,
    /// `true` only on the synthetic placeholder returned when breaking an active import cycle.
    is_cycle_placeholder: bool,
    /// `true` when scanning this module observed an active import cycle (directly or transitively),
    /// preventing cycle-truncated `mutating_helper_symbols` from being memoized as complete.
    hit_import_cycle: bool,
}

#[derive(Clone, Debug, Default)]
struct EffectiveConftestModuleScope {
    module_names: BTreeSet<String>,
    package_names: BTreeSet<String>,
    class_names: BTreeSet<String>,
    known_safe_names: BTreeSet<String>,
    unresolved_imported_names: BTreeSet<String>,
    /// Fixture name -> enclosing pytest `Package` directories (`<dir>/__init__.py`) whose
    /// `scope="package"` (or dynamic-scope) fixtures it depends on.
    package_fixture_owners: BTreeMap<String, BTreeSet<String>>,
    /// Enclosing pytest `Package` directories whose `conftest.py` applies a package-scoped
    /// fixture (or dynamic/wildcard/unresolved-import/conftest-plugin package scope) to every
    /// test file under that package.
    autouse_package_roots: BTreeSet<String>,
    /// All enclosing pytest `Package` directories defining any package-scoped or unresolved
    /// fixture, used fail-closed when a test file performs dynamic fixture requests.
    all_package_roots: BTreeSet<String>,
    applies_to_all_module: bool,
    applies_to_all_package: bool,
    applies_to_all_class: bool,
    has_unresolved_wildcard_or_plugin: bool,
    has_pytest_asyncio_plugin: bool,
    has_anyio_plugin: bool,
}

fn is_known_static_fixture_scope(scope: &str) -> bool {
    matches!(
        scope,
        "function" | "session" | "class" | "module" | "package"
    )
}

#[derive(Clone, Debug, Default)]
struct ParsedFixtureDecoratorArgs {
    scope: Option<String>,
    scope_is_dynamic: bool,
    loop_scope: Option<String>,
    loop_scope_is_dynamic: bool,
    autouse: bool,
    name_override: Option<String>,
    name_is_dynamic: bool,
}

#[derive(Clone, Debug)]
struct FixtureDecoratorBindings {
    fixture_modules: HashSet<String>,
    direct_aliases: HashMap<String, ParsedFixtureDecoratorArgs>,
    functools_modules: HashSet<String>,
    partial_aliases: HashSet<String>,
}

impl Default for FixtureDecoratorBindings {
    fn default() -> Self {
        Self {
            fixture_modules: ["pytest", "pytest_asyncio", "anyio", "_pytest.fixtures"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            direct_aliases: HashMap::new(),
            functools_modules: ["functools"].into_iter().map(str::to_owned).collect(),
            partial_aliases: HashSet::new(),
        }
    }
}

fn merge_fixture_decorator_args(
    base: &ParsedFixtureDecoratorArgs,
    call: &ParsedFixtureDecoratorArgs,
) -> ParsedFixtureDecoratorArgs {
    let (scope, scope_is_dynamic) = if call.scope_is_dynamic {
        (None, true)
    } else if call.scope.is_some() {
        (call.scope.clone(), false)
    } else {
        (base.scope.clone(), base.scope_is_dynamic)
    };
    let (loop_scope, loop_scope_is_dynamic) = if call.loop_scope_is_dynamic {
        (None, true)
    } else if call.loop_scope.is_some() {
        (call.loop_scope.clone(), false)
    } else {
        (base.loop_scope.clone(), base.loop_scope_is_dynamic)
    };
    let (name_override, name_is_dynamic) = if call.name_is_dynamic {
        (None, true)
    } else if call.name_override.is_some() {
        (call.name_override.clone(), false)
    } else {
        (base.name_override.clone(), base.name_is_dynamic)
    };
    ParsedFixtureDecoratorArgs {
        scope,
        scope_is_dynamic,
        loop_scope,
        loop_scope_is_dynamic,
        autouse: base.autouse || call.autouse,
        name_override,
        name_is_dynamic,
    }
}

fn resolve_fixture_decorator_expr(
    expr: &str,
    bindings: &FixtureDecoratorBindings,
) -> Option<ParsedFixtureDecoratorArgs> {
    let clean = expr.trim();
    if clean.is_empty() {
        return None;
    }
    if let Some(meta) = bindings.direct_aliases.get(clean) {
        return Some(meta.clone());
    }
    if let Some((prefix, attr)) = clean.rsplit_once('.') {
        let mod_name = prefix.trim();
        let attr_name = attr.trim();
        if (bindings.fixture_modules.contains(mod_name)
            && matches!(attr_name, "fixture" | "yield_fixture" | "async_fixture"))
            || matches!(attr_name, "fixture" | "yield_fixture")
            || attr_name.ends_with("_fixture")
        {
            return Some(ParsedFixtureDecoratorArgs::default());
        }
        return None;
    }
    if matches!(clean, "fixture" | "yield_fixture") || clean.ends_with("_fixture") {
        return Some(ParsedFixtureDecoratorArgs::default());
    }
    None
}

/// Strictly resolve only expressions that are explicitly bound to `pytest` / `pytest_asyncio` /
/// `anyio` / `_pytest.fixtures` fixture decorators (or aliases/partials derived from them), never
/// arbitrary local or helper factories that happen to end with `_fixture` (e.g. `make_fixture()`).
fn resolve_strict_fixture_decorator_expr(
    expr: &str,
    bindings: &FixtureDecoratorBindings,
) -> Option<ParsedFixtureDecoratorArgs> {
    let clean = expr.trim();
    if clean.is_empty() {
        return None;
    }
    if let Some(meta) = bindings.direct_aliases.get(clean) {
        return Some(meta.clone());
    }
    if let Some((prefix, attr)) = clean.rsplit_once('.') {
        let mod_name = prefix.trim();
        let attr_name = attr.trim();
        if bindings.fixture_modules.contains(mod_name)
            && matches!(attr_name, "fixture" | "yield_fixture" | "async_fixture")
        {
            return Some(ParsedFixtureDecoratorArgs::default());
        }
    }
    None
}

fn is_partial_callee(callee: &str, bindings: &FixtureDecoratorBindings) -> bool {
    let clean = callee.trim();
    if bindings.partial_aliases.contains(clean) {
        return true;
    }
    if let Some((mod_part, attr)) = clean.rsplit_once('.') {
        return attr.trim() == "partial" && bindings.functools_modules.contains(mod_part.trim());
    }
    false
}

/// Update `bindings` from an import or local alias/partial/wrapper assignment statement.
/// Returns `true` when `code` is a pure fixture-alias/partial definition (so callers can avoid
/// double-counting the alias definition line as an unmatched non-decorator fixture registration).
fn update_fixture_bindings_from_stmt(code: &str, bindings: &mut FixtureDecoratorBindings) -> bool {
    if code.starts_with("import ") {
        for (alias, mod_name) in parse_import_stmt_aliases(code) {
            if matches!(
                mod_name.as_str(),
                "pytest" | "pytest_asyncio" | "anyio" | "_pytest.fixtures"
            ) {
                bindings.fixture_modules.insert(alias);
            } else if mod_name == "functools" {
                bindings.functools_modules.insert(alias);
            }
        }
        return true;
    }

    if let Some((dots, mod_name, items)) = parse_from_import_stmt(code) {
        if dots == 0
            && let ParsedFromImportItems::Named(pairs) = items
        {
            match mod_name.as_str() {
                "pytest" | "pytest_asyncio" | "anyio" | "_pytest.fixtures" => {
                    for (orig, alias) in pairs {
                        if matches!(orig.as_str(), "fixture" | "yield_fixture" | "async_fixture") {
                            bindings
                                .direct_aliases
                                .insert(alias, ParsedFixtureDecoratorArgs::default());
                        }
                    }
                }
                "_pytest" => {
                    for (orig, alias) in pairs {
                        if orig == "fixtures" {
                            bindings.fixture_modules.insert(alias);
                        }
                    }
                }
                "functools" => {
                    for (orig, alias) in pairs {
                        if orig == "partial" {
                            bindings.partial_aliases.insert(alias);
                        }
                    }
                }
                _ => {}
            }
        }
        return true;
    }

    if let Some((lhs, rhs)) = find_top_level_assign(code) {
        let rhs_clean = strip_balanced_outer_parens(rhs);
        // 1. Direct alias: `fx = pytest.fixture` / `fx = pt.fixture` / `fx2 = fx`.
        if let Some(bound_meta) = resolve_strict_fixture_decorator_expr(rhs_clean, bindings) {
            bindings.direct_aliases.insert(lhs.to_owned(), bound_meta);
            return true;
        }
        if let Some((callee, args_str)) = split_trailing_call(rhs_clean) {
            // 2. `fx = functools.partial(pytest.fixture, ...)` or `partial(fx, ...)`.
            if is_partial_callee(callee, bindings) {
                let args = split_top_level_args(args_str);
                if let Some(first_raw) = args.first() {
                    let target = strip_balanced_outer_parens(first_raw.trim());
                    if let Some(base_meta) = resolve_strict_fixture_decorator_expr(target, bindings)
                    {
                        let rest = args[1..].join(", ");
                        let part_meta = parse_fixture_decorator_args(&rest);
                        let merged = merge_fixture_decorator_args(&base_meta, &part_meta);
                        bindings.direct_aliases.insert(lhs.to_owned(), merged);
                        return true;
                    }
                }
            }
            // 3. `fx = pytest.fixture(scope="module")` / `fx = pt.fixture(scope=("function"))`
            //    (only when callee itself is a strict fixture decorator expression, not a double
            //    call `pytest.fixture(scope="module")(_impl)` or arbitrary factory `make_fixture()`).
            if let Some(base_meta) = resolve_strict_fixture_decorator_expr(callee, bindings) {
                let call_meta = parse_fixture_decorator_args(args_str);
                let merged = merge_fixture_decorator_args(&base_meta, &call_meta);
                bindings.direct_aliases.insert(lhs.to_owned(), merged);
                return true;
            }
            // 4. Opaque wrapper call passing a known fixture decorator expression as an argument
            //    (e.g. `fx = wrap_fixture(pytest.fixture, ...)`): fail closed conservatively.
            let args = split_top_level_args(args_str);
            if args.iter().any(|a| {
                let clean_arg = strip_balanced_outer_parens(a.trim());
                resolve_strict_fixture_decorator_expr(clean_arg, bindings).is_some()
            }) {
                bindings.direct_aliases.insert(
                    lhs.to_owned(),
                    ParsedFixtureDecoratorArgs {
                        scope_is_dynamic: true,
                        ..ParsedFixtureDecoratorArgs::default()
                    },
                );
                return true;
            }
        }
    }

    false
}

fn parse_arbitrary_decorator_scope_kwarg(args_str: &str) -> Option<ParsedFixtureDecoratorArgs> {
    let mut saw_scope_kw = false;
    for raw_arg in split_top_level_args(args_str) {
        let arg = raw_arg.trim();
        if let Some((k, _)) = arg.split_once('=')
            && matches!(k.trim(), "scope" | "loop_scope")
        {
            saw_scope_kw = true;
            break;
        }
    }
    if !saw_scope_kw {
        return None;
    }
    // Parse keyword args (`scope`, `loop_scope`, `autouse`, `name`) without treating unrelated
    // positional args on a custom wrapper decorator as positional `scope`.
    let mut parsed = ParsedFixtureDecoratorArgs::default();
    for raw_arg in split_top_level_args(args_str) {
        let arg = raw_arg.trim();
        if let Some((k, v)) = arg.split_once('=')
            && !k.trim().is_empty()
            && k.trim().chars().all(is_py_ident_char)
        {
            let key = k.trim();
            let val = strip_balanced_outer_parens(v.trim());
            match key {
                "scope" => {
                    if let Some(s) = strip_python_string_literal(val)
                        && is_known_static_fixture_scope(&s)
                    {
                        parsed.scope = Some(s);
                    } else {
                        parsed.scope_is_dynamic = true;
                    }
                }
                "loop_scope" => {
                    if val == "None" {
                        parsed.loop_scope = None;
                    } else if let Some(s) = strip_python_string_literal(val)
                        && is_known_static_fixture_scope(&s)
                    {
                        parsed.loop_scope = Some(s);
                    } else {
                        parsed.loop_scope_is_dynamic = true;
                    }
                }
                "autouse" => {
                    if val != "False" && val != "0" && val != "None" {
                        parsed.autouse = true;
                    }
                }
                "name" => {
                    if let Some(n) = strip_python_string_literal(val) {
                        parsed.name_override = Some(n);
                    } else if val != "None" {
                        parsed.name_is_dynamic = true;
                    }
                }
                _ => {}
            }
        }
    }
    Some(parsed)
}

fn parse_decorator_fixture_meta(
    code: &str,
    bindings: &FixtureDecoratorBindings,
) -> Option<ParsedFixtureDecoratorArgs> {
    let rest = code.trim_start().strip_prefix('@')?.trim_start();
    let (callee, open_pos) = match rest.find('(') {
        Some(rel) => (rest[..rel].trim(), Some(code.len() - rest.len() + rel)),
        None => (rest.trim(), None),
    };

    if let Some(base_meta) = resolve_fixture_decorator_expr(callee, bindings) {
        if let Some(open) = open_pos {
            if let Some(inner) = extract_balanced_paren_inner(code, open) {
                let call_meta = parse_fixture_decorator_args(inner);
                return Some(merge_fixture_decorator_args(&base_meta, &call_meta));
            }
            return Some(ParsedFixtureDecoratorArgs {
                scope_is_dynamic: true,
                ..base_meta
            });
        }
        return Some(base_meta);
    }

    // Even for unknown/imported custom wrapper decorators (`@custom_fixture(scope=("module"))`),
    // inspect any explicit `scope=...` keyword argument structurally.
    let open = open_pos?;
    let inner = extract_balanced_paren_inner(code, open)?;
    parse_arbitrary_decorator_scope_kwarg(inner)
}

fn split_top_level_args(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    for ch in args.chars() {
        if let Some(q) = quote {
            cur.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                cur.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let piece = cur.trim();
                if !piece.is_empty() {
                    out.push(piece.to_owned());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(tail.to_owned());
    }
    out
}

#[derive(Clone, Copy, Debug, Default)]
struct ParsedFileFixtureScopes {
    has_module_or_dynamic: bool,
    has_package: bool,
    has_dynamic_scope: bool,
    has_class: bool,
}

fn parse_fixture_decorator_args(args_str: &str) -> ParsedFixtureDecoratorArgs {
    let mut parsed = ParsedFixtureDecoratorArgs::default();
    let mut pos_idx = 0usize;
    let mut saw_explicit_scope_kw = false;

    for raw_arg in split_top_level_args(args_str) {
        let arg = raw_arg.trim();
        if arg.is_empty() {
            continue;
        }
        if arg.starts_with('*') {
            parsed.scope_is_dynamic = true;
            continue;
        }
        if let Some((k, v)) = arg.split_once('=')
            && !k.trim().is_empty()
            && k.trim().chars().all(is_py_ident_char)
        {
            let key = k.trim();
            let val = strip_balanced_outer_parens(v.trim());
            match key {
                "scope" => {
                    saw_explicit_scope_kw = true;
                    if let Some(s) = strip_python_string_literal(val)
                        && is_known_static_fixture_scope(&s)
                    {
                        parsed.scope = Some(s);
                        parsed.scope_is_dynamic = false;
                    } else {
                        parsed.scope = None;
                        parsed.scope_is_dynamic = true;
                    }
                }
                "loop_scope" => {
                    if val == "None" {
                        parsed.loop_scope = None;
                        parsed.loop_scope_is_dynamic = false;
                    } else if let Some(s) = strip_python_string_literal(val)
                        && is_known_static_fixture_scope(&s)
                    {
                        parsed.loop_scope = Some(s);
                        parsed.loop_scope_is_dynamic = false;
                    } else {
                        parsed.loop_scope = None;
                        parsed.loop_scope_is_dynamic = true;
                    }
                }
                "autouse" => {
                    if val != "False" && val != "0" && val != "None" {
                        parsed.autouse = true;
                    }
                }
                "name" => {
                    if let Some(n) = strip_python_string_literal(val) {
                        parsed.name_override = Some(n);
                    } else if val != "None" {
                        parsed.name_is_dynamic = true;
                    }
                }
                _ => {}
            }
        } else {
            if pos_idx == 0 && !saw_explicit_scope_kw {
                let unparen = strip_balanced_outer_parens(arg);
                if unparen == "None" {
                    // `fixture_function=None` placeholder (e.g. `partial(pytest.fixture, None, scope=...)`).
                } else if let Some(s) = strip_python_string_literal(unparen)
                    && is_known_static_fixture_scope(&s)
                {
                    parsed.scope = Some(s);
                } else {
                    parsed.scope_is_dynamic = true;
                }
            }
            pos_idx += 1;
        }
    }
    parsed
}

fn record_parsed_decorator_scope(
    meta: &ParsedFixtureDecoratorArgs,
    out: &mut ParsedFileFixtureScopes,
) {
    if meta.scope_is_dynamic || meta.loop_scope_is_dynamic {
        out.has_module_or_dynamic = true;
        out.has_dynamic_scope = true;
    }
    for scope in [meta.scope.as_deref(), meta.loop_scope.as_deref()] {
        match scope {
            Some("module") => out.has_module_or_dynamic = true,
            Some("package") => {
                out.has_module_or_dynamic = true;
                out.has_package = true;
            }
            Some("class") => out.has_class = true,
            _ => {}
        }
    }
}

fn extract_balanced_paren_inner(code: &str, open_idx: usize) -> Option<&str> {
    let after = &code[open_idx + 1..];
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    for (rel, ch) in after.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&after[..rel]);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_preceding_callee(prefix: &str) -> &str {
    let trimmed = prefix.trim_end();
    let mut start = trimmed.len();
    for (idx, ch) in trimmed.char_indices().rev() {
        if is_py_ident_char(ch) || ch == '.' {
            start = idx;
        } else {
            break;
        }
    }
    trimmed[start..].trim_matches('.')
}

fn inspect_non_decorator_fixture_calls(
    code: &str,
    bindings: &FixtureDecoratorBindings,
    out: &mut ParsedFileFixtureScopes,
) {
    if !code.contains('(') {
        return;
    }
    let mut quote: Option<char> = None;
    let mut escape = false;
    for (i, ch) in code.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        if ch != '(' {
            continue;
        }
        let callee = extract_preceding_callee(&code[..i]);
        let Some(base_meta) = resolve_fixture_decorator_expr(callee, bindings) else {
            continue;
        };
        let Some(inner) = extract_balanced_paren_inner(code, i) else {
            out.has_module_or_dynamic = true;
            continue;
        };
        let mut call_meta = ParsedFixtureDecoratorArgs::default();
        for raw_arg in split_top_level_args(inner) {
            let arg = raw_arg.trim();
            if arg.starts_with('*') {
                call_meta.scope_is_dynamic = true;
                continue;
            }
            if let Some((k, v)) = arg.split_once('=')
                && k.trim() == "scope"
            {
                let val = strip_balanced_outer_parens(v.trim());
                if let Some(s) = strip_python_string_literal(val)
                    && is_known_static_fixture_scope(&s)
                {
                    call_meta.scope = Some(s);
                    call_meta.scope_is_dynamic = false;
                } else {
                    call_meta.scope = None;
                    call_meta.scope_is_dynamic = true;
                }
            }
        }
        let merged = merge_fixture_decorator_args(&base_meta, &call_meta);
        record_parsed_decorator_scope(&merged, out);
    }
}

fn classify_parsed_fixture_scopes(content: &str) -> ParsedFileFixtureScopes {
    if !content.contains("fixture") && !content.contains("scope") {
        return ParsedFileFixtureScopes::default();
    }
    let mut out = ParsedFileFixtureScopes::default();
    let mut bindings = FixtureDecoratorBindings::default();
    let mut tc_tracker = TypeCheckingTracker::default();
    for (indent, stmt) in split_python_logical_lines(content) {
        let code = stmt.trim();
        if code.is_empty() || tc_tracker.should_skip(indent, code) {
            continue;
        }
        if code.starts_with('@') {
            if let Some(meta) = parse_decorator_fixture_meta(code, &bindings) {
                record_parsed_decorator_scope(&meta, &mut out);
            }
            continue;
        }
        if code.starts_with("def ") || code.starts_with("async def ") || code.starts_with("class ")
        {
            if let Some(inline_suite) = extract_header_inline_suite(code) {
                for part in split_top_level_semicolons(inline_suite) {
                    if !update_fixture_bindings_from_stmt(part, &mut bindings) {
                        inspect_non_decorator_fixture_calls(part, &bindings, &mut out);
                    }
                }
            }
            continue;
        }
        for part in module_level_simple_stmts(code) {
            if !update_fixture_bindings_from_stmt(part, &mut bindings) {
                inspect_non_decorator_fixture_calls(part, &bindings, &mut out);
            }
        }
    }
    out
}

fn parse_ident_and_optional_pep695(raw: &str) -> Option<(&str, &str)> {
    let s = raw.trim_start();
    let ident_len = s
        .char_indices()
        .take_while(|&(_, ch)| is_py_ident_char(ch))
        .last()
        .map_or(0, |(idx, ch)| idx + ch.len_utf8());
    if ident_len == 0 {
        return None;
    }
    let ident = &s[..ident_len];
    if ident.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    let after_ident = s[ident_len..].trim_start();
    if !after_ident.starts_with('[') {
        return Some((ident, after_ident));
    }
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    for (idx, ch) in after_ident.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '[' => depth += 1,
            ']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some((ident, after_ident[idx + 1..].trim_start()));
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_def_name_and_params(sig: &str) -> Option<(String, Vec<String>)> {
    let rest = sig
        .trim_start()
        .strip_prefix("async def ")
        .or_else(|| sig.trim_start().strip_prefix("def "))?;
    let (fn_name, after_ident) = parse_ident_and_optional_pep695(rest)?;
    let after_open = after_ident.strip_prefix('(')?;
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    let mut close_idx = None;
    for (idx, ch) in after_open.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close_idx = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let params_str = &after_open[..close_idx.unwrap_or(after_open.len())];
    let mut params = Vec::new();
    for raw_p in split_top_level_args(params_str) {
        let no_default = raw_p.split('=').next().unwrap_or("").trim();
        let no_annot = no_default.split(':').next().unwrap_or("").trim();
        let clean = no_annot.trim_start_matches('*').trim();
        if !clean.is_empty()
            && clean != "/"
            && clean != "self"
            && clean != "cls"
            && clean != "request"
            && clean.chars().all(is_py_ident_char)
        {
            params.push(clean.to_owned());
        }
    }
    Some((fn_name.to_owned(), params))
}

fn parse_conftest_module_fixtures(content: &str) -> ConftestFixtureSummary {
    if !content.contains("fixture")
        && !content.contains("scope")
        && !content.contains("module")
        && !content.contains("package")
    {
        return ConftestFixtureSummary::default();
    }

    let mut defs = Vec::new();
    let mut pending_fixture: Option<ParsedFixtureDecoratorArgs> = None;
    let mut active_fixture_def: Option<(usize, usize)> = None;
    let mut unmatched_scopes = ParsedFileFixtureScopes::default();
    let mut non_decorator_scopes = ParsedFileFixtureScopes::default();
    let mut bindings = FixtureDecoratorBindings::default();
    let mut tc_tracker = TypeCheckingTracker::default();

    for (indent, stmt) in split_python_logical_lines(content) {
        let code = stmt.trim();
        if code.is_empty() || tc_tracker.should_skip(indent, code) {
            continue;
        }
        if active_fixture_def.is_some_and(|(def_indent, _)| indent <= def_indent) {
            active_fixture_def = None;
        }

        if code.starts_with('@') {
            if let Some(meta) = parse_decorator_fixture_meta(code, &bindings) {
                if let Some(prev) = pending_fixture.take() {
                    record_parsed_decorator_scope(&prev, &mut unmatched_scopes);
                }
                pending_fixture = Some(meta);
            }
            continue;
        }

        if code.starts_with("def ") || code.starts_with("async def ") {
            if let Some(meta) = pending_fixture.take() {
                if let Some((fn_name, params)) = parse_def_name_and_params(code) {
                    let is_async = code.starts_with("async def ");
                    let is_dynamic_scope = meta.scope_is_dynamic || meta.loop_scope_is_dynamic;
                    let is_module_scope = matches!(meta.scope.as_deref(), Some("module"))
                        || is_dynamic_scope
                        || matches!(meta.loop_scope.as_deref(), Some("module"));
                    let is_package_scope = matches!(meta.scope.as_deref(), Some("package"))
                        || matches!(meta.loop_scope.as_deref(), Some("package"));
                    let is_class_scope = matches!(meta.scope.as_deref(), Some("class"))
                        || matches!(meta.loop_scope.as_deref(), Some("class"));
                    if meta.name_is_dynamic
                        && (is_module_scope || is_package_scope || is_class_scope || is_async)
                    {
                        record_parsed_decorator_scope(&meta, &mut unmatched_scopes);
                        if is_async {
                            unmatched_scopes.has_module_or_dynamic = true;
                        }
                    }
                    let has_explicit_name = meta.name_override.is_some();
                    let exposed_name = meta.name_override.unwrap_or_else(|| fn_name.clone());
                    let idx = defs.len();
                    defs.push(ConftestFixtureDef {
                        name: exposed_name,
                        binding_name: fn_name,
                        has_explicit_name,
                        is_module_scope,
                        is_package_scope,
                        is_dynamic_scope,
                        has_dynamic_getfixturevalue: false,
                        is_class_scope,
                        is_async,
                        autouse: meta.autouse,
                        from_session_plugin: false,
                        params,
                    });
                    active_fixture_def = Some((indent, idx));
                } else {
                    record_parsed_decorator_scope(&meta, &mut unmatched_scopes);
                }
            }
            // Single-line `def proxy(request): return request.getfixturevalue("shared")` has an
            // inline suite after the closing `:` that must be scanned before continuing.
            if let Some(inline_suite) = extract_header_inline_suite(code) {
                for part in split_top_level_semicolons(inline_suite) {
                    if part.contains("getfixturevalue(") {
                        let (gv_names, gv_dynamic) = extract_getfixturevalue_targets(part);
                        if let Some((_, def_idx)) = active_fixture_def {
                            if let Some(def) = defs.get_mut(def_idx) {
                                for name in gv_names {
                                    if !def.params.contains(&name) {
                                        def.params.push(name);
                                    }
                                }
                                if gv_dynamic {
                                    def.is_module_scope = true;
                                    def.has_dynamic_getfixturevalue = true;
                                }
                            }
                        } else if gv_dynamic {
                            unmatched_scopes.has_module_or_dynamic = true;
                        }
                    }
                    if !update_fixture_bindings_from_stmt(part, &mut bindings) {
                        inspect_non_decorator_fixture_calls(
                            part,
                            &bindings,
                            &mut non_decorator_scopes,
                        );
                    }
                }
                // A single-line `def` has no indented child block following it.
                active_fixture_def = None;
            }
            continue;
        }

        // Non-decorator, non-def statement clears any stray pending decorator, updates fixture
        // decorator aliases/partials, and inspects `getfixturevalue` & non-decorator fixture calls.
        if let Some(prev) = pending_fixture.take() {
            record_parsed_decorator_scope(&prev, &mut unmatched_scopes);
        }
        if code.contains("getfixturevalue(") {
            let (gv_names, gv_dynamic) = extract_getfixturevalue_targets(code);
            if let Some((_, def_idx)) = active_fixture_def {
                if let Some(def) = defs.get_mut(def_idx) {
                    for name in gv_names {
                        if !def.params.contains(&name) {
                            def.params.push(name);
                        }
                    }
                    if gv_dynamic {
                        def.is_module_scope = true;
                        def.has_dynamic_getfixturevalue = true;
                    }
                }
            } else if gv_dynamic {
                unmatched_scopes.has_module_or_dynamic = true;
            }
        }
        for part in module_level_simple_stmts(code) {
            if !update_fixture_bindings_from_stmt(part, &mut bindings) {
                inspect_non_decorator_fixture_calls(part, &bindings, &mut non_decorator_scopes);
            }
        }
    }

    if let Some(prev) = pending_fixture.take() {
        record_parsed_decorator_scope(&prev, &mut unmatched_scopes);
    }

    let has_parsed_mod_or_pkg = defs.iter().any(|d| d.is_module_scope || d.is_package_scope);
    let has_parsed_pkg = defs.iter().any(|d| d.is_package_scope);
    let has_parsed_cls = defs.iter().any(|d| d.is_class_scope);
    let dynamic_module_scope = unmatched_scopes.has_module_or_dynamic
        || non_decorator_scopes.has_module_or_dynamic
        || (contains_module_or_package_fixture(content) && !has_parsed_mod_or_pkg);
    let dynamic_package_scope = unmatched_scopes.has_package
        || non_decorator_scopes.has_package
        || (contains_strict_module_hook(content) && !has_parsed_pkg);
    let has_dynamic_scope =
        unmatched_scopes.has_dynamic_scope || non_decorator_scopes.has_dynamic_scope;
    let dynamic_class_scope = unmatched_scopes.has_class
        || non_decorator_scopes.has_class
        || (contains_class_fixture(content) && !has_parsed_cls);

    ConftestFixtureSummary {
        defs,
        dynamic_module_scope,
        dynamic_package_scope,
        local_dynamic_package_scope: dynamic_package_scope,
        has_dynamic_scope,
        local_has_dynamic_scope: has_dynamic_scope,
        dynamic_class_scope,
        unresolved_imported_names: BTreeSet::new(),
        unresolved_package_names: BTreeSet::new(),
        has_unresolved_wildcard_or_plugin: false,
        has_unresolved_package_fixture: false,
        has_conftest_plugin_registration: false,
        has_dynamic_startup_hook: false,
        has_pytest_asyncio_plugin: false,
        has_anyio_plugin: false,
        known_non_fixture_symbols: BTreeSet::new(),
        known_non_fixture_values: BTreeSet::new(),
        mutating_helper_symbols: BTreeSet::new(),
        mutating_helper_symbols_computed: false,
        is_cycle_placeholder: false,
        hit_import_cycle: false,
    }
}

fn is_builtin_pytest_fixture(name: &str) -> bool {
    matches!(
        name,
        "request"
            | "tmp_path"
            | "tmp_path_factory"
            | "tmpdir"
            | "tmpdir_factory"
            | "monkeypatch"
            | "capsys"
            | "capfd"
            | "capsysbinary"
            | "capfdbinary"
            | "capsysdisabled"
            | "capteesys"
            | "caplog"
            | "pytestconfig"
            | "recwarn"
            | "doctest_namespace"
            | "cache"
            | "record_property"
            | "record_xml_attribute"
            | "record_testsuite_property"
            | "pytester"
            | "testdir"
            | "subtests"
            | "event_loop"
            | "anyio_backend"
    )
}

fn is_known_non_fixture_module_root(top_pkg: &str) -> bool {
    matches!(
        top_pkg,
        "__future__"
            | "pytest"
            | "_pytest"
            | "os"
            | "sys"
            | "re"
            | "json"
            | "math"
            | "time"
            | "pathlib"
            | "typing"
            | "typing_extensions"
            | "collections"
            | "itertools"
            | "functools"
            | "dataclasses"
            | "contextlib"
            | "unittest"
            | "tempfile"
            | "shutil"
            | "subprocess"
            | "logging"
            | "asyncio"
            | "datetime"
            | "decimal"
            | "enum"
            | "io"
            | "inspect"
            | "hashlib"
            | "uuid"
            | "warnings"
            | "weakref"
            | "copy"
            | "abc"
            | "ast"
            | "sqlite3"
            | "socket"
            | "http"
            | "urllib"
            | "email"
            | "csv"
            | "xml"
            | "toml"
            | "tomllib"
            | "configparser"
            | "argparse"
            | "importlib"
            | "types"
            | "traceback"
            | "threading"
            | "multiprocessing"
            | "concurrent"
            | "queue"
            | "random"
            | "secrets"
            | "string"
            | "textwrap"
            | "difflib"
            | "glob"
            | "fnmatch"
            | "stat"
            | "errno"
            | "signal"
            | "platform"
            | "struct"
            | "base64"
            | "binascii"
            | "zlib"
            | "gzip"
            | "zipfile"
            | "tarfile"
            | "pickle"
            | "shelve"
            | "pprint"
            | "fractions"
            | "statistics"
            | "operator"
            | "heapq"
            | "bisect"
            | "array"
            | "numbers"
            | "cmath"
            | "locale"
            | "gettext"
            | "codecs"
            | "unicodedata"
            | "doctest"
            | "pdb"
            | "cProfile"
            | "timeit"
            | "gc"
            | "atexit"
            | "builtins"
            | "hmac"
            | "shlex"
            | "ssl"
            | "zoneinfo"
            | "ipaddress"
            | "ctypes"
            | "html"
            | "calendar"
            | "lzma"
            | "bz2"
            | "select"
            | "selectors"
            | "runpy"
            | "site"
            | "sysconfig"
            | "dis"
            | "mmap"
            | "filecmp"
            | "mimetypes"
            | "webbrowser"
            | "wsgiref"
            | "zipimport"
            | "graphlib"
            | "getopt"
            | "getpass"
            | "linecache"
            | "marshal"
            | "py_compile"
            | "reprlib"
            | "smtplib"
            | "socketserver"
            | "trace"
            | "tokenize"
            | "token"
            | "keyword"
            | "faulthandler"
            | "colorsys"
            | "compileall"
            | "dbm"
            | "fcntl"
            | "fileinput"
            | "ftplib"
            | "grp"
            | "imaplib"
            | "mailbox"
            | "modulefinder"
            | "msvcrt"
            | "netrc"
            | "ntpath"
            | "opcode"
            | "optparse"
            | "poplib"
            | "posixpath"
            | "profile"
            | "pstats"
            | "pty"
            | "pwd"
            | "pyclbr"
            | "pydoc"
            | "quopri"
            | "readline"
            | "resource"
            | "rlcompleter"
            | "sched"
            | "spwd"
            | "stringprep"
            | "symtable"
            | "syslog"
            | "termios"
            | "tty"
            | "turtle"
            | "uu"
            | "venv"
            | "wave"
            | "winreg"
            | "winsound"
            | "xmlrpc"
            | "zipapp"
            | "flask"
            | "django"
            | "fastapi"
            | "starlette"
            | "sqlalchemy"
            | "pydantic"
            | "httpx"
            | "requests"
            | "numpy"
            | "pandas"
            | "mock"
            | "responses"
            | "freezegun"
            | "factory"
            | "faker"
            | "hypothesis"
            | "aiohttp"
            | "werkzeug"
            | "jinja2"
            | "yaml"
            | "click"
            | "typer"
            | "rich"
            | "attrs"
            | "pluggy"
            | "packaging"
            | "setuptools"
            | "pkg_resources"
            | "markupsafe"
            | "itsdangerous"
            | "blinker"
            | "cryptography"
            | "jwt"
            | "boto3"
            | "botocore"
            | "redis"
            | "psycopg"
            | "psycopg2"
            | "pymysql"
            | "pymongo"
            | "celery"
            | "aiofiles"
            | "uvicorn"
            | "gunicorn"
            | "coverage"
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct FixtureCacheKey {
    canon: PathBuf,
    parent_dir: Option<PathBuf>,
    site_plugin_mode: bool,
    track_local_helpers: bool,
    compute_mutating_helpers: bool,
}

#[derive(Clone, Debug, Default)]
struct FixtureScanOutcome {
    /// Maximum relative recursion depth strictly below this call (`0` for a leaf).
    max_rel_depth: usize,
    /// True if any transitive call hit `depth >= 8`.
    hit_depth_cutoff: bool,
    /// Active-stack ancestors reached via cycle back-edges that are still open above this call.
    open_cycle_ancestors: HashSet<PathBuf>,
    /// Populated when `hit_cycle || hit_depth_cutoff`: canonical nodes on cyclic or depth-truncated
    /// paths whose presence on a caller's `active_stack` could alter cycle vs cutoff ordering.
    blocked_nodes: HashSet<PathBuf>,
    hit_cycle: bool,
}

impl FixtureScanOutcome {
    fn merge_child(&mut self, child: FixtureScanOutcome) {
        self.max_rel_depth = self
            .max_rel_depth
            .max(child.max_rel_depth.saturating_add(1));
        self.hit_depth_cutoff |= child.hit_depth_cutoff;
        if child.hit_cycle {
            self.hit_cycle = true;
            self.open_cycle_ancestors.extend(child.open_cycle_ancestors);
        }
        if child.hit_cycle || child.hit_depth_cutoff {
            self.blocked_nodes.extend(child.blocked_nodes);
        }
    }

    fn reusable_for_local(
        &self,
        cached_depth: usize,
        depth: usize,
        active_stack: &HashSet<PathBuf>,
    ) -> bool {
        let depth_ok = if self.hit_depth_cutoff {
            cached_depth == depth
        } else {
            depth.saturating_add(self.max_rel_depth) < 8
        };
        if !depth_ok {
            return false;
        }
        if !self.hit_cycle && !self.hit_depth_cutoff {
            return true;
        }
        self.open_cycle_ancestors
            .iter()
            .all(|ancestor| active_stack.contains(ancestor))
            && self.blocked_nodes.iter().all(|node| {
                !active_stack.contains(node) || self.open_cycle_ancestors.contains(node)
            })
    }
}

#[derive(Clone, Debug)]
struct CachedFixtureEntry {
    summary: Arc<ConftestFixtureSummary>,
    max_subtree_depth: usize,
    blocked_nodes: Option<Arc<HashSet<PathBuf>>>,
    hit_cycle: bool,
}

type LocalFixtureMemo =
    HashMap<FixtureCacheKey, Vec<(usize, ConftestFixtureSummary, FixtureScanOutcome)>>;

/// Thread-safe per-invocation discovery cache shared across ancestor `conftest.py` loading and
/// parallel `classify_one` worker threads (#194 D1). Scoped strictly to a single discovery pass
/// so edits between runs are never stale.
struct SharedDiscoveryCache {
    base_search_roots: Vec<PathBuf>,
    probe_cache: RwLock<HashMap<(PathBuf, String), Option<PathBuf>>>,
    canon_cache: RwLock<HashMap<PathBuf, PathBuf>>,
    dir_exists_cache: RwLock<HashMap<PathBuf, bool>>,
    fixture_cache: RwLock<HashMap<FixtureCacheKey, CachedFixtureEntry>>,
    fixture_depth_cache: RwLock<HashMap<(FixtureCacheKey, usize), CachedFixtureEntry>>,
    class_module_cache: RwLock<HashMap<PathBuf, Arc<ParsedModuleClasses>>>,
}

fn build_base_module_search_roots(root_canon: &Path, pythonpath: &[String]) -> Vec<PathBuf> {
    let mut roots = Vec::with_capacity(pythonpath.len() + 3);
    let mut push_unique = |p: PathBuf| {
        if !roots.iter().any(|existing| existing == &p) {
            roots.push(p);
        }
    };
    push_unique(root_canon.to_path_buf());
    for entry in pythonpath {
        let p = Path::new(entry);
        push_unique(if p.is_absolute() {
            p.to_path_buf()
        } else {
            root_canon.join(p)
        });
    }
    push_unique(root_canon.join("src"));
    push_unique(root_canon.join("tests"));
    roots
}

impl SharedDiscoveryCache {
    fn new(root_canon: &Path, pythonpath: &[String]) -> Self {
        Self {
            base_search_roots: build_base_module_search_roots(root_canon, pythonpath),
            probe_cache: RwLock::new(HashMap::new()),
            canon_cache: RwLock::new(HashMap::new()),
            dir_exists_cache: RwLock::new(HashMap::new()),
            fixture_cache: RwLock::new(HashMap::new()),
            fixture_depth_cache: RwLock::new(HashMap::new()),
            class_module_cache: RwLock::new(HashMap::new()),
        }
    }

    fn canonicalize(&self, path: &Path) -> PathBuf {
        if let Ok(guard) = self.canon_cache.read()
            && let Some(hit) = guard.get(path)
        {
            return hit.clone();
        }
        let canon =
            clean_canonical_path(fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
        if let Ok(mut guard) = self.canon_cache.write() {
            guard.insert(path.to_path_buf(), canon.clone());
        }
        canon
    }

    fn probe(&self, base: &Path, mod_path: &str) -> Option<PathBuf> {
        let key = (base.to_path_buf(), mod_path.to_owned());
        if let Ok(guard) = self.probe_cache.read()
            && let Some(hit) = guard.get(&key)
        {
            return hit.clone();
        }
        let found = probe_module_under_base(base, mod_path, None, Some(self));
        if let Ok(mut guard) = self.probe_cache.write() {
            guard.insert(key, found.clone());
        }
        found
    }

    fn dir_may_exist(&self, dir: &Path) -> bool {
        if let Ok(guard) = self.dir_exists_cache.read()
            && let Some(&hit) = guard.get(dir)
        {
            return hit;
        }
        let hit = raw_dir_may_exist(dir);
        if let Ok(mut guard) = self.dir_exists_cache.write() {
            guard.insert(dir.to_path_buf(), hit);
        }
        hit
    }

    fn lookup_fixture(
        &self,
        key: &FixtureCacheKey,
        depth: usize,
        active_stack: &HashSet<PathBuf>,
    ) -> Option<(ConftestFixtureSummary, FixtureScanOutcome)> {
        if let Ok(guard) = self.fixture_cache.read()
            && let Some(entry) = guard.get(key)
            && depth.saturating_add(entry.max_subtree_depth) < 8
            && entry
                .blocked_nodes
                .as_ref()
                .is_none_or(|bn| active_stack.is_disjoint(bn))
        {
            let outcome = FixtureScanOutcome {
                max_rel_depth: entry.max_subtree_depth,
                hit_depth_cutoff: false,
                open_cycle_ancestors: HashSet::new(),
                blocked_nodes: entry
                    .blocked_nodes
                    .as_ref()
                    .map(|c| (**c).clone())
                    .unwrap_or_default(),
                hit_cycle: entry.hit_cycle,
            };
            return Some(((*entry.summary).clone(), outcome));
        }
        if let Ok(guard) = self.fixture_depth_cache.read()
            && let Some(entry) = guard.get(&(key.clone(), depth))
            && entry
                .blocked_nodes
                .as_ref()
                .is_none_or(|bn| active_stack.is_disjoint(bn))
        {
            let outcome = FixtureScanOutcome {
                max_rel_depth: entry.max_subtree_depth,
                hit_depth_cutoff: true,
                open_cycle_ancestors: HashSet::new(),
                blocked_nodes: entry
                    .blocked_nodes
                    .as_ref()
                    .map(|c| (**c).clone())
                    .unwrap_or_default(),
                hit_cycle: entry.hit_cycle,
            };
            return Some(((*entry.summary).clone(), outcome));
        }
        None
    }

    fn store_fixture(
        &self,
        key: FixtureCacheKey,
        depth: usize,
        summary: &ConftestFixtureSummary,
        outcome: &FixtureScanOutcome,
    ) {
        if !outcome.open_cycle_ancestors.is_empty() {
            return;
        }
        let entry = CachedFixtureEntry {
            summary: Arc::new(summary.clone()),
            max_subtree_depth: outcome.max_rel_depth,
            blocked_nodes: (outcome.hit_cycle || outcome.hit_depth_cutoff)
                .then(|| Arc::new(outcome.blocked_nodes.clone())),
            hit_cycle: outcome.hit_cycle,
        };
        if outcome.hit_depth_cutoff {
            if let Ok(mut guard) = self.fixture_depth_cache.write() {
                guard.insert((key, depth), entry);
            }
        } else if let Ok(mut guard) = self.fixture_cache.write() {
            guard.insert(key, entry);
        }
    }

    fn get_or_parse_classes(
        &self,
        target_file: &Path,
        canon_target: &Path,
    ) -> Arc<ParsedModuleClasses> {
        if let Ok(guard) = self.class_module_cache.read()
            && let Some(hit) = guard.get(canon_target)
        {
            return Arc::clone(hit);
        }
        let parsed = Arc::new(
            read_text_lossy(target_file)
                .map(|c| parse_module_classes(&c, &[]))
                .unwrap_or_default(),
        );
        if let Ok(mut guard) = self.class_module_cache.write() {
            guard.insert(canon_target.to_path_buf(), Arc::clone(&parsed));
        }
        parsed
    }
}

struct FixtureScanCtx<'a> {
    shared: Option<&'a SharedDiscoveryCache>,
    recorder: Option<&'a mut PluginProbeRecorder>,
    now_ns: i128,
}

fn canonicalize_with_cache(path: &Path, cache: Option<&SharedDiscoveryCache>) -> PathBuf {
    if let Some(c) = cache {
        c.canonicalize(path)
    } else {
        clean_canonical_path(fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()))
    }
}

fn probe_module_under_base(
    base: &Path,
    mod_path: &str,
    mut recorder: Option<&mut PluginProbeRecorder>,
    cache: Option<&SharedDiscoveryCache>,
) -> Option<PathBuf> {
    let mut cur = base.to_path_buf();
    if !mod_path.is_empty() {
        for seg in mod_path.split('.') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return None;
            }
            cur.push(seg);
        }
        let as_py = cur.with_extension("py");
        if as_py.is_file() {
            if let Some(rec) = recorder.as_deref_mut() {
                let canon = canonicalize_with_cache(&as_py, cache);
                rec.record_resolved(&as_py, &canon);
            }
            return Some(as_py);
        }
        if let Some(rec) = recorder.as_deref_mut() {
            rec.record_negative(&as_py);
        }
    }
    let as_init = cur.join("__init__.py");
    if as_init.is_file() {
        if let Some(rec) = recorder.as_deref_mut() {
            let canon = canonicalize_with_cache(&as_init, cache);
            rec.record_resolved(&as_init, &canon);
        }
        return Some(as_init);
    }
    if let Some(rec) = recorder {
        rec.record_negative(&as_init);
    }
    None
}

fn raw_dir_may_exist(dir: &Path) -> bool {
    match fs::metadata(dir) {
        Ok(meta) => meta.is_dir(),
        Err(err) => !matches!(
            err.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        ),
    }
}

fn check_dir_may_exist(
    dir: &Path,
    cache: Option<&SharedDiscoveryCache>,
    recorder: Option<&mut PluginProbeRecorder>,
) -> bool {
    if let Some(rec) = recorder {
        if raw_dir_may_exist(dir) {
            true
        } else {
            rec.record_negative_dir(dir);
            false
        }
    } else if let Some(c) = cache {
        c.dir_may_exist(dir)
    } else {
        raw_dir_may_exist(dir)
    }
}

fn join_module_rel_dir(base: &Path, mod_name: &str) -> Option<PathBuf> {
    let mut cur = base.to_path_buf();
    for seg in mod_name.split('.') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        cur.push(seg);
    }
    Some(cur)
}

/// Returns `false` only when no candidate search root contains a `<mod_name>` directory
/// (regular package or PEP 420 namespace package), proving `<mod_name>.<sym>` file resolution
/// cannot succeed anywhere. When both `cache` and `recorder` are `None` (unshared baseline mode),
/// returns `true` so differential tests compare directly against unoptimized submodule probing.
#[allow(clippy::too_many_arguments)]
fn can_module_have_submodules(
    root_canon: &Path,
    current_file: &Path,
    dots: usize,
    mod_name: &str,
    target: &Path,
    pythonpath: &[String],
    cache: Option<&SharedDiscoveryCache>,
    mut recorder: Option<&mut PluginProbeRecorder>,
) -> bool {
    if (cache.is_none() && recorder.is_none())
        || mod_name.is_empty()
        || target.file_name().and_then(|n| n.to_str()) == Some("__init__.py")
    {
        return true;
    }
    if dots > 0 {
        let Some(mut base) = current_file.parent() else {
            return false;
        };
        for _ in 1..dots {
            let Some(parent) = base.parent() else {
                return false;
            };
            base = parent;
        }
        let Some(dir) = join_module_rel_dir(base, mod_name) else {
            return false;
        };
        return check_dir_may_exist(&dir, cache, recorder);
    }
    let parent = current_file.parent();
    if let Some(p) = parent {
        let Some(dir) = join_module_rel_dir(p, mod_name) else {
            return false;
        };
        if check_dir_may_exist(&dir, cache, recorder.as_deref_mut()) {
            return true;
        }
    }
    let owned_roots;
    let base_roots: &[PathBuf] = if let Some(c) = cache {
        &c.base_search_roots
    } else {
        owned_roots = build_base_module_search_roots(root_canon, pythonpath);
        &owned_roots
    };
    for base in base_roots {
        if parent == Some(base.as_path()) {
            continue;
        }
        let Some(dir) = join_module_rel_dir(base, mod_name) else {
            return false;
        };
        if check_dir_may_exist(&dir, cache, recorder.as_deref_mut()) {
            return true;
        }
    }
    false
}

fn resolve_module_file_with_cache(
    root_canon: &Path,
    current_file: &Path,
    dots: usize,
    module_name: &str,
    pythonpath: &[String],
    cache: Option<&SharedDiscoveryCache>,
    mut recorder: Option<&mut PluginProbeRecorder>,
) -> Option<PathBuf> {
    if dots > 0 {
        let mut base = current_file.parent()?;
        for _ in 1..dots {
            base = base.parent()?;
        }
        return if recorder.is_none()
            && let Some(c) = cache
        {
            c.probe(base, module_name)
        } else {
            probe_module_under_base(base, module_name, recorder, cache)
        };
    }

    if module_name.is_empty() {
        return None;
    }

    let parent = current_file.parent();
    if let Some(p) = parent {
        let found = if recorder.is_none()
            && let Some(c) = cache
        {
            c.probe(p, module_name)
        } else {
            probe_module_under_base(p, module_name, recorder.as_deref_mut(), cache)
        };
        if found.is_some() {
            return found;
        }
    }

    let owned_roots;
    let base_roots: &[PathBuf] = if let Some(c) = cache {
        &c.base_search_roots
    } else {
        owned_roots = build_base_module_search_roots(root_canon, pythonpath);
        &owned_roots
    };

    for base in base_roots {
        if parent == Some(base.as_path()) {
            continue;
        }
        let found = if recorder.is_none()
            && let Some(c) = cache
        {
            c.probe(base, module_name)
        } else {
            probe_module_under_base(base, module_name, recorder.as_deref_mut(), cache)
        };
        if found.is_some() {
            return found;
        }
    }
    None
}

#[allow(dead_code)]
fn resolve_module_file_in_repo(
    root_canon: &Path,
    current_file: &Path,
    dots: usize,
    module_name: &str,
    pythonpath: &[String],
) -> Option<PathBuf> {
    resolve_module_file_with_cache(
        root_canon,
        current_file,
        dots,
        module_name,
        pythonpath,
        None,
        None,
    )
}

enum ParsedFromImportItems {
    Wildcard,
    Named(Vec<(String, String)>),
}

fn parse_from_import_stmt(stmt: &str) -> Option<(usize, String, ParsedFromImportItems)> {
    let rest = stmt.strip_prefix("from ")?.trim_start();
    let import_pos = find_top_level_keyword(rest, "import")?;
    let mod_spec = rest[..import_pos].trim();
    let dots = mod_spec.chars().take_while(|&c| c == '.').count();
    let mod_name = mod_spec[dots..].trim().to_owned();
    let rhs = rest[import_pos + 6..].trim();
    let inner = rhs
        .strip_prefix('(')
        .and_then(|r| r.strip_suffix(')'))
        .unwrap_or(rhs)
        .trim();
    if inner == "*" {
        return Some((dots, mod_name, ParsedFromImportItems::Wildcard));
    }
    let mut named = Vec::new();
    for raw_item in split_top_level_args(inner) {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        let (orig, alias) = if let Some(as_pos) = find_top_level_keyword(item, "as") {
            (
                item[..as_pos].trim().to_owned(),
                item[as_pos + 2..].trim().to_owned(),
            )
        } else {
            (item.to_owned(), item.to_owned())
        };
        if !orig.is_empty()
            && !alias.is_empty()
            && orig.chars().all(is_py_ident_char)
            && alias.chars().all(is_py_ident_char)
        {
            named.push((orig, alias));
        }
    }
    if named.is_empty() {
        return None;
    }
    Some((dots, mod_name, ParsedFromImportItems::Named(named)))
}

fn parse_pytest_plugins_stmt(stmt: &str) -> Option<Vec<String>> {
    let (lhs, rhs) = find_top_level_assign(stmt)?;
    if lhs != "pytest_plugins" {
        return None;
    }
    if let Some(single) = strip_python_string_literal(rhs) {
        return Some(vec![single]);
    }
    parse_string_sequence_literal(rhs)
}

fn collect_transitive_fixture_deps_for_def(
    root: &ConftestFixtureDef,
    sub_defs: &[ConftestFixtureDef],
) -> Vec<ConftestFixtureDef> {
    let mut needed: BTreeSet<String> = root.params.iter().cloned().collect();
    loop {
        let mut changed = false;
        for d in sub_defs {
            if needed.contains(&d.name) {
                for p in &d.params {
                    if needed.insert(p.clone()) {
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    sub_defs
        .iter()
        .filter(|d| needed.contains(&d.name))
        .map(|d| {
            let mut dep = d.clone();
            // Transitive dependencies pulled only to propagate scope should not falsely activate
            // `autouse` unless they were themselves imported directly.
            dep.autouse = false;
            dep
        })
        .collect()
}

fn import_named_fixture_binding(
    orig: &str,
    alias: &str,
    sub: &ConftestFixtureSummary,
    out_defs: &mut Vec<ConftestFixtureDef>,
) -> bool {
    let matching: Vec<&ConftestFixtureDef> =
        sub.defs.iter().filter(|d| d.binding_name == orig).collect();
    if matching.is_empty() {
        return false;
    }
    for def in matching {
        let mut imported = def.clone();
        imported.binding_name = alias.to_owned();
        if !imported.has_explicit_name {
            imported.name = alias.to_owned();
        }
        let deps = collect_transitive_fixture_deps_for_def(def, &sub.defs);
        out_defs.push(imported);
        out_defs.extend(deps);
    }
    true
}

fn is_dynamic_stdlib_module(top_pkg: &str) -> bool {
    matches!(
        top_pkg,
        "importlib"
            | "builtins"
            | "runpy"
            | "ctypes"
            | "_imp"
            | "_operator"
            | "timeit"
            | "cProfile"
            | "profile"
            | "doctest"
            | "pdb"
            | "pickle"
            | "marshal"
    )
}

const SCOPED_MOD_INSPECT: u8 = 1 << 0;
const SCOPED_MOD_IMPORTLIB: u8 = 1 << 1;
const SCOPED_MOD_PYDOC: u8 = 1 << 2;
const SCOPED_MOD_PKGUTIL: u8 = 1 << 3;
const SCOPED_MOD_MOCK: u8 = 1 << 4;

fn scoped_reflective_mod_flag(top_pkg: &str) -> u8 {
    match top_pkg {
        "inspect" => SCOPED_MOD_INSPECT,
        "importlib" => SCOPED_MOD_IMPORTLIB,
        "pydoc" => SCOPED_MOD_PYDOC,
        "pkgutil" => SCOPED_MOD_PKGUTIL,
        "unittest" | "mock" => SCOPED_MOD_MOCK,
        _ => 0,
    }
}

fn scoped_reflective_attr_flag(ident: &str) -> u8 {
    match ident {
        "stack" | "trace" => SCOPED_MOD_INSPECT,
        "reload" => SCOPED_MOD_IMPORTLIB,
        "locate" | "resolve" => SCOPED_MOD_PYDOC,
        "resolve_name" => SCOPED_MOD_PKGUTIL,
        "patch" | "_patch" | "_patch_object" | "_patch_dict" | "_patch_multiple" => SCOPED_MOD_MOCK,
        _ => 0,
    }
}

fn is_reflective_pytest_symbol(mod_name: &str, orig: &str) -> bool {
    orig == "MonkeyPatch"
        || (mod_name == "_pytest" && orig == "monkeypatch")
        || (mod_name == "_pytest.monkeypatch"
            && matches!(orig, "resolve" | "derive_importpath" | "annotated_getattr"))
        || (mod_name == "_pytest.pathlib" && orig == "import_path")
}

fn is_unconditional_mutating_stdlib_import(top_pkg: &str, mod_name: &str) -> bool {
    matches!(top_pkg, "runpy" | "ctypes" | "_imp" | "_operator")
        || mod_name.starts_with("importlib._")
}

fn is_reflective_stdlib_module(top_pkg: &str) -> bool {
    matches!(
        top_pkg,
        "builtins"
            | "importlib"
            | "sys"
            | "inspect"
            | "gc"
            | "operator"
            | "pydoc"
            | "pkgutil"
            | "traceback"
            | "unittest"
            | "mock"
    )
}

fn is_reflective_stdlib_symbol(top_pkg: &str, orig: &str) -> bool {
    match top_pkg {
        "builtins" => matches!(
            orig,
            "exec"
                | "eval"
                | "__import__"
                | "globals"
                | "locals"
                | "vars"
                | "setattr"
                | "delattr"
                | "getattr"
        ),
        "importlib" => matches!(orig, "import_module" | "reload") || orig.starts_with('_'),
        "sys" => matches!(
            orig,
            "modules"
                | "_getframe"
                | "_current_frames"
                | "_current_exceptions"
                | "settrace"
                | "setprofile"
        ),
        "inspect" => matches!(
            orig,
            "getmodule"
                | "currentframe"
                | "stack"
                | "trace"
                | "getouterframes"
                | "getinnerframes"
                | "getmembers"
                | "getmembers_static"
                | "getattr_static"
                | "getclosurevars"
        ),
        "gc" => matches!(orig, "get_referrers" | "get_referents" | "get_objects"),
        "operator" => matches!(
            orig,
            "attrgetter" | "methodcaller" | "setitem" | "delitem" | "__setitem__" | "__delitem__"
        ),
        "pydoc" => matches!(orig, "locate" | "resolve" | "safeimport" | "importfile"),
        "pkgutil" => orig == "resolve_name",
        "traceback" => matches!(orig, "walk_stack" | "walk_tb"),
        "unittest" | "mock" => {
            orig == "patch"
                || orig.starts_with("_patch")
                || matches!(orig, "_importer" | "_dot_lookup")
        }
        _ => false,
    }
}

fn is_conftest_startup_hook_name(name: &str) -> bool {
    matches!(
        name,
        "pytest_configure"
            | "pytest_load_initial_conftests"
            | "pytest_addhooks"
            | "pytest_cmdline_main"
    )
}

fn is_benign_builtin_call(name: &str) -> bool {
    matches!(
        name,
        "int"
            | "float"
            | "str"
            | "bytes"
            | "bytearray"
            | "bool"
            | "list"
            | "tuple"
            | "dict"
            | "set"
            | "frozenset"
            | "range"
            | "len"
            | "min"
            | "max"
            | "sum"
            | "abs"
            | "round"
            | "sorted"
            | "reversed"
            | "enumerate"
            | "zip"
            | "slice"
            | "complex"
            | "object"
            | "chr"
            | "ord"
            | "hex"
            | "oct"
            | "bin"
            | "repr"
            | "ascii"
            | "hash"
            | "id"
            | "format"
            | "isinstance"
            | "issubclass"
            | "any"
            | "all"
            | "map"
            | "filter"
            | "pow"
            | "divmod"
    )
}

fn is_benign_pytest_attr(attr_path: &str) -> bool {
    attr_path == "mark"
        || attr_path.starts_with("mark.")
        || matches!(
            attr_path,
            "param"
                | "approx"
                | "raises"
                | "warns"
                | "skip"
                | "xfail"
                | "fixture"
                | "deprecated_call"
                | "StashKey"
        )
}

fn is_known_external_non_fixture_module(mod_name: &str) -> bool {
    // Additional external application/framework packages (not already in
    // `is_known_non_fixture_module_root`) that do not ship pytest fixtures in their own
    // namespace. Checked only after `resolve_module_file_in_repo` returns `None` and outside
    // `site_plugin_mode`, so any in-repo or `PYTHONPATH` module is still inspected directly.
    let Some(top_pkg) = mod_name.split('.').next() else {
        return false;
    };
    matches!(
        top_pkg,
        "dj_database_url" | "rest_framework" | "pydantic_core"
    )
}

fn is_sqlalchemy_testing_import(mod_name: &str, items: &ParsedFromImportItems) -> bool {
    if mod_name == "sqlalchemy.testing" || mod_name.starts_with("sqlalchemy.testing.") {
        return true;
    }
    mod_name == "sqlalchemy"
        && matches!(
            items,
            ParsedFromImportItems::Named(pairs) if pairs.iter().any(|(orig, _)| orig == "testing")
        )
}

fn is_main_guard_header(code: &str) -> bool {
    let Some(after_if) = code
        .strip_prefix("if")
        .filter(|rest| rest.starts_with([' ', '\t', '(']))
    else {
        return false;
    };
    let Some(colon_idx) = find_top_level_colon(after_if) else {
        return false;
    };
    let cond = strip_balanced_outer_parens(after_if[..colon_idx].trim());
    let Some((lhs, rhs)) = cond.split_once("==") else {
        return false;
    };
    let l = strip_balanced_outer_parens(lhs.trim());
    let r = strip_balanced_outer_parens(rhs.trim());
    let is_main_lit = |s: &str| matches!(s, "'__main__'" | "\"__main__\"");
    (l == "__name__" && is_main_lit(r)) || (is_main_lit(l) && r == "__name__")
}

fn is_benign_chained_value_method(method: &str) -> bool {
    matches!(
        method,
        "resolve"
            | "parent"
            | "expanduser"
            | "absolute"
            | "joinpath"
            | "with_name"
            | "with_suffix"
            | "with_stem"
            | "as_posix"
            | "as_uri"
            | "relative_to"
            | "exists"
            | "is_file"
            | "is_dir"
            | "read_text"
            | "read_bytes"
            | "strip"
            | "lstrip"
            | "rstrip"
            | "split"
            | "rsplit"
            | "splitlines"
            | "join"
            | "replace"
            | "lower"
            | "upper"
            | "title"
            | "encode"
            | "decode"
            | "format"
            | "startswith"
            | "endswith"
            | "copy"
            | "keys"
            | "values"
            | "items"
            | "get"
    )
}

fn strip_balanced_outer_brackets(mut expr: &str) -> &str {
    loop {
        let trimmed = expr.trim();
        let pair = if trimmed.starts_with('(') && trimmed.ends_with(')') {
            Some(('(', ')'))
        } else if trimmed.starts_with('[') && trimmed.ends_with(']') {
            Some(('[', ']'))
        } else {
            None
        };
        let Some((open_ch, close_ch)) = pair else {
            return trimmed;
        };
        let mut depth = 0usize;
        let mut quote: Option<char> = None;
        let mut escape = false;
        let mut closes_at_end = true;
        for (idx, ch) in trimmed.char_indices() {
            if let Some(q) = quote {
                if escape {
                    escape = false;
                } else if ch == '\\' {
                    escape = true;
                } else if ch == q {
                    quote = None;
                }
                continue;
            }
            match ch {
                '"' | '\'' => quote = Some(ch),
                c if c == open_ch => depth += 1,
                c if c == close_ch => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && idx + ch.len_utf8() < trimmed.len() {
                        closes_at_end = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if closes_at_end && depth == 0 {
            expr = &trimmed[1..trimmed.len() - 1];
        } else {
            return trimmed;
        }
    }
}

fn split_top_level_assign_chain(stmt: &str) -> Vec<&str> {
    let bytes = stmt.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    let mut parts = Vec::new();
    let mut start = 0usize;
    for (i, ch) in stmt.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            '=' if depth == 0 => {
                let prev = i.checked_sub(1).map(|p| bytes[p]);
                let next = bytes.get(i + 1).copied();
                let is_non_assign = matches!(
                    prev,
                    Some(
                        b'=' | b'!'
                            | b'<'
                            | b'>'
                            | b':'
                            | b'+'
                            | b'-'
                            | b'*'
                            | b'/'
                            | b'%'
                            | b'&'
                            | b'|'
                            | b'^'
                    )
                ) || next == Some(b'=');
                if !is_non_assign {
                    parts.push(stmt[start..i].trim());
                    start = i + 1;
                }
            }
            _ => {}
        }
    }
    if !parts.is_empty() {
        parts.push(stmt[start..].trim());
    }
    parts
}

/// Extract `(target_ident, rhs_expr)` pairs from simple, annotated, chained (`a = b = rhs`),
/// and tuple/list destructuring (`a, b = r1, r2` / `(a, b) = pair`) assignments.
fn extract_top_level_assignment_pairs(stmt: &str) -> Vec<(String, String)> {
    let chain = split_top_level_assign_chain(stmt);
    if chain.len() < 2 {
        return Vec::new();
    }
    let rhs = *chain.last().unwrap_or(&"");
    if rhs.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw_target in &chain[..chain.len() - 1] {
        let target_clean = strip_balanced_outer_brackets(raw_target);
        let raw_lhs_items = split_top_level_args(target_clean);
        if raw_lhs_items.len() <= 1 {
            let lhs_no_annot = target_clean.split(':').next().unwrap_or("").trim();
            let lhs_ident = lhs_no_annot.trim_start_matches('*').trim();
            if !lhs_ident.is_empty() && lhs_ident.chars().all(is_py_ident_char) {
                out.push((lhs_ident.to_owned(), rhs.to_owned()));
            }
            continue;
        }
        let mut lhs_names = Vec::new();
        for item in raw_lhs_items {
            let inner = strip_balanced_outer_brackets(item.trim());
            let clean = inner.trim_start_matches('*').trim();
            if !clean.is_empty() && clean.chars().all(is_py_ident_char) {
                lhs_names.push(clean.to_owned());
            }
        }
        if lhs_names.is_empty() {
            continue;
        }
        let rhs_unpacked = strip_balanced_outer_brackets(rhs);
        let rhs_items = split_top_level_args(rhs_unpacked);
        if rhs_items.len() == lhs_names.len() {
            for (name, val) in lhs_names.into_iter().zip(rhs_items) {
                out.push((name, val.trim().to_owned()));
            }
        } else {
            for name in lhs_names {
                out.push((name, rhs.to_owned()));
            }
        }
    }
    out
}

/// Advance `i` past the current Python string token (single, double, or triple-quoted with `\`
/// escapes) or `#`-to-`\n` comment. Returns `Some(next_i)` when consumed, or `None` when `bytes[i]`
/// is executable code outside strings and comments.
fn advance_py_string_or_comment(
    bytes: &[u8],
    i: usize,
    quote: &mut Option<(u8, bool)>,
    escape: &mut bool,
) -> Option<usize> {
    let b = bytes[i];
    if let Some((q, triple)) = *quote {
        if *escape {
            *escape = false;
            return Some(i + 1);
        }
        if b == b'\\' {
            *escape = true;
            return Some(i + 1);
        }
        if triple {
            if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                *quote = None;
                return Some(i + 3);
            }
        } else if b == q {
            *quote = None;
        }
        return Some(i + 1);
    }
    if b == b'#' {
        let mut j = i + 1;
        while j < bytes.len() && bytes[j] != b'\n' {
            j += 1;
        }
        return Some(if j < bytes.len() { j + 1 } else { j });
    }
    if b == b'"' || b == b'\'' {
        if i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b {
            *quote = Some((b, true));
            return Some(i + 3);
        }
        *quote = Some((b, false));
        return Some(i + 1);
    }
    None
}

/// Return `true` if `code` invokes `callee` (either bare `ident(` or dotted `a.b(`) outside string
/// literals and comments with identifier-boundary matching.
fn contains_py_call_outside_strings(code: &str, callee: &str) -> bool {
    if !code.contains('(') || !code.contains(callee) {
        return false;
    }
    let bytes = code.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = advance_py_string_or_comment(bytes, i, &mut quote, &mut escape) {
            i = next;
            continue;
        }
        if bytes[i] != b'(' {
            i += 1;
            continue;
        }
        let found = extract_preceding_callee(&code[..i]);
        if found == callee {
            return true;
        }
        if callee.contains('.') && found.ends_with(&format!(".{callee}")) {
            return true;
        }
        i += 1;
    }
    false
}

/// Return `true` if `code` contains `token` outside Python string literals.
fn contains_token_outside_strings(code: &str, token: &str) -> bool {
    if !code.contains(token) {
        return false;
    }
    let bytes = code.as_bytes();
    let tbytes = token.as_bytes();
    let mut quote: Option<char> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(tbytes) {
            return true;
        }
        i += 1;
    }
    false
}

fn skip_py_attr_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' | b'\\' => i += 1,
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            _ => break,
        }
    }
    i
}

/// Return `true` if `code` accesses `. <attr>` outside Python strings (including triple-quoted
/// strings) and `#` comments, allowing whitespace/continuations around `.` and enforcing a strict
/// trailing identifier boundary so e.g. `getmodule` does not match `getmodulename`.
fn contains_dotted_attr_outside_strings(code: &str, attr: &str) -> bool {
    if !code.contains('.') || !code.contains(attr) {
        return false;
    }
    let bytes = code.as_bytes();
    let abytes = attr.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = advance_py_string_or_comment(bytes, i, &mut quote, &mut escape) {
            i = next;
            continue;
        }
        if bytes[i] == b'.' {
            let j = skip_py_attr_ws_and_comments(bytes, i + 1);
            if bytes[j..].starts_with(abytes) {
                let end = j + abytes.len();
                let after_ok = end >= bytes.len()
                    || code[end..]
                        .chars()
                        .next()
                        .is_none_or(|c| !is_py_ident_char(c));
                if after_ok {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Return `true` if `code` references `<mod_name> . <attr>` outside Python strings and comments,
/// with strict identifier boundaries on both ends.
fn contains_qualified_attr_outside_strings(code: &str, mod_name: &str, attr: &str) -> bool {
    if !code.contains('.') || !code.contains(mod_name) || !code.contains(attr) {
        return false;
    }
    let bytes = code.as_bytes();
    let mbytes = mod_name.as_bytes();
    let abytes = attr.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = advance_py_string_or_comment(bytes, i, &mut quote, &mut escape) {
            i = next;
            continue;
        }
        if bytes[i..].starts_with(mbytes) {
            let before_ok = i == 0
                || code[..i]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !is_py_ident_char(c));
            let after_mod = i + mbytes.len();
            if before_ok {
                let dot_pos = skip_py_attr_ws_and_comments(bytes, after_mod);
                if bytes.get(dot_pos) == Some(&b'.') {
                    let attr_pos = skip_py_attr_ws_and_comments(bytes, dot_pos + 1);
                    if bytes[attr_pos..].starts_with(abytes) {
                        let end = attr_pos + abytes.len();
                        let after_ok = end >= bytes.len()
                            || code[end..]
                                .chars()
                                .next()
                                .is_none_or(|c| !is_py_ident_char(c));
                        if after_ok {
                            return true;
                        }
                    }
                }
            }
            i = after_mod;
            continue;
        }
        i += 1;
    }
    false
}

fn contains_scoped_reflective_attr_plain(
    code: &str,
    inspect_aliases: &HashSet<String>,
    importlib_aliases: &HashSet<String>,
    pydoc_aliases: &HashSet<String>,
    pkgutil_aliases: &HashSet<String>,
    mock_aliases: &HashSet<String>,
) -> bool {
    if !code.contains('.') {
        return false;
    }
    inspect_aliases.iter().any(|a| {
        contains_qualified_attr_outside_strings(code, a, "stack")
            || contains_qualified_attr_outside_strings(code, a, "trace")
    }) || importlib_aliases
        .iter()
        .any(|a| contains_qualified_attr_outside_strings(code, a, "reload"))
        || pydoc_aliases.iter().any(|a| {
            contains_qualified_attr_outside_strings(code, a, "locate")
                || contains_qualified_attr_outside_strings(code, a, "resolve")
        })
        || pkgutil_aliases
            .iter()
            .any(|a| contains_qualified_attr_outside_strings(code, a, "resolve_name"))
        || mock_aliases.iter().any(|a| {
            contains_qualified_attr_outside_strings(code, a, "patch")
                || contains_qualified_attr_outside_strings(code, a, "_patch")
        })
}

fn contains_scoped_reflective_attr(
    code: &str,
    inspect_aliases: &HashSet<String>,
    importlib_aliases: &HashSet<String>,
    pydoc_aliases: &HashSet<String>,
    pkgutil_aliases: &HashSet<String>,
    mock_aliases: &HashSet<String>,
) -> bool {
    if !code.contains('.')
        || (inspect_aliases.is_empty()
            && importlib_aliases.is_empty()
            && pydoc_aliases.is_empty()
            && pkgutil_aliases.is_empty()
            && mock_aliases.is_empty())
    {
        return false;
    }
    if let Some(segs) = split_executable_code_with_fstrings(code) {
        return segs.iter().any(|seg| {
            contains_scoped_reflective_attr_plain(
                seg,
                inspect_aliases,
                importlib_aliases,
                pydoc_aliases,
                pkgutil_aliases,
                mock_aliases,
            )
        });
    }
    contains_scoped_reflective_attr_plain(
        code,
        inspect_aliases,
        importlib_aliases,
        pydoc_aliases,
        pkgutil_aliases,
        mock_aliases,
    )
}

fn contains_unambiguous_reflective_attr(code: &str) -> bool {
    if !code.contains('.') {
        return false;
    }
    const UNAMBIGUOUS_ATTRS: &[&str] = &[
        // `inspect` module / frame / object inspection accessors
        "getmodule",
        "currentframe",
        "getouterframes",
        "getinnerframes",
        "getmembers",
        "getmembers_static",
        "getattr_static",
        "getclosurevars",
        // `sys` / tracer frame accessors
        "_getframe",
        "_current_frames",
        "_current_exceptions",
        "settrace",
        "setprofile",
        // `gc` live object graph accessors
        "get_referrers",
        "get_referents",
        "get_objects",
        // Frame, traceback, generator, coroutine, closure, function, and object reflection
        "f_globals",
        "f_locals",
        "f_builtins",
        "f_back",
        "tb_frame",
        "gi_frame",
        "cr_frame",
        "ag_frame",
        "__globals__",
        "__builtins__",
        "__closure__",
        "cell_contents",
        "__setattr__",
        "__delattr__",
        "__getattribute__",
        "__subclasses__",
        "__dict__",
        // `operator` / `_operator` reflective helpers
        "attrgetter",
        "methodcaller",
        "setitem",
        "delitem",
        // `importlib` / loader execution helpers
        "import_module",
        "exec_module",
        "load_module",
        // `pydoc` dynamic import helpers
        "locate",
        "safeimport",
        "importfile",
        // `pkgutil` dotted-name resolver (imports and returns module objects)
        "resolve_name",
        // `traceback` frame walkers
        "walk_stack",
        "walk_tb",
        // `pytest.MonkeyPatch`, `_pytest.monkeypatch` / `_pytest.pathlib`, and dotted attr mutators
        "MonkeyPatch",
        "setattr",
        "delattr",
        "annotated_getattr",
        "import_path",
        // `unittest.mock` / `mock` internal resolvers and patch constructors
        "_importer",
        "_dot_lookup",
        "_patch_object",
        "_patch_dict",
        "_patch_multiple",
    ];
    UNAMBIGUOUS_ATTRS
        .iter()
        .any(|attr| contains_dotted_attr_outside_strings(code, attr))
        || contains_qualified_attr_outside_strings(code, "inspect", "stack")
        || contains_qualified_attr_outside_strings(code, "inspect", "trace")
        || contains_qualified_attr_outside_strings(code, "importlib", "reload")
        || contains_qualified_attr_outside_strings(code, "pydoc", "resolve")
        || contains_qualified_attr_outside_strings(code, "_pytest", "monkeypatch")
        || contains_qualified_attr_outside_strings(code, "mock", "patch")
        || contains_qualified_attr_outside_strings(code, "mock", "_patch")
}

fn is_reflective_getattr_name(attr: &str) -> bool {
    if attr.starts_with("__") && attr.ends_with("__") {
        return !matches!(
            attr,
            "__name__"
                | "__qualname__"
                | "__doc__"
                | "__version__"
                | "__file__"
                | "__package__"
                | "__annotations__"
                | "__all__"
                | "__path__"
        );
    }
    matches!(
        attr,
        "getmodule"
            | "currentframe"
            | "stack"
            | "trace"
            | "getouterframes"
            | "getinnerframes"
            | "getmembers"
            | "getmembers_static"
            | "getattr_static"
            | "getclosurevars"
            | "_getframe"
            | "_current_frames"
            | "_current_exceptions"
            | "settrace"
            | "setprofile"
            | "modules"
            | "sys"
            | "builtins"
            | "conftest"
            | "get_referrers"
            | "get_referents"
            | "get_objects"
            | "f_globals"
            | "f_locals"
            | "f_builtins"
            | "f_back"
            | "tb_frame"
            | "gi_frame"
            | "cr_frame"
            | "ag_frame"
            | "cell_contents"
            | "attrgetter"
            | "methodcaller"
            | "setitem"
            | "delitem"
            | "import_module"
            | "reload"
            | "exec_module"
            | "load_module"
            | "locate"
            | "resolve"
            | "safeimport"
            | "importfile"
            | "resolve_name"
            | "walk_stack"
            | "walk_tb"
            | "globals"
            | "locals"
            | "vars"
            | "setattr"
            | "delattr"
            | "getattr"
            | "exec"
            | "eval"
            | "pluginmanager"
            | "_fixturemanager"
            | "parsefactories"
            | "get_hookimpls"
            | "_hookimpls"
            | "get_plugin"
            | "getplugin"
            | "get_plugins"
            | "list_name_plugin"
            | "register"
            | "import_plugin"
            | "consider_conftest"
            | "consider_module"
            | "consider_setuptools_entrypoints"
            | "load_setuptools_entrypoints"
            | "MonkeyPatch"
            | "monkeypatch"
            | "annotated_getattr"
            | "import_path"
            | "patch"
            | "mock"
            | "_importer"
            | "_dot_lookup"
            | "_patch"
            | "_patch_object"
            | "_patch_dict"
            | "_patch_multiple"
    )
}

/// Return `true` if `code` references `getattr` outside strings/comments in any form other than a
/// direct 2- or 3-argument positional call whose attribute name is a plain, unescaped string
/// literal outside `is_reflective_getattr_name`.
fn contains_unsafe_getattr_call(code: &str) -> bool {
    if !code.contains("getattr") {
        return false;
    }
    let stripped = strip_py_comments_outside_strings(code);
    let code = stripped.as_ref();
    if !code.contains("getattr") {
        return false;
    }
    let bytes = code.as_bytes();
    let needle = b"getattr";
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = advance_py_string_or_comment(bytes, i, &mut quote, &mut escape) {
            i = next;
            continue;
        }
        if bytes[i..].starts_with(needle) {
            let before_ok = i == 0
                || code[..i]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !is_py_ident_char(c));
            let after_idx = i + needle.len();
            let after_ok = after_idx >= bytes.len()
                || code[after_idx..]
                    .chars()
                    .next()
                    .is_none_or(|c| !is_py_ident_char(c));
            if before_ok && after_ok {
                let after_ws = code[after_idx..].trim_start();
                if !after_ws.starts_with('(') {
                    return true;
                }
                let open_idx = code.len() - after_ws.len();
                let Some(close_idx) = find_matching_paren_strict(code, open_idx) else {
                    return true;
                };
                let inner = &code[open_idx + 1..close_idx];
                if inner.contains("\"\"\"") || inner.contains("'''") {
                    return true;
                }
                let args = split_top_level_args(inner);
                if !(2..=3).contains(&args.len())
                    || args.iter().any(|a| {
                        a.trim_start().starts_with('*') || find_top_level_assign(a).is_some()
                    })
                {
                    return true;
                }
                let arg1 = strip_balanced_outer_parens(args[1].trim());
                let Some((lit, rest)) = consume_plain_string_concat_value(arg1) else {
                    return true;
                };
                if !rest.trim().is_empty() || is_reflective_getattr_name(&lit) {
                    return true;
                }
            }
            i = after_idx;
            continue;
        }
        i += 1;
    }
    false
}

/// Return `true` if `code` accesses `.modules` outside strings/comments in any form other than:
/// - membership / key iteration (`... in <ident_chain>.modules` with a clean delimiter end), or
/// - pure-presence `.modules.get(<plain_non_conftest_str>[, default])` whose return value cannot
///   be bound, chained, or passed to a callee.
fn contains_unsafe_dot_modules_access(code: &str) -> bool {
    if !code.contains('.') || !code.contains("modules") {
        return false;
    }
    let stripped = strip_py_comments_outside_strings(code);
    let code = stripped.as_ref();
    if !code.contains('.') || !code.contains("modules") {
        return false;
    }
    let bytes = code.as_bytes();
    let needle = b"modules";
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = advance_py_string_or_comment(bytes, i, &mut quote, &mut escape) {
            i = next;
            continue;
        }
        if bytes[i] == b'.' {
            let mod_start = skip_py_attr_ws_and_comments(bytes, i + 1);
            if bytes[mod_start..].starts_with(needle) {
                let after_idx = mod_start + needle.len();
                let after_ok = after_idx >= bytes.len()
                    || code[after_idx..]
                        .chars()
                        .next()
                        .is_none_or(|c| !is_py_ident_char(c));
                if after_ok {
                    // Walk backwards across `<ident>(.<ident>)*` receiver before `.modules`.
                    let mut recv_start = mod_start;
                    let mut saw_recv = false;
                    let mut valid_recv = true;
                    loop {
                        let before_ws = code[..recv_start].trim_end();
                        let Some(before_dot) = before_ws.strip_suffix('.') else {
                            break;
                        };
                        let before_ident = before_dot.trim_end();
                        let ident_start = before_ident
                            .char_indices()
                            .rev()
                            .take_while(|&(_, ch)| is_py_ident_char(ch))
                            .last()
                            .map(|(idx, _)| idx);
                        let Some(start) = ident_start else {
                            valid_recv = false;
                            break;
                        };
                        recv_start = start;
                        saw_recv = true;
                    }
                    if !valid_recv || !saw_recv {
                        return true;
                    }
                    let before_recv = code[..recv_start].trim_end();
                    let after = code[after_idx..].trim_start();
                    let is_safe_membership = ends_with_py_keyword(before_recv, "in").is_some()
                        && (after.is_empty()
                            || after.starts_with([':', ')', ']', '}', ',', ';'])
                            || starts_with_py_keyword(after, "and").is_some()
                            || starts_with_py_keyword(after, "or").is_some()
                            || starts_with_py_keyword(after, "if").is_some()
                            || starts_with_py_keyword(after, "else").is_some());
                    if is_safe_membership {
                        i = after_idx;
                        continue;
                    }
                    let is_safe_get = after.strip_prefix('.').is_some_and(|after_dot2| {
                        let Some(after_get) =
                            starts_with_py_keyword(after_dot2.trim_start(), "get")
                        else {
                            return false;
                        };
                        let after_get_ws = after_get.trim_start();
                        if !after_get_ws.starts_with('(') {
                            return false;
                        }
                        let open_idx = code.len() - after_get_ws.len();
                        let Some(close_idx) = find_matching_paren_strict(code, open_idx) else {
                            return false;
                        };
                        let inner = &code[open_idx + 1..close_idx];
                        if inner.contains("\"\"\"") || inner.contains("'''") {
                            return false;
                        }
                        let args = split_top_level_args(inner);
                        if !(1..=2).contains(&args.len())
                            || args.iter().any(|a| {
                                a.trim_start().starts_with('*')
                                    || find_top_level_assign(a).is_some()
                            })
                        {
                            return false;
                        }
                        let arg0 = strip_balanced_outer_parens(args[0].trim());
                        let Some((lit, rest)) = consume_plain_string_concat_value(arg0) else {
                            return false;
                        };
                        rest.trim().is_empty()
                            && !lit.is_empty()
                            && !lit.to_ascii_lowercase().contains("conftest")
                            && is_pure_presence_plugin_getter_call(code, mod_start, open_idx, false)
                    });
                    if !is_safe_get {
                        return true;
                    }
                    i = after_idx;
                    continue;
                }
            }
        }
        i += 1;
    }
    false
}

fn contains_pluginmanager_register_plain(code: &str) -> bool {
    contains_py_call_outside_strings(code, "pluginmanager.register")
        || contains_py_call_outside_strings(code, "pluginmanager.import_plugin")
        || contains_py_call_outside_strings(code, "pluginmanager.consider_conftest")
        || contains_py_call_outside_strings(code, "pluginmanager.consider_module")
        || contains_py_call_outside_strings(code, "pluginmanager.consider_setuptools_entrypoints")
        || contains_py_call_outside_strings(code, "pluginmanager.load_setuptools_entrypoints")
}

fn contains_pluginmanager_register(code: &str) -> bool {
    if !code.contains("pluginmanager") {
        return false;
    }
    if let Some(segs) = split_executable_code_with_fstrings(code) {
        return segs
            .iter()
            .any(|seg| contains_pluginmanager_register_plain(seg));
    }
    contains_pluginmanager_register_plain(code)
}

fn extract_def_inline_suite(code: &str) -> Option<&str> {
    let bytes = code.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    let mut saw_paren = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '#' {
            break;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                saw_paren = true;
                depth += 1;
            }
            '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ':' if saw_paren && depth == 0 => {
                let tail = code[i + 1..].trim();
                if tail.is_empty() || tail.starts_with('#') {
                    return None;
                }
                return Some(tail);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_simple_dotted_ident(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed.split('.').all(|part| {
            !part.is_empty()
                && !part.starts_with(|c: char| c.is_ascii_digit())
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// Extract the single parameter name from a plain, undecorated `def pytest_configure(...)`
/// header with no default values, `*args`/`**kwargs`, or arbitrary expressions. Returns `None`
/// (causing the caller to fail closed) for any other signature shape.
fn extract_simple_pytest_configure_param(code: &str) -> Option<String> {
    let after_def = code.strip_prefix("def ")?.trim_start();
    let after_name = after_def.strip_prefix("pytest_configure")?.trim_start();
    let after_open = after_name.strip_prefix('(')?;
    let close_idx = after_open.find(')')?;
    let params = after_open[..close_idx].trim();
    let after_close = after_open[close_idx + 1..].trim_start();
    // Reject any `(` inside params (such as calls in defaults/annotations).
    if params.contains('(') || params.contains('=') || params.contains('*') || params.contains(',')
    {
        return None;
    }
    let ret_rest = if let Some(after_arrow) = after_close.strip_prefix("->") {
        let colon_idx = after_arrow.find(':')?;
        if !is_simple_dotted_ident(&after_arrow[..colon_idx]) {
            return None;
        }
        &after_arrow[colon_idx..]
    } else {
        after_close
    };
    if !ret_rest.starts_with(':') {
        return None;
    }
    if params.is_empty() {
        return Some(String::new());
    }
    let (param_name, ann_opt) = match params.split_once(':') {
        Some((name, ann)) => (name.trim(), Some(ann.trim())),
        None => (params, None),
    };
    if param_name.is_empty()
        || param_name.starts_with(|c: char| c.is_ascii_digit())
        || !param_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    if let Some(ann) = ann_opt
        && !is_simple_dotted_ident(ann)
    {
        return None;
    }
    Some(param_name.to_owned())
}

/// Consume a single closed, non-formatted Python string literal (`"..."`, `'...'`, `"""..."""`,
/// `'''...'''`, with optional `r`/`R`/`u`/`U` prefix). Strictly rejects f-strings (`f`/`F`),
/// t-strings (`t`/`T`), unclosed strings, and any non-literal expression.
fn consume_plain_string_literal(input: &str) -> Option<(String, bool, &str)> {
    let s = input.trim_start();
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let quote_start = match bytes[0] {
        b'"' | b'\'' => 0usize,
        b'r' | b'R' | b'u' | b'U' if bytes.get(1).is_some_and(|&b| b == b'"' || b == b'\'') => {
            1usize
        }
        _ => return None,
    };
    let rest = &s[quote_start..];
    let rbytes = rest.as_bytes();
    let q = rbytes[0];
    let delim_len = if rbytes.len() >= 3 && rbytes[1] == q && rbytes[2] == q {
        3usize
    } else {
        1usize
    };
    let mut i = delim_len;
    let mut content = String::new();
    let mut escape = false;
    let mut saw_backslash = false;
    while i < rbytes.len() {
        let ch = rest[i..].chars().next()?;
        let b = rbytes[i];
        if escape {
            escape = false;
            content.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'\\' {
            escape = true;
            saw_backslash = true;
            content.push('\\');
            i += 1;
            continue;
        }
        if delim_len == 3 {
            if i + 2 < rbytes.len() && rbytes[i] == q && rbytes[i + 1] == q && rbytes[i + 2] == q {
                return Some((content, saw_backslash, &rest[i + 3..]));
            }
        } else {
            if b == q {
                return Some((content, saw_backslash, &rest[i + 1..]));
            }
            if b == b'\n' || b == b'\r' {
                return None;
            }
        }
        content.push(ch);
        i += ch.len_utf8();
    }
    None
}

/// Consume one or more whitespace-separated plain non-f/non-t Python string literals
/// (supporting implicit adjacent string literal concatenation such as `"a: " "b"`).
fn consume_plain_string_concat(input: &str) -> Option<&str> {
    let (_, _, mut rest) = consume_plain_string_literal(input)?;
    loop {
        let trimmed = rest.trim_start();
        if let Some((_, _, next_rest)) = consume_plain_string_literal(trimmed) {
            rest = next_rest;
        } else {
            return Some(rest);
        }
    }
}

fn strip_optional_kwarg_prefix<'a>(input: &'a str, kw: &str) -> &'a str {
    let trimmed = input.trim_start();
    if let Some(after_kw) = trimmed.strip_prefix(kw) {
        let after_ws = after_kw.trim_start();
        if let Some(after_eq) = after_ws.strip_prefix('=')
            && !after_eq.starts_with('=')
        {
            return after_eq.trim_start();
        }
    }
    trimmed
}

fn is_provably_benign_addinivalue_line_stmt(stmt: &str, cfg_param: &str) -> bool {
    if cfg_param.is_empty() {
        return false;
    }
    let Some(after_cfg) = stmt.strip_prefix(cfg_param) else {
        return false;
    };
    let Some(after_dot) = after_cfg.trim_start().strip_prefix('.') else {
        return false;
    };
    let Some(after_method) = after_dot.trim_start().strip_prefix("addinivalue_line") else {
        return false;
    };
    let Some(after_open) = after_method.trim_start().strip_prefix('(') else {
        return false;
    };
    let arg1 = strip_optional_kwarg_prefix(after_open, "name");
    let Some((ini_key, has_backslash, rest)) = consume_plain_string_literal(arg1) else {
        return false;
    };
    if has_backslash || !matches!(ini_key.as_str(), "markers" | "filterwarnings") {
        return false;
    }
    let Some(after_comma) = rest.trim_start().strip_prefix(',') else {
        return false;
    };
    let arg2 = strip_optional_kwarg_prefix(after_comma, "value");
    let Some(after_val) = consume_plain_string_concat(arg2) else {
        return false;
    };
    let mut tail = after_val.trim_start();
    if let Some(after_trailing_comma) = tail.strip_prefix(',') {
        tail = after_trailing_comma.trim_start();
    }
    let Some(after_close) = tail.strip_prefix(')') else {
        return false;
    };
    after_close.trim().is_empty()
}

fn is_provably_benign_pytest_configure_simple_stmt(stmt: &str, cfg_param: &str) -> bool {
    let trimmed = stmt.trim();
    if trimmed.is_empty() || matches!(trimmed, "pass" | "..." | "return" | "return None") {
        return true;
    }
    if let Some(rest) = consume_plain_string_concat(trimmed)
        && rest.trim().is_empty()
    {
        return true;
    }
    is_provably_benign_addinivalue_line_stmt(trimmed, cfg_param)
}

/// Fail-closed positive allowlist for statements inside `def pytest_configure(config):`.
/// Only no-op statements (`pass`, `...`, `return [None]`), plain non-formatted string literals
/// (docstrings), and literal `config.addinivalue_line("markers" | "filterwarnings", "...")`
/// calls are treated as provably benign; every other construct (including f-strings/t-strings,
/// control-flow headers, helper calls, assignments, or `config` attribute access) fails closed
/// and pins sharding.
fn pytest_configure_stmt_is_dynamic(code: &str, cfg_param: &str) -> bool {
    let parts = split_top_level_semicolons(code);
    if parts.is_empty() {
        return !code.trim().is_empty();
    }
    !parts
        .into_iter()
        .all(|part| is_provably_benign_pytest_configure_simple_stmt(part, cfg_param))
}

/// Find the byte index of the closing `)` matching `code.as_bytes()[open_idx] == b'('`,
/// handling single/triple-quoted string literals, backslash escapes, and `#` comments to `\n`.
fn find_matching_paren_strict(code: &str, open_idx: usize) -> Option<usize> {
    let bytes = code.as_bytes();
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut depth = 1usize;
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = open_idx + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return (b == b')').then_some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn starts_with_py_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    s.strip_prefix(kw)
        .filter(|rest| !rest.chars().next().is_some_and(is_py_ident_char))
}

fn ends_with_py_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    s.strip_suffix(kw).filter(|left| {
        !left
            .chars()
            .next_back()
            .is_some_and(|c| is_py_ident_char(c) || c == '.')
    })
}

fn skip_ws_and_comments_forward(mut s: &str, inside_delims: bool) -> &str {
    loop {
        if inside_delims {
            s = s.trim_start_matches([' ', '\t', '\r', '\n']);
            if let Some(after_hash) = s.strip_prefix('#') {
                match after_hash.find('\n') {
                    Some(nl) => s = &after_hash[nl + 1..],
                    None => return "",
                }
                continue;
            }
        } else {
            s = s.trim_start_matches([' ', '\t']);
        }
        if let Some(after_bs) = s.strip_prefix("\\\r\n") {
            s = after_bs;
            continue;
        }
        if let Some(after_bs) = s.strip_prefix("\\\n") {
            s = after_bs;
            continue;
        }
        return s;
    }
}

fn is_clean_bool_expr_end(s: &str, inside_delims: bool) -> bool {
    if inside_delims {
        s.starts_with([':', ';', ',', ')', ']', '}'])
            || starts_with_py_keyword(s, "and").is_some()
            || starts_with_py_keyword(s, "or").is_some()
            || starts_with_py_keyword(s, "if").is_some()
            || starts_with_py_keyword(s, "else").is_some()
    } else {
        s.is_empty()
            || s.starts_with([':', ';', '#', ',', ')', ']', '}', '\n', '\r'])
            || starts_with_py_keyword(s, "and").is_some()
            || starts_with_py_keyword(s, "or").is_some()
            || starts_with_py_keyword(s, "if").is_some()
            || starts_with_py_keyword(s, "else").is_some()
    }
}

fn is_clean_before_identity_cmp(before: &str) -> bool {
    if before.is_empty() {
        return true;
    }
    if before.ends_with(":=") {
        return false;
    }
    if before.ends_with(['(', '[', '{', ',', ':', ';', '\n', '\r']) {
        return true;
    }
    if before.ends_with('=')
        && !before[..before.len() - 1].ends_with([
            '=', '!', '<', '>', ':', '+', '-', '*', '/', '@', '%', '&', '|', '^', '~',
        ])
    {
        return true;
    }
    [
        "if", "elif", "while", "assert", "not", "and", "or", "return", "yield", "else",
    ]
    .iter()
    .any(|kw| ends_with_py_keyword(before, kw).is_some())
}

fn trailing_ident_is_call_callee(before_paren: &str) -> bool {
    let trimmed = before_paren.trim_end();
    let Some(last) = trimmed.chars().next_back() else {
        return false;
    };
    if matches!(last, ')' | ']') {
        return true;
    }
    if !is_py_ident_char(last) {
        return false;
    }
    let start = trimmed
        .char_indices()
        .rev()
        .take_while(|&(_, ch)| is_py_ident_char(ch))
        .last()
        .map_or(0, |(idx, _)| idx);
    !is_python_keyword_or_bool(&trimmed[start..])
}

/// Return `(stmt_start, open_delim_depth)` at byte offset `limit` inside `code`, tracking
/// single/triple-quoted strings, `#` comments, balanced `()`/`[]`/`{}`, and `\` continuations.
fn find_stmt_start_and_depth_before(code: &str, limit: usize) -> (usize, usize) {
    let bytes = &code.as_bytes()[..limit];
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut depth = 0usize;
    let mut stmt_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                if depth == 0 {
                    stmt_start = i + 1;
                }
                i += 1;
            }
            continue;
        }
        if b == b'\\' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'\n' | b';' if depth == 0 => stmt_start = i + 1,
            _ => {}
        }
        i += 1;
    }
    (stmt_start, depth)
}

/// Strip `#...` comments outside single/double/triple-quoted strings while preserving `\n` line
/// breaks so neither backward (`l_trim`/`before`) nor forward (`after`) token checks can be
/// spoofed by comment text in raw multi-line file inputs. Borrows `code` when no `#` is present.
fn strip_py_comments_outside_strings(code: &str) -> std::borrow::Cow<'_, str> {
    if !code.contains('#') {
        return std::borrow::Cow::Borrowed(code);
    }
    let bytes = code.as_bytes();
    let mut out = String::with_capacity(code.len());
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    let mut seg_start = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            out.push_str(&code[seg_start..i]);
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            seg_start = i;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        i += 1;
    }
    out.push_str(&code[seg_start..]);
    std::borrow::Cow::Owned(out)
}

fn plain_seg_potentially_shadows_bool(seg: &str) -> bool {
    if !seg.contains("bool") {
        return false;
    }
    let stripped = strip_py_comments_outside_strings(seg);
    let seg = stripped.as_ref();
    if !seg.contains("bool") {
        return false;
    }
    // Soft keyword `case` can bind `bool` in sequence/class/mapping patterns such as
    // `case [bool]:` or `case isinstance(1, bool):`.
    if starts_with_py_keyword(seg.trim_start(), "case").is_some() {
        return true;
    }
    let bytes = seg.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut delim_stack: Vec<(u8, usize)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        if matches!(b, b'(' | b'[' | b'{') {
            delim_stack.push((b, i));
            i += 1;
            continue;
        }
        if matches!(b, b')' | b']' | b'}') {
            delim_stack.pop();
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"bool") {
            let before_ok =
                i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            let after_idx = i + 4;
            let after_ok = after_idx >= bytes.len()
                || (!bytes[after_idx].is_ascii_alphanumeric() && bytes[after_idx] != b'_');
            if before_ok && after_ok {
                let in_delims = !delim_stack.is_empty();
                let before_tok = seg[..i].trim_end();
                let after_tok = skip_ws_and_comments_forward(&seg[after_idx..], in_delims);

                // Allowlist strictly non-binding `bool` uses; every other occurrence fails closed
                // (covering `def bool`, `class bool`, `builtins.bool =`, f-string walrus
                // `f"{(bool := ...)}"`, `for a, bool, c in`, comprehensions, `with ... as (a, bool)`,
                // `lambda x, bool, y:`, `case (bool, x):`, `case {1: bool}:`, `import os, bool`,
                // tuple unpacking, parameter names, etc.).
                let is_plain_call = after_tok.starts_with('(')
                    && !before_tok.ends_with('.')
                    && ["def", "class", "case"]
                        .iter()
                        .all(|kw| ends_with_py_keyword(before_tok, kw).is_none());

                let is_return_ann = before_tok.ends_with("->")
                    && !after_tok.starts_with(":=")
                    && !after_tok.starts_with('=');

                let is_type_ann = if before_tok.ends_with(':') && !before_tok.ends_with(":=") {
                    let colon_pos = before_tok.len() - 1;
                    let before_colon = before_tok[..colon_pos].trim_end();
                    let valid_ann_owner = if delim_stack.last().is_some_and(|&(d, _)| d == b'(') {
                        before_colon
                            .chars()
                            .next_back()
                            .is_some_and(is_py_ident_char)
                            && [
                                "if", "elif", "else", "try", "except", "finally", "for", "while",
                                "with", "def", "class", "match", "case", "lambda",
                            ]
                            .iter()
                            .all(|kw| ends_with_py_keyword(before_colon, kw).is_none())
                    } else if delim_stack.is_empty() {
                        let (st, _) = find_stmt_start_and_depth_before(seg, colon_pos);
                        let owner = seg[st..colon_pos].trim();
                        !owner.is_empty()
                            && owner.chars().all(is_py_ident_char)
                            && !is_python_keyword_or_bool(owner)
                    } else {
                        false
                    };
                    let valid_after_ann = after_tok.starts_with([',', ')', ']', '|', ';'])
                        || (!in_delims
                            && (after_tok.is_empty() || after_tok.starts_with(['#', '\n', '\r'])))
                        || (after_tok.starts_with('=') && !after_tok.starts_with("=="));
                    valid_ann_owner && valid_after_ann
                } else {
                    false
                };

                let is_generic_arg = delim_stack.last().is_some_and(|&(d, open_pos)| {
                    d == b'['
                        && before_tok.ends_with('[')
                        && ends_with_py_keyword(seg[..open_pos].trim_end(), "case").is_none()
                        && trailing_ident_is_call_callee(&seg[..open_pos])
                        && after_tok.starts_with(']')
                });

                let is_isinstance_arg = before_tok.ends_with(',')
                    && after_tok.starts_with(')')
                    && delim_stack.last().is_some_and(|&(d, open_pos)| {
                        d == b'('
                            && ["isinstance", "issubclass"].iter().any(|fn_name| {
                                ends_with_py_keyword(seg[..open_pos].trim_end(), fn_name).is_some()
                            })
                    });

                if !(is_plain_call
                    || is_return_ann
                    || is_type_ann
                    || is_generic_arg
                    || is_isinstance_arg)
                {
                    return true;
                }
            }
            i = after_idx;
            continue;
        }
        i += 1;
    }
    false
}

/// Conservative allowlist check for whether a Python module could bind or shadow builtin `bool`
/// anywhere, including inside f/t-string interpolations (only run lazily when a file mentions both
/// `bool` and `get_plugin`/`getplugin`).
fn content_potentially_shadows_bool(logical_lines: &[(usize, String)]) -> bool {
    for (_indent, raw_stmt) in logical_lines {
        let stmt = raw_stmt.trim();
        if stmt.is_empty() || stmt.starts_with('#') {
            continue;
        }
        let inline_body = extract_header_inline_suite(stmt).unwrap_or(stmt);
        let mut all_safe_from_builtins = true;
        let parts = split_top_level_semicolons(inline_body);
        for raw_part in &parts {
            let part = raw_part.trim();
            if let Some((dots, mod_name, items)) = parse_from_import_stmt(part) {
                match items {
                    ParsedFromImportItems::Wildcard => return true,
                    ParsedFromImportItems::Named(pairs) => {
                        if pairs.iter().any(|(orig, alias)| {
                            alias == "bool"
                                && !(dots == 0 && mod_name == "builtins" && orig == "bool")
                        }) {
                            return true;
                        }
                    }
                }
            } else {
                all_safe_from_builtins = false;
            }
        }
        if !stmt.contains("bool") {
            continue;
        }
        if all_safe_from_builtins && inline_body.len() == stmt.len() {
            continue;
        }
        if let Some(segs) = split_executable_code_with_fstrings(stmt) {
            if segs
                .iter()
                .any(|seg| plain_seg_potentially_shadows_bool(seg))
            {
                return true;
            }
        } else if plain_seg_potentially_shadows_bool(stmt) {
            return true;
        }
    }
    false
}

/// Return `true` only when `<recv>.pluginmanager.get_plugin(...)` (or `getplugin(...)`) is used
/// strictly as a pure boolean presence or `None`-identity check so the returned plugin object
/// cannot be mutated, subscripted, called, bound, returned, or passed to an unverified callee.
fn is_pure_presence_plugin_getter_call(
    code: &str,
    pm_ident_start: usize,
    open_idx: usize,
    allow_bool_wrapper: bool,
) -> bool {
    let Some(close_idx) = find_matching_paren_strict(code, open_idx) else {
        return false;
    };
    let mut expr_start = pm_ident_start;
    loop {
        let before_ws = code[..expr_start].trim_end();
        let Some(before_dot) = before_ws.strip_suffix('.') else {
            break;
        };
        let before_ident = before_dot.trim_end();
        let ident_start = before_ident
            .char_indices()
            .rev()
            .take_while(|&(_, ch)| is_py_ident_char(ch))
            .last()
            .map(|(idx, _)| idx);
        let Some(start) = ident_start else {
            return false;
        };
        expr_start = start;
    }

    // Strip tightly matching grouping parentheses `((...))`, stopping before any call `fn(...)`.
    let mut left = expr_start;
    let mut right = close_idx + 1;
    loop {
        let l_trim = code[..left].trim_end();
        let r_trim = skip_ws_and_comments_forward(&code[right..], true);
        if l_trim.ends_with('(') && r_trim.starts_with(')') {
            let before_paren = &l_trim[..l_trim.len() - 1];
            if trailing_ident_is_call_callee(before_paren) {
                break;
            }
            left = l_trim.len() - 1;
            right = code.len() - r_trim.len() + 1;
        } else {
            break;
        }
    }

    let (stmt_start, outer_depth) = find_stmt_start_and_depth_before(code, left);
    let in_delims = outer_depth > 0;
    let before = code[..left].trim_end();
    let after = skip_ws_and_comments_forward(&code[right..], in_delims);

    // Any chained postfix access/call/subscript immediately escapes or mutates the plugin object.
    if after.starts_with(['.', '[', '(']) {
        return false;
    }

    // Form A: `<call> is None` / `<call> is not None`.
    if let Some(after_is) = starts_with_py_keyword(after, "is") {
        let r = skip_ws_and_comments_forward(after_is, in_delims);
        let after_none = if let Some(after_not) = starts_with_py_keyword(r, "not") {
            starts_with_py_keyword(skip_ws_and_comments_forward(after_not, in_delims), "None")
        } else {
            starts_with_py_keyword(r, "None")
        };
        if let Some(tail) = after_none
            && is_clean_bool_expr_end(skip_ws_and_comments_forward(tail, in_delims), in_delims)
            && is_clean_before_identity_cmp(before)
        {
            return true;
        }
    }

    // Form B: `None is <call>` / `None is not <call>`.
    if is_clean_bool_expr_end(after, in_delims) {
        let before_is = if let Some(b_not) = ends_with_py_keyword(before, "not") {
            ends_with_py_keyword(b_not.trim_end(), "is")
        } else {
            ends_with_py_keyword(before, "is")
        };
        if let Some(b_none) = before_is.and_then(|s| ends_with_py_keyword(s.trim_end(), "None"))
            && is_clean_before_identity_cmp(b_none.trim_end())
        {
            return true;
        }
    }

    // Form C: unshadowed `bool(<call>)`.
    if allow_bool_wrapper
        && before.ends_with('(')
        && after.starts_with(')')
        && ends_with_py_keyword(before[..before.len() - 1].trim_end(), "bool").is_some()
    {
        return true;
    }

    // Form D: unary `not <call>` (cannot be shadowed; always yields `bool`).
    if is_clean_bool_expr_end(after, in_delims)
        && let Some(before_not) = ends_with_py_keyword(before, "not")
        && ends_with_py_keyword(before_not.trim_end(), "is").is_none()
    {
        return true;
    }

    // Form E: bare boolean condition of `if` / `elif` / `assert` with only pure grouping parens.
    let stmt_prefix = &code[stmt_start..left];
    let trimmed_prefix = stmt_prefix.trim_start();
    let (kw_len, is_assert) = if starts_with_py_keyword(trimmed_prefix, "if").is_some() {
        (2usize, false)
    } else if starts_with_py_keyword(trimmed_prefix, "elif").is_some() {
        (4usize, false)
    } else if starts_with_py_keyword(trimmed_prefix, "assert").is_some() {
        (6usize, true)
    } else {
        return false;
    };
    let cond_start = left - trimmed_prefix.len() + kw_len;
    let mut open_stack: Vec<(u8, usize, bool)> = Vec::new();
    let bytes = code.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = cond_start;
    while i < left {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < left && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < left && bytes[i] != b'\n' {
                i += 1;
            }
            if i < left {
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < left && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        match b {
            b'(' => {
                let is_call = trailing_ident_is_call_callee(&code[cond_start..i]);
                open_stack.push((b'(', i, is_call));
            }
            b'[' | b'{' => open_stack.push((b, i, true)),
            b')' | b']' | b'}' => {
                open_stack.pop();
            }
            b':' => {
                if i + 1 < left && bytes[i + 1] == b'=' {
                    if open_stack.is_empty() {
                        return false;
                    }
                    if let Some(top) = open_stack.last_mut() {
                        top.2 = true;
                    }
                    i += 2;
                    continue;
                }
                if open_stack.is_empty() {
                    return false;
                }
            }
            b';' | b',' => {
                if open_stack.is_empty() {
                    return false;
                }
                if let Some(top) = open_stack.last_mut() {
                    top.2 = true;
                }
            }
            b'=' => {
                let prev = i.checked_sub(1).and_then(|k| bytes.get(k)).copied();
                let next = bytes.get(i + 1).copied();
                let is_cmp =
                    next == Some(b'=') || matches!(prev, Some(b'=' | b'!' | b'<' | b'>' | b':'));
                if !is_cmp && open_stack.is_empty() {
                    return false;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if open_stack
        .iter()
        .any(|&(delim, _, tainted)| delim != b'(' || tainted)
    {
        return false;
    }
    let before_grouping = before.trim_end_matches(['(', ' ', '\t', '\r', '\n']);
    let valid_connector_before = ["if", "elif", "assert", "and", "or", "not"]
        .iter()
        .any(|kw| ends_with_py_keyword(before_grouping, kw).is_some());
    if !valid_connector_before {
        return false;
    }
    let is_valid_cond_after = |tail: &str, inside: bool| -> bool {
        if is_assert {
            tail.starts_with([',', ';'])
                || (!inside && (tail.is_empty() || tail.starts_with(['#', '\n', '\r'])))
                || starts_with_py_keyword(tail, "and").is_some()
                || starts_with_py_keyword(tail, "or").is_some()
        } else {
            tail.starts_with(':')
                || starts_with_py_keyword(tail, "and").is_some()
                || starts_with_py_keyword(tail, "or").is_some()
        }
    };
    let mut after_grouping = after;
    let mut closed = 0usize;
    while closed < open_stack.len() && after_grouping.starts_with(')') {
        closed += 1;
        let rem_inside = closed < open_stack.len();
        after_grouping = skip_ws_and_comments_forward(&after_grouping[1..], rem_inside);
    }
    if !is_valid_cond_after(after_grouping, closed < open_stack.len()) {
        return false;
    }
    // Also ensure none of the enclosing grouping `(...)` ends with postfix `.`/`[`/`(` or `==`
    // (e.g. `if (config.pluginmanager.get_plugin(__file__) or fallback).resource:`), skipping `#`
    // comments across parenthesized lines and `\` continuations.
    for (idx, &(_, paren_idx, _)) in open_stack.iter().enumerate() {
        let Some(p_close) = find_matching_paren_strict(code, paren_idx) else {
            return false;
        };
        let p_inside = idx > 0;
        let p_after = skip_ws_and_comments_forward(&code[p_close + 1..], p_inside);
        if !(p_after.starts_with(')') || is_valid_cond_after(p_after, p_inside)) {
            return false;
        }
    }
    true
}

fn is_safe_pluginmanager_readonly_call(
    code: &str,
    pm_ident_start: usize,
    after_dot: &str,
    allow_bool_wrapper: bool,
) -> bool {
    let is_scalar_readonly = [
        "has_plugin",
        "hasplugin",
        "is_blocked",
        "is_registered",
        "get_canonical_name",
        "get_name",
    ]
    .iter()
    .any(|m| {
        after_dot
            .strip_prefix(m)
            .is_some_and(|r| r.trim_start().starts_with('('))
    });
    if is_scalar_readonly {
        return true;
    }
    for getter in ["get_plugin", "getplugin"] {
        if let Some(rest) = after_dot
            .strip_prefix(getter)
            .map(str::trim_start)
            .filter(|r| r.starts_with('('))
        {
            let open_idx = code.len() - rest.len();
            return is_pure_presence_plugin_getter_call(
                code,
                pm_ident_start,
                open_idx,
                allow_bool_wrapper,
            );
        }
    }
    false
}

fn contains_non_readonly_pluginmanager_access(code: &str) -> bool {
    contains_non_readonly_pluginmanager_access_with_bool(code, false)
}

fn contains_non_readonly_pluginmanager_access_with_bool(
    code: &str,
    allow_bool_wrapper: bool,
) -> bool {
    if !code.contains("pluginmanager") {
        return false;
    }
    if let Some(segs) = split_executable_code_with_fstrings(code) {
        return segs
            .iter()
            .any(|seg| contains_non_readonly_pluginmanager_access_plain(seg, allow_bool_wrapper));
    }
    contains_non_readonly_pluginmanager_access_plain(code, allow_bool_wrapper)
}

fn contains_non_readonly_pluginmanager_access_plain(code: &str, allow_bool_wrapper: bool) -> bool {
    if !code.contains("pluginmanager") {
        return false;
    }
    let stripped = strip_py_comments_outside_strings(code);
    let code = stripped.as_ref();
    if !code.contains("pluginmanager") {
        return false;
    }
    let bytes = code.as_bytes();
    let needle = b"pluginmanager";
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        if bytes[i..].starts_with(needle) {
            let before_ok =
                i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            let after_idx = i + needle.len();
            let after_ok = after_idx >= bytes.len()
                || (!bytes[after_idx].is_ascii_alphanumeric() && bytes[after_idx] != b'_');
            if before_ok && after_ok {
                let trimmed = code[after_idx..].trim_start();
                let Some(after_dot) = trimmed.strip_prefix('.').map(str::trim_start) else {
                    return true;
                };
                if !is_safe_pluginmanager_readonly_call(code, i, after_dot, allow_bool_wrapper) {
                    return true;
                }
            }
            i = after_idx;
            continue;
        }
        i += 1;
    }
    false
}

fn consume_plain_string_concat_value(input: &str) -> Option<(String, &str)> {
    let (mut out, has_bs, mut rest) = consume_plain_string_literal(input)?;
    if has_bs {
        return None;
    }
    loop {
        let trimmed = rest.trim_start();
        if let Some((piece, piece_bs, next_rest)) = consume_plain_string_literal(trimmed) {
            if piece_bs {
                return None;
            }
            out.push_str(&piece);
            rest = next_rest;
        } else {
            return Some((out, rest));
        }
    }
}

/// Return `true` iff `pluginmanager.register(...)` at `open_idx` supplies a plain, unescaped,
/// non-empty string-literal `name` that does not end with `"conftest.py"` (case-insensitive).
/// In pytest (`FixtureManager.pytest_plugin_registered`), any plugin registered under a non-
/// `conftest.py` name is bound to `Session` (so `get_scope_package` returns `node.session`),
/// never to a `Package` collector node.
fn is_non_conftest_pluginmanager_register_call(code: &str, open_idx: usize) -> bool {
    let Some(inner) = extract_balanced_paren_inner(code, open_idx) else {
        return false;
    };
    let args = split_top_level_args(inner);
    if args.len() != 2 || args.iter().any(|a| a.trim_start().starts_with('*')) {
        return false;
    }
    let mut name_arg: Option<&str> = None;
    let mut saw_kw = false;
    for (idx, raw_arg) in args.iter().enumerate() {
        if let Some((kw, val)) = find_top_level_assign(raw_arg) {
            saw_kw = true;
            let kw_trim = kw.trim();
            if kw_trim == "name" {
                if name_arg.is_some() {
                    return false;
                }
                name_arg = Some(val.trim());
            } else if kw_trim != "plugin" {
                return false;
            }
        } else {
            if saw_kw {
                return false;
            }
            if idx == 1 {
                if name_arg.is_some() {
                    return false;
                }
                name_arg = Some(raw_arg.trim());
            }
        }
    }
    let Some(raw_name) = name_arg else {
        return false;
    };
    let unparen = strip_balanced_outer_parens(raw_name);
    let Some((lit, rest)) = consume_plain_string_concat_value(unparen) else {
        return false;
    };
    rest.trim().is_empty() && !lit.is_empty() && !lit.to_ascii_lowercase().ends_with("conftest.py")
}

/// Return `true` if `code` accesses `pluginmanager` in a way that could register a `conftest.py`
/// plugin (binding fixtures to a `Package` collector node), escape/mutate a returned plugin object,
/// or reference `_fixturemanager` / `parsefactories` / `get_hookimpls` / `_hookimpls` directly
/// outside strings and comments.
fn contains_conftest_pluginmanager_access(code: &str, allow_bool_wrapper: bool) -> bool {
    if !code.contains("pluginmanager")
        && !code.contains("_fixturemanager")
        && !code.contains("parsefactories")
        && !code.contains("get_hookimpls")
        && !code.contains("_hookimpls")
    {
        return false;
    }
    if let Some(segs) = split_executable_code_with_fstrings(code) {
        return segs
            .iter()
            .any(|seg| contains_conftest_pluginmanager_access_plain(seg, allow_bool_wrapper));
    }
    contains_conftest_pluginmanager_access_plain(code, allow_bool_wrapper)
}

fn contains_conftest_pluginmanager_access_plain(code: &str, allow_bool_wrapper: bool) -> bool {
    if !code.contains("pluginmanager")
        && !code.contains("_fixturemanager")
        && !code.contains("parsefactories")
        && !code.contains("get_hookimpls")
        && !code.contains("_hookimpls")
    {
        return false;
    }
    let stripped = strip_py_comments_outside_strings(code);
    let code = stripped.as_ref();
    if !code.contains("pluginmanager")
        && !code.contains("_fixturemanager")
        && !code.contains("parsefactories")
        && !code.contains("get_hookimpls")
        && !code.contains("_hookimpls")
    {
        return false;
    }
    let bytes = code.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        let before_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
        if before_ok {
            for direct in [
                b"_fixturemanager".as_slice(),
                b"parsefactories".as_slice(),
                b"get_hookimpls".as_slice(),
                b"_hookimpls".as_slice(),
            ] {
                if bytes[i..].starts_with(direct) {
                    let after_idx = i + direct.len();
                    let after_ok = after_idx >= bytes.len()
                        || (!bytes[after_idx].is_ascii_alphanumeric() && bytes[after_idx] != b'_');
                    if after_ok {
                        return true;
                    }
                }
            }
            let pm = b"pluginmanager";
            if bytes[i..].starts_with(pm) {
                let after_idx = i + pm.len();
                let after_ok = after_idx >= bytes.len()
                    || (!bytes[after_idx].is_ascii_alphanumeric() && bytes[after_idx] != b'_');
                if after_ok {
                    let trimmed = code[after_idx..].trim_start();
                    let Some(after_dot) = trimmed.strip_prefix('.').map(str::trim_start) else {
                        return true;
                    };
                    if !is_safe_pluginmanager_readonly_call(code, i, after_dot, allow_bool_wrapper)
                    {
                        let is_safe_register = after_dot
                            .strip_prefix("register")
                            .map(str::trim_start)
                            .filter(|r| r.starts_with('('))
                            .is_some_and(|r| {
                                let open_idx = code.len() - r.len();
                                is_non_conftest_pluginmanager_register_call(code, open_idx)
                            });
                        if !is_safe_register {
                            return true;
                        }
                    }
                }
                i = after_idx;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn contains_dynamic_namespace_mutation_plain(
    code: &str,
    dynamic_import_aliases: &HashSet<String>,
    importlib_aliases: &HashSet<String>,
    dynamic_exec_aliases: &HashSet<String>,
) -> bool {
    let stripped = strip_py_comments_outside_strings(code);
    let code = stripped.as_ref();
    if contains_py_call_outside_strings(code, "globals")
        || contains_py_call_outside_strings(code, "locals")
        || contains_py_call_outside_strings(code, "vars")
        || contains_py_call_outside_strings(code, "setattr")
        || contains_py_call_outside_strings(code, "delattr")
        || contains_py_call_outside_strings(code, "exec")
        || contains_py_call_outside_strings(code, "eval")
        || contains_py_call_outside_strings(code, "__import__")
        || contains_unambiguous_reflective_attr(code)
        || contains_unsafe_getattr_call(code)
        || contains_unsafe_dot_modules_access(code)
    {
        return true;
    }
    for alias in dynamic_import_aliases {
        if contains_py_call_outside_strings(code, alias) {
            return true;
        }
    }
    for alias in importlib_aliases {
        if contains_qualified_attr_outside_strings(code, alias, "import_module")
            || contains_qualified_attr_outside_strings(code, alias, "reload")
        {
            return true;
        }
    }
    for alias in dynamic_exec_aliases {
        if contains_py_call_outside_strings(code, alias) {
            return true;
        }
    }
    false
}

fn contains_dynamic_namespace_mutation(
    code: &str,
    dynamic_import_aliases: &HashSet<String>,
    importlib_aliases: &HashSet<String>,
    dynamic_exec_aliases: &HashSet<String>,
) -> bool {
    if let Some(segs) = split_executable_code_with_fstrings(code) {
        return segs.iter().any(|seg| {
            contains_dynamic_namespace_mutation_plain(
                seg,
                dynamic_import_aliases,
                importlib_aliases,
                dynamic_exec_aliases,
            )
        });
    }
    contains_dynamic_namespace_mutation_plain(
        code,
        dynamic_import_aliases,
        importlib_aliases,
        dynamic_exec_aliases,
    )
}

fn contains_dynamic_module_mutation(
    code: &str,
    dynamic_import_aliases: &HashSet<String>,
    importlib_aliases: &HashSet<String>,
    dynamic_exec_aliases: &HashSet<String>,
) -> bool {
    contains_pluginmanager_register(code)
        || contains_dynamic_namespace_mutation(
            code,
            dynamic_import_aliases,
            importlib_aliases,
            dynamic_exec_aliases,
        )
}

fn is_conftest_pre_collection_hook_name(name: &str) -> bool {
    matches!(
        name,
        "pytest_addoption"
            | "pytest_cmdline_parse"
            | "pytest_sessionstart"
            | "pytest_plugin_registered"
    )
}

/// Extract identifier targets declared by any `global <name>[, ...]` statement in `code`
/// (including semicolon-separated statements and single-line `if`/`def`/control-flow inline
/// suites), ignoring comments, string literals, and identifiers merely starting with `global`.
fn extract_global_stmt_names(code: &str) -> Vec<&str> {
    let body = if is_control_flow_header(code)
        || code.starts_with("def ")
        || code.starts_with("async def ")
        || code.starts_with("class ")
    {
        match extract_header_inline_suite(code) {
            Some(suite) => suite,
            None => return Vec::new(),
        }
    } else {
        code
    };
    let mut names = Vec::new();
    for raw in split_top_level_semicolons(body) {
        let trimmed = raw.trim();
        let Some(after_kw) = trimmed.strip_prefix("global") else {
            continue;
        };
        if !after_kw.starts_with([' ', '\t']) {
            continue;
        }
        let targets = after_kw.split('#').next().unwrap_or(after_kw).trim();
        for part in targets.split(',') {
            let ident = part.trim();
            if !ident.is_empty()
                && !ident.starts_with(|c: char| c.is_ascii_digit())
                && ident.chars().all(is_py_ident_char)
            {
                names.push(ident);
            }
        }
    }
    names
}

#[derive(Clone, Debug, Default)]
struct LocalSymbolBodyFacts {
    has_namespace_mutation: bool,
    has_global_stmt: bool,
    has_hook_or_plugins_global: bool,
    /// Bitmask of `SCOPED_MOD_*` modules imported locally inside this symbol body.
    local_reflective_mod_flags: u8,
    referenced_idents: HashSet<String>,
    /// Local imports inside the symbol body: `(dots, mod_name, optional_orig_name)`.
    local_imports: Vec<(usize, String, Option<String>)>,
    /// Executable body/header segments containing `(` for module-level purity checks.
    call_exprs: Vec<String>,
}

fn is_python_keyword_or_bool(ident: &str) -> bool {
    matches!(
        ident,
        "False"
            | "None"
            | "True"
            | "and"
            | "as"
            | "assert"
            | "async"
            | "await"
            | "break"
            | "class"
            | "continue"
            | "def"
            | "del"
            | "elif"
            | "else"
            | "except"
            | "finally"
            | "for"
            | "from"
            | "global"
            | "if"
            | "import"
            | "in"
            | "is"
            | "lambda"
            | "nonlocal"
            | "not"
            | "or"
            | "pass"
            | "raise"
            | "return"
            | "try"
            | "while"
            | "with"
            | "yield"
    )
}

fn has_interpolated_string_prefix(code: &str) -> bool {
    let bytes = code.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'"' && b != b'\'' {
            continue;
        }
        let mut p = i;
        while p > 0 && bytes[p - 1].is_ascii_alphabetic() {
            p -= 1;
        }
        let len = i - p;
        if (1..=2).contains(&len)
            && (p == 0 || (!bytes[p - 1].is_ascii_alphanumeric() && bytes[p - 1] != b'_'))
            && bytes[p..i]
                .iter()
                .any(|&ch| matches!(ch, b'f' | b'F' | b't' | b'T'))
        {
            return true;
        }
    }
    false
}

/// When `code` contains an f-string or t-string prefix (`f`/`F`/`t`/`T`), split executable code
/// into segments with index `0` holding the top-level code (every f/t-string replaced with `(0)`
/// so plain quote scanners retain parity on Python 3.12+ quote reuse without collapsing implicit
/// string concatenation such as `"tests/pkg/" f"conftest.py"` into a plain string literal)
/// followed by each executable `{...}` interpolation expression (including nested f/t-strings and
/// `:format_spec` interpolations, with `#` comments stripped). Returns `None` without allocating
/// when no interpolated string prefix is present.
fn split_executable_code_with_fstrings(code: &str) -> Option<Vec<String>> {
    if !has_interpolated_string_prefix(code) {
        return None;
    }
    struct InterpFrame {
        quote: u8,
        triple: bool,
        delim_depth: usize,
        /// One entry per active `{` inside this f/t-string: `true` when inside its `:format_spec`.
        brace_specs: Vec<bool>,
    }

    let bytes = code.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut interp_stack: Vec<InterpFrame> = Vec::new();
    let mut buf_stack: Vec<String> = vec![String::with_capacity(code.len())];
    let mut completed: Vec<String> = Vec::new();
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            let cur = buf_stack.last_mut().unwrap();
            if escape {
                escape = false;
                let ch = code[i..].chars().next().unwrap();
                cur.push_str(&code[i..i + ch.len_utf8()]);
                i += ch.len_utf8();
                continue;
            }
            if b == b'\\' {
                escape = true;
                cur.push('\\');
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    cur.push_str(&code[i..i + 3]);
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
                cur.push(b as char);
                i += 1;
                continue;
            }
            let ch = code[i..].chars().next().unwrap();
            cur.push_str(&code[i..i + ch.len_utf8()]);
            i += ch.len_utf8();
            continue;
        }
        if let Some(frame) = interp_stack.last_mut()
            && (frame.brace_specs.is_empty() || frame.brace_specs.last() == Some(&true))
        {
            let at_string_body = frame.brace_specs.is_empty();
            // In Python f/t-strings (PEP 498 / PEP 701), `\` escapes quotes and `\\` in literal
            // chunks, never `{` or `}` (so `f"\{globals()}"` still executes `globals()`).
            if b == b'\\' {
                if matches!(bytes.get(i + 1), Some(b'\\' | b'"' | b'\'')) {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if at_string_body {
                if frame.triple {
                    if i + 2 < bytes.len()
                        && bytes[i] == frame.quote
                        && bytes[i + 1] == frame.quote
                        && bytes[i + 2] == frame.quote
                    {
                        interp_stack.pop();
                        i += 3;
                        continue;
                    }
                } else if b == frame.quote {
                    interp_stack.pop();
                    i += 1;
                    continue;
                }
            }
            if b == b'{' {
                if at_string_body && bytes.get(i + 1) == Some(&b'{') {
                    i += 2;
                } else {
                    frame.brace_specs.push(false);
                    buf_stack.push(String::new());
                    i += 1;
                }
                continue;
            }
            if b == b'}' {
                if at_string_body && bytes.get(i + 1) == Some(&b'}') {
                    i += 2;
                } else {
                    frame.brace_specs.pop();
                    i += 1;
                }
                continue;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                buf_stack.last_mut().unwrap().push('\n');
                i += 1;
            }
            continue;
        }
        if let Some(frame) = interp_stack.last_mut() {
            match b {
                b'(' | b'[' => {
                    frame.delim_depth += 1;
                    buf_stack.last_mut().unwrap().push(b as char);
                    i += 1;
                    continue;
                }
                b')' | b']' => {
                    frame.delim_depth = frame.delim_depth.saturating_sub(1);
                    buf_stack.last_mut().unwrap().push(b as char);
                    i += 1;
                    continue;
                }
                b'{' => {
                    frame.brace_specs.push(false);
                    buf_stack.last_mut().unwrap().push('{');
                    i += 1;
                    continue;
                }
                b'}' => {
                    frame.brace_specs.pop();
                    if frame.brace_specs.is_empty() || frame.brace_specs.last() == Some(&true) {
                        if buf_stack.len() > 1 {
                            completed.push(buf_stack.pop().unwrap());
                        }
                    } else {
                        buf_stack.last_mut().unwrap().push('}');
                    }
                    i += 1;
                    continue;
                }
                // Per PEP 572, unparenthesized `:=` inside an f/t-string `{...}` is always a
                // format spec starting with `=` (walrus expressions require parens where
                // `delim_depth > 0`).
                b':' if frame.delim_depth == 0
                    && (frame.brace_specs.len() == 1
                        || frame
                            .brace_specs
                            .get(frame.brace_specs.len().saturating_sub(2))
                            == Some(&true)) =>
                {
                    if let Some(last) = frame.brace_specs.last_mut() {
                        *last = true;
                    }
                    if buf_stack.len() > 1 {
                        completed.push(buf_stack.pop().unwrap());
                    }
                    i += 1;
                    continue;
                }
                _ => {}
            }
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            let mut p = i;
            while p > 0 && bytes[p - 1].is_ascii_alphabetic() {
                p -= 1;
            }
            let prefix_boundary =
                p == 0 || (!bytes[p - 1].is_ascii_alphanumeric() && bytes[p - 1] != b'_');
            let is_interpolated = prefix_boundary
                && (i - p) <= 2
                && bytes[p..i]
                    .iter()
                    .any(|&ch| matches!(ch, b'f' | b'F' | b't' | b'T'));
            let cur = buf_stack.last_mut().unwrap();
            if is_interpolated {
                let prefix = &code[p..i];
                if cur.ends_with(prefix) {
                    cur.truncate(cur.len() - prefix.len());
                }
                cur.push_str("(0)");
                interp_stack.push(InterpFrame {
                    quote: b,
                    triple,
                    delim_depth: 0,
                    brace_specs: Vec::new(),
                });
            } else {
                quote = Some((b, triple));
                cur.push_str(&code[i..i + if triple { 3 } else { 1 }]);
            }
            i += if triple { 3 } else { 1 };
            continue;
        }
        let ch = code[i..].chars().next().unwrap();
        buf_stack
            .last_mut()
            .unwrap()
            .push_str(&code[i..i + ch.len_utf8()]);
        i += ch.len_utf8();
    }
    let mut out = Vec::with_capacity(buf_stack.len() + completed.len());
    out.extend(buf_stack);
    out.extend(completed);
    Some(out)
}

fn is_mutating_builtin_name(ident: &str) -> bool {
    matches!(
        ident,
        "globals"
            | "locals"
            | "vars"
            | "setattr"
            | "delattr"
            | "getattr"
            | "exec"
            | "eval"
            | "__import__"
    )
}

fn walrus_assigns_mutating_builtin(code: &str) -> bool {
    if !code.contains(":=") {
        return false;
    }
    let bytes = code.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        if b == b':' && bytes.get(i + 1) == Some(&b'=') {
            let mut j = i + 2;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n' | b'(') {
                j += 1;
            }
            if j < bytes.len() {
                let start = j;
                while j < bytes.len() {
                    let ch = code[j..].chars().next().unwrap();
                    if is_py_ident_char(ch) {
                        j += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if is_mutating_builtin_name(&code[start..j]) {
                    return true;
                }
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}

/// Collect Python identifiers from plain (non-f/t-string) `code` outside string literals and `#`
/// comments.
fn extract_idents_from_plain_code(code: &str, out: &mut HashSet<String>) {
    let bytes = code.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        let ch = code[i..].chars().next().unwrap();
        if (ch == '_' || ch.is_alphabetic()) && is_py_ident_char(ch) {
            let start = i;
            i += ch.len_utf8();
            while i < bytes.len() {
                let next_ch = code[i..].chars().next().unwrap();
                if is_py_ident_char(next_ch) {
                    i += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            let ident = &code[start..i];
            if !is_python_keyword_or_bool(ident) {
                out.insert(ident.to_owned());
            }
            continue;
        }
        i += ch.len_utf8();
    }
}

fn should_skip_helper_module_probe(dots: usize, mod_name: &str) -> bool {
    if dots > 0 || mod_name.is_empty() {
        return false;
    }
    let top_pkg = mod_name.split('.').next().unwrap_or("");
    if matches!(top_pkg, "__future__" | "pytest" | "_pytest") {
        return true;
    }
    if is_known_non_fixture_module_root(top_pkg) {
        return !(mod_name == "sqlalchemy.testing" || mod_name.starts_with("sqlalchemy.testing."));
    }
    false
}

fn record_local_symbol_expr_facts_from_segments(
    segments: &[&str],
    dynamic_import_aliases: &HashSet<String>,
    importlib_aliases: &HashSet<String>,
    dynamic_exec_aliases: &HashSet<String>,
    facts: &mut LocalSymbolBodyFacts,
) {
    const BARE_REFLECTIVE_CALLS: &[&str] = &[
        "import_module",
        "_getframe",
        "_current_frames",
        "_current_exceptions",
        "getmodule",
        "currentframe",
        "getouterframes",
        "getinnerframes",
        "getmembers",
        "getmembers_static",
        "getattr_static",
        "getclosurevars",
        "get_referrers",
        "get_referents",
        "get_objects",
        "attrgetter",
        "methodcaller",
        "walk_stack",
        "walk_tb",
        "safeimport",
        "importfile",
        "resolve_name",
        "MonkeyPatch",
        "annotated_getattr",
        "import_path",
        "_importer",
        "_dot_lookup",
    ];
    for &raw_seg in segments {
        let stripped = strip_py_comments_outside_strings(raw_seg);
        let seg = stripped.as_ref();
        extract_idents_from_plain_code(seg, &mut facts.referenced_idents);
        if facts.has_namespace_mutation {
            continue;
        }
        let is_import_seg = starts_with_py_keyword(seg.trim_start(), "import").is_some()
            || starts_with_py_keyword(seg.trim_start(), "from").is_some();
        if !is_import_seg && seg.contains('(') && strip_python_string_literal(seg.trim()).is_none()
        {
            facts.call_exprs.push(seg.to_owned());
        }
        if contains_dynamic_namespace_mutation_plain(
            seg,
            dynamic_import_aliases,
            importlib_aliases,
            dynamic_exec_aliases,
        ) || (!is_import_seg && contains_conftest_attr_access_plain(seg))
            || (seg.contains('(')
                && BARE_REFLECTIVE_CALLS
                    .iter()
                    .any(|callee| contains_py_call_outside_strings(seg, callee)))
            || walrus_assigns_mutating_builtin(seg)
        {
            facts.has_namespace_mutation = true;
        }
    }
}

fn record_local_symbol_expr_facts(
    code: &str,
    dynamic_import_aliases: &HashSet<String>,
    importlib_aliases: &HashSet<String>,
    dynamic_exec_aliases: &HashSet<String>,
    facts: &mut LocalSymbolBodyFacts,
) {
    if let Some(segs) = split_executable_code_with_fstrings(code) {
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        record_local_symbol_expr_facts_from_segments(
            &refs,
            dynamic_import_aliases,
            importlib_aliases,
            dynamic_exec_aliases,
            facts,
        );
    } else {
        record_local_symbol_expr_facts_from_segments(
            &[code],
            dynamic_import_aliases,
            importlib_aliases,
            dynamic_exec_aliases,
            facts,
        );
    }
}

fn record_local_symbol_stmt_facts(
    code: &str,
    dynamic_import_aliases: &HashSet<String>,
    importlib_aliases: &HashSet<String>,
    dynamic_exec_aliases: &HashSet<String>,
    facts: &mut LocalSymbolBodyFacts,
) {
    let owned_segs = split_executable_code_with_fstrings(code);
    let top_level = match owned_segs.as_ref() {
        Some(segs) => {
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            record_local_symbol_expr_facts_from_segments(
                &refs,
                dynamic_import_aliases,
                importlib_aliases,
                dynamic_exec_aliases,
                facts,
            );
            segs[0].as_str()
        }
        None => {
            record_local_symbol_expr_facts_from_segments(
                &[code],
                dynamic_import_aliases,
                importlib_aliases,
                dynamic_exec_aliases,
                facts,
            );
            code
        }
    };
    let global_names = extract_global_stmt_names(top_level);
    if !global_names.is_empty() {
        facts.has_global_stmt = true;
        if global_names.iter().any(|&name| {
            name == "pytest_plugins"
                || is_conftest_startup_hook_name(name)
                || is_conftest_pre_collection_hook_name(name)
        }) {
            facts.has_hook_or_plugins_global = true;
        }
    }
    let body = if is_control_flow_header(top_level)
        || top_level.starts_with("def ")
        || top_level.starts_with("async def ")
        || top_level.starts_with("class ")
    {
        match extract_header_inline_suite(top_level) {
            Some(suite) => suite,
            None => return,
        }
    } else {
        top_level
    };
    for raw in split_top_level_semicolons(body) {
        let part_owned = strip_py_comments_outside_strings(raw);
        let part = part_owned.trim();
        if part.starts_with("import ") {
            for (_alias, mod_name) in parse_import_stmt_aliases(part) {
                let top_pkg = mod_name.split('.').next().unwrap_or("");
                if top_pkg == "builtins"
                    || is_unconditional_mutating_stdlib_import(top_pkg, &mod_name)
                    || mod_name == "_pytest.monkeypatch"
                    || mod_name.starts_with("_pytest.monkeypatch.")
                    || is_conftest_module_name(&mod_name)
                {
                    facts.has_namespace_mutation = true;
                } else {
                    facts.local_reflective_mod_flags |= scoped_reflective_mod_flag(top_pkg);
                    if !should_skip_helper_module_probe(0, &mod_name) {
                        facts.local_imports.push((0, mod_name, None));
                    }
                }
            }
        } else if let Some((dots, mod_name, items)) = parse_from_import_stmt(part) {
            let top_pkg = mod_name.split('.').next().unwrap_or("");
            if dots == 0 && is_unconditional_mutating_stdlib_import(top_pkg, &mod_name) {
                facts.has_namespace_mutation = true;
                continue;
            }
            if dots == 0 && (top_pkg == "pytest" || top_pkg == "_pytest") {
                match items {
                    ParsedFromImportItems::Wildcard => facts.has_namespace_mutation = true,
                    ParsedFromImportItems::Named(ref pairs)
                        if pairs
                            .iter()
                            .any(|(orig, _)| is_reflective_pytest_symbol(&mod_name, orig)) =>
                    {
                        facts.has_namespace_mutation = true;
                    }
                    ParsedFromImportItems::Named(_) => {}
                }
                continue;
            }
            if dots == 0 && is_reflective_stdlib_module(top_pkg) {
                match items {
                    ParsedFromImportItems::Wildcard => facts.has_namespace_mutation = true,
                    ParsedFromImportItems::Named(ref pairs)
                        if pairs
                            .iter()
                            .any(|(orig, _)| is_reflective_stdlib_symbol(top_pkg, orig)) =>
                    {
                        facts.has_namespace_mutation = true;
                    }
                    ParsedFromImportItems::Named(ref pairs)
                        if mod_name == "unittest"
                            && pairs.iter().any(|(orig, _)| orig == "mock") =>
                    {
                        facts.local_reflective_mod_flags |= SCOPED_MOD_MOCK;
                    }
                    ParsedFromImportItems::Named(_) => {}
                }
                continue;
            }
            if should_skip_helper_module_probe(dots, &mod_name)
                && !is_sqlalchemy_testing_import(&mod_name, &items)
            {
                continue;
            }
            match items {
                ParsedFromImportItems::Wildcard => {
                    facts.local_imports.push((dots, mod_name, None));
                }
                ParsedFromImportItems::Named(pairs) => {
                    for (orig, _alias) in pairs {
                        if orig.eq_ignore_ascii_case("conftest") {
                            facts.has_namespace_mutation = true;
                        }
                        facts
                            .local_imports
                            .push((dots, mod_name.clone(), Some(orig)));
                    }
                }
            }
        } else if extract_top_level_assignment_pairs(part)
            .iter()
            .any(|(_, rhs)| is_mutating_builtin_name(strip_balanced_outer_parens(rhs)))
        {
            facts.has_namespace_mutation = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn local_import_has_dynamic_mutation(
    root_canon: &Path,
    file_path: &Path,
    pythonpath: &[String],
    active_stack: &mut HashSet<PathBuf>,
    memo: &mut LocalFixtureMemo,
    ctx: &mut FixtureScanCtx<'_>,
    outcome: &mut FixtureScanOutcome,
    depth: usize,
    site_plugin_mode: bool,
    dots: usize,
    mod_name: &str,
    orig_opt: Option<&str>,
    probe_cache: &mut HashMap<(usize, String), Option<PathBuf>>,
    saw_cycle: &mut bool,
) -> bool {
    let mut resolve_cached = |d: usize, m: &str, ctx: &mut FixtureScanCtx<'_>| -> Option<PathBuf> {
        let key = (d, m.to_owned());
        if let Some(hit) = probe_cache.get(&key) {
            return hit.clone();
        }
        let resolved = resolve_module_file_with_cache(
            root_canon,
            file_path,
            d,
            m,
            pythonpath,
            ctx.shared,
            ctx.recorder.as_deref_mut(),
        );
        probe_cache.insert(key, resolved.clone());
        resolved
    };
    if let Some(orig) = orig_opt {
        let child_mod = if mod_name.is_empty() {
            orig.to_owned()
        } else {
            format!("{mod_name}.{orig}")
        };
        if let Some(target) = resolve_cached(dots, &child_mod, ctx) {
            // Importing a `conftest.py` module object directly (e.g. `from . import conftest`)
            // allows plain attribute writes (`conftest.resource = fx`) that bypass `setattr`.
            if target
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("conftest.py"))
            {
                return true;
            }
            let (sub, child_out) = parse_module_fixtures_recursive_inner(
                root_canon,
                &target,
                pythonpath,
                active_stack,
                memo,
                ctx,
                depth + 1,
                site_plugin_mode,
                true,
            );
            outcome.merge_child(child_out);
            if sub.is_cycle_placeholder || sub.hit_import_cycle {
                *saw_cycle = true;
            }
            return sub.is_cycle_placeholder
                || sub.has_conftest_plugin_registration
                || !sub.mutating_helper_symbols.is_empty();
        }
    }
    if let Some(target) = resolve_cached(dots, mod_name, ctx) {
        if orig_opt.is_none()
            && target
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("conftest.py"))
        {
            return true;
        }
        let (sub, child_out) = parse_module_fixtures_recursive_inner(
            root_canon,
            &target,
            pythonpath,
            active_stack,
            memo,
            ctx,
            depth + 1,
            site_plugin_mode,
            true,
        );
        outcome.merge_child(child_out);
        if sub.is_cycle_placeholder || sub.hit_import_cycle {
            *saw_cycle = true;
        }
        if sub.is_cycle_placeholder || sub.has_conftest_plugin_registration {
            return true;
        }
        return match orig_opt {
            Some(orig) => sub.mutating_helper_symbols.contains(orig),
            None => !sub.mutating_helper_symbols.is_empty(),
        };
    }
    false
}

/// Extract `(obj_expr, attr_expr)` from a top-level `getattr(obj, attr[, default])` call.
fn extract_getattr_call_args(expr: &str) -> Option<(String, String)> {
    let clean = strip_balanced_outer_parens(expr);
    let rest = clean.strip_prefix("getattr")?;
    let rest_trim = rest.trim_start();
    if !rest_trim.starts_with('(') {
        return None;
    }
    let open_rel = rest.len() - rest_trim.len();
    let open_idx = "getattr".len() + open_rel;
    let inner = extract_balanced_paren_inner(clean, open_idx)?;
    // Ensure nothing trails after the closing `)` of `getattr(...)`.
    let close_end = open_idx + 1 + inner.len() + 1;
    if !clean[close_end..].trim().is_empty() {
        return None;
    }
    let args = split_top_level_args(inner);
    if args.len() < 2 {
        return None;
    }
    Some((args[0].trim().to_owned(), args[1].trim().to_owned()))
}

fn is_pure_dotted_ident_path(s: &str) -> bool {
    !s.is_empty()
        && s.split('.')
            .all(|seg| !seg.is_empty() && seg.chars().all(is_py_ident_char))
}

fn find_longest_module_import_prefix<'a>(
    expr: &'a str,
    module_imports: &HashMap<String, (usize, String)>,
) -> Option<((usize, String), &'a str)> {
    let mut best: Option<(usize, (usize, String), &'a str)> = None;
    for (alias, target) in module_imports {
        if let Some(rest) = expr.strip_prefix(alias.as_str())
            && let Some(attr) = rest.strip_prefix('.')
            && is_pure_dotted_ident_path(attr)
            && best.as_ref().is_none_or(|(len, _, _)| alias.len() > *len)
        {
            best = Some((alias.len(), target.clone(), attr));
        }
    }
    best.map(|(_, target, attr)| (target, attr))
}

fn find_matching_open_paren(code: &str, close_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    for (i, ch) in code[..=close_idx].char_indices().rev() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            ')' | ']' | '}' => depth += 1,
            '(' | '[' | '{' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Return `true` if `expr` contains any call site that cannot be proven to be a benign builtin,
/// non-dynamic stdlib call, benign `pytest` helper/fixture expression, or method call on a known
/// benign value.
fn is_conftest_module_name(mod_name: &str) -> bool {
    mod_name
        .rsplit('.')
        .next()
        .is_some_and(|seg| seg.eq_ignore_ascii_case("conftest"))
}

fn contains_conftest_attr_access_plain(code: &str) -> bool {
    if !code.contains('.') {
        return false;
    }
    let bytes = code.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = advance_py_string_or_comment(bytes, i, &mut quote, &mut escape) {
            i = next;
            continue;
        }
        if bytes[i] == b'.' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j + 8 <= bytes.len() && bytes[j..j + 8].eq_ignore_ascii_case(b"conftest") {
                let after = j + 8;
                let after_ok = after >= bytes.len()
                    || code[after..]
                        .chars()
                        .next()
                        .is_none_or(|c| !is_py_ident_char(c));
                if after_ok {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn contains_conftest_attr_access(code: &str) -> bool {
    if !code.contains('.') {
        return false;
    }
    if let Some(segs) = split_executable_code_with_fstrings(code) {
        return segs.iter().any(|s| contains_conftest_attr_access_plain(s));
    }
    contains_conftest_attr_access_plain(code)
}

fn stmt_imports_or_accesses_conftest(code: &str) -> bool {
    let body = if is_control_flow_header(code)
        || code.starts_with("def ")
        || code.starts_with("async def ")
        || code.starts_with("class ")
    {
        if let Some(colon_idx) = find_top_level_colon(code)
            && contains_conftest_attr_access(&code[..colon_idx])
        {
            return true;
        }
        match extract_header_inline_suite(code) {
            Some(suite) => suite,
            None => return false,
        }
    } else {
        code
    };
    for raw in split_top_level_semicolons(body) {
        let owned = strip_py_comments_outside_strings(raw);
        let part = owned.trim();
        if part.starts_with("import ") {
            if parse_import_stmt_aliases(part)
                .iter()
                .any(|(_, mod_name)| is_conftest_module_name(mod_name))
            {
                return true;
            }
        } else if let Some((_, _, items)) = parse_from_import_stmt(part) {
            if let ParsedFromImportItems::Named(pairs) = items
                && pairs
                    .iter()
                    .any(|(orig, _)| orig.eq_ignore_ascii_case("conftest"))
            {
                return true;
            }
        } else if contains_conftest_attr_access(part) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn is_safe_stdlib_getattr_call_at(
    expr: &str,
    callee_start: usize,
    open_idx: usize,
    stdlib_modules: &HashSet<String>,
    stdlib_symbols: &HashSet<String>,
    pytest_modules: &HashSet<String>,
    pytest_benign_symbols: &HashSet<String>,
    benign_values: &BTreeSet<String>,
    fixture_bindings: &FixtureDecoratorBindings,
) -> bool {
    let Some(close_idx) = find_matching_paren_strict(expr, open_idx) else {
        return false;
    };
    if contains_unsafe_getattr_call(&expr[callee_start..=close_idx]) {
        return false;
    }
    let args = split_top_level_args(&expr[open_idx + 1..close_idx]);
    if !(2..=3).contains(&args.len()) {
        return false;
    }
    let obj = strip_balanced_outer_parens(args[0].trim());
    if !is_simple_dotted_ident(obj) {
        return false;
    }
    let root = obj.split('.').next().unwrap_or("").trim();
    if !stdlib_modules.contains(root) {
        return false;
    }
    if let Some(default_expr) = args.get(2)
        && expr_has_non_benign_call_impl(
            default_expr,
            stdlib_modules,
            stdlib_symbols,
            pytest_modules,
            pytest_benign_symbols,
            benign_values,
            fixture_bindings,
            true,
            None,
        )
    {
        return false;
    }
    true
}

fn expr_has_non_benign_call(
    expr: &str,
    stdlib_modules: &HashSet<String>,
    stdlib_symbols: &HashSet<String>,
    pytest_modules: &HashSet<String>,
    pytest_benign_symbols: &HashSet<String>,
    benign_values: &BTreeSet<String>,
    fixture_bindings: &FixtureDecoratorBindings,
) -> bool {
    expr_has_non_benign_call_impl(
        expr,
        stdlib_modules,
        stdlib_symbols,
        pytest_modules,
        pytest_benign_symbols,
        benign_values,
        fixture_bindings,
        false,
        None,
    )
}

fn expr_has_non_benign_module_exec(
    expr: &str,
    stdlib_modules: &HashSet<String>,
    stdlib_symbols: &HashSet<String>,
    pytest_modules: &HashSet<String>,
    pytest_benign_symbols: &HashSet<String>,
    benign_values: &BTreeSet<String>,
    fixture_bindings: &FixtureDecoratorBindings,
) -> bool {
    if let Some(segs) = split_executable_code_with_fstrings(expr) {
        return segs.iter().any(|seg| {
            expr_has_non_benign_call_impl(
                seg,
                stdlib_modules,
                stdlib_symbols,
                pytest_modules,
                pytest_benign_symbols,
                benign_values,
                fixture_bindings,
                true,
                None,
            )
        });
    }
    expr_has_non_benign_call_impl(
        expr,
        stdlib_modules,
        stdlib_symbols,
        pytest_modules,
        pytest_benign_symbols,
        benign_values,
        fixture_bindings,
        true,
        None,
    )
}

/// Collect bare non-benign local callee identifiers invoked in `expr` (including f-string
/// interpolations). Returns `None` if `expr` performs any opaque/dynamic/dotted non-benign call.
fn collect_bare_non_benign_module_callees(
    expr: &str,
    stdlib_modules: &HashSet<String>,
    stdlib_symbols: &HashSet<String>,
    pytest_modules: &HashSet<String>,
    pytest_benign_symbols: &HashSet<String>,
    benign_values: &BTreeSet<String>,
    fixture_bindings: &FixtureDecoratorBindings,
) -> Option<Vec<String>> {
    let mut callees = Vec::new();
    let check_seg = |seg: &str, out: &mut Vec<String>| -> bool {
        let trimmed = seg.trim();
        let target = if let Some(rest) = starts_with_py_keyword(trimmed, "raise") {
            strip_benign_builtin_exception_ctor(rest.trim()).unwrap_or(trimmed)
        } else {
            trimmed
        };
        expr_has_non_benign_call_impl(
            target,
            stdlib_modules,
            stdlib_symbols,
            pytest_modules,
            pytest_benign_symbols,
            benign_values,
            fixture_bindings,
            true,
            Some(out),
        )
    };
    if let Some(segs) = split_executable_code_with_fstrings(expr) {
        for seg in &segs {
            if check_seg(seg, &mut callees) {
                return None;
            }
        }
    } else if check_seg(expr, &mut callees) {
        return None;
    }
    Some(callees)
}

#[allow(clippy::too_many_arguments)]
fn expr_has_non_benign_call_impl(
    expr: &str,
    stdlib_modules: &HashSet<String>,
    stdlib_symbols: &HashSet<String>,
    pytest_modules: &HashSet<String>,
    pytest_benign_symbols: &HashSet<String>,
    benign_values: &BTreeSet<String>,
    fixture_bindings: &FixtureDecoratorBindings,
    allow_safe_stdlib_getattr: bool,
    mut out_bare_callees: Option<&mut Vec<String>>,
) -> bool {
    if !expr.contains('(') {
        return false;
    }
    let stripped = strip_py_comments_outside_strings(expr);
    let expr = stripped.as_ref();
    if !expr.contains('(') {
        return false;
    }
    let mut quote: Option<char> = None;
    let mut escape = false;
    for (i, ch) in expr.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        if ch != '(' {
            continue;
        }
        let prefix = expr[..i].trim_end();
        let Some(prev_ch) = prefix.chars().last() else {
            continue;
        };
        if !is_py_ident_char(prev_ch) && prev_ch != ')' && prev_ch != ']' {
            // Grouping parens `(a + b)` or tuple literal `(1, 2)` — not a call.
            continue;
        }
        if prev_ch == ']' {
            // Indexed callable `funcs[0]()` is dynamic — fail closed.
            return true;
        }
        if prev_ch == ')' {
            // Double call `f()()`: only allow strict known `pytest.fixture(...)` decorator
            // expressions, which `parse_conftest_module_fixtures` already scope-checked accurately.
            if let Some(open_idx) = find_matching_open_paren(prefix, prefix.len() - 1) {
                let inner_callee = extract_preceding_callee(&prefix[..open_idx]);
                if resolve_strict_fixture_decorator_expr(inner_callee, fixture_bindings).is_some() {
                    continue;
                }
            }
            return true;
        }

        // Extract dotted callee directly preceding `(`.
        let callee = extract_preceding_callee(prefix);
        if callee.is_empty() {
            return true;
        }
        // Check if callee is a chained method call immediately after a string literal or `)`
        // (e.g. `",".join(...)` or `Path(__file__).resolve()`).
        let before_callee = prefix.strip_suffix(callee).unwrap_or("").trim_end();
        if let Some(dot_prefix) = before_callee.strip_suffix('.') {
            let receiver_end = dot_prefix.trim_end();
            if receiver_end.ends_with(['"', '\'', ')', ']'])
                && callee.split('.').all(is_benign_chained_value_method)
            {
                // Note: the receiver's own call site (if any) was already checked earlier in
                // this left-to-right scan, so a non-benign receiver call has already returned
                // `true`!
                continue;
            }
            return true;
        }

        if callee == "getattr" {
            if allow_safe_stdlib_getattr
                && is_safe_stdlib_getattr_call_at(
                    expr,
                    prefix.len() - callee.len(),
                    i,
                    stdlib_modules,
                    stdlib_symbols,
                    pytest_modules,
                    pytest_benign_symbols,
                    benign_values,
                    fixture_bindings,
                )
            {
                continue;
            }
            return true;
        }
        if matches!(
            callee,
            "exec"
                | "eval"
                | "__import__"
                | "import_module"
                | "globals"
                | "locals"
                | "vars"
                | "setattr"
                | "type"
                | "compile"
        ) {
            return true;
        }
        if resolve_strict_fixture_decorator_expr(callee, fixture_bindings).is_some() {
            continue;
        }
        if let Some((root, rest)) = callee.split_once('.') {
            if stdlib_modules.contains(root) {
                continue;
            }
            if stdlib_symbols.contains(root) {
                continue;
            }
            if pytest_modules.contains(root) && is_benign_pytest_attr(rest) {
                continue;
            }
            if pytest_benign_symbols.contains(root) {
                continue;
            }
            if benign_values.contains(root) && rest.split('.').all(is_benign_chained_value_method) {
                continue;
            }
            return true;
        } else {
            if is_benign_builtin_call(callee)
                || stdlib_symbols.contains(callee)
                || pytest_benign_symbols.contains(callee)
            {
                continue;
            }
            if let Some(ref mut out) = out_bare_callees {
                out.push(callee.to_owned());
                continue;
            }
            return true;
        }
    }
    false
}

fn strip_benign_builtin_exception_ctor(trimmed: &str) -> Option<&str> {
    let open = trimmed.find('(')?;
    let inner = extract_balanced_paren_inner(trimmed, open)?;
    if !trimmed[open + 1 + inner.len() + 1..].trim().is_empty() {
        return None;
    }
    matches!(
        trimmed[..open].trim(),
        "Exception"
            | "RuntimeError"
            | "ImportError"
            | "ModuleNotFoundError"
            | "ValueError"
            | "TypeError"
            | "OSError"
            | "NotImplementedError"
            | "AssertionError"
            | "KeyError"
            | "AttributeError"
    )
    .then_some(inner)
}

fn expr_uses_ident_set(code: &str, names: &HashSet<String>) -> bool {
    if names.is_empty() {
        return false;
    }
    let mut idents = HashSet::new();
    if let Some(segs) = split_executable_code_with_fstrings(code) {
        for seg in &segs {
            let stripped = strip_py_comments_outside_strings(seg);
            extract_idents_from_plain_code(stripped.as_ref(), &mut idents);
        }
    } else {
        let stripped = strip_py_comments_outside_strings(code);
        extract_idents_from_plain_code(stripped.as_ref(), &mut idents);
    }
    idents.iter().any(|id| names.contains(id))
}

fn is_benign_builtin_base_type(name: &str) -> bool {
    matches!(
        name,
        "object"
            | "type"
            | "int"
            | "float"
            | "str"
            | "bytes"
            | "bytearray"
            | "bool"
            | "list"
            | "tuple"
            | "dict"
            | "set"
            | "frozenset"
            | "complex"
            | "BaseException"
            | "Exception"
            | "RuntimeError"
            | "ValueError"
            | "TypeError"
            | "KeyError"
            | "IndexError"
            | "AttributeError"
            | "LookupError"
            | "ArithmeticError"
            | "ZeroDivisionError"
            | "OSError"
            | "IOError"
            | "FileNotFoundError"
            | "PermissionError"
            | "TimeoutError"
            | "ImportError"
            | "ModuleNotFoundError"
            | "AssertionError"
            | "NotImplementedError"
            | "StopIteration"
            | "Warning"
            | "UserWarning"
            | "DeprecationWarning"
            | "FutureWarning"
            | "RuntimeWarning"
    )
}

#[allow(clippy::too_many_arguments)]
fn clear_shadowed_benign_alias(
    name: &str,
    stdlib_modules: &mut HashSet<String>,
    stdlib_symbols: &mut HashSet<String>,
    safe_stdlib_callables: &mut HashSet<String>,
    pytest_modules: &mut HashSet<String>,
    pytest_benign_symbols: &mut HashSet<String>,
    pytest_hookimpl_aliases: &mut HashSet<String>,
    known_non_fixture_values: &mut BTreeSet<String>,
    fixture_bindings: &mut FixtureDecoratorBindings,
    keep_fixture_binding: bool,
) {
    stdlib_modules.remove(name);
    stdlib_symbols.remove(name);
    safe_stdlib_callables.remove(name);
    pytest_modules.remove(name);
    pytest_benign_symbols.remove(name);
    pytest_hookimpl_aliases.remove(name);
    known_non_fixture_values.remove(name);
    if !keep_fixture_binding {
        fixture_bindings.fixture_modules.remove(name);
        fixture_bindings.direct_aliases.remove(name);
        fixture_bindings.functools_modules.remove(name);
        fixture_bindings.partial_aliases.remove(name);
    }
}

#[allow(clippy::too_many_arguments)]
fn is_benign_module_decorator(
    dec: &str,
    stdlib_modules: &HashSet<String>,
    stdlib_symbols: &HashSet<String>,
    pytest_modules: &HashSet<String>,
    pytest_benign_symbols: &HashSet<String>,
    pytest_hookimpl_aliases: &HashSet<String>,
    rebound_local_symbols: &HashSet<String>,
    local_symbols: &HashMap<String, LocalSymbolBodyFacts>,
    benign_values: &BTreeSet<String>,
    fixture_bindings: &FixtureDecoratorBindings,
) -> bool {
    if is_benign_site_plugin_hook_decorator(
        dec,
        pytest_modules,
        pytest_benign_symbols,
        pytest_hookimpl_aliases,
    ) {
        return true;
    }
    let stripped = strip_py_comments_outside_strings(dec);
    let trimmed = stripped.trim().strip_prefix('@').unwrap_or("").trim();
    if trimmed.is_empty() {
        return false;
    }
    let callee = if let Some(open) = trimmed.find('(') {
        let Some(inner) = extract_balanced_paren_inner(trimmed, open) else {
            return false;
        };
        if !trimmed[open + 1 + inner.len() + 1..].trim().is_empty() {
            return false;
        }
        if expr_has_non_benign_module_exec(
            inner,
            stdlib_modules,
            stdlib_symbols,
            pytest_modules,
            pytest_benign_symbols,
            benign_values,
            fixture_bindings,
        ) {
            return false;
        }
        trimmed[..open].trim()
    } else {
        trimmed
    };
    if resolve_strict_fixture_decorator_expr(callee, fixture_bindings).is_some() {
        return true;
    }
    if let Some((root, rest)) = callee.split_once('.') {
        return stdlib_modules.contains(root)
            || (pytest_modules.contains(root)
                && (is_benign_pytest_attr(rest)
                    || (rest == "hookimpl" && !trimmed.contains("specname"))))
            || (pytest_benign_symbols.contains(root)
                && matches!(
                    rest,
                    "tryfirst" | "trylast" | "optionalhook" | "hookwrapper"
                ));
    }
    stdlib_symbols.contains(callee)
        || pytest_benign_symbols.contains(callee)
        || (pytest_hookimpl_aliases.contains(callee) && !trimmed.contains("specname"))
        || (matches!(callee, "staticmethod" | "classmethod" | "property")
            && !rebound_local_symbols.contains(callee)
            && !local_symbols.contains_key(callee))
}

#[allow(clippy::too_many_arguments)]
fn class_header_has_non_benign_exec(
    code: &str,
    stdlib_modules: &HashSet<String>,
    stdlib_symbols: &HashSet<String>,
    pytest_modules: &HashSet<String>,
    pytest_benign_symbols: &HashSet<String>,
    rebound_local_symbols: &HashSet<String>,
    local_symbols: &HashMap<String, LocalSymbolBodyFacts>,
    benign_values: &BTreeSet<String>,
    fixture_bindings: &FixtureDecoratorBindings,
    mut out_local_bases: Option<&mut Vec<String>>,
) -> bool {
    let hdr = find_top_level_colon(code).map_or(code, |c| &code[..c]);
    let after_kw = hdr.strip_prefix("class ").unwrap_or(hdr).trim();
    if contains_conftest_attr_access(after_kw) {
        return true;
    }
    let Some(open) = after_kw.find('(') else {
        return expr_has_non_benign_module_exec(
            after_kw,
            stdlib_modules,
            stdlib_symbols,
            pytest_modules,
            pytest_benign_symbols,
            benign_values,
            fixture_bindings,
        );
    };
    if expr_has_non_benign_module_exec(
        &after_kw[..open],
        stdlib_modules,
        stdlib_symbols,
        pytest_modules,
        pytest_benign_symbols,
        benign_values,
        fixture_bindings,
    ) {
        return true;
    }
    let Some(inner) = extract_balanced_paren_inner(after_kw, open) else {
        return true;
    };
    if expr_has_non_benign_module_exec(
        inner,
        stdlib_modules,
        stdlib_symbols,
        pytest_modules,
        pytest_benign_symbols,
        benign_values,
        fixture_bindings,
    ) {
        return true;
    }
    for raw_arg in split_top_level_args(inner) {
        let trimmed = raw_arg.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('*') {
            return true;
        }
        if let Some((kw, val)) = find_top_level_assign(trimmed) {
            let val_clean = strip_balanced_outer_parens(val.trim());
            let benign_meta = kw.trim() == "metaclass"
                && is_simple_dotted_ident(val_clean)
                && match val_clean.split_once('.') {
                    Some((root, _)) => stdlib_modules.contains(root),
                    None => stdlib_symbols.contains(val_clean),
                };
            if !benign_meta {
                return true;
            }
            continue;
        }
        let base_clean = strip_balanced_outer_parens(trimmed);
        let base_root = match base_clean.find('[') {
            Some(idx) => base_clean[..idx].trim(),
            None => base_clean,
        };
        if !is_simple_dotted_ident(base_root) {
            return true;
        }
        let is_benign_base = if let Some((root, rest)) = base_root.split_once('.') {
            stdlib_modules.contains(root)
                || (pytest_modules.contains(root) && is_benign_pytest_attr(rest))
        } else {
            stdlib_symbols.contains(base_root)
                || pytest_benign_symbols.contains(base_root)
                || (is_benign_builtin_base_type(base_root)
                    && !rebound_local_symbols.contains(base_root)
                    && !local_symbols.contains_key(base_root))
        };
        if !is_benign_base {
            if !base_root.contains('.')
                && let Some(ref mut out) = out_local_bases
            {
                out.push(base_root.to_owned());
            } else {
                return true;
            }
        }
    }
    false
}

fn target_mutates_imported_module(
    raw: &str,
    module_imports: &HashMap<String, (usize, String)>,
    stdlib_modules: &HashSet<String>,
    pytest_modules: &HashSet<String>,
    depth: usize,
) -> bool {
    if depth >= 16 {
        return true;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let no_star = trimmed.strip_prefix('*').map_or(trimmed, str::trim);
    let unwrapped = strip_balanced_outer_brackets(no_star);
    let no_ann = find_top_level_colon(unwrapped)
        .map_or(unwrapped, |c| &unwrapped[..c])
        .trim();
    let items = split_top_level_args(no_ann);
    if items.len() > 1 {
        return items.iter().any(|it| {
            target_mutates_imported_module(
                it,
                module_imports,
                stdlib_modules,
                pytest_modules,
                depth + 1,
            )
        });
    }
    let single = items.first().map_or(no_ann, |s| s.trim());
    let single_no_star = single.strip_prefix('*').map_or(single, str::trim);
    let single_unwrapped = strip_balanced_outer_brackets(single_no_star);
    if single_unwrapped != raw.trim() && single_unwrapped != no_ann {
        return target_mutates_imported_module(
            single_unwrapped,
            module_imports,
            stdlib_modules,
            pytest_modules,
            depth + 1,
        );
    }
    let Some(sep_idx) = single_unwrapped.find(['.', '[']) else {
        return false;
    };
    let root = single_unwrapped[..sep_idx].trim();
    !root.is_empty()
        && module_imports.contains_key(root)
        && !stdlib_modules.contains(root)
        && !pytest_modules.contains(root)
}

fn stmt_mutates_imported_module_attr(
    part: &str,
    module_imports: &HashMap<String, (usize, String)>,
    stdlib_modules: &HashSet<String>,
    pytest_modules: &HashSet<String>,
) -> bool {
    if module_imports.is_empty() {
        return false;
    }
    if let Some(after_del) = starts_with_py_keyword(part, "del") {
        return target_mutates_imported_module(
            after_del,
            module_imports,
            stdlib_modules,
            pytest_modules,
            0,
        );
    }
    let chain = split_top_level_assign_chain(part);
    if chain.len() >= 2 {
        return chain[..chain.len() - 1].iter().any(|lhs| {
            target_mutates_imported_module(lhs, module_imports, stdlib_modules, pytest_modules, 0)
        });
    }
    // Augmented assignment (`+=`, `-=`, `|=`, etc.).
    let bytes = part.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = advance_py_string_or_comment(bytes, i, &mut quote, &mut escape) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'=' if depth == 0 && i > 0 => {
                let next_eq = i + 1 < bytes.len() && bytes[i + 1] == b'=';
                let prev = bytes[i - 1];
                if !next_eq
                    && matches!(
                        prev,
                        b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'@' | b'<' | b'>'
                    )
                {
                    let mut lhs_end = i;
                    while lhs_end > 0
                        && matches!(
                            bytes[lhs_end - 1],
                            b'+' | b'-'
                                | b'*'
                                | b'/'
                                | b'%'
                                | b'&'
                                | b'|'
                                | b'^'
                                | b'@'
                                | b'<'
                                | b'>'
                        )
                    {
                        lhs_end -= 1;
                    }
                    return target_mutates_imported_module(
                        &part[..lhs_end],
                        module_imports,
                        stdlib_modules,
                        pytest_modules,
                        0,
                    );
                }
                if next_eq {
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn scan_imported_module_for_conftest_reg(
    root_canon: &Path,
    file_path: &Path,
    pythonpath: &[String],
    active_stack: &mut HashSet<PathBuf>,
    memo: &mut LocalFixtureMemo,
    ctx: &mut FixtureScanCtx<'_>,
    outcome: &mut FixtureScanOutcome,
    depth: usize,
    site_plugin_mode: bool,
    track_local_helpers: bool,
    dots: usize,
    mod_name: &str,
) -> bool {
    if should_skip_helper_module_probe(dots, mod_name) {
        return false;
    }
    let mut prefix = String::new();
    for seg in mod_name.split('.') {
        if seg.is_empty() {
            continue;
        }
        if !prefix.is_empty() {
            prefix.push('.');
        }
        prefix.push_str(seg);
        if let Some(target) = resolve_module_file_with_cache(
            root_canon,
            file_path,
            dots,
            &prefix,
            pythonpath,
            ctx.shared,
            ctx.recorder.as_deref_mut(),
        ) {
            let (sub, child_out) = parse_module_fixtures_recursive_inner(
                root_canon,
                &target,
                pythonpath,
                active_stack,
                memo,
                ctx,
                depth + 1,
                site_plugin_mode,
                track_local_helpers,
            );
            outcome.merge_child(child_out);
            if sub.has_conftest_plugin_registration {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn scan_class_body_import_part(
    part: &str,
    root_canon: &Path,
    file_path: &Path,
    pythonpath: &[String],
    active_stack: &mut HashSet<PathBuf>,
    memo: &mut LocalFixtureMemo,
    ctx: &mut FixtureScanCtx<'_>,
    outcome: &mut FixtureScanOutcome,
    depth: usize,
    site_plugin_mode: bool,
    track_local_helpers: bool,
    stdlib_modules: &HashSet<String>,
    stdlib_symbols: &HashSet<String>,
    pytest_modules: &HashSet<String>,
    pytest_benign_symbols: &HashSet<String>,
    pytest_hookimpl_aliases: &HashSet<String>,
    class_local_imports: &mut HashMap<String, (usize, String)>,
) -> Option<bool> {
    let shadows_benign_alias = |alias: &str| {
        stdlib_modules.contains(alias)
            || stdlib_symbols.contains(alias)
            || pytest_modules.contains(alias)
            || pytest_benign_symbols.contains(alias)
            || pytest_hookimpl_aliases.contains(alias)
    };
    if part.starts_with("import ") {
        for (alias, mod_name) in parse_import_stmt_aliases(part) {
            let top = mod_name.split('.').next().unwrap_or("");
            if is_conftest_module_name(&mod_name)
                || top == "builtins"
                || is_unconditional_mutating_stdlib_import(top, &mod_name)
                || is_dynamic_stdlib_module(top)
                || mod_name == "_pytest.monkeypatch"
                || mod_name.starts_with("_pytest.monkeypatch.")
            {
                return Some(true);
            }
            if scan_imported_module_for_conftest_reg(
                root_canon,
                file_path,
                pythonpath,
                active_stack,
                memo,
                ctx,
                outcome,
                depth,
                site_plugin_mode,
                track_local_helpers,
                0,
                &mod_name,
            ) {
                return Some(true);
            }
            if top != "pytest" && top != "_pytest" && !is_known_non_fixture_module_root(top) {
                if shadows_benign_alias(&alias) {
                    return Some(true);
                }
                class_local_imports.insert(alias, (0, mod_name));
            }
        }
        return Some(false);
    }
    if let Some((dots, mod_name, items)) = parse_from_import_stmt(part) {
        let top = mod_name.split('.').next().unwrap_or("");
        let ParsedFromImportItems::Named(pairs) = items else {
            return Some(true);
        };
        if pairs
            .iter()
            .any(|(orig, _)| orig.eq_ignore_ascii_case("conftest"))
        {
            return Some(true);
        }
        if dots == 0 && (top == "pytest" || top == "_pytest") {
            let risky = pairs
                .iter()
                .any(|(orig, _)| is_reflective_pytest_symbol(&mod_name, orig));
            return Some(risky);
        }
        if dots == 0
            && is_known_non_fixture_module_root(top)
            && !is_sqlalchemy_testing_import(
                &mod_name,
                &ParsedFromImportItems::Named(pairs.clone()),
            )
        {
            if is_dynamic_stdlib_module(top)
                || is_unconditional_mutating_stdlib_import(top, &mod_name)
            {
                return Some(true);
            }
            if is_reflective_stdlib_module(top)
                && pairs.iter().any(|(orig, _)| {
                    is_reflective_stdlib_symbol(top, orig)
                        || (mod_name == "unittest" && orig == "mock")
                })
            {
                return Some(true);
            }
            return Some(false);
        }
        let parent_resolved = !mod_name.is_empty()
            && resolve_module_file_with_cache(
                root_canon,
                file_path,
                dots,
                &mod_name,
                pythonpath,
                ctx.shared,
                ctx.recorder.as_deref_mut(),
            )
            .is_some();
        if parent_resolved
            && scan_imported_module_for_conftest_reg(
                root_canon,
                file_path,
                pythonpath,
                active_stack,
                memo,
                ctx,
                outcome,
                depth,
                site_plugin_mode,
                track_local_helpers,
                dots,
                &mod_name,
            )
        {
            return Some(true);
        }
        for (orig, alias) in pairs {
            if shadows_benign_alias(&alias) {
                return Some(true);
            }
            let child_mod = if mod_name.is_empty() {
                orig.clone()
            } else {
                format!("{mod_name}.{orig}")
            };
            let child_resolved = resolve_module_file_with_cache(
                root_canon,
                file_path,
                dots,
                &child_mod,
                pythonpath,
                ctx.shared,
                ctx.recorder.as_deref_mut(),
            )
            .is_some();
            if child_resolved {
                if scan_imported_module_for_conftest_reg(
                    root_canon,
                    file_path,
                    pythonpath,
                    active_stack,
                    memo,
                    ctx,
                    outcome,
                    depth,
                    site_plugin_mode,
                    track_local_helpers,
                    dots,
                    &child_mod,
                ) {
                    return Some(true);
                }
                class_local_imports.insert(alias, (dots, child_mod));
            } else if parent_resolved {
                class_local_imports.insert(alias, (dots, mod_name.clone()));
            } else if !(dots == 0
                && !site_plugin_mode
                && is_known_external_non_fixture_module(&child_mod))
            {
                return Some(true);
            }
        }
        return Some(false);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn bare_stmt_has_non_benign_module_exec(
    part: &str,
    module_imports: &HashMap<String, (usize, String)>,
    stdlib_modules: &HashSet<String>,
    stdlib_symbols: &HashSet<String>,
    pytest_modules: &HashSet<String>,
    pytest_benign_symbols: &HashSet<String>,
    benign_values: &BTreeSet<String>,
    fixture_bindings: &FixtureDecoratorBindings,
) -> bool {
    if part.starts_with("return")
        || part == "pass"
        || part == "..."
        || strip_python_string_literal(part).is_some()
    {
        return false;
    }
    if stmt_mutates_imported_module_attr(part, module_imports, stdlib_modules, pytest_modules) {
        return true;
    }
    let check_expr = if let Some(rest) = starts_with_py_keyword(part, "raise") {
        strip_benign_builtin_exception_ctor(rest.trim()).unwrap_or(part)
    } else {
        part
    };
    expr_has_non_benign_module_exec(
        check_expr,
        stdlib_modules,
        stdlib_symbols,
        pytest_modules,
        pytest_benign_symbols,
        benign_values,
        fixture_bindings,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_single_module_attr_binding(
    root_canon: &Path,
    file_path: &Path,
    pythonpath: &[String],
    active_stack: &mut HashSet<PathBuf>,
    memo: &mut LocalFixtureMemo,
    ctx: &mut FixtureScanCtx<'_>,
    outcome: &mut FixtureScanOutcome,
    depth: usize,
    site_plugin_mode: bool,
    track_local_helpers: bool,
    lhs: &str,
    dots: usize,
    mod_name: &str,
    attr_chain: &str,
    module_imports: &mut HashMap<String, (usize, String)>,
    summary: &mut ConftestFixtureSummary,
) {
    if dots == 0 {
        let top_pkg = mod_name.split('.').next().unwrap_or("");
        if is_known_non_fixture_module_root(top_pkg) {
            if is_dynamic_stdlib_module(top_pkg) {
                summary.unresolved_imported_names.insert(lhs.to_owned());
                summary.unresolved_package_names.insert(lhs.to_owned());
                summary.dynamic_module_scope = true;
            } else {
                summary.known_non_fixture_symbols.insert(lhs.to_owned());
                summary.known_non_fixture_values.insert(lhs.to_owned());
            }
            return;
        }
    }

    // Resolve the base module first when non-empty: if it maps to a non-`__init__.py` file and
    // no candidate search root holds a `<mod>` directory (regular or PEP 420 namespace package),
    // `<mod>.<attr_chain>` / `<mod>.<sub>` probes cannot succeed.
    let pre_resolved_base = if !mod_name.is_empty() {
        resolve_module_file_with_cache(
            root_canon,
            file_path,
            dots,
            mod_name,
            pythonpath,
            ctx.shared,
            ctx.recorder.as_deref_mut(),
        )
    } else {
        None
    };
    let check_submodules = pre_resolved_base.as_ref().is_none_or(|base_target| {
        can_module_have_submodules(
            root_canon,
            file_path,
            dots,
            mod_name,
            base_target,
            pythonpath,
            ctx.shared,
            ctx.recorder.as_deref_mut(),
        )
    });

    // If `<mod>.<attr_chain>` itself resolves to a submodule file (e.g. `sub = pkg.helpers`),
    // track `lhs` as a module alias rather than failing closed.
    let full_child_mod = if mod_name.is_empty() {
        attr_chain.to_owned()
    } else {
        format!("{mod_name}.{attr_chain}")
    };
    if check_submodules
        && resolve_module_file_with_cache(
            root_canon,
            file_path,
            dots,
            &full_child_mod,
            pythonpath,
            ctx.shared,
            ctx.recorder.as_deref_mut(),
        )
        .is_some()
    {
        if scan_imported_module_for_conftest_reg(
            root_canon,
            file_path,
            pythonpath,
            active_stack,
            memo,
            ctx,
            outcome,
            depth,
            site_plugin_mode,
            track_local_helpers,
            dots,
            &full_child_mod,
        ) {
            summary.has_conftest_plugin_registration = true;
        }
        module_imports.insert(lhs.to_owned(), (dots, full_child_mod));
        return;
    }

    // For multi-segment `sub.leaf`, check whether `<mod>.<sub>` resolves as a submodule first.
    let (target_opt, leaf_attr, has_nested_obj) =
        if let Some((sub_prefix, leaf)) = attr_chain.rsplit_once('.') {
            let sub_mod = if mod_name.is_empty() {
                sub_prefix.to_owned()
            } else {
                format!("{mod_name}.{sub_prefix}")
            };
            let sub_target = if check_submodules {
                resolve_module_file_with_cache(
                    root_canon,
                    file_path,
                    dots,
                    &sub_mod,
                    pythonpath,
                    ctx.shared,
                    ctx.recorder.as_deref_mut(),
                )
            } else {
                None
            };
            if let Some(st) = sub_target {
                (Some(st), leaf, false)
            } else {
                let base_opt = pre_resolved_base.or_else(|| {
                    mod_name.is_empty().then(|| {
                        resolve_module_file_with_cache(
                            root_canon,
                            file_path,
                            dots,
                            mod_name,
                            pythonpath,
                            ctx.shared,
                            ctx.recorder.as_deref_mut(),
                        )
                    })?
                });
                (base_opt, attr_chain, true)
            }
        } else {
            let base_opt = pre_resolved_base.or_else(|| {
                mod_name.is_empty().then(|| {
                    resolve_module_file_with_cache(
                        root_canon,
                        file_path,
                        dots,
                        mod_name,
                        pythonpath,
                        ctx.shared,
                        ctx.recorder.as_deref_mut(),
                    )
                })?
            });
            (base_opt, attr_chain, false)
        };

    if let Some(target) = target_opt {
        let (sub, child_out) = parse_module_fixtures_recursive_inner(
            root_canon,
            &target,
            pythonpath,
            active_stack,
            memo,
            ctx,
            depth + 1,
            site_plugin_mode,
            track_local_helpers,
        );
        outcome.merge_child(child_out);
        summary.has_conftest_plugin_registration |= sub.has_conftest_plugin_registration;
        if track_local_helpers {
            if sub.is_cycle_placeholder || sub.hit_import_cycle {
                summary.hit_import_cycle = true;
            }
            if !has_nested_obj
                && (sub.is_cycle_placeholder || sub.mutating_helper_symbols.contains(leaf_attr))
            {
                summary.mutating_helper_symbols.insert(lhs.to_owned());
            }
        }
        if !has_nested_obj && import_named_fixture_binding(leaf_attr, lhs, &sub, &mut summary.defs)
        {
            return;
        }
        let sub_is_clean = !has_nested_obj
            && !sub.dynamic_module_scope
            && !sub.dynamic_package_scope
            && !sub.has_dynamic_scope
            && !sub.dynamic_class_scope
            && !sub.has_unresolved_wildcard_or_plugin
            && !sub.unresolved_imported_names.contains(leaf_attr);
        if sub_is_clean && sub.known_non_fixture_symbols.contains(leaf_attr) {
            summary.known_non_fixture_symbols.insert(lhs.to_owned());
            if sub.known_non_fixture_values.contains(leaf_attr) {
                summary.known_non_fixture_values.insert(lhs.to_owned());
            }
            return;
        }
        // Unknown or dynamic attribute on a resolved non-stdlib module: fail closed!
        summary.unresolved_imported_names.insert(lhs.to_owned());
        if has_nested_obj
            || sub.unresolved_package_names.contains(leaf_attr)
            || sub.has_unresolved_package_fixture
            || sub.local_dynamic_package_scope
            || sub.local_has_dynamic_scope
            || !sub.known_non_fixture_symbols.contains(leaf_attr)
        {
            summary.unresolved_package_names.insert(lhs.to_owned());
        }
        summary.dynamic_module_scope = true;
    } else if !site_plugin_mode
        && dots == 0
        && is_known_external_non_fixture_module(&full_child_mod)
    {
        summary.known_non_fixture_symbols.insert(lhs.to_owned());
    } else {
        // Unresolved external non-stdlib module attribute rebinding: fail closed!
        summary.unresolved_imported_names.insert(lhs.to_owned());
        summary.unresolved_package_names.insert(lhs.to_owned());
        summary.dynamic_module_scope = true;
    }
}

fn is_benign_site_plugin_hook_decorator(
    dec: &str,
    pytest_modules: &HashSet<String>,
    pytest_benign_symbols: &HashSet<String>,
    pytest_hookimpl_aliases: &HashSet<String>,
) -> bool {
    let stripped = strip_py_comments_outside_strings(dec);
    let trimmed = stripped.trim().strip_prefix('@').unwrap_or("").trim();
    if trimmed.contains("specname") {
        return false;
    }
    if let Some(open) = trimmed.find('(') {
        let Some(inner) = extract_balanced_paren_inner(trimmed, open) else {
            return false;
        };
        if !trimmed[open + 1 + inner.len() + 1..].trim().is_empty() || inner.contains('(') {
            return false;
        }
    }
    let callee = trimmed.split('(').next().unwrap_or(trimmed).trim();
    if let Some((root, rest)) = callee.split_once('.') {
        (pytest_modules.contains(root)
            && matches!(
                rest,
                "hookimpl"
                    | "mark.tryfirst"
                    | "mark.trylast"
                    | "mark.optionalhook"
                    | "mark.hookwrapper"
            ))
            || (pytest_benign_symbols.contains(root)
                && matches!(
                    rest,
                    "tryfirst" | "trylast" | "optionalhook" | "hookwrapper"
                ))
    } else {
        pytest_hookimpl_aliases.contains(callee)
    }
}

fn is_site_plugin_startup_hook_name(name: &str) -> bool {
    is_conftest_startup_hook_name(name) || name == "pytest_addoption"
}

fn contains_suspicious_addinivalue_line(code: &str) -> bool {
    let bytes = code.as_bytes();
    let needle = b"addinivalue_line";
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        if bytes[i..].starts_with(needle) {
            let before_ok =
                i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            let after_idx = i + needle.len();
            let after_ok = after_idx >= bytes.len()
                || (!bytes[after_idx].is_ascii_alphanumeric() && bytes[after_idx] != b'_');
            if before_ok && after_ok {
                let after_ident = code[after_idx..].trim_start();
                if !after_ident.starts_with('(') {
                    return true;
                }
                let open_idx = code.len() - after_ident.len();
                let Some(inner) = extract_balanced_paren_inner(code, open_idx) else {
                    return true;
                };
                let args = split_top_level_args(inner);
                if args.is_empty() || args.iter().any(|a| a.trim_start().starts_with('*')) {
                    return true;
                }
                let mut name_arg: Option<&str> = None;
                for (idx, raw_arg) in args.iter().enumerate() {
                    if let Some((kw, val)) = find_top_level_assign(raw_arg) {
                        if kw.trim() == "name" {
                            name_arg = Some(val.trim());
                            break;
                        }
                    } else if idx == 0 {
                        name_arg = Some(raw_arg.trim());
                    }
                }
                let Some(raw_key_expr) = name_arg else {
                    return true;
                };
                let unparen_key = strip_balanced_outer_parens(raw_key_expr);
                let Some((ini_key, has_backslash, rest)) =
                    consume_plain_string_literal(unparen_key)
                else {
                    return true;
                };
                if has_backslash || !rest.trim().is_empty() {
                    return true;
                }
                let key_norm = ini_key.trim().to_ascii_lowercase();
                if matches!(
                    key_norm.as_str(),
                    "usefixtures" | "addopts" | "pytest_plugins"
                ) {
                    return true;
                }
            }
            i = after_idx;
            continue;
        }
        i += 1;
    }
    false
}

fn contains_non_readonly_inicfg_access(code: &str) -> bool {
    let bytes = code.as_bytes();
    let needle = b"inicfg";
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        if bytes[i..].starts_with(needle) {
            let before_ok =
                i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            let after_idx = i + needle.len();
            let after_ok = after_idx >= bytes.len()
                || (!bytes[after_idx].is_ascii_alphanumeric() && bytes[after_idx] != b'_');
            if before_ok && after_ok {
                let after_ident = code[after_idx..].trim_start();
                if !after_ident.starts_with(".get(") {
                    return true;
                }
            }
            i = after_idx;
            continue;
        }
        i += 1;
    }
    false
}

fn site_plugin_config_mutation_is_dynamic(code: &str) -> bool {
    contains_suspicious_addinivalue_line(code)
        || contains_token_outside_strings(code, "usefixtures")
        || contains_token_outside_strings(code, "_inicache")
        || contains_token_outside_strings(code, "override_ini")
        || contains_non_readonly_inicfg_access(code)
}

struct ActiveSiteStartupHook {
    indent: usize,
    hook_name: String,
    primary_param: String,
    shadowed_locals: HashSet<String>,
    option_group_vars: HashSet<String>,
}

struct SitePluginModuleScope<'a> {
    module_imports: &'a HashMap<String, (usize, String)>,
    stdlib_modules: &'a HashSet<String>,
    safe_stdlib_callables: &'a HashSet<String>,
    module_bound_names: &'a HashSet<String>,
    module_binding_counts: &'a HashMap<String, usize>,
}

fn collect_site_plugin_module_bindings(
    content: &str,
) -> Option<(HashSet<String>, HashMap<String, usize>)> {
    let parsed = pyrn_core::parse_python_file(
        "site_plugin.py",
        content.as_bytes(),
        "",
        &PyrnConfig::default(),
    );
    if parsed.parse_fallback
        || parsed
            .top_level_runtime_imports
            .iter()
            .any(|imp| imp.is_wildcard)
    {
        return None;
    }
    let mut bound_names: HashSet<String> = parsed
        .module_bound_names
        .into_iter()
        .chain(parsed.top_level_runtime_bound_names)
        .chain(parsed.symbols.into_keys())
        .collect();
    let mut binding_counts: HashMap<String, usize> = HashMap::new();
    let mut record_bound = |name: String| {
        *binding_counts.entry(name.clone()).or_insert(0) += 1;
        bound_names.insert(name);
    };

    let logical_lines = split_python_logical_lines(content);
    let mut tc_tracker = TypeCheckingTracker::default();
    let mut fn_or_cls_indent: Option<usize> = None;
    for (indent, stmt) in logical_lines {
        let code = stmt.trim();
        if code.is_empty() || tc_tracker.should_skip(indent, code) {
            continue;
        }
        if let Some(skip_i) = fn_or_cls_indent {
            if indent > skip_i {
                continue;
            }
            fn_or_cls_indent = None;
        }
        if code.starts_with('@') {
            continue;
        }
        if code.starts_with("def ") || code.starts_with("async def ") {
            if let Some(fn_name) = extract_def_name(code) {
                record_bound(fn_name.to_owned());
            }
            if extract_def_inline_suite(code).is_none() {
                fn_or_cls_indent = Some(indent);
            }
            continue;
        }
        if code.starts_with("class ") {
            if let Some((cls_name, _)) = parse_class_header(code) {
                record_bound(cls_name);
            }
            if extract_header_inline_suite(code).is_none() {
                fn_or_cls_indent = Some(indent);
            }
            continue;
        }
        for part in module_level_simple_stmts(code) {
            let p = part.trim();
            if p.starts_with("import ") {
                for (alias, _) in parse_import_stmt_aliases(p) {
                    record_bound(alias);
                }
                continue;
            }
            if let Some((_, _, items)) = parse_from_import_stmt(p) {
                match items {
                    ParsedFromImportItems::Wildcard => return None,
                    ParsedFromImportItems::Named(pairs) => {
                        for (_, alias) in pairs {
                            record_bound(alias);
                        }
                    }
                }
                continue;
            }
            let chain = split_top_level_assign_chain(p);
            if chain.len() >= 2 {
                for raw_t in &chain[..chain.len() - 1] {
                    if let Some((names, _)) = collect_pure_assign_target_and_ann(raw_t) {
                        for n in names {
                            record_bound(n);
                        }
                    }
                }
            }
        }
    }
    Some((bound_names, binding_counts))
}

fn build_site_startup_hook_state(
    indent: usize,
    fn_name: &str,
    params_clean: &str,
) -> Option<ActiveSiteStartupHook> {
    if !matches!(fn_name, "pytest_configure" | "pytest_addoption") {
        return None;
    }
    let mut param_names = Vec::new();
    for raw_p in split_top_level_args(params_clean) {
        let p = raw_p.trim();
        if p.is_empty() || p == "/" {
            continue;
        }
        if p.starts_with('*') {
            return None;
        }
        let decl = match find_top_level_assign(p) {
            Some((l, _)) => l.trim(),
            None => p,
        };
        let pname = match decl.split_once(':') {
            Some((n, _)) => n.trim(),
            None => decl,
        };
        if !is_valid_py_ident(pname) {
            return None;
        }
        param_names.push(pname.to_owned());
    }
    let primary_param = param_names.first().cloned().unwrap_or_default();
    let shadowed_locals: HashSet<String> = param_names.into_iter().collect();
    Some(ActiveSiteStartupHook {
        indent,
        hook_name: fn_name.to_owned(),
        primary_param,
        shadowed_locals,
        option_group_vars: HashSet::new(),
    })
}

fn is_benign_addini_call(call_inner: &str) -> bool {
    let args = split_top_level_args(call_inner);
    if args.is_empty() || args.iter().any(|a| a.trim_start().starts_with('*')) {
        return false;
    }
    let mut name_arg: Option<&str> = None;
    for (idx, raw_arg) in args.iter().enumerate() {
        if let Some((kw, val)) = find_top_level_assign(raw_arg) {
            if kw.trim() == "name" {
                name_arg = Some(val.trim());
                break;
            }
        } else if idx == 0 {
            name_arg = Some(raw_arg.trim());
        }
    }
    let Some(raw_key) = name_arg else {
        return false;
    };
    let unparen = strip_balanced_outer_parens(raw_key);
    let Some((ini_key, has_backslash, rest)) = consume_plain_string_literal(unparen) else {
        return false;
    };
    !has_backslash
        && rest.trim().is_empty()
        && !matches!(
            ini_key.trim().to_ascii_lowercase().as_str(),
            "usefixtures" | "addopts" | "pytest_plugins"
        )
}

fn is_primary_getgroup_call(expr: &str, primary_param: &str) -> bool {
    if primary_param.is_empty() {
        return false;
    }
    let clean = strip_balanced_outer_parens(expr.trim());
    let Some((head, _)) = split_trailing_call(clean) else {
        return false;
    };
    head.trim() == format!("{primary_param}.getgroup")
}

fn contains_ident_outside_strings(code: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = code.as_bytes();
    let needle = ident.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        if bytes[i..].starts_with(needle) {
            let before_ok =
                i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            let after_idx = i + needle.len();
            let after_ok = after_idx >= bytes.len()
                || (!bytes[after_idx].is_ascii_alphanumeric() && bytes[after_idx] != b'_');
            if before_ok && after_ok {
                return true;
            }
            i = after_idx;
            continue;
        }
        i += 1;
    }
    false
}

fn expr_has_augmented_assign_outside_quotes(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'=' if depth == 0 && i > 0 => {
                let next_eq = bytes.get(i + 1) == Some(&b'=');
                if !next_eq {
                    let prev = bytes[i - 1];
                    if matches!(
                        prev,
                        b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'@'
                    ) || (i >= 2 && matches!(&bytes[i - 2..=i], b"<<=" | b">>="))
                    {
                        return true;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn site_plugin_expr_has_unverified_call(
    expr: &str,
    hook: &ActiveSiteStartupHook,
    mod_scope: &SitePluginModuleScope<'_>,
) -> bool {
    if !expr.contains('(') {
        return false;
    }
    let bytes = expr.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut skip_until = 0usize;
    for (i, ch) in expr.char_indices() {
        if i < skip_until {
            continue;
        }
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    skip_until = i + 3;
                }
            } else if bytes[i] == q {
                quote = None;
            }
            continue;
        }
        if ch == '#' {
            break;
        }
        if ch == '"' || ch == '\'' {
            let q = ch as u8;
            let triple = i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q;
            quote = Some((q, triple));
            if triple {
                skip_until = i + 3;
            }
            continue;
        }
        if ch != '(' {
            continue;
        }
        let prefix = expr[..i].trim_end();
        let Some(prev_ch) = prefix.chars().last() else {
            continue;
        };
        if !is_py_ident_char(prev_ch) && prev_ch != ')' && prev_ch != ']' {
            continue;
        }
        if prev_ch == ']' || prev_ch == ')' {
            return true;
        }
        let callee = extract_preceding_callee(prefix);
        if callee.is_empty() {
            return true;
        }
        let Some(call_inner) = extract_balanced_paren_inner(expr, i) else {
            return true;
        };
        if !hook.primary_param.is_empty()
            && contains_ident_outside_strings(call_inner, &hook.primary_param)
        {
            return true;
        }
        let before_callee = prefix.strip_suffix(callee).unwrap_or("").trim_end();
        if let Some(dot_prefix) = before_callee.strip_suffix('.') {
            if hook.hook_name == "pytest_addoption"
                && callee == "addoption"
                && let Some(recv) = extract_trailing_primary(dot_prefix)
                && is_primary_getgroup_call(recv, &hook.primary_param)
            {
                continue;
            }
            return true;
        }
        let callee_root = callee.split('.').next().unwrap_or(callee);
        if !hook.primary_param.is_empty() && callee_root == hook.primary_param {
            let Some((_, rest)) = callee.split_once('.') else {
                return true;
            };
            let allowed = match hook.hook_name.as_str() {
                "pytest_configure" => {
                    rest == "addinivalue_line"
                        || rest == "getoption"
                        || (rest == "getini" && is_benign_addini_call(call_inner))
                        || matches!(
                            rest,
                            "pluginmanager.has_plugin"
                                | "pluginmanager.hasplugin"
                                | "pluginmanager.get_plugin"
                                | "pluginmanager.getplugin"
                                | "pluginmanager.is_blocked"
                                | "pluginmanager.is_registered"
                                | "pluginmanager.get_canonical_name"
                                | "pluginmanager.get_name"
                        )
                }
                "pytest_addoption" => {
                    matches!(rest, "addoption" | "getgroup")
                        || (rest == "addini" && is_benign_addini_call(call_inner))
                }
                _ => false,
            };
            if allowed {
                continue;
            }
            return true;
        }
        if hook.hook_name == "pytest_addoption" && hook.option_group_vars.contains(callee_root) {
            if callee == format!("{callee_root}.addoption") {
                continue;
            }
            return true;
        }
        if hook.shadowed_locals.contains(callee_root) {
            return true;
        }
        if let Some((root, rest)) = callee.split_once('.') {
            if mod_scope.stdlib_modules.contains(root)
                && mod_scope.module_binding_counts.get(root).copied() == Some(1)
                && let Some((0, orig_mod)) = mod_scope.module_imports.get(root)
                && (is_pure_stdlib_module_call(orig_mod, rest)
                    || (orig_mod == "warnings"
                        && matches!(rest, "filterwarnings" | "simplefilter" | "warn")))
            {
                continue;
            }
            return true;
        }
        if (!mod_scope.module_bound_names.contains(callee)
            && matches!(
                callee,
                "bool"
                    | "int"
                    | "float"
                    | "str"
                    | "bytes"
                    | "len"
                    | "tuple"
                    | "list"
                    | "dict"
                    | "set"
                    | "frozenset"
                    | "any"
                    | "all"
            ))
            || (mod_scope.safe_stdlib_callables.contains(callee)
                && mod_scope.module_binding_counts.get(callee).copied() == Some(1))
        {
            continue;
        }
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn site_plugin_startup_stmt_is_dynamic(
    code: &str,
    hook: &mut ActiveSiteStartupHook,
    future_annotations: bool,
    dynamic_import_aliases: &HashSet<String>,
    importlib_aliases: &HashSet<String>,
    dynamic_exec_aliases: &HashSet<String>,
    mod_scope: &SitePluginModuleScope<'_>,
) -> bool {
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return false;
    }
    if contains_dynamic_module_mutation(
        trimmed,
        dynamic_import_aliases,
        importlib_aliases,
        dynamic_exec_aliases,
    ) || site_plugin_config_mutation_is_dynamic(trimmed)
        || contains_pluginmanager_register(trimmed)
        || contains_non_readonly_pluginmanager_access(trimmed)
        || expr_has_formatted_string_outside_quotes(trimmed)
        || contains_token_outside_strings(trimmed, ":=")
        || contains_token_outside_strings(trimmed, "lambda")
    {
        return true;
    }

    if let Some(after_kw) = trimmed
        .strip_prefix("if ")
        .or_else(|| trimmed.strip_prefix("elif "))
        .or_else(|| trimmed.strip_prefix("if(").map(|_| &trimmed[2..]))
        .or_else(|| trimmed.strip_prefix("elif(").map(|_| &trimmed[4..]))
    {
        let Some(colon_pos) = find_top_level_colon(after_kw) else {
            return true;
        };
        let cond = after_kw[..colon_pos].trim();
        if cond.is_empty() || site_plugin_expr_has_unverified_call(cond, hook, mod_scope) {
            return true;
        }
        let inline_suite = after_kw[colon_pos + 1..].trim();
        if !inline_suite.is_empty() {
            return site_plugin_startup_stmt_is_dynamic(
                inline_suite,
                hook,
                future_annotations,
                dynamic_import_aliases,
                importlib_aliases,
                dynamic_exec_aliases,
                mod_scope,
            );
        }
        return false;
    }

    if let Some(after_else) = trimmed.strip_prefix("else") {
        let Some(inline_suite) = after_else.trim_start().strip_prefix(':') else {
            return true;
        };
        if inline_suite.trim().is_empty() {
            return false;
        }
        return site_plugin_startup_stmt_is_dynamic(
            inline_suite,
            hook,
            future_annotations,
            dynamic_import_aliases,
            importlib_aliases,
            dynamic_exec_aliases,
            mod_scope,
        );
    }

    if trimmed.starts_with("def ")
        || trimmed.starts_with("async ")
        || trimmed.starts_with("class ")
        || trimmed.starts_with("for ")
        || trimmed.starts_with("while ")
        || trimmed.starts_with("with ")
        || trimmed.starts_with("try:")
        || trimmed.starts_with("try ")
        || trimmed.starts_with("except")
        || trimmed.starts_with("finally")
        || trimmed.starts_with("match ")
        || trimmed.starts_with("case ")
        || trimmed.starts_with('@')
    {
        return true;
    }

    for raw_part in split_top_level_semicolons(trimmed) {
        let part = raw_part.trim();
        if part.is_empty()
            || matches!(part, "pass" | "..." | "return" | "return None")
            || consume_plain_string_concat(part).is_some_and(|r| r.trim().is_empty())
        {
            continue;
        }
        if part.starts_with("import ")
            || part.starts_with("from ")
            || part.starts_with("del ")
            || part.starts_with("global ")
            || part.starts_with("nonlocal ")
            || part.starts_with("raise")
            || part.starts_with("assert ")
            || part.starts_with("yield")
            || part.starts_with("await ")
            || expr_has_augmented_assign_outside_quotes(part)
        {
            return true;
        }
        if let Some(ret_expr) = part.strip_prefix("return ") {
            if site_plugin_expr_has_unverified_call(ret_expr, hook, mod_scope) {
                return true;
            }
            continue;
        }
        let chain = split_top_level_assign_chain(part);
        if chain.len() > 2 {
            return true;
        }
        if chain.len() == 2 {
            let raw_lhs = chain[0].trim();
            let rhs = chain[1].trim();
            if site_plugin_expr_has_unverified_call(rhs, hook, mod_scope) {
                return true;
            }
            if !hook.primary_param.is_empty()
                && hook.hook_name == "pytest_configure"
                && let Some(attr) = raw_lhs
                    .strip_prefix(&hook.primary_param)
                    .and_then(|s| s.trim_start().strip_prefix('.'))
            {
                let attr_clean = attr.trim();
                if !is_valid_py_ident(attr_clean)
                    || !attr_clean.starts_with('_')
                    || attr_clean == "_inicache"
                {
                    return true;
                }
                if contains_ident_outside_strings(rhs, &hook.primary_param) {
                    let rhs_unparen = strip_balanced_outer_parens(rhs);
                    let Some((call_head, _)) = split_trailing_call(rhs_unparen) else {
                        return true;
                    };
                    if !call_head
                        .trim()
                        .starts_with(&format!("{}.", hook.primary_param))
                    {
                        return true;
                    }
                }
                continue;
            }
            let Some((names, opt_ann)) = collect_pure_assign_target_and_ann(raw_lhs) else {
                return true;
            };
            if names.iter().any(|n| n == &hook.primary_param) {
                return true;
            }
            if !future_annotations
                && let Some(ann) = opt_ann
                && site_plugin_expr_has_unverified_call(ann, hook, mod_scope)
            {
                return true;
            }
            if !hook.primary_param.is_empty()
                && contains_ident_outside_strings(rhs, &hook.primary_param)
            {
                let rhs_unparen = strip_balanced_outer_parens(rhs);
                let Some((call_head, _)) = split_trailing_call(rhs_unparen) else {
                    return true;
                };
                if !call_head
                    .trim()
                    .starts_with(&format!("{}.", hook.primary_param))
                {
                    return true;
                }
            }
            for n in &names {
                hook.option_group_vars.remove(n);
                hook.shadowed_locals.insert(n.clone());
            }
            if names.len() == 1
                && hook.hook_name == "pytest_addoption"
                && is_primary_getgroup_call(rhs, &hook.primary_param)
            {
                hook.option_group_vars.insert(names[0].clone());
            }
            continue;
        }
        if !part.contains('(') || site_plugin_expr_has_unverified_call(part, hook, mod_scope) {
            return true;
        }
    }
    false
}

fn extract_balanced_bracket_inner(code: &str, open_idx: usize) -> Option<&str> {
    let after = &code[open_idx + 1..];
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    for (rel, ch) in after.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '[' | '(' | '{' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&after[..rel]);
                }
            }
            ')' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    None
}

fn split_def_header_parts(code: &str) -> Option<(&str, &str, &str, Option<&str>)> {
    let colon_idx = find_top_level_colon(code)?;
    let header_part = &code[..colon_idx];
    let after_kw = header_part
        .strip_prefix("def ")
        .or_else(|| header_part.strip_prefix("async def "))?
        .trim_start();
    let name_len = after_kw
        .find(|c: char| !is_py_ident_char(c))
        .unwrap_or(after_kw.len());
    let fn_name = &after_kw[..name_len];
    if !is_valid_py_ident(fn_name) {
        return None;
    }
    let mut rest = after_kw[name_len..].trim_start();
    let type_params_inner = if rest.starts_with('[') {
        let inner = extract_balanced_bracket_inner(rest, 0)?;
        rest = rest[1 + inner.len() + 1..].trim_start();
        inner
    } else {
        ""
    };
    if !rest.starts_with('(') {
        return None;
    }
    let params_inner = extract_balanced_paren_inner(rest, 0)?;
    let after_params = rest[1 + params_inner.len() + 1..].trim();
    let ret_ann = if after_params.is_empty() {
        None
    } else {
        let arrow_rest = after_params.strip_prefix("->")?;
        let trimmed = arrow_rest.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(trimmed)
    };
    Some((fn_name, type_params_inner, params_inner, ret_ann))
}

fn def_header_exprs_have_call<F>(
    type_params_inner: &str,
    params_inner: &str,
    ret_ann: Option<&str>,
    future_annotations: bool,
    mut has_bad_call: F,
) -> bool
where
    F: FnMut(&str) -> bool,
{
    if !type_params_inner.is_empty() && has_bad_call(type_params_inner) {
        return true;
    }
    for raw_param in split_top_level_args(params_inner) {
        let param = raw_param.trim();
        if param.is_empty() || param == "/" || param == "*" {
            continue;
        }
        let (decl, default_opt) = match find_top_level_assign(param) {
            Some((l, r)) => (l, Some(r)),
            None => (param, None),
        };
        if let Some(def_expr) = default_opt
            && has_bad_call(def_expr)
        {
            return true;
        }
        if !future_annotations
            && let Some((_pname, ann)) = decl.split_once(':')
            && has_bad_call(ann)
        {
            return true;
        }
    }
    if !future_annotations
        && let Some(ret) = ret_ann
        && has_bad_call(ret)
    {
        return true;
    }
    false
}

/// Shared module-scope fixture/plugin/binding scanner used by both `parse_module_fixtures_recursive`
/// (`strict_conftest_mode = true`) and `resolve_test_file_direct_fixture_imports`
/// (`strict_conftest_mode = false`).
#[allow(clippy::too_many_arguments)]
fn scan_module_level_fixture_bindings(
    root_canon: &Path,
    file_path: &Path,
    content: &str,
    pythonpath: &[String],
    active_stack: &mut HashSet<PathBuf>,
    memo: &mut LocalFixtureMemo,
    ctx: &mut FixtureScanCtx<'_>,
    outcome: &mut FixtureScanOutcome,
    depth: usize,
    strict_conftest_mode: bool,
    site_plugin_mode: bool,
    track_helpers_requested: bool,
    summary: &mut ConftestFixtureSummary,
) {
    let (site_module_bound_names, site_module_binding_counts) = if site_plugin_mode {
        let Some(pair) = collect_site_plugin_module_bindings(content) else {
            summary.dynamic_module_scope = true;
            summary.has_unresolved_wildcard_or_plugin = true;
            return;
        };
        pair
    } else {
        (HashSet::new(), HashMap::new())
    };
    let fixture_def_names: HashSet<String> = summary
        .defs
        .iter()
        .map(|d| d.binding_name.clone())
        .collect();
    let logical_lines = split_python_logical_lines(content);
    let mut tc_tracker = TypeCheckingTracker::default();
    let mut scope_tracker = ModuleScopeTracker::default();
    let mut fixture_bindings = FixtureDecoratorBindings::default();
    let mut module_imports: HashMap<String, (usize, String)> = HashMap::new();
    let mut stdlib_modules: HashSet<String> = HashSet::new();
    let mut stdlib_symbols: HashSet<String> = HashSet::new();
    let mut safe_stdlib_callables: HashSet<String> = HashSet::new();
    let mut pytest_modules: HashSet<String> = HashSet::new();
    let mut pytest_benign_symbols: HashSet<String> = HashSet::new();
    let mut pytest_hookimpl_aliases: HashSet<String> = HashSet::new();
    let mut dynamic_import_aliases: HashSet<String> = HashSet::new();
    let mut importlib_aliases: HashSet<String> = HashSet::new();
    let mut inspect_aliases: HashSet<String> = HashSet::new();
    let mut pydoc_aliases: HashSet<String> = HashSet::new();
    let mut pkgutil_aliases: HashSet<String> = HashSet::new();
    let mut mock_aliases: HashSet<String> = HashSet::new();
    let mut module_level_mutator_aliases: HashSet<String> = HashSet::new();
    let mut dynamic_exec_aliases: HashSet<String> = HashSet::new();
    let mut in_pytest_configure: Option<(usize, String)> = None;
    let mut active_local_symbol: Option<(usize, String)> = None;
    let mut local_symbols: HashMap<String, LocalSymbolBodyFacts> = HashMap::new();
    let mut startup_hook_seeds: Vec<(String, bool)> = Vec::new();
    let mut module_exec_exprs: Vec<String> = Vec::new();
    let mut module_exec_base_symbols: Vec<String> = Vec::new();
    let mut rebound_local_symbols: HashSet<String> = HashSet::new();
    let mut imported_mutating_helpers: HashSet<String> = HashSet::new();
    // Maps bound root identifier (e.g. `plugs` for `import plugs.mut_helper`, or `mh` for
    // `import plugs.mut_helper as mh` / `from plugs import mut_helper as mh`) to every `(dots, mod)`
    // imported under it so dotted `import pkg.sub` calls probe `pkg/sub.py`, not just `pkg/__init__.py`.
    let mut helper_imported_modules: HashMap<String, Vec<(usize, String)>> = HashMap::new();
    let mut saw_helper_cycle = false;
    let mut has_cyclic_wildcard_import = false;
    let mut in_site_startup_hook: Option<ActiveSiteStartupHook> = None;
    let mut main_guard_skip_stack: Vec<usize> = Vec::new();
    let mut class_body_stack: Vec<usize> = Vec::new();
    let mut class_def_skip: Option<usize> = None;
    let mut class_local_imports: HashMap<String, (usize, String)> = HashMap::new();
    let mut name_shadowed = false;
    let mut future_annotations = false;
    let mut pending_decorator_indent: Option<usize> = None;
    let mut pending_decorators: Vec<String> = Vec::new();
    let track_local_helpers = strict_conftest_mode && !site_plugin_mode && track_helpers_requested;
    let allow_bool_pm_getter = !(content.contains("bool")
        && (content.contains("get_plugin") || content.contains("getplugin"))
        && content_potentially_shadows_bool(&logical_lines));

    for (indent, stmt) in logical_lines {
        let code = stmt.trim();
        if code.is_empty() || tc_tracker.should_skip(indent, code) {
            continue;
        }
        while main_guard_skip_stack
            .last()
            .is_some_and(|&blk_indent| blk_indent >= indent)
        {
            main_guard_skip_stack.pop();
        }
        if !main_guard_skip_stack.is_empty() {
            continue;
        }
        if indent == 0 && !name_shadowed && is_main_guard_header(code) {
            in_pytest_configure = None;
            active_local_symbol = None;
            in_site_startup_hook = None;
            class_body_stack.clear();
            class_def_skip = None;
            class_local_imports.clear();
            if extract_header_inline_suite(code).is_none() {
                main_guard_skip_stack.push(indent);
            }
            continue;
        }
        // `pluginmanager.register(...)` (and `import_plugin`/`consider_*` or aliasing
        // `config.pluginmanager` into a helper variable) can appear inside `pytest_configure`
        // or any helper/hook body, so detect it everywhere outside `if TYPE_CHECKING:`.
        if contains_pluginmanager_register(code)
            || contains_non_readonly_pluginmanager_access_with_bool(code, allow_bool_pm_getter)
            || (site_plugin_mode && site_plugin_config_mutation_is_dynamic(code))
        {
            summary.dynamic_module_scope = true;
            summary.has_unresolved_wildcard_or_plugin = true;
        }
        if strict_conftest_mode
            && (contains_conftest_pluginmanager_access(code, allow_bool_pm_getter)
                || (site_plugin_mode && stmt_imports_or_accesses_conftest(code)))
        {
            summary.has_unresolved_package_fixture = true;
            summary.has_conftest_plugin_registration = true;
        }

        if let Some((cfg_indent, ref cfg_param)) = in_pytest_configure {
            if indent <= cfg_indent {
                in_pytest_configure = None;
            } else if pytest_configure_stmt_is_dynamic(code, cfg_param) {
                summary.dynamic_module_scope = true;
                summary.has_unresolved_wildcard_or_plugin = true;
                summary.has_dynamic_startup_hook = true;
            }
        }

        if let Some((sym_indent, ref sym_name)) = active_local_symbol {
            if indent <= sym_indent {
                active_local_symbol = None;
            } else if track_local_helpers {
                let facts = local_symbols.entry(sym_name.clone()).or_default();
                record_local_symbol_stmt_facts(
                    code,
                    &dynamic_import_aliases,
                    &importlib_aliases,
                    &dynamic_exec_aliases,
                    facts,
                );
            }
        }

        if let Some(ref mut hook_state) = in_site_startup_hook {
            if indent <= hook_state.indent {
                in_site_startup_hook = None;
            } else {
                let mod_scope = SitePluginModuleScope {
                    module_imports: &module_imports,
                    stdlib_modules: &stdlib_modules,
                    safe_stdlib_callables: &safe_stdlib_callables,
                    module_bound_names: &site_module_bound_names,
                    module_binding_counts: &site_module_binding_counts,
                };
                if site_plugin_startup_stmt_is_dynamic(
                    code,
                    hook_state,
                    future_annotations,
                    &dynamic_import_aliases,
                    &importlib_aliases,
                    &dynamic_exec_aliases,
                    &mod_scope,
                ) {
                    summary.dynamic_module_scope = true;
                    summary.has_unresolved_wildcard_or_plugin = true;
                    summary.has_dynamic_startup_hook = true;
                    if contains_dynamic_namespace_mutation(
                        code,
                        &dynamic_import_aliases,
                        &importlib_aliases,
                        &dynamic_exec_aliases,
                    ) || contains_scoped_reflective_attr(
                        code,
                        &inspect_aliases,
                        &importlib_aliases,
                        &pydoc_aliases,
                        &pkgutil_aliases,
                        &mock_aliases,
                    ) {
                        summary.has_conftest_plugin_registration = true;
                    }
                }
            }
        }

        let (is_decorated, active_decorators) = if code.starts_with('@') {
            if pending_decorator_indent != Some(indent) {
                pending_decorators.clear();
            }
            pending_decorator_indent = Some(indent);
            pending_decorators.push(code.to_owned());
            (false, Vec::new())
        } else if pending_decorator_indent.is_some_and(|d| indent <= d) {
            let matched = pending_decorator_indent == Some(indent);
            pending_decorator_indent = None;
            let decs = std::mem::take(&mut pending_decorators);
            (matched, if matched { decs } else { Vec::new() })
        } else {
            (false, Vec::new())
        };

        if !scope_tracker.step(indent, code) {
            if strict_conftest_mode && !class_body_stack.is_empty() {
                while class_body_stack.last().is_some_and(|&ci| ci >= indent) {
                    class_body_stack.pop();
                }
                if class_body_stack.is_empty() {
                    class_local_imports.clear();
                }
                if class_def_skip.is_some_and(|di| indent <= di) {
                    class_def_skip = None;
                }
                if !class_body_stack.is_empty()
                    && class_def_skip.is_none()
                    && !code.starts_with('@')
                {
                    let expr_risky = |expr: &str| {
                        contains_conftest_attr_access(expr)
                            || expr_uses_ident_set(expr, &module_level_mutator_aliases)
                            || contains_dynamic_namespace_mutation(
                                expr,
                                &dynamic_import_aliases,
                                &importlib_aliases,
                                &dynamic_exec_aliases,
                            )
                            || contains_scoped_reflective_attr(
                                expr,
                                &inspect_aliases,
                                &importlib_aliases,
                                &pydoc_aliases,
                                &pkgutil_aliases,
                                &mock_aliases,
                            )
                            || expr_has_non_benign_module_exec(
                                expr,
                                &stdlib_modules,
                                &stdlib_symbols,
                                &pytest_modules,
                                &pytest_benign_symbols,
                                &summary.known_non_fixture_values,
                                &fixture_bindings,
                            )
                    };
                    let decs_risky = active_decorators.iter().any(|d| {
                        contains_conftest_attr_access(d)
                            || expr_uses_ident_set(d, &module_level_mutator_aliases)
                            || contains_dynamic_namespace_mutation(
                                d,
                                &dynamic_import_aliases,
                                &importlib_aliases,
                                &dynamic_exec_aliases,
                            )
                            || contains_scoped_reflective_attr(
                                d,
                                &inspect_aliases,
                                &importlib_aliases,
                                &pydoc_aliases,
                                &pkgutil_aliases,
                                &mock_aliases,
                            )
                            || !is_benign_module_decorator(
                                d,
                                &stdlib_modules,
                                &stdlib_symbols,
                                &pytest_modules,
                                &pytest_benign_symbols,
                                &pytest_hookimpl_aliases,
                                &rebound_local_symbols,
                                &local_symbols,
                                &summary.known_non_fixture_values,
                                &fixture_bindings,
                            )
                    });
                    let mut check_class_part = |part: &str| -> bool {
                        if let Some(imp_risk) = scan_class_body_import_part(
                            part,
                            root_canon,
                            file_path,
                            pythonpath,
                            active_stack,
                            memo,
                            ctx,
                            outcome,
                            depth,
                            site_plugin_mode,
                            track_local_helpers,
                            &stdlib_modules,
                            &stdlib_symbols,
                            &pytest_modules,
                            &pytest_benign_symbols,
                            &pytest_hookimpl_aliases,
                            &mut class_local_imports,
                        ) {
                            return imp_risk;
                        }
                        if stmt_imports_or_accesses_conftest(part) {
                            return true;
                        }
                        if strip_python_string_literal(part).is_some() {
                            return false;
                        }
                        contains_conftest_attr_access(part)
                            || expr_uses_ident_set(part, &module_level_mutator_aliases)
                            || contains_dynamic_namespace_mutation(
                                part,
                                &dynamic_import_aliases,
                                &importlib_aliases,
                                &dynamic_exec_aliases,
                            )
                            || contains_scoped_reflective_attr(
                                part,
                                &inspect_aliases,
                                &importlib_aliases,
                                &pydoc_aliases,
                                &pkgutil_aliases,
                                &mock_aliases,
                            )
                            || stmt_mutates_imported_module_attr(
                                part,
                                &class_local_imports,
                                &stdlib_modules,
                                &pytest_modules,
                            )
                            || bare_stmt_has_non_benign_module_exec(
                                part,
                                &module_imports,
                                &stdlib_modules,
                                &stdlib_symbols,
                                &pytest_modules,
                                &pytest_benign_symbols,
                                &summary.known_non_fixture_values,
                                &fixture_bindings,
                            )
                    };
                    let mut class_exec_risk = false;
                    if code.starts_with("def ") || code.starts_with("async def ") {
                        class_exec_risk = decs_risky
                            || split_def_header_parts(code).is_none_or(|(_, tp, params, ret)| {
                                def_header_exprs_have_call(
                                    tp,
                                    params,
                                    ret,
                                    future_annotations,
                                    expr_risky,
                                )
                            });
                        if extract_def_inline_suite(code).is_none() {
                            class_def_skip = Some(indent);
                        }
                    } else if code.starts_with("class ") {
                        class_exec_risk = decs_risky
                            || class_header_has_non_benign_exec(
                                code,
                                &stdlib_modules,
                                &stdlib_symbols,
                                &pytest_modules,
                                &pytest_benign_symbols,
                                &rebound_local_symbols,
                                &local_symbols,
                                &summary.known_non_fixture_values,
                                &fixture_bindings,
                                track_local_helpers.then_some(&mut module_exec_base_symbols),
                            );
                        if let Some(suite) = extract_header_inline_suite(code) {
                            for raw in split_top_level_semicolons(suite) {
                                class_exec_risk |= check_class_part(raw.trim());
                            }
                        } else {
                            class_body_stack.push(indent);
                        }
                    } else {
                        if is_control_flow_header(code)
                            && let Some(colon_idx) = find_top_level_colon(code)
                        {
                            class_exec_risk |= expr_risky(&code[..colon_idx]);
                        }
                        for part in module_level_simple_stmts(code) {
                            class_exec_risk |= check_class_part(part);
                        }
                    }
                    if class_exec_risk {
                        summary.dynamic_module_scope = true;
                        summary.has_unresolved_wildcard_or_plugin = true;
                        summary.has_unresolved_package_fixture = true;
                        summary.has_conftest_plugin_registration = true;
                    }
                }
            }
            continue;
        }
        class_body_stack.clear();
        class_def_skip = None;
        class_local_imports.clear();

        // Inspect module-level `def`/`async def`/`class` headers.
        if code.starts_with("def ") || code.starts_with("async def ") {
            if let Some(fn_name) = extract_def_name(code) {
                if site_plugin_mode && is_site_plugin_startup_hook_name(fn_name) {
                    let decs_ok = !is_decorated
                        || active_decorators.iter().all(|d| {
                            !contains_conftest_attr_access(d)
                                && !expr_uses_ident_set(d, &module_level_mutator_aliases)
                                && !contains_dynamic_namespace_mutation(
                                    d,
                                    &dynamic_import_aliases,
                                    &importlib_aliases,
                                    &dynamic_exec_aliases,
                                )
                                && !contains_scoped_reflective_attr(
                                    d,
                                    &inspect_aliases,
                                    &importlib_aliases,
                                    &pydoc_aliases,
                                    &pkgutil_aliases,
                                    &mock_aliases,
                                )
                                && is_benign_site_plugin_hook_decorator(
                                    d,
                                    &pytest_modules,
                                    &pytest_benign_symbols,
                                    &pytest_hookimpl_aliases,
                                )
                        });
                    let mod_scope = SitePluginModuleScope {
                        module_imports: &module_imports,
                        stdlib_modules: &stdlib_modules,
                        safe_stdlib_callables: &safe_stdlib_callables,
                        module_bound_names: &site_module_bound_names,
                        module_binding_counts: &site_module_binding_counts,
                    };
                    let header_hook = ActiveSiteStartupHook {
                        indent,
                        hook_name: String::new(),
                        primary_param: String::new(),
                        shadowed_locals: HashSet::new(),
                        option_group_vars: HashSet::new(),
                    };
                    let maybe_hook_state = split_def_header_parts(code).and_then(
                        |(_, type_params, params_clean, ret_ann)| {
                            let hdr_clean = !def_header_exprs_have_call(
                                type_params,
                                params_clean,
                                ret_ann,
                                future_annotations,
                                |expr| {
                                    site_plugin_expr_has_unverified_call(
                                        expr,
                                        &header_hook,
                                        &mod_scope,
                                    )
                                },
                            );
                            hdr_clean
                                .then(|| {
                                    build_site_startup_hook_state(indent, fn_name, params_clean)
                                })
                                .flatten()
                        },
                    );
                    if let (true, Some(mut hook_state)) = (decs_ok, maybe_hook_state) {
                        if let Some(inline_suite) = extract_def_inline_suite(code) {
                            if site_plugin_startup_stmt_is_dynamic(
                                inline_suite,
                                &mut hook_state,
                                future_annotations,
                                &dynamic_import_aliases,
                                &importlib_aliases,
                                &dynamic_exec_aliases,
                                &mod_scope,
                            ) {
                                summary.dynamic_module_scope = true;
                                summary.has_unresolved_wildcard_or_plugin = true;
                                summary.has_dynamic_startup_hook = true;
                                if contains_dynamic_namespace_mutation(
                                    inline_suite,
                                    &dynamic_import_aliases,
                                    &importlib_aliases,
                                    &dynamic_exec_aliases,
                                ) || contains_scoped_reflective_attr(
                                    inline_suite,
                                    &inspect_aliases,
                                    &importlib_aliases,
                                    &pydoc_aliases,
                                    &pkgutil_aliases,
                                    &mock_aliases,
                                ) {
                                    summary.has_conftest_plugin_registration = true;
                                }
                            }
                        } else {
                            in_site_startup_hook = Some(hook_state);
                        }
                    } else {
                        summary.dynamic_module_scope = true;
                        summary.has_unresolved_wildcard_or_plugin = true;
                        summary.has_dynamic_startup_hook = true;
                        summary.has_conftest_plugin_registration = true;
                    }
                    summary.known_non_fixture_symbols.insert(fn_name.to_owned());
                } else if strict_conftest_mode && is_conftest_startup_hook_name(fn_name) {
                    // Benign, undecorated `def pytest_configure(config):` hooks (marker /
                    // filterwarnings registration via literal `addinivalue_line` calls) do not
                    // introduce module-scoped fixtures; every other construct (including
                    // f-strings, control flow, decorators, default expressions, or helper calls)
                    // fails closed and pins intra-file sharding.
                    //
                    // For cross-file `Package` WorkUnit grouping, ordinary `pytest_configure`
                    // bodies (e.g. `settings.configure(...)`, `django.setup()`, non-conftest
                    // `pluginmanager.register(..., name="...")`) cannot attach a `scope="package"`
                    // fixture to the enclosing `Package` collector unless they mutate the module
                    // namespace, call an unverified decorator/header expression, or register a
                    // `conftest.py` plugin. Dynamic `usefixtures` mutations still promote existing
                    // enclosing package roots into `autouse_package_roots`.
                    // Inspect header decorators/defaults and inline/indented body once via shared
                    // startup-hook logic for both `pytest_configure` and other startup hooks.
                    let is_pytest_configure = fn_name == "pytest_configure";
                    let simple_param = if is_pytest_configure {
                        extract_simple_pytest_configure_param(code)
                    } else {
                        None
                    };
                    if is_decorated
                        && !active_decorators.iter().all(|d| {
                            !contains_conftest_attr_access(d)
                                && !expr_uses_ident_set(d, &module_level_mutator_aliases)
                                && !contains_dynamic_namespace_mutation(
                                    d,
                                    &dynamic_import_aliases,
                                    &importlib_aliases,
                                    &dynamic_exec_aliases,
                                )
                                && !contains_scoped_reflective_attr(
                                    d,
                                    &inspect_aliases,
                                    &importlib_aliases,
                                    &pydoc_aliases,
                                    &pkgutil_aliases,
                                    &mock_aliases,
                                )
                                && is_benign_site_plugin_hook_decorator(
                                    d,
                                    &pytest_modules,
                                    &pytest_benign_symbols,
                                    &pytest_hookimpl_aliases,
                                )
                        })
                    {
                        summary.has_unresolved_package_fixture = true;
                        summary.has_conftest_plugin_registration = true;
                    }
                    if simple_param.is_none()
                        && split_def_header_parts(code).is_none_or(
                            |(_, type_params, params_clean, ret_ann)| {
                                def_header_exprs_have_call(
                                    type_params,
                                    params_clean,
                                    ret_ann,
                                    future_annotations,
                                    |expr| {
                                        expr_has_non_benign_call(
                                            expr,
                                            &stdlib_modules,
                                            &stdlib_symbols,
                                            &pytest_modules,
                                            &pytest_benign_symbols,
                                            &summary.known_non_fixture_values,
                                            &fixture_bindings,
                                        )
                                    },
                                )
                            },
                        )
                    {
                        summary.has_unresolved_package_fixture = true;
                        summary.has_conftest_plugin_registration = true;
                    }
                    let inline_suite = extract_def_inline_suite(code);
                    if is_pytest_configure
                        && !is_decorated
                        && let Some(cfg_param) = simple_param
                    {
                        if let Some(suite) = inline_suite {
                            if pytest_configure_stmt_is_dynamic(suite, &cfg_param) {
                                summary.dynamic_module_scope = true;
                                summary.has_unresolved_wildcard_or_plugin = true;
                                summary.has_dynamic_startup_hook = true;
                            }
                        } else {
                            in_pytest_configure = Some((indent, cfg_param));
                        }
                    } else {
                        summary.dynamic_module_scope = true;
                        summary.has_unresolved_wildcard_or_plugin = true;
                        summary.has_dynamic_startup_hook = true;
                    }
                    startup_hook_seeds.push((fn_name.to_owned(), false));
                    summary.known_non_fixture_symbols.insert(fn_name.to_owned());
                } else if strict_conftest_mode
                    && !site_plugin_mode
                    && is_conftest_pre_collection_hook_name(fn_name)
                {
                    startup_hook_seeds.push((fn_name.to_owned(), true));
                    summary.known_non_fixture_symbols.insert(fn_name.to_owned());
                } else if strict_conftest_mode && fn_name == "__getattr__" {
                    summary.dynamic_module_scope = true;
                    summary.has_unresolved_wildcard_or_plugin = true;
                    summary.has_unresolved_package_fixture = true;
                    summary.has_conftest_plugin_registration = true;
                } else if is_module_hook_name(fn_name) {
                    summary.dynamic_module_scope = true;
                    summary.dynamic_package_scope = true;
                    summary.local_dynamic_package_scope = true;
                } else if !fixture_def_names.contains(fn_name) {
                    if fn_name == "__name__" {
                        name_shadowed = true;
                    }
                    summary.known_non_fixture_symbols.insert(fn_name.to_owned());
                }
                if strict_conftest_mode
                    && !(site_plugin_mode && is_site_plugin_startup_hook_name(fn_name))
                    && (active_decorators.iter().any(|d| {
                        contains_conftest_attr_access(d)
                            || expr_uses_ident_set(d, &module_level_mutator_aliases)
                            || contains_dynamic_namespace_mutation(
                                d,
                                &dynamic_import_aliases,
                                &importlib_aliases,
                                &dynamic_exec_aliases,
                            )
                            || contains_scoped_reflective_attr(
                                d,
                                &inspect_aliases,
                                &importlib_aliases,
                                &pydoc_aliases,
                                &pkgutil_aliases,
                                &mock_aliases,
                            )
                            || !is_benign_module_decorator(
                                d,
                                &stdlib_modules,
                                &stdlib_symbols,
                                &pytest_modules,
                                &pytest_benign_symbols,
                                &pytest_hookimpl_aliases,
                                &rebound_local_symbols,
                                &local_symbols,
                                &summary.known_non_fixture_values,
                                &fixture_bindings,
                            )
                    }) || split_def_header_parts(code).is_none_or(|(_, tp, params, ret)| {
                        def_header_exprs_have_call(tp, params, ret, future_annotations, |expr| {
                            contains_conftest_attr_access(expr)
                                || expr_uses_ident_set(expr, &module_level_mutator_aliases)
                                || contains_dynamic_namespace_mutation(
                                    expr,
                                    &dynamic_import_aliases,
                                    &importlib_aliases,
                                    &dynamic_exec_aliases,
                                )
                                || contains_scoped_reflective_attr(
                                    expr,
                                    &inspect_aliases,
                                    &importlib_aliases,
                                    &pydoc_aliases,
                                    &pkgutil_aliases,
                                    &mock_aliases,
                                )
                                || expr_has_non_benign_module_exec(
                                    expr,
                                    &stdlib_modules,
                                    &stdlib_symbols,
                                    &pytest_modules,
                                    &pytest_benign_symbols,
                                    &summary.known_non_fixture_values,
                                    &fixture_bindings,
                                )
                        })
                    }))
                {
                    summary.dynamic_module_scope = true;
                    summary.has_unresolved_wildcard_or_plugin = true;
                    summary.has_unresolved_package_fixture = true;
                    summary.has_conftest_plugin_registration = true;
                }
                clear_shadowed_benign_alias(
                    fn_name,
                    &mut stdlib_modules,
                    &mut stdlib_symbols,
                    &mut safe_stdlib_callables,
                    &mut pytest_modules,
                    &mut pytest_benign_symbols,
                    &mut pytest_hookimpl_aliases,
                    &mut summary.known_non_fixture_values,
                    &mut fixture_bindings,
                    false,
                );
                if track_local_helpers {
                    let facts = local_symbols.entry(fn_name.to_owned()).or_default();
                    for dec in &active_decorators {
                        record_local_symbol_expr_facts(
                            dec,
                            &dynamic_import_aliases,
                            &importlib_aliases,
                            &dynamic_exec_aliases,
                            facts,
                        );
                    }
                    if let Some((_, tp, params, ret)) = split_def_header_parts(code) {
                        record_local_symbol_expr_facts(
                            tp,
                            &dynamic_import_aliases,
                            &importlib_aliases,
                            &dynamic_exec_aliases,
                            facts,
                        );
                        record_local_symbol_expr_facts(
                            params,
                            &dynamic_import_aliases,
                            &importlib_aliases,
                            &dynamic_exec_aliases,
                            facts,
                        );
                        if let Some(r) = ret {
                            record_local_symbol_expr_facts(
                                r,
                                &dynamic_import_aliases,
                                &importlib_aliases,
                                &dynamic_exec_aliases,
                                facts,
                            );
                        }
                    }
                    if let Some(suite) = extract_def_inline_suite(code) {
                        record_local_symbol_stmt_facts(
                            suite,
                            &dynamic_import_aliases,
                            &importlib_aliases,
                            &dynamic_exec_aliases,
                            facts,
                        );
                    } else {
                        active_local_symbol = Some((indent, fn_name.to_owned()));
                    }
                }
            }
            continue;
        }
        if code.starts_with("class ") {
            if strict_conftest_mode {
                let mut cls_risk = active_decorators.iter().any(|d| {
                    contains_conftest_attr_access(d)
                        || expr_uses_ident_set(d, &module_level_mutator_aliases)
                        || contains_dynamic_namespace_mutation(
                            d,
                            &dynamic_import_aliases,
                            &importlib_aliases,
                            &dynamic_exec_aliases,
                        )
                        || contains_scoped_reflective_attr(
                            d,
                            &inspect_aliases,
                            &importlib_aliases,
                            &pydoc_aliases,
                            &pkgutil_aliases,
                            &mock_aliases,
                        )
                        || !is_benign_module_decorator(
                            d,
                            &stdlib_modules,
                            &stdlib_symbols,
                            &pytest_modules,
                            &pytest_benign_symbols,
                            &pytest_hookimpl_aliases,
                            &rebound_local_symbols,
                            &local_symbols,
                            &summary.known_non_fixture_values,
                            &fixture_bindings,
                        )
                }) || class_header_has_non_benign_exec(
                    code,
                    &stdlib_modules,
                    &stdlib_symbols,
                    &pytest_modules,
                    &pytest_benign_symbols,
                    &rebound_local_symbols,
                    &local_symbols,
                    &summary.known_non_fixture_values,
                    &fixture_bindings,
                    track_local_helpers.then_some(&mut module_exec_base_symbols),
                );
                if let Some(suite) = extract_header_inline_suite(code) {
                    let mut inline_imports: HashMap<String, (usize, String)> = HashMap::new();
                    for raw in split_top_level_semicolons(suite) {
                        let part = raw.trim();
                        if let Some(imp_risk) = scan_class_body_import_part(
                            part,
                            root_canon,
                            file_path,
                            pythonpath,
                            active_stack,
                            memo,
                            ctx,
                            outcome,
                            depth,
                            site_plugin_mode,
                            track_local_helpers,
                            &stdlib_modules,
                            &stdlib_symbols,
                            &pytest_modules,
                            &pytest_benign_symbols,
                            &pytest_hookimpl_aliases,
                            &mut inline_imports,
                        ) {
                            cls_risk |= imp_risk;
                            continue;
                        }
                        if stmt_imports_or_accesses_conftest(part) {
                            cls_risk = true;
                            continue;
                        }
                        if strip_python_string_literal(part).is_some() {
                            continue;
                        }
                        if contains_conftest_attr_access(part)
                            || expr_uses_ident_set(part, &module_level_mutator_aliases)
                            || contains_dynamic_namespace_mutation(
                                part,
                                &dynamic_import_aliases,
                                &importlib_aliases,
                                &dynamic_exec_aliases,
                            )
                            || contains_scoped_reflective_attr(
                                part,
                                &inspect_aliases,
                                &importlib_aliases,
                                &pydoc_aliases,
                                &pkgutil_aliases,
                                &mock_aliases,
                            )
                            || stmt_mutates_imported_module_attr(
                                part,
                                &inline_imports,
                                &stdlib_modules,
                                &pytest_modules,
                            )
                            || bare_stmt_has_non_benign_module_exec(
                                part,
                                &module_imports,
                                &stdlib_modules,
                                &stdlib_symbols,
                                &pytest_modules,
                                &pytest_benign_symbols,
                                &summary.known_non_fixture_values,
                                &fixture_bindings,
                            )
                        {
                            cls_risk = true;
                        }
                    }
                } else {
                    class_body_stack.push(indent);
                    class_def_skip = None;
                }
                if cls_risk {
                    summary.dynamic_module_scope = true;
                    summary.has_unresolved_wildcard_or_plugin = true;
                    summary.has_unresolved_package_fixture = true;
                    summary.has_conftest_plugin_registration = true;
                }
            }
            if let Some((cls_name, _)) = parse_class_header(code) {
                clear_shadowed_benign_alias(
                    &cls_name,
                    &mut stdlib_modules,
                    &mut stdlib_symbols,
                    &mut safe_stdlib_callables,
                    &mut pytest_modules,
                    &mut pytest_benign_symbols,
                    &mut pytest_hookimpl_aliases,
                    &mut summary.known_non_fixture_values,
                    &mut fixture_bindings,
                    false,
                );
                if cls_name == "__name__" {
                    name_shadowed = true;
                }
                if track_local_helpers {
                    let facts = local_symbols.entry(cls_name.clone()).or_default();
                    for dec in &active_decorators {
                        record_local_symbol_expr_facts(
                            dec,
                            &dynamic_import_aliases,
                            &importlib_aliases,
                            &dynamic_exec_aliases,
                            facts,
                        );
                    }
                    let hdr = find_top_level_colon(code).map_or(code, |c| &code[..c]);
                    record_local_symbol_expr_facts(
                        hdr,
                        &dynamic_import_aliases,
                        &importlib_aliases,
                        &dynamic_exec_aliases,
                        facts,
                    );
                    if let Some(suite) = extract_header_inline_suite(code) {
                        record_local_symbol_stmt_facts(
                            suite,
                            &dynamic_import_aliases,
                            &importlib_aliases,
                            &dynamic_exec_aliases,
                            facts,
                        );
                    } else {
                        active_local_symbol = Some((indent, cls_name.clone()));
                    }
                }
                summary.known_non_fixture_symbols.insert(cls_name);
            }
            continue;
        }

        if strict_conftest_mode
            && is_control_flow_header(code)
            && let Some(colon_idx) = find_top_level_colon(code)
        {
            let hdr = &code[..colon_idx];
            if contains_conftest_attr_access(hdr)
                || expr_uses_ident_set(hdr, &module_level_mutator_aliases)
                || contains_dynamic_namespace_mutation(
                    hdr,
                    &dynamic_import_aliases,
                    &importlib_aliases,
                    &dynamic_exec_aliases,
                )
                || contains_scoped_reflective_attr(
                    hdr,
                    &inspect_aliases,
                    &importlib_aliases,
                    &pydoc_aliases,
                    &pkgutil_aliases,
                    &mock_aliases,
                )
                || expr_has_non_benign_module_exec(
                    hdr,
                    &stdlib_modules,
                    &stdlib_symbols,
                    &pytest_modules,
                    &pytest_benign_symbols,
                    &summary.known_non_fixture_values,
                    &fixture_bindings,
                )
            {
                summary.dynamic_module_scope = true;
                summary.has_unresolved_wildcard_or_plugin = true;
                summary.has_unresolved_package_fixture = true;
                summary.has_conftest_plugin_registration = true;
            }
        }

        for part in module_level_simple_stmts(code) {
            let is_import_stmt = starts_with_py_keyword(part, "import").is_some()
                || starts_with_py_keyword(part, "from").is_some();
            if !is_import_stmt {
                let is_mutator_alias_use = expr_uses_ident_set(part, &module_level_mutator_aliases);
                let is_ns_mut = is_mutator_alias_use
                    || (strict_conftest_mode && contains_conftest_attr_access(part))
                    || contains_dynamic_namespace_mutation(
                        part,
                        &dynamic_import_aliases,
                        &importlib_aliases,
                        &dynamic_exec_aliases,
                    )
                    || contains_scoped_reflective_attr(
                        part,
                        &inspect_aliases,
                        &importlib_aliases,
                        &pydoc_aliases,
                        &pkgutil_aliases,
                        &mock_aliases,
                    );
                if is_ns_mut || contains_pluginmanager_register(part) {
                    summary.dynamic_module_scope = true;
                    summary.has_unresolved_wildcard_or_plugin = true;
                    if is_ns_mut {
                        summary.has_unresolved_package_fixture = true;
                        if strict_conftest_mode {
                            summary.has_conftest_plugin_registration = true;
                        }
                        for (lhs, _) in extract_top_level_assignment_pairs(part) {
                            if track_local_helpers {
                                summary.mutating_helper_symbols.insert(lhs.clone());
                            }
                            dynamic_exec_aliases.insert(lhs);
                        }
                    }
                    if contains_conftest_pluginmanager_access(part, allow_bool_pm_getter) {
                        summary.has_unresolved_package_fixture = true;
                        summary.has_conftest_plugin_registration = true;
                    }
                    continue;
                }
            }

            if is_pytest_plugins_mutation(part) {
                summary.has_unresolved_wildcard_or_plugin = true;
                summary.dynamic_module_scope = true;
                summary.has_dynamic_startup_hook = true;
                summary.has_conftest_plugin_registration = true;
                continue;
            }

            // Track `import <mod> [as <alias>]`.
            if part.starts_with("import ") {
                let _ = update_fixture_bindings_from_stmt(part, &mut fixture_bindings);
                for (alias, mod_name) in parse_import_stmt_aliases(part) {
                    if alias == "__name__" {
                        name_shadowed = true;
                    }
                    rebound_local_symbols.insert(alias.clone());
                    let top_pkg = mod_name.split('.').next().unwrap_or("");
                    let keep_fx_mod = matches!(
                        mod_name.as_str(),
                        "pytest" | "pytest_asyncio" | "anyio" | "_pytest.fixtures" | "functools"
                    );
                    clear_shadowed_benign_alias(
                        &alias,
                        &mut stdlib_modules,
                        &mut stdlib_symbols,
                        &mut safe_stdlib_callables,
                        &mut pytest_modules,
                        &mut pytest_benign_symbols,
                        &mut pytest_hookimpl_aliases,
                        &mut summary.known_non_fixture_values,
                        &mut fixture_bindings,
                        keep_fx_mod,
                    );
                    if strict_conftest_mode && is_conftest_module_name(&mod_name) {
                        summary.dynamic_module_scope = true;
                        summary.has_unresolved_wildcard_or_plugin = true;
                        summary.has_unresolved_package_fixture = true;
                        summary.has_conftest_plugin_registration = true;
                    }
                    if strict_conftest_mode
                        && scan_imported_module_for_conftest_reg(
                            root_canon,
                            file_path,
                            pythonpath,
                            active_stack,
                            memo,
                            ctx,
                            outcome,
                            depth,
                            site_plugin_mode,
                            track_local_helpers,
                            0,
                            &mod_name,
                        )
                    {
                        summary.has_conftest_plugin_registration = true;
                    }
                    if top_pkg == "builtins"
                        || is_unconditional_mutating_stdlib_import(top_pkg, &mod_name)
                    {
                        if track_local_helpers {
                            imported_mutating_helpers.insert(alias.clone());
                        }
                        if top_pkg == "importlib" {
                            importlib_aliases.insert(alias.clone());
                        }
                    } else if top_pkg == "importlib" {
                        importlib_aliases.insert(alias.clone());
                    } else if top_pkg == "pytest" || top_pkg == "_pytest" {
                        if (mod_name == "_pytest.monkeypatch"
                            || mod_name.starts_with("_pytest.monkeypatch."))
                            && alias != "_pytest"
                        {
                            if track_local_helpers {
                                imported_mutating_helpers.insert(alias.clone());
                            }
                            module_level_mutator_aliases.insert(alias.clone());
                        } else {
                            pytest_modules.insert(alias.clone());
                        }
                    } else if is_known_non_fixture_module_root(top_pkg)
                        && !is_dynamic_stdlib_module(top_pkg)
                    {
                        stdlib_modules.insert(alias.clone());
                    }
                    match top_pkg {
                        "inspect" => {
                            inspect_aliases.insert(alias.clone());
                        }
                        "pydoc" => {
                            pydoc_aliases.insert(alias.clone());
                        }
                        "pkgutil" => {
                            pkgutil_aliases.insert(alias.clone());
                        }
                        "unittest" | "mock" => {
                            mock_aliases.insert(alias.clone());
                        }
                        _ => {}
                    }
                    if track_local_helpers && !should_skip_helper_module_probe(0, &mod_name) {
                        let root_ident = alias.split('.').next().unwrap_or(&alias);
                        let entry = helper_imported_modules
                            .entry(root_ident.to_owned())
                            .or_default();
                        let pair = (0usize, mod_name.clone());
                        if !entry.contains(&pair) {
                            entry.push(pair);
                        }
                    }
                    module_imports.insert(alias, (0, mod_name));
                }
                continue;
            }

            // Track `from <mod> import ...`.
            if let Some((dots, mod_name, items)) = parse_from_import_stmt(part) {
                let _ = update_fixture_bindings_from_stmt(part, &mut fixture_bindings);
                if let ParsedFromImportItems::Named(ref pairs) = items {
                    let top_for_clear = mod_name.split('.').next().unwrap_or("");
                    let keep_fx_from = dots == 0
                        && matches!(
                            top_for_clear,
                            "pytest" | "_pytest" | "pytest_asyncio" | "anyio" | "functools"
                        );
                    for (_, alias) in pairs {
                        rebound_local_symbols.insert(alias.clone());
                        clear_shadowed_benign_alias(
                            alias,
                            &mut stdlib_modules,
                            &mut stdlib_symbols,
                            &mut safe_stdlib_callables,
                            &mut pytest_modules,
                            &mut pytest_benign_symbols,
                            &mut pytest_hookimpl_aliases,
                            &mut summary.known_non_fixture_values,
                            &mut fixture_bindings,
                            keep_fx_from,
                        );
                    }
                    if pairs.iter().any(|(_, alias)| alias == "__name__") {
                        name_shadowed = true;
                    }
                    if pairs.iter().any(|(_, alias)| is_module_hook_name(alias)) {
                        summary.dynamic_module_scope = true;
                        summary.dynamic_package_scope = true;
                        summary.local_dynamic_package_scope = true;
                    }
                    if strict_conftest_mode
                        && pairs
                            .iter()
                            .any(|(orig, _)| orig.eq_ignore_ascii_case("conftest"))
                    {
                        summary.dynamic_module_scope = true;
                        summary.has_unresolved_wildcard_or_plugin = true;
                        summary.has_unresolved_package_fixture = true;
                        summary.has_conftest_plugin_registration = true;
                    }
                    if strict_conftest_mode
                        && pairs
                            .iter()
                            .any(|(_, alias)| is_conftest_startup_hook_name(alias))
                    {
                        summary.dynamic_module_scope = true;
                        summary.has_unresolved_wildcard_or_plugin = true;
                        summary.has_dynamic_startup_hook = true;
                    }
                } else {
                    name_shadowed = true;
                }
                if dots == 0 {
                    let top_pkg = mod_name.split('.').next().unwrap_or("");
                    if mod_name == "__future__"
                        && let ParsedFromImportItems::Named(ref pairs) = items
                        && pairs.iter().any(|(orig, _)| orig == "annotations")
                    {
                        future_annotations = true;
                    }
                    if is_unconditional_mutating_stdlib_import(top_pkg, &mod_name) {
                        match items {
                            ParsedFromImportItems::Wildcard if track_local_helpers => {
                                summary.dynamic_module_scope = true;
                                summary.has_unresolved_wildcard_or_plugin = true;
                                summary.has_unresolved_package_fixture = true;
                                summary.has_conftest_plugin_registration = true;
                            }
                            ParsedFromImportItems::Named(pairs) => {
                                for (_orig, alias) in pairs {
                                    if track_local_helpers {
                                        imported_mutating_helpers.insert(alias.clone());
                                    }
                                    dynamic_exec_aliases.insert(alias);
                                }
                            }
                            ParsedFromImportItems::Wildcard => {}
                        }
                        continue;
                    }
                    if top_pkg == "pytest" || top_pkg == "_pytest" {
                        match items {
                            ParsedFromImportItems::Wildcard if track_local_helpers => {
                                summary.dynamic_module_scope = true;
                                summary.has_unresolved_wildcard_or_plugin = true;
                                summary.has_unresolved_package_fixture = true;
                                summary.has_conftest_plugin_registration = true;
                            }
                            ParsedFromImportItems::Named(pairs) => {
                                for (orig, alias) in pairs {
                                    if is_reflective_pytest_symbol(&mod_name, &orig) {
                                        if track_local_helpers {
                                            imported_mutating_helpers.insert(alias.clone());
                                        }
                                        module_level_mutator_aliases.insert(alias.clone());
                                        dynamic_exec_aliases.insert(alias);
                                        continue;
                                    }
                                    if is_benign_pytest_attr(&orig) {
                                        pytest_benign_symbols.insert(alias.clone());
                                    }
                                    if matches!(
                                        orig.as_str(),
                                        "hookimpl"
                                            | "tryfirst"
                                            | "trylast"
                                            | "optionalhook"
                                            | "hookwrapper"
                                    ) {
                                        pytest_hookimpl_aliases.insert(alias.clone());
                                    }
                                    summary.known_non_fixture_symbols.insert(alias);
                                }
                            }
                            ParsedFromImportItems::Wildcard => {}
                        }
                        continue;
                    }
                    if is_reflective_stdlib_module(top_pkg) {
                        match items {
                            ParsedFromImportItems::Wildcard if track_local_helpers => {
                                summary.dynamic_module_scope = true;
                                summary.has_unresolved_wildcard_or_plugin = true;
                                summary.has_unresolved_package_fixture = true;
                                summary.has_conftest_plugin_registration = true;
                            }
                            ParsedFromImportItems::Named(ref pairs) => {
                                for (orig, alias) in pairs {
                                    if is_reflective_stdlib_symbol(top_pkg, orig) {
                                        if track_local_helpers {
                                            imported_mutating_helpers.insert(alias.clone());
                                        }
                                        if top_pkg == "importlib" && orig == "import_module" {
                                            dynamic_import_aliases.insert(alias.clone());
                                        } else if (top_pkg == "sys" && orig == "modules")
                                            || matches!(top_pkg, "unittest" | "mock")
                                        {
                                            module_level_mutator_aliases.insert(alias.clone());
                                            dynamic_exec_aliases.insert(alias.clone());
                                        } else {
                                            dynamic_exec_aliases.insert(alias.clone());
                                        }
                                    } else if mod_name == "unittest" && orig == "mock" {
                                        mock_aliases.insert(alias.clone());
                                    }
                                }
                            }
                            ParsedFromImportItems::Wildcard => {}
                        }
                        if matches!(top_pkg, "importlib" | "builtins" | "pkgutil") {
                            continue;
                        }
                    }
                    if is_known_non_fixture_module_root(top_pkg)
                        && !is_sqlalchemy_testing_import(&mod_name, &items)
                    {
                        if !is_dynamic_stdlib_module(top_pkg)
                            && let ParsedFromImportItems::Named(pairs) = items
                        {
                            for (orig, alias) in pairs {
                                if is_reflective_stdlib_symbol(top_pkg, &orig)
                                    || (mod_name == "unittest" && orig == "mock")
                                {
                                    continue;
                                }
                                if is_pure_stdlib_module_call(&mod_name, &orig)
                                    || (mod_name == "warnings"
                                        && matches!(
                                            orig.as_str(),
                                            "filterwarnings" | "simplefilter" | "warn"
                                        ))
                                {
                                    safe_stdlib_callables.insert(alias.clone());
                                }
                                stdlib_symbols.insert(alias.clone());
                                summary.known_non_fixture_symbols.insert(alias);
                            }
                        }
                        continue;
                    }
                }

                // Check whether any `from <pkg> import <submod> [as alias]` imports a submodule
                // directly (including namespace packages `from . import fixture_helpers` where
                // `__init__.py` does not exist).
                let resolved_mod = resolve_module_file_with_cache(
                    root_canon,
                    file_path,
                    dots,
                    &mod_name,
                    pythonpath,
                    ctx.shared,
                    ctx.recorder.as_deref_mut(),
                );
                if let Some(target) = resolved_mod {
                    let (sub, child_out) = parse_module_fixtures_recursive_inner(
                        root_canon,
                        &target,
                        pythonpath,
                        active_stack,
                        memo,
                        ctx,
                        depth + 1,
                        site_plugin_mode,
                        track_local_helpers,
                    );
                    outcome.merge_child(child_out);
                    match items {
                        ParsedFromImportItems::Wildcard => {
                            summary.dynamic_module_scope |= sub.dynamic_module_scope;
                            summary.dynamic_package_scope |= sub.dynamic_package_scope;
                            summary.local_dynamic_package_scope |= sub.local_dynamic_package_scope;
                            summary.has_dynamic_scope |= sub.has_dynamic_scope;
                            summary.local_has_dynamic_scope |= sub.local_has_dynamic_scope;
                            summary.dynamic_class_scope |= sub.dynamic_class_scope;
                            summary.has_unresolved_wildcard_or_plugin |=
                                sub.has_unresolved_wildcard_or_plugin;
                            summary.has_unresolved_package_fixture |=
                                sub.has_unresolved_package_fixture;
                            summary.has_conftest_plugin_registration |=
                                sub.has_conftest_plugin_registration;
                            summary.has_dynamic_startup_hook |= sub.has_dynamic_startup_hook;
                            summary
                                .unresolved_imported_names
                                .extend(sub.unresolved_imported_names);
                            summary
                                .unresolved_package_names
                                .extend(sub.unresolved_package_names);
                            summary
                                .known_non_fixture_symbols
                                .extend(sub.known_non_fixture_symbols);
                            summary
                                .known_non_fixture_values
                                .extend(sub.known_non_fixture_values);
                            if track_local_helpers {
                                if sub.is_cycle_placeholder {
                                    has_cyclic_wildcard_import = true;
                                }
                                if sub.is_cycle_placeholder || sub.hit_import_cycle {
                                    saw_helper_cycle = true;
                                }
                                imported_mutating_helpers
                                    .extend(sub.mutating_helper_symbols.iter().cloned());
                            }
                            summary.defs.extend(sub.defs);
                        }
                        ParsedFromImportItems::Named(pairs) => {
                            let target_can_have_submods = can_module_have_submodules(
                                root_canon,
                                file_path,
                                dots,
                                &mod_name,
                                &target,
                                pythonpath,
                                ctx.shared,
                                ctx.recorder.as_deref_mut(),
                            );
                            summary.has_conftest_plugin_registration |=
                                sub.has_conftest_plugin_registration;
                            if track_local_helpers
                                && (sub.is_cycle_placeholder || sub.hit_import_cycle)
                            {
                                saw_helper_cycle = true;
                            }
                            for (orig, alias) in pairs {
                                if track_local_helpers
                                    && (sub.is_cycle_placeholder
                                        || sub.mutating_helper_symbols.contains(&orig))
                                {
                                    imported_mutating_helpers.insert(alias.clone());
                                }
                                if strict_conftest_mode
                                    && (is_conftest_startup_hook_name(&alias)
                                        || (!site_plugin_mode
                                            && is_conftest_pre_collection_hook_name(&alias)))
                                {
                                    summary.has_unresolved_package_fixture |=
                                        sub.has_unresolved_package_fixture;
                                    summary.has_dynamic_startup_hook |=
                                        sub.has_dynamic_startup_hook;
                                    if !site_plugin_mode
                                        && is_conftest_pre_collection_hook_name(&alias)
                                    {
                                        summary.dynamic_module_scope |= sub.dynamic_module_scope;
                                        summary.has_unresolved_wildcard_or_plugin |=
                                            sub.has_unresolved_wildcard_or_plugin;
                                    }
                                    // If the imported function wasn't recognized as a startup /
                                    // pre-collection hook under its original name (e.g.
                                    // `from helpers import init as pytest_configure`), we did not
                                    // inspect it as a hook; fail closed.
                                    if !(is_conftest_startup_hook_name(&orig)
                                        || (!site_plugin_mode
                                            && is_conftest_pre_collection_hook_name(&orig)))
                                    {
                                        summary.has_unresolved_package_fixture = true;
                                        summary.has_conftest_plugin_registration = true;
                                        if !site_plugin_mode
                                            && is_conftest_pre_collection_hook_name(&alias)
                                        {
                                            summary.dynamic_module_scope = true;
                                            summary.has_unresolved_wildcard_or_plugin = true;
                                        }
                                    }
                                }
                                if import_named_fixture_binding(
                                    &orig,
                                    &alias,
                                    &sub,
                                    &mut summary.defs,
                                ) {
                                    continue;
                                }
                                if target_can_have_submods {
                                    let child_mod = if mod_name.is_empty() {
                                        orig.clone()
                                    } else {
                                        format!("{mod_name}.{orig}")
                                    };
                                    if resolve_module_file_with_cache(
                                        root_canon,
                                        file_path,
                                        dots,
                                        &child_mod,
                                        pythonpath,
                                        ctx.shared,
                                        ctx.recorder.as_deref_mut(),
                                    )
                                    .is_some()
                                    {
                                        if strict_conftest_mode
                                            && scan_imported_module_for_conftest_reg(
                                                root_canon,
                                                file_path,
                                                pythonpath,
                                                active_stack,
                                                memo,
                                                ctx,
                                                outcome,
                                                depth,
                                                site_plugin_mode,
                                                track_local_helpers,
                                                dots,
                                                &child_mod,
                                            )
                                        {
                                            summary.has_conftest_plugin_registration = true;
                                        }
                                        if track_local_helpers {
                                            let entry = helper_imported_modules
                                                .entry(alias.clone())
                                                .or_default();
                                            let pair = (dots, child_mod.clone());
                                            if !entry.contains(&pair) {
                                                entry.push(pair);
                                            }
                                        }
                                        module_imports.insert(alias, (dots, child_mod));
                                        continue;
                                    }
                                }
                                if sub.unresolved_imported_names.contains(&orig)
                                    || sub.has_unresolved_wildcard_or_plugin
                                    || sub.dynamic_module_scope
                                    || sub.dynamic_package_scope
                                    || sub.has_dynamic_scope
                                    || sub.dynamic_class_scope
                                {
                                    if sub.unresolved_package_names.contains(&orig)
                                        || sub.has_unresolved_package_fixture
                                        || sub.local_dynamic_package_scope
                                        || sub.local_has_dynamic_scope
                                        || !sub.known_non_fixture_symbols.contains(&orig)
                                    {
                                        summary.unresolved_package_names.insert(alias.clone());
                                    }
                                    summary.unresolved_imported_names.insert(alias);
                                    summary.dynamic_module_scope = true;
                                } else if sub.known_non_fixture_symbols.contains(&orig) {
                                    summary.known_non_fixture_symbols.insert(alias.clone());
                                    if sub.known_non_fixture_values.contains(&orig) {
                                        summary.known_non_fixture_values.insert(alias);
                                    }
                                }
                            }
                        }
                    }
                } else {
                    match items {
                        ParsedFromImportItems::Wildcard => {
                            summary.has_unresolved_wildcard_or_plugin = true;
                            summary.has_unresolved_package_fixture = true;
                            summary.has_conftest_plugin_registration = true;
                            summary.dynamic_module_scope = true;
                        }
                        ParsedFromImportItems::Named(pairs) => {
                            let mut saw_unresolved_symbol = false;
                            for (orig, alias) in pairs {
                                if strict_conftest_mode
                                    && (is_conftest_startup_hook_name(&alias)
                                        || (!site_plugin_mode
                                            && is_conftest_pre_collection_hook_name(&alias)))
                                {
                                    summary.has_unresolved_package_fixture = true;
                                    summary.has_conftest_plugin_registration = true;
                                    if !site_plugin_mode
                                        && is_conftest_pre_collection_hook_name(&alias)
                                    {
                                        summary.dynamic_module_scope = true;
                                        summary.has_unresolved_wildcard_or_plugin = true;
                                    }
                                }
                                let child_mod = if mod_name.is_empty() {
                                    orig.clone()
                                } else {
                                    format!("{mod_name}.{orig}")
                                };
                                if resolve_module_file_with_cache(
                                    root_canon,
                                    file_path,
                                    dots,
                                    &child_mod,
                                    pythonpath,
                                    ctx.shared,
                                    ctx.recorder.as_deref_mut(),
                                )
                                .is_some()
                                {
                                    if strict_conftest_mode
                                        && scan_imported_module_for_conftest_reg(
                                            root_canon,
                                            file_path,
                                            pythonpath,
                                            active_stack,
                                            memo,
                                            ctx,
                                            outcome,
                                            depth,
                                            site_plugin_mode,
                                            track_local_helpers,
                                            dots,
                                            &child_mod,
                                        )
                                    {
                                        summary.has_conftest_plugin_registration = true;
                                    }
                                    if track_local_helpers {
                                        let entry = helper_imported_modules
                                            .entry(alias.clone())
                                            .or_default();
                                        let pair = (dots, child_mod.clone());
                                        if !entry.contains(&pair) {
                                            entry.push(pair);
                                        }
                                    }
                                    module_imports.insert(alias, (dots, child_mod));
                                } else if !site_plugin_mode
                                    && dots == 0
                                    && is_known_external_non_fixture_module(&child_mod)
                                {
                                    summary.known_non_fixture_symbols.insert(alias);
                                } else {
                                    saw_unresolved_symbol = true;
                                    summary.unresolved_package_names.insert(alias.clone());
                                    summary.unresolved_imported_names.insert(alias);
                                }
                            }
                            if saw_unresolved_symbol {
                                summary.dynamic_module_scope = true;
                            }
                        }
                    }
                }
                continue;
            }

            // Handle `pytest_plugins = ...`.
            if let Some((lhs, _)) = find_top_level_assign(part)
                && lhs == "pytest_plugins"
            {
                if !strict_conftest_mode {
                    // Any `pytest_plugins = ...` in a test file loads plugins dynamically at
                    // module import/collection time; fail closed conservatively.
                    summary.dynamic_module_scope = true;
                    summary.has_unresolved_wildcard_or_plugin = true;
                    continue;
                }
                if let Some(plugins) = parse_pytest_plugins_stmt(part) {
                    for plug in plugins {
                        if matches!(plug.as_str(), "pytester" | "_pytest.pytester") {
                            continue;
                        }
                        if let Some(target) = resolve_module_file_with_cache(
                            root_canon,
                            file_path,
                            0,
                            &plug,
                            pythonpath,
                            ctx.shared,
                            ctx.recorder.as_deref_mut(),
                        ) {
                            let (sub, child_out) = parse_module_fixtures_recursive_inner(
                                root_canon,
                                &target,
                                pythonpath,
                                active_stack,
                                memo,
                                ctx,
                                depth + 1,
                                site_plugin_mode,
                                track_local_helpers,
                            );
                            outcome.merge_child(child_out);
                            summary.dynamic_module_scope |= sub.dynamic_module_scope;
                            summary.dynamic_package_scope |= sub.dynamic_package_scope;
                            summary.has_dynamic_scope |= sub.has_dynamic_scope;
                            summary.dynamic_class_scope |= sub.dynamic_class_scope;
                            summary.has_unresolved_wildcard_or_plugin |=
                                sub.has_unresolved_wildcard_or_plugin;
                            // `pytest_plugins` registers non-conftest global plugins bound to
                            // `Session` (`get_scope_package` returns `node.session`), so their own
                            // fixtures do not belong to any enclosing `Package` node. However, a
                            // loaded plugin can still dynamically register a `conftest.py`
                            // provider (e.g. `pluginmanager.register(Extras(), name="tests/conftest.py")`
                            // or `consider_conftest`) or mutate `usefixtures`, so preserve
                            // `has_conftest_plugin_registration` and `has_dynamic_startup_hook`.
                            summary.has_conftest_plugin_registration |=
                                sub.has_conftest_plugin_registration;
                            summary.has_dynamic_startup_hook |= sub.has_dynamic_startup_hook;
                            summary
                                .unresolved_imported_names
                                .extend(sub.unresolved_imported_names);
                            summary.defs.extend(sub.defs.into_iter().map(|mut d| {
                                d.from_session_plugin = true;
                                d
                            }));
                        } else {
                            summary.has_unresolved_wildcard_or_plugin = true;
                            summary.dynamic_module_scope = true;
                            summary.has_dynamic_startup_hook = true;
                            summary.has_conftest_plugin_registration = true;
                        }
                    }
                } else {
                    summary.has_unresolved_wildcard_or_plugin = true;
                    summary.dynamic_module_scope = true;
                    summary.has_dynamic_startup_hook = true;
                    summary.has_conftest_plugin_registration = true;
                }
                continue;
            }

            // Track fixture decorator aliases (`fx = pytest.fixture(...)`, `partial(...)`) so
            // benign `scope="function"` bindings are not mistaken for opaque factory calls.
            let was_fixture_decorator_binding =
                update_fixture_bindings_from_stmt(part, &mut fixture_bindings);

            // Check mixed simple + dotted assignments (e.g. `x = holder.cf.resource = _fx`,
            // `x, holder.cf.resource = 1, _fx`, `[holder.cf.resource] = [_fx]`) BEFORE
            // `assign_pairs` short-circuits with `continue`.
            if strict_conftest_mode
                && stmt_mutates_imported_module_attr(
                    part,
                    &module_imports,
                    &stdlib_modules,
                    &pytest_modules,
                )
            {
                summary.dynamic_module_scope = true;
                summary.has_unresolved_wildcard_or_plugin = true;
                summary.has_unresolved_package_fixture = true;
                summary.has_conftest_plugin_registration = true;
            }

            // Inspect module-level assignments (simple, annotated, chained, tuple/list unpacking).
            let assign_pairs = extract_top_level_assignment_pairs(part);
            if !assign_pairs.is_empty() {
                for (lhs, rhs) in assign_pairs {
                    if lhs == "__name__" {
                        name_shadowed = true;
                    }
                    rebound_local_symbols.insert(lhs.clone());
                    let rhs_clean_pre = strip_balanced_outer_parens(&rhs);
                    let keep_self_rhs = is_simple_dotted_ident(rhs_clean_pre)
                        && (rhs_clean_pre == lhs
                            || rhs_clean_pre
                                .split_once('.')
                                .is_some_and(|(root, _)| root == lhs));
                    if !keep_self_rhs {
                        clear_shadowed_benign_alias(
                            &lhs,
                            &mut stdlib_modules,
                            &mut stdlib_symbols,
                            &mut safe_stdlib_callables,
                            &mut pytest_modules,
                            &mut pytest_benign_symbols,
                            &mut pytest_hookimpl_aliases,
                            &mut summary.known_non_fixture_values,
                            &mut fixture_bindings,
                            was_fixture_decorator_binding,
                        );
                    }
                    let rhs_stripped = strip_balanced_outer_parens(&rhs);
                    if is_mutating_builtin_name(rhs_stripped)
                        || dynamic_exec_aliases.contains(rhs_stripped)
                        || dynamic_import_aliases.contains(rhs_stripped)
                    {
                        dynamic_exec_aliases.insert(lhs.clone());
                    }
                    if track_local_helpers {
                        let facts = local_symbols.entry(lhs.clone()).or_default();
                        record_local_symbol_expr_facts(
                            &rhs,
                            &dynamic_import_aliases,
                            &importlib_aliases,
                            &dynamic_exec_aliases,
                            facts,
                        );
                        if is_mutating_builtin_name(rhs_stripped) {
                            facts.has_namespace_mutation = true;
                        }
                    }
                    if is_module_hook_name(&lhs) {
                        summary.dynamic_module_scope = true;
                        summary.dynamic_package_scope = true;
                        summary.local_dynamic_package_scope = true;
                        continue;
                    }
                    if strict_conftest_mode
                        && (is_conftest_startup_hook_name(&lhs)
                            || (!site_plugin_mode && is_conftest_pre_collection_hook_name(&lhs)))
                    {
                        summary.dynamic_module_scope = true;
                        summary.has_unresolved_wildcard_or_plugin = true;
                        summary.has_dynamic_startup_hook = true;
                        summary.has_unresolved_package_fixture = true;
                        summary.has_conftest_plugin_registration = true;
                        continue;
                    }
                    if was_fixture_decorator_binding {
                        summary.known_non_fixture_symbols.insert(lhs);
                        continue;
                    }

                    let rhs_clean = strip_balanced_outer_parens(&rhs);

                    // 1. `guard = getattr(mod, ...)`
                    if let Some((obj_expr, attr_expr)) = extract_getattr_call_args(rhs_clean) {
                        let obj_clean = strip_balanced_outer_parens(&obj_expr);
                        if strict_conftest_mode
                            && (expr_has_non_benign_module_exec(
                                obj_clean,
                                &stdlib_modules,
                                &stdlib_symbols,
                                &pytest_modules,
                                &pytest_benign_symbols,
                                &summary.known_non_fixture_values,
                                &fixture_bindings,
                            ) || expr_has_non_benign_module_exec(
                                &attr_expr,
                                &stdlib_modules,
                                &stdlib_symbols,
                                &pytest_modules,
                                &pytest_benign_symbols,
                                &summary.known_non_fixture_values,
                                &fixture_bindings,
                            ))
                        {
                            summary.dynamic_module_scope = true;
                            summary.has_unresolved_wildcard_or_plugin = true;
                            summary.has_unresolved_package_fixture = true;
                            summary.has_conftest_plugin_registration = true;
                        }
                        if let Some((dots, mod_name)) = module_imports.get(obj_clean).cloned() {
                            if let Some(attr_name) =
                                strip_python_string_literal(strip_balanced_outer_parens(&attr_expr))
                            {
                                resolve_single_module_attr_binding(
                                    root_canon,
                                    file_path,
                                    pythonpath,
                                    active_stack,
                                    memo,
                                    ctx,
                                    outcome,
                                    depth,
                                    site_plugin_mode,
                                    track_local_helpers,
                                    &lhs,
                                    dots,
                                    &mod_name,
                                    &attr_name,
                                    &mut module_imports,
                                    summary,
                                );
                            } else {
                                summary.unresolved_package_names.insert(lhs.clone());
                                summary.unresolved_imported_names.insert(lhs);
                                summary.dynamic_module_scope = true;
                            }
                        } else if strict_conftest_mode
                            || obj_clean.contains("sys.modules")
                            || obj_clean.contains("importlib")
                            || obj_clean.contains("__import__")
                        {
                            summary.unresolved_package_names.insert(lhs.clone());
                            summary.unresolved_imported_names.insert(lhs);
                            summary.dynamic_module_scope = true;
                        }
                        continue;
                    }

                    // 2. Module alias rebinding `mod_alias = fixture_helpers`
                    if let Some(target) = module_imports.get(rhs_clean).cloned() {
                        module_imports.insert(lhs, target);
                        continue;
                    }

                    // 3. Module attribute rebinding `guard = fixture_helpers.guard`
                    if let Some(((dots, mod_name), attr_chain)) =
                        find_longest_module_import_prefix(rhs_clean, &module_imports)
                    {
                        resolve_single_module_attr_binding(
                            root_canon,
                            file_path,
                            pythonpath,
                            active_stack,
                            memo,
                            ctx,
                            outcome,
                            depth,
                            site_plugin_mode,
                            track_local_helpers,
                            &lhs,
                            dots,
                            &mod_name,
                            attr_chain,
                            &mut module_imports,
                            summary,
                        );
                        continue;
                    }

                    // 4. Local alias of an already-imported fixture or unresolved import.
                    if summary.defs.iter().any(|d| d.binding_name == rhs_clean) {
                        let snapshot = summary.clone();
                        let _ = import_named_fixture_binding(
                            rhs_clean,
                            &lhs,
                            &snapshot,
                            &mut summary.defs,
                        );
                        continue;
                    }
                    if summary.unresolved_imported_names.contains(rhs_clean) {
                        if summary.unresolved_package_names.contains(rhs_clean) {
                            summary.unresolved_package_names.insert(lhs.clone());
                        }
                        summary.unresolved_imported_names.insert(lhs);
                        summary.dynamic_module_scope = true;
                        continue;
                    }

                    // 5. In `conftest.py` / plugin modules, fail closed on assignments whose RHS
                    //    calls a non-stdlib/local factory function (`guard = make_fixture(...)`,
                    //    `guard = helper.build_fixture(...)`, `guard = factory()`).
                    if strict_conftest_mode {
                        let rhs_has_exec = expr_has_non_benign_module_exec(
                            rhs_clean,
                            &stdlib_modules,
                            &stdlib_symbols,
                            &pytest_modules,
                            &pytest_benign_symbols,
                            &summary.known_non_fixture_values,
                            &fixture_bindings,
                        );
                        if rhs_has_exec
                            || expr_has_non_benign_call(
                                rhs_clean,
                                &stdlib_modules,
                                &stdlib_symbols,
                                &pytest_modules,
                                &pytest_benign_symbols,
                                &summary.known_non_fixture_values,
                                &fixture_bindings,
                            )
                        {
                            summary.unresolved_package_names.insert(lhs.clone());
                            summary.unresolved_imported_names.insert(lhs);
                            summary.dynamic_module_scope = true;
                            summary.has_unresolved_wildcard_or_plugin = true;
                            summary.has_unresolved_package_fixture = true;
                            if rhs_has_exec {
                                if track_local_helpers {
                                    module_exec_exprs.push(rhs_clean.to_owned());
                                } else {
                                    summary.has_conftest_plugin_registration = true;
                                }
                            }
                        } else {
                            summary.known_non_fixture_symbols.insert(lhs.clone());
                            summary.known_non_fixture_values.insert(lhs);
                        }
                    } else if let Some((callee, _)) = split_trailing_call(rhs_clean)
                        && let Some(((dots, mod_name), _)) =
                            find_longest_module_import_prefix(callee, &module_imports)
                        && !(dots == 0
                            && is_known_non_fixture_module_root(
                                mod_name.split('.').next().unwrap_or(""),
                            ))
                        && let Some(target) = resolve_module_file_with_cache(
                            root_canon,
                            file_path,
                            dots,
                            &mod_name,
                            pythonpath,
                            ctx.shared,
                            ctx.recorder.as_deref_mut(),
                        )
                    {
                        let (sub, child_out) = parse_module_fixtures_recursive_inner(
                            root_canon,
                            &target,
                            pythonpath,
                            active_stack,
                            memo,
                            ctx,
                            depth + 1,
                            site_plugin_mode,
                            track_local_helpers,
                        );
                        outcome.merge_child(child_out);
                        if sub.dynamic_module_scope
                            || sub.dynamic_package_scope
                            || sub.has_dynamic_scope
                            || sub.dynamic_class_scope
                            || sub.has_unresolved_wildcard_or_plugin
                            || !sub.defs.is_empty()
                        {
                            summary.unresolved_imported_names.insert(lhs);
                            summary.dynamic_module_scope = true;
                        }
                    }
                }
                continue;
            }

            // In `conftest.py` / plugin modules, a bare module-level non-benign call or dotted
            // write onto a non-stdlib imported module (e.g. `install()`, `helper.install()`,
            // `f"{install()}"`, `helper.CF.resource = fx`) may mutate another `conftest.py`
            // namespace or register hooks dynamically; fail closed across plugin aggregation.
            if strict_conftest_mode {
                let stmt_has_exec = bare_stmt_has_non_benign_module_exec(
                    part,
                    &module_imports,
                    &stdlib_modules,
                    &stdlib_symbols,
                    &pytest_modules,
                    &pytest_benign_symbols,
                    &summary.known_non_fixture_values,
                    &fixture_bindings,
                );
                let stmt_legacy_call = !part.starts_with("del ")
                    && !part.starts_with("assert ")
                    && !part.starts_with("raise ")
                    && !part.starts_with("return")
                    && part != "pass"
                    && part != "..."
                    && strip_python_string_literal(part).is_none()
                    && expr_has_non_benign_call(
                        part,
                        &stdlib_modules,
                        &stdlib_symbols,
                        &pytest_modules,
                        &pytest_benign_symbols,
                        &summary.known_non_fixture_values,
                        &fixture_bindings,
                    );
                if stmt_has_exec || stmt_legacy_call {
                    summary.dynamic_module_scope = true;
                    summary.has_unresolved_wildcard_or_plugin = true;
                    summary.has_unresolved_package_fixture = true;
                    if stmt_has_exec {
                        if track_local_helpers
                            && !stmt_mutates_imported_module_attr(
                                part,
                                &module_imports,
                                &stdlib_modules,
                                &pytest_modules,
                            )
                        {
                            module_exec_exprs.push(part.to_owned());
                        } else {
                            summary.has_conftest_plugin_registration = true;
                        }
                    }
                }
            }
        }
    }

    if track_local_helpers {
        let mut probe_cache: HashMap<(usize, String), Option<PathBuf>> = HashMap::new();
        let mut direct_mutators: HashSet<String> = imported_mutating_helpers;
        direct_mutators.extend(summary.mutating_helper_symbols.iter().cloned());
        let mut mod_alias_mutates: HashMap<String, bool> = HashMap::new();

        let check_mod_alias = |ident: &str,
                               helper_imported_modules: &HashMap<String, Vec<(usize, String)>>,
                               mod_alias_mutates: &mut HashMap<String, bool>,
                               active_stack: &mut HashSet<PathBuf>,
                               memo: &mut LocalFixtureMemo,
                               ctx: &mut FixtureScanCtx<'_>,
                               outcome: &mut FixtureScanOutcome,
                               probe_cache: &mut HashMap<(usize, String), Option<PathBuf>>,
                               saw_cycle: &mut bool|
         -> bool {
            let Some(targets) = helper_imported_modules.get(ident) else {
                return false;
            };
            if let Some(&cached) = mod_alias_mutates.get(ident) {
                return cached;
            }
            let mut mutates = false;
            for (dots, mod_name) in targets {
                if should_skip_helper_module_probe(*dots, mod_name) {
                    continue;
                }
                if local_import_has_dynamic_mutation(
                    root_canon,
                    file_path,
                    pythonpath,
                    active_stack,
                    memo,
                    ctx,
                    outcome,
                    depth,
                    site_plugin_mode,
                    *dots,
                    mod_name,
                    None,
                    probe_cache,
                    saw_cycle,
                ) {
                    mutates = true;
                    break;
                }
            }
            mod_alias_mutates.insert(ident.to_owned(), mutates);
            mutates
        };

        let ident_mod_flag = |ident: &str| -> u8 {
            let mut flags = 0u8;
            if inspect_aliases.contains(ident) {
                flags |= SCOPED_MOD_INSPECT;
            }
            if importlib_aliases.contains(ident) {
                flags |= SCOPED_MOD_IMPORTLIB;
            }
            if pydoc_aliases.contains(ident) {
                flags |= SCOPED_MOD_PYDOC;
            }
            if pkgutil_aliases.contains(ident) {
                flags |= SCOPED_MOD_PKGUTIL;
            }
            if mock_aliases.contains(ident) {
                flags |= SCOPED_MOD_MOCK;
            }
            flags
        };

        // 1. Propagate namespace mutations and `global` bindings transitively from every startup /
        //    pre-collection hook through reachable same-file helpers, classes, module aliases, and
        //    resolved in-repo imports (including order-independent helpers defined later).
        for (seed_name, is_extra_pre_collection) in &startup_hook_seeds {
            if has_cyclic_wildcard_import {
                summary.has_unresolved_package_fixture = true;
                summary.has_conftest_plugin_registration = true;
                if *is_extra_pre_collection {
                    summary.dynamic_module_scope = true;
                    summary.has_unresolved_wildcard_or_plugin = true;
                }
            }
            let mut visited: HashSet<String> = HashSet::new();
            let mut stack: Vec<String> = vec![seed_name.clone()];
            let mut reachable_mod_flags = 0u8;
            let mut reachable_attr_flags = 0u8;
            visited.insert(seed_name.clone());
            while let Some(sym) = stack.pop() {
                if direct_mutators.contains(&sym) {
                    summary.has_unresolved_package_fixture = true;
                    summary.has_conftest_plugin_registration = true;
                    if *is_extra_pre_collection {
                        summary.dynamic_module_scope = true;
                        summary.has_unresolved_wildcard_or_plugin = true;
                    }
                }
                let Some(facts) = local_symbols.get(&sym) else {
                    continue;
                };
                reachable_mod_flags |= facts.local_reflective_mod_flags;
                if facts.has_namespace_mutation {
                    summary.has_unresolved_package_fixture = true;
                    summary.has_conftest_plugin_registration = true;
                    if *is_extra_pre_collection {
                        summary.dynamic_module_scope = true;
                        summary.has_unresolved_wildcard_or_plugin = true;
                    }
                }
                if facts.has_global_stmt {
                    // `global <name>` binds into the defining module's own `__dict__`: inside a
                    // package `conftest.py` it can install a `scope="package", autouse=True`
                    // fixture (e.g. `global resource; from shared_fixtures import resource`),
                    // while inside a `pytest_plugins` module ordinary globals stay `Session`-
                    // scoped unless they declare `pytest_plugins` or a startup/pre-collection hook.
                    summary.has_unresolved_package_fixture = true;
                    if *is_extra_pre_collection {
                        summary.dynamic_module_scope = true;
                        summary.has_unresolved_wildcard_or_plugin = true;
                    }
                }
                if facts.has_hook_or_plugins_global {
                    summary.has_conftest_plugin_registration = true;
                }
                for (dots, mod_name, orig_opt) in &facts.local_imports {
                    if local_import_has_dynamic_mutation(
                        root_canon,
                        file_path,
                        pythonpath,
                        active_stack,
                        memo,
                        ctx,
                        outcome,
                        depth,
                        site_plugin_mode,
                        *dots,
                        mod_name,
                        orig_opt.as_deref(),
                        &mut probe_cache,
                        &mut saw_helper_cycle,
                    ) {
                        summary.has_unresolved_package_fixture = true;
                        summary.has_conftest_plugin_registration = true;
                        if *is_extra_pre_collection {
                            summary.dynamic_module_scope = true;
                            summary.has_unresolved_wildcard_or_plugin = true;
                        }
                    }
                }
                for ident in &facts.referenced_idents {
                    reachable_mod_flags |= ident_mod_flag(ident);
                    reachable_attr_flags |= scoped_reflective_attr_flag(ident);
                    if direct_mutators.contains(ident)
                        || check_mod_alias(
                            ident,
                            &helper_imported_modules,
                            &mut mod_alias_mutates,
                            active_stack,
                            memo,
                            ctx,
                            outcome,
                            &mut probe_cache,
                            &mut saw_helper_cycle,
                        )
                    {
                        summary.has_unresolved_package_fixture = true;
                        summary.has_conftest_plugin_registration = true;
                        if *is_extra_pre_collection {
                            summary.dynamic_module_scope = true;
                            summary.has_unresolved_wildcard_or_plugin = true;
                        }
                    }
                    if local_symbols.contains_key(ident) && visited.insert(ident.clone()) {
                        stack.push(ident.clone());
                    }
                }
            }
            if (reachable_mod_flags & reachable_attr_flags) != 0 {
                summary.has_unresolved_package_fixture = true;
                summary.has_conftest_plugin_registration = true;
                if *is_extra_pre_collection {
                    summary.dynamic_module_scope = true;
                    summary.has_unresolved_wildcard_or_plugin = true;
                }
            }
        }

        // 1b. Verify every non-benign module-level call recorded in `module_exec_exprs` resolves
        //     strictly to pure same-file helpers (no namespace mutations, no hook/`pytest_plugins`
        //     globals, no local non-stdlib imports, no references to non-stdlib imported modules,
        //     no rebound/shadowed callees, and no opaque/external/dotted calls). Anything else
        //     fails closed into `has_conftest_plugin_registration`.
        if (!module_exec_exprs.is_empty() || !module_exec_base_symbols.is_empty())
            && !summary.has_conftest_plugin_registration
        {
            let mut visited: HashSet<String> = HashSet::new();
            let mut stack: Vec<String> = Vec::new();
            let mut reachable_mod_flags = 0u8;
            let mut reachable_attr_flags = 0u8;
            let mut fail_closed = has_cyclic_wildcard_import;
            for base in &module_exec_base_symbols {
                if fail_closed {
                    break;
                }
                if rebound_local_symbols.contains(base)
                    || direct_mutators.contains(base)
                    || !local_symbols.contains_key(base)
                {
                    fail_closed = true;
                    break;
                }
                if visited.insert(base.clone()) {
                    stack.push(base.clone());
                }
            }
            for expr in &module_exec_exprs {
                if fail_closed {
                    break;
                }
                let Some(callees) = collect_bare_non_benign_module_callees(
                    expr,
                    &stdlib_modules,
                    &stdlib_symbols,
                    &pytest_modules,
                    &pytest_benign_symbols,
                    &summary.known_non_fixture_values,
                    &fixture_bindings,
                ) else {
                    fail_closed = true;
                    break;
                };
                for c in callees {
                    if rebound_local_symbols.contains(&c)
                        || direct_mutators.contains(&c)
                        || !local_symbols.contains_key(&c)
                    {
                        fail_closed = true;
                        break;
                    }
                    if visited.insert(c.clone()) {
                        stack.push(c);
                    }
                }
            }
            while !fail_closed && let Some(sym) = stack.pop() {
                let Some(facts) = local_symbols.get(&sym) else {
                    fail_closed = true;
                    break;
                };
                reachable_mod_flags |= facts.local_reflective_mod_flags;
                if facts.has_namespace_mutation
                    || facts.has_hook_or_plugins_global
                    || !facts.local_imports.is_empty()
                    || direct_mutators.contains(&sym)
                    || rebound_local_symbols.contains(&sym)
                {
                    fail_closed = true;
                    break;
                }
                for ident in &facts.referenced_idents {
                    reachable_mod_flags |= ident_mod_flag(ident);
                    reachable_attr_flags |= scoped_reflective_attr_flag(ident);
                    if direct_mutators.contains(ident)
                        || summary.unresolved_imported_names.contains(ident)
                        || (module_imports.contains_key(ident)
                            && !stdlib_modules.contains(ident)
                            && !pytest_modules.contains(ident))
                    {
                        fail_closed = true;
                        break;
                    }
                    if local_symbols.contains_key(ident) && visited.insert(ident.clone()) {
                        stack.push(ident.clone());
                    }
                }
                if fail_closed {
                    break;
                }
                for call_expr in &facts.call_exprs {
                    let trimmed_call = call_expr.trim();
                    let sub_targets: Vec<&str> = if trimmed_call.starts_with("class ") {
                        let mut nested_bases = Vec::new();
                        if class_header_has_non_benign_exec(
                            trimmed_call,
                            &stdlib_modules,
                            &stdlib_symbols,
                            &pytest_modules,
                            &pytest_benign_symbols,
                            &rebound_local_symbols,
                            &local_symbols,
                            &summary.known_non_fixture_values,
                            &fixture_bindings,
                            Some(&mut nested_bases),
                        ) {
                            fail_closed = true;
                            break;
                        }
                        for base in nested_bases {
                            if rebound_local_symbols.contains(&base)
                                || direct_mutators.contains(&base)
                                || !local_symbols.contains_key(&base)
                            {
                                fail_closed = true;
                                break;
                            }
                            if visited.insert(base.clone()) {
                                stack.push(base);
                            }
                        }
                        if fail_closed {
                            break;
                        }
                        extract_header_inline_suite(trimmed_call)
                            .into_iter()
                            .collect()
                    } else if trimmed_call.starts_with("def ")
                        || trimmed_call.starts_with("async def ")
                    {
                        let Some((_, tp, params, ret)) = split_def_header_parts(trimmed_call)
                        else {
                            fail_closed = true;
                            break;
                        };
                        let mut parts = Vec::new();
                        if !tp.is_empty() {
                            parts.push(tp);
                        }
                        if !params.is_empty() {
                            parts.push(params);
                        }
                        if !future_annotations && let Some(r) = ret {
                            parts.push(r);
                        }
                        if let Some(suite) = extract_def_inline_suite(trimmed_call) {
                            parts.push(suite);
                        }
                        parts
                    } else {
                        vec![trimmed_call]
                    };
                    for target_expr in sub_targets {
                        let Some(sub_callees) = collect_bare_non_benign_module_callees(
                            target_expr,
                            &stdlib_modules,
                            &stdlib_symbols,
                            &pytest_modules,
                            &pytest_benign_symbols,
                            &summary.known_non_fixture_values,
                            &fixture_bindings,
                        ) else {
                            fail_closed = true;
                            break;
                        };
                        for c in sub_callees {
                            if rebound_local_symbols.contains(&c)
                                || direct_mutators.contains(&c)
                                || !local_symbols.contains_key(&c)
                            {
                                fail_closed = true;
                                break;
                            }
                            if visited.insert(c.clone()) {
                                stack.push(c);
                            }
                        }
                        if fail_closed {
                            break;
                        }
                    }
                    if fail_closed {
                        break;
                    }
                }
            }
            if fail_closed || (reachable_mod_flags & reachable_attr_flags) != 0 {
                summary.has_conftest_plugin_registration = true;
            }
        }

        // 2. When this module is being inspected as an import target (`depth > 0`), record all
        //    top-level symbols (including re-exported imported helpers and module objects) that
        //    can transitively reach a dynamic namespace mutation so importing callers
        //    (`from helper import install` or `from reexport import mut_helper`) propagate them
        //    across re-export chains. For `conftest.py` modules, `global` writes mutate that
        //    `conftest.py`'s own fixture namespace even when invoked by a child `conftest.py`.
        //    Skip at `depth == 0` so unrelated fixtures in top-level `conftest.py` files do not
        //    trigger recursive scans of app source trees; if a child `conftest.py` imports from a
        //    memoized `depth == 0` `conftest.py`, the memo upgrades via
        //    `mutating_helper_symbols_computed`.
        if depth > 0 {
            let is_conftest_file = file_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("conftest.py"));
            let mut rev_refs: HashMap<&str, Vec<&str>> = HashMap::new();
            let mut mut_worklist: Vec<String> = Vec::new();
            for direct in &direct_mutators {
                if summary.mutating_helper_symbols.insert(direct.clone()) {
                    mut_worklist.push(direct.clone());
                }
            }
            for alias in helper_imported_modules.keys() {
                if check_mod_alias(
                    alias,
                    &helper_imported_modules,
                    &mut mod_alias_mutates,
                    active_stack,
                    memo,
                    ctx,
                    outcome,
                    &mut probe_cache,
                    &mut saw_helper_cycle,
                ) && summary.mutating_helper_symbols.insert(alias.clone())
                {
                    mut_worklist.push(alias.clone());
                }
            }
            let mut all_mod_flags = 0u8;
            let mut all_attr_flags = 0u8;
            for (sym, facts) in &local_symbols {
                let mut sym_mod_flags = facts.local_reflective_mod_flags;
                let mut sym_attr_flags = 0u8;
                for id in &facts.referenced_idents {
                    sym_mod_flags |= ident_mod_flag(id);
                    sym_attr_flags |= scoped_reflective_attr_flag(id);
                }
                all_mod_flags |= sym_mod_flags;
                all_attr_flags |= sym_attr_flags;
                let mut is_mut = has_cyclic_wildcard_import
                    || facts.has_namespace_mutation
                    || facts.has_hook_or_plugins_global
                    || (sym_mod_flags & sym_attr_flags) != 0
                    || (is_conftest_file && facts.has_global_stmt)
                    || direct_mutators.contains(sym)
                    || facts.referenced_idents.iter().any(|id| {
                        direct_mutators.contains(id)
                            || check_mod_alias(
                                id,
                                &helper_imported_modules,
                                &mut mod_alias_mutates,
                                active_stack,
                                memo,
                                ctx,
                                outcome,
                                &mut probe_cache,
                                &mut saw_helper_cycle,
                            )
                    });
                if !is_mut {
                    for (dots, mod_name, orig_opt) in &facts.local_imports {
                        if local_import_has_dynamic_mutation(
                            root_canon,
                            file_path,
                            pythonpath,
                            active_stack,
                            memo,
                            ctx,
                            outcome,
                            depth,
                            site_plugin_mode,
                            *dots,
                            mod_name,
                            orig_opt.as_deref(),
                            &mut probe_cache,
                            &mut saw_helper_cycle,
                        ) {
                            is_mut = true;
                            break;
                        }
                    }
                }
                if is_mut && summary.mutating_helper_symbols.insert(sym.clone()) {
                    mut_worklist.push(sym.clone());
                }
                for ident in &facts.referenced_idents {
                    if local_symbols.contains_key(ident) {
                        rev_refs
                            .entry(ident.as_str())
                            .or_default()
                            .push(sym.as_str());
                    }
                }
            }
            if (all_mod_flags & all_attr_flags) != 0 {
                for sym in local_symbols.keys() {
                    if summary.mutating_helper_symbols.contains(sym) {
                        continue;
                    }
                    let mut seen: HashSet<&str> = HashSet::new();
                    let mut dfs: Vec<&str> = vec![sym.as_str()];
                    let mut reach_mod = 0u8;
                    let mut reach_attr = 0u8;
                    seen.insert(sym.as_str());
                    while let Some(cur) = dfs.pop() {
                        let Some(cf) = local_symbols.get(cur) else {
                            continue;
                        };
                        reach_mod |= cf.local_reflective_mod_flags;
                        for id in &cf.referenced_idents {
                            reach_mod |= ident_mod_flag(id);
                            reach_attr |= scoped_reflective_attr_flag(id);
                            if (reach_mod & reach_attr) != 0 {
                                break;
                            }
                            if local_symbols.contains_key(id) && seen.insert(id.as_str()) {
                                dfs.push(id.as_str());
                            }
                        }
                        if (reach_mod & reach_attr) != 0 {
                            if summary.mutating_helper_symbols.insert(sym.clone()) {
                                mut_worklist.push(sym.clone());
                            }
                            break;
                        }
                    }
                }
            }
            while let Some(callee) = mut_worklist.pop() {
                if let Some(callers) = rev_refs.get(callee.as_str()) {
                    for &caller in callers {
                        if summary.mutating_helper_symbols.insert(caller.to_owned()) {
                            mut_worklist.push(caller.to_owned());
                        }
                    }
                }
            }
            summary.hit_import_cycle |= saw_helper_cycle;
            summary.mutating_helper_symbols_computed = !summary.hit_import_cycle;
        } else {
            summary.hit_import_cycle |= saw_helper_cycle;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_module_fixtures_recursive_inner(
    root_canon: &Path,
    file_path: &Path,
    pythonpath: &[String],
    active_stack: &mut HashSet<PathBuf>,
    memo: &mut LocalFixtureMemo,
    ctx: &mut FixtureScanCtx<'_>,
    depth: usize,
    site_plugin_mode: bool,
    track_local_helpers: bool,
) -> (ConftestFixtureSummary, FixtureScanOutcome) {
    if depth >= 8 {
        let canon = canonicalize_with_cache(file_path, ctx.shared);
        let mut blocked_nodes = HashSet::new();
        blocked_nodes.insert(canon);
        return (
            ConftestFixtureSummary {
                dynamic_module_scope: true,
                has_unresolved_wildcard_or_plugin: true,
                has_unresolved_package_fixture: true,
                has_conftest_plugin_registration: true,
                has_dynamic_startup_hook: true,
                mutating_helper_symbols_computed: true,
                ..ConftestFixtureSummary::default()
            },
            FixtureScanOutcome {
                max_rel_depth: 0,
                hit_depth_cutoff: true,
                open_cycle_ancestors: HashSet::new(),
                blocked_nodes,
                hit_cycle: false,
            },
        );
    }
    let canon = canonicalize_with_cache(file_path, ctx.shared);
    if active_stack.contains(&canon) {
        let mut out = FixtureScanOutcome {
            hit_cycle: true,
            ..FixtureScanOutcome::default()
        };
        out.open_cycle_ancestors.insert(canon);
        return (
            ConftestFixtureSummary {
                is_cycle_placeholder: true,
                hit_import_cycle: true,
                ..ConftestFixtureSummary::default()
            },
            out,
        );
    }
    let compute_mutating_helpers = track_local_helpers && !site_plugin_mode && depth > 0;
    let cache_key = FixtureCacheKey {
        canon: canon.clone(),
        parent_dir: file_path.parent().map(Path::to_path_buf),
        site_plugin_mode,
        track_local_helpers,
        compute_mutating_helpers,
    };
    if let Some(entries) = memo.get(&cache_key)
        && let Some((_, cached_sum, cached_out)) = entries.iter().find(|(d, s, o)| {
            (!compute_mutating_helpers || s.mutating_helper_symbols_computed)
                && o.reusable_for_local(*d, depth, active_stack)
        })
    {
        return (cached_sum.clone(), cached_out.clone());
    }
    if ctx.recorder.is_none()
        && let Some(shared) = ctx.shared
        && let Some(hit) = shared.lookup_fixture(&cache_key, depth, active_stack)
        && (!compute_mutating_helpers || hit.0.mutating_helper_symbols_computed)
    {
        return hit;
    }
    active_stack.insert(canon.clone());
    let content_opt = if let Some(rec) = ctx.recorder.as_deref_mut() {
        match read_file_with_proof(file_path, ctx.now_ns) {
            Some((bytes, Some(proof))) => {
                rec.record_visited(proof);
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
            Some((bytes, None)) => {
                rec.mark_uncacheable();
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
            None => {
                rec.mark_uncacheable();
                None
            }
        }
    } else {
        read_text_lossy(file_path)
    };
    let Some(content) = content_opt else {
        active_stack.remove(&canon);
        return (
            ConftestFixtureSummary::default(),
            FixtureScanOutcome::default(),
        );
    };

    let mut summary = parse_conftest_module_fixtures(&content);
    let mut outcome = FixtureScanOutcome::default();
    scan_module_level_fixture_bindings(
        root_canon,
        file_path,
        &content,
        pythonpath,
        active_stack,
        memo,
        ctx,
        &mut outcome,
        depth,
        true,
        site_plugin_mode,
        track_local_helpers,
        &mut summary,
    );

    active_stack.remove(&canon);
    if outcome.hit_cycle || outcome.hit_depth_cutoff {
        outcome.blocked_nodes.insert(canon);
    }
    if outcome.hit_cycle {
        outcome.open_cycle_ancestors.remove(&cache_key.canon);
    }
    if ctx.recorder.is_none()
        && (!compute_mutating_helpers || summary.mutating_helper_symbols_computed)
        && let Some(shared) = ctx.shared
    {
        shared.store_fixture(cache_key.clone(), depth, &summary, &outcome);
    }
    memo.entry(cache_key)
        .or_default()
        .push((depth, summary.clone(), outcome.clone()));
    (summary, outcome)
}

fn parse_parametrize_direct_argnames(call_inner: &str) -> BTreeSet<String> {
    let args = split_top_level_args(call_inner);
    let mut argnames: Vec<String> = Vec::new();
    let mut indirect_all = false;
    let mut indirect_subset: BTreeSet<String> = BTreeSet::new();

    for (idx, raw_arg) in args.iter().enumerate() {
        let trimmed = raw_arg.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "argnames" {
                if let Some(s) = strip_python_string_literal(val) {
                    for part in s.split(',') {
                        let p = part.trim();
                        if !p.is_empty() && p.chars().all(is_py_ident_char) {
                            argnames.push(p.to_owned());
                        }
                    }
                } else if let Some(seq) = parse_string_sequence_literal(val) {
                    for p in seq {
                        let clean = p.trim();
                        if !clean.is_empty() && clean.chars().all(is_py_ident_char) {
                            argnames.push(clean.to_owned());
                        }
                    }
                }
            } else if key == "indirect" {
                if val == "False" || val == "0" || val == "None" {
                    // Explicit false -> all argnames are direct.
                } else if val == "True" || val == "1" {
                    indirect_all = true;
                } else if let Some(seq) = parse_string_sequence_literal(val) {
                    indirect_subset.extend(seq);
                } else {
                    // Dynamic/unknown `indirect=...` expression fails closed (treat all as
                    // potentially indirect fixtures so they are never excluded).
                    indirect_all = true;
                }
            }
        } else if idx == 0 {
            if let Some(s) = strip_python_string_literal(trimmed) {
                for part in s.split(',') {
                    let p = part.trim();
                    if !p.is_empty() && p.chars().all(is_py_ident_char) {
                        argnames.push(p.to_owned());
                    }
                }
            } else if let Some(seq) = parse_string_sequence_literal(trimmed) {
                for p in seq {
                    let clean = p.trim();
                    if !clean.is_empty() && clean.chars().all(is_py_ident_char) {
                        argnames.push(clean.to_owned());
                    }
                }
            }
        }
    }

    if indirect_all {
        return BTreeSet::new();
    }
    argnames
        .into_iter()
        .filter(|name| !indirect_subset.contains(name))
        .collect()
}

fn extract_parametrize_calls_direct_argnames(expr: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut search_from = 0usize;
    while let Some(rel) = expr[search_from..].find("parametrize(") {
        let start = search_from + rel + "parametrize(".len();
        let mut depth = 1isize;
        let mut quote: Option<char> = None;
        let mut escape = false;
        let mut end = expr.len();
        for (off, ch) in expr[start..].char_indices() {
            if let Some(q) = quote {
                if escape {
                    escape = false;
                } else if ch == '\\' {
                    escape = true;
                } else if ch == q {
                    quote = None;
                }
                continue;
            }
            match ch {
                '"' | '\'' => quote = Some(ch),
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = start + off;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.extend(parse_parametrize_direct_argnames(&expr[start..end]));
        search_from = (end + 1).min(expr.len());
    }
    out
}

fn extract_usefixtures_targets(expr: &str) -> (BTreeSet<String>, bool) {
    let mut out = BTreeSet::new();
    let mut has_dynamic = false;
    if !expr.contains("usefixtures(") {
        return (out, false);
    }
    let mut quote: Option<char> = None;
    let mut escape = false;
    for (i, ch) in expr.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        if ch == 'u'
            && expr[i..].starts_with("usefixtures(")
            && (i == 0 || !expr[..i].chars().next_back().is_some_and(is_py_ident_char))
        {
            let open_idx = i + "usefixtures".len();
            if let Some(inner) = extract_balanced_paren_inner(expr, open_idx) {
                for raw_arg in split_top_level_args(inner) {
                    let arg = raw_arg.trim();
                    if arg.is_empty() {
                        continue;
                    }
                    if arg.starts_with('*') {
                        has_dynamic = true;
                        continue;
                    }
                    let unparen = strip_balanced_outer_parens(arg);
                    if let Some(s) = strip_python_string_literal(unparen) {
                        out.insert(s);
                    } else {
                        has_dynamic = true;
                    }
                }
            } else {
                has_dynamic = true;
            }
        }
    }
    (out, has_dynamic)
}

fn extract_getfixturevalue_targets(expr: &str) -> (BTreeSet<String>, bool) {
    let mut out = BTreeSet::new();
    let mut has_dynamic = false;
    if !expr.contains("getfixturevalue(") {
        return (out, false);
    }
    let mut quote: Option<char> = None;
    let mut escape = false;
    for (i, ch) in expr.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        if ch == '.' && expr[i..].starts_with(".getfixturevalue(") {
            let open_idx = i + ".getfixturevalue".len();
            if let Some(inner) = extract_balanced_paren_inner(expr, open_idx) {
                let args = split_top_level_args(inner);
                if args.is_empty() {
                    has_dynamic = true;
                    continue;
                }
                let mut matched_target = false;
                for (pos_idx, raw_arg) in args.iter().enumerate() {
                    let arg = raw_arg.trim();
                    if arg.is_empty() {
                        continue;
                    }
                    if arg.starts_with('*') {
                        has_dynamic = true;
                        matched_target = true;
                        continue;
                    }
                    if let Some((k, v)) = arg.split_once('=')
                        && !k.trim().is_empty()
                        && k.trim().chars().all(is_py_ident_char)
                    {
                        if k.trim() == "argname" {
                            matched_target = true;
                            let val = strip_balanced_outer_parens(v.trim());
                            if let Some(s) = strip_python_string_literal(val) {
                                out.insert(s);
                            } else {
                                has_dynamic = true;
                            }
                        }
                    } else if pos_idx == 0 {
                        matched_target = true;
                        let unparen = strip_balanced_outer_parens(arg);
                        if let Some(s) = strip_python_string_literal(unparen) {
                            out.insert(s);
                        } else {
                            has_dynamic = true;
                        }
                    }
                }
                if !matched_target {
                    has_dynamic = true;
                }
            } else {
                has_dynamic = true;
            }
        }
    }
    (out, has_dynamic)
}

#[derive(Clone, Debug, Default)]
struct ExtractedTestFixtures {
    names: BTreeSet<String>,
    has_dynamic_request: bool,
}

fn might_request_non_empty_fixtures(content: &str) -> bool {
    if content.contains("usefixtures(") || content.contains("getfixturevalue(") {
        return true;
    }
    for line in content.lines() {
        let trimmed = line.trim_start();
        if (trimmed.starts_with("def ") || trimmed.starts_with("async def "))
            && let Some(open) = trimmed.find('(')
        {
            let after = trimmed[open + 1..].trim_start();
            if !(after.starts_with(')')
                || after.starts_with("self)")
                || after.starts_with("cls)")
                || after.starts_with("request)"))
            {
                return true;
            }
        }
    }
    false
}

fn extract_test_requested_fixtures(
    content: &str,
    python_functions: &[String],
    python_classes: &[String],
) -> ExtractedTestFixtures {
    if !might_request_non_empty_fixtures(content) {
        return ExtractedTestFixtures::default();
    }
    let mut out = ExtractedTestFixtures::default();
    let logical_lines = split_python_logical_lines(content);
    let mut module_param_names = BTreeSet::<String>::new();
    let mut class_stack: Vec<(usize, BTreeSet<String>, bool)> = Vec::new();
    let mut pending_param_names = BTreeSet::<String>::new();
    let mut pending_is_fixture = false;
    let mut pending_indent: Option<usize> = None;
    let mut fixture_bindings = FixtureDecoratorBindings::default();
    let mut tc_tracker = TypeCheckingTracker::default();
    let mut scope_tracker = ModuleScopeTracker::default();

    for (indent, stmt) in logical_lines {
        let code = stmt.trim();
        if code.is_empty() || tc_tracker.should_skip(indent, code) {
            continue;
        }
        let is_module_scope = scope_tracker.step(indent, code);

        if code.contains("usefixtures(") {
            let (names, dyn_use) = extract_usefixtures_targets(code);
            out.names.extend(names);
            out.has_dynamic_request |= dyn_use;
        }
        if code.contains("getfixturevalue(") {
            let (names, dyn_gv) = extract_getfixturevalue_targets(code);
            out.names.extend(names);
            out.has_dynamic_request |= dyn_gv;
        }
        if code.contains("metafunc.parametrize(") {
            module_param_names.extend(extract_parametrize_calls_direct_argnames(code));
        }

        while class_stack
            .last()
            .is_some_and(|&(cls_indent, _, _)| indent <= cls_indent)
        {
            class_stack.pop();
        }

        if code.starts_with('@') {
            if pending_indent != Some(indent) {
                pending_param_names.clear();
                pending_is_fixture = false;
                pending_indent = Some(indent);
            }
            if code.contains("parametrize(") {
                pending_param_names.extend(extract_parametrize_calls_direct_argnames(code));
            }
            if parse_decorator_fixture_meta(code, &fixture_bindings).is_some() {
                pending_is_fixture = true;
            }
            continue;
        }

        if is_module_scope {
            let mut handled_pytestmark = false;
            for part in module_level_simple_stmts(code) {
                let _ = update_fixture_bindings_from_stmt(part, &mut fixture_bindings);
                if let Some((lhs, rhs)) = find_top_level_assign(part)
                    && lhs == "pytestmark"
                {
                    if rhs.contains("parametrize(") {
                        module_param_names.extend(extract_parametrize_calls_direct_argnames(rhs));
                    }
                    handled_pytestmark = true;
                }
            }
            if handled_pytestmark {
                pending_param_names.clear();
                pending_is_fixture = false;
                pending_indent = None;
                continue;
            }
        }

        if code.starts_with("class ") {
            let cls_params = if pending_indent == Some(indent) {
                std::mem::take(&mut pending_param_names)
            } else {
                BTreeSet::new()
            };
            let is_test_cls = parse_class_header(code).is_none_or(|(cls_name, bases)| {
                matches_pytest_name_pattern(&cls_name, python_classes, "Test") || !bases.is_empty()
            });
            class_stack.push((indent, cls_params, is_test_cls));
            pending_param_names.clear();
            pending_is_fixture = false;
            pending_indent = None;
            continue;
        }

        if code.starts_with("def ") || code.starts_with("async def ") {
            let in_non_test_cls = class_stack
                .last()
                .is_some_and(|&(_, _, is_test_cls)| !is_test_cls);
            let is_test_fn = !in_non_test_cls
                && extract_def_name(code).is_some_and(|fn_name| {
                    matches_pytest_name_pattern(fn_name, python_functions, "test_")
                        || (!class_stack.is_empty() && fn_name.starts_with("test"))
                });
            let is_fixture_fn = pending_is_fixture && pending_indent == Some(indent);
            if is_test_fn || is_fixture_fn {
                let mut direct_params = BTreeSet::new();
                if is_test_fn {
                    direct_params.extend(module_param_names.iter().cloned());
                    for (_, cls_params, _) in &class_stack {
                        direct_params.extend(cls_params.iter().cloned());
                    }
                    if pending_indent == Some(indent) {
                        direct_params.extend(pending_param_names.iter().cloned());
                    }
                }
                if let Some((_, params)) = parse_def_name_and_params(code) {
                    for p in params {
                        if !direct_params.contains(&p) {
                            out.names.insert(p);
                        }
                    }
                }
            }
            pending_param_names.clear();
            pending_is_fixture = false;
            pending_indent = None;
            continue;
        }

        pending_param_names.clear();
        pending_is_fixture = false;
        pending_indent = None;
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn resolve_test_file_direct_fixture_imports(
    root_canon: &Path,
    abs_path: &Path,
    content: &str,
    pythonpath: &[String],
    requested: &BTreeSet<String>,
    conftest_scope: Option<&EffectiveConftestModuleScope>,
    asyncio_stateful_loop_scope: bool,
    shared_cache: Option<&SharedDiscoveryCache>,
) -> (bool, bool, bool, BTreeSet<String>) {
    // Returns `(uses_module_fixture, uses_package_fixture, uses_class_fixture, local_pkg_roots)`.
    // Always inspect `from ... import ...` even when `requested` is empty so imported
    // `autouse=True` fixtures, `setup_module`/`teardown_module` imports, `pytest_plugins`,
    // and renamed `@pytest.fixture(name=...)` bindings are detected, and seed locally
    // defined fixtures so local wrappers like `wrapper(lease)` inherit scope.
    let has_local_fixture = content.contains("fixture");
    let has_module_hook_ident = content.contains("setup_module")
        || content.contains("teardown_module")
        || content.contains("setUpModule")
        || content.contains("tearDownModule");
    let has_conftest_unresolved = conftest_scope.is_some_and(|s| {
        !s.unresolved_imported_names.is_empty() || s.has_unresolved_wildcard_or_plugin
    });
    let has_dynamic_indicator = content.contains("import ")
        || content.contains("globals")
        || content.contains("locals")
        || content.contains("vars")
        || content.contains("setattr")
        || content.contains("exec")
        || content.contains("eval")
        || content.contains("__import__")
        || content.contains("pluginmanager")
        || content.contains("__dict__")
        || content.contains(".modules[");
    if requested.is_empty()
        && !content.contains("pytest_plugins")
        && !content.contains("from ")
        && !has_module_hook_ident
        && !has_dynamic_indicator
        && !(has_local_fixture && has_conftest_unresolved)
    {
        return (false, false, false, BTreeSet::new());
    }

    let mut summary = parse_conftest_module_fixtures(content);
    let mut active_stack = HashSet::new();
    let mut memo = LocalFixtureMemo::new();
    let mut ctx = FixtureScanCtx {
        shared: shared_cache,
        recorder: None,
        now_ns: 0,
    };
    let mut outcome = FixtureScanOutcome::default();
    scan_module_level_fixture_bindings(
        root_canon,
        abs_path,
        content,
        pythonpath,
        &mut active_stack,
        &mut memo,
        &mut ctx,
        &mut outcome,
        0,
        false,
        false,
        false,
        &mut summary,
    );

    let mut module_names: BTreeSet<String> = conftest_scope
        .map(|s| s.module_names.clone())
        .unwrap_or_default();
    let mut package_names: BTreeSet<String> = conftest_scope
        .map(|s| s.package_names.clone())
        .unwrap_or_default();
    let mut class_names: BTreeSet<String> = conftest_scope
        .map(|s| s.class_names.clone())
        .unwrap_or_default();
    let mut package_owners: BTreeMap<String, BTreeSet<String>> = conftest_scope
        .map(|s| s.package_fixture_owners.clone())
        .unwrap_or_default();
    if let Some(scope) = conftest_scope {
        summary
            .unresolved_imported_names
            .extend(scope.unresolved_imported_names.iter().cloned());
    }
    let async_fixtures_share_loop = asyncio_stateful_loop_scope
        || conftest_scope.is_some_and(|s| s.has_pytest_asyncio_plugin || s.has_anyio_plugin);
    for d in &summary.defs {
        if d.is_module_scope || d.is_package_scope || (d.is_async && async_fixtures_share_loop) {
            module_names.insert(d.name.clone());
        }
        if d.is_package_scope {
            package_names.insert(d.name.clone());
        }
        if d.is_class_scope {
            class_names.insert(d.name.clone());
        }
        if d.has_dynamic_getfixturevalue
            && let Some(scope) = conftest_scope
            && !scope.all_package_roots.is_empty()
        {
            package_owners
                .entry(d.name.clone())
                .or_default()
                .extend(scope.all_package_roots.iter().cloned());
        }
    }
    let mut all_known_def_names: BTreeSet<String> =
        summary.defs.iter().map(|d| d.name.clone()).collect();
    if let Some(scope) = conftest_scope {
        all_known_def_names.extend(scope.known_safe_names.iter().cloned());
        all_known_def_names.extend(scope.module_names.iter().cloned());
        all_known_def_names.extend(scope.package_names.iter().cloned());
        all_known_def_names.extend(scope.class_names.iter().cloned());
    }
    for d in &summary.defs {
        if d.params
            .iter()
            .any(|p| !is_builtin_pytest_fixture(p) && !all_known_def_names.contains(p))
        {
            summary.unresolved_imported_names.insert(d.name.clone());
        }
    }
    loop {
        let mut changed = false;
        for d in &summary.defs {
            if d.params.iter().any(|p| module_names.contains(p))
                && module_names.insert(d.name.clone())
            {
                changed = true;
            }
            if d.params.iter().any(|p| package_names.contains(p))
                && package_names.insert(d.name.clone())
            {
                changed = true;
            }
            if d.params.iter().any(|p| class_names.contains(p))
                && class_names.insert(d.name.clone())
            {
                changed = true;
            }
            if d.params
                .iter()
                .any(|p| summary.unresolved_imported_names.contains(p))
                && summary.unresolved_imported_names.insert(d.name.clone())
            {
                changed = true;
            }
            let inherited_owners: Vec<String> = d
                .params
                .iter()
                .filter_map(|p| package_owners.get(p))
                .flat_map(|roots| roots.iter().cloned())
                .collect();
            if !inherited_owners.is_empty() {
                let entry = package_owners.entry(d.name.clone()).or_default();
                let before = entry.len();
                entry.extend(inherited_owners);
                if entry.len() > before {
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    let autouse_mod = summary.defs.iter().any(|d| {
        d.autouse
            && (module_names.contains(&d.name)
                || summary.unresolved_imported_names.contains(&d.name))
    });
    let autouse_pkg = summary
        .defs
        .iter()
        .any(|d| d.autouse && package_names.contains(&d.name));
    let autouse_cls = summary
        .defs
        .iter()
        .any(|d| d.autouse && class_names.contains(&d.name));

    let mut local_pkg_roots = BTreeSet::new();
    for d in &summary.defs {
        if d.autouse
            && let Some(roots) = package_owners.get(&d.name)
        {
            local_pkg_roots.extend(roots.iter().cloned());
        }
    }
    for r in requested {
        if let Some(roots) = package_owners.get(r) {
            local_pkg_roots.extend(roots.iter().cloned());
        }
    }

    let known_safe_local_or_conftest = |name: &str| -> bool {
        is_builtin_pytest_fixture(name)
            || conftest_scope.is_some_and(|s| s.known_safe_names.contains(name))
            || summary.defs.iter().any(|d| {
                d.name == name
                    && !module_names.contains(name)
                    && !package_names.contains(name)
                    && !class_names.contains(name)
                    && !summary.unresolved_imported_names.contains(name)
            })
    };

    // Fail closed if any requested fixture cannot be resolved to a built-in pytest fixture,
    // a `@pytest.mark.parametrize` argname (already excluded), or a provably safe local/conftest/
    // imported/`-p`-plugin fixture (defending against `pytest11` entry-point plugins and dynamic
    // fixture registration).
    let has_unresolved_requested_fixture =
        requested.iter().any(|r| !known_safe_local_or_conftest(r));

    let uses_mod = summary.dynamic_module_scope
        || autouse_mod
        || has_unresolved_requested_fixture
        || requested
            .iter()
            .any(|r| module_names.contains(r) || summary.unresolved_imported_names.contains(r));
    let uses_pkg = summary.dynamic_package_scope
        || autouse_pkg
        || requested.iter().any(|r| package_names.contains(r));
    let uses_cls = summary.dynamic_class_scope
        || autouse_cls
        || requested.iter().any(|r| class_names.contains(r));

    (uses_mod || uses_pkg, uses_pkg, uses_cls, local_pkg_roots)
}

#[derive(Clone, Debug)]
struct ParsedClassDef {
    name: String,
    bases: Vec<String>,
    has_own_stateful_hook: bool,
    has_usefixtures: bool,
    has_test_method: bool,
}

#[derive(Clone, Debug, Default)]
struct ParsedModuleClasses {
    classes: HashMap<String, ParsedClassDef>,
    from_imports: HashMap<String, (usize, String, String)>,
    wildcard_imports: Vec<(usize, String)>,
    module_imports: HashMap<String, String>,
}

fn is_stdlib_stateless_base(module: &str, attr: &str) -> bool {
    matches!(
        (module, attr),
        ("unittest" | "unittest.case", "TestCase")
            | (
                "unittest" | "unittest.async_case",
                "IsolatedAsyncioTestCase"
            )
            | ("typing" | "typing_extensions", "Generic")
            | ("abc", "ABC")
    )
}

fn is_non_test_builtin_base(base: &str) -> bool {
    matches!(
        base,
        "Exception"
            | "BaseException"
            | "ValueError"
            | "RuntimeError"
            | "TypeError"
            | "KeyError"
            | "LookupError"
            | "OSError"
            | "IOError"
            | "AssertionError"
            | "AttributeError"
            | "dict"
            | "list"
            | "tuple"
            | "set"
            | "int"
            | "str"
            | "bytes"
            | "float"
            | "NamedTuple"
            | "Enum"
            | "IntEnum"
            | "StrEnum"
            | "Flag"
            | "IntFlag"
            | "Protocol"
            | "TypedDict"
    )
}

fn parse_import_stmt_aliases(stmt: &str) -> Vec<(String, String)> {
    let Some(rest) = stmt.strip_prefix("import ") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for raw_item in split_top_level_args(rest) {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        if let Some(as_pos) = find_top_level_keyword(item, "as") {
            let mod_name = item[..as_pos].trim();
            let alias = item[as_pos + 2..].trim();
            if !mod_name.is_empty() && !alias.is_empty() && alias.chars().all(is_py_ident_char) {
                out.push((alias.to_owned(), mod_name.to_owned()));
            }
        } else if !item.is_empty() {
            // `import a.b` binds both `a.b` lookup and top-level `a` prefix.
            out.push((item.to_owned(), item.to_owned()));
            if let Some(top) = item.split('.').next()
                && top != item
                && top.chars().all(is_py_ident_char)
            {
                out.push((top.to_owned(), top.to_owned()));
            }
        }
    }
    out
}

fn parse_class_header(stmt: &str) -> Option<(String, Vec<String>)> {
    let rest = stmt.strip_prefix("class ")?.trim_start();
    let colon_pos = find_top_level_colon(rest)?;
    let header = rest[..colon_pos].trim();
    let (cls_name, after_ident) = parse_ident_and_optional_pep695(header)?;
    if let Some(after_open) = after_ident.strip_prefix('(') {
        let bases_raw = after_open.trim_end().strip_suffix(')')?.trim();
        let mut bases = Vec::new();
        for raw_arg in split_top_level_args(bases_raw) {
            let arg = raw_arg.trim();
            if arg.is_empty() {
                continue;
            }
            // Skip keyword arguments like `metaclass=...`, except preserve unknown metaclasses
            // by skipping only non-base kwargs if none; wait: `metaclass=...` could inject hooks,
            // so treat `metaclass=...` as a base token that fails closed unless benign `ABCMeta`.
            if let Some((k, v)) = arg.split_once('=') {
                if k.trim() == "metaclass" {
                    let meta = v.trim();
                    if meta != "ABCMeta" && meta != "abc.ABCMeta" {
                        bases.push(format!("__metaclass__:{meta}"));
                    }
                }
                continue;
            }
            // Strip generic subscript `MyBase[T]` -> `MyBase`.
            let clean = arg.split('[').next().unwrap_or(arg).trim();
            if !clean.is_empty() {
                bases.push(clean.to_owned());
            }
        }
        Some((cls_name.to_owned(), bases))
    } else if after_ident.is_empty() {
        Some((cls_name.to_owned(), Vec::new()))
    } else {
        None
    }
}

fn inspect_class_body_simple_stmt(stmt: &str, active_cls: &mut ParsedClassDef) {
    if let Some((lhs, rhs)) = find_top_level_assign(stmt) {
        if matches!(
            lhs,
            "setup_class" | "teardown_class" | "setUpClass" | "tearDownClass"
        ) {
            active_cls.has_own_stateful_hook = true;
        } else if lhs == "pytestmark" && rhs.contains("usefixtures") {
            active_cls.has_usefixtures = true;
        }
    }
}

fn decorator_has_stateful_fixture_scope(code: &str, bindings: &FixtureDecoratorBindings) -> bool {
    let Some(meta) = parse_decorator_fixture_meta(code, bindings) else {
        return false;
    };
    meta.scope_is_dynamic || matches!(meta.scope.as_deref(), Some("class" | "module" | "package"))
}

fn parse_module_classes(content: &str, python_functions: &[String]) -> ParsedModuleClasses {
    let mut parsed = ParsedModuleClasses::default();
    let logical_lines = split_python_logical_lines(content);
    let mut class_stack: Vec<(usize, ParsedClassDef)> = Vec::new();
    let mut pending_class_decorators: Vec<(usize, String)> = Vec::new();
    let mut fixture_bindings = FixtureDecoratorBindings::default();
    let mut tc_tracker = TypeCheckingTracker::default();
    let mut fn_skip_stack: Vec<usize> = Vec::new();

    let flush_finished = |cur_indent: usize,
                          stack: &mut Vec<(usize, ParsedClassDef)>,
                          classes: &mut HashMap<String, ParsedClassDef>| {
        while stack.last().is_some_and(|(ci, _)| cur_indent <= *ci) {
            if let Some((_, cls)) = stack.pop() {
                classes
                    .entry(cls.name.clone())
                    .and_modify(|existing| {
                        existing.has_own_stateful_hook |= cls.has_own_stateful_hook;
                        existing.has_usefixtures |= cls.has_usefixtures;
                        existing.has_test_method |= cls.has_test_method;
                        for b in &cls.bases {
                            if !existing.bases.contains(b) {
                                existing.bases.push(b.clone());
                            }
                        }
                    })
                    .or_insert(cls);
            }
        }
    };

    for (indent, stmt) in logical_lines {
        let code = stmt.trim();
        if code.is_empty() || tc_tracker.should_skip(indent, code) {
            continue;
        }
        while fn_skip_stack
            .last()
            .is_some_and(|&fn_indent| fn_indent >= indent)
        {
            fn_skip_stack.pop();
        }
        if !fn_skip_stack.is_empty() {
            continue;
        }
        flush_finished(indent, &mut class_stack, &mut parsed.classes);

        if code.starts_with('@') {
            if let Some((_, active_cls)) = class_stack.last_mut() {
                if contains_class_fixture(code)
                    || contains_module_or_package_fixture(code)
                    || decorator_has_stateful_fixture_scope(code, &fixture_bindings)
                {
                    active_cls.has_own_stateful_hook = true;
                }
                if code.contains("usefixtures") {
                    active_cls.has_usefixtures = true;
                }
            }
            pending_class_decorators.retain(|(di, _)| *di == indent);
            pending_class_decorators.push((indent, code.to_owned()));
            continue;
        }

        if class_stack.is_empty() {
            let mut saw_import = false;
            for part in module_level_simple_stmts(code) {
                let _ = update_fixture_bindings_from_stmt(part, &mut fixture_bindings);
                if let Some((dots, mod_name, items)) = parse_from_import_stmt(part) {
                    saw_import = true;
                    match items {
                        ParsedFromImportItems::Wildcard => {
                            parsed.wildcard_imports.push((dots, mod_name));
                        }
                        ParsedFromImportItems::Named(pairs) => {
                            for (orig, alias) in pairs {
                                parsed
                                    .from_imports
                                    .insert(alias, (dots, mod_name.clone(), orig));
                            }
                        }
                    }
                    continue;
                }
                if part.starts_with("import ") {
                    saw_import = true;
                    for (alias, mod_name) in parse_import_stmt_aliases(part) {
                        parsed.module_imports.insert(alias, mod_name);
                    }
                }
            }
            if saw_import {
                pending_class_decorators.clear();
                continue;
            }
        }

        if code.starts_with("class ")
            && let Some((cls_name, bases)) = parse_class_header(code)
        {
            let has_usefixtures = pending_class_decorators
                .iter()
                .any(|(di, dec)| *di == indent && dec.contains("usefixtures"));
            pending_class_decorators.clear();
            let mut new_cls = ParsedClassDef {
                name: cls_name,
                bases,
                has_own_stateful_hook: false,
                has_usefixtures,
                has_test_method: false,
            };
            let has_inline_suite = if let Some(inline_suite) = extract_header_inline_suite(code) {
                for part in split_top_level_semicolons(inline_suite) {
                    inspect_class_body_simple_stmt(part, &mut new_cls);
                }
                true
            } else {
                false
            };
            class_stack.push((indent, new_cls));
            if has_inline_suite {
                // Single-line `class Foo: setup_class = ...` has no indented child block.
                flush_finished(indent, &mut class_stack, &mut parsed.classes);
            }
            continue;
        }

        pending_class_decorators.clear();

        if let Some(rest) = code
            .strip_prefix("def ")
            .or_else(|| code.strip_prefix("async def "))
        {
            if let Some((_, active_cls)) = class_stack.last_mut() {
                let mname = rest
                    .trim_start()
                    .split(|c: char| !is_py_ident_char(c))
                    .next()
                    .unwrap_or("");
                if matches!(
                    mname,
                    "setup_class" | "teardown_class" | "setUpClass" | "tearDownClass"
                ) {
                    active_cls.has_own_stateful_hook = true;
                }
                if matches_pytest_name_pattern(mname, python_functions, "test_")
                    || mname.starts_with("test")
                {
                    active_cls.has_test_method = true;
                }
            }
            if extract_header_inline_suite(code).is_none() {
                fn_skip_stack.push(indent);
            }
        } else if let Some((_, active_cls)) = class_stack.last_mut() {
            for part in module_level_simple_stmts(code) {
                inspect_class_body_simple_stmt(part, active_cls);
            }
        }
    }

    flush_finished(0, &mut class_stack, &mut parsed.classes);
    parsed
}

fn load_parsed_module_classes(
    target_file: &Path,
    canon_target: &Path,
    module_cache: &mut HashMap<PathBuf, Arc<ParsedModuleClasses>>,
    shared_cache: Option<&SharedDiscoveryCache>,
) -> Arc<ParsedModuleClasses> {
    if let Some(local) = module_cache.get(canon_target) {
        return Arc::clone(local);
    }
    let parsed = if let Some(shared) = shared_cache {
        shared.get_or_parse_classes(target_file, canon_target)
    } else {
        Arc::new(
            read_text_lossy(target_file)
                .map(|c| parse_module_classes(&c, &[]))
                .unwrap_or_default(),
        )
    };
    module_cache.insert(canon_target.to_path_buf(), Arc::clone(&parsed));
    parsed
}

#[allow(clippy::too_many_arguments)]
fn resolve_base_class_stateful_recursive(
    root_canon: &Path,
    current_file: &Path,
    base_expr: &str,
    source_roots: &[String],
    module_cache: &mut HashMap<PathBuf, Arc<ParsedModuleClasses>>,
    shared_cache: Option<&SharedDiscoveryCache>,
    active_classes: &mut HashSet<(PathBuf, String)>,
    depth: usize,
) -> bool {
    if depth >= 12 {
        return true;
    }
    let expr = base_expr.trim();
    if expr.is_empty() || expr == "object" {
        return false;
    }
    if expr.starts_with("__metaclass__:") {
        return true;
    }

    let canon_file = canonicalize_with_cache(current_file, shared_cache);
    let mod_info =
        load_parsed_module_classes(current_file, &canon_file, module_cache, shared_cache);

    fn is_django_stateful_test_base(module: &str, attr: &str) -> bool {
        let is_django_mod = module == "django.test"
            || module.starts_with("django.test.")
            || module == "django.contrib.staticfiles.testing"
            || module == "rest_framework.test"
            || module.starts_with("rest_framework.test.")
            || module == "channels.testing"
            || module.starts_with("channels.testing.");
        is_django_mod
            && matches!(
                attr,
                "SimpleTestCase"
                    | "TransactionTestCase"
                    | "TestCase"
                    | "LiveServerTestCase"
                    | "StaticLiveServerTestCase"
                    | "APISimpleTestCase"
                    | "APITransactionTestCase"
                    | "APITestCase"
                    | "ChannelsLiveServerTestCase"
            )
    }

    // Case 1: Dotted base expression, e.g. `unittest.TestCase` or `base_cases.StatefulBase` or `pkg.mod.Base`.
    if let Some((prefix, cls_attr)) = expr.rsplit_once('.') {
        if let Some(resolved_mod) = mod_info.module_imports.get(prefix) {
            if is_stdlib_stateless_base(resolved_mod, cls_attr) {
                return false;
            }
            if is_django_stateful_test_base(resolved_mod, cls_attr) {
                return true;
            }
            if let Some(target) = resolve_module_file_with_cache(
                root_canon,
                current_file,
                0,
                resolved_mod,
                source_roots,
                shared_cache,
                None,
            ) {
                return resolve_named_class_in_file(
                    root_canon,
                    &target,
                    cls_attr,
                    source_roots,
                    module_cache,
                    shared_cache,
                    active_classes,
                    depth + 1,
                );
            }
            return true;
        }

        // Check `from pkg import submod` followed by `submod.Base`.
        if let Some((dots, from_mod, orig_sym)) = mod_info.from_imports.get(prefix) {
            let full_mod = if from_mod.is_empty() {
                orig_sym.clone()
            } else {
                format!("{from_mod}.{orig_sym}")
            };
            if *dots == 0 && is_stdlib_stateless_base(&full_mod, cls_attr) {
                return false;
            }
            if *dots == 0 && is_django_stateful_test_base(&full_mod, cls_attr) {
                return true;
            }
            if let Some(target) = resolve_module_file_with_cache(
                root_canon,
                current_file,
                *dots,
                &full_mod,
                source_roots,
                shared_cache,
                None,
            ) {
                return resolve_named_class_in_file(
                    root_canon,
                    &target,
                    cls_attr,
                    source_roots,
                    module_cache,
                    shared_cache,
                    active_classes,
                    depth + 1,
                );
            }
            return true;
        }

        // Check `import a.b` with `a.b.Base` when `a` was imported.
        if let Some(top) = prefix.split('.').next()
            && let Some(mapped_top) = mod_info.module_imports.get(top)
        {
            let tail = &prefix[top.len()..];
            let full_mod = format!("{mapped_top}{tail}");
            if is_stdlib_stateless_base(&full_mod, cls_attr) {
                return false;
            }
            if is_django_stateful_test_base(&full_mod, cls_attr) {
                return true;
            }
            if let Some(target) = resolve_module_file_with_cache(
                root_canon,
                current_file,
                0,
                &full_mod,
                source_roots,
                shared_cache,
                None,
            ) {
                return resolve_named_class_in_file(
                    root_canon,
                    &target,
                    cls_attr,
                    source_roots,
                    module_cache,
                    shared_cache,
                    active_classes,
                    depth + 1,
                );
            }
        }

        // Unresolvable dotted base -> fail closed.
        return true;
    }

    // Case 2: Bare identifier base class (`StatefulBase`, `TestCase`, etc.).
    // 2a. Same-file class definition.
    if let Some(local_cls) = mod_info.classes.get(expr) {
        return check_parsed_class_stateful(
            root_canon,
            &canon_file,
            local_cls,
            source_roots,
            module_cache,
            shared_cache,
            active_classes,
            depth + 1,
        );
    }

    // 2b. Explicit `from <mod> import <orig> [as <expr>]`.
    if let Some((dots, from_mod, orig_sym)) = mod_info.from_imports.get(expr) {
        if *dots == 0 && is_stdlib_stateless_base(from_mod, orig_sym) {
            return false;
        }
        if *dots == 0 && is_django_stateful_test_base(from_mod, orig_sym) {
            return true;
        }
        if let Some(target) = resolve_module_file_with_cache(
            root_canon,
            current_file,
            *dots,
            from_mod,
            source_roots,
            shared_cache,
            None,
        ) {
            return resolve_named_class_in_file(
                root_canon,
                &target,
                orig_sym,
                source_roots,
                module_cache,
                shared_cache,
                active_classes,
                depth + 1,
            );
        }
        // Unresolvable external import -> fail closed.
        return true;
    }

    // 2c. Wildcard `from <mod> import *`.
    if !mod_info.wildcard_imports.is_empty() {
        for (dots, from_mod) in &mod_info.wildcard_imports {
            if *dots == 0 && is_stdlib_stateless_base(from_mod, expr) {
                return false;
            }
            if let Some(target) = resolve_module_file_with_cache(
                root_canon,
                current_file,
                *dots,
                from_mod,
                source_roots,
                shared_cache,
                None,
            ) {
                let canon_target = canonicalize_with_cache(&target, shared_cache);
                let target_info =
                    load_parsed_module_classes(&target, &canon_target, module_cache, shared_cache);
                if target_info.classes.contains_key(expr)
                    || target_info.from_imports.contains_key(expr)
                {
                    return resolve_named_class_in_file(
                        root_canon,
                        &target,
                        expr,
                        source_roots,
                        module_cache,
                        shared_cache,
                        active_classes,
                        depth + 1,
                    );
                }
            }
        }
    }

    // Unresolvable bare base class -> fail closed.
    true
}

#[allow(clippy::too_many_arguments)]
fn resolve_named_class_in_file(
    root_canon: &Path,
    target_file: &Path,
    class_name: &str,
    source_roots: &[String],
    module_cache: &mut HashMap<PathBuf, Arc<ParsedModuleClasses>>,
    shared_cache: Option<&SharedDiscoveryCache>,
    active_classes: &mut HashSet<(PathBuf, String)>,
    depth: usize,
) -> bool {
    if depth >= 12 {
        return true;
    }
    let canon_target = canonicalize_with_cache(target_file, shared_cache);
    let target_info =
        load_parsed_module_classes(target_file, &canon_target, module_cache, shared_cache);

    if let Some(cls) = target_info.classes.get(class_name) {
        return check_parsed_class_stateful(
            root_canon,
            &canon_target,
            cls,
            source_roots,
            module_cache,
            shared_cache,
            active_classes,
            depth,
        );
    }

    // Follow re-exports (`from .other import BaseClass` inside `target_file`).
    if target_info.from_imports.contains_key(class_name) || !target_info.wildcard_imports.is_empty()
    {
        return resolve_base_class_stateful_recursive(
            root_canon,
            &canon_target,
            class_name,
            source_roots,
            module_cache,
            shared_cache,
            active_classes,
            depth + 1,
        );
    }

    // Class definition not found statically in target module -> fail closed.
    true
}

#[allow(clippy::too_many_arguments)]
fn check_parsed_class_stateful(
    root_canon: &Path,
    file_canon: &Path,
    cls: &ParsedClassDef,
    source_roots: &[String],
    module_cache: &mut HashMap<PathBuf, Arc<ParsedModuleClasses>>,
    shared_cache: Option<&SharedDiscoveryCache>,
    active_classes: &mut HashSet<(PathBuf, String)>,
    depth: usize,
) -> bool {
    if cls.has_own_stateful_hook || (depth > 0 && cls.has_usefixtures) {
        return true;
    }
    let key = (file_canon.to_path_buf(), cls.name.clone());
    if !active_classes.insert(key.clone()) {
        // Cyclic inheritance fails closed.
        return true;
    }
    let mut is_stateful = false;
    for base in &cls.bases {
        if resolve_base_class_stateful_recursive(
            root_canon,
            file_canon,
            base,
            source_roots,
            module_cache,
            shared_cache,
            active_classes,
            depth + 1,
        ) {
            is_stateful = true;
            break;
        }
    }
    active_classes.remove(&key);
    is_stateful
}

fn file_has_inherited_stateful_class(
    root_canon: &Path,
    abs_path: &Path,
    content: &str,
    source_roots: &[String],
    python_functions: &[String],
    python_classes: &[String],
    shared_cache: Option<&SharedDiscoveryCache>,
) -> bool {
    if !content.contains("class ") {
        return false;
    }
    let parsed = Arc::new(parse_module_classes(content, python_functions));
    let has_any_bases = parsed.classes.values().any(|c| !c.bases.is_empty());
    if !has_any_bases {
        return false;
    }
    let canon_file = canonicalize_with_cache(abs_path, shared_cache);
    let mut module_cache = HashMap::new();
    module_cache.insert(canon_file.clone(), Arc::clone(&parsed));
    let mut active_classes = HashSet::new();

    for cls in parsed.classes.values() {
        if cls.bases.is_empty() {
            continue;
        }
        // Ignore pure non-test helper classes like `class CustomErr(ValueError): pass` that do not
        // match configured `python_classes` and define no matching test methods, while inspecting
        // every matching test class, every class with test methods, and every class inheriting a
        // non-builtin base.
        let is_potential_test_class =
            matches_pytest_name_pattern(&cls.name, python_classes, "Test")
                || cls.has_test_method
                || cls.bases.iter().any(|b| !is_non_test_builtin_base(b));
        if !is_potential_test_class {
            continue;
        }
        if check_parsed_class_stateful(
            root_canon,
            &canon_file,
            cls,
            source_roots,
            &mut module_cache,
            shared_cache,
            &mut active_classes,
            0,
        ) {
            return true;
        }
    }
    false
}

fn is_site_packages_plugin_path(path: &Path) -> bool {
    path.components().any(|comp| {
        comp.as_os_str().to_str().is_some_and(|seg| {
            matches!(
                seg.to_ascii_lowercase().as_str(),
                "site-packages" | "dist-packages"
            )
        })
    })
}

fn make_plugin_fixture(
    name: &str,
    is_module_scope: bool,
    is_package_scope: bool,
    is_class_scope: bool,
) -> ConftestFixtureDef {
    make_plugin_fixture_with_deps(
        name,
        is_module_scope,
        is_package_scope,
        is_class_scope,
        false,
        &[],
    )
}

fn make_plugin_fixture_with_deps(
    name: &str,
    is_module_scope: bool,
    is_package_scope: bool,
    is_class_scope: bool,
    autouse: bool,
    deps: &[&str],
) -> ConftestFixtureDef {
    ConftestFixtureDef {
        name: name.to_owned(),
        binding_name: name.to_owned(),
        has_explicit_name: false,
        is_module_scope,
        is_package_scope,
        is_dynamic_scope: false,
        has_dynamic_getfixturevalue: false,
        is_class_scope,
        is_async: false,
        autouse,
        from_session_plugin: true,
        params: deps.iter().map(|&d| d.to_owned()).collect(),
    }
}

fn has_external_dist_info_anchor(root_canon: &Path, target: &Path) -> bool {
    let canon =
        clean_canonical_path(fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf()));
    if crate::isolation::path_is_within(&canon, root_canon) {
        return false;
    }
    let mut cur = canon.parent();
    for _ in 0..4 {
        let Some(dir) = cur else {
            break;
        };
        if let Ok(entries) = fs::read_dir(dir) {
            let has_dist_meta = entries.flatten().any(|e| {
                let low = e.file_name().to_string_lossy().to_ascii_lowercase();
                low.ends_with(".dist-info") || low.ends_with(".egg-info")
            });
            if has_dist_meta {
                return true;
            }
        }
        cur = dir.parent();
    }
    false
}

fn is_installed_external_plugin_path(root_canon: &Path, target: &Path) -> bool {
    let canon =
        clean_canonical_path(fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf()));
    if is_site_packages_plugin_path(&canon) {
        return true;
    }
    has_external_dist_info_anchor(root_canon, &canon)
}

fn known_installed_pytest11_summary(
    root_canon: &Path,
    plug: &str,
    target: &Path,
) -> Option<ConftestFixtureSummary> {
    if !is_installed_external_plugin_path(root_canon, target) {
        return None;
    }
    match plug {
        "pytest_asyncio" | "pytest_asyncio.plugin" => {
            let mut s = ConftestFixtureSummary {
                has_pytest_asyncio_plugin: true,
                ..ConftestFixtureSummary::default()
            };
            for name in ["_module_scoped_runner", "event_loop"] {
                s.defs.push(make_plugin_fixture_with_deps(
                    name,
                    true,
                    false,
                    false,
                    false,
                    &["event_loop_policy"],
                ));
            }
            s.defs.push(make_plugin_fixture_with_deps(
                "_package_scoped_runner",
                false,
                true,
                false,
                false,
                &["event_loop_policy"],
            ));
            s.defs.push(make_plugin_fixture_with_deps(
                "_class_scoped_runner",
                false,
                false,
                true,
                false,
                &["event_loop_policy"],
            ));
            s.defs.push(make_plugin_fixture_with_deps(
                "_function_scoped_runner",
                false,
                false,
                false,
                false,
                &["event_loop_policy"],
            ));
            s.defs.push(make_plugin_fixture(
                "event_loop_policy",
                false,
                false,
                false,
            ));
            s.defs.push(make_plugin_fixture(
                "unused_tcp_port_factory",
                false,
                false,
                false,
            ));
            s.defs.push(make_plugin_fixture_with_deps(
                "unused_tcp_port",
                false,
                false,
                false,
                false,
                &["unused_tcp_port_factory"],
            ));
            s.defs.push(make_plugin_fixture(
                "unused_udp_port_factory",
                false,
                false,
                false,
            ));
            s.defs.push(make_plugin_fixture_with_deps(
                "unused_udp_port",
                false,
                false,
                false,
                false,
                &["unused_udp_port_factory"],
            ));
            Some(s)
        }
        "pytest_mock" | "pytest_mock.plugin" => {
            let mut s = ConftestFixtureSummary::default();
            s.defs
                .push(make_plugin_fixture("module_mocker", true, false, false));
            s.defs
                .push(make_plugin_fixture("package_mocker", false, true, false));
            s.defs
                .push(make_plugin_fixture("class_mocker", false, false, true));
            for name in ["mocker", "session_mocker"] {
                s.defs.push(make_plugin_fixture(name, false, false, false));
            }
            Some(s)
        }
        "anyio.pytest_plugin" => {
            let mut s = ConftestFixtureSummary {
                has_anyio_plugin: true,
                ..ConftestFixtureSummary::default()
            };
            s.defs
                .push(make_plugin_fixture("anyio_backend", true, false, false));
            for name in ["anyio_backend_name", "anyio_backend_options"] {
                s.defs.push(make_plugin_fixture_with_deps(
                    name,
                    true,
                    false,
                    false,
                    false,
                    &["anyio_backend"],
                ));
            }
            s.defs.push(make_plugin_fixture(
                "free_tcp_port_factory",
                false,
                false,
                false,
            ));
            s.defs.push(make_plugin_fixture_with_deps(
                "free_tcp_port",
                false,
                false,
                false,
                false,
                &["free_tcp_port_factory"],
            ));
            s.defs.push(make_plugin_fixture(
                "free_udp_port_factory",
                false,
                false,
                false,
            ));
            s.defs.push(make_plugin_fixture_with_deps(
                "free_udp_port",
                false,
                false,
                false,
                false,
                &["free_udp_port_factory"],
            ));
            Some(s)
        }
        "pytest_django" | "pytest_django.plugin" => {
            // `pytest-django` exposes session- and function-scoped fixtures (plus
            // `_django_setup_unittest`, which is a strict no-op for function tests and plain
            // pytest classes; `django.test.*TestCase` subclasses are already guarded by
            // `file_has_inherited_stateful_class`). Preserve all inter-fixture dependency edges
            // and `autouse` flags so project `conftest.py` overrides (such as a `scope="module"`
            // override of `django_db_setup`, `django_db_keepdb`, or `django_mail_dnsname`)
            // propagate through `_django_db_helper` -> `db` / `_django_db_marker`.
            let mut s = ConftestFixtureSummary::default();
            let specs: &[(&str, bool, &[&str])] = &[
                ("django_test_environment", true, &[]),
                ("django_db_blocker", false, &[]),
                ("django_db_keepdb", false, &[]),
                ("django_db_createdb", false, &[]),
                ("django_db_use_migrations", false, &[]),
                ("django_db_modify_db_settings_tox_suffix", false, &[]),
                ("django_db_modify_db_settings_xdist_suffix", false, &[]),
                (
                    "django_db_modify_db_settings_parallel_suffix",
                    false,
                    &[
                        "django_db_modify_db_settings_tox_suffix",
                        "django_db_modify_db_settings_xdist_suffix",
                    ],
                ),
                (
                    "django_db_modify_db_settings",
                    false,
                    &["django_db_modify_db_settings_parallel_suffix"],
                ),
                (
                    "django_db_setup",
                    false,
                    &[
                        "django_test_environment",
                        "django_db_blocker",
                        "django_db_use_migrations",
                        "django_db_keepdb",
                        "django_db_createdb",
                        "django_db_modify_db_settings",
                    ],
                ),
                (
                    "_django_db_helper",
                    false,
                    &["django_db_setup", "django_db_blocker"],
                ),
                ("db", false, &["_django_db_helper"]),
                ("transactional_db", false, &["_django_db_helper"]),
                (
                    "django_db_reset_sequences",
                    false,
                    &["_django_db_helper", "transactional_db"],
                ),
                (
                    "django_db_serialized_rollback",
                    false,
                    &["_django_db_helper", "db"],
                ),
                ("rf", false, &[]),
                ("async_rf", false, &[]),
                ("client", false, &[]),
                ("async_client", false, &[]),
                ("django_user_model", false, &["db"]),
                ("django_username_field", false, &["django_user_model"]),
                (
                    "admin_user",
                    false,
                    &["db", "django_user_model", "django_username_field"],
                ),
                ("admin_client", false, &["db", "admin_user"]),
                ("settings", false, &[]),
                (
                    "live_server",
                    false,
                    &["django_db_setup", "transactional_db"],
                ),
                ("_live_server_helper", true, &[]),
                ("django_assert_num_queries", false, &[]),
                (
                    "django_assert_max_num_queries",
                    false,
                    &["django_assert_num_queries"],
                ),
                ("django_capture_on_commit_callbacks", false, &[]),
                ("django_mail_dnsname", false, &[]),
                (
                    "django_mail_patch_dns",
                    false,
                    &["monkeypatch", "django_mail_dnsname"],
                ),
                (
                    "mailoutbox",
                    false,
                    &["django_mail_patch_dns", "_dj_autoclear_mailbox"],
                ),
                ("_dj_autoclear_mailbox", true, &[]),
                ("_django_clear_site_cache", true, &[]),
                ("_django_db_marker", true, &["_django_db_helper"]),
                ("_django_isolate_apps", false, &[]),
                ("_django_set_urlconf", true, &[]),
                ("_django_setup_unittest", true, &["django_db_blocker"]),
                ("_template_string_if_invalid_marker", true, &[]),
                (
                    "_fail_for_invalid_template_variable",
                    true,
                    &["_template_string_if_invalid_marker"],
                ),
            ];
            for &(name, autouse, deps) in specs {
                s.defs.push(make_plugin_fixture_with_deps(
                    name, false, false, false, autouse, deps,
                ));
            }
            Some(s)
        }
        "faker" | "faker.contrib.pytest.plugin" => {
            let mut s = ConftestFixtureSummary::default();
            for name in ["faker_session_locale", "faker_locale", "faker_seed"] {
                s.defs.push(make_plugin_fixture(name, false, false, false));
            }
            s.defs.push(make_plugin_fixture_with_deps(
                "_session_faker",
                false,
                false,
                false,
                true,
                &["faker_session_locale", "faker_seed"],
            ));
            s.defs.push(make_plugin_fixture_with_deps(
                "faker",
                false,
                false,
                false,
                false,
                &["_session_faker", "faker_locale", "faker_seed"],
            ));
            Some(s)
        }
        "pytest_httpx" | "pytest_httpx._httpx_mock" => {
            let mut s = ConftestFixtureSummary::default();
            s.defs
                .push(make_plugin_fixture("non_mocked_hosts", false, false, false));
            s.defs.push(make_plugin_fixture_with_deps(
                "httpx_mock",
                false,
                false,
                false,
                false,
                &["non_mocked_hosts"],
            ));
            Some(s)
        }
        "syrupy" => {
            let mut s = ConftestFixtureSummary::default();
            s.defs
                .push(make_plugin_fixture("snapshot", false, false, false));
            Some(s)
        }
        "respx.plugin" => {
            let mut s = ConftestFixtureSummary::default();
            s.defs
                .push(make_plugin_fixture("respx_mock", false, false, false));
            Some(s)
        }
        "pytest_freezegun" => {
            let mut s = ConftestFixtureSummary::default();
            s.defs
                .push(make_plugin_fixture("freezer", false, false, false));
            Some(s)
        }
        "time_machine" => {
            let mut s = ConftestFixtureSummary {
                dynamic_module_scope: true,
                has_unresolved_wildcard_or_plugin: true,
                has_dynamic_startup_hook: true,
                ..ConftestFixtureSummary::default()
            };
            s.defs
                .push(make_plugin_fixture("time_machine", false, false, false));
            Some(s)
        }
        "pytest_examples" => {
            let mut s = ConftestFixtureSummary {
                dynamic_module_scope: true,
                has_unresolved_wildcard_or_plugin: true,
                ..ConftestFixtureSummary::default()
            };
            s.defs.push(make_plugin_fixture(
                "_examples_to_update",
                false,
                false,
                false,
            ));
            s.defs.push(make_plugin_fixture_with_deps(
                "eval_example",
                false,
                false,
                false,
                false,
                &["_examples_to_update"],
            ));
            Some(s)
        }
        "pytest_pretty" => {
            let mut s = ConftestFixtureSummary {
                dynamic_module_scope: true,
                has_unresolved_wildcard_or_plugin: true,
                ..ConftestFixtureSummary::default()
            };
            s.defs.push(make_plugin_fixture_with_deps(
                "pytester_pretty",
                false,
                false,
                false,
                false,
                &["pytester"],
            ));
            Some(s)
        }
        "pytest_benchmark" | "pytest_benchmark.plugin" => {
            let mut s = ConftestFixtureSummary {
                dynamic_module_scope: true,
                has_unresolved_wildcard_or_plugin: true,
                ..ConftestFixtureSummary::default()
            };
            s.defs
                .push(make_plugin_fixture("benchmark", false, false, false));
            s.defs.push(make_plugin_fixture_with_deps(
                "benchmark_weave",
                false,
                false,
                false,
                false,
                &["benchmark"],
            ));
            Some(s)
        }
        "pytest_codspeed" | "pytest_codspeed.plugin" => {
            let mut s = ConftestFixtureSummary {
                dynamic_module_scope: true,
                has_unresolved_wildcard_or_plugin: true,
                ..ConftestFixtureSummary::default()
            };
            s.defs.push(make_plugin_fixture(
                "codspeed_benchmark",
                false,
                false,
                false,
            ));
            s.defs.push(make_plugin_fixture_with_deps(
                "benchmark",
                false,
                false,
                false,
                false,
                &["codspeed_benchmark"],
            ));
            Some(s)
        }
        // Ubiquitous site-packages plugins that only define markers, CLI options, reporting,
        // or property strategies (zero fixtures).
        "hypothesis"
        | "hypothesis.extra.pytestplugin"
        | "_hypothesis_pytestplugin"
        | "pytest_timeout"
        | "pytest_env.plugin"
        | "pytest_sugar"
        | "pytest_randomly"
        | "pytest_metadata.plugin"
        | "pytest_html.plugin"
        | "pytest_rerunfailures"
        | "responses._recorder" => Some(ConftestFixtureSummary::default()),
        _ => None,
    }
}

fn resolve_cli_plugins_fixture_summary_cached(
    root_canon: &Path,
    active_plugins: &[String],
    pythonpath: &[String],
    cache_dir: Option<&Path>,
    use_shared_cache: bool,
    counters: &mut PluginCacheCounters,
) -> ConftestFixtureSummary {
    if active_plugins.is_empty() {
        return ConftestFixtureSummary::default();
    }
    let mut combined = ConftestFixtureSummary::default();
    let shared_plugin_cache =
        use_shared_cache.then(|| SharedDiscoveryCache::new(root_canon, pythonpath));
    let resolved_search_roots = match shared_plugin_cache.as_ref() {
        Some(sc) => sc.base_search_roots.clone(),
        None => build_base_module_search_roots(root_canon, pythonpath),
    };
    let anchor = root_canon.join("conftest.py");
    let now_ns = if cache_dir.is_some() {
        current_time_ns()
    } else {
        0
    };
    let mut ext_path_memo: HashMap<PathBuf, bool> = HashMap::new();
    let mut local_active_stack = HashSet::new();
    let mut local_memo = LocalFixtureMemo::new();

    for plug in active_plugins {
        let mut entry_rec = cache_dir.map(|_| PluginProbeRecorder::new());
        let resolved_target = resolve_module_file_with_cache(
            root_canon,
            &anchor,
            0,
            plug,
            pythonpath,
            if entry_rec.is_some() {
                None
            } else {
                shared_plugin_cache.as_ref()
            },
            entry_rec.as_mut(),
        );
        if let Some(target) = resolved_target {
            let target_canon = canonicalize_with_cache(&target, shared_plugin_cache.as_ref());
            let is_ext_plugin = *ext_path_memo
                .entry(target_canon.clone())
                .or_insert_with(|| is_installed_external_plugin_path(root_canon, &target_canon));
            let is_cacheable_plugin =
                is_ext_plugin || !crate::isolation::path_is_within(&target_canon, root_canon);
            let sub = if let Some(known) = if is_ext_plugin {
                known_installed_pytest11_summary(root_canon, plug, &target_canon)
            } else {
                None
            } {
                known
            } else if let Some(cd) = cache_dir
                && is_cacheable_plugin
                && let Some(cf) = plugin_summary_cache_file(
                    cd,
                    plug,
                    is_ext_plugin,
                    &target,
                    &target_canon,
                    &resolved_search_roots,
                )
            {
                if let Some(hit) = lookup_plugin_summary_cache(
                    &cf,
                    plug,
                    is_ext_plugin,
                    &target,
                    &target_canon,
                    &resolved_search_roots,
                    now_ns,
                ) {
                    counters.plugin_hits += 1;
                    hit
                } else {
                    counters.plugin_misses += 1;
                    let mut rec = entry_rec.unwrap_or_default();
                    let mut plug_stack = HashSet::new();
                    let mut plug_memo = LocalFixtureMemo::new();
                    let mut ctx = FixtureScanCtx {
                        shared: None,
                        recorder: Some(&mut rec),
                        now_ns,
                    };
                    let (computed, _) = parse_module_fixtures_recursive_inner(
                        root_canon,
                        &target,
                        pythonpath,
                        &mut plug_stack,
                        &mut plug_memo,
                        &mut ctx,
                        0,
                        is_ext_plugin,
                        !is_ext_plugin,
                    );
                    if let (Some(tp_str), Some(tc_str), Some(roots_str), Some(recorded)) = (
                        target.to_str(),
                        target_canon.to_str(),
                        resolved_search_roots
                            .iter()
                            .map(|r| r.to_str().map(str::to_owned))
                            .collect::<Option<Vec<_>>>(),
                        rec.into_parts(),
                    ) {
                        store_plugin_summary_cache(
                            &cf,
                            PluginSummaryCachePayload {
                                plug: plug.clone(),
                                is_ext_plugin,
                                target_path: tp_str.to_owned(),
                                target_canon: tc_str.to_owned(),
                                resolved_search_roots: roots_str,
                                visited_files: recorded.visited_files,
                                resolved_probes: recorded.resolved_probes,
                                negative_probes: recorded.negative_probes,
                                negative_dir_probes: recorded.negative_dir_probes,
                                summary: computed.clone(),
                            },
                        );
                    }
                    computed
                }
            } else {
                let mut ctx = FixtureScanCtx {
                    shared: shared_plugin_cache.as_ref(),
                    recorder: None,
                    now_ns: 0,
                };
                parse_module_fixtures_recursive_inner(
                    root_canon,
                    &target,
                    pythonpath,
                    &mut local_active_stack,
                    &mut local_memo,
                    &mut ctx,
                    0,
                    is_ext_plugin,
                    !is_ext_plugin,
                )
                .0
            };
            combined.dynamic_module_scope |= sub.dynamic_module_scope;
            combined.dynamic_package_scope |= sub.dynamic_package_scope;
            combined.has_dynamic_scope |= sub.has_dynamic_scope;
            combined.dynamic_class_scope |= sub.dynamic_class_scope;
            combined.has_unresolved_wildcard_or_plugin |= sub.has_unresolved_wildcard_or_plugin;
            combined.has_conftest_plugin_registration |= sub.has_conftest_plugin_registration;
            combined.has_dynamic_startup_hook |= sub.has_dynamic_startup_hook;
            combined.has_pytest_asyncio_plugin |= sub.has_pytest_asyncio_plugin;
            combined.has_anyio_plugin |= sub.has_anyio_plugin;
            combined
                .unresolved_imported_names
                .extend(sub.unresolved_imported_names);
            combined.defs.extend(sub.defs.into_iter().map(|mut d| {
                d.from_session_plugin = true;
                d
            }));
        } else {
            // An unresolvable active `-p <plugin>` (external/installed plugin or entry point)
            // may define `autouse=True` / module-scoped fixtures or dynamically register a
            // `conftest.py` provider; fail closed conservatively.
            combined.dynamic_module_scope = true;
            combined.has_unresolved_wildcard_or_plugin = true;
            combined.has_conftest_plugin_registration = true;
            combined.has_dynamic_startup_hook = true;
        }
    }
    combined
}

/// Per-file ancestor `conftest.py` isolation metadata used by the scheduler and warm daemon to
/// preserve pure-fixture pools on pytest 9.2+ while pinning/recycling hook-bearing subdirectory
/// `conftest.py` scopes per worker rather than globally.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileConftestScope {
    /// Canonical directory containing this test file.
    pub parent_dir: PathBuf,
    /// Ancestor subdirectory `conftest.py` directories (strictly inside `canon_root`) that define
    /// global hooks, `pytest_plugins`, or module-level imperative side effects (or all
    /// subdirectory `conftest.py` directories when running on pytest < 9.2).
    pub non_isolated_conftests: BTreeSet<PathBuf>,
}

fn pytest_version_probe_cache() -> &'static RwLock<HashMap<String, bool>> {
    static CACHE: OnceLock<RwLock<HashMap<String, bool>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn parse_major_minor_version_str(raw: &str) -> Option<(u32, u32)> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '\'' || c == '"' || c == ' ');
    let mut parts = trimmed.split('.');
    let lead_digits = |seg: &str| -> Option<u32> {
        let digits: String = seg.chars().take_while(char::is_ascii_digit).collect();
        (!digits.is_empty()).then(|| digits.parse::<u32>().ok())?
    };
    let major = lead_digits(parts.next()?)?;
    let minor = lead_digits(parts.next()?)?;
    Some((major, minor))
}

fn parse_pytest_version_py(text: &str) -> Option<(u32, u32)> {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if (line.starts_with("__version__") || line.starts_with("version "))
            && let Some((_, rhs)) = line.split_once('=')
        {
            let val = rhs.rsplit('=').next().unwrap_or(rhs).trim();
            if let Some(ver) = parse_major_minor_version_str(val) {
                return Some(ver);
            }
        }
        if (line.starts_with("__version_tuple__") || line.starts_with("version_tuple"))
            && let Some(open) = line.find('(')
            && let Some(close) = line[open + 1..].find(')')
        {
            let inner = &line[open + 1..open + 1 + close];
            let nums: Vec<u32> = inner
                .split(',')
                .take(2)
                .filter_map(|s| s.trim().trim_matches(['\'', '"']).parse::<u32>().ok())
                .collect();
            if nums.len() == 2 {
                return Some((nums[0], nums[1]));
            }
        }
    }
    None
}

fn detect_pytest_version_in_search_dirs(search_dirs: &[PathBuf]) -> Option<(u32, u32)> {
    for dir in search_dirs {
        let ver_py = dir.join("_pytest").join("_version.py");
        if ver_py.is_file()
            && let Some(text) = read_text_lossy(&ver_py)
            && let Some(ver) = parse_pytest_version_py(&text)
        {
            return Some(ver);
        }
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let low = name.to_ascii_lowercase();
                if let Some(rest) = low.strip_prefix("pytest-")
                    && let Some(ver_part) = rest
                        .strip_suffix(".dist-info")
                        .or_else(|| rest.strip_suffix(".egg-info"))
                    && let Some(ver) = parse_major_minor_version_str(ver_part)
                {
                    return Some(ver);
                }
            }
        }
    }
    None
}

/// Return `true` when the active Python environment has `pytest >= 9.2` (where
/// `_prepare_fixturemanager_for_unit` isolates pure-fixture subdirectory `conftest.py` files
/// across sibling directories without leaking fixtures).
pub(crate) fn detect_pytest_supports_addopts_pythonpath_override(
    project_root: &Path,
    python_exe: Option<&str>,
    pythonpath: Option<&str>,
    env_map: Option<&BTreeMap<String, String>>,
) -> bool {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let search_dirs = crate::env_fp::collect_python_plugin_search_dirs(
        &root_canon,
        python_exe,
        &[],
        pythonpath,
        env_map,
    );
    detect_pytest_supports_addopts_pythonpath_override_with_dirs(
        &root_canon,
        &search_dirs,
        python_exe,
        pythonpath,
        env_map,
    )
}

fn detect_pytest_supports_addopts_pythonpath_override_with_dirs(
    root_canon: &Path,
    search_dirs: &[PathBuf],
    python_exe: Option<&str>,
    pythonpath: Option<&str>,
    env_map: Option<&BTreeMap<String, String>>,
) -> bool {
    for dir in search_dirs {
        let cfg_init = dir.join("_pytest").join("config").join("__init__.py");
        if cfg_init.is_file()
            && let Some(text) = read_text_lossy(&cfg_init)
        {
            return text.contains("parse_override_ini(self.known_args_namespace.override_ini)");
        }
    }
    if let Some((major, minor)) = detect_pytest_version_in_search_dirs(search_dirs) {
        return major > 9 || (major == 9 && minor >= 1);
    }
    let Some(py_exe) = python_exe.filter(|s| !s.trim().is_empty()) else {
        return false;
    };
    static ADDOPTS_PROBE_CACHE: std::sync::OnceLock<std::sync::RwLock<HashMap<String, bool>>> =
        std::sync::OnceLock::new();
    let cache = ADDOPTS_PROBE_CACHE.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
    let cache_key = format!(
        "{}|{}|{}",
        py_exe,
        pythonpath.unwrap_or(""),
        env_map
            .and_then(|m| crate::env_fp::env_get(m, "PATH"))
            .unwrap_or("")
    );
    if let Ok(guard) = cache.read()
        && let Some(&cached) = guard.get(&cache_key)
    {
        return cached;
    }
    let mut cmd = std::process::Command::new(py_exe);
    cmd.current_dir(root_canon)
        .args([
            "-c",
            "import inspect, _pytest.config; print('1' if 'parse_override_ini(self.known_args_namespace.override_ini)' in inspect.getsource(_pytest.config.Config.parse) else '0')",
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(map) = env_map {
        for (k, v) in map {
            cmd.env(k, v);
        }
    }
    if let Some(pp) = pythonpath {
        cmd.env("PYTHONPATH", pp);
    }
    let supported = cmd
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .is_some_and(|s| s.trim() == "1");
    if let Ok(mut guard) = cache.write() {
        if guard.len() >= 64 {
            guard.clear();
        }
        guard.insert(cache_key, supported);
    }
    supported
}

pub fn detect_pytest_supports_isolated_subdir_conftests(
    project_root: &Path,
    python_exe: &str,
    pythonpath: Option<&str>,
    env_map: Option<&BTreeMap<String, String>>,
) -> bool {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let search_dirs = crate::env_fp::collect_python_plugin_search_dirs(
        &root_canon,
        Some(python_exe),
        &[],
        pythonpath,
        env_map,
    );
    if let Some((major, minor)) = detect_pytest_version_in_search_dirs(&search_dirs) {
        return major > 9 || (major == 9 && minor >= 2);
    }

    let cache_key = format!(
        "{}|{}|{}",
        python_exe,
        pythonpath.unwrap_or(""),
        env_map
            .and_then(|m| crate::env_fp::env_get(m, "PATH"))
            .unwrap_or("")
    );
    if let Ok(guard) = pytest_version_probe_cache().read()
        && let Some(&cached) = guard.get(&cache_key)
    {
        return cached;
    }

    let mut cmd = std::process::Command::new(python_exe);
    cmd.current_dir(&root_canon)
        .args(["-c", "import pytest; print(pytest.__version__)"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(map) = env_map {
        for (k, v) in map {
            cmd.env(k, v);
        }
    }
    if let Some(pp) = pythonpath {
        cmd.env("PYTHONPATH", pp);
    }
    let supported = cmd
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| parse_major_minor_version_str(&s))
        .is_some_and(|(major, minor)| major > 9 || (major == 9 && minor >= 2));

    if let Ok(mut guard) = pytest_version_probe_cache().write() {
        if guard.len() >= 64 {
            guard.clear();
        }
        guard.insert(cache_key, supported);
    }
    supported
}

fn is_valid_py_ident(s: &str) -> bool {
    !s.is_empty() && !s.starts_with(|c: char| c.is_ascii_digit()) && s.chars().all(is_py_ident_char)
}

fn is_pure_conftest_chained_method(method: &str) -> bool {
    matches!(
        method,
        "resolve"
            | "expanduser"
            | "absolute"
            | "joinpath"
            | "with_name"
            | "with_suffix"
            | "with_stem"
            | "as_posix"
            | "as_uri"
            | "relative_to"
            | "is_absolute"
            | "exists"
            | "is_file"
            | "is_dir"
            | "strip"
            | "lstrip"
            | "rstrip"
            | "split"
            | "rsplit"
            | "splitlines"
            | "join"
            | "replace"
            | "lower"
            | "upper"
            | "title"
            | "encode"
            | "decode"
            | "startswith"
            | "endswith"
    )
}

fn is_path_or_str_returning_method(method: &str) -> bool {
    matches!(
        method,
        "resolve"
            | "expanduser"
            | "absolute"
            | "joinpath"
            | "with_name"
            | "with_suffix"
            | "with_stem"
            | "as_posix"
            | "as_uri"
            | "relative_to"
            | "strip"
            | "lstrip"
            | "rstrip"
            | "join"
            | "replace"
            | "lower"
            | "upper"
            | "title"
            | "encode"
            | "decode"
    )
}

fn is_pure_stdlib_module_call(mod_root: &str, attr_rest: &str) -> bool {
    matches!(
        (mod_root, attr_rest),
        (
            "pathlib",
            "Path" | "PurePath" | "PurePosixPath" | "PureWindowsPath"
        ) | (
            "os.path" | "posixpath" | "ntpath",
            "join"
                | "dirname"
                | "basename"
                | "abspath"
                | "normpath"
                | "realpath"
                | "expanduser"
                | "splitext"
        ) | (
            "os",
            "path.join"
                | "path.dirname"
                | "path.basename"
                | "path.abspath"
                | "path.normpath"
                | "path.realpath"
                | "path.expanduser"
                | "path.splitext"
                | "fspath"
                | "getenv"
                | "environ.get"
        ) | ("re", "compile" | "escape")
            | ("decimal", "Decimal")
            | ("uuid", "UUID")
            | ("collections", "namedtuple")
            | (
                "typing" | "typing_extensions",
                "TypeVar" | "NewType" | "ParamSpec"
            )
            | ("functools", "partial")
            | (
                "datetime",
                "datetime" | "date" | "time" | "timedelta" | "timezone"
            )
    )
}

fn expr_has_formatted_string_outside_quotes(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' {
            break;
        }
        if b == b'"' || b == b'\'' {
            let mut p = i;
            while p > 0 && (bytes[p - 1].is_ascii_alphanumeric() || bytes[p - 1] == b'_') {
                p -= 1;
            }
            // Check 1- or 2-character string prefix immediately preceding the opening quote.
            let prefix_has_fmt = match &bytes[p..i] {
                [c1] => matches!(*c1, b'f' | b'F' | b't' | b'T'),
                [c2, c1] if c2.is_ascii_alphabetic() && c1.is_ascii_alphabetic() => {
                    matches!(*c2, b'f' | b'F' | b't' | b'T')
                        || matches!(*c1, b'f' | b'F' | b't' | b'T')
                }
                _ => false,
            };
            if prefix_has_fmt {
                return true;
            }
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            let step = if triple { 3 } else { 1 };
            i += step;
            let mut escape = false;
            while i < bytes.len() {
                if escape {
                    escape = false;
                    i += 1;
                    continue;
                }
                if bytes[i] == b'\\' {
                    escape = true;
                    i += 1;
                    continue;
                }
                if triple {
                    if i + 2 < bytes.len()
                        && bytes[i] == b
                        && bytes[i + 1] == b
                        && bytes[i + 2] == b
                    {
                        i += 3;
                        break;
                    }
                } else if bytes[i] == b {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    false
}

fn is_safe_unresolved_conftest_import_root(top_pkg: &str) -> bool {
    is_known_non_fixture_module_root(top_pkg) && !is_dynamic_stdlib_module(top_pkg)
        || matches!(
            top_pkg,
            "pytest_asyncio"
                | "pytest_mock"
                | "pytest_django"
                | "anyio"
                | "hypothesis"
                | "faker"
                | "freezegun"
                | "responses"
                | "respx"
                | "syrupy"
                | "httpx"
                | "pydantic"
                | "fastapi"
                | "starlette"
                | "flask"
                | "sqlalchemy"
        )
}

struct PureConftestEnv {
    pure_module_aliases: HashMap<String, String>,
    pure_callable_symbols: HashSet<String>,
    path_or_str_callable_symbols: HashSet<String>,
    pure_base_symbols: HashSet<String>,
    enum_base_symbols: HashSet<String>,
    abc_meta_symbols: HashSet<String>,
    type_checking_symbols: HashSet<String>,
    pure_local_classes: HashSet<String>,
    pure_enum_classes: HashSet<String>,
    local_classes_with_methods_or_dunders: HashSet<String>,
    pytest_modules: HashSet<String>,
    safe_path_or_str_vars: HashSet<String>,
    shadowed_names: HashSet<String>,
    fixture_bindings: FixtureDecoratorBindings,
    future_annotations: bool,
}

impl Default for PureConftestEnv {
    fn default() -> Self {
        Self {
            pure_module_aliases: HashMap::new(),
            pure_callable_symbols: HashSet::new(),
            path_or_str_callable_symbols: HashSet::new(),
            pure_base_symbols: HashSet::new(),
            enum_base_symbols: HashSet::new(),
            abc_meta_symbols: HashSet::new(),
            type_checking_symbols: HashSet::new(),
            pure_local_classes: HashSet::new(),
            pure_enum_classes: HashSet::new(),
            local_classes_with_methods_or_dunders: HashSet::new(),
            pytest_modules: HashSet::new(),
            safe_path_or_str_vars: HashSet::new(),
            shadowed_names: HashSet::new(),
            fixture_bindings: FixtureDecoratorBindings {
                fixture_modules: HashSet::new(),
                direct_aliases: HashMap::new(),
                functools_modules: HashSet::new(),
                partial_aliases: HashSet::new(),
            },
            future_annotations: false,
        }
    }
}

impl PureConftestEnv {
    fn clear_symbol_provenance(&mut self, name: &str) {
        self.pure_module_aliases.remove(name);
        self.pure_callable_symbols.remove(name);
        self.path_or_str_callable_symbols.remove(name);
        self.pure_base_symbols.remove(name);
        self.enum_base_symbols.remove(name);
        self.abc_meta_symbols.remove(name);
        self.type_checking_symbols.remove(name);
        self.pure_local_classes.remove(name);
        self.pure_enum_classes.remove(name);
        self.local_classes_with_methods_or_dunders.remove(name);
        self.pytest_modules.remove(name);
        self.safe_path_or_str_vars.remove(name);
        self.fixture_bindings.fixture_modules.remove(name);
        self.fixture_bindings.direct_aliases.remove(name);
        self.fixture_bindings.functools_modules.remove(name);
        self.fixture_bindings.partial_aliases.remove(name);
        self.shadowed_names.insert(name.to_owned());
    }

    fn is_shadowed(&self, name: &str, extra_shadowed: Option<&HashSet<String>>) -> bool {
        self.shadowed_names.contains(name) || extra_shadowed.is_some_and(|s| s.contains(name))
    }
}

fn is_provenanced_conftest_fixture_callee(
    callee: &str,
    env: &PureConftestEnv,
    extra_shadowed: Option<&HashSet<String>>,
) -> bool {
    let clean = callee.trim();
    if clean.is_empty() {
        return false;
    }
    if is_valid_py_ident(clean) {
        return !extra_shadowed.is_some_and(|s| s.contains(clean))
            && env.fixture_bindings.direct_aliases.contains_key(clean);
    }
    if let Some((mod_part, rest)) = clean.split_once('.') {
        let mod_alias = mod_part.trim();
        let attr = rest.trim();
        if !is_valid_py_ident(mod_alias) || extra_shadowed.is_some_and(|s| s.contains(mod_alias)) {
            return false;
        }
        if env.fixture_bindings.fixture_modules.contains(mod_alias)
            && matches!(attr, "fixture" | "yield_fixture" | "async_fixture")
        {
            return true;
        }
        if env
            .pure_module_aliases
            .get(mod_alias)
            .is_some_and(|m| m == "_pytest")
            && matches!(attr, "fixtures.fixture" | "fixtures.yield_fixture")
        {
            return true;
        }
    }
    false
}

fn is_forbidden_conftest_class_hook_attr(name: &str) -> bool {
    matches!(
        name,
        "__init_subclass__"
            | "__set_name__"
            | "__metaclass__"
            | "__class_getitem__"
            | "__subclasshook__"
            | "__instancecheck__"
            | "__subclasscheck__"
            | "__mro_entries__"
            | "__prepare__"
    )
}

fn is_proven_safe_typecheck_classinfo(
    expr: &str,
    env: &PureConftestEnv,
    extra_shadowed: Option<&HashSet<String>>,
    depth: usize,
) -> bool {
    if depth > 4 {
        return false;
    }
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('(') && trimmed.ends_with(')') {
        let Some(inner) = extract_balanced_paren_inner(trimmed, 0) else {
            return false;
        };
        if inner.len() + 2 == trimmed.len() {
            let elems = split_top_level_args(inner);
            return !elems.is_empty()
                && elems.iter().all(|el| {
                    let item = el.trim();
                    !item.is_empty()
                        && !item.starts_with('*')
                        && find_top_level_assign(item).is_none()
                        && is_proven_safe_typecheck_classinfo(item, env, extra_shadowed, depth + 1)
                });
        }
    }
    is_valid_py_ident(trimmed)
        && !env.is_shadowed(trimmed, extra_shadowed)
        && matches!(
            trimmed,
            "int"
                | "float"
                | "str"
                | "bytes"
                | "bytearray"
                | "bool"
                | "list"
                | "tuple"
                | "dict"
                | "set"
                | "frozenset"
                | "complex"
                | "range"
                | "slice"
                | "object"
                | "Exception"
                | "BaseException"
                | "ValueError"
                | "RuntimeError"
                | "TypeError"
                | "KeyError"
                | "LookupError"
                | "OSError"
                | "IOError"
                | "AssertionError"
                | "AttributeError"
        )
}

fn is_proven_safe_isinstance_subject(
    expr: &str,
    env: &PureConftestEnv,
    extra_shadowed: Option<&HashSet<String>>,
) -> bool {
    let unparen = strip_balanced_outer_parens(expr.trim());
    if unparen.is_empty() {
        return false;
    }
    if matches!(unparen, "None" | "True" | "False") {
        return true;
    }
    if unparen.bytes().any(|b| b.is_ascii_digit())
        && unparen.chars().all(|c| c.is_ascii_digit() || c == '_')
    {
        return true;
    }
    is_proven_path_or_str_expr(unparen, env, extra_shadowed)
        || is_proven_safe_typecheck_classinfo(unparen, env, extra_shadowed, 0)
}

fn is_pure_conftest_builtin_call(
    callee: &str,
    call_args_inner: &str,
    env: &PureConftestEnv,
    extra_shadowed: Option<&HashSet<String>>,
) -> bool {
    match callee {
        // Higher-order builtins (`map`, `filter`, `iter(fn, sentinel)`) invoke arbitrary callbacks
        // eagerly when consumed; exclude them completely.
        "sorted" => {
            let args = split_top_level_args(call_args_inner);
            !args.is_empty()
                && args.iter().all(|raw| {
                    let arg = raw.trim();
                    !arg.starts_with('*')
                        && match find_top_level_assign(arg) {
                            Some((kw, _)) => kw.trim() == "reverse",
                            None => true,
                        }
                })
        }
        "min" | "max" => {
            let args = split_top_level_args(call_args_inner);
            !args.is_empty()
                && args.iter().all(|raw| {
                    let arg = raw.trim();
                    !arg.starts_with("**")
                        && match find_top_level_assign(arg) {
                            Some((kw, _)) => kw.trim() == "default",
                            None => true,
                        }
                })
        }
        "isinstance" => {
            let args = split_top_level_args(call_args_inner);
            args.len() == 2
                && !args.iter().any(|raw| {
                    let arg = raw.trim();
                    arg.starts_with('*') || find_top_level_assign(arg).is_some()
                })
                && is_proven_safe_isinstance_subject(&args[0], env, extra_shadowed)
                && is_proven_safe_typecheck_classinfo(&args[1], env, extra_shadowed, 0)
        }
        "issubclass" => {
            let args = split_top_level_args(call_args_inner);
            args.len() == 2
                && !args.iter().any(|raw| {
                    let arg = raw.trim();
                    arg.starts_with('*') || find_top_level_assign(arg).is_some()
                })
                && is_proven_safe_typecheck_classinfo(&args[0], env, extra_shadowed, 0)
                && is_proven_safe_typecheck_classinfo(&args[1], env, extra_shadowed, 0)
        }
        "int" | "float" | "str" | "bytes" | "bytearray" | "bool" | "list" | "tuple" | "dict"
        | "set" | "frozenset" | "range" | "len" | "sum" | "abs" | "round" | "reversed"
        | "enumerate" | "zip" | "slice" | "complex" | "object" | "chr" | "ord" | "hex" | "oct"
        | "bin" | "repr" | "ascii" | "hash" | "id" | "any" | "all" | "pow" | "divmod" => true,
        _ => false,
    }
}

fn is_safe_conftest_fixture_call_args(
    call_args_inner: &str,
    env: &PureConftestEnv,
    extra_shadowed: Option<&HashSet<String>>,
) -> bool {
    for raw_arg in split_top_level_args(call_args_inner) {
        let arg = raw_arg.trim();
        if arg.is_empty() {
            continue;
        }
        if arg.starts_with('*') {
            return false;
        }
        if let Some((kw, val)) = find_top_level_assign(arg) {
            let kw = kw.trim();
            let val = strip_balanced_outer_parens(val.trim());
            if kw == "scope" {
                if !consume_plain_string_literal(val)
                    .is_some_and(|(_, _, rest)| rest.trim().is_empty())
                {
                    return false;
                }
            } else if kw == "ids" {
                let ids_ok = val == "None"
                    || (val.starts_with('[') && val.ends_with(']'))
                    || (val.starts_with('(') && val.ends_with(')'))
                    || (matches!(val, "str" | "int" | "float" | "repr" | "ascii")
                        && !env.is_shadowed(val, extra_shadowed));
                if !ids_ok {
                    return false;
                }
            }
        } else {
            let unparen = strip_balanced_outer_parens(arg);
            if !consume_plain_string_literal(unparen)
                .is_some_and(|(_, _, rest)| rest.trim().is_empty())
            {
                return false;
            }
        }
    }
    true
}

fn collect_expr_local_bound_idents_or_reject(expr: &str) -> Option<HashSet<String>> {
    if contains_token_outside_strings(expr, ":=") {
        return None;
    }
    let bytes = expr.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut locals = HashSet::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        if bytes[i..].starts_with(b"lambda") {
            let before_ok =
                i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            let after_lam = i + 6;
            let after_ok = after_lam >= bytes.len()
                || (!bytes[after_lam].is_ascii_alphanumeric() && bytes[after_lam] != b'_');
            if before_ok && after_ok && expr.contains('(') {
                return None;
            }
        }
        if bytes[i..].starts_with(b"for") {
            let before_ok = i == 0
                || (!bytes[i - 1].is_ascii_alphanumeric()
                    && bytes[i - 1] != b'_'
                    && bytes[i - 1] < 0x80);
            let after_for = i + 3;
            let after_ok = after_for < bytes.len()
                && !bytes[after_for].is_ascii_alphanumeric()
                && bytes[after_for] != b'_'
                && bytes[after_for] < 0x80;
            if before_ok && after_ok {
                // Scan forward to matching standalone `in` and ensure the loop target consists
                // solely of plain identifiers, whitespace, commas, and grouping parens (rejecting
                // attribute/subscript targets such as `[1 for os.environ['K'] in ['1']]`), while
                // recording all comprehension-bound identifiers so `[len([1]) for len in [bad]]`
                // cannot invoke a shadowed callable!
                let mut j = after_for;
                let mut found_in = None;
                while j < bytes.len() {
                    if bytes[j] == b'"' || bytes[j] == b'\'' || bytes[j] == b'#' {
                        return None;
                    }
                    if bytes[j..].starts_with(b"in") {
                        let in_before_ok =
                            !bytes[j - 1].is_ascii_alphanumeric() && bytes[j - 1] != b'_';
                        let after_in = j + 2;
                        let in_after_ok = after_in < bytes.len()
                            && (!bytes[after_in].is_ascii_alphanumeric()
                                && bytes[after_in] != b'_');
                        if in_before_ok && in_after_ok {
                            found_in = Some(j);
                            break;
                        }
                    }
                    j += 1;
                }
                let in_idx = found_in?;
                let target_slice = expr[after_for..in_idx].trim();
                if target_slice.is_empty()
                    || !target_slice.chars().all(|c| {
                        is_py_ident_char(c)
                            || c.is_ascii_whitespace()
                            || matches!(c, ',' | '(' | ')')
                    })
                {
                    return None;
                }
                for tok in target_slice.split(|c: char| !is_py_ident_char(c)) {
                    if !tok.is_empty() {
                        if !is_valid_py_ident(tok) {
                            return None;
                        }
                        locals.insert(tok.to_owned());
                    }
                }
                i = in_idx + 2;
                continue;
            }
        }
        i += 1;
    }
    Some(locals)
}

fn is_provenanced_type_checking_guard(
    code: &str,
    env: &PureConftestEnv,
    extra_shadowed: Option<&HashSet<String>>,
) -> bool {
    let after_if = if let Some(rest) = code.strip_prefix("if ") {
        rest
    } else if code.starts_with("if(") {
        &code[2..]
    } else {
        return false;
    };
    let Some(colon_pos) = find_top_level_colon(after_if) else {
        return false;
    };
    let cond = strip_balanced_outer_parens(after_if[..colon_pos].trim());
    if is_valid_py_ident(cond)
        && env.type_checking_symbols.contains(cond)
        && !extra_shadowed.is_some_and(|s| s.contains(cond))
    {
        return true;
    }
    if let Some((raw_alias, raw_attr)) = cond.split_once('.') {
        let m_alias = raw_alias.trim();
        let attr = raw_attr.trim();
        if is_valid_py_ident(m_alias)
            && attr == "TYPE_CHECKING"
            && !extra_shadowed.is_some_and(|s| s.contains(m_alias))
            && env
                .pure_module_aliases
                .get(m_alias)
                .is_some_and(|m| matches!(m.as_str(), "typing" | "typing_extensions"))
        {
            return true;
        }
    }
    false
}

fn extract_trailing_primary(s: &str) -> Option<&str> {
    let trimmed = s.trim_end();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut skip_until = 0usize;
    let mut seg_start: Vec<usize> = vec![0];
    let mut word_start: Option<usize> = None;

    for (i, ch) in trimmed.char_indices() {
        if i < skip_until {
            continue;
        }
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    skip_until = i + 3;
                }
            } else if bytes[i] == q {
                quote = None;
            }
            continue;
        }
        if ch == '#' {
            return None;
        }
        if let Some(ws) = word_start
            && !is_py_ident_char(ch)
        {
            if matches!(
                &trimmed[ws..i],
                "and"
                    | "or"
                    | "not"
                    | "in"
                    | "is"
                    | "if"
                    | "else"
                    | "for"
                    | "lambda"
                    | "return"
                    | "yield"
                    | "await"
            ) && let Some(top) = seg_start.last_mut()
            {
                *top = i;
            }
            word_start = None;
        } else if word_start.is_none() && is_py_ident_char(ch) {
            word_start = Some(i);
        }
        if ch == '"' || ch == '\'' {
            let q = ch as u8;
            let triple = i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q;
            quote = Some((q, triple));
            if triple {
                skip_until = i + 3;
            }
            continue;
        }
        match ch {
            '(' | '[' | '{' => seg_start.push(i + 1),
            ')' | ']' | '}' => {
                if seg_start.len() <= 1 {
                    return None;
                }
                seg_start.pop();
            }
            ',' | ':' | ';' | '/' | '+' | '-' | '*' | '%' | '|' | '&' | '^' | '=' | '<' | '>'
            | '!' | '~' => {
                if let Some(top) = seg_start.last_mut() {
                    *top = i + ch.len_utf8();
                }
            }
            _ => {}
        }
    }
    if quote.is_some() {
        return None;
    }
    let start = *seg_start.last()?;
    let candidate = trimmed[start..].trim();
    (!candidate.is_empty()).then_some(candidate)
}

fn split_top_level_single_slash(expr: &str) -> Option<Vec<&str>> {
    let bytes = expr.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut depth = 0usize;
    let mut parts = Vec::new();
    let mut last = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                i += 1;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let triple = i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            quote = Some((b, triple));
            i += if triple { 3 } else { 1 };
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'/' if depth == 0 => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    i += 2;
                    continue;
                }
                parts.push(&expr[last..i]);
                last = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if parts.is_empty() {
        return None;
    }
    parts.push(&expr[last..]);
    Some(parts)
}

fn is_proven_path_or_str_expr(
    expr: &str,
    env: &PureConftestEnv,
    extra_shadowed: Option<&HashSet<String>>,
) -> bool {
    is_proven_path_or_str_expr_inner(expr, env, extra_shadowed, 0)
}

fn is_proven_path_or_str_expr_inner(
    expr: &str,
    env: &PureConftestEnv,
    extra_shadowed: Option<&HashSet<String>>,
    depth: usize,
) -> bool {
    if depth > 8 {
        return false;
    }
    let e = strip_balanced_outer_parens(expr.trim());
    if e.is_empty() {
        return false;
    }
    if consume_plain_string_concat(e).is_some_and(|r| r.trim().is_empty()) {
        return true;
    }
    if let Some(parts) = split_top_level_single_slash(e) {
        return parts
            .into_iter()
            .all(|p| is_proven_path_or_str_expr_inner(p, env, extra_shadowed, depth + 1));
    }
    if is_valid_py_ident(e) {
        if e == "__file__" && !env.is_shadowed("__file__", extra_shadowed) {
            return true;
        }
        return !extra_shadowed.is_some_and(|s| s.contains(e))
            && env.safe_path_or_str_vars.contains(e);
    }
    if let Some(base) = e.strip_suffix(".parent") {
        return is_proven_path_or_str_expr_inner(base, env, extra_shadowed, depth + 1);
    }
    if let Some((head_raw, args_inner)) = split_trailing_call(e) {
        let head = head_raw.trim();
        if is_valid_py_ident(head) {
            if extra_shadowed.is_some_and(|s| s.contains(head)) {
                return false;
            }
            if !env.is_shadowed(head, extra_shadowed) && matches!(head, "str" | "bytes") {
                return true;
            }
            if env.path_or_str_callable_symbols.contains(head) {
                return true;
            }
            return false;
        }
        if is_simple_dotted_ident(head)
            && let Some((root, rest)) = head.split_once('.')
        {
            if extra_shadowed.is_some_and(|s| s.contains(root)) {
                return false;
            }
            if let Some(orig_mod) = env.pure_module_aliases.get(root) {
                if orig_mod == "pathlib"
                    && matches!(
                        rest,
                        "Path" | "PurePath" | "PurePosixPath" | "PureWindowsPath"
                    )
                {
                    return true;
                }
                if matches!(orig_mod.as_str(), "os.path" | "posixpath" | "ntpath")
                    && matches!(
                        rest,
                        "join"
                            | "dirname"
                            | "basename"
                            | "abspath"
                            | "normpath"
                            | "realpath"
                            | "expanduser"
                    )
                {
                    return true;
                }
                if orig_mod == "os"
                    && matches!(
                        rest,
                        "path.join"
                            | "path.dirname"
                            | "path.basename"
                            | "path.abspath"
                            | "path.normpath"
                            | "path.realpath"
                            | "path.expanduser"
                            | "fspath"
                    )
                {
                    return true;
                }
                if orig_mod == "os" && matches!(rest, "getenv" | "environ.get") {
                    let args = split_top_level_args(args_inner);
                    return (args.len() == 1 && !args[0].trim().is_empty())
                        || (args.len() == 2
                            && is_proven_path_or_str_expr_inner(
                                &args[1],
                                env,
                                extra_shadowed,
                                depth + 1,
                            ));
                }
                if orig_mod == "re" && rest == "escape" {
                    return true;
                }
                return false;
            }
        }
        if let Some((recv_part, method_raw)) = head.rsplit_once('.') {
            let method = method_raw.trim();
            return is_valid_py_ident(method)
                && is_path_or_str_returning_method(method)
                && is_proven_path_or_str_expr_inner(recv_part, env, extra_shadowed, depth + 1);
        }
    }
    false
}

fn is_pure_chained_attr_and_method(callee: &str) -> bool {
    let segs: Vec<&str> = callee.split('.').collect();
    let Some((&last, init)) = segs.split_last() else {
        return false;
    };
    init.iter().all(|&seg| seg == "parent") && is_pure_conftest_chained_method(last)
}

fn conftest_expr_has_side_effect_call(
    expr: &str,
    env: &PureConftestEnv,
    extra_shadowed: Option<&HashSet<String>>,
) -> bool {
    if expr_has_formatted_string_outside_quotes(expr) {
        return true;
    }
    let Some(expr_locals) = collect_expr_local_bound_idents_or_reject(expr) else {
        return true;
    };
    if !expr.contains('(') {
        return false;
    }
    let mut combined_shadowed;
    let effective_shadowed = if expr_locals.is_empty() {
        extra_shadowed
    } else {
        combined_shadowed = expr_locals.clone();
        if let Some(ext) = extra_shadowed {
            combined_shadowed.extend(ext.iter().cloned());
        }
        Some(&combined_shadowed)
    };
    let bytes = expr.as_bytes();
    let mut quote: Option<(u8, bool)> = None;
    let mut escape = false;
    let mut skip_until = 0usize;
    for (i, ch) in expr.char_indices() {
        if i < skip_until {
            continue;
        }
        if let Some((q, triple)) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    quote = None;
                    skip_until = i + 3;
                }
            } else if bytes[i] == q {
                quote = None;
            }
            continue;
        }
        if ch == '#' {
            break;
        }
        if ch == '"' || ch == '\'' {
            let q = ch as u8;
            let triple = i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q;
            quote = Some((q, triple));
            if triple {
                skip_until = i + 3;
            }
            continue;
        }
        if ch != '(' {
            continue;
        }
        let prefix = expr[..i].trim_end();
        let Some(prev_ch) = prefix.chars().last() else {
            continue;
        };
        if !is_py_ident_char(prev_ch) && prev_ch != ')' && prev_ch != ']' {
            continue;
        }
        if prev_ch == ']' || prev_ch == ')' {
            return true;
        }
        let callee = extract_preceding_callee(prefix);
        if callee.is_empty() {
            return true;
        }
        let Some(call_inner) = extract_balanced_paren_inner(expr, i) else {
            return true;
        };
        let before_callee = prefix.strip_suffix(callee).unwrap_or("").trim_end();
        if let Some(dot_prefix) = before_callee.strip_suffix('.') {
            if is_pure_chained_attr_and_method(callee)
                && let Some(recv_primary) = extract_trailing_primary(dot_prefix)
                && is_proven_path_or_str_expr(recv_primary, env, effective_shadowed)
            {
                continue;
            }
            return true;
        }
        let callee_root = callee.split('.').next().unwrap_or(callee);
        if effective_shadowed.is_some_and(|s| s.contains(callee_root)) {
            return true;
        }
        if is_provenanced_conftest_fixture_callee(callee, env, effective_shadowed) {
            if is_safe_conftest_fixture_call_args(call_inner, env, effective_shadowed) {
                continue;
            }
            return true;
        }
        if let Some((root, rest)) = callee.split_once('.') {
            if env.pytest_modules.contains(root)
                && (rest == "mark"
                    || rest.starts_with("mark.")
                    || matches!(rest, "param" | "approx"))
            {
                continue;
            }
            if let Some(orig_mod) = env.pure_module_aliases.get(root)
                && is_pure_stdlib_module_call(orig_mod, rest)
            {
                continue;
            }
            if env.safe_path_or_str_vars.contains(root) && is_pure_chained_attr_and_method(rest) {
                continue;
            }
            return true;
        } else {
            if (!env.is_shadowed(callee, effective_shadowed)
                && is_pure_conftest_builtin_call(callee, call_inner, env, effective_shadowed))
                || (callee != "fixture" && env.pure_callable_symbols.contains(callee))
            {
                continue;
            }
            return true;
        }
    }
    false
}

fn collect_pure_assign_target_and_ann(raw_target: &str) -> Option<(Vec<String>, Option<&str>)> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Annotated single-target `NAME: Ann` (Python syntax forbids parenthesizing or tuple-chaining `AnnAssign`).
    if let Some((lhs, ann)) = trimmed.split_once(':') {
        let ident = lhs.trim();
        let ann_trim = ann.trim();
        if is_valid_py_ident(ident) && !ann_trim.is_empty() {
            return Some((vec![ident.to_owned()], Some(ann_trim)));
        }
        return None;
    }
    let clean = strip_balanced_outer_brackets(trimmed);
    if clean.is_empty() || clean.contains(':') {
        return None;
    }
    let items = split_top_level_args(clean);
    if items.is_empty() {
        return None;
    }
    let mut names = Vec::with_capacity(items.len());
    for item in items {
        let inner = strip_balanced_outer_brackets(item.trim());
        if !is_valid_py_ident(inner) {
            return None;
        }
        names.push(inner.to_owned());
    }
    Some((names, None))
}

fn is_pure_builtin_conftest_base(base: &str) -> bool {
    matches!(
        base,
        "object"
            | "Exception"
            | "BaseException"
            | "ValueError"
            | "RuntimeError"
            | "TypeError"
            | "KeyError"
            | "LookupError"
            | "OSError"
            | "IOError"
            | "AssertionError"
            | "AttributeError"
            | "dict"
            | "list"
            | "tuple"
            | "set"
            | "frozenset"
            | "int"
            | "str"
            | "bytes"
            | "float"
    )
}

fn is_pure_stdlib_conftest_base(mod_name: &str, sym_name: &str) -> bool {
    matches!(
        (mod_name, sym_name),
        ("enum", "Enum" | "IntEnum" | "StrEnum" | "Flag" | "IntFlag")
            | (
                "typing" | "typing_extensions",
                "Protocol" | "TypedDict" | "NamedTuple" | "Generic"
            )
            | ("abc", "ABC")
    )
}

fn validate_pure_conftest_class_header(
    code: &str,
    env: &PureConftestEnv,
) -> Option<(String, bool, bool)> {
    let rest = code.strip_prefix("class ")?.trim_start();
    let colon_pos = find_top_level_colon(rest)?;
    let header = rest[..colon_pos].trim();
    let name_len = header
        .find(|c: char| !is_py_ident_char(c))
        .unwrap_or(header.len());
    let cls_name = &header[..name_len];
    if !is_valid_py_ident(cls_name) || cls_name.starts_with("pytest_") {
        return None;
    }
    let mut after_name = header[name_len..].trim_start();
    if after_name.starts_with('[') {
        let type_params = extract_balanced_bracket_inner(after_name, 0)?;
        if conftest_expr_has_side_effect_call(type_params, env, None) {
            return None;
        }
        after_name = after_name[1 + type_params.len() + 1..].trim_start();
    }
    if after_name.is_empty() {
        return Some((cls_name.to_owned(), false, false));
    }
    if !after_name.starts_with('(') {
        return None;
    }
    let bases_raw = extract_balanced_paren_inner(after_name, 0)?;
    if !after_name[1 + bases_raw.len() + 1..].trim().is_empty() {
        return None;
    }
    if conftest_expr_has_side_effect_call(bases_raw, env, None) {
        return None;
    }
    let mut inherits_enum = false;
    let mut inherits_methods_or_dunders = false;
    for raw_arg in split_top_level_args(bases_raw) {
        let arg = raw_arg.trim();
        if arg.is_empty() {
            continue;
        }
        if arg.starts_with('*') {
            return None;
        }
        if let Some((kw, val)) = find_top_level_assign(arg) {
            if kw.trim() != "metaclass" {
                return None;
            }
            let meta = val.trim();
            let is_abc_meta = env.abc_meta_symbols.contains(meta)
                || meta.split_once('.').is_some_and(|(m_alias, attr)| {
                    attr == "ABCMeta"
                        && env
                            .pure_module_aliases
                            .get(m_alias)
                            .is_some_and(|m| m == "abc")
                });
            if !is_abc_meta {
                return None;
            }
            continue;
        }
        let base_name = if let Some(br_open) = arg.find('[') {
            let sub_inner = extract_balanced_bracket_inner(arg, br_open)?;
            if !arg[br_open + 1 + sub_inner.len() + 1..].trim().is_empty() {
                return None;
            }
            if !env.future_annotations && conftest_expr_has_side_effect_call(sub_inner, env, None) {
                return None;
            }
            arg[..br_open].trim()
        } else {
            arg
        };
        if !is_simple_dotted_ident(base_name) {
            return None;
        }
        let is_enum_base = env.enum_base_symbols.contains(base_name)
            || env.pure_enum_classes.contains(base_name)
            || base_name.split_once('.').is_some_and(|(m_alias, attr)| {
                env.pure_module_aliases
                    .get(m_alias)
                    .is_some_and(|orig_mod| {
                        orig_mod == "enum"
                            && matches!(attr, "Enum" | "IntEnum" | "StrEnum" | "Flag" | "IntFlag")
                    })
            });
        if is_enum_base {
            inherits_enum = true;
        }
        if env
            .local_classes_with_methods_or_dunders
            .contains(base_name)
        {
            inherits_methods_or_dunders = true;
        }
        let base_ok = (!env.is_shadowed(base_name, None)
            && is_pure_builtin_conftest_base(base_name))
            || env.pure_base_symbols.contains(base_name)
            || env.pure_local_classes.contains(base_name)
            || base_name.split_once('.').is_some_and(|(m_alias, attr)| {
                env.pure_module_aliases
                    .get(m_alias)
                    .is_some_and(|orig_mod| is_pure_stdlib_conftest_base(orig_mod, attr))
            });
        if !base_ok {
            return None;
        }
    }
    if inherits_enum && inherits_methods_or_dunders {
        return None;
    }
    Some((
        cls_name.to_owned(),
        inherits_enum,
        inherits_methods_or_dunders,
    ))
}

fn is_pure_conftest_class_simple_stmt(
    part: &str,
    env: &PureConftestEnv,
    is_enum_cls: bool,
    defines_methods_or_dunders: &mut bool,
    class_shadowed: &mut HashSet<String>,
) -> bool {
    let p = part.trim();
    if matches!(p, "" | "pass" | "...")
        || consume_plain_string_concat(p).is_some_and(|r| r.trim().is_empty())
    {
        return true;
    }
    let chain = split_top_level_assign_chain(p);
    if chain.is_empty() {
        return false;
    }
    if chain.len() == 1 {
        if let Some((names, Some(ann))) = collect_pure_assign_target_and_ann(p)
            && !names.iter().any(|n| {
                is_forbidden_conftest_class_hook_attr(n) || (is_enum_cls && n.starts_with('_'))
            })
            && (env.future_annotations
                || !conftest_expr_has_side_effect_call(ann, env, Some(class_shadowed)))
        {
            return true;
        }
        return false;
    }
    let mut cls_bound = Vec::new();
    for raw_t in &chain[..chain.len() - 1] {
        let Some((names, opt_ann)) = collect_pure_assign_target_and_ann(raw_t) else {
            return false;
        };
        if opt_ann.is_some() && chain.len() != 2 {
            return false;
        }
        if names.iter().any(|n| {
            is_forbidden_conftest_class_hook_attr(n) || (is_enum_cls && n.starts_with('_'))
        }) {
            return false;
        }
        if names.iter().any(|n| n.starts_with('_')) {
            *defines_methods_or_dunders = true;
        }
        if !env.future_annotations
            && let Some(ann) = opt_ann
            && conftest_expr_has_side_effect_call(ann, env, Some(class_shadowed))
        {
            return false;
        }
        cls_bound.extend(names);
    }
    let rhs = chain[chain.len() - 1].trim();
    if conftest_expr_has_side_effect_call(rhs, env, Some(class_shadowed)) {
        return false;
    }
    class_shadowed.extend(cls_bound);
    true
}

fn is_pure_conftest_func_decorator(dec: &str, env: &PureConftestEnv) -> bool {
    let body = dec.trim().strip_prefix('@').unwrap_or("").trim();
    if body.is_empty() {
        return false;
    }
    let (callee, args_inner) = if let Some(open) = body.find('(') {
        let Some(inner) = extract_balanced_paren_inner(body, open) else {
            return false;
        };
        if !body[open + 1 + inner.len() + 1..].trim().is_empty() {
            return false;
        }
        (body[..open].trim(), Some(inner))
    } else {
        (body, None)
    };
    if !is_simple_dotted_ident(callee) {
        return false;
    }
    let is_fixture_dec = is_provenanced_conftest_fixture_callee(callee, env, None);
    let is_stdlib_dec = callee.split_once('.').is_some_and(|(m_alias, attr)| {
        env.pure_module_aliases
            .get(m_alias)
            .is_some_and(|orig_mod| {
                (orig_mod == "functools" && matches!(attr, "lru_cache" | "cache"))
                    || (orig_mod == "contextlib"
                        && matches!(attr, "contextmanager" | "asynccontextmanager"))
            })
    }) || (matches!(
        callee,
        "lru_cache" | "cache" | "contextmanager" | "asynccontextmanager"
    ) && env.pure_callable_symbols.contains(callee));
    if !is_fixture_dec && !is_stdlib_dec {
        return false;
    }
    if let Some(inner) = args_inner {
        if conftest_expr_has_side_effect_call(inner, env, None) {
            return false;
        }
        if is_fixture_dec && !is_safe_conftest_fixture_call_args(inner, env, None) {
            return false;
        }
    }
    true
}

fn is_pure_conftest_class_decorator(dec: &str, env: &PureConftestEnv) -> bool {
    let body = dec.trim().strip_prefix('@').unwrap_or("").trim();
    if body.is_empty() {
        return false;
    }
    let (callee, args_inner) = if let Some(open) = body.find('(') {
        let Some(inner) = extract_balanced_paren_inner(body, open) else {
            return false;
        };
        if !body[open + 1 + inner.len() + 1..].trim().is_empty() {
            return false;
        }
        (body[..open].trim(), Some(inner))
    } else {
        (body, None)
    };
    if !is_simple_dotted_ident(callee) {
        return false;
    }
    let allowed = callee.split_once('.').is_some_and(|(m_alias, attr)| {
        attr == "dataclass"
            && env
                .pure_module_aliases
                .get(m_alias)
                .is_some_and(|m| m == "dataclasses")
    }) || (callee == "dataclass" && env.pure_callable_symbols.contains("dataclass"));
    if !allowed {
        return false;
    }
    if let Some(inner) = args_inner {
        if conftest_expr_has_side_effect_call(inner, env, None) {
            return false;
        }
        for raw_arg in split_top_level_args(inner) {
            let arg = raw_arg.trim();
            if arg.is_empty() {
                continue;
            }
            let Some((kw, val)) = find_top_level_assign(arg) else {
                return false;
            };
            if !matches!(
                kw.trim(),
                "init"
                    | "repr"
                    | "eq"
                    | "order"
                    | "unsafe_hash"
                    | "frozen"
                    | "match_args"
                    | "kw_only"
                    | "slots"
                    | "weakref_slot"
            ) || !matches!(strip_balanced_outer_parens(val.trim()), "True" | "False")
            {
                return false;
            }
        }
    }
    true
}

fn resolve_module_and_package_inits_in_repo(
    root_canon: &Path,
    current_file: &Path,
    dots: usize,
    module_name: &str,
    pythonpath: &[String],
) -> Option<Vec<PathBuf>> {
    let probe_with_inits =
        |base: &Path, mod_path: &str, mut prefix_inits: Vec<PathBuf>| -> Option<Vec<PathBuf>> {
            let mut cur = base.to_path_buf();
            if !mod_path.is_empty() {
                let segs: Vec<&str> = mod_path.split('.').collect();
                if segs
                    .iter()
                    .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
                {
                    return None;
                }
                for seg in &segs[..segs.len() - 1] {
                    cur.push(seg);
                    let pkg_init = cur.join("__init__.py");
                    if pkg_init.is_file() && !prefix_inits.contains(&pkg_init) {
                        prefix_inits.push(pkg_init);
                    }
                }
                cur.push(segs[segs.len() - 1]);
                let as_py = cur.with_extension("py");
                if as_py.is_file() {
                    prefix_inits.push(as_py);
                    return Some(prefix_inits);
                }
            }
            let as_init = cur.join("__init__.py");
            if as_init.is_file() {
                if !prefix_inits.contains(&as_init) {
                    prefix_inits.push(as_init);
                }
                return Some(prefix_inits);
            }
            None
        };

    if dots > 0 {
        let mut base = current_file.parent()?;
        let mut ancestor_inits = Vec::new();
        let start_init = base.join("__init__.py");
        if start_init.is_file() {
            ancestor_inits.push(start_init);
        }
        for _ in 1..dots {
            base = base.parent()?;
            let init_p = base.join("__init__.py");
            if init_p.is_file() && !ancestor_inits.contains(&init_p) {
                ancestor_inits.push(init_p);
            }
        }
        ancestor_inits.reverse();
        return probe_with_inits(base, module_name, ancestor_inits);
    }

    if module_name.is_empty() {
        return None;
    }

    // Compute pytest's `resolve_package_path` import root for `current_file`: walk upward from
    // `current_file.parent()` while `dir != root_canon && dir.join("__init__.py").is_file()`.
    let mut pytest_import_root = current_file.parent().map(Path::to_path_buf);
    let mut packaged_ancestors: Vec<PathBuf> = Vec::new();
    while let Some(ref dir) = pytest_import_root {
        if dir == root_canon
            || !crate::isolation::path_is_within(dir, root_canon)
            || !dir.join("__init__.py").is_file()
        {
            break;
        }
        packaged_ancestors.push(dir.clone());
        pytest_import_root = dir.parent().map(Path::to_path_buf);
    }

    let mut primary_roots: Vec<PathBuf> = Vec::new();
    let push_unique = |vec: &mut Vec<PathBuf>, p: PathBuf| {
        if !vec.iter().any(|existing| existing == &p) {
            vec.push(p);
        }
    };
    if let Some(imp_root) = pytest_import_root {
        push_unique(&mut primary_roots, imp_root);
    }
    push_unique(&mut primary_roots, root_canon.to_path_buf());
    for entry in pythonpath {
        let p = Path::new(entry);
        push_unique(
            &mut primary_roots,
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                root_canon.join(p)
            },
        );
    }
    push_unique(&mut primary_roots, root_canon.join("src"));
    push_unique(&mut primary_roots, root_canon.join("tests"));

    // Union ALL matches across `primary_roots` so ambiguous helper resolutions across pytest
    // `--import-mode` / `PYTHONPATH` configurations require every candidate module and parent
    // `__init__.py` chain to be pure rather than masking a side-effecting root helper behind a
    // packaged subtree sibling.
    let mut combined: Vec<PathBuf> = Vec::new();
    for base in &primary_roots {
        if let Some(found) = probe_with_inits(base, module_name, Vec::new()) {
            for p in found {
                push_unique(&mut combined, p);
            }
        }
    }
    if !combined.is_empty() {
        for dir in &packaged_ancestors {
            if let Some(found) = probe_with_inits(dir, module_name, Vec::new()) {
                for p in found {
                    push_unique(&mut combined, p);
                }
            }
        }
        return Some(combined);
    }
    let top_pkg = module_name.split('.').next().unwrap_or("");
    if is_safe_unresolved_conftest_import_root(top_pkg) {
        for dir in &packaged_ancestors {
            if let Some(found) = probe_with_inits(dir, module_name, Vec::new()) {
                for p in found {
                    push_unique(&mut combined, p);
                }
            }
        }
        if !combined.is_empty() {
            return Some(combined);
        }
    }
    None
}

fn is_monkeypatching_module_root(top_pkg: &str) -> bool {
    matches!(
        top_pkg,
        "gevent" | "eventlet" | "icecream" | "sitecustomize" | "usercustomize"
    )
}

#[inline(never)]
fn check_conftest_ast_preconditions(raw_bytes: &[u8]) -> bool {
    let parsed = pyrn_core::parse_python_file("conftest.py", raw_bytes, "", &PyrnConfig::default());
    if parsed.parse_fallback || !parsed.pytest_plugins.is_empty() || parsed.defines_module_getattr {
        return false;
    }
    if parsed
        .top_level_runtime_bound_names
        .iter()
        .chain(parsed.module_bound_names.iter())
        .any(|n| {
            n.starts_with("pytest_")
                || matches!(
                    n.as_str(),
                    "__getattr__" | "__dir__" | "__path__" | "load_tests"
                )
        })
    {
        return false;
    }
    !parsed
        .top_level_runtime_imports
        .iter()
        .any(|imp| imp.is_wildcard)
}

fn is_pure_conftest_or_helper_recursive(
    root_canon: &Path,
    file_path: &Path,
    search_pythonpath: &[String],
    active_stack: &mut HashSet<PathBuf>,
    memo: &mut HashMap<PathBuf, bool>,
    depth: usize,
) -> bool {
    if depth >= 8 {
        return false;
    }
    let canon = clean_canonical_path(
        fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf()),
    );
    if let Some(&cached) = memo.get(&canon) {
        return cached;
    }
    if !active_stack.insert(canon.clone()) {
        return false;
    }

    let result = (|| -> bool {
        let Ok(raw_bytes) = fs::read(file_path) else {
            return false;
        };
        let Ok(content) = std::str::from_utf8(&raw_bytes) else {
            return false;
        };
        if !check_conftest_ast_preconditions(&raw_bytes) {
            return false;
        }
        if contains_pluginmanager_register(content)
            || contains_non_readonly_pluginmanager_access(content)
        {
            return false;
        }

        let logical_lines = split_python_logical_lines(content);
        let mut tc_skip_stack: Vec<usize> = Vec::new();
        let mut def_skip_indent: Option<usize> = None;
        let mut env = PureConftestEnv::default();
        let mut pending_decorator_indent: Option<usize> = None;
        let mut pending_decorators: Vec<String> = Vec::new();
        let mut in_class_indent: Option<(usize, String, bool, bool, bool, HashSet<String>)> = None;
        let mut in_class_method_indent: Option<usize> = None;

        for (indent, stmt) in logical_lines {
            let code = stmt.trim();
            if code.is_empty() {
                continue;
            }
            while tc_skip_stack
                .last()
                .is_some_and(|&blk_indent| blk_indent >= indent)
            {
                tc_skip_stack.pop();
            }
            if !tc_skip_stack.is_empty() {
                continue;
            }

            if let Some((
                cls_indent,
                ref active_cls_name,
                is_enum_cls,
                ref mut defines_methods_or_dunders,
                ref mut has_pending_method_dec,
                ref mut class_shadowed,
            )) = in_class_indent
            {
                if indent <= cls_indent {
                    if *has_pending_method_dec {
                        return false;
                    }
                    let cls_done = active_cls_name.clone();
                    if is_enum_cls {
                        env.pure_enum_classes.insert(cls_done.clone());
                    }
                    if *defines_methods_or_dunders {
                        env.local_classes_with_methods_or_dunders
                            .insert(cls_done.clone());
                    }
                    env.pure_local_classes.insert(cls_done);
                    in_class_indent = None;
                    in_class_method_indent = None;
                } else {
                    if let Some(m_indent) = in_class_method_indent {
                        if indent > m_indent {
                            continue;
                        }
                        in_class_method_indent = None;
                    }
                    if code.starts_with('@') {
                        if is_enum_cls {
                            return false;
                        }
                        let dec_clean = code.trim_start_matches('@').trim();
                        if !matches!(dec_clean, "staticmethod" | "classmethod" | "property")
                            || env.is_shadowed(dec_clean, Some(class_shadowed))
                        {
                            return false;
                        }
                        *has_pending_method_dec = true;
                        *defines_methods_or_dunders = true;
                        continue;
                    }
                    if code.starts_with("def ") || code.starts_with("async def ") {
                        if is_enum_cls {
                            return false;
                        }
                        *has_pending_method_dec = false;
                        *defines_methods_or_dunders = true;
                        let Some((m_name, type_params, params_clean, ret_ann)) =
                            split_def_header_parts(code)
                        else {
                            return false;
                        };
                        if is_forbidden_conftest_class_hook_attr(m_name) {
                            return false;
                        }
                        if def_header_exprs_have_call(
                            type_params,
                            params_clean,
                            ret_ann,
                            env.future_annotations,
                            |expr| {
                                conftest_expr_has_side_effect_call(expr, &env, Some(class_shadowed))
                            },
                        ) {
                            return false;
                        }
                        class_shadowed.insert(m_name.to_owned());
                        if extract_def_inline_suite(code).is_none() {
                            in_class_method_indent = Some(indent);
                        }
                        continue;
                    }
                    if *has_pending_method_dec {
                        return false;
                    }
                    if is_provenanced_type_checking_guard(code, &env, Some(class_shadowed)) {
                        if extract_header_inline_suite(code).is_none() {
                            tc_skip_stack.push(indent);
                        }
                        continue;
                    }
                    if code.starts_with("class ")
                        || code.starts_with("if ")
                        || code.starts_with("elif ")
                        || code.starts_with("else:")
                        || code.starts_with("else ")
                        || code.starts_with("for ")
                        || code.starts_with("async for ")
                        || code.starts_with("while ")
                        || code.starts_with("with ")
                        || code.starts_with("async with ")
                        || code.starts_with("try:")
                        || code.starts_with("try ")
                        || code.starts_with("match ")
                    {
                        return false;
                    }
                    for part in module_level_simple_stmts(code) {
                        if !is_pure_conftest_class_simple_stmt(
                            part,
                            &env,
                            is_enum_cls,
                            defines_methods_or_dunders,
                            class_shadowed,
                        ) {
                            return false;
                        }
                    }
                    continue;
                }
            }

            if let Some(d_indent) = def_skip_indent {
                if indent > d_indent {
                    continue;
                }
                def_skip_indent = None;
            }

            if is_provenanced_type_checking_guard(code, &env, None) {
                if pending_decorator_indent.is_some() {
                    return false;
                }
                if extract_header_inline_suite(code).is_none() {
                    tc_skip_stack.push(indent);
                }
                continue;
            }

            let active_decorators = if code.starts_with('@') {
                if pending_decorator_indent != Some(indent) {
                    pending_decorators.clear();
                }
                pending_decorator_indent = Some(indent);
                pending_decorators.push(code.to_owned());
                continue;
            } else if pending_decorator_indent.is_some_and(|d| indent <= d) {
                let matched = pending_decorator_indent == Some(indent);
                pending_decorator_indent = None;
                let decs = std::mem::take(&mut pending_decorators);
                if matched { decs } else { return false }
            } else {
                Vec::new()
            };

            if code.starts_with("if ") {
                if active_decorators.is_empty() {
                    let cond = code
                        .strip_prefix("if ")
                        .and_then(|s| s.strip_suffix(':'))
                        .map(str::trim)
                        .unwrap_or("");
                    if !env.is_shadowed("__name__", None)
                        && matches!(cond, "__name__ == '__main__'" | "__name__ == \"__main__\"")
                        && extract_header_inline_suite(code).is_none()
                    {
                        tc_skip_stack.push(indent);
                        continue;
                    }
                }
                return false;
            }
            if code.starts_with("elif ")
                || code.starts_with("else:")
                || code.starts_with("else ")
                || code.starts_with("for ")
                || code.starts_with("async for ")
                || code.starts_with("while ")
                || code.starts_with("with ")
                || code.starts_with("async with ")
                || code.starts_with("try:")
                || code.starts_with("try ")
                || code.starts_with("match ")
            {
                return false;
            }

            if code.starts_with("def ") || code.starts_with("async def ") {
                let Some((fn_name, type_params, params_clean, ret_ann)) =
                    split_def_header_parts(code)
                else {
                    return false;
                };
                if fn_name.starts_with("pytest_") || matches!(fn_name, "__getattr__" | "__dir__") {
                    return false;
                }
                if !active_decorators
                    .iter()
                    .all(|d| is_pure_conftest_func_decorator(d, &env))
                {
                    return false;
                }
                if def_header_exprs_have_call(
                    type_params,
                    params_clean,
                    ret_ann,
                    env.future_annotations,
                    |expr| conftest_expr_has_side_effect_call(expr, &env, None),
                ) {
                    return false;
                }
                env.clear_symbol_provenance(fn_name);
                if extract_def_inline_suite(code).is_none() {
                    def_skip_indent = Some(indent);
                }
                continue;
            }

            if code.starts_with("class ") {
                if !active_decorators
                    .iter()
                    .all(|d| is_pure_conftest_class_decorator(d, &env))
                {
                    return false;
                }
                let Some((cls_name, is_enum_cls, mut defines_methods_or_dunders)) =
                    validate_pure_conftest_class_header(code, &env)
                else {
                    return false;
                };
                env.clear_symbol_provenance(&cls_name);
                if let Some(inline_suite) = extract_header_inline_suite(code) {
                    let mut class_shadowed = HashSet::new();
                    for part in split_top_level_semicolons(inline_suite) {
                        if !is_pure_conftest_class_simple_stmt(
                            part,
                            &env,
                            is_enum_cls,
                            &mut defines_methods_or_dunders,
                            &mut class_shadowed,
                        ) {
                            return false;
                        }
                    }
                    if is_enum_cls {
                        env.pure_enum_classes.insert(cls_name.clone());
                    }
                    if defines_methods_or_dunders {
                        env.local_classes_with_methods_or_dunders
                            .insert(cls_name.clone());
                    }
                    env.pure_local_classes.insert(cls_name);
                } else {
                    in_class_indent = Some((
                        indent,
                        cls_name,
                        is_enum_cls,
                        defines_methods_or_dunders,
                        false,
                        HashSet::new(),
                    ));
                }
                continue;
            }

            if !active_decorators.is_empty() {
                return false;
            }

            for part in module_level_simple_stmts(code) {
                let p = part.trim();
                if matches!(p, "" | "pass" | "...")
                    || consume_plain_string_concat(p).is_some_and(|r| r.trim().is_empty())
                {
                    continue;
                }
                if p.starts_with("import ") {
                    for (alias, mod_name) in parse_import_stmt_aliases(p) {
                        let top_pkg = mod_name.split('.').next().unwrap_or("");
                        if is_monkeypatching_module_root(top_pkg) {
                            return false;
                        }
                        env.clear_symbol_provenance(&alias);
                        if let Some(targets) = resolve_module_and_package_inits_in_repo(
                            root_canon,
                            file_path,
                            0,
                            &mod_name,
                            search_pythonpath,
                        ) {
                            for target in targets {
                                if !is_pure_conftest_or_helper_recursive(
                                    root_canon,
                                    &target,
                                    search_pythonpath,
                                    active_stack,
                                    memo,
                                    depth + 1,
                                ) {
                                    return false;
                                }
                            }
                        } else if is_safe_unresolved_conftest_import_root(top_pkg) {
                            if matches!(mod_name.as_str(), "pytest" | "_pytest" | "pytest_asyncio")
                            {
                                env.pytest_modules.insert(alias.clone());
                            }
                            if matches!(mod_name.as_str(), "pytest" | "pytest_asyncio" | "anyio") {
                                env.fixture_bindings.fixture_modules.insert(alias.clone());
                            } else if mod_name == "functools" {
                                env.fixture_bindings.functools_modules.insert(alias.clone());
                            }
                            env.pure_module_aliases.insert(alias, mod_name.clone());
                        } else {
                            return false;
                        }
                    }
                    continue;
                }
                if let Some((dots, mod_name, items)) = parse_from_import_stmt(p) {
                    let ParsedFromImportItems::Named(pairs) = items else {
                        return false;
                    };
                    let top_pkg = mod_name.split('.').next().unwrap_or("");
                    if dots == 0 && is_monkeypatching_module_root(top_pkg) {
                        return false;
                    }
                    if dots == 0 && mod_name == "__future__" {
                        for (orig, alias) in &pairs {
                            if orig == "annotations" {
                                env.future_annotations = true;
                            }
                            env.clear_symbol_provenance(alias);
                        }
                        continue;
                    }
                    let resolved_targets = resolve_module_and_package_inits_in_repo(
                        root_canon,
                        file_path,
                        dots,
                        &mod_name,
                        search_pythonpath,
                    );
                    let is_external_stdlib_or_safe = resolved_targets.is_none() && dots == 0;
                    for (orig, alias) in &pairs {
                        if orig.starts_with("pytest_")
                            || alias.starts_with("pytest_")
                            || matches!(orig.as_str(), "pytest_plugins" | "__getattr__" | "__dir__")
                            || matches!(
                                alias.as_str(),
                                "pytest_plugins" | "__getattr__" | "__dir__"
                            )
                        {
                            return false;
                        }
                        env.clear_symbol_provenance(alias);
                        if is_external_stdlib_or_safe {
                            match mod_name.as_str() {
                                "pytest" | "pytest_asyncio" | "anyio" | "_pytest.fixtures" => {
                                    if matches!(
                                        orig.as_str(),
                                        "fixture" | "yield_fixture" | "async_fixture"
                                    ) {
                                        env.fixture_bindings.direct_aliases.insert(
                                            alias.clone(),
                                            ParsedFixtureDecoratorArgs::default(),
                                        );
                                        env.pure_callable_symbols.insert(alias.clone());
                                    }
                                }
                                "_pytest" if orig == "fixtures" => {
                                    env.fixture_bindings.fixture_modules.insert(alias.clone());
                                }
                                "functools" if orig == "partial" => {
                                    env.fixture_bindings.partial_aliases.insert(alias.clone());
                                }
                                _ => {}
                            }
                        }
                        if is_external_stdlib_or_safe
                            && matches!(mod_name.as_str(), "typing" | "typing_extensions")
                            && orig == "TYPE_CHECKING"
                        {
                            env.type_checking_symbols.insert(alias.clone());
                        }
                        if is_external_stdlib_or_safe
                            && is_pure_stdlib_conftest_base(&mod_name, orig)
                        {
                            env.pure_base_symbols.insert(alias.clone());
                            if mod_name == "enum" {
                                env.enum_base_symbols.insert(alias.clone());
                            }
                        }
                        if is_external_stdlib_or_safe && mod_name == "abc" && orig == "ABCMeta" {
                            env.abc_meta_symbols.insert(alias.clone());
                        }
                        if is_external_stdlib_or_safe && is_pure_stdlib_module_call(&mod_name, orig)
                        {
                            env.pure_callable_symbols.insert(alias.clone());
                            if (mod_name == "pathlib"
                                && matches!(
                                    orig.as_str(),
                                    "Path" | "PurePath" | "PurePosixPath" | "PureWindowsPath"
                                ))
                                || (matches!(mod_name.as_str(), "os.path" | "posixpath" | "ntpath")
                                    && matches!(
                                        orig.as_str(),
                                        "join"
                                            | "dirname"
                                            | "basename"
                                            | "abspath"
                                            | "normpath"
                                            | "realpath"
                                            | "expanduser"
                                    ))
                                || (mod_name == "os" && orig == "fspath")
                                || (mod_name == "re" && orig == "escape")
                            {
                                env.path_or_str_callable_symbols.insert(alias.clone());
                            }
                        }
                        if is_external_stdlib_or_safe
                            && ((mod_name == "functools"
                                && matches!(orig.as_str(), "lru_cache" | "cache" | "partial"))
                                || (mod_name == "contextlib"
                                    && matches!(
                                        orig.as_str(),
                                        "contextmanager" | "asynccontextmanager"
                                    ))
                                || (mod_name == "dataclasses" && orig == "dataclass"))
                        {
                            env.pure_callable_symbols.insert(alias.clone());
                        }
                        if is_external_stdlib_or_safe && mod_name == "os" && orig == "path" {
                            env.pure_module_aliases
                                .insert(alias.clone(), "os.path".to_owned());
                        }
                    }
                    if let Some(targets) = resolved_targets {
                        for target in targets {
                            if !is_pure_conftest_or_helper_recursive(
                                root_canon,
                                &target,
                                search_pythonpath,
                                active_stack,
                                memo,
                                depth + 1,
                            ) {
                                return false;
                            }
                        }
                        for (orig, _) in &pairs {
                            let child_mod = if mod_name.is_empty() {
                                orig.clone()
                            } else {
                                format!("{mod_name}.{orig}")
                            };
                            if let Some(sub_targets) = resolve_module_and_package_inits_in_repo(
                                root_canon,
                                file_path,
                                dots,
                                &child_mod,
                                search_pythonpath,
                            ) {
                                for sub_target in sub_targets {
                                    if !is_pure_conftest_or_helper_recursive(
                                        root_canon,
                                        &sub_target,
                                        search_pythonpath,
                                        active_stack,
                                        memo,
                                        depth + 1,
                                    ) {
                                        return false;
                                    }
                                }
                            }
                        }
                    } else if dots > 0 || !is_safe_unresolved_conftest_import_root(top_pkg) {
                        return false;
                    }
                    continue;
                }

                let chain = split_top_level_assign_chain(p);
                if chain.is_empty() {
                    return false;
                }
                if chain.len() == 1 {
                    // Bare type annotation `NAME: Ann` (no `=`).
                    if let Some((names, Some(ann))) = collect_pure_assign_target_and_ann(p)
                        && !names.iter().any(|n| n.starts_with("pytest_"))
                        && (env.future_annotations
                            || !conftest_expr_has_side_effect_call(ann, &env, None))
                    {
                        continue;
                    }
                    return false;
                }

                let mut bound_names = Vec::new();
                for raw_t in &chain[..chain.len() - 1] {
                    let Some((names, opt_ann)) = collect_pure_assign_target_and_ann(raw_t) else {
                        return false;
                    };
                    if opt_ann.is_some() && chain.len() != 2 {
                        return false;
                    }
                    if names.iter().any(|n| n.starts_with("pytest_")) {
                        return false;
                    }
                    if !env.future_annotations
                        && let Some(ann) = opt_ann
                        && conftest_expr_has_side_effect_call(ann, &env, None)
                    {
                        return false;
                    }
                    bound_names.extend(names);
                }
                let rhs = chain[chain.len() - 1].trim();
                if conftest_expr_has_side_effect_call(rhs, &env, None) {
                    return false;
                }
                let rhs_clean = strip_balanced_outer_parens(rhs);
                let is_derived_fixture_alias =
                    is_provenanced_conftest_fixture_callee(rhs_clean, &env, None)
                        || split_trailing_call(rhs_clean).is_some_and(|(callee, args_str)| {
                            if is_provenanced_conftest_fixture_callee(callee, &env, None) {
                                return is_safe_conftest_fixture_call_args(args_str, &env, None);
                            }
                            if is_partial_callee(callee, &env.fixture_bindings) {
                                let args = split_top_level_args(args_str);
                                if let Some(first_raw) = args.first() {
                                    let target = strip_balanced_outer_parens(first_raw.trim());
                                    let rest_args = args[1..].join(", ");
                                    return is_provenanced_conftest_fixture_callee(
                                        target, &env, None,
                                    ) && is_safe_conftest_fixture_call_args(
                                        &rest_args, &env, None,
                                    );
                                }
                            }
                            false
                        });
                let is_safe_path_or_str = is_proven_path_or_str_expr(rhs_clean, &env, None);
                for n in bound_names {
                    env.clear_symbol_provenance(&n);
                    if is_derived_fixture_alias {
                        env.fixture_bindings
                            .direct_aliases
                            .insert(n.clone(), ParsedFixtureDecoratorArgs::default());
                    }
                    if is_safe_path_or_str {
                        env.safe_path_or_str_vars.insert(n);
                    }
                }
            }
        }
        pending_decorators.is_empty()
            && in_class_indent
                .as_ref()
                .is_none_or(|(_, _, _, _, has_pending_dec, _)| !*has_pending_dec)
    })();

    active_stack.remove(&canon);
    memo.insert(canon, result);
    result
}

fn is_pure_subdir_conftest_with_memo(
    root_canon: &Path,
    conftest_path: &Path,
    search_pythonpath: &[String],
    memo: &mut HashMap<PathBuf, bool>,
) -> bool {
    let mut active_stack = HashSet::new();
    if !is_pure_conftest_or_helper_recursive(
        root_canon,
        conftest_path,
        search_pythonpath,
        &mut active_stack,
        memo,
        0,
    ) {
        return false;
    }
    // When `conftest.py` resides inside a Python package (`__init__.py` chain), importing the
    // conftest module also executes its enclosing package initializers.
    let mut pkg_dir = conftest_path.parent();
    while let Some(dir) = pkg_dir {
        if dir == root_canon || !crate::isolation::path_is_within(dir, root_canon) {
            break;
        }
        let init_py = dir.join("__init__.py");
        if !init_py.is_file() {
            break;
        }
        if !is_pure_conftest_or_helper_recursive(
            root_canon,
            &init_py,
            search_pythonpath,
            &mut active_stack,
            memo,
            1,
        ) {
            return false;
        }
        pkg_dir = dir.parent();
    }
    true
}

/// Return `true` when `<subdir>/conftest.py` defines only isolated fixtures, pure constants, and
/// helper functions/classes (zero `pytest_*` hooks, zero `pytest_plugins`, and zero module-level
/// imperative side effects).
pub fn is_pure_fixture_subdir_conftest(
    root_canon: &Path,
    conftest_path: &Path,
    search_pythonpath: &[String],
) -> bool {
    let mut memo = HashMap::new();
    is_pure_subdir_conftest_with_memo(root_canon, conftest_path, search_pythonpath, &mut memo)
}

/// Build per-file ancestor subdirectory `conftest.py` isolation scopes for all scheduled `files`.
pub fn collect_file_conftest_scopes(
    project_root: &Path,
    files: &[DiscoveredFile],
    pytest_supports_isolated_conftests: bool,
    search_pythonpath: &[String],
) -> HashMap<String, FileConftestScope> {
    let canon_root = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let mut dir_non_isolated_cache: HashMap<PathBuf, Option<bool>> = HashMap::new();
    let mut helper_memo: HashMap<PathBuf, bool> = HashMap::new();
    let mut out = HashMap::with_capacity(files.len());

    for f in files {
        let abs = clean_canonical_path(
            fs::canonicalize(&f.abs_path).unwrap_or_else(|_| f.abs_path.clone()),
        );
        let parent_dir = abs
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| abs.clone());
        let mut non_isolated = BTreeSet::new();
        let mut cur = Some(parent_dir.as_path());
        while let Some(dir) = cur {
            if dir == canon_root || !crate::isolation::path_is_within(dir, &canon_root) {
                break;
            }
            let entry = dir_non_isolated_cache
                .entry(dir.to_path_buf())
                .or_insert_with(|| {
                    let cf = dir.join("conftest.py");
                    if !cf.is_file() {
                        None
                    } else if !pytest_supports_isolated_conftests {
                        Some(true)
                    } else {
                        let is_pure = is_pure_subdir_conftest_with_memo(
                            &canon_root,
                            &cf,
                            search_pythonpath,
                            &mut helper_memo,
                        );
                        Some(!is_pure)
                    }
                });
            if *entry == Some(true) {
                non_isolated.insert(dir.to_path_buf());
            }
            cur = dir.parent();
        }
        out.insert(
            f.rel_path.clone(),
            FileConftestScope {
                parent_dir,
                non_isolated_conftests: non_isolated,
            },
        );
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn resolve_effective_conftest_module_scope<'a>(
    root_canon: &Path,
    file_dir: &Path,
    pythonpath: &[String],
    root_plugin_summary: &ConftestFixtureSummary,
    asyncio_stateful_loop_scope: bool,
    shared_cache: Option<&SharedDiscoveryCache>,
    file_summary_cache: &mut HashMap<PathBuf, ConftestFixtureSummary>,
    dir_effective_cache: &'a mut HashMap<PathBuf, EffectiveConftestModuleScope>,
) -> &'a EffectiveConftestModuleScope {
    if !dir_effective_cache.contains_key(file_dir) {
        let mut chain_dirs = Vec::new();
        let mut cur = Some(file_dir);
        while let Some(d) = cur {
            chain_dirs.push(d.to_path_buf());
            if d == root_canon {
                break;
            }
            cur = d.parent();
        }
        chain_dirs.reverse();

        let mut all_defs = root_plugin_summary.defs.clone();
        let mut dynamic_mod = root_plugin_summary.dynamic_module_scope;
        let mut dynamic_pkg = root_plugin_summary.dynamic_package_scope;
        let mut dynamic_cls = root_plugin_summary.dynamic_class_scope;
        let mut unresolved_imported_names = root_plugin_summary.unresolved_imported_names.clone();
        let mut has_unresolved_wildcard_or_plugin =
            root_plugin_summary.has_unresolved_wildcard_or_plugin;
        let has_pytest_asyncio_plugin = root_plugin_summary.has_pytest_asyncio_plugin;
        let has_anyio_plugin = root_plugin_summary.has_anyio_plugin;

        let mut module_memo = LocalFixtureMemo::new();
        let mut package_fixture_owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut autouse_package_roots: BTreeSet<String> = BTreeSet::new();
        let mut all_package_roots: BTreeSet<String> = BTreeSet::new();
        let mut enclosing_package_dirs: Vec<String> = Vec::new();
        let mut has_conftest_plugin_registration =
            root_plugin_summary.has_conftest_plugin_registration;
        let mut has_dynamic_startup_hook = root_plugin_summary.has_dynamic_startup_hook;
        for dir in chain_dirs {
            let pkg_dir_rel = if dir != root_canon && dir.join("__init__.py").is_file() {
                dir.strip_prefix(root_canon)
                    .ok()
                    .map(|p| normalize_rel_path(&p.to_string_lossy()))
                    .filter(|s| !s.is_empty())
            } else {
                None
            };
            let summary = file_summary_cache.entry(dir.clone()).or_insert_with(|| {
                let conftest = dir.join("conftest.py");
                if conftest.is_file() {
                    let mut active_stack = HashSet::new();
                    let mut ctx = FixtureScanCtx {
                        shared: shared_cache,
                        recorder: None,
                        now_ns: 0,
                    };
                    parse_module_fixtures_recursive_inner(
                        root_canon,
                        &conftest,
                        pythonpath,
                        &mut active_stack,
                        &mut module_memo,
                        &mut ctx,
                        0,
                        false,
                        true,
                    )
                    .0
                } else {
                    ConftestFixtureSummary::default()
                }
            });
            dynamic_mod |= summary.dynamic_module_scope;
            dynamic_pkg |= summary.dynamic_package_scope;
            dynamic_cls |= summary.dynamic_class_scope;
            has_unresolved_wildcard_or_plugin |= summary.has_unresolved_wildcard_or_plugin;
            has_conftest_plugin_registration |= summary.has_conftest_plugin_registration;
            has_dynamic_startup_hook |= summary.has_dynamic_startup_hook;
            unresolved_imported_names.extend(summary.unresolved_imported_names.iter().cloned());
            if let Some(ref pkg_rel) = pkg_dir_rel {
                enclosing_package_dirs.push(pkg_rel.clone());
                for d in &summary.defs {
                    if !d.from_session_plugin && (d.is_package_scope || d.is_dynamic_scope) {
                        package_fixture_owners
                            .entry(d.name.clone())
                            .or_default()
                            .insert(pkg_rel.clone());
                        all_package_roots.insert(pkg_rel.clone());
                    }
                }
                // Any unresolved named import/binding directly on a package `conftest.py` could
                // resolve to a `scope="package", autouse=True` fixture (which activates even on
                // parameterless tests), so fail closed into `autouse_package_roots`.
                if summary.local_dynamic_package_scope
                    || summary.local_has_dynamic_scope
                    || summary.has_unresolved_package_fixture
                    || !summary.unresolved_package_names.is_empty()
                {
                    autouse_package_roots.insert(pkg_rel.clone());
                    all_package_roots.insert(pkg_rel.clone());
                }
            }
            all_defs.extend(summary.defs.iter().cloned());
        }
        if has_conftest_plugin_registration {
            autouse_package_roots.extend(enclosing_package_dirs.iter().cloned());
            all_package_roots.extend(enclosing_package_dirs);
        }
        if has_dynamic_startup_hook {
            autouse_package_roots.extend(all_package_roots.iter().cloned());
        }
        if !all_package_roots.is_empty() {
            for d in &all_defs {
                if d.has_dynamic_getfixturevalue {
                    package_fixture_owners
                        .entry(d.name.clone())
                        .or_default()
                        .extend(all_package_roots.iter().cloned());
                }
            }
        }

        let all_def_names: BTreeSet<String> = all_defs.iter().map(|d| d.name.clone()).collect();
        for d in &all_defs {
            if d.params
                .iter()
                .any(|p| !is_builtin_pytest_fixture(p) && !all_def_names.contains(p))
            {
                unresolved_imported_names.insert(d.name.clone());
            }
        }

        let async_fixtures_share_loop =
            asyncio_stateful_loop_scope || has_pytest_asyncio_plugin || has_anyio_plugin;
        let mut module_names: BTreeSet<String> = BTreeSet::new();
        let mut package_names: BTreeSet<String> = BTreeSet::new();
        let mut class_names: BTreeSet<String> = BTreeSet::new();
        for d in &all_defs {
            if d.is_module_scope || d.is_package_scope || (d.is_async && async_fixtures_share_loop)
            {
                module_names.insert(d.name.clone());
            }
            if d.is_package_scope {
                package_names.insert(d.name.clone());
            }
            if d.is_class_scope {
                class_names.insert(d.name.clone());
            }
        }

        // Fixed-point transitive propagation through dependent fixtures (e.g. a function-scoped
        // or autouse fixture requesting a `scope="module"`, `"package"`, or `"class"` fixture).
        loop {
            let mut changed = false;
            for d in &all_defs {
                if d.params.iter().any(|p| module_names.contains(p))
                    && module_names.insert(d.name.clone())
                {
                    changed = true;
                }
                if d.params.iter().any(|p| package_names.contains(p))
                    && package_names.insert(d.name.clone())
                {
                    changed = true;
                }
                if d.params.iter().any(|p| class_names.contains(p))
                    && class_names.insert(d.name.clone())
                {
                    changed = true;
                }
                if d.params
                    .iter()
                    .any(|p| unresolved_imported_names.contains(p))
                    && unresolved_imported_names.insert(d.name.clone())
                {
                    changed = true;
                }
                let inherited_owners: Vec<String> = d
                    .params
                    .iter()
                    .filter_map(|p| package_fixture_owners.get(p))
                    .flat_map(|roots| roots.iter().cloned())
                    .collect();
                if !inherited_owners.is_empty() {
                    let entry = package_fixture_owners.entry(d.name.clone()).or_default();
                    let before = entry.len();
                    entry.extend(inherited_owners);
                    if entry.len() > before {
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }

        let mut known_safe_names = BTreeSet::new();
        for d in &all_defs {
            if !module_names.contains(&d.name)
                && !package_names.contains(&d.name)
                && !class_names.contains(&d.name)
                && !unresolved_imported_names.contains(&d.name)
            {
                known_safe_names.insert(d.name.clone());
            }
        }

        for d in &all_defs {
            if d.autouse
                && let Some(roots) = package_fixture_owners.get(&d.name)
            {
                autouse_package_roots.extend(roots.iter().cloned());
            }
        }

        let applies_to_all_module = dynamic_mod
            || all_defs.iter().any(|d| {
                d.autouse
                    && (module_names.contains(&d.name)
                        || unresolved_imported_names.contains(&d.name))
            });
        let applies_to_all_package = dynamic_pkg
            || all_defs
                .iter()
                .any(|d| d.autouse && package_names.contains(&d.name));
        let applies_to_all_class = dynamic_cls
            || all_defs
                .iter()
                .any(|d| d.autouse && class_names.contains(&d.name));

        dir_effective_cache.insert(
            file_dir.to_path_buf(),
            EffectiveConftestModuleScope {
                module_names,
                package_names,
                class_names,
                known_safe_names,
                unresolved_imported_names,
                package_fixture_owners,
                autouse_package_roots,
                all_package_roots,
                applies_to_all_module,
                applies_to_all_package,
                applies_to_all_class,
                has_unresolved_wildcard_or_plugin,
                has_pytest_asyncio_plugin,
                has_anyio_plugin,
            },
        );
    }
    dir_effective_cache
        .get(file_dir)
        .expect("effective conftest cache populated")
}

fn matches_doctest_globs(
    abs_path: &Path,
    rel_posix: &str,
    file_name: &str,
    globs: &[String],
) -> bool {
    if globs.is_empty() || file_name.is_empty() {
        return false;
    }
    let abs_posix = abs_path.to_string_lossy().replace('\\', "/");
    #[cfg(windows)]
    let (abs_cmp, rel_cmp, name_cmp) = (
        abs_posix.to_lowercase(),
        rel_posix.to_lowercase(),
        file_name.to_lowercase(),
    );
    #[cfg(not(windows))]
    let (abs_cmp, rel_cmp, name_cmp) = (abs_posix, rel_posix.to_owned(), file_name.to_owned());

    globs.iter().any(|raw_pat| {
        let pat_trimmed = raw_pat.trim();
        if pat_trimmed.is_empty() {
            return false;
        }
        let norm_pat = pat_trimmed.replace('\\', "/");
        #[cfg(windows)]
        let pat_cmp = norm_pat.to_lowercase();
        #[cfg(not(windows))]
        let pat_cmp = norm_pat;

        if !pat_cmp.contains('/') {
            py_fnmatch(&name_cmp, &pat_cmp)
        } else if Path::new(pat_trimmed).is_absolute() || pat_cmp.starts_with('/') {
            py_fnmatch(&abs_cmp, &pat_cmp)
        } else {
            let suffix_pat = format!("*/{pat_cmp}");
            py_fnmatch(&abs_cmp, &suffix_pat)
                || py_fnmatch(&rel_cmp, &pat_cmp)
                || py_fnmatch(&rel_cmp, &suffix_pat)
        }
    })
}

pub(crate) fn collect_matching_test_paths_with_provenance(
    root_canon: &Path,
    resolved: &ResolvedTargets,
    effective: &EffectiveDiscoveryConfig,
) -> (BTreeMap<String, PathBuf>, BTreeSet<String>) {
    let cfg = &effective.config;
    let doctest_modules = effective.doctest_modules;
    let doctest_globs = &effective.doctest_globs;
    // Lazily initialize `GitIgnoreMatcher::for_repo` on the first directory target so explicit
    // file targets avoid spawning `git ls-files --cached -z` (#194 D3).
    let mut gitignore_slot: Option<Option<GitIgnoreMatcher>> = None;

    let mut seen = BTreeMap::<String, PathBuf>::new();
    let mut explicit_file_targets: BTreeSet<String> = resolved
        .whole_files
        .iter()
        .chain(resolved.explicit_nodeids_by_file.keys())
        .map(|p| normalize_rel_path(p))
        .collect();
    let mut custom_dir_candidates = BTreeSet::<String>::new();
    let effective_targets = resolve_effective_discovery_targets(root_canon, resolved, effective);
    let mut conftest_collector_cache = HashMap::<PathBuf, Option<CustomCollectorHook>>::new();

    let dir_custom_collector_accepts =
        |dir: &Path,
         file_path: &Path,
         cache: &mut HashMap<PathBuf, Option<CustomCollectorHook>>|
         -> bool {
            let mut cur = Some(dir);
            let mut cand_opt: Option<CandidatePath> = None;
            while let Some(d) = cur {
                let has_hook = cache
                    .entry(d.to_path_buf())
                    .or_insert_with(|| {
                        let cf = d.join("conftest.py");
                        if !cf.is_file() {
                            return None;
                        }
                        parse_custom_collector_hook(&cf).or_else(|| {
                            conftest_defines_custom_collector(&cf).then(|| CustomCollectorHook {
                                path_param: "__unknown__".to_owned(),
                                str_consts: HashMap::new(),
                                seq_consts: HashMap::new(),
                                bool_helpers: HashMap::new(),
                                body: vec![CollectorStmt::Unknown],
                            })
                        })
                    })
                    .is_some();
                if has_hook {
                    let cand = match cand_opt.as_ref() {
                        Some(c) => c,
                        None => match CandidatePath::from_path(file_path) {
                            Some(c) => cand_opt.insert(c),
                            None => return false,
                        },
                    };
                    if let Some(Some(hook)) = cache.get(d)
                        && hook.definitely_accepts(cand)
                    {
                        return true;
                    }
                }
                if d == root_canon {
                    break;
                }
                cur = d.parent();
            }
            false
        };

    for raw in &effective_targets {
        let Ok((lexical_path, deref_canon, _, target_rel)) =
            resolve_target_preserving_repo_symlinks(root_canon, root_canon, raw)
        else {
            continue;
        };
        if deref_canon.is_file() {
            explicit_file_targets.insert(normalize_rel_path(&target_rel));
            if !cfg.is_ignored(&target_rel) {
                seen.insert(target_rel, lexical_path);
            }
            continue;
        }
        if deref_canon.is_dir() {
            let is_explicit_dir = !resolved.is_empty()
                && (resolved.whole_dirs.contains(&target_rel)
                    || (target_rel.is_empty() && resolved.whole_dirs.contains(".")));
            let is_configured_testpath_target =
                resolved.is_empty() && effective.explicit_testpaths && !target_rel.is_empty();
            let is_initial_collection_dir = is_explicit_dir || is_configured_testpath_target;
            if !target_rel.is_empty()
                && (cfg.is_ignored(&target_rel)
                    || (!is_initial_collection_dir
                        && cfg.is_pytest_dir_ignored_below(&target_rel, None)))
            {
                continue;
            }
            let gitignore: &Option<GitIgnoreMatcher> =
                &*gitignore_slot.get_or_insert_with(|| GitIgnoreMatcher::for_repo(root_canon));
            if !target_rel.is_empty()
                && !is_explicit_dir
                && gitignore
                    .as_ref()
                    .is_some_and(|gi| gi.is_ignored(&lexical_path, true))
            {
                continue;
            }
            let pytest_ignore_root = is_initial_collection_dir.then_some(target_rel.as_str());
            let is_configured_testpath = effective.explicit_testpaths
                && !target_rel.is_empty()
                && cfg.testpaths.iter().any(|tp| {
                    let norm_tp = pyrn_core::normalize_rel_path(tp);
                    let norm_tp = norm_tp.trim_end_matches('/');
                    !norm_tp.is_empty()
                        && norm_tp != "."
                        && (target_rel == norm_tp || target_rel.starts_with(&format!("{norm_tp}/")))
                });
            let mut initial_ancestors = Vec::<PathBuf>::new();
            initial_ancestors.push(root_canon.to_path_buf());
            if let Ok(rel_from_root) = lexical_path.strip_prefix(root_canon) {
                let mut cur_ancestor = root_canon.to_path_buf();
                for comp in rel_from_root.components() {
                    if let std::path::Component::Normal(seg) = comp {
                        cur_ancestor.push(seg);
                        let c = clean_canonical_path(
                            fs::canonicalize(&cur_ancestor)
                                .unwrap_or_else(|_| cur_ancestor.clone()),
                        );
                        if !initial_ancestors.contains(&c) {
                            initial_ancestors.push(c);
                        }
                    }
                }
            } else if !initial_ancestors.contains(&deref_canon) {
                initial_ancestors.push(deref_canon);
            }
            let explicit_root_abs = is_explicit_dir.then(|| lexical_path.clone());
            let initial_root_abs = lexical_path.clone();
            let mut dir_queue: Vec<(PathBuf, String, Vec<PathBuf>)> =
                vec![(lexical_path, target_rel.clone(), initial_ancestors)];

            while let Some((walk_root, rel_prefix, walk_ancestors)) = dir_queue.pop() {
                let allow_collection_root = is_configured_testpath && walk_root == initial_root_abs;
                for entry in WalkDir::new(&walk_root)
                    .follow_links(false)
                    .into_iter()
                    .filter_entry(|e| {
                        if e.depth() == 0 {
                            if allow_collection_root {
                                return e.file_name().to_str() != Some(".git");
                            }
                            return !should_skip_walk_dir(root_canon, e);
                        }
                        if e.file_type().is_dir() {
                            let walk_base_depth = if rel_prefix.is_empty() || rel_prefix == "." {
                                0
                            } else {
                                rel_prefix.split('/').filter(|s| !s.is_empty()).count()
                            };
                            if should_skip_walk_dir_with_base_depth(&walk_root, walk_base_depth, e)
                            {
                                return false;
                            }
                            let name = e.file_name().to_str().unwrap_or("");
                            let sub = to_rel_posix(&walk_root, e.path());
                            let rel = if rel_prefix.is_empty() || rel_prefix == "." {
                                sub
                            } else if sub.is_empty() {
                                rel_prefix.clone()
                            } else {
                                format!("{rel_prefix}/{sub}")
                            };
                            let gi_blocked = match (&gitignore, &explicit_root_abs) {
                                (Some(gi), Some(exp_abs)) => {
                                    gi.is_ignored_below_explicit_dir(e.path(), exp_abs, true)
                                }
                                (Some(gi), None) => gi.is_ignored(e.path(), true),
                                (None, _) => false,
                            };
                            if cfg.is_ignored(&rel)
                                || cfg.is_pytest_dir_ignored_below(&rel, pytest_ignore_root)
                                || cfg.is_norecursedir(name, Some(&rel))
                                || gi_blocked
                            {
                                return false;
                            }
                        }
                        true
                    })
                    .flatten()
                {
                    if entry.depth() == 0 {
                        continue;
                    }
                    let sub = to_rel_posix(&walk_root, entry.path());
                    let rel = if rel_prefix.is_empty() || rel_prefix == "." {
                        sub
                    } else if sub.is_empty() {
                        rel_prefix.clone()
                    } else {
                        format!("{rel_prefix}/{sub}")
                    };
                    if rel.is_empty() {
                        continue;
                    }

                    let ftype = entry.file_type();
                    let is_candidate_file = if ftype.is_file() {
                        true
                    } else if ftype.is_symlink() {
                        let Ok(meta) = fs::metadata(entry.path()) else {
                            continue;
                        };
                        if meta.is_dir() {
                            let name = entry.file_name().to_str().unwrap_or("");
                            let sym_depth = rel.split('/').filter(|s| !s.is_empty()).count();
                            if pyrn_core::tree::should_skip_repo_dir(
                                entry.path(),
                                name,
                                sym_depth.max(1),
                            ) || cfg.is_ignored(&rel)
                                || cfg.is_pytest_dir_ignored_below(&rel, pytest_ignore_root)
                                || cfg.is_norecursedir(name, Some(&rel))
                            {
                                continue;
                            }
                            let gi_blocked = match (&gitignore, &explicit_root_abs) {
                                (Some(gi), Some(exp_abs)) => {
                                    gi.is_ignored_below_explicit_dir(entry.path(), exp_abs, true)
                                }
                                (Some(gi), None) => gi.is_ignored(entry.path(), true),
                                (None, _) => false,
                            };
                            if gi_blocked {
                                continue;
                            }
                            let target_canon = clean_canonical_path(
                                fs::canonicalize(entry.path())
                                    .unwrap_or_else(|_| entry.path().to_path_buf()),
                            );
                            let mut branch_ancestors = walk_ancestors.clone();
                            if let Some(parent_path) = entry.path().parent()
                                && let Ok(sub_rel) = parent_path.strip_prefix(&walk_root)
                            {
                                let mut cur_sub = walk_root.clone();
                                for comp in sub_rel.components() {
                                    if let std::path::Component::Normal(seg) = comp {
                                        cur_sub.push(seg);
                                        let c = clean_canonical_path(
                                            fs::canonicalize(&cur_sub)
                                                .unwrap_or_else(|_| cur_sub.clone()),
                                        );
                                        if !branch_ancestors.contains(&c) {
                                            branch_ancestors.push(c);
                                        }
                                    }
                                }
                            }
                            if !branch_ancestors.contains(&target_canon) {
                                branch_ancestors.push(target_canon);
                                dir_queue.push((entry.path().to_path_buf(), rel, branch_ancestors));
                            }
                            continue;
                        }
                        meta.is_file()
                    } else {
                        false
                    };

                    if is_candidate_file {
                        let file_name = entry.file_name().to_str().unwrap_or("");
                        let matches_py = cfg.matches_test_filename(&rel)
                            || (doctest_modules && rel.ends_with(".py"));
                        let matches_doctest = !matches_py
                            && !rel.ends_with(".py")
                            && matches_doctest_globs(entry.path(), &rel, file_name, doctest_globs);
                        let matches_custom = !matches_py
                            && !matches_doctest
                            && !rel.ends_with(".py")
                            && entry.path().parent().is_some_and(|parent| {
                                dir_custom_collector_accepts(
                                    parent,
                                    entry.path(),
                                    &mut conftest_collector_cache,
                                )
                            })
                            && is_candidate_custom_collector_file(entry.path(), &rel);
                        if matches_py || matches_doctest || matches_custom {
                            let gi_file_blocked = match (&gitignore, &explicit_root_abs) {
                                (Some(gi), Some(exp_abs)) => {
                                    gi.is_ignored_below_explicit_dir(entry.path(), exp_abs, false)
                                }
                                (Some(gi), None) => gi.is_ignored(entry.path(), false),
                                (None, _) => false,
                            };
                            if !cfg.is_ignored(&rel)
                                && !cfg.is_pytest_ignored_below(&rel, pytest_ignore_root)
                                && !cfg.has_norecursedir_ancestor_below(
                                    &rel,
                                    std::slice::from_ref(&target_rel),
                                )
                                && !gi_file_blocked
                            {
                                if matches_custom {
                                    custom_dir_candidates.insert(normalize_rel_path(&rel));
                                }
                                seen.entry(rel)
                                    .or_insert_with(|| entry.path().to_path_buf());
                            }
                        }
                    }
                }
            }
        }
    }
    let speculative_custom_files: BTreeSet<String> = seen
        .keys()
        .filter_map(|rel| {
            let norm = normalize_rel_path(rel);
            (custom_dir_candidates.contains(&norm) && !explicit_file_targets.contains(&norm))
                .then_some(norm)
        })
        .collect();
    (seen, speculative_custom_files)
}

fn parse_pytest11_entry_points_txt(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_pytest11 = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim();
            in_pytest11 = sec == "pytest11";
            continue;
        }
        if !in_pytest11 {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let ep_name = lhs.trim();
        let rhs_no_extra = rhs.split('[').next().unwrap_or(rhs).trim();
        let mod_path = rhs_no_extra
            .split(':')
            .next()
            .unwrap_or(rhs_no_extra)
            .trim();
        if !ep_name.is_empty() && !mod_path.is_empty() {
            let pair = (ep_name.to_owned(), mod_path.to_owned());
            if !out.contains(&pair) {
                out.push(pair);
            }
        }
    }
    out
}

fn discover_pytest11_entry_points(search_dirs: &[PathBuf]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen_ep_files: HashSet<PathBuf> = HashSet::new();
    for dir in search_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut child_paths: Vec<(String, PathBuf)> = entries
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect();
        child_paths.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in child_paths {
            let lower = name.to_ascii_lowercase();
            let ep_file = if lower.ends_with(".dist-info") || lower.ends_with(".egg-info") {
                if path.is_dir() {
                    Some(path.join("entry_points.txt"))
                } else {
                    None
                }
            } else if lower.ends_with(".egg") && path.is_dir() {
                Some(path.join("EGG-INFO").join("entry_points.txt"))
            } else {
                None
            };
            let Some(ep_path) = ep_file else {
                continue;
            };
            if !ep_path.is_file() {
                continue;
            }
            let canon_ep = clean_canonical_path(
                fs::canonicalize(&ep_path).unwrap_or_else(|_| ep_path.clone()),
            );
            if !seen_ep_files.insert(canon_ep) {
                continue;
            }
            if let Some(text) = read_text_lossy(&ep_path) {
                for pair in parse_pytest11_entry_points_txt(&text) {
                    if !out.contains(&pair) {
                        out.push(pair);
                    }
                }
            }
        }
    }
    out
}

fn discover_pytest11_entry_points_cached(
    search_dirs: &[PathBuf],
    cache_dir: Option<&Path>,
    counters: &mut PluginCacheCounters,
) -> Vec<(String, String)> {
    let now_ns = if cache_dir.is_some() {
        current_time_ns()
    } else {
        0
    };
    let cache_file = cache_dir.and_then(|cd| entry_points_cache_file(cd, search_dirs));
    if let Some(ref cf) = cache_file {
        if let Some(hit) = lookup_entry_points_cache(cf, search_dirs, now_ns) {
            counters.ep_hits += 1;
            return hit;
        }
        counters.ep_misses += 1;
    } else {
        return discover_pytest11_entry_points(search_dirs);
    }

    let mut out = Vec::new();
    let mut seen_ep_files: HashSet<PathBuf> = HashSet::new();
    let mut cacheable = true;
    let mut dir_listings: Vec<DistDirListing> = Vec::with_capacity(search_dirs.len());
    let mut ep_files: Vec<FileProof> = Vec::new();
    let mut duplicate_ep_probes: Vec<(String, String)> = Vec::new();
    let mut missing_ep_files: Vec<String> = Vec::new();

    for dir in search_dirs {
        match scan_dist_dir_listing(dir) {
            Some(listing) => {
                if !listing.readable {
                    dir_listings.push(listing);
                    continue;
                }
                for (name, is_dir) in &listing.entries {
                    let lower = name.to_ascii_lowercase();
                    let path = dir.join(name);
                    let ep_file = if lower.ends_with(".dist-info") || lower.ends_with(".egg-info") {
                        is_dir.then(|| path.join("entry_points.txt"))
                    } else if lower.ends_with(".egg") && *is_dir {
                        Some(path.join("EGG-INFO").join("entry_points.txt"))
                    } else {
                        None
                    };
                    let Some(ep_path) = ep_file else {
                        continue;
                    };
                    if !ep_path.is_file() {
                        if let Some(s) = ep_path.to_str() {
                            missing_ep_files.push(s.to_owned());
                        } else {
                            cacheable = false;
                        }
                        continue;
                    }
                    let canon_ep = clean_canonical_path(
                        fs::canonicalize(&ep_path).unwrap_or_else(|_| ep_path.clone()),
                    );
                    if !seen_ep_files.insert(canon_ep.clone()) {
                        if let (Some(ps), Some(cs)) = (ep_path.to_str(), canon_ep.to_str()) {
                            duplicate_ep_probes.push((ps.to_owned(), cs.to_owned()));
                        } else {
                            cacheable = false;
                        }
                        continue;
                    }
                    match read_file_with_proof(&ep_path, now_ns) {
                        Some((bytes, proof_opt)) => {
                            if let Some(proof) = proof_opt {
                                ep_files.push(proof);
                            } else {
                                cacheable = false;
                            }
                            let text = String::from_utf8_lossy(&bytes);
                            for pair in parse_pytest11_entry_points_txt(&text) {
                                if !out.contains(&pair) {
                                    out.push(pair);
                                }
                            }
                        }
                        None => {
                            cacheable = false;
                        }
                    }
                }
                dir_listings.push(listing);
            }
            None => {
                // Non-UTF-8 dist directory or entry name: fall back to uncached exact scan.
                return discover_pytest11_entry_points(search_dirs);
            }
        }
    }

    if cacheable
        && let Some(ref cf) = cache_file
        && let Some(dirs_str) = search_dirs
            .iter()
            .map(|d| d.to_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
    {
        store_entry_points_cache(
            cf,
            EntryPointsCachePayload {
                search_dirs: dirs_str,
                dir_listings,
                ep_files,
                duplicate_ep_probes,
                missing_ep_files,
                entries: out.clone(),
            },
        );
    }
    out
}

/// Deterministic public variant of [`discover_test_files_with_options`] with explicit environment
/// overrides, plugin summary cache directory, and per-invocation cache hit/miss counters.
pub fn discover_test_files_with_cache_report(
    project_root: &Path,
    targets: &[String],
    exclude_markers: Option<&str>,
    config: &PyrnConfig,
    options: &DiscoveryOptions<'_>,
    explicit: &ExplicitDiscoveryEnv<'_>,
) -> Result<DiscoveryWithCacheReport> {
    let env = DiscoveryEnv {
        addopts: explicit.addopts,
        plugins: explicit.plugins,
        disable_plugin_autoload: explicit.disable_plugin_autoload,
        pythonpath: explicit.pythonpath,
        python_exe: explicit.python_exe,
        env_map: None,
    };
    let env_with_cache = DiscoveryEnvWithCache {
        env: &env,
        cache_dir: explicit.cache_dir,
        disable_plugin_cache: explicit.disable_plugin_cache,
        disable_shared_discovery_cache: explicit.disable_shared_discovery_cache,
    };
    let (files, resolved, cache_counters) = discover_test_files_inner(
        project_root,
        None,
        targets,
        exclude_markers,
        config,
        options,
        &env_with_cache,
    )?;
    Ok(DiscoveryWithCacheReport {
        files,
        resolved,
        cache_counters,
    })
}

pub(crate) fn discover_test_files_with_options_and_env(
    project_root: &Path,
    targets: &[String],
    exclude_markers: Option<&str>,
    config: &PyrnConfig,
    options: &DiscoveryOptions<'_>,
    env: &DiscoveryEnv<'_>,
) -> Result<(Vec<DiscoveredFile>, ResolvedTargets)> {
    discover_test_files_with_config_root_and_env(
        project_root,
        None,
        targets,
        exclude_markers,
        config,
        options,
        env,
    )
}

pub(crate) fn discover_test_files_with_config_root_and_env(
    project_root: &Path,
    config_root_override: Option<&Path>,
    targets: &[String],
    exclude_markers: Option<&str>,
    config: &PyrnConfig,
    options: &DiscoveryOptions<'_>,
    env: &DiscoveryEnv<'_>,
) -> Result<(Vec<DiscoveredFile>, ResolvedTargets)> {
    discover_test_files_with_config_root_and_cache(
        project_root,
        config_root_override,
        targets,
        exclude_markers,
        config,
        options,
        &DiscoveryEnvWithCache {
            env,
            cache_dir: None,
            disable_plugin_cache: false,
            disable_shared_discovery_cache: false,
        },
    )
}

pub(crate) fn discover_test_files_with_config_root_and_cache(
    project_root: &Path,
    config_root_override: Option<&Path>,
    targets: &[String],
    exclude_markers: Option<&str>,
    config: &PyrnConfig,
    options: &DiscoveryOptions<'_>,
    env_with_cache: &DiscoveryEnvWithCache<'_>,
) -> Result<(Vec<DiscoveredFile>, ResolvedTargets)> {
    let (files, resolved, _) = discover_test_files_inner(
        project_root,
        config_root_override,
        targets,
        exclude_markers,
        config,
        options,
        env_with_cache,
    )?;
    Ok((files, resolved))
}

fn discover_test_files_inner(
    project_root: &Path,
    config_root_override: Option<&Path>,
    targets: &[String],
    exclude_markers: Option<&str>,
    config: &PyrnConfig,
    options: &DiscoveryOptions<'_>,
    env_with_cache: &DiscoveryEnvWithCache<'_>,
) -> Result<(Vec<DiscoveredFile>, ResolvedTargets, PluginCacheCounters)> {
    let env = env_with_cache.env;
    let mut cache_counters = PluginCacheCounters::default();
    let plugin_cache_dir = resolve_plugin_cache_dir(
        env_with_cache.cache_dir,
        env.env_map,
        env_with_cache.disable_plugin_cache,
    );
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let cfg_root_canon = match config_root_override {
        Some(override_dir) => clean_canonical_path(
            fs::canonicalize(override_dir).unwrap_or_else(|_| override_dir.to_path_buf()),
        ),
        None => root_canon.clone(),
    };
    let resolved = resolve_targets(&root_canon, targets)?;
    let interpreter_site_dirs = crate::env_fp::collect_python_interpreter_site_dirs(
        &root_canon,
        env.python_exe,
        env.env_map,
    );
    let base_plugin_search_dirs = crate::env_fp::assemble_python_plugin_search_dirs(
        &root_canon,
        &[],
        env.pythonpath,
        &interpreter_site_dirs,
    );
    let addopts_overrides_pythonpath = detect_pytest_supports_addopts_pythonpath_override_with_dirs(
        &root_canon,
        &base_plugin_search_dirs,
        env.python_exe,
        env.pythonpath,
        env.env_map,
    );
    let effective = resolve_effective_discovery_config_with_env(
        &cfg_root_canon,
        project_root,
        config,
        options,
        EffectiveDiscoveryEnv {
            addopts: env.addopts,
            plugins: env.plugins,
            pythonpath: env.pythonpath,
        },
        addopts_overrides_pythonpath,
    );
    let cfg = &effective.config;
    let (seen, speculative_custom_files) =
        collect_matching_test_paths_with_provenance(&root_canon, &resolved, &effective);

    let expr_forces_serial =
        exclude_markers.is_some_and(|expr| expr_requires_serial_marker(expr, &cfg.serial_markers));

    let mut search_pythonpath = cfg.source_roots.clone();
    extend_unique_strings(&mut search_pythonpath, effective.extra_pythonpath.clone());
    if let Some(raw_pp) = env.pythonpath
        && !raw_pp.trim().is_empty()
    {
        let env_pp_entries: Vec<String> = std::env::split_paths(raw_pp)
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        extend_unique_strings(&mut search_pythonpath, env_pp_entries);
    }

    let plugin_search_dirs = if search_pythonpath.is_empty() {
        base_plugin_search_dirs
    } else {
        crate::env_fp::assemble_python_plugin_search_dirs(
            &root_canon,
            &search_pythonpath,
            env.pythonpath,
            &interpreter_site_dirs,
        )
    };
    let mut plugin_pythonpath = search_pythonpath.clone();
    for dir in &plugin_search_dirs {
        let s = dir.to_string_lossy().into_owned();
        if !plugin_pythonpath.iter().any(|existing| existing == &s) {
            plugin_pythonpath.push(s);
        }
    }

    let discovered_eps = if !env.disable_plugin_autoload || !effective.active_plugins.is_empty() {
        discover_pytest11_entry_points_cached(
            &plugin_search_dirs,
            plugin_cache_dir.as_deref(),
            &mut cache_counters,
        )
    } else {
        Vec::new()
    };

    let mut all_active_plugins: Vec<String> = Vec::new();
    for plug in &effective.active_plugins {
        // Resolve explicit `-p <ep_name>` / `PYTEST_PLUGINS=<ep_name>` through discovered
        // `pytest11` entry points when `plug` names an entry point rather than a bare module path.
        let resolved_mod = discovered_eps
            .iter()
            .find(|(ep_name, _)| ep_name == plug)
            .map(|(_, mod_path)| mod_path.as_str())
            .unwrap_or(plug.as_str());
        if !all_active_plugins.iter().any(|p| p == resolved_mod) {
            all_active_plugins.push(resolved_mod.to_owned());
        }
    }
    if !env.disable_plugin_autoload {
        for (ep_name, mod_path) in &discovered_eps {
            if effective.disabled_plugins.contains(ep_name)
                || effective.disabled_plugins.contains(mod_path)
                || is_ignored_builtin_or_disabled_plugin(ep_name)
                || is_ignored_builtin_or_disabled_plugin(mod_path)
            {
                continue;
            }
            if !all_active_plugins.iter().any(|p| p == mod_path) {
                all_active_plugins.push(mod_path.clone());
            }
        }
    }

    let use_shared_cache = !env_with_cache.disable_shared_discovery_cache;
    let cli_plugin_summary = resolve_cli_plugins_fixture_summary_cached(
        &root_canon,
        &all_active_plugins,
        &plugin_pythonpath,
        plugin_cache_dir.as_deref(),
        use_shared_cache,
        &mut cache_counters,
    );

    let project_uses_django = detect_django_project_on_disk(
        &root_canon,
        env.env_map,
        &effective.active_plugins,
        &cfg.testpaths,
    );

    let shared_discovery_cache =
        use_shared_cache.then(|| SharedDiscoveryCache::new(&root_canon, &search_pythonpath));
    let seen_entries: Vec<(String, PathBuf)> = seen.into_iter().collect();
    let mut conftest_summary_cache = HashMap::<PathBuf, ConftestFixtureSummary>::new();
    let mut conftest_effective_cache = HashMap::<PathBuf, EffectiveConftestModuleScope>::new();
    for (_, abs_path) in &seen_entries {
        let parent_dir = abs_path.parent().unwrap_or(&root_canon);
        let _ = resolve_effective_conftest_module_scope(
            &root_canon,
            parent_dir,
            &search_pythonpath,
            &cli_plugin_summary,
            effective.asyncio_stateful_loop_scope,
            shared_discovery_cache.as_ref(),
            &mut conftest_summary_cache,
            &mut conftest_effective_cache,
        );
    }

    let classify_one = |(rel_path, abs_path): &(String, PathBuf)| -> Result<(DiscoveredFile, FileHints, bool, f64)> {
        // PEP 263 allows Latin-1 / CP1252 / non-UTF-8 source encodings in valid Python files;
        // decode lossily so static classification never crashes on non-UTF-8 test files.
        let raw_bytes = fs::read(abs_path)
            .with_context(|| format!("read discovered test file {}", abs_path.display()))?;
        let content = String::from_utf8_lossy(&raw_bytes);
        let is_py = rel_path.ends_with(".py");
        let line_count = content.lines().count();
        let estimated_tests = if is_py {
            estimate_test_count(&content, &cfg.python_functions)
        } else {
            1
        };

        let parent_dir = abs_path.parent().unwrap_or(&root_canon);
        let conftest_scope = conftest_effective_cache.get(parent_dir);
        let mut extracted_fixtures = if is_py {
            extract_test_requested_fixtures(&content, &cfg.python_functions, &cfg.python_classes)
        } else {
            ExtractedTestFixtures::default()
        };
        if is_py && !effective.usefixtures.is_empty() {
            extracted_fixtures
                .names
                .extend(effective.usefixtures.iter().cloned());
        }
        let requested_fixtures = &extracted_fixtures.names;

        let uses_unresolved_conftest_fixture = conftest_scope.is_some_and(|scope| {
            if !is_py {
                return false;
            }
            if scope
                .unresolved_imported_names
                .iter()
                .any(|name| requested_fixtures.contains(name))
            {
                return true;
            }
            if scope.has_unresolved_wildcard_or_plugin && !requested_fixtures.is_empty() {
                let local_defs: BTreeSet<String> = parse_conftest_module_fixtures(&content)
                    .defs
                    .into_iter()
                    .map(|d| d.name)
                    .collect();
                return requested_fixtures.iter().any(|req| {
                    !is_builtin_pytest_fixture(req)
                        && !local_defs.contains(req)
                        && !scope.known_safe_names.contains(req)
                });
            }
            false
        });

        let (direct_mod, direct_pkg, direct_cls, local_pkg_roots) = if is_py {
            resolve_test_file_direct_fixture_imports(
                &root_canon,
                abs_path,
                &content,
                &search_pythonpath,
                requested_fixtures,
                conftest_scope,
                effective.asyncio_stateful_loop_scope,
                shared_discovery_cache.as_ref(),
            )
        } else {
            (false, false, false, BTreeSet::new())
        };

        let mut package_fixture_roots_set: BTreeSet<String> = local_pkg_roots;
        if let Some(scope) = conftest_scope {
            package_fixture_roots_set.extend(scope.autouse_package_roots.iter().cloned());
            if is_py {
                if extracted_fixtures.has_dynamic_request {
                    package_fixture_roots_set.extend(scope.all_package_roots.iter().cloned());
                } else {
                    for (name, owners) in &scope.package_fixture_owners {
                        if requested_fixtures.contains(name) || identifier_in_source(&content, name)
                        {
                            package_fixture_roots_set.extend(owners.iter().cloned());
                        }
                    }
                }
            }
        }
        let package_fixture_roots: Vec<String> = package_fixture_roots_set.into_iter().collect();

        let uses_conftest_module = conftest_scope.is_some_and(|scope| {
            scope.applies_to_all_module
                || (is_py
                    && scope.module_names.iter().any(|name| {
                        requested_fixtures.contains(name) || identifier_in_source(&content, name)
                    }))
        });
        let uses_conftest_package = conftest_scope.is_some_and(|scope| {
            scope.applies_to_all_package
                || (is_py
                    && scope.package_names.iter().any(|name| {
                        requested_fixtures.contains(name) || identifier_in_source(&content, name)
                    }))
        });
        let uses_conftest_class = conftest_scope.is_some_and(|scope| {
            scope.applies_to_all_class
                || (is_py
                    && scope.class_names.iter().any(|name| {
                        requested_fixtures.contains(name) || identifier_in_source(&content, name)
                    }))
        });

        let inline_fixture_scopes = if is_py {
            classify_parsed_fixture_scopes(&content)
        } else {
            ParsedFileFixtureScopes::default()
        };
        let inline_module_fixture = is_py
            && (contains_module_or_package_fixture(&content)
                || inline_fixture_scopes.has_module_or_dynamic);
        let asyncio_stateful_loop = is_py
            && (effective.asyncio_stateful_loop_scope
                || conftest_scope.is_some_and(|s| s.has_pytest_asyncio_plugin))
            && (content.contains("async def ")
                || content.contains("mark.asyncio")
                || content.contains("pytest_asyncio"));
        let anyio_stateful_loop = is_py
            && conftest_scope.is_some_and(|s| s.has_anyio_plugin)
            && (content.contains("async def ")
                || content.contains("mark.anyio")
                || content.contains("anyio_backend"));
        let has_module_fixture = inline_module_fixture
            || uses_conftest_module
            || uses_conftest_package
            || !package_fixture_roots.is_empty()
            || uses_unresolved_conftest_fixture
            || direct_mod
            || direct_pkg
            || extracted_fixtures.has_dynamic_request
            || asyncio_stateful_loop
            || anyio_stateful_loop;
        let mut file_hints = if is_py {
            detect_file_hints(&content)
        } else {
            FileHints::default()
        };
        if uses_conftest_package || direct_pkg || !package_fixture_roots.is_empty() {
            file_hints.has_strict_module_hook = true;
        }
        if uses_conftest_class
            || direct_cls
            || (is_py
                && !file_hints.has_stateful_class
                && file_has_inherited_stateful_class(
                    &root_canon,
                    abs_path,
                    &content,
                    &search_pythonpath,
                    &cfg.python_functions,
                    &cfg.python_classes,
                    shared_discovery_cache.as_ref(),
                ))
        {
            file_hints.has_stateful_class = true;
        }

        let has_serial = expr_forces_serial
            || (is_py
                && cfg.serial_markers.iter().any(|marker| {
                    let m = marker.trim();
                    !m.is_empty()
                        && (marker_used_in_source(&content, m)
                            || ancestor_conftest_uses_serial_pytestmark(&root_canon, parent_dir, m))
                        && !exclude_markers.is_some_and(|expr| marker_excluded_by_expr(expr, m))
                }));
        let has_db = is_py && has_django_db_indicator(&content, project_uses_django);

        let lane = if has_serial {
            ResourceLane::SerialExternal
        } else if has_db {
            ResourceLane::SqliteDjango
        } else {
            ResourceLane::Hermetic
        };

        let (is_io_heavy, work_ms) = if lane != ResourceLane::SerialExternal {
            let ms = if lane == ResourceLane::SqliteDjango {
                (estimated_tests as f64) * 22.0 + (line_count as f64) * 0.08 + 20.0
            } else if file_hints.has_blocking_io {
                (estimated_tests as f64) * 120.0 + (line_count as f64) * 0.08
            } else {
                (estimated_tests as f64) * 1.5 + (line_count as f64) * 0.08 + 9.0
            };
            (file_hints.has_blocking_io, ms)
        } else {
            (false, 0.0)
        };

        Ok((
            DiscoveredFile {
                rel_path: rel_path.clone(),
                abs_path: abs_path.clone(),
                lane,
                estimated_tests,
                line_count,
                has_module_fixture,
                package_fixture_roots,
                speculative_custom_file: speculative_custom_files
                    .contains(&normalize_rel_path(rel_path)),
            },
            file_hints,
            is_io_heavy,
            work_ms,
        ))
    };

    let classified: Vec<(DiscoveredFile, FileHints, bool, f64)> = if seen_entries.len() >= 64 {
        let threads = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4)
            .min(8);
        let chunk_size = seen_entries.len().div_ceil(threads);
        std::thread::scope(|s| -> Result<Vec<(DiscoveredFile, FileHints, bool, f64)>> {
            let mut handles = Vec::new();
            for chunk in seen_entries.chunks(chunk_size) {
                let classify_ref = &classify_one;
                handles.push(s.spawn(move || {
                    let mut part = Vec::with_capacity(chunk.len());
                    for item in chunk {
                        part.push(classify_ref(item)?);
                    }
                    Ok::<_, anyhow::Error>(part)
                }));
            }
            let mut all = Vec::with_capacity(seen_entries.len());
            for h in handles {
                let part = h
                    .join()
                    .map_err(|_| anyhow::anyhow!("discovery worker thread panicked"))??;
                all.extend(part);
            }
            Ok(all)
        })?
    } else {
        let mut all = Vec::with_capacity(seen_entries.len());
        for item in &seen_entries {
            all.push(classify_one(item)?);
        }
        all
    };

    let mut out = Vec::with_capacity(classified.len());
    let mut hint_entries = Vec::with_capacity(classified.len());
    let mut io_heavy_files = 0usize;
    let mut cold_work_ms = 0.0f64;
    for (df, file_hints, is_io_heavy, work_ms) in classified {
        if is_io_heavy {
            io_heavy_files += 1;
        }
        cold_work_ms += work_ms;
        hint_entries.push((df.abs_path.clone(), file_hints));
        out.push(df);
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

    Ok((out, resolved, cache_counters))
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
    ch.is_alphanumeric() || ch == '_'
}

const MAX_MARKER_CNF_CLAUSES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
enum MarkerToken {
    Ident { name: String, has_kwargs: bool },
    And,
    Or,
    Not,
    LParen,
    RParen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MarkerExpr {
    Atom { name: String, has_kwargs: bool },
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
                    let has_kwargs = if j < len && bytes[j] == b'(' {
                        i = validate_marker_kwargs(input, j)?;
                        true
                    } else {
                        false
                    };
                    out.push(MarkerToken::Ident {
                        name: word.to_owned(),
                        has_kwargs,
                    });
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
        MarkerToken::Ident { name, has_kwargs } => {
            let name = name.clone();
            let has_kwargs = *has_kwargs;
            *pos += 1;
            Some(MarkerExpr::Atom { name, has_kwargs })
        }
        _ => None,
    }
}

fn marker_expr_to_positive_cnf(expr: &MarkerExpr) -> Vec<BTreeSet<String>> {
    match expr {
        MarkerExpr::Atom { name, .. } => {
            let mut c = BTreeSet::new();
            c.insert(name.clone());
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

fn match_standalone_needle(content: &str, needle: &str, allow_leading_dot: bool) -> bool {
    let mut start = 0usize;
    while let Some(pos) = content[start..].find(needle) {
        let abs_start = start + pos;
        let end = abs_start + needle.len();
        let prev_char = content[..abs_start].chars().next_back();
        let prev_invalid =
            prev_char.is_some_and(|ch| is_py_ident_char(ch) || (!allow_leading_dot && ch == '.'));
        let next_is_ident = content[end..].chars().next().is_some_and(is_py_ident_char);
        if !prev_invalid && !next_is_ident {
            return true;
        }
        start = end;
    }
    false
}

fn marker_used_in_source(content: &str, marker: &str) -> bool {
    if !identifier_in_source(content, marker) {
        return false;
    }
    let std_needle = format!("pytest.mark.{marker}");
    if match_standalone_needle(content, &std_needle, false) {
        return true;
    }

    let mut pytest_aliases = Vec::<String>::new();
    let mut mark_aliases = Vec::<String>::new();
    let mut direct_marker_aliases = Vec::<String>::new();

    for (_, stmt) in split_python_logical_lines(content) {
        if let Some(rest) = stmt.strip_prefix("import ") {
            for clause in rest.split(',') {
                let c = clause.trim();
                if let Some((mod_name, alias)) = c.split_once(" as ")
                    && mod_name.trim() == "pytest"
                {
                    let a = alias.trim();
                    if !a.is_empty() && a.chars().all(is_py_ident_char) {
                        pytest_aliases.push(a.to_owned());
                    }
                }
            }
        } else if let Some(rest) = stmt.strip_prefix("from ")
            && let Some((mod_part, names_part)) = rest.split_once(" import ")
        {
            let mod_clean = mod_part.trim();
            let clean_names = names_part
                .trim()
                .trim_start_matches('(')
                .trim_end_matches(')');
            if mod_clean == "pytest" {
                for item in clean_names.split(',') {
                    let it = item.trim();
                    if it == "mark" {
                        mark_aliases.push("mark".to_owned());
                    } else if let Some((orig, alias)) = it.split_once(" as ")
                        && orig.trim() == "mark"
                    {
                        let a = alias.trim();
                        if !a.is_empty() && a.chars().all(is_py_ident_char) {
                            mark_aliases.push(a.to_owned());
                        }
                    }
                }
            } else if mod_clean == "pytest.mark" {
                for item in clean_names.split(',') {
                    let it = item.trim();
                    if it == marker {
                        direct_marker_aliases.push(marker.to_owned());
                    } else if let Some((orig, alias)) = it.split_once(" as ")
                        && orig.trim() == marker
                    {
                        let a = alias.trim();
                        if !a.is_empty() && a.chars().all(is_py_ident_char) {
                            direct_marker_aliases.push(a.to_owned());
                        }
                    }
                }
            }
        }
    }

    for pt in &pytest_aliases {
        let needle = format!("{pt}.mark.{marker}");
        if match_standalone_needle(content, &needle, false) {
            return true;
        }
    }
    for ma in &mark_aliases {
        let needle = format!("{ma}.{marker}");
        if match_standalone_needle(content, &needle, false) {
            return true;
        }
    }
    for da in &direct_marker_aliases {
        let dec = format!("@{da}");
        if match_standalone_needle(content, &dec, true)
            || (identifier_in_source(content, "pytestmark")
                && match_standalone_needle(content, da, false))
        {
            return true;
        }
    }
    false
}

fn ancestor_conftest_uses_serial_pytestmark(
    root_canon: &Path,
    start_dir: &Path,
    marker: &str,
) -> bool {
    let mut cur = Some(start_dir);
    while let Some(d) = cur {
        let cf = d.join("conftest.py");
        if cf.is_file()
            && let Some(text) = read_text_lossy(&cf)
            && identifier_in_source(&text, "pytestmark")
            && marker_used_in_source(&text, marker)
        {
            return true;
        }
        if d == root_canon {
            break;
        }
        cur = d.parent();
    }
    false
}

#[derive(Clone, Debug)]
enum SimplifiedMarkerExpr {
    Const(bool),
    Var(usize),
    Not(Box<SimplifiedMarkerExpr>),
    And(Box<SimplifiedMarkerExpr>, Box<SimplifiedMarkerExpr>),
    Or(Box<SimplifiedMarkerExpr>, Box<SimplifiedMarkerExpr>),
}

fn simplify_marker_expr_assuming_true(
    expr: &MarkerExpr,
    target_marker: &str,
    var_ids: &mut HashMap<String, usize>,
    kwarg_counter: &mut usize,
) -> SimplifiedMarkerExpr {
    match expr {
        MarkerExpr::Atom { name, has_kwargs } => {
            if !*has_kwargs && name == target_marker {
                SimplifiedMarkerExpr::Const(true)
            } else {
                let key = if *has_kwargs {
                    let id = *kwarg_counter;
                    *kwarg_counter += 1;
                    format!("{name}#kw{id}")
                } else {
                    name.clone()
                };
                let next_idx = var_ids.len();
                let idx = *var_ids.entry(key).or_insert(next_idx);
                SimplifiedMarkerExpr::Var(idx)
            }
        }
        MarkerExpr::Not(inner) => {
            match simplify_marker_expr_assuming_true(inner, target_marker, var_ids, kwarg_counter) {
                SimplifiedMarkerExpr::Const(b) => SimplifiedMarkerExpr::Const(!b),
                other => SimplifiedMarkerExpr::Not(Box::new(other)),
            }
        }
        MarkerExpr::And(lhs, rhs) => {
            let l = simplify_marker_expr_assuming_true(lhs, target_marker, var_ids, kwarg_counter);
            if matches!(l, SimplifiedMarkerExpr::Const(false)) {
                return SimplifiedMarkerExpr::Const(false);
            }
            let r = simplify_marker_expr_assuming_true(rhs, target_marker, var_ids, kwarg_counter);
            match (l, r) {
                (_, SimplifiedMarkerExpr::Const(false)) => SimplifiedMarkerExpr::Const(false),
                (SimplifiedMarkerExpr::Const(true), x) | (x, SimplifiedMarkerExpr::Const(true)) => {
                    x
                }
                (a, b) => SimplifiedMarkerExpr::And(Box::new(a), Box::new(b)),
            }
        }
        MarkerExpr::Or(lhs, rhs) => {
            let l = simplify_marker_expr_assuming_true(lhs, target_marker, var_ids, kwarg_counter);
            if matches!(l, SimplifiedMarkerExpr::Const(true)) {
                return SimplifiedMarkerExpr::Const(true);
            }
            let r = simplify_marker_expr_assuming_true(rhs, target_marker, var_ids, kwarg_counter);
            match (l, r) {
                (_, SimplifiedMarkerExpr::Const(true)) => SimplifiedMarkerExpr::Const(true),
                (SimplifiedMarkerExpr::Const(false), x)
                | (x, SimplifiedMarkerExpr::Const(false)) => x,
                (a, b) => SimplifiedMarkerExpr::Or(Box::new(a), Box::new(b)),
            }
        }
    }
}

fn eval_simplified_marker_expr(expr: &SimplifiedMarkerExpr, mask: u32) -> bool {
    match expr {
        SimplifiedMarkerExpr::Const(b) => *b,
        SimplifiedMarkerExpr::Var(idx) => ((mask >> idx) & 1) == 1,
        SimplifiedMarkerExpr::Not(inner) => !eval_simplified_marker_expr(inner, mask),
        SimplifiedMarkerExpr::And(l, r) => {
            eval_simplified_marker_expr(l, mask) && eval_simplified_marker_expr(r, mask)
        }
        SimplifiedMarkerExpr::Or(l, r) => {
            eval_simplified_marker_expr(l, mask) || eval_simplified_marker_expr(r, mask)
        }
    }
}

/// Return `true` iff `-m <expr>` is provably unsatisfiable whenever `marker` is `true`
/// (meaning pytest's `-m` filter deselects every test carrying `@pytest.mark.<marker>`).
/// Unparsable or large expressions fail closed (`false`) so `serial_markers` are never
/// unsoundly demoted to concurrent workers.
fn marker_excluded_by_expr(expr: &str, marker: &str) -> bool {
    let Some(tokens) = tokenize_marker_expr(expr) else {
        return false;
    };
    if tokens.is_empty() {
        return false;
    }
    let mut pos = 0usize;
    let Some(ast) = parse_marker_or(&tokens, &mut pos) else {
        return false;
    };
    if pos != tokens.len() {
        return false;
    }
    let mut var_ids = HashMap::new();
    let mut kwarg_counter = 0usize;
    let simplified =
        simplify_marker_expr_assuming_true(&ast, marker, &mut var_ids, &mut kwarg_counter);
    match simplified {
        SimplifiedMarkerExpr::Const(b) => !b,
        other => {
            let num_vars = var_ids.len();
            if num_vars > 12 {
                return false;
            }
            let total = 1u32 << num_vars;
            for mask in 0..total {
                if eval_simplified_marker_expr(&other, mask) {
                    return false;
                }
            }
            true
        }
    }
}

fn should_skip_walk_dir(root: &Path, entry: &walkdir::DirEntry) -> bool {
    should_skip_walk_dir_with_base_depth(root, 0, entry)
}

fn should_skip_walk_dir_with_base_depth(
    root: &Path,
    base_depth: usize,
    entry: &walkdir::DirEntry,
) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    let Ok(rel) = entry.path().strip_prefix(root) else {
        return false;
    };
    let mut cur = root.to_path_buf();
    let mut depth = base_depth;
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

const MAX_SINGLE_PARAMETRIZE_CASES: usize = 4096;
const MAX_STACKED_PARAMETRIZE_CASES: usize = 8192;

fn parse_py_int(raw: &str) -> Option<i64> {
    let clean: String = raw.trim().chars().filter(|&c| c != '_').collect();
    clean.parse::<i64>().ok()
}

fn eval_py_range_len(inner: &str) -> Option<usize> {
    let args = split_top_level_args(inner);
    let len_i64 = match args.as_slice() {
        [stop] => parse_py_int(stop)?.max(0),
        [start, stop] => (parse_py_int(stop)? - parse_py_int(start)?).max(0),
        [start, stop, step] => {
            let s = parse_py_int(start)?;
            let e = parse_py_int(stop)?;
            let st = parse_py_int(step)?;
            if st == 0 {
                return None;
            }
            if st > 0 {
                if e <= s { 0 } else { (e - s - 1) / st + 1 }
            } else if e >= s {
                0
            } else {
                (s - e - 1) / (-st) + 1
            }
        }
        _ => return None,
    };
    usize::try_from(len_i64)
        .ok()
        .map(|n| n.min(MAX_SINGLE_PARAMETRIZE_CASES))
}

fn eval_py_argvalues_len(expr: &str, constants: &HashMap<String, usize>) -> Option<usize> {
    let e = expr.trim();
    if e.is_empty() {
        return None;
    }

    // Unwrap `list(...)`, `tuple(...)`, `set(...)`, `frozenset(...)`, `reversed(...)`, `sorted(...)`.
    for wrapper in [
        "list(",
        "tuple(",
        "set(",
        "frozenset(",
        "reversed(",
        "sorted(",
    ] {
        if let Some(rest) = e.strip_prefix(wrapper)
            && let Some(inner) = rest.strip_suffix(')')
        {
            return eval_py_argvalues_len(inner, constants);
        }
    }

    if let Some(rest) = e.strip_prefix("range(")
        && let Some(inner) = rest.strip_suffix(')')
    {
        return eval_py_range_len(inner);
    }

    // Handle simple multiplication: `[x] * 64`, `64 * [x]`, `CASES * 4`.
    if let Some((lhs, rhs)) = split_top_level_mul(e) {
        if let (Some(n), Some(m)) = (parse_py_int(lhs), eval_py_argvalues_len(rhs, constants)) {
            return usize::try_from(n.max(0))
                .ok()
                .map(|k| k.saturating_mul(m).min(MAX_SINGLE_PARAMETRIZE_CASES));
        }
        if let (Some(m), Some(n)) = (eval_py_argvalues_len(lhs, constants), parse_py_int(rhs)) {
            return usize::try_from(n.max(0))
                .ok()
                .map(|k| m.saturating_mul(k).min(MAX_SINGLE_PARAMETRIZE_CASES));
        }
    }

    // Literal list or tuple `[...]` / `(...)` (including comprehensions `[... for x in range(N)]`).
    let inner_seq = e
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .or_else(|| e.strip_prefix('(').and_then(|r| r.strip_suffix(')')));
    if let Some(inner) = inner_seq {
        let trimmed = inner.trim();
        if trimmed.is_empty() {
            return Some(0);
        }
        if let Some(comp_len) = eval_simple_comprehension_len(trimmed, constants) {
            return Some(comp_len);
        }
        let items = split_top_level_args(trimmed);
        if !items.is_empty() {
            return Some(items.len().min(MAX_SINGLE_PARAMETRIZE_CASES));
        }
    }

    // Same-file top-level constant reference (e.g. `CASES = list(range(128))`).
    if e.chars().all(is_py_ident_char)
        && let Some(&n) = constants.get(e)
    {
        return Some(n);
    }

    None
}

fn split_top_level_mul(expr: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    let bytes = expr.as_bytes();
    for (idx, ch) in expr.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            '*' if depth == 0 => {
                // Ignore `**` power operator.
                let prev_star = idx > 0 && bytes[idx - 1] == b'*';
                let next_star = bytes.get(idx + 1) == Some(&b'*');
                if !prev_star && !next_star {
                    return Some((expr[..idx].trim(), expr[idx + 1..].trim()));
                }
            }
            _ => {}
        }
    }
    None
}

fn eval_simple_comprehension_len(inner: &str, constants: &HashMap<String, usize>) -> Option<usize> {
    let for_pos = find_top_level_keyword(inner, "for")?;
    let after_for = &inner[for_pos + 3..];
    let in_pos = find_top_level_keyword(after_for, "in")?;
    let iterable_tail = after_for[in_pos + 2..].trim();
    // Bail out on filtered (`if`) or nested (`for`) comprehensions so we don't misestimate.
    if find_top_level_keyword(iterable_tail, "for").is_some()
        || find_top_level_keyword(iterable_tail, "if").is_some()
    {
        return None;
    }
    eval_py_argvalues_len(iterable_tail, constants)
}

fn find_top_level_keyword(input: &str, kw: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    let bytes = input.as_bytes();
    let kw_bytes = kw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = input[i..].chars().next()?;
        let char_len = ch.len_utf8();
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            i += char_len;
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ if depth == 0 && bytes[i..].starts_with(kw_bytes) => {
                let prev_ok =
                    i == 0 || !input[..i].chars().next_back().is_some_and(is_py_ident_char);
                let end = i + kw_bytes.len();
                let next_ok = end == bytes.len()
                    || !input[end..].chars().next().is_some_and(is_py_ident_char);
                if prev_ok && next_ok {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += char_len;
    }
    None
}

fn strip_py_line_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escape = false;
    for (idx, ch) in line.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn paren_bracket_delta(s: &str) -> isize {
    let mut delta = 0isize;
    let mut quote: Option<char> = None;
    let mut escape = false;
    for ch in s.chars() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => delta += 1,
            ')' | ']' | '}' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn parse_parametrize_call_cardinality(call_str: &str, constants: &HashMap<String, usize>) -> usize {
    let Some(open) = call_str.find('(') else {
        return 4;
    };
    let Some(close) = call_str.rfind(')') else {
        return 4;
    };
    if close <= open {
        return 4;
    }
    let args = split_top_level_args(&call_str[open + 1..close]);
    let mut positional_idx = 0usize;
    let mut argvalues_expr: Option<&str> = None;
    for arg in &args {
        if let Some((k, v)) = arg.split_once('=') {
            let key = k.trim();
            if key == "argvalues" {
                argvalues_expr = Some(v.trim());
                break;
            }
            if key == "argnames" || key == "ids" || key == "indirect" || key == "scope" {
                continue;
            }
        }
        if positional_idx == 1 {
            argvalues_expr = Some(arg.trim());
            break;
        }
        positional_idx += 1;
    }
    argvalues_expr
        .and_then(|e| eval_py_argvalues_len(e, constants))
        .unwrap_or(4)
        .max(1)
}

fn estimate_test_count(content: &str, python_functions: &[String]) -> usize {
    // Fast path for non-parametrized files (avoids scanning expressions on large repos).
    if !content.contains("parametrize") {
        let mut defs = 0usize;
        for line in content.lines() {
            let trimmed = line.trim_start();
            if extract_def_name(trimmed)
                .is_some_and(|n| matches_pytest_name_pattern(n, python_functions, "test_"))
            {
                defs += 1;
            }
        }
        return defs.max(1);
    }

    let lines: Vec<&str> = content.lines().collect();
    let mut constants: HashMap<String, usize> = HashMap::new();
    let mut total_tests = 0usize;
    let mut pending_param_mult = 1usize;
    let mut pending_indent: Option<usize> = None;
    let mut class_stack: Vec<(usize, usize)> = Vec::new();

    let mut i = 0usize;
    while i < lines.len() {
        let raw_line = lines[i];
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        let indent = raw_line.len() - trimmed.len();
        let code = strip_py_line_comment(trimmed).trim();

        while class_stack
            .last()
            .is_some_and(|&(cls_indent, _)| indent <= cls_indent)
        {
            class_stack.pop();
        }

        // Capture simple module-level constant sequences (e.g. `CASES = list(range(128))`).
        if indent == 0
            && !code.starts_with('@')
            && !code.starts_with("def ")
            && !code.starts_with("async def ")
            && !code.starts_with("class ")
            && let Some((lhs, rhs)) = code.split_once('=')
            && !rhs.starts_with('=')
        {
            let name = lhs.split(':').next().unwrap_or(lhs).trim();
            if !name.is_empty() && name.chars().all(is_py_ident_char) {
                let mut expr = rhs.trim().to_owned();
                let mut depth = paren_bracket_delta(&expr);
                let mut j = i;
                while depth > 0 && j + 1 < lines.len() && j - i < 256 {
                    j += 1;
                    let next_code = strip_py_line_comment(lines[j]).trim();
                    expr.push(' ');
                    expr.push_str(next_code);
                    depth += paren_bracket_delta(next_code);
                }
                if let Some(len) = eval_py_argvalues_len(&expr, &constants) {
                    constants.insert(name.to_owned(), len);
                }
                i = j + 1;
                pending_param_mult = 1;
                pending_indent = None;
                continue;
            }
        }

        if code.starts_with('@') {
            if pending_indent.is_some_and(|pi| pi != indent) {
                pending_param_mult = 1;
            }
            pending_indent = Some(indent);
            if code.contains("parametrize") {
                let mut call = code.to_owned();
                let mut depth = paren_bracket_delta(&call);
                let mut j = i;
                while depth > 0 && j + 1 < lines.len() && j - i < 256 {
                    j += 1;
                    let next_code = strip_py_line_comment(lines[j]).trim();
                    call.push(' ');
                    call.push_str(next_code);
                    depth += paren_bracket_delta(next_code);
                }
                let card = parse_parametrize_call_cardinality(&call, &constants);
                pending_param_mult = pending_param_mult
                    .saturating_mul(card)
                    .min(MAX_STACKED_PARAMETRIZE_CASES);
                i = j + 1;
                continue;
            }
            i += 1;
            continue;
        }

        if code.starts_with("class ") {
            let cls_mult = if pending_indent == Some(indent) {
                pending_param_mult
            } else {
                1
            };
            class_stack.push((indent, cls_mult));
            pending_param_mult = 1;
            pending_indent = None;
            i += 1;
            continue;
        }

        if extract_def_name(code)
            .is_some_and(|n| matches_pytest_name_pattern(n, python_functions, "test_"))
        {
            let fn_mult = if pending_indent == Some(indent) {
                pending_param_mult
            } else {
                1
            };
            let enclosing_mult = class_stack.iter().fold(1usize, |acc, &(_, m)| {
                acc.saturating_mul(m).min(MAX_STACKED_PARAMETRIZE_CASES)
            });
            let cases = fn_mult
                .saturating_mul(enclosing_mult)
                .min(MAX_STACKED_PARAMETRIZE_CASES);
            total_tests = total_tests.saturating_add(cases);
            pending_param_mult = 1;
            pending_indent = None;
            i += 1;
            continue;
        }

        pending_param_mult = 1;
        pending_indent = None;
        i += 1;
    }

    total_tests.max(1)
}

/// Fast O(1) check for whether a repository appears to use Django and therefore benefits from
/// computing a Django migrations hash and installing the worker SQLite template hook.
#[must_use]
pub fn project_needs_django_sqlite_template(
    project_root: &Path,
    env_map: Option<&BTreeMap<String, String>>,
) -> bool {
    let has_env_dsm = match env_map {
        Some(m) => crate::env_fp::env_get(m, "DJANGO_SETTINGS_MODULE")
            .is_some_and(|v| !v.trim().is_empty()),
        None => std::env::var("DJANGO_SETTINGS_MODULE").is_ok_and(|v| !v.trim().is_empty()),
    };
    if has_env_dsm || project_root.join("manage.py").is_file() {
        return true;
    }
    for cfg_name in [
        "pytest.ini",
        ".pytest.ini",
        "pytest.toml",
        ".pytest.toml",
        "pyproject.toml",
        "tox.ini",
        "setup.cfg",
        "pyrn.toml",
        ".pyrn.toml",
        "conftest.py",
        "tests/conftest.py",
    ] {
        let p = project_root.join(cfg_name);
        if let Ok(text) = fs::read_to_string(&p) {
            let lower = text.to_ascii_lowercase();
            if lower.contains("django_settings_module")
                || lower.contains("pytest-django")
                || lower.contains("pytest_django")
                || (cfg_name.ends_with(".py") && lower.contains("django.setup"))
            {
                return true;
            }
        }
    }
    false
}

fn is_sqlite_template_relevant_rel(rel: &str) -> bool {
    if rel.ends_with(".pyc")
        || rel.ends_with(".pyo")
        || rel.starts_with("__pycache__/")
        || rel.contains("/__pycache__/")
    {
        return false;
    }
    let in_migrations_dir = rel.starts_with("migrations/") || rel.contains("/migrations/");
    if in_migrations_dir {
        return true;
    }
    let in_fixtures_dir = rel.starts_with("fixtures/") || rel.contains("/fixtures/");
    if in_fixtures_dir
        && (rel.ends_with(".json")
            || rel.ends_with(".yaml")
            || rel.ends_with(".yml")
            || rel.ends_with(".xml")
            || rel.ends_with(".sql"))
    {
        return true;
    }
    let in_models_dir = rel.starts_with("models/") || rel.contains("/models/");
    if in_models_dir && rel.ends_with(".py") {
        return true;
    }
    if rel == "models.py"
        || rel.ends_with("/models.py")
        || rel == "apps.py"
        || rel.ends_with("/apps.py")
    {
        return true;
    }
    let in_settings_dir = rel.starts_with("settings/") || rel.contains("/settings/");
    if in_settings_dir || rel.ends_with("settings.py") {
        return true;
    }
    rel.ends_with("conftest.py")
        || rel.ends_with("pyproject.toml")
        || matches!(
            rel,
            "pytest.ini"
                | ".pytest.ini"
                | "pytest.toml"
                | ".pytest.toml"
                | "tox.ini"
                | "setup.cfg"
                | "pyrn.toml"
                | ".pyrn.toml"
        )
        || rel.ends_with("/pytest.toml")
        || rel.ends_with("/.pytest.toml")
        || rel.ends_with("/pyrn.toml")
        || rel.ends_with(".pyrn.toml")
}

/// Compute deterministic BLAKE3 fingerprint of Django migrations, models, settings, and conftest
/// to safely key both `:memory:` and file-backed SQLite template snapshots.
#[must_use]
pub fn compute_migrations_hash(project_root: &Path, python_exe: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pyrn.sqlite-template.v3\0");
    hasher.update(python_exe.as_bytes());
    hasher.update(b"\0");

    let mut files = Vec::new();
    for entry in WalkDir::new(project_root)
        .into_iter()
        .filter_entry(|e| !should_skip_walk_dir(project_root, e))
        .flatten()
    {
        let is_file = entry.file_type().is_file()
            || (entry.file_type().is_symlink()
                && fs::metadata(entry.path()).is_ok_and(|m| m.is_file()));
        if !is_file {
            continue;
        }
        let path = entry.path();
        let rel = to_rel_posix(project_root, path);
        if is_sqlite_template_relevant_rel(&rel) {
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

/// Snapshot across source, config, non-Python data assets, and test `.py` files to detect edits
/// and deletions for warm daemon module invalidation vs full worker recycle.
#[derive(Clone, Debug, Default)]
pub struct RepoFingerprint {
    /// Content-hashed core epoch covering non-test `.py` files, `conftest.py`, configs, and repo
    /// data assets. Any change forces warm worker pool recycle.
    pub core_epoch: String,
    /// Per-test-file `(mtime_ns, size, content_blake3)` map for incremental module invalidation.
    pub test_files: BTreeMap<String, FileContentSig>,
}

#[cfg(unix)]
const FINGERPRINT_RACY_WINDOW_NS: u128 = 2_500_000_000;
const FINGERPRINT_MAX_ASSET_HASH_BYTES: u64 = 16 * 1024 * 1024;
#[cfg(unix)]
const MAX_STAT_HASH_CACHE_ENTRIES: usize = 65_536;

/// Stat-cached content digests are only sound when the OS exposes an unforgeable
/// modification-sensitive stat identifier (`ctime_ns` + `(dev, ino)` on Unix). On Windows,
/// `std::fs::Metadata` only exposes `mtime`, which `set_modified` / archive restores can pin to
/// an old timestamp across a same-size overwrite, so Windows uses parallel BLAKE3 content hashing.
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
struct StatHashEntry {
    size: u64,
    mtime_ns: u128,
    dev: u64,
    ino: u64,
    ctime_ns: i128,
    content_hash: [u8; 32],
    was_racy: bool,
}

#[cfg(unix)]
fn repo_stat_hash_cache() -> &'static RwLock<HashMap<PathBuf, StatHashEntry>> {
    static CACHE: OnceLock<RwLock<HashMap<PathBuf, StatHashEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn is_fingerprint_ignored_artifact(rel: &str, file_name: &str) -> bool {
    if file_name == ".DS_Store"
        || file_name == "Thumbs.db"
        || file_name == ".coverage"
        || file_name.starts_with(".coverage.")
    {
        return true;
    }
    if rel.ends_with(".pyc")
        || rel.ends_with(".pyo")
        || rel.ends_with(".sqlite3-wal")
        || rel.ends_with(".sqlite3-shm")
        || rel.ends_with(".sqlite3-journal")
    {
        return true;
    }
    false
}

const FINGERPRINT_STREAM_CHUNK_BYTES: usize = 64 * 1024;

fn hash_file_for_fingerprint(path: &Path, size: u64) -> Option<[u8; 32]> {
    if size > FINGERPRINT_MAX_ASSET_HASH_BYTES {
        use std::io::Read;
        let mut file = fs::File::open(path).ok()?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; FINGERPRINT_STREAM_CHUNK_BYTES];
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        return Some(*hasher.finalize().as_bytes());
    }
    let bytes = fs::read(path).ok()?;
    Some(*blake3::hash(&bytes).as_bytes())
}

fn extract_cov_report_output_path(spec: &str) -> Option<PathBuf> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return None;
    }
    let (head, tail) = match trimmed.split_once(':') {
        Some((k, rest)) => (k.trim().to_ascii_lowercase(), Some(rest.trim())),
        None => (trimmed.to_ascii_lowercase(), None),
    };
    match head.as_str() {
        "xml" => Some(PathBuf::from(
            tail.filter(|s| !s.is_empty()).unwrap_or("coverage.xml"),
        )),
        "json" => Some(PathBuf::from(
            tail.filter(|s| !s.is_empty()).unwrap_or("coverage.json"),
        )),
        "html" => Some(PathBuf::from(
            tail.filter(|s| !s.is_empty()).unwrap_or("htmlcov"),
        )),
        "lcov" => Some(PathBuf::from(
            tail.filter(|s| !s.is_empty()).unwrap_or("coverage.lcov"),
        )),
        _ => None,
    }
}

fn push_unique_report_path(out: &mut Vec<PathBuf>, p: PathBuf) {
    if !p.as_os_str().is_empty() && !out.contains(&p) {
        out.push(p);
    }
}

fn collect_report_outputs_from_tokens(tokens: &[String], out: &mut Vec<PathBuf>) {
    let mut i = 0usize;
    let mut saw_json_report_flag = false;
    let mut saw_json_report_file = false;
    while i < tokens.len() {
        let tok = tokens[i].trim();
        if tok == "--" {
            break;
        }
        if tok == "--json-report" {
            saw_json_report_flag = true;
            i += 1;
            continue;
        }
        if let Some(val) = tok
            .strip_prefix("--junitxml=")
            .or_else(|| tok.strip_prefix("--junit-xml="))
            .or_else(|| tok.strip_prefix("--log-file="))
            .or_else(|| tok.strip_prefix("--report-log="))
            .or_else(|| tok.strip_prefix("--result-log="))
            .or_else(|| tok.strip_prefix("--resultlog="))
            .or_else(|| tok.strip_prefix("--html="))
            .or_else(|| tok.strip_prefix("--alluredir="))
        {
            let clean = val.trim();
            if !clean.is_empty() {
                push_unique_report_path(out, PathBuf::from(clean));
            }
            i += 1;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--json-report-file=") {
            saw_json_report_file = true;
            let clean = val.trim();
            if !clean.is_empty() && !clean.eq_ignore_ascii_case("none") {
                push_unique_report_path(out, PathBuf::from(clean));
            }
            i += 1;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--cov-report=") {
            if let Some(p) = extract_cov_report_output_path(val) {
                push_unique_report_path(out, p);
            }
            i += 1;
            continue;
        }
        if matches!(
            tok,
            "--junitxml"
                | "--junit-xml"
                | "--log-file"
                | "--report-log"
                | "--result-log"
                | "--resultlog"
                | "--html"
                | "--alluredir"
        ) && let Some(next) = tokens.get(i + 1)
        {
            let clean = next.trim();
            if !clean.is_empty() {
                push_unique_report_path(out, PathBuf::from(clean));
            }
            i += 2;
            continue;
        }
        if tok == "--json-report-file"
            && let Some(next) = tokens.get(i + 1)
        {
            saw_json_report_file = true;
            let clean = next.trim();
            if !clean.is_empty() && !clean.eq_ignore_ascii_case("none") {
                push_unique_report_path(out, PathBuf::from(clean));
            }
            i += 2;
            continue;
        }
        if tok == "--cov-report"
            && let Some(next) = tokens.get(i + 1)
        {
            if let Some(p) = extract_cov_report_output_path(next) {
                push_unique_report_path(out, p);
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    if saw_json_report_flag && !saw_json_report_file {
        push_unique_report_path(out, PathBuf::from(".report.json"));
    }
}

/// Collect explicitly configured report/coverage/log output paths from CLI/caller options,
/// `--cov-report` specs, pytest config options (`log_file`, `cache_dir`, `addopts`, honoring `-c`
/// and `-o`), `PYTEST_ADDOPTS`, passthrough `extra_pytest_args`, and `COVERAGE_FILE`.
#[must_use]
pub fn collect_configured_report_output_paths(
    project_root: &Path,
    base: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_addopts: Option<&str>,
    explicit_report_outputs: &[PathBuf],
    cov_report_specs: &[String],
) -> Vec<PathBuf> {
    let env_cov_file = std::env::var("COVERAGE_FILE").ok();
    collect_configured_report_output_paths_with_env(
        project_root,
        base,
        config_file,
        extra_pytest_args,
        env_addopts,
        env_cov_file.as_deref(),
        explicit_report_outputs,
        cov_report_specs,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_configured_report_output_paths_with_env(
    project_root: &Path,
    base: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_addopts: Option<&str>,
    env_coverage_file: Option<&str>,
    explicit_report_outputs: &[PathBuf],
    cov_report_specs: &[String],
) -> Vec<PathBuf> {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let eff = resolve_effective_discovery_config_with_env(
        &root_canon,
        project_root,
        base,
        &DiscoveryOptions {
            config_file,
            extra_pytest_args,
            doctest_modules: false,
        },
        EffectiveDiscoveryEnv {
            addopts: env_addopts,
            plugins: None,
            pythonpath: None,
        },
        false,
    );
    let mut out = eff.configured_report_outputs;
    if let Some(cov_file) = env_coverage_file.and_then(parse_optional_config_output_path) {
        push_unique_report_path(&mut out, cov_file);
    }
    for path in explicit_report_outputs {
        push_unique_report_path(&mut out, path.clone());
    }
    for spec in cov_report_specs {
        if let Some(p) = extract_cov_report_output_path(spec) {
            push_unique_report_path(&mut out, p);
        }
    }
    out
}

fn lexically_normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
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

fn strip_repo_root_posix(root_canon: &Path, candidate: &Path) -> Option<String> {
    if let Ok(rel) = candidate.strip_prefix(root_canon) {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let clean = rel_str.trim_start_matches("./").trim_end_matches('/');
        return (!clean.is_empty()).then(|| clean.to_owned());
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
            let tail = cand_str[root_str.len() + 1..].trim_end_matches('/');
            if !tail.is_empty() {
                return Some(tail.to_owned());
            }
        }
    }
    None
}

fn resolve_via_existing_ancestor(path: &Path) -> PathBuf {
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path;
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    let mut base = if cur.exists() {
        clean_canonical_path(fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf()))
    } else {
        clean_canonical_path(cur.to_path_buf())
    };
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    lexically_normalize_path(&base)
}

fn normalize_excluded_repo_rel_paths(
    root_canon: &Path,
    excluded_outputs: &[PathBuf],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_key = |rel: String| {
        if rel.is_empty() || rel == "." {
            return;
        }
        #[cfg(windows)]
        let key = rel.to_ascii_lowercase();
        #[cfg(not(windows))]
        let key = rel;
        if !out.contains(&key) {
            out.push(key);
        }
    };
    for raw in excluded_outputs {
        if raw.as_os_str().is_empty() {
            continue;
        }
        let joined = if raw.is_absolute() {
            clean_canonical_path(raw.to_path_buf())
        } else {
            root_canon.join(raw)
        };
        let lexical = lexically_normalize_path(&joined);
        if let Some(rel) = strip_repo_root_posix(root_canon, &lexical) {
            push_key(rel);
        }
        let via_ancestor = resolve_via_existing_ancestor(&lexical);
        if let Some(rel) = strip_repo_root_posix(root_canon, &via_ancestor) {
            push_key(rel);
        }
    }
    out
}

fn is_excluded_report_output(rel: &str, excluded_rels: &[String]) -> bool {
    if excluded_rels.is_empty() {
        return false;
    }
    let trimmed = rel.trim_start_matches("./").trim_end_matches('/');
    #[cfg(windows)]
    let candidate = trimmed.to_ascii_lowercase();
    #[cfg(not(windows))]
    let candidate = trimmed;
    excluded_rels.iter().any(|ex| {
        candidate == ex.as_str()
            || (candidate.len() > ex.len()
                && candidate.starts_with(ex.as_str())
                && candidate.as_bytes()[ex.len()] == b'/')
    })
}

/// Scan the repository with sound stat-cached BLAKE3 content verification (catches equal-
/// `(mtime_ns, size)` edits within the racy window, follows symlinks without cycles, covers
/// non-Python repo data assets and arbitrary directory depths, and respects
/// `PyrnConfig.python_files` globs like `test_*.py` and `*_test.py`).
#[must_use]
pub fn scan_repo_fingerprint(project_root: &Path, config: &PyrnConfig) -> RepoFingerprint {
    scan_repo_fingerprint_excluding(project_root, config, &[])
}

/// Like [`scan_repo_fingerprint`], excluding explicitly configured in-repo report/coverage output
/// files or directories so repeated daemon runs writing configured outputs do not change
/// `core_epoch` or trigger warm worker pool recycling.
#[must_use]
pub fn scan_repo_fingerprint_excluding(
    project_root: &Path,
    config: &PyrnConfig,
    excluded_outputs: &[PathBuf],
) -> RepoFingerprint {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let excluded_rels = normalize_excluded_repo_rel_paths(&root_canon, excluded_outputs);
    #[cfg(unix)]
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());

    struct DiscoveredEntry {
        rel: String,
        abs: PathBuf,
        is_test_case_file: bool,
        #[cfg(unix)]
        is_symlink: bool,
        size: u64,
        mtime_ns: u128,
        #[cfg(unix)]
        dev: u64,
        #[cfg(unix)]
        ino: u64,
        #[cfg(unix)]
        ctime_ns: i128,
    }

    let mut entries: Vec<DiscoveredEntry> = Vec::new();
    let mut seen_rels: HashSet<String> = HashSet::new();
    let mut visited_canon_dirs: HashSet<PathBuf> = HashSet::new();
    visited_canon_dirs.insert(root_canon.clone());

    let mut dir_queue: Vec<(PathBuf, String)> = vec![(root_canon.clone(), String::new())];
    while let Some((walk_root, rel_prefix)) = dir_queue.pop() {
        for entry in WalkDir::new(&walk_root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if !e.file_type().is_dir() {
                    return true;
                }
                let name = e.file_name().to_str().unwrap_or("");
                let depth_from_root = if rel_prefix.is_empty() {
                    e.depth()
                } else {
                    e.depth() + 1
                };
                if pyrn_core::tree::should_skip_repo_dir(e.path(), name, depth_from_root) {
                    return false;
                }
                if !excluded_rels.is_empty() {
                    let dir_rel = if rel_prefix.is_empty() {
                        to_rel_posix(&root_canon, e.path())
                    } else {
                        let sub = to_rel_posix(&walk_root, e.path());
                        if sub.is_empty() {
                            rel_prefix.clone()
                        } else {
                            format!("{rel_prefix}/{sub}")
                        }
                    };
                    if !dir_rel.is_empty() && is_excluded_report_output(&dir_rel, &excluded_rels) {
                        return false;
                    }
                }
                true
            })
            .flatten()
        {
            if entry.depth() == 0 {
                continue;
            }
            let path = entry.path();
            let ftype = entry.file_type();
            let is_symlink = ftype.is_symlink();

            let rel = if rel_prefix.is_empty() {
                to_rel_posix(&root_canon, path)
            } else {
                let sub = to_rel_posix(&walk_root, path);
                if sub.is_empty() {
                    rel_prefix.clone()
                } else {
                    format!("{rel_prefix}/{sub}")
                }
            };
            if rel.is_empty() || is_excluded_report_output(&rel, &excluded_rels) {
                continue;
            }

            if is_symlink {
                let Ok(meta) = fs::metadata(path) else {
                    continue;
                };
                if meta.is_dir() {
                    let name = entry.file_name().to_str().unwrap_or("");
                    if pyrn_core::tree::should_skip_repo_dir(path, name, entry.depth()) {
                        continue;
                    }
                    let target_canon = clean_canonical_path(
                        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()),
                    );
                    if visited_canon_dirs.insert(target_canon) {
                        dir_queue.push((path.to_path_buf(), rel));
                    }
                    continue;
                }
                if !meta.is_file() {
                    continue;
                }
                let file_name = entry.file_name().to_str().unwrap_or("");
                if is_fingerprint_ignored_artifact(&rel, file_name) {
                    continue;
                }
                if !seen_rels.insert(rel.clone()) {
                    continue;
                }
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                let size = meta.len();
                let is_py = rel.ends_with(".py");
                let is_conftest = rel == "conftest.py" || rel.ends_with("/conftest.py");
                let is_test_case_file = is_py && !is_conftest && config.matches_test_filename(&rel);
                #[cfg(unix)]
                let (dev, ino, ctime_ns) = {
                    use std::os::unix::fs::MetadataExt;
                    (
                        meta.dev(),
                        meta.ino(),
                        i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
                    )
                };
                entries.push(DiscoveredEntry {
                    rel,
                    abs: path.to_path_buf(),
                    is_test_case_file,
                    #[cfg(unix)]
                    is_symlink: true,
                    size,
                    mtime_ns,
                    #[cfg(unix)]
                    dev,
                    #[cfg(unix)]
                    ino,
                    #[cfg(unix)]
                    ctime_ns,
                });
                continue;
            }

            if !ftype.is_file() {
                continue;
            }
            let file_name = entry.file_name().to_str().unwrap_or("");
            if is_fingerprint_ignored_artifact(&rel, file_name) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !seen_rels.insert(rel.clone()) {
                continue;
            }
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            let size = meta.len();
            let is_py = rel.ends_with(".py");
            let is_conftest = rel == "conftest.py" || rel.ends_with("/conftest.py");
            let is_test_case_file = is_py && !is_conftest && config.matches_test_filename(&rel);
            #[cfg(unix)]
            let (dev, ino, ctime_ns) = {
                use std::os::unix::fs::MetadataExt;
                (
                    meta.dev(),
                    meta.ino(),
                    i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
                )
            };
            entries.push(DiscoveredEntry {
                rel,
                abs: path.to_path_buf(),
                is_test_case_file,
                #[cfg(unix)]
                is_symlink: false,
                size,
                mtime_ns,
                #[cfg(unix)]
                dev,
                #[cfg(unix)]
                ino,
                #[cfg(unix)]
                ctime_ns,
            });
        }
    }

    let mut resolved_hashes: Vec<Option<[u8; 32]>> = vec![None; entries.len()];
    let mut miss_indices: Vec<(usize, bool)> = Vec::new();

    #[cfg(unix)]
    {
        let cache_guard = repo_stat_hash_cache().read().ok();
        for (idx, ent) in entries.iter().enumerate() {
            let is_racy = ent.mtime_ns == 0
                || now_ns <= ent.mtime_ns
                || now_ns.saturating_sub(ent.mtime_ns) < FINGERPRINT_RACY_WINDOW_NS;
            let cached_hit = if !ent.is_symlink && !is_racy {
                cache_guard
                    .as_ref()
                    .and_then(|g| g.get(&ent.abs))
                    .and_then(|c| {
                        let stat_ok = !c.was_racy
                            && c.size == ent.size
                            && c.mtime_ns == ent.mtime_ns
                            && c.dev == ent.dev
                            && c.ino == ent.ino
                            && c.ctime_ns == ent.ctime_ns;
                        stat_ok.then_some(c.content_hash)
                    })
            } else {
                None
            };
            if let Some(digest) = cached_hit {
                resolved_hashes[idx] = Some(digest);
            } else {
                miss_indices.push((idx, is_racy));
            }
        }
    }

    #[cfg(not(unix))]
    {
        miss_indices.extend((0..entries.len()).map(|idx| (idx, false)));
    }

    if !miss_indices.is_empty() {
        let computed: Vec<(usize, bool, Option<[u8; 32]>)> = if miss_indices.len() >= 32 {
            let threads = std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(4)
                .min(8);
            let chunk_size = miss_indices.len().div_ceil(threads);
            let entries_ref = &entries;
            std::thread::scope(|s| {
                let mut handles = Vec::new();
                for chunk in miss_indices.chunks(chunk_size) {
                    handles.push(s.spawn(move || {
                        chunk
                            .iter()
                            .map(|&(idx, is_racy)| {
                                let ent = &entries_ref[idx];
                                (idx, is_racy, hash_file_for_fingerprint(&ent.abs, ent.size))
                            })
                            .collect::<Vec<_>>()
                    }));
                }
                let mut all = Vec::with_capacity(miss_indices.len());
                for h in handles {
                    if let Ok(part) = h.join() {
                        all.extend(part);
                    }
                }
                all
            })
        } else {
            miss_indices
                .iter()
                .map(|&(idx, is_racy)| {
                    let ent = &entries[idx];
                    (idx, is_racy, hash_file_for_fingerprint(&ent.abs, ent.size))
                })
                .collect()
        };

        #[cfg(unix)]
        if let Ok(mut cache_w) = repo_stat_hash_cache().write() {
            if cache_w.len() + computed.len() > MAX_STAT_HASH_CACHE_ENTRIES {
                cache_w.clear();
            }
            for (idx, is_racy, maybe_hash) in computed {
                if let Some(digest) = maybe_hash {
                    resolved_hashes[idx] = Some(digest);
                    let ent = &entries[idx];
                    if !ent.is_symlink {
                        cache_w.insert(
                            ent.abs.clone(),
                            StatHashEntry {
                                size: ent.size,
                                mtime_ns: ent.mtime_ns,
                                dev: ent.dev,
                                ino: ent.ino,
                                ctime_ns: ent.ctime_ns,
                                content_hash: digest,
                                was_racy: is_racy,
                            },
                        );
                    }
                }
            }
        } else {
            for (idx, _, maybe_hash) in computed {
                resolved_hashes[idx] = maybe_hash;
            }
        }

        #[cfg(not(unix))]
        for (idx, _, maybe_hash) in computed {
            resolved_hashes[idx] = maybe_hash;
        }
    }

    let mut core_entries: Vec<(String, [u8; 32])> = Vec::new();
    let mut test_files = BTreeMap::new();
    for (ent, maybe_hash) in entries.into_iter().zip(resolved_hashes) {
        let Some(content_hash) = maybe_hash else {
            continue;
        };
        if ent.is_test_case_file {
            test_files.insert(
                ent.rel,
                FileContentSig {
                    mtime_ns: ent.mtime_ns,
                    size: ent.size,
                    content_hash,
                },
            );
        } else {
            core_entries.push((ent.rel, content_hash));
        }
    }

    core_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = blake3::Hasher::new();
    h.update(b"pyrn.core-epoch.v3\0");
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

    #[test]
    fn effective_worker_pytest_args_forwards_full_pytest_addopts_and_strips_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("alt.ini"),
            "[pytest]\ntestpaths = alt_tests\nfilterwarnings = error\n",
        )
        .unwrap();
        fs::write(root.join("cli.ini"), "[pytest]\ntestpaths = cli_tests\n").unwrap();
        let base = PyrnConfig::load_from_dir(root);

        let env_raw = "-c alt.ini -m smoke -k fast -W error -o filterwarnings=error --strict-markers -n auto --maxschedchunk=2 --testrunuid=abc --cov=pkg --cov-report=term --doctest-modules";
        let forwarded = effective_worker_pytest_args_with_env(
            root,
            &base,
            None,
            &["--tb=short".to_owned()],
            Some(env_raw),
        );
        assert_eq!(
            forwarded,
            vec![
                "-c",
                "alt.ini",
                "-m",
                "smoke",
                "-k",
                "fast",
                "-W",
                "error",
                "-o",
                "filterwarnings=error",
                "--strict-markers",
                "--doctest-modules",
                "--tb=short",
            ]
        );

        // Explicit CLI `-c cli.ini` must strip `-c alt.ini` from `PYTEST_ADDOPTS` so CLI wins.
        let cli_cfg = root.join("cli.ini");
        let with_cli_c = effective_worker_pytest_args_with_env(
            root,
            &base,
            Some(&cli_cfg),
            &[],
            Some("-c alt.ini -W error"),
        );
        assert_eq!(with_cli_c, vec!["-W", "error"]);

        // Quoted empty arguments (`-k ""` / `-m ''`) must be preserved as empty tokens.
        assert_eq!(
            split_shell_tokens(r#"-k "" -m '' -v"#),
            vec!["-k", "", "-m", "", "-v"]
        );
        let empty_k =
            effective_worker_pytest_args_with_env(root, &base, None, &[], Some(r#"-k "" -m ''"#));
        assert_eq!(empty_k, vec!["-k", "", "-m", ""]);

        // Worker-owned `--basetemp`, disabled xdist/looponfail short & combined flags (`-f`,
        // `-vf`, `-d`, `-vn4`, `-vn 4`, `--no-loadscope-reorder`, `--px`, `--cov-precision`),
        // disabled `-p` plugins, and junit/cacheprovider flags must all be stripped while
        // preserving benign short flags (`-rfs`, `-kfoo`) and kept flag values (`-k -f`).
        let stripped = effective_worker_pytest_args_with_env(
            root,
            &base,
            None,
            &[],
            Some(
                "--basetemp=/tmp/shared --basetemp /tmp/shared2 -f --looponfail -d -vf -vn4 -vn 4 --no-loadscope-reorder --px id=1 --cov-precision=2 --cov-precision 3 -p xdist -pxdist.looponfail -vpxdist --junitxml=out.xml --lf --cache-clear -rfs -k foo",
            ),
        );
        assert_eq!(stripped, vec!["-v", "-v", "-v", "-v", "-rfs", "-k", "foo"]);

        // Values following kept value-taking flags (e.g. `-k -f`) and post-`--` args stay intact.
        let kept_val =
            effective_worker_pytest_args_with_env(root, &base, None, &[], Some("-f -k -f -- -f"));
        assert_eq!(kept_val, vec!["-k", "-f", "--", "-f"]);
    }

    #[test]
    fn pytest_plugins_env_populates_active_plugins_and_respects_no_plugin_blocks() {
        use crate::scheduler::{AffinityWorkQueue, TimingHistory};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("shared_plugin.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope='module', autouse=True)\n",
                "def _shared_mod_guard():\n",
                "    yield\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("benign_plugin.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture\n",
                "def benign_fx():\n",
                "    return 1\n",
            ),
        )
        .unwrap();
        let paramless_32: String = (0..32)
            .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
            .collect();
        fs::write(root.join("tests/test_paramless.py"), paramless_32).unwrap();

        let cfg = PyrnConfig::load_from_dir(root);

        // 1. In-repo autouse module plugin via `PYTEST_PLUGINS=shared_plugin` -> pinned (1 unit).
        let (f_shared, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                plugins: Some("shared_plugin"),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert_eq!(f_shared.len(), 1);
        assert!(f_shared[0].has_module_fixture);
        let (_q, u_shared, _) =
            AffinityWorkQueue::build(&f_shared, &TimingHistory::default(), 16, true, None, None);
        assert_eq!(u_shared, 1);

        // 2. Comma-separated `PYTEST_PLUGINS=benign_plugin, , shared_plugin ` -> pinned (1 unit).
        let (f_comma, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                plugins: Some("benign_plugin, , shared_plugin "),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert!(f_comma[0].has_module_fixture);

        // 3. Unresolvable external plugin `PYTEST_PLUGINS=external_opaque_plugin` -> fails closed (1 unit).
        let (f_ext, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                plugins: Some("external_opaque_plugin"),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert!(f_ext[0].has_module_fixture);
        let (_q, u_ext, _) =
            AffinityWorkQueue::build(&f_ext, &TimingHistory::default(), 16, true, None, None);
        assert_eq!(u_ext, 1);

        // 4. Benign function-scoped `PYTEST_PLUGINS=benign_plugin` -> stays cold-shardable (>= 4 units).
        let (f_benign, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                plugins: Some("benign_plugin"),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert!(!f_benign[0].has_module_fixture);
        let (_q, u_benign, _) =
            AffinityWorkQueue::build(&f_benign, &TimingHistory::default(), 16, true, None, None);
        assert!(
            u_benign >= 4,
            "benign PYTEST_PLUGINS must stay shardable, got {u_benign}"
        );

        // 5. Blocked via `-p no:shared_plugin` -> removes `shared_plugin` cleanly (>= 4 units).
        let (f_blocked, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions {
                extra_pytest_args: &["-p".to_owned(), "no:shared_plugin".to_owned()],
                ..DiscoveryOptions::default()
            },
            &DiscoveryEnv {
                plugins: Some("benign_plugin,shared_plugin"),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert!(!f_blocked[0].has_module_fixture);
        let (_q, u_blocked, _) =
            AffinityWorkQueue::build(&f_blocked, &TimingHistory::default(), 16, true, None, None);
        assert!(
            u_blocked >= 4,
            "blocked -p no:shared_plugin must stay shardable, got {u_blocked}"
        );
    }

    #[test]
    fn pytest11_autoload_entry_points_dist_egg_disable_block_benign_and_opaque() {
        use crate::scheduler::{AffinityWorkQueue, TimingHistory};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        let paramless_32: String = (0..32)
            .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
            .collect();
        fs::write(root.join("tests/test_paramless.py"), paramless_32).unwrap();
        let cfg = PyrnConfig::load_from_dir(root);

        // 1. Synthetic `*.dist-info/entry_points.txt` with `autouse=True, scope='module'` fixture.
        let site_stateful = tempfile::tempdir().unwrap();
        fs::create_dir_all(site_stateful.path().join("auto_guard-1.0.dist-info")).unwrap();
        fs::write(
            site_stateful
                .path()
                .join("auto_guard-1.0.dist-info/entry_points.txt"),
            "[pytest11]\nauto_guard = auto_guard_pkg.plugin:Plugin [test]\n",
        )
        .unwrap();
        fs::create_dir_all(site_stateful.path().join("auto_guard_pkg")).unwrap();
        fs::write(site_stateful.path().join("auto_guard_pkg/__init__.py"), "").unwrap();
        fs::write(
            site_stateful.path().join("auto_guard_pkg/plugin.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope='module', autouse=True)\n",
                "def _auto_ep_guard():\n",
                "    yield\n",
            ),
        )
        .unwrap();
        let pp_stateful = site_stateful.path().to_string_lossy().into_owned();

        // Autoload active -> pinned (1 unit).
        let (f_auto, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                pythonpath: Some(&pp_stateful),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert!(f_auto[0].has_module_fixture);
        let (_q, u_auto, _) =
            AffinityWorkQueue::build(&f_auto, &TimingHistory::default(), 16, true, None, None);
        assert_eq!(u_auto, 1);

        // `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` -> shardable (>= 4 units).
        let (f_no_auto, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                disable_plugin_autoload: true,
                pythonpath: Some(&pp_stateful),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert!(!f_no_auto[0].has_module_fixture);
        let (_q, u_no_auto, _) =
            AffinityWorkQueue::build(&f_no_auto, &TimingHistory::default(), 16, true, None, None);
        assert!(u_no_auto >= 4);

        // `-p no:auto_guard` -> shardable (>= 4 units).
        let (f_blocked, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions {
                extra_pytest_args: &["-p".to_owned(), "no:auto_guard".to_owned()],
                ..DiscoveryOptions::default()
            },
            &DiscoveryEnv {
                pythonpath: Some(&pp_stateful),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert!(!f_blocked[0].has_module_fixture);
        let (_q, u_blocked, _) =
            AffinityWorkQueue::build(&f_blocked, &TimingHistory::default(), 16, true, None, None);
        assert!(u_blocked >= 4);

        // 2. Benign function-scoped `[pytest11]` plugin -> stays shardable (>= 4 units).
        let site_benign = tempfile::tempdir().unwrap();
        fs::create_dir_all(site_benign.path().join("benign_ep-1.0.dist-info")).unwrap();
        fs::write(
            site_benign
                .path()
                .join("benign_ep-1.0.dist-info/entry_points.txt"),
            "[pytest11]\nbenign_ep = benign_ep_mod\n",
        )
        .unwrap();
        fs::write(
            site_benign.path().join("benign_ep_mod.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture\n",
                "def benign_ep_fx():\n",
                "    return 1\n",
            ),
        )
        .unwrap();
        let pp_benign = site_benign.path().to_string_lossy().into_owned();
        let (f_benign, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                pythonpath: Some(&pp_benign),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert!(!f_benign[0].has_module_fixture);
        let (_q, u_benign, _) =
            AffinityWorkQueue::build(&f_benign, &TimingHistory::default(), 16, true, None, None);
        assert!(u_benign >= 4);

        // 3. Unresolvable/opaque `[pytest11]` entry point in `.egg-info` -> fails closed (1 unit).
        let site_opaque = tempfile::tempdir().unwrap();
        fs::create_dir_all(site_opaque.path().join("opaque_ep.egg-info")).unwrap();
        fs::write(
            site_opaque
                .path()
                .join("opaque_ep.egg-info/entry_points.txt"),
            "[pytest11]\nopaque_ep = nonexistent_compiled_ext.hooks\n",
        )
        .unwrap();
        let pp_opaque = site_opaque.path().to_string_lossy().into_owned();
        let (f_opaque, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                pythonpath: Some(&pp_opaque),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert!(f_opaque[0].has_module_fixture);
        let (_q, u_opaque, _) =
            AffinityWorkQueue::build(&f_opaque, &TimingHistory::default(), 16, true, None, None);
        assert_eq!(u_opaque, 1);

        // 4. `.egg/EGG-INFO/entry_points.txt` also discovered cleanly.
        let site_egg = tempfile::tempdir().unwrap();
        fs::create_dir_all(site_egg.path().join("legacy_ep-1.0.egg/EGG-INFO")).unwrap();
        fs::write(
            site_egg
                .path()
                .join("legacy_ep-1.0.egg/EGG-INFO/entry_points.txt"),
            "[pytest11]\nlegacy_ep = missing_legacy_mod\n",
        )
        .unwrap();
        let pp_egg = site_egg.path().to_string_lossy().into_owned();
        let (f_egg, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                pythonpath: Some(&pp_egg),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert!(f_egg[0].has_module_fixture);
    }

    #[test]
    fn pr93_module_level_control_flow_blocks_and_type_checking_guard() {
        use crate::scheduler::{AffinityWorkQueue, TimingHistory};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cfg = PyrnConfig::default();

        let paramless_32: String = (0..32)
            .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
            .collect();

        // 1. `conftest.py` with `try: from ext_guard import guard`.
        fs::create_dir_all(root.join("cf_try")).unwrap();
        fs::write(
            root.join("cf_try/conftest.py"),
            "try:\n    from ext_guard_pkg import guard\nexcept ImportError:\n    pass\n",
        )
        .unwrap();
        fs::write(root.join("cf_try/test_a.py"), &paramless_32).unwrap();

        // 2. `conftest.py` with `if True: @pytest.fixture(scope="module", autouse=True)`.
        fs::create_dir_all(root.join("cf_if_fixture")).unwrap();
        fs::write(
            root.join("cf_if_fixture/conftest.py"),
            concat!(
                "import pytest\n\n",
                "if True:\n",
                "    @pytest.fixture(scope='module', autouse=True)\n",
                "    def _cond_guard():\n",
                "        yield\n",
            ),
        )
        .unwrap();
        fs::write(root.join("cf_if_fixture/test_a.py"), &paramless_32).unwrap();

        // 3. `conftest.py` with inline `if True: from ext_guard_pkg import guard`.
        fs::create_dir_all(root.join("cf_inline_if")).unwrap();
        fs::write(
            root.join("cf_inline_if/conftest.py"),
            "if True: from ext_guard_pkg import guard\n",
        )
        .unwrap();
        fs::write(root.join("cf_inline_if/test_a.py"), &paramless_32).unwrap();

        // 4. `conftest.py` with conditional `pytest_plugins` assignment and `.append(...)`.
        fs::create_dir_all(root.join("cf_if_plugins")).unwrap();
        fs::write(
            root.join("cf_if_plugins/conftest.py"),
            "if True:\n    pytest_plugins = ['ext_plugin_pkg']\n",
        )
        .unwrap();
        fs::write(root.join("cf_if_plugins/test_a.py"), &paramless_32).unwrap();

        fs::create_dir_all(root.join("cf_append_plugins")).unwrap();
        fs::write(
            root.join("cf_append_plugins/conftest.py"),
            "pytest_plugins = []\nif True:\n    pytest_plugins.append('ext_plugin_pkg')\n",
        )
        .unwrap();
        fs::write(root.join("cf_append_plugins/test_a.py"), &paramless_32).unwrap();

        // 5. Test file with `try: from ext_guard_pkg import guard`.
        fs::create_dir_all(root.join("file_try")).unwrap();
        fs::write(
            root.join("file_try/test_a.py"),
            format!(
                "try:\n    from ext_guard_pkg import guard\nexcept ImportError:\n    pass\n\n{paramless_32}"
            ),
        )
        .unwrap();

        // 6. Test file with `if True: setup_module = make_hook()`.
        fs::create_dir_all(root.join("file_if_hook")).unwrap();
        fs::write(
            root.join("file_if_hook/test_a.py"),
            format!("def _h(m): pass\nif True:\n    setup_module = _h\n\n{paramless_32}"),
        )
        .unwrap();

        // 7. Test file with `match`/`case` import at module scope.
        fs::create_dir_all(root.join("file_match")).unwrap();
        fs::write(
            root.join("file_match/test_a.py"),
            format!(
                "import sys\nmatch sys.platform:\n    case _:\n        from ext_guard_pkg import guard\n\n{paramless_32}"
            ),
        )
        .unwrap();

        // 8. Test file with `if TYPE_CHECKING:` followed by runtime `else:` import -> pinned.
        fs::create_dir_all(root.join("file_tc_else")).unwrap();
        fs::write(
            root.join("file_tc_else/test_a.py"),
            format!(
                "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from typing_only_pkg import Foo\nelse:\n    from ext_guard_pkg import guard\n\n{paramless_32}"
            ),
        )
        .unwrap();

        // 9. `conftest.py` + test file with `if TYPE_CHECKING:` only -> stays shardable!
        fs::create_dir_all(root.join("tc_only")).unwrap();
        fs::write(
            root.join("tc_only/conftest.py"),
            concat!(
                "from typing import TYPE_CHECKING\n",
                "import typing\n",
                "if TYPE_CHECKING:\n",
                "    from nonexistent_typing_pkg import SomeType\n",
                "if typing.TYPE_CHECKING: from nonexistent_typing_pkg import OtherType\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tc_only/test_a.py"),
            concat!(
                "from typing import TYPE_CHECKING\n",
                "if TYPE_CHECKING:\n",
                "    from nonexistent_typing_pkg import SomeType\n\n",
                "def _helper():\n",
                "    from lazy_non_fixture_pkg import helper_fn\n",
                "    return helper_fn\n\n",
            )
            .to_owned()
                + &paramless_32,
        )
        .unwrap();

        // 10. Test file with conditional base-class import `if True: from base_mod import StatefulBase`.
        fs::create_dir_all(root.join("cls_if_base")).unwrap();
        fs::write(
            root.join("cls_if_base/base_mod.py"),
            "class StatefulBase:\n    @classmethod\n    def setup_class(cls):\n        pass\n",
        )
        .unwrap();
        let mut cls_test = String::from(
            "if True:\n    from base_mod import StatefulBase\n\nclass TestChild(StatefulBase):\n",
        );
        for i in 0..32 {
            cls_test.push_str(&format!(
                "    def test_m_{i:02}(self):\n        assert {i} >= 0\n"
            ));
        }
        fs::write(root.join("cls_if_base/test_a.py"), cls_test).unwrap();

        for pinned_target in [
            "cf_try/test_a.py",
            "cf_if_fixture/test_a.py",
            "cf_inline_if/test_a.py",
            "cf_if_plugins/test_a.py",
            "cf_append_plugins/test_a.py",
            "file_try/test_a.py",
            "file_if_hook/test_a.py",
            "file_match/test_a.py",
            "file_tc_else/test_a.py",
        ] {
            let (files, _) = discover_test_files_with_options_and_env(
                root,
                &[pinned_target.to_owned()],
                None,
                &cfg,
                &DiscoveryOptions::default(),
                &DiscoveryEnv::default(),
            )
            .unwrap();
            assert_eq!(files.len(), 1, "{pinned_target}");
            assert!(
                files[0].has_module_fixture,
                "{pinned_target} must be pinned when module-level control-flow block binds fixture/plugin/hook"
            );
            let (_q, units, _) =
                AffinityWorkQueue::build(&files, &TimingHistory::default(), 16, true, None, None);
            assert_eq!(units, 1, "{pinned_target} must schedule 1 unsharded unit");
        }

        // `tc_only/test_a.py` must remain cold-shardable!
        let (f_tc, _) = discover_test_files_with_options_and_env(
            root,
            &["tc_only/test_a.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv::default(),
        )
        .unwrap();
        assert_eq!(f_tc.len(), 1);
        assert!(
            !f_tc[0].has_module_fixture,
            "TYPE_CHECKING-only and function-local imports must not pin sharding"
        );
        let (_q, u_tc, _) =
            AffinityWorkQueue::build(&f_tc, &TimingHistory::default(), 16, true, None, None);
        assert!(u_tc >= 4, "tc_only must shard (>= 4 units), got {u_tc}");

        // `cls_if_base/test_a.py` must detect StatefulBase imported inside `if True:`.
        let (f_cls, _) = discover_test_files_with_options_and_env(
            root,
            &["cls_if_base/test_a.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                pythonpath: Some(&root.join("cls_if_base").to_string_lossy()),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert_eq!(f_cls.len(), 1);
        assert!(
            has_stateful_class(&f_cls[0].abs_path),
            "class inheriting from base imported inside `if True:` must flag stateful class"
        );
        let (_q, u_cls, _) =
            AffinityWorkQueue::build(&f_cls, &TimingHistory::default(), 16, true, None, None);
        assert_eq!(u_cls, 1, "cls_if_base must schedule 1 unsharded unit");
    }

    #[test]
    fn pr93_env_map_path_resolves_venv_pytest11_plugins() {
        use crate::scheduler::{AffinityWorkQueue, TimingHistory};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cfg = PyrnConfig::default();

        // Build a synthetic venv NOT on parent PATH with a `[pytest11]` autouse module fixture.
        let venv = tempfile::tempdir().unwrap();
        let bin_dir = if cfg!(windows) {
            venv.path().join("Scripts")
        } else {
            venv.path().join("bin")
        };
        let site_dir = if cfg!(windows) {
            venv.path().join("Lib/site-packages")
        } else {
            venv.path().join("lib/python3.12/site-packages")
        };
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(site_dir.join("path_guard-0.1.0.dist-info")).unwrap();
        fs::write(
            venv.path().join("pyvenv.cfg"),
            "include-system-site-packages = false\nversion = 3.12.0\n",
        )
        .unwrap();
        let fake_py = if cfg!(windows) {
            bin_dir.join("pyrn_fake_venv_py.exe")
        } else {
            bin_dir.join("pyrn_fake_venv_py")
        };
        fs::write(&fake_py, b"stub").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&fake_py).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&fake_py, perms).unwrap();
        }
        fs::write(
            site_dir.join("path_guard-0.1.0.dist-info/entry_points.txt"),
            "[pytest11]\npath_guard = path_guard_mod\n",
        )
        .unwrap();
        fs::write(
            site_dir.join("path_guard_mod.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope='module', autouse=True)\n",
                "def _path_guard():\n",
                "    yield\n",
            ),
        )
        .unwrap();

        fs::create_dir_all(root.join("tests")).unwrap();
        let paramless_32: String = (0..32)
            .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
            .collect();
        fs::write(root.join("tests/test_paramless.py"), paramless_32).unwrap();

        // Without `env_map`, bare `pyrn_fake_venv_py` is not on parent PATH -> stays shardable.
        let (f_without, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                python_exe: Some("pyrn_fake_venv_py"),
                env_map: None,
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert!(!f_without[0].has_module_fixture);
        let (_q, u_without, _) =
            AffinityWorkQueue::build(&f_without, &TimingHistory::default(), 16, true, None, None);
        assert!(u_without >= 4);

        // With `env_map` carrying overridden `PATH` -> resolves synthetic venv and pins to 1 unit!
        let mut env_map = BTreeMap::new();
        env_map.insert("PATH".to_owned(), bin_dir.to_string_lossy().into_owned());
        let (f_with, _) = discover_test_files_with_options_and_env(
            root,
            &["tests/test_paramless.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                python_exe: Some("pyrn_fake_venv_py"),
                env_map: Some(&env_map),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();
        assert!(
            f_with[0].has_module_fixture,
            "env_map PATH must resolve venv site-packages [pytest11] autouse module fixture"
        );
        let (_q, u_with, _) =
            AffinityWorkQueue::build(&f_with, &TimingHistory::default(), 16, true, None, None);
        assert_eq!(u_with, 1);
    }

    #[test]
    fn pr94_module_attr_rebindings_dynamic_mutations_and_conftest_factories() {
        use crate::scheduler::{AffinityWorkQueue, TimingHistory};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cfg = PyrnConfig::default();

        // Shared in-repo helper modules on `pythonpath`.
        let helpers_dir = root.join("helpers_pkg");
        fs::create_dir_all(&helpers_dir).unwrap();
        fs::write(
            helpers_dir.join("fixture_helpers.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope='module', autouse=True)\n",
                "def guard():\n",
                "    yield\n",
            ),
        )
        .unwrap();
        fs::write(
            helpers_dir.join("named_helpers.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope='module')\n",
                "def mod_fx():\n",
                "    yield 1\n",
            ),
        )
        .unwrap();
        fs::write(
            helpers_dir.join("benign_helpers.py"),
            concat!(
                "from pathlib import Path\n\n",
                "CONST = 42\n",
                "ROOT = Path('.')\n\n",
                "def build_fixture():\n",
                "    return None\n",
            ),
        )
        .unwrap();
        let pp = helpers_dir.to_string_lossy().into_owned();

        let paramless_32: String = (0..32)
            .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
            .collect();

        // 1. `conftest.py` module-attribute rebinding `import fixture_helpers; guard = fixture_helpers.guard`.
        fs::create_dir_all(root.join("cf_mod_attr")).unwrap();
        fs::write(
            root.join("cf_mod_attr/conftest.py"),
            "import fixture_helpers\nguard = fixture_helpers.guard\n",
        )
        .unwrap();
        fs::write(root.join("cf_mod_attr/test_a.py"), &paramless_32).unwrap();

        // 2. Test file module-attribute rebinding (simple, tuple, chained, conditional getattr).
        fs::create_dir_all(root.join("file_mod_attr")).unwrap();
        fs::write(
            root.join("file_mod_attr/test_a.py"),
            format!("import fixture_helpers\nguard = fixture_helpers.guard\n\n{paramless_32}"),
        )
        .unwrap();
        fs::write(
            root.join("file_mod_attr/test_tuple.py"),
            format!("import fixture_helpers as fh\na, b = fh.guard, 1\n\n{paramless_32}"),
        )
        .unwrap();
        fs::write(
            root.join("file_mod_attr/test_chain.py"),
            format!("import fixture_helpers as fh\na = b = fh.guard\n\n{paramless_32}"),
        )
        .unwrap();
        fs::write(
            root.join("file_mod_attr/test_getattr.py"),
            format!(
                "import fixture_helpers as fh\nif True:\n    guard = getattr(fh, 'guard')\n\n{paramless_32}"
            ),
        )
        .unwrap();
        fs::write(
            root.join("file_mod_attr/test_unknown_attr.py"),
            format!(
                "import benign_helpers\nguard = benign_helpers.missing_dynamic_attr\n\n{paramless_32}"
            ),
        )
        .unwrap();

        // 3. External unresolved `import ext_guard; guard = ext_guard.guard` in conftest & test file.
        fs::create_dir_all(root.join("cf_ext_attr")).unwrap();
        fs::write(
            root.join("cf_ext_attr/conftest.py"),
            "import ext_guard\nguard = ext_guard.guard\n",
        )
        .unwrap();
        fs::write(root.join("cf_ext_attr/test_a.py"), &paramless_32).unwrap();

        fs::create_dir_all(root.join("file_ext_attr")).unwrap();
        fs::write(
            root.join("file_ext_attr/test_a.py"),
            format!("import ext_guard\nguard = ext_guard.guard\n\n{paramless_32}"),
        )
        .unwrap();

        // 4. `conftest.py` local/helper factory calls, globals/setattr/importlib/pluginmanager hooks.
        for (subdir, conftest_src) in [
            (
                "cf_local_factory",
                "def make_fixture():\n    return None\nguard = make_fixture()\n",
            ),
            (
                "cf_helper_factory",
                "import benign_helpers\nguard = benign_helpers.build_fixture()\n",
            ),
            ("cf_globals", "globals()['guard'] = object()\n"),
            (
                "cf_importlib",
                "import importlib\nmod = importlib.import_module('ext_guard')\n",
            ),
            (
                "cf_pluginmanager",
                "def pytest_configure(config):\n    config.pluginmanager.register(object())\n",
            ),
            (
                "cf_setattr",
                "import sys\nsetattr(sys.modules[__name__], 'guard', object())\n",
            ),
        ] {
            fs::create_dir_all(root.join(subdir)).unwrap();
            fs::write(root.join(subdir).join("conftest.py"), conftest_src).unwrap();
            fs::write(root.join(subdir).join("test_a.py"), &paramless_32).unwrap();
        }

        // 5. Test-file dynamic global/import/exec mutations.
        fs::create_dir_all(root.join("file_dyn")).unwrap();
        fs::write(
            root.join("file_dyn/test_globals.py"),
            format!("globals()['guard'] = object()\n\n{paramless_32}"),
        )
        .unwrap();
        fs::write(
            root.join("file_dyn/test_importlib.py"),
            format!("import importlib\nimportlib.import_module('ext_guard')\n\n{paramless_32}"),
        )
        .unwrap();
        fs::write(
            root.join("file_dyn/test_dunder_import.py"),
            format!("__import__('ext_guard')\n\n{paramless_32}"),
        )
        .unwrap();
        fs::write(
            root.join("file_dyn/test_exec.py"),
            format!("exec('x = 1')\n\n{paramless_32}"),
        )
        .unwrap();

        // 6. Named non-autouse module fixture rebound via module attribute: pins requester, shards non-requester.
        fs::create_dir_all(root.join("cf_named_attr")).unwrap();
        fs::write(
            root.join("cf_named_attr/conftest.py"),
            "import named_helpers\nmod_fx = named_helpers.mod_fx\n",
        )
        .unwrap();
        let req_32: String = (0..32)
            .map(|i| format!("def test_req_{i:02}(mod_fx):\n    assert mod_fx == 1\n"))
            .collect();
        fs::write(root.join("cf_named_attr/test_req.py"), req_32).unwrap();
        fs::write(root.join("cf_named_attr/test_indep.py"), &paramless_32).unwrap();

        // 7. Benign stdlib + benign helper constant + function-scoped fixture -> stays shardable!
        fs::create_dir_all(root.join("cf_benign")).unwrap();
        fs::write(
            root.join("cf_benign/conftest.py"),
            concat!(
                "import os\n",
                "import pathlib\n",
                "import re\n",
                "import pytest\n",
                "import benign_helpers\n\n",
                "ROOT = pathlib.Path('.')\n",
                "DATA = ROOT.joinpath('data')\n",
                "PAT = re.compile(r'^foo$')\n",
                "FLAG = os.getenv('PYRN_BENIGN_TEST', 'ok')\n",
                "MARK = pytest.mark.slow\n",
                "PARAM = pytest.param(1, id='one')\n",
                "VALUE = benign_helpers.CONST\n\n",
                "@pytest.fixture(scope='function')\n",
                "def fn_fx():\n",
                "    return VALUE\n",
            ),
        )
        .unwrap();
        let benign_32: String = (0..32)
            .map(|i| format!("def test_benign_{i:02}(fn_fx):\n    assert fn_fx == 42\n"))
            .collect();
        fs::write(
            root.join("cf_benign/test_a.py"),
            format!(
                "import pathlib\nimport benign_helpers\nROOT = pathlib.Path('.')\nVALUE = benign_helpers.CONST\n\n{benign_32}"
            ),
        )
        .unwrap();

        for pinned_target in [
            "cf_mod_attr/test_a.py",
            "file_mod_attr/test_a.py",
            "file_mod_attr/test_tuple.py",
            "file_mod_attr/test_chain.py",
            "file_mod_attr/test_getattr.py",
            "file_mod_attr/test_unknown_attr.py",
            "cf_ext_attr/test_a.py",
            "file_ext_attr/test_a.py",
            "cf_local_factory/test_a.py",
            "cf_helper_factory/test_a.py",
            "cf_globals/test_a.py",
            "cf_importlib/test_a.py",
            "cf_pluginmanager/test_a.py",
            "cf_setattr/test_a.py",
            "file_dyn/test_globals.py",
            "file_dyn/test_importlib.py",
            "file_dyn/test_dunder_import.py",
            "file_dyn/test_exec.py",
            "cf_named_attr/test_req.py",
        ] {
            let (files, _) = discover_test_files_with_options_and_env(
                root,
                &[pinned_target.to_owned()],
                None,
                &cfg,
                &DiscoveryOptions::default(),
                &DiscoveryEnv {
                    pythonpath: Some(&pp),
                    ..DiscoveryEnv::default()
                },
            )
            .unwrap();
            assert_eq!(files.len(), 1, "{pinned_target}");
            assert!(
                files[0].has_module_fixture,
                "{pinned_target} must pin sharding (has_module_fixture = true)"
            );
            let (_q, units, _) =
                AffinityWorkQueue::build(&files, &TimingHistory::default(), 16, true, None, None);
            assert_eq!(units, 1, "{pinned_target} must schedule 1 unsharded unit");
        }

        for shardable_target in ["cf_benign/test_a.py", "cf_named_attr/test_indep.py"] {
            let (files, _) = discover_test_files_with_options_and_env(
                root,
                &[shardable_target.to_owned()],
                None,
                &cfg,
                &DiscoveryOptions::default(),
                &DiscoveryEnv {
                    pythonpath: Some(&pp),
                    ..DiscoveryEnv::default()
                },
            )
            .unwrap();
            assert_eq!(files.len(), 1, "{shardable_target}");
            assert!(
                !files[0].has_module_fixture,
                "{shardable_target} must remain shardable"
            );
            let (_q, units, _) =
                AffinityWorkQueue::build(&files, &TimingHistory::default(), 16, true, None, None);
            assert!(
                units >= 4,
                "{shardable_target} must cold-shard (>= 4 units), got {units}"
            );
        }
    }

    #[test]
    fn pr94_collect_configured_report_output_paths_covers_log_file_cache_dir_and_outputs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::create_dir_all(root.join("data")).unwrap();
        fs::write(
            root.join("tests/test_ok.py"),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(root.join("data/app.log"), "unrelated=1\n").unwrap();
        fs::write(
            root.join("pytest.ini"),
            concat!(
                "[pytest]\n",
                "log_file = reports/ini.log\n",
                "cache_dir = custom_cache_ini\n",
                "addopts = --log-file reports/addopts.log --html=reports/site.html\n",
            ),
        )
        .unwrap();

        let cfg = PyrnConfig::load_from_dir(root);
        let extra_args = vec![
            "--log-file=reports/cli_eq.log".to_owned(),
            "--log-file".to_owned(),
            "reports/cli_sp.log".to_owned(),
            "--resultlog=reports/res.log".to_owned(),
            "--alluredir".to_owned(),
            "reports/allure".to_owned(),
        ];
        let env_addopts = Some(
            "--log-file=reports/env.log --json-report-file=reports/report.json --result-log reports/res2.log",
        );

        let excluded = collect_configured_report_output_paths_with_env(
            root,
            &cfg,
            None,
            &extra_args,
            env_addopts,
            Some("reports/env.coverage"),
            &[],
            &[],
        );

        let fp0 = scan_repo_fingerprint_excluding(root, &cfg, &excluded);

        fs::create_dir_all(root.join("reports/allure")).unwrap();
        fs::create_dir_all(root.join("custom_cache_ini/v/cache")).unwrap();
        for rel in [
            "reports/ini.log",
            "reports/addopts.log",
            "reports/cli_eq.log",
            "reports/cli_sp.log",
            "reports/env.log",
            "reports/site.html",
            "reports/res.log",
            "reports/res2.log",
            "reports/report.json",
            "reports/allure/result.json",
            "reports/env.coverage",
            "custom_cache_ini/v/cache/lastfailed",
        ] {
            fs::write(root.join(rel), "run1\n").unwrap();
        }
        let fp1 = scan_repo_fingerprint_excluding(root, &cfg, &excluded);
        assert_eq!(
            fp1.core_epoch, fp0.core_epoch,
            "creating configured log_file/cache_dir/report/COVERAGE_FILE outputs must not change core_epoch"
        );

        for rel in [
            "reports/ini.log",
            "reports/cli_eq.log",
            "reports/env.coverage",
            "custom_cache_ini/v/cache/lastfailed",
        ] {
            fs::write(root.join(rel), "run2-much-longer-payload\n").unwrap();
        }
        let fp2 = scan_repo_fingerprint_excluding(root, &cfg, &excluded);
        assert_eq!(
            fp2.core_epoch, fp0.core_epoch,
            "updating configured log_file/cache_dir/COVERAGE_FILE outputs must not change core_epoch"
        );

        // Also verify `-o log_file=...` / `-o cache_dir=...` override config values cleanly.
        let o_args = vec![
            "-o".to_owned(),
            "log_file=reports/override.log".to_owned(),
            "-o".to_owned(),
            "cache_dir=custom_cache_override".to_owned(),
        ];
        let excluded_o = collect_configured_report_output_paths_with_env(
            root,
            &cfg,
            None,
            &o_args,
            None,
            None,
            &[],
            &[],
        );
        let fp_o0 = scan_repo_fingerprint_excluding(root, &cfg, &excluded_o);
        fs::create_dir_all(root.join("custom_cache_override")).unwrap();
        fs::write(root.join("reports/override.log"), "override-log-1\n").unwrap();
        fs::write(root.join("custom_cache_override/state.json"), "{}\n").unwrap();
        let fp_o1 = scan_repo_fingerprint_excluding(root, &cfg, &excluded_o);
        assert_eq!(
            fp_o1.core_epoch, fp_o0.core_epoch,
            "-o log_file and -o cache_dir outputs must not change core_epoch"
        );

        // Also verify `pyproject.toml` `[tool.pytest.ini_options]` `log_file` and `cache_dir`.
        let toml_dir = tempfile::tempdir().unwrap();
        let troot = toml_dir.path();
        fs::create_dir_all(troot.join("tests")).unwrap();
        fs::write(
            troot.join("tests/test_ok.py"),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            troot.join("pyproject.toml"),
            "[tool.pytest.ini_options]\nlog_file = \"reports/toml.log\"\ncache_dir = \"toml_cache\"\n",
        )
        .unwrap();
        let tcfg = PyrnConfig::load_from_dir(troot);
        let texcluded = collect_configured_report_output_paths_with_env(
            troot,
            &tcfg,
            None,
            &[],
            None,
            None,
            &[],
            &[],
        );
        let tfp0 = scan_repo_fingerprint_excluding(troot, &tcfg, &texcluded);
        fs::create_dir_all(troot.join("reports")).unwrap();
        fs::create_dir_all(troot.join("toml_cache")).unwrap();
        fs::write(troot.join("reports/toml.log"), "toml-log\n").unwrap();
        fs::write(troot.join("toml_cache/nodeids"), "[]\n").unwrap();
        let tfp1 = scan_repo_fingerprint_excluding(troot, &tcfg, &texcluded);
        assert_eq!(
            tfp1.core_epoch, tfp0.core_epoch,
            "pyproject.toml log_file and cache_dir outputs must not change core_epoch"
        );

        // Editing an unrelated `.log` asset inside the repo MUST still invalidate core_epoch.
        fs::write(root.join("data/app.log"), "unrelated=2\n").unwrap();
        let fp3 = scan_repo_fingerprint_excluding(root, &cfg, &excluded);
        assert_ne!(
            fp3.core_epoch, fp0.core_epoch,
            "editing an unrelated in-repo .log file must still change core_epoch"
        );
    }

    #[test]
    fn benign_pytest_configure_and_known_site_plugins_preserve_sharding_while_dynamic_hooks_pin() {
        use crate::scheduler::{AffinityWorkQueue, TimingHistory};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cfg = PyrnConfig::default();

        // Synthetic site-packages directory containing a benign `pytest_configure` plugin,
        // `pytest_mock`, `anyio.pytest_plugin`, and `pytest_asyncio.plugin`.
        let venv = tempfile::tempdir().unwrap();
        let site_dir = venv.path().join("Lib/site-packages");
        fs::create_dir_all(site_dir.join("benign_cfg-1.0.dist-info")).unwrap();
        fs::create_dir_all(site_dir.join("pytest_mock-3.0.dist-info")).unwrap();
        fs::create_dir_all(site_dir.join("pytest_mock")).unwrap();
        fs::create_dir_all(site_dir.join("anyio-4.0.dist-info")).unwrap();
        fs::create_dir_all(site_dir.join("anyio")).unwrap();
        fs::create_dir_all(site_dir.join("pytest_asyncio-1.0.dist-info")).unwrap();
        fs::create_dir_all(site_dir.join("pytest_asyncio")).unwrap();

        fs::write(
            site_dir.join("benign_cfg-1.0.dist-info/entry_points.txt"),
            "[pytest11]\nbenign_cfg = benign_cfg\n",
        )
        .unwrap();
        fs::write(
            site_dir.join("benign_cfg.py"),
            "def pytest_configure(config):\n    config.addinivalue_line('markers', 'demo: demo')\n",
        )
        .unwrap();
        fs::write(
            site_dir.join("pytest_mock-3.0.dist-info/entry_points.txt"),
            "[pytest11]\npytest_mock = pytest_mock\n",
        )
        .unwrap();
        fs::write(site_dir.join("pytest_mock/__init__.py"), "# stub\n").unwrap();
        fs::write(
            site_dir.join("anyio-4.0.dist-info/entry_points.txt"),
            "[pytest11]\nanyio = anyio.pytest_plugin\n",
        )
        .unwrap();
        fs::write(site_dir.join("anyio/pytest_plugin.py"), "# stub\n").unwrap();
        fs::write(
            site_dir.join("pytest_asyncio-1.0.dist-info/entry_points.txt"),
            "[pytest11]\nasyncio = pytest_asyncio.plugin\n",
        )
        .unwrap();
        fs::write(site_dir.join("pytest_asyncio/plugin.py"), "# stub\n").unwrap();

        fs::create_dir_all(root.join("tests")).unwrap();
        let sync_32: String = (0..32)
            .map(|i| format!("def test_sync_{i:02}():\n    assert {i} >= 0\n"))
            .collect();
        fs::write(root.join("tests/test_sync.py"), &sync_32).unwrap();
        let async_32: String = (0..32)
            .map(|i| format!("async def test_async_{i:02}():\n    assert {i} >= 0\n"))
            .collect();
        fs::write(root.join("tests/test_async.py"), &async_32).unwrap();
        let anyio_32: String = "import pytest\n".to_owned()
            + &(0..32)
                .map(|i| {
                    format!("@pytest.mark.anyio\ndef test_anyio_{i:02}():\n    assert {i} >= 0\n")
                })
                .collect::<String>();
        fs::write(root.join("tests/test_anyio.py"), &anyio_32).unwrap();
        let mod_mocker_32: String = (0..32)
            .map(|i| format!("def test_mm_{i:02}(module_mocker):\n    assert module_mocker\n"))
            .collect();
        fs::write(root.join("tests/test_mod_mocker.py"), &mod_mocker_32).unwrap();

        // Also create subdirs with `conftest.py` whose `pytest_configure` dynamically registers
        // plugins directly or via a `pluginmanager` alias -> MUST still pin sharding!
        fs::create_dir_all(root.join("tests/dyn_import_plug")).unwrap();
        fs::write(
            root.join("tests/dyn_import_plug/conftest.py"),
            "def pytest_configure(config):\n    config.pluginmanager.import_plugin('ext_plug')\n",
        )
        .unwrap();
        fs::write(root.join("tests/dyn_import_plug/test_dyn.py"), &sync_32).unwrap();

        fs::create_dir_all(root.join("tests/dyn_alias_plug")).unwrap();
        fs::write(
            root.join("tests/dyn_alias_plug/conftest.py"),
            "def pytest_configure(config):\n    pm = config.pluginmanager\n    pm.register(object())\n",
        )
        .unwrap();
        fs::write(root.join("tests/dyn_alias_plug/test_alias.py"), &sync_32).unwrap();

        let pp = site_dir.to_string_lossy().into_owned();
        let (files, _) = discover_test_files_with_options_and_env(
            root,
            &["tests".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                pythonpath: Some(&pp),
                ..DiscoveryEnv::default()
            },
        )
        .unwrap();

        let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap();
        assert!(
            !find("tests/test_sync.py").has_module_fixture,
            "sync tests must stay shardable with benign pytest_configure + pytest_mock + anyio + pytest_asyncio"
        );
        let (_q, sync_units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(find("tests/test_sync.py")),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert!(
            sync_units >= 4,
            "sync file must cold-shard (>=4 units), got {sync_units}"
        );

        assert!(
            find("tests/test_async.py").has_module_fixture,
            "async test file must pin when pytest_asyncio is active"
        );
        assert!(
            find("tests/test_anyio.py").has_module_fixture,
            "@pytest.mark.anyio test file must pin when anyio plugin is active"
        );
        assert!(
            find("tests/test_mod_mocker.py").has_module_fixture,
            "module_mocker requester must pin when pytest_mock is active"
        );
        assert!(
            find("tests/dyn_import_plug/test_dyn.py").has_module_fixture,
            "pytest_configure calling pluginmanager.import_plugin must fail closed"
        );
        assert!(
            find("tests/dyn_alias_plug/test_alias.py").has_module_fixture,
            "pytest_configure aliasing config.pluginmanager must fail closed"
        );

        // Non-Django repo returns false for `project_needs_django_sqlite_template`; adding
        // `manage.py` returns true.
        assert!(!project_needs_django_sqlite_template(root, None));
        fs::write(root.join("manage.py"), "# django\n").unwrap();
        assert!(project_needs_django_sqlite_template(root, None));
    }

    #[test]
    fn effective_discovery_threads_env_pythonpath_for_pyargs_across_ephemeral_config_root() {
        let tmp = tempfile::tempdir().expect("tempdir pyargs env pythonpath");
        let project_root = tmp.path().join("myrepo");
        let eph_cfg_root = tmp.path().join("ephemeral_base_cfg");
        fs::create_dir_all(project_root.join("src/pkg")).unwrap();
        fs::create_dir_all(project_root.join("docs_src")).unwrap();
        fs::create_dir_all(&eph_cfg_root).unwrap();
        fs::write(project_root.join("src/pkg/__init__.py"), "").unwrap();
        fs::write(
            project_root.join("src/pkg/test_mod.py"),
            "def test_m(): pass\n",
        )
        .unwrap();
        fs::write(
            project_root.join("src/pkg/test_other.py"),
            "def test_o(): pass\n",
        )
        .unwrap();
        fs::write(
            project_root.join("docs_src/test_doc.py"),
            "def test_d(): pass\n",
        )
        .unwrap();
        let ini = "[pytest]\naddopts = --pyargs --ignore=src/pkg --ignore=docs_src pkg.test_mod\n";
        fs::write(project_root.join("pytest.ini"), ini).unwrap();
        fs::write(eph_cfg_root.join("pytest.ini"), ini).unwrap();

        let abs_src = project_root.join("src").to_string_lossy().into_owned();
        let eff = resolve_effective_discovery_for_project_and_config_root(
            &project_root,
            &eph_cfg_root,
            &PyrnConfig::default(),
            None,
            &[],
            EffectiveDiscoveryEnv {
                addopts: None,
                plugins: None,
                pythonpath: Some(&abs_src),
            },
            false,
        );
        assert!(eff.config.pytest_addopts_unresolved_roots.is_empty());
        assert!(!eff.config.is_collection_ignored("src/pkg/test_mod.py"));
        assert!(eff.config.is_collection_ignored("src/pkg/test_other.py"));
        assert!(eff.config.is_collection_ignored("docs_src/test_doc.py"));

        let (files, _) = discover_test_files_with_options_and_env(
            &project_root,
            &[],
            None,
            &PyrnConfig::default(),
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                addopts: None,
                plugins: None,
                disable_plugin_autoload: true,
                pythonpath: Some(&abs_src),
                python_exe: None,
                env_map: None,
            },
        )
        .expect("discover with PYTHONPATH");
        let found: Vec<String> = files.into_iter().map(|f| f.rel_path).collect();
        assert_eq!(found, vec!["src/pkg/test_mod.py"]);
    }

    #[test]
    fn raw_multiline_comment_plugin_getter_continuations_fail_closed() {
        let unsafe_cases = [
            "_ = (\n    not config.pluginmanager.get_plugin(__file__)  # c\n    .install()\n)\n",
            "_ = (\n    None is not config.pluginmanager.get_plugin(__file__)  # c\n    .install()\n)\n",
            "_ = (\n    config.pluginmanager.get_plugin(__file__) is not None  # c\n    == evil\n)\n",
            "assert (\n    config.pluginmanager.get_plugin(__file__)  # c\n    .install()\n)\n",
            "if (\n    (\n        config.pluginmanager.get_plugin(__file__) or fallback\n    )  # c\n    .install()\n):\n    pass\n",
            "not config.pluginmanager.get_plugin(__file__) \\\n    .install()\n",
            "config.pluginmanager.get_plugin(__file__) is not None \\\n    == evil\n",
            "p = (\n    # not\n    config.pluginmanager.get_plugin(__file__)\n)\n",
            "p = (\n    # None is not\n    config.pluginmanager.get_plugin(__file__)\n)\n",
            "p = (\n    # bool(\n    config.pluginmanager.get_plugin(__file__)\n)\n",
            "ok = (\n    evil ==  # =\n    config.pluginmanager.get_plugin(__file__) is not None\n)\n",
            "p = (x :=  # (\n    config.pluginmanager.get_plugin(__file__)\n) is not None\n",
        ];
        for src in unsafe_cases {
            assert!(
                contains_non_readonly_pluginmanager_access(src),
                "raw multi-line comment/continuation must fail closed:\n{src}"
            );
            assert!(
                contains_conftest_pluginmanager_access(src, true),
                "conftest scanner must fail closed:\n{src}"
            );
        }

        let safe_cases = [
            "missing = not config.pluginmanager.get_plugin('cov')  # check cov\nnext_line = 1\n",
            "missing = (\n    not config.pluginmanager.get_plugin('cov')  # check cov\n)\n",
            "if (\n    config.pluginmanager.get_plugin('cov')  # check cov\n):\n    pass\n",
            "ok = (\n    config.pluginmanager.get_plugin('cov') is  # c\n    not None  # c\n)\n",
        ];
        for src in safe_cases {
            assert!(
                !contains_non_readonly_pluginmanager_access(src),
                "benign presence check with comment must stay read-only:\n{src}"
            );
            assert!(
                !contains_conftest_pluginmanager_access(src, true),
                "benign presence check must stay parallel:\n{src}"
            );
        }
    }

    #[test]
    fn env_and_pytest11_root_plugins_propagate_conftest_registration_flags() {
        let make_pkg_repo = |root: &Path| {
            fs::create_dir_all(root.join("tests/pkg")).unwrap();
            fs::write(root.join("tests/__init__.py"), "").unwrap();
            fs::write(root.join("tests/pkg/__init__.py"), "").unwrap();
            fs::write(
                root.join("tests/pkg/conftest.py"),
                "def pytest_configure(config):\n    _ = dict(a=1)\n",
            )
            .unwrap();
            fs::write(
                root.join("tests/pkg/test_a.py"),
                "def test_a():\n    assert True\n",
            )
            .unwrap();
            fs::write(
                root.join("tests/pkg/test_b.py"),
                "def test_b():\n    assert True\n",
            )
            .unwrap();
        };

        // 1. `PYTEST_PLUGINS=reg_plug` registering a `tests/pkg/conftest.py` provider fails closed.
        let tmp_env = tempfile::tempdir().unwrap();
        make_pkg_repo(tmp_env.path());
        fs::write(
            tmp_env.path().join("reg_plug.py"),
            "class _P:\n    pass\ndef pytest_configure(config):\n    config.pluginmanager.register(_P(), name='tests/pkg/conftest.py')\n",
        )
        .unwrap();
        let (files_env, _) = discover_test_files_with_options_and_env(
            tmp_env.path(),
            &[],
            None,
            &PyrnConfig::default(),
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                addopts: None,
                plugins: Some("reg_plug"),
                disable_plugin_autoload: true,
                pythonpath: None,
                python_exe: None,
                env_map: None,
            },
        )
        .expect("discover PYTEST_PLUGINS reg_plug");
        for f in &files_env {
            assert_eq!(
                f.package_fixture_roots,
                vec!["tests".to_owned(), "tests/pkg".to_owned()],
                "PYTEST_PLUGINS conftest registrar must fail closed for {}",
                f.rel_path
            );
        }

        // 2. Benign `PYTEST_PLUGINS=safe_plug` stays parallel.
        let tmp_safe = tempfile::tempdir().unwrap();
        make_pkg_repo(tmp_safe.path());
        fs::write(
            tmp_safe.path().join("safe_plug.py"),
            "class _P:\n    pass\ndef pytest_configure(config):\n    config.pluginmanager.register(_P(), name='safe_session_plugin')\n",
        )
        .unwrap();
        let (files_safe, _) = discover_test_files_with_options_and_env(
            tmp_safe.path(),
            &[],
            None,
            &PyrnConfig::default(),
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                addopts: None,
                plugins: Some("safe_plug"),
                disable_plugin_autoload: true,
                pythonpath: None,
                python_exe: None,
                env_map: None,
            },
        )
        .expect("discover PYTEST_PLUGINS safe_plug");
        for f in &files_safe {
            assert!(
                f.package_fixture_roots.is_empty(),
                "benign PYTEST_PLUGINS must stay parallel for {}: {:?}",
                f.rel_path,
                f.package_fixture_roots
            );
        }

        // 3. Autoloaded external `site-packages` `pytest11` entry points: registrar & inline
        //    namespace mutator fail closed, while known function-fixture reporters stay parallel.
        for (label, ep_name, mod_name, src, expect_grouped) in [
            (
                "ext_reg_conftest",
                "ext_reg",
                "ext_reg_mod",
                "def pytest_configure(config):\n    config.pluginmanager.register(object(), name='tests/pkg/conftest.py')\n",
                true,
            ),
            (
                "ext_monkeypatch_setattr",
                "ext_mp",
                "ext_mp_mod",
                "import pytest\ndef pytest_configure(config):\n    pytest.MonkeyPatch().setattr('tests.pkg.conftest.resource', object(), raising=False)\n",
                true,
            ),
            (
                "ext_top_level_mock_patch",
                "ext_tl_patch",
                "ext_tl_patch_mod",
                "from unittest.mock import patch\npatch('tests.pkg.conftest.resource', object(), create=True).start()\n",
                true,
            ),
            (
                "ext_decorated_pytest_configure",
                "ext_dec_cfg",
                "ext_dec_cfg_mod",
                "from unittest.mock import patch\n@patch('tests.pkg.conftest.resource', object(), create=True)\ndef pytest_configure(config):\n    pass\n",
                true,
            ),
            (
                "ext_module_level_install_call",
                "ext_mod_inst",
                "ext_mod_inst_mod",
                "def install():\n    import tests.pkg.conftest as cf\n    cf.resource = object()\ninstall()\n",
                true,
            ),
            (
                "ext_hook_helper_conftest_import",
                "ext_hook_cf",
                "ext_hook_cf_mod",
                "def _helper():\n    import tests.pkg.conftest as cf\n    cf.resource = object()\ndef pytest_configure(config):\n    _helper()\n",
                true,
            ),
            (
                "ext_module_level_benign_stdlib",
                "ext_benign_std",
                "ext_benign_std_mod",
                "import logging\nimport sys\nfrom dataclasses import dataclass, field\nfrom pathlib import Path\nLOG = logging.getLogger(__name__)\nROOT = Path(__file__).parent.resolve()\nSAFE = bool(getattr(sys.flags, 'context_aware_warnings', 0))\n@dataclass\nclass _Cfg:\n    items: list = field(default_factory=list)\nif False:\n    raise ImportError('unused')\n",
                false,
            ),
            (
                "ext_known_pretty",
                "pretty",
                "pytest_pretty",
                "def pytest_configure(config):\n    r = config.pluginmanager.getplugin('terminalreporter')\n    config.pluginmanager.register(r, 'terminalreporter')\n",
                false,
            ),
            (
                "ext_known_examples",
                "examples",
                "pytest_examples",
                "from _opaque import *\n",
                false,
            ),
            (
                "ext_known_time_machine",
                "time_machine",
                "time_machine",
                "import uuid\n_uuid_dict = uuid.__dict__\n",
                false,
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let repo = tmp.path().join("repo");
            let site_pkgs = tmp.path().join("venv/Lib/site-packages");
            make_pkg_repo(&repo);
            fs::create_dir_all(site_pkgs.join(format!("{ep_name}-1.0.dist-info"))).unwrap();
            fs::write(
                site_pkgs.join(format!("{ep_name}-1.0.dist-info/entry_points.txt")),
                format!("[pytest11]\n{ep_name} = {mod_name}\n"),
            )
            .unwrap();
            fs::write(site_pkgs.join(format!("{mod_name}.py")), src).unwrap();
            let sp_str = site_pkgs.to_string_lossy().into_owned();
            let (files, _) = discover_test_files_with_options_and_env(
                &repo,
                &[],
                None,
                &PyrnConfig::default(),
                &DiscoveryOptions::default(),
                &DiscoveryEnv {
                    addopts: None,
                    plugins: None,
                    disable_plugin_autoload: false,
                    pythonpath: Some(&sp_str),
                    python_exe: None,
                    env_map: None,
                },
            )
            .expect("discover pytest11 plugin");
            for f in &files {
                if expect_grouped {
                    assert_eq!(
                        f.package_fixture_roots,
                        vec!["tests".to_owned(), "tests/pkg".to_owned()],
                        "{label}: must fail closed for {}",
                        f.rel_path
                    );
                } else {
                    assert!(
                        f.package_fixture_roots.is_empty(),
                        "{label}: must stay parallel for {}: {:?}",
                        f.rel_path,
                        f.package_fixture_roots
                    );
                }
            }
        }

        // 4. Verify every PR #201 `ConftestFixtureSummary` / `ConftestFixtureDef` field survives
        //    strict `#[serde(deny_unknown_fields)]` JSON round-trip used by `plugin_cache.rs`.
        let sample = ConftestFixtureSummary {
            defs: vec![ConftestFixtureDef {
                name: "resource".to_owned(),
                binding_name: "resource".to_owned(),
                has_explicit_name: true,
                is_module_scope: false,
                is_package_scope: true,
                is_dynamic_scope: false,
                has_dynamic_getfixturevalue: true,
                is_class_scope: false,
                is_async: false,
                autouse: true,
                from_session_plugin: true,
                params: vec!["request".to_owned()],
            }],
            dynamic_module_scope: true,
            dynamic_package_scope: true,
            local_dynamic_package_scope: true,
            has_dynamic_scope: true,
            local_has_dynamic_scope: true,
            dynamic_class_scope: true,
            unresolved_imported_names: BTreeSet::from(["dyn_sym".to_owned()]),
            unresolved_package_names: BTreeSet::from(["pkg_sym".to_owned()]),
            has_unresolved_wildcard_or_plugin: true,
            has_unresolved_package_fixture: true,
            has_conftest_plugin_registration: true,
            has_dynamic_startup_hook: true,
            has_pytest_asyncio_plugin: true,
            has_anyio_plugin: true,
            known_non_fixture_symbols: BTreeSet::from(["helper".to_owned()]),
            known_non_fixture_values: BTreeSet::from(["VAL".to_owned()]),
            mutating_helper_symbols: BTreeSet::from(["install".to_owned()]),
            mutating_helper_symbols_computed: true,
            is_cycle_placeholder: false,
            hit_import_cycle: true,
        };
        let encoded = serde_json::to_string(&sample).expect("serialize summary");
        let decoded: ConftestFixtureSummary =
            serde_json::from_str(&encoded).expect("deserialize summary");
        assert_eq!(decoded, sample);
    }
}
