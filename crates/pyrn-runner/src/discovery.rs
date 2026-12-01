//! Fast Rust test discovery, static resource-affinity classification,
//! BLAKE3 schema/code epoch fingerprinting, and content-hash + deletion invalidation.

use crate::isolation::clean_canonical_path;
use crate::protocol::ResourceLane;
use anyhow::{Context, Result, bail};
use pyrn_core::config::PyrnConfig;
use pyrn_core::tree::normalize_rel_path;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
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
    "scope=\"session\"",
    "scope='session'",
    "def setup_module",
    "def teardown_module",
];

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

/// Discover test files under `targets` (files, directories, or `file::nodeid` targets) honoring
/// `PyrnConfig` (`testpaths` and `python_files`, e.g. `test_*.py` AND `*_test.py`), returning both
/// discovered files and the resolved target restrictions.
pub fn discover_test_files_with_targets(
    project_root: &Path,
    targets: &[String],
    exclude_markers: Option<&str>,
    config: &PyrnConfig,
) -> Result<(Vec<DiscoveredFile>, ResolvedTargets)> {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let resolved = resolve_targets(&root_canon, targets)?;

    let mut seen = BTreeMap::<String, PathBuf>::new();
    let effective_targets: Vec<String> = if resolved.is_empty() {
        if config.testpaths.is_empty() {
            vec!["tests".to_owned()]
        } else {
            config.testpaths.clone()
        }
    } else {
        resolved.file_targets.clone()
    };

    for raw in &effective_targets {
        let p = PathBuf::from(raw);
        let full = if p.is_absolute() {
            p
        } else {
            root_canon.join(&p)
        };
        if full.is_file() {
            let canon = clean_canonical_path(fs::canonicalize(&full).unwrap_or(full));
            let rel = to_rel_posix(&root_canon, &canon);
            if canon.extension().and_then(|e| e.to_str()) == Some("py") && !config.is_ignored(&rel)
            {
                seen.insert(rel, canon);
            }
            continue;
        }
        if full.is_dir() {
            let full = clean_canonical_path(fs::canonicalize(&full).unwrap_or(full));
            let dir_rel = to_rel_posix(&root_canon, &full);
            if !dir_rel.is_empty() && config.is_ignored(&dir_rel) {
                continue;
            }
            for entry in WalkDir::new(&full)
                .into_iter()
                .filter_entry(|e| {
                    if should_skip_walk_dir(&root_canon, e) {
                        return false;
                    }
                    let name = e.file_name().to_str().unwrap_or("");
                    if e.depth() > 0 && e.file_type().is_dir() {
                        let rel = to_rel_posix(&root_canon, e.path());
                        if config.is_ignored(&rel) || config.is_norecursedir(name, Some(&rel)) {
                            return false;
                        }
                    }
                    true
                })
                .flatten()
            {
                if entry.file_type().is_file() {
                    let rel = to_rel_posix(&root_canon, entry.path());
                    if config.matches_test_filename(&rel)
                        && !config.is_ignored(&rel)
                        && !config.has_norecursedir_ancestor(&rel)
                    {
                        seen.insert(rel, entry.path().to_path_buf());
                    }
                }
            }
        }
    }

    let expr_forces_serial = exclude_markers
        .is_some_and(|expr| expr_requires_serial_marker(expr, &config.serial_markers));

    let mut out = Vec::with_capacity(seen.len());
    for (rel_path, abs_path) in seen {
        let content = fs::read_to_string(&abs_path)
            .with_context(|| format!("read discovered test file {}", abs_path.display()))?;
        let line_count = content.lines().count();
        let estimated_tests = estimate_test_count(&content);
        let has_module_fixture = MODULE_FIXTURE_INDICATORS
            .iter()
            .any(|pat| content.contains(pat));

        let has_serial = expr_forces_serial
            || config.serial_markers.iter().any(|marker| {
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

        out.push(DiscoveredFile {
            rel_path,
            abs_path,
            lane,
            estimated_tests,
            line_count,
            has_module_fixture,
        });
    }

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
    let mut core_entries: Vec<(String, [u8; 32])> = Vec::new();
    let mut test_files = BTreeMap::new();

    for entry in WalkDir::new(project_root)
        .max_depth(7)
        .into_iter()
        .filter_entry(|e| !should_skip_walk_dir(project_root, e))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let rel = to_rel_posix(project_root, path);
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
            test_files.insert(
                rel,
                FileContentSig {
                    mtime_ns,
                    size,
                    content_hash,
                },
            );
        } else {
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
