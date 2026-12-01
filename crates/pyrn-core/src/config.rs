//! Pure configuration loader for `pytest.ini`, `.pytest.ini`, `pyproject.toml`, `tox.ini`,
//! `setup.cfg`, and `.pyrn.toml` / `pyrn.toml`.
//!
//! Operates purely over `TreeSource` in the default pure in-memory build (zero filesystem I/O
//! and zero external INI dependencies), with an optional `#[cfg(feature = "fs")]` directory helper.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::tree::TreeSource;

/// How `conftest.py` function-local imports are scoped in TIA.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConftestPolicy {
    /// Top-level imports + `pytest_plugins` apply to all subtree tests; non-autouse fixtures apply
    /// only to requesting tests; DB-conditional autouse fixtures apply only to DB tests;
    /// pure attribute-reset `try: import mod; mod._x = None` cache clearers do not fan out globally.
    #[default]
    SmartFixtureScoped,
    /// Every import anywhere in `conftest.py` fans out to all subtree tests.
    StrictAllImports,
}

/// Fail-closed policy for changed files matching neither a Python module nor a known asset edge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownPathPolicy {
    /// Fail closed: run full suite whenever an unmapped file changes.
    #[default]
    Full,
    /// Only run tests with explicit static/dynamic asset edges.
    MappedOnly,
}

/// Unified project configuration merged from pytest configuration (`pytest.ini`, `.pytest.ini`,
/// `pyproject.toml` `[tool.pytest.ini_options]`, `tox.ini` `[pytest]`, `setup.cfg` `[tool:pytest]`),
/// `pyproject.toml` (`[tool.pyrn]`, `[tool.hatch.build.targets.wheel]`), and `.pyrn.toml` / `pyrn.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PyrnConfig {
    /// Test root directories (default: `["tests"]` if present, else repo root).
    pub testpaths: Vec<String>,
    /// Glob patterns matching test filenames (default: `["test_*.py", "*_test.py"]`).
    pub python_files: Vec<String>,
    /// Glob patterns matching test class names (default: `["Test*"]`).
    pub python_classes: Vec<String>,
    /// Glob patterns matching test function/method names (default: `["test_*"]`).
    pub python_functions: Vec<String>,
    /// Directory name/path glob patterns skipped during test discovery (`norecursedirs`).
    #[serde(default)]
    pub norecursedirs: Vec<String>,
    /// Active pytest configuration filename detected via pytest's standard precedence order
    /// (`pytest.ini`, `.pytest.ini`, `pyproject.toml`, `tox.ini`, or `setup.cfg`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pytest_config_source: Option<String>,
    /// Python package source roots (e.g., `["src"]`, configured via `.pyrn.toml` / `[tool.pyrn]`,
    /// extracted from hatch, or auto-detected).
    pub source_roots: Vec<String>,
    /// Opt-in project autouse fixtures verified to be pure/DB-conditional guards (zero hardcoding in engine!).
    pub pure_autouse_guards: Vec<String>,
    /// Opt-in repository-relative paths to `conftest.py` or plugin modules whose collection hooks
    /// are pure and deterministic under `collection_empty_cache` (default empty -> fail closed).
    #[serde(default)]
    pub pure_collection_hooks: Vec<String>,
    /// Pytest markers whose test files route to the dedicated `serial_external` worker lane
    /// (unless excluded via `-m "not <marker>"`).
    #[serde(default)]
    pub serial_markers: Vec<String>,
    /// Pytest markers whose tests are classified `TaintedAlwaysRun` and excluded from CAS caching.
    #[serde(default)]
    pub tainted_markers: Vec<String>,
    /// Pytest fixture names whose requesting tests are classified `TaintedAlwaysRun` and excluded
    /// from CAS caching (default: `["live_server"]`).
    #[serde(default)]
    pub tainted_fixtures: Vec<String>,
    /// Repository-relative paths (files or directories) excluded from test discovery and TIA.
    pub ignore: Vec<String>,
    /// Glob patterns excluded from test discovery and TIA (e.g. `*_slow.py`, `tests/e2e/*`).
    pub ignore_globs: Vec<String>,
    /// Optional hard cap on worker count (`[runner].max_workers` or top-level `max_workers`).
    pub max_workers: Option<usize>,
    /// Estimated per-worker memory budget in MiB for container OOM protection (default 300 MiB).
    pub worker_mem_mb: Option<u64>,
    /// Environment variable prefixes/keys always hashed into the cache key (default: `["DJANGO_", "RAY_"]`).
    pub env_allowlist_prefixes: Vec<String>,
    /// Extra repository-relative paths whose modification forces `FullVerified`.
    pub extra_full_triggers: Vec<String>,
    /// Default conftest scoping policy for `StrictImpacted`.
    pub conftest_policy: ConftestPolicy,
    /// Fail-closed policy for unmapped files.
    pub unknown_path_policy: UnknownPathPolicy,
    /// Enable symbol-level refinement under `StrictImpacted` (default: `true`).
    pub symbol_level_tia: bool,
}

impl Default for PyrnConfig {
    fn default() -> Self {
        Self {
            testpaths: vec!["tests".to_string()],
            python_files: vec!["test_*.py".to_string(), "*_test.py".to_string()],
            python_classes: vec!["Test*".to_string()],
            python_functions: vec!["test_*".to_string()],
            norecursedirs: Vec::new(),
            pytest_config_source: None,
            source_roots: Vec::new(),
            pure_autouse_guards: Vec::new(),
            pure_collection_hooks: Vec::new(),
            serial_markers: Vec::new(),
            tainted_markers: Vec::new(),
            tainted_fixtures: vec!["live_server".to_string()],
            ignore: Vec::new(),
            ignore_globs: Vec::new(),
            max_workers: None,
            worker_mem_mb: None,
            env_allowlist_prefixes: vec!["DJANGO_".to_string(), "RAY_".to_string()],
            extra_full_triggers: Vec::new(),
            conftest_policy: ConftestPolicy::SmartFixtureScoped,
            unknown_path_policy: UnknownPathPolicy::Full,
            symbol_level_tia: true,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct PyrnTomlFile {
    #[serde(default)]
    testpaths: Option<Vec<String>>,
    #[serde(default)]
    python_files: Option<Vec<String>>,
    #[serde(default)]
    python_classes: Option<Vec<String>>,
    #[serde(default)]
    python_functions: Option<Vec<String>>,
    #[serde(default)]
    norecursedirs: Option<Vec<String>>,
    #[serde(default)]
    source_roots: Option<Vec<String>>,
    #[serde(default)]
    pure_autouse_guards: Option<Vec<String>>,
    #[serde(default)]
    pure_collection_hooks: Option<Vec<String>>,
    #[serde(default)]
    serial_markers: Option<Vec<String>>,
    #[serde(default)]
    tainted_markers: Option<Vec<String>>,
    #[serde(default)]
    tainted_fixtures: Option<Vec<String>>,
    #[serde(default)]
    ignore: Option<Vec<String>>,
    #[serde(default)]
    ignore_globs: Option<Vec<String>>,
    #[serde(default)]
    max_workers: Option<usize>,
    #[serde(default)]
    worker_mem_mb: Option<u64>,
    #[serde(default)]
    env_allowlist_prefixes: Option<Vec<String>>,
    #[serde(default)]
    extra_full_triggers: Option<Vec<String>>,
    #[serde(default)]
    conftest_policy: Option<ConftestPolicy>,
    #[serde(default)]
    unknown_path_policy: Option<UnknownPathPolicy>,
    #[serde(default)]
    symbol_level_tia: Option<bool>,
    #[serde(default)]
    runner: Option<PyrnRunnerSection>,
    #[serde(default)]
    tia: Option<PyrnTiaSection>,
}

#[derive(Debug, Default, Deserialize)]
struct PyrnRunnerSection {
    #[serde(default)]
    norecursedirs: Option<Vec<String>>,
    #[serde(default)]
    pure_autouse_guards: Option<Vec<String>>,
    #[serde(default)]
    pure_collection_hooks: Option<Vec<String>>,
    #[serde(default)]
    serial_markers: Option<Vec<String>>,
    #[serde(default)]
    tainted_markers: Option<Vec<String>>,
    #[serde(default)]
    tainted_fixtures: Option<Vec<String>>,
    #[serde(default)]
    ignore: Option<Vec<String>>,
    #[serde(default)]
    ignore_globs: Option<Vec<String>>,
    #[serde(default)]
    max_workers: Option<usize>,
    #[serde(default)]
    worker_mem_mb: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct PyrnTiaSection {
    #[serde(default)]
    conftest_policy: Option<ConftestPolicy>,
    #[serde(default)]
    unknown_path_policy: Option<UnknownPathPolicy>,
    #[serde(default)]
    symbol_level_tia: Option<bool>,
    #[serde(default)]
    env_allowlist_prefixes: Option<Vec<String>>,
    #[serde(default)]
    extra_full_triggers: Option<Vec<String>>,
    #[serde(default)]
    tainted_markers: Option<Vec<String>>,
    #[serde(default)]
    tainted_fixtures: Option<Vec<String>>,
    #[serde(default)]
    source_roots: Option<Vec<String>>,
}

impl PyrnConfig {
    /// Load and merge configuration purely from a `TreeSource` following pytest's documented
    /// config precedence (`pytest.ini`, `.pytest.ini`, `pyproject.toml` `[tool.pytest.ini_options]`,
    /// `tox.ini` `[pytest]`, `setup.cfg` `[tool:pytest]`), plus `pyproject.toml` `[tool.hatch]` /
    /// `[tool.pyrn]` and `.pyrn.toml` / `pyrn.toml` overrides.
    #[must_use]
    pub fn from_tree(tree: &dyn TreeSource) -> Self {
        Self::load_with_reader(|rel| {
            tree.get(rel)
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(ToOwned::to_owned)
        })
    }

    /// Convenience helper when loading from a directory on disk (`fs` feature).
    #[cfg(feature = "fs")]
    #[must_use]
    pub fn load_from_dir(root: &std::path::Path) -> Self {
        Self::load_with_reader(|rel| std::fs::read_to_string(root.join(rel)).ok())
    }

    /// Detect the active pytest configuration file in `root` following pytest's official precedence:
    /// `pytest.ini` > `.pytest.ini` > `pyproject.toml` (`[tool.pytest.ini_options]`) >
    /// `tox.ini` (`[pytest]`) > `setup.cfg` (`[tool:pytest]`).
    #[cfg(feature = "fs")]
    #[must_use]
    pub fn detect_pytest_config_in_dir(root: &std::path::Path) -> Option<std::path::PathBuf> {
        let name = Self::detect_pytest_config_with_reader(|rel| {
            std::fs::read_to_string(root.join(rel)).ok()
        })?;
        Some(root.join(name))
    }

    /// Detect the active pytest configuration filename in a `TreeSource`.
    #[must_use]
    pub fn detect_pytest_config_in_tree(tree: &dyn TreeSource) -> Option<&'static str> {
        Self::detect_pytest_config_with_reader(|rel| {
            tree.get(rel)
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(ToOwned::to_owned)
        })
    }

    fn detect_pytest_config_with_reader<F>(mut read: F) -> Option<&'static str>
    where
        F: FnMut(&str) -> Option<String>,
    {
        if read("pytest.ini").is_some() {
            return Some("pytest.ini");
        }
        if read(".pytest.ini").is_some() {
            return Some(".pytest.ini");
        }
        if let Some(pyproj) = read("pyproject.toml")
            && pyproject_has_pytest_ini_options(&pyproj)
        {
            return Some("pyproject.toml");
        }
        if let Some(tox) = read("tox.ini")
            && parse_ini_section(&tox, "pytest").is_some()
        {
            return Some("tox.ini");
        }
        if let Some(setup_cfg) = read("setup.cfg")
            && parse_ini_section(&setup_cfg, "tool:pytest").is_some()
        {
            return Some("setup.cfg");
        }
        None
    }

    fn load_with_reader<F>(mut read: F) -> Self
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut cfg = Self::default();

        let pytest_ini = read("pytest.ini");
        let dot_pytest_ini = read(".pytest.ini");
        let pyproject_toml = read("pyproject.toml");
        let tox_ini = read("tox.ini");
        let setup_cfg = read("setup.cfg");

        // 1. Apply the single winning pytest configuration file in pytest's official precedence order.
        if let Some(ref text) = pytest_ini {
            cfg.pytest_config_source = Some("pytest.ini".to_string());
            cfg.apply_pytest_ini(text, "pytest");
        } else if let Some(ref text) = dot_pytest_ini {
            cfg.pytest_config_source = Some(".pytest.ini".to_string());
            cfg.apply_pytest_ini(text, "pytest");
        } else if let Some(ref text) = pyproject_toml
            && pyproject_has_pytest_ini_options(text)
        {
            cfg.pytest_config_source = Some("pyproject.toml".to_string());
            cfg.apply_pyproject_pytest_options(text);
        } else if let Some(ref text) = tox_ini
            && cfg.apply_pytest_ini(text, "pytest")
        {
            cfg.pytest_config_source = Some("tox.ini".to_string());
        } else if let Some(ref text) = setup_cfg
            && cfg.apply_pytest_ini(text, "tool:pytest")
        {
            cfg.pytest_config_source = Some("setup.cfg".to_string());
        }

        // 2. Always apply `[tool.hatch.build.targets.wheel]` and `[tool.pyrn]` from `pyproject.toml`
        //    without clobbering pytest options loaded from a higher-precedence `pytest.ini`/`.pytest.ini`.
        if let Some(ref text) = pyproject_toml {
            cfg.apply_pyproject_non_pytest(text);
        }

        // 3. Parse `.pyrn.toml` or `pyrn.toml` (overrides all pytest and pyproject defaults).
        for candidate in [".pyrn.toml", "pyrn.toml"] {
            if let Some(text) = read(candidate) {
                cfg.apply_pyrn_toml(&text);
            }
        }

        cfg
    }

    /// Parse `[pytest]` (for `pytest.ini` / `.pytest.ini` / `tox.ini`) or `[tool:pytest]`
    /// (for `setup.cfg`) from an INI string. Returns `true` if `section` was present.
    pub fn apply_pytest_ini(&mut self, text: &str, section: &str) -> bool {
        let Some(entries) = parse_ini_section(text, section) else {
            return false;
        };
        if let Some(raw) = entries.get("testpaths") {
            let v = split_ini_list(raw);
            if !v.is_empty() {
                self.testpaths = v;
            }
        }
        if let Some(raw) = entries.get("python_files") {
            let v = split_ini_list(raw);
            if !v.is_empty() {
                self.python_files = v;
            }
        }
        if let Some(raw) = entries.get("python_classes") {
            let v = split_ini_list(raw);
            if !v.is_empty() {
                self.python_classes = v;
            }
        }
        if let Some(raw) = entries.get("python_functions") {
            let v = split_ini_list(raw);
            if !v.is_empty() {
                self.python_functions = v;
            }
        }
        if let Some(raw) = entries.get("norecursedirs") {
            let v = split_ini_list(raw);
            if !v.is_empty() {
                self.norecursedirs = v;
            }
        }
        true
    }

    fn apply_pyproject_pytest_options(&mut self, text: &str) {
        let Ok(val) = toml::from_str::<toml::Value>(text) else {
            return;
        };
        if let Some(ini) = val
            .get("tool")
            .and_then(|t| t.get("pytest"))
            .and_then(|p| p.get("ini_options"))
        {
            if let Some(v) = extract_str_list(ini.get("testpaths")) {
                self.testpaths = v;
            }
            if let Some(v) = extract_str_list(ini.get("python_files")) {
                self.python_files = v;
            }
            if let Some(v) = extract_str_list(ini.get("python_classes")) {
                self.python_classes = v;
            }
            if let Some(v) = extract_str_list(ini.get("python_functions")) {
                self.python_functions = v;
            }
            if let Some(v) = extract_str_list(ini.get("norecursedirs")) {
                self.norecursedirs = v;
            }
        }
    }

    fn apply_pyproject_non_pytest(&mut self, text: &str) {
        let Ok(val) = toml::from_str::<toml::Value>(text) else {
            return;
        };
        if let Some(pkgs) = val
            .get("tool")
            .and_then(|t| t.get("hatch"))
            .and_then(|h| h.get("build"))
            .and_then(|b| b.get("targets"))
            .and_then(|t| t.get("wheel"))
            .and_then(|w| w.get("packages"))
            .and_then(|p| p.as_array())
        {
            for pkg in pkgs {
                if let Some(s) = pkg.as_str()
                    && let Some((prefix, _)) = s.rsplit_once('/')
                    && !self.source_roots.iter().any(|r| r == prefix)
                {
                    self.source_roots.push(prefix.to_string());
                }
            }
        }
        if let Some(tool_pyrn) = val.get("tool").and_then(|t| t.get("pyrn"))
            && let Ok(parsed) = tool_pyrn.clone().try_into::<PyrnTomlFile>()
        {
            self.merge_toml_struct(parsed);
        }
    }

    /// Parse relevant sections from a `pyproject.toml` string.
    pub fn apply_pyproject_toml(&mut self, text: &str) {
        self.apply_pyproject_pytest_options(text);
        self.apply_pyproject_non_pytest(text);
    }

    /// Parse a standalone `.pyrn.toml` / `pyrn.toml` string.
    pub fn apply_pyrn_toml(&mut self, text: &str) {
        if let Ok(parsed) = toml::from_str::<PyrnTomlFile>(text) {
            self.merge_toml_struct(parsed);
        }
    }

    fn merge_toml_struct(&mut self, parsed: PyrnTomlFile) {
        if let Some(v) = parsed.testpaths {
            self.testpaths = v;
        }
        if let Some(v) = parsed.python_files {
            self.python_files = v;
        }
        if let Some(v) = parsed.python_classes {
            self.python_classes = v;
        }
        if let Some(v) = parsed.python_functions {
            self.python_functions = v;
        }
        if let Some(v) = parsed.norecursedirs {
            self.norecursedirs = v;
        }
        if let Some(v) = parsed.source_roots {
            self.source_roots = normalize_source_roots(v);
        }
        if let Some(v) = parsed.pure_autouse_guards {
            self.pure_autouse_guards = v;
        }
        if let Some(v) = parsed.pure_collection_hooks {
            self.pure_collection_hooks = normalize_pure_collection_hooks(v);
        }
        if let Some(v) = parsed.serial_markers {
            self.serial_markers = v;
        }
        if let Some(v) = parsed.tainted_markers {
            self.tainted_markers = v;
        }
        if let Some(v) = parsed.tainted_fixtures {
            self.tainted_fixtures = v;
        }
        if let Some(v) = parsed.ignore {
            self.ignore = v;
        }
        if let Some(v) = parsed.ignore_globs {
            self.ignore_globs = v;
        }
        if let Some(v) = parsed.max_workers {
            self.max_workers = Some(v);
        }
        if let Some(v) = parsed.worker_mem_mb {
            self.worker_mem_mb = Some(v);
        }
        if let Some(v) = parsed.env_allowlist_prefixes {
            self.env_allowlist_prefixes = v;
        }
        if let Some(v) = parsed.extra_full_triggers {
            self.extra_full_triggers = v;
        }
        if let Some(v) = parsed.conftest_policy {
            self.conftest_policy = v;
        }
        if let Some(v) = parsed.unknown_path_policy {
            self.unknown_path_policy = v;
        }
        if let Some(v) = parsed.symbol_level_tia {
            self.symbol_level_tia = v;
        }
        if let Some(runner) = parsed.runner {
            if let Some(v) = runner.norecursedirs {
                self.norecursedirs = v;
            }
            if let Some(v) = runner.pure_autouse_guards {
                self.pure_autouse_guards = v;
            }
            if let Some(v) = runner.pure_collection_hooks {
                self.pure_collection_hooks = normalize_pure_collection_hooks(v);
            }
            if let Some(v) = runner.serial_markers {
                self.serial_markers = v;
            }
            if let Some(v) = runner.tainted_markers {
                self.tainted_markers = v;
            }
            if let Some(v) = runner.tainted_fixtures {
                self.tainted_fixtures = v;
            }
            if let Some(v) = runner.ignore {
                self.ignore = v;
            }
            if let Some(v) = runner.ignore_globs {
                self.ignore_globs = v;
            }
            if let Some(v) = runner.max_workers {
                self.max_workers = Some(v);
            }
            if let Some(v) = runner.worker_mem_mb {
                self.worker_mem_mb = Some(v);
            }
        }
        if let Some(tia) = parsed.tia {
            if let Some(v) = tia.conftest_policy {
                self.conftest_policy = v;
            }
            if let Some(v) = tia.unknown_path_policy {
                self.unknown_path_policy = v;
            }
            if let Some(v) = tia.symbol_level_tia {
                self.symbol_level_tia = v;
            }
            if let Some(v) = tia.env_allowlist_prefixes {
                self.env_allowlist_prefixes = v;
            }
            if let Some(v) = tia.extra_full_triggers {
                self.extra_full_triggers = v;
            }
            if let Some(v) = tia.tainted_markers {
                self.tainted_markers = v;
            }
            if let Some(v) = tia.tainted_fixtures {
                self.tainted_fixtures = v;
            }
            if let Some(v) = tia.source_roots {
                self.source_roots = normalize_source_roots(v);
            }
        }
    }

    /// Check whether a repository-relative path matches `python_files` (e.g. `test_*.py`, `*_test.py`).
    #[must_use]
    pub fn matches_test_filename(&self, rel_path: &str) -> bool {
        let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
        self.python_files
            .iter()
            .any(|pat| simple_glob_match(pat, fname))
    }

    /// Check whether a class name matches `python_classes` (pytest prefix or glob match, default `Test*`).
    #[must_use]
    pub fn matches_test_class(&self, class_name: &str) -> bool {
        self.python_classes
            .iter()
            .any(|pat| class_name.starts_with(pat) || simple_glob_match(pat, class_name))
    }

    /// Check whether a function/method name matches `python_functions` (pytest prefix or glob match, default `test_*`).
    #[must_use]
    pub fn matches_test_function(&self, fn_name: &str) -> bool {
        self.python_functions
            .iter()
            .any(|pat| fn_name.starts_with(pat) || simple_glob_match(pat, fn_name))
    }

    /// Append CLI or caller-supplied ignore paths and glob patterns without duplicates.
    pub fn extend_ignores(&mut self, ignore: &[String], ignore_globs: &[String]) {
        for raw in ignore {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !self.ignore.iter().any(|x| x == trimmed) {
                self.ignore.push(trimmed.to_owned());
            }
        }
        for raw in ignore_globs {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !self.ignore_globs.iter().any(|x| x == trimmed) {
                self.ignore_globs.push(trimmed.to_owned());
            }
        }
    }

    /// Return `true` if `rel_path` matches any configured `ignore` path/directory or `ignore_globs` pattern.
    #[must_use]
    pub fn is_ignored(&self, rel_path: &str) -> bool {
        if self.ignore.is_empty() && self.ignore_globs.is_empty() {
            return false;
        }
        let norm = normalize_ignore_path(rel_path);
        if norm.is_empty() {
            return false;
        }
        for raw in &self.ignore {
            let ign = normalize_ignore_path(raw);
            if ign.is_empty() {
                continue;
            }
            if norm == ign || norm.starts_with(&format!("{ign}/")) {
                return true;
            }
        }
        let fname = norm.rsplit('/').next().unwrap_or(&norm);
        for raw in &self.ignore_globs {
            let glob = normalize_ignore_path(raw);
            if glob.is_empty() {
                continue;
            }
            if simple_glob_match(&glob, &norm) {
                return true;
            }
            if let Some(rest) = glob.strip_prefix("**/")
                && simple_glob_match(rest, &norm)
            {
                return true;
            }
            if !glob.contains('/')
                && (simple_glob_match(&glob, fname)
                    || norm.split('/').any(|seg| simple_glob_match(&glob, seg)))
            {
                return true;
            }
        }
        false
    }

    /// Return `true` if a directory name or relative directory path matches configured `norecursedirs`.
    #[must_use]
    pub fn is_norecursedir(&self, dir_name: &str, rel_dir: Option<&str>) -> bool {
        if self.norecursedirs.is_empty() {
            return false;
        }
        let norm_rel = rel_dir.map(normalize_ignore_path);
        for raw in &self.norecursedirs {
            let pat = normalize_ignore_path(raw);
            if pat.is_empty() {
                continue;
            }
            if pat.contains('/') {
                if let Some(ref rel) = norm_rel
                    && simple_glob_match(&pat, rel)
                {
                    return true;
                }
            } else if simple_glob_match(&pat, dir_name) {
                return true;
            }
        }
        false
    }

    /// Return `true` if any parent directory of `rel_path` matches configured `norecursedirs`.
    #[must_use]
    pub fn has_norecursedir_ancestor(&self, rel_path: &str) -> bool {
        if self.norecursedirs.is_empty() {
            return false;
        }
        let norm = normalize_ignore_path(rel_path);
        let segments: Vec<&str> = norm.split('/').collect();
        if segments.len() <= 1 {
            return false;
        }
        let mut prefix = String::new();
        for seg in &segments[..segments.len() - 1] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if self.is_norecursedir(seg, Some(&prefix)) {
                return true;
            }
        }
        false
    }
}

fn pyproject_has_pytest_ini_options(text: &str) -> bool {
    let Ok(val) = toml::from_str::<toml::Value>(text) else {
        return false;
    };
    val.get("tool")
        .and_then(|t| t.get("pytest"))
        .and_then(|p| p.get("ini_options"))
        .is_some()
}

/// Zero-dependency INI section parser matching pytest/`iniconfig` conventions:
/// - Matches `[section]` headers (exact trimmed name).
/// - Supports `key = value` and `key: value` delimiters.
/// - Supports indented multiline continuations and `#` / `;` comments.
fn parse_ini_section(text: &str, target_section: &str) -> Option<BTreeMap<String, String>> {
    let cleaned = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut found_section = false;
    let mut in_target = false;
    let mut active_key: Option<String> = None;
    let mut entries: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in cleaned.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        let is_indented = line.starts_with(' ') || line.starts_with('\t');
        if !is_indented && trimmed.starts_with('[') && trimmed.ends_with(']') {
            let name = trimmed[1..trimmed.len() - 1].trim();
            in_target = name == target_section;
            if in_target {
                found_section = true;
            }
            active_key = None;
            continue;
        }

        if !in_target {
            continue;
        }

        if is_indented {
            if let Some(ref key) = active_key
                && let Some(val) = entries.get_mut(key)
            {
                if !val.is_empty() {
                    val.push('\n');
                }
                val.push_str(trimmed);
            }
            continue;
        }

        let split_idx = line
            .find(['=', ':'])
            .filter(|&i| !line[..i].trim().is_empty());
        if let Some(idx) = split_idx {
            let key = line[..idx].trim().to_ascii_lowercase();
            let val = line[idx + 1..].trim().to_owned();
            entries.insert(key.clone(), val);
            active_key = Some(key);
        } else {
            active_key = None;
        }
    }

    found_section.then_some(entries)
}

fn split_ini_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in raw.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => cur.push(ch),
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
            }
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn normalize_source_roots(raw: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        let norm = normalize_ignore_path(&item);
        let trimmed = norm.trim_matches('/');
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

fn normalize_pure_collection_hooks(raw: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        let norm = normalize_ignore_path(&item);
        if norm.starts_with('/') || norm.contains(':') {
            continue;
        }
        let mut parts = Vec::new();
        let mut invalid = false;
        for seg in norm.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                invalid = true;
                break;
            }
            parts.push(seg);
        }
        if invalid || parts.is_empty() {
            continue;
        }
        let clean = parts.join("/");
        if !out.iter().any(|existing| existing == &clean) {
            out.push(clean);
        }
    }
    out.sort();
    out
}

fn normalize_ignore_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_owned();
    }
    while s.ends_with('/') && s.len() > 1 {
        s.pop();
    }
    if s == "." { String::new() } else { s }
}

fn extract_str_list(val: Option<&toml::Value>) -> Option<Vec<String>> {
    match val? {
        toml::Value::Array(arr) => {
            let items: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect();
            if items.is_empty() { None } else { Some(items) }
        }
        toml::Value::String(s) => {
            let items: Vec<String> = s.split_whitespace().map(ToOwned::to_owned).collect();
            if items.is_empty() { None } else { Some(items) }
        }
        _ => None,
    }
}

/// Simple wildcard (`*` and `?`) matcher for pytest `python_files`/`python_classes`/`python_functions`.
#[must_use]
pub fn simple_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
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
