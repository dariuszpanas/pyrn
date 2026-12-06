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
    /// Test root directories (default: repository root `["."]`, matching pytest).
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
    /// Optional `DJANGO_SETTINGS_MODULE` dotted module path extracted from pytest configuration
    /// (`pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `pyproject.toml`
    /// `[tool.pytest]` / `[tool.pytest.ini_options]`, `tox.ini` `[pytest]`, `setup.cfg`
    /// `[tool:pytest]`) or `.pyrn.toml` / `pyrn.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub django_settings_module: Option<String>,
    /// Python package source roots (e.g., `["src"]`, configured via `.pyrn.toml` / `[tool.pyrn]`,
    /// extracted from hatch, or auto-detected).
    pub source_roots: Vec<String>,
    /// Named setuptools `[tool.setuptools.package-dir]` aliases mapping dotted package name
    /// (e.g. `"myalias"`) to repository-relative directory (e.g. `"custom_code"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub package_dir_aliases: BTreeMap<String, String>,
    /// Non-empty when `.pyrn.toml`, `pyrn.toml`, or `[tool.pyrn]` failed to parse cleanly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_errors: Vec<String>,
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
    /// Repository-relative paths (files or directories) extracted from pytest config `addopts`
    /// `--ignore` flags. Excluded from test collection/discovery only (edits and deletions still
    /// participate in TIA dynamic-import, fail-closed unknown-path, and Django detection checks).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pytest_ignore: Vec<String>,
    /// Glob patterns extracted from pytest config `addopts` `--ignore-glob` flags.
    /// Excluded from test collection/discovery only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pytest_ignore_globs: Vec<String>,
    /// Positional collection target paths extracted from pytest config `addopts` (e.g.
    /// `addopts = --ignore=tests tests`, `tests/test_ok.py::test_fn`, `-- -dash`, or `--pyargs`
    /// dotted module targets). Treated strictly as additional initial-path exemptions when
    /// evaluating `pytest_ignore` / `pytest_ignore_globs` (matching pytest's `isinitpath`),
    /// without replacing `testpaths` so unknown plugin option values stay fail-safe.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pytest_addopts_roots: Vec<String>,
    /// Repository-relative paths or glob patterns excluded from TIA impact triggering
    /// (edits or deletions matching these patterns never trigger tests or fail-closed fallbacks).
    #[serde(default)]
    pub tia_exclude: Vec<String>,
    /// Repository-relative module paths, dotted module names, or globs exempted from broad
    /// `dynamic_import_suspect` / `deleted_dynamic_import_suspect` fan-out (static imports,
    /// dynamic traces, and asset edges remain active).
    #[serde(default)]
    pub exempt_dynamic_imports: Vec<String>,
    /// Optional hard cap on worker count (`[runner].max_workers` or top-level `max_workers`).
    pub max_workers: Option<usize>,
    /// Estimated per-worker memory budget in MiB for container OOM protection (default 300 MiB).
    pub worker_mem_mb: Option<u64>,
    /// Environment variable prefixes/keys always hashed into the cache key (default: `["DJANGO_"]`).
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

/// Standard `pytest` default `norecursedirs` patterns.
pub const DEFAULT_NORECURSEDIRS: &[&str] = &[
    "*.egg",
    ".*",
    "_darcs",
    "build",
    "CVS",
    "dist",
    "node_modules",
    "venv",
    "{arch}",
];

impl Default for PyrnConfig {
    fn default() -> Self {
        Self {
            testpaths: vec![".".to_string()],
            python_files: vec!["test_*.py".to_string(), "*_test.py".to_string()],
            python_classes: vec!["Test*".to_string()],
            python_functions: vec!["test_*".to_string()],
            norecursedirs: DEFAULT_NORECURSEDIRS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            pytest_config_source: None,
            django_settings_module: None,
            source_roots: Vec::new(),
            package_dir_aliases: BTreeMap::new(),
            config_errors: Vec::new(),
            pure_autouse_guards: Vec::new(),
            pure_collection_hooks: Vec::new(),
            serial_markers: Vec::new(),
            tainted_markers: Vec::new(),
            tainted_fixtures: vec!["live_server".to_string()],
            ignore: Vec::new(),
            ignore_globs: Vec::new(),
            pytest_ignore: Vec::new(),
            pytest_ignore_globs: Vec::new(),
            pytest_addopts_roots: Vec::new(),
            tia_exclude: Vec::new(),
            exempt_dynamic_imports: Vec::new(),
            max_workers: None,
            worker_mem_mb: None,
            env_allowlist_prefixes: vec!["DJANGO_".to_string()],
            extra_full_triggers: Vec::new(),
            conftest_policy: ConftestPolicy::SmartFixtureScoped,
            unknown_path_policy: UnknownPathPolicy::Full,
            symbol_level_tia: true,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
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
    django_settings_module: Option<String>,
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
    tia_exclude: Option<Vec<String>>,
    #[serde(default)]
    exempt_dynamic_imports: Option<Vec<String>>,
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
    #[serde(default)]
    django_settings_module: Option<String>,
    #[serde(default)]
    tia_exclude: Option<Vec<String>>,
    #[serde(default)]
    exempt_dynamic_imports: Option<Vec<String>>,
}

impl PyrnConfig {
    /// Load and merge configuration purely from a `TreeSource` following pytest's documented
    /// config precedence (`pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`,
    /// `pyproject.toml` `[tool.pytest]` / `[tool.pytest.ini_options]`, `tox.ini` `[pytest]`,
    /// `setup.cfg` `[tool:pytest]`), plus `pyproject.toml` `[tool.hatch]` / `[tool.setuptools]` /
    /// `[tool.poetry]` / `[tool.pyrn]` and `.pyrn.toml` / `pyrn.toml` overrides.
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

    /// Strict variant of [`Self::from_tree`] that fails loudly when `.pyrn.toml`, `pyrn.toml`,
    /// or `pyproject.toml` `[tool.pyrn]` has invalid syntax, wrong value types, or unknown keys.
    pub fn try_from_tree(tree: &dyn TreeSource) -> anyhow::Result<Self> {
        let cfg = Self::from_tree(tree);
        if !cfg.config_errors.is_empty() {
            anyhow::bail!(
                "invalid pyrn configuration: {}",
                cfg.config_errors.join("; ")
            );
        }
        Ok(cfg)
    }

    /// Strict variant of [`Self::load_from_dir`] that returns an error when `.pyrn.toml`,
    /// `pyrn.toml`, or `pyproject.toml` `[tool.pyrn]` fails to parse (`fs` feature).
    #[cfg(feature = "fs")]
    pub fn try_load_from_dir(root: &std::path::Path) -> anyhow::Result<Self> {
        let cfg = Self::load_from_dir(root);
        if !cfg.config_errors.is_empty() {
            anyhow::bail!(
                "invalid pyrn configuration: {}",
                cfg.config_errors.join("; ")
            );
        }
        Ok(cfg)
    }

    /// Detect the active pytest configuration file in `root` following pytest's official precedence:
    /// `pytest.toml` > `.pytest.toml` > `pytest.ini` > `.pytest.ini` > `pyproject.toml`
    /// (`[tool.pytest]` / `[tool.pytest.ini_options]`) > `tox.ini` (`[pytest]`) >
    /// `setup.cfg` (`[tool:pytest]`).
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
        if read("pytest.toml").is_some() {
            return Some("pytest.toml");
        }
        if read(".pytest.toml").is_some() {
            return Some(".pytest.toml");
        }
        if read("pytest.ini").is_some() {
            return Some("pytest.ini");
        }
        if read(".pytest.ini").is_some() {
            return Some(".pytest.ini");
        }
        if let Some(pyproj) = read("pyproject.toml")
            && pyproject_has_pytest_config(&pyproj)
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
        let mut explicit_testpaths = false;

        let pytest_toml = read("pytest.toml");
        let dot_pytest_toml = read(".pytest.toml");
        let pytest_ini = read("pytest.ini");
        let dot_pytest_ini = read(".pytest.ini");
        let pyproject_toml = read("pyproject.toml");
        let tox_ini = read("tox.ini");
        let setup_cfg = read("setup.cfg");

        // 1. Apply the single winning pytest configuration file in pytest's official precedence order.
        if let Some(ref text) = pytest_toml {
            cfg.pytest_config_source = Some("pytest.toml".to_string());
            explicit_testpaths |= cfg.apply_pytest_toml_file(text);
        } else if let Some(ref text) = dot_pytest_toml {
            cfg.pytest_config_source = Some(".pytest.toml".to_string());
            explicit_testpaths |= cfg.apply_pytest_toml_file(text);
        } else if let Some(ref text) = pytest_ini {
            cfg.pytest_config_source = Some("pytest.ini".to_string());
            explicit_testpaths |= cfg.apply_pytest_ini_tracking(text, "pytest").1;
        } else if let Some(ref text) = dot_pytest_ini {
            cfg.pytest_config_source = Some(".pytest.ini".to_string());
            explicit_testpaths |= cfg.apply_pytest_ini_tracking(text, "pytest").1;
        } else if let Some(ref text) = pyproject_toml
            && pyproject_has_pytest_config(text)
        {
            cfg.pytest_config_source = Some("pyproject.toml".to_string());
            explicit_testpaths |= cfg.apply_pyproject_pytest_options_tracking(text);
        } else if let Some(ref text) = tox_ini
            && parse_ini_section(text, "pytest").is_some()
        {
            let (_, set_tp) = cfg.apply_pytest_ini_tracking(text, "pytest");
            cfg.pytest_config_source = Some("tox.ini".to_string());
            explicit_testpaths |= set_tp;
        } else if let Some(ref text) = setup_cfg
            && parse_ini_section(text, "tool:pytest").is_some()
        {
            let (_, set_tp) = cfg.apply_pytest_ini_tracking(text, "tool:pytest");
            cfg.pytest_config_source = Some("setup.cfg".to_string());
            explicit_testpaths |= set_tp;
        }

        // 2. Always apply `[tool.hatch.build.targets.wheel]`, `[tool.setuptools*]`,
        //    `[tool.poetry]`, and `[tool.pyrn]` from `pyproject.toml` without clobbering pytest
        //    options loaded from a higher-precedence `pytest.toml`/`pytest.ini`/`.pytest.ini`.
        if let Some(ref text) = pyproject_toml {
            explicit_testpaths |= cfg.apply_pyproject_non_pytest_tracking(text);
        }

        // 3. Parse `pyrn.toml` then `.pyrn.toml` so `.pyrn.toml` deterministically takes
        //    precedence over `pyrn.toml` (matching `discovery.rs`), overriding pytest/pyproject.
        for candidate in ["pyrn.toml", ".pyrn.toml"] {
            if let Some(text) = read(candidate) {
                match toml::from_str::<PyrnTomlFile>(&text) {
                    Ok(parsed) => {
                        if parsed.testpaths.is_some() {
                            explicit_testpaths = true;
                        }
                        cfg.merge_toml_struct(parsed);
                    }
                    Err(err) => {
                        let msg = format!("{candidate}: {err}");
                        eprintln!("pyrn warning: failed to parse {msg}");
                        cfg.config_errors.push(msg);
                    }
                }
            }
        }

        // 4. With no explicit testpaths, pytest searches the invocation root even
        //    when a tests/ directory also exists. Never infer a collection boundary
        //    from the presence of that conventional directory name.
        if !explicit_testpaths {
            cfg.testpaths = vec![".".to_string()];
        }

        cfg
    }

    fn push_source_root(&mut self, raw: &str) {
        let norm = normalize_ignore_path(raw);
        let trimmed = norm.trim_matches('/');
        if !trimmed.is_empty() && !self.source_roots.iter().any(|r| r == trimmed) {
            self.source_roots.push(trimmed.to_owned());
        }
    }

    /// Parse `[pytest]` (for `pytest.ini` / `.pytest.ini` / `tox.ini`) or `[tool:pytest]`
    /// (for `setup.cfg`) from an INI string. Returns `true` if `section` was present.
    pub fn apply_pytest_ini(&mut self, text: &str, section: &str) -> bool {
        self.apply_pytest_ini_tracking(text, section).0
    }

    fn apply_pytest_ini_tracking(&mut self, text: &str, section: &str) -> (bool, bool) {
        let Some(entries) = parse_ini_section(text, section) else {
            return (false, false);
        };
        let mut set_testpaths = false;
        if let Some(raw) = entries.get("testpaths") {
            let v = split_ini_list(raw);
            if !v.is_empty() {
                self.testpaths = v;
                set_testpaths = true;
            }
        }
        if let Some(raw) = entries.get("python_files") {
            self.python_files = split_ini_list(raw);
        }
        if let Some(raw) = entries.get("python_classes") {
            self.python_classes = split_ini_list(raw);
        }
        if let Some(raw) = entries.get("python_functions") {
            self.python_functions = split_ini_list(raw);
        }
        if let Some(raw) = entries.get("norecursedirs") {
            self.norecursedirs = split_ini_list(raw);
        }
        if let Some(raw) = entries.get("pythonpath") {
            for p in split_ini_list(raw) {
                self.push_source_root(&p);
            }
        }
        if let Some(raw) = entries.get("django_settings_module")
            && let Some(dsm) = clean_ini_scalar(raw)
        {
            self.django_settings_module = Some(dsm);
        }
        if self.django_settings_module.is_none()
            && let Some(raw) = entries.get("env")
            && let Some(dsm) = extract_django_settings_from_env_lines(raw.lines())
        {
            self.django_settings_module = Some(dsm);
        }
        if let Some(raw) = entries.get("addopts") {
            let args = split_addopts_args(raw);
            self.apply_addopts_args(&args);
        }
        (true, set_testpaths)
    }

    fn apply_addopts_args(&mut self, args: &[String]) {
        if let Some(dsm) = extract_django_settings_from_args(args) {
            self.django_settings_module = Some(dsm);
        }
        let (ignores, ignore_globs, addopts_roots) = extract_addopts_ignore_rules(args);
        self.pytest_ignore = ignores;
        self.pytest_ignore_globs = ignore_globs;
        self.pytest_addopts_roots = addopts_roots;
    }

    fn apply_pytest_toml_table(&mut self, tbl: &toml::Value, apply_addopts: bool) -> bool {
        let mut set_testpaths = false;
        if let Some(v) = extract_str_list(tbl.get("testpaths")) {
            self.testpaths = v;
            set_testpaths = true;
        }
        if let Some(v) = extract_str_list_allow_empty(tbl.get("python_files")) {
            self.python_files = v;
        }
        if let Some(v) = extract_str_list_allow_empty(tbl.get("python_classes")) {
            self.python_classes = v;
        }
        if let Some(v) = extract_str_list_allow_empty(tbl.get("python_functions")) {
            self.python_functions = v;
        }
        if let Some(v) = extract_str_list_allow_empty(tbl.get("norecursedirs")) {
            self.norecursedirs = v;
        }
        if let Some(v) = extract_str_list(tbl.get("pythonpath")) {
            for p in v {
                self.push_source_root(&p);
            }
        }
        if let Some(map) = tbl.as_table() {
            let direct = map
                .get("DJANGO_SETTINGS_MODULE")
                .and_then(toml::Value::as_str)
                .and_then(clean_settings_module_value)
                .or_else(|| {
                    map.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("django_settings_module"))
                        .and_then(|(_, v)| v.as_str())
                        .and_then(clean_settings_module_value)
                });
            if let Some(dsm) = direct {
                self.django_settings_module = Some(dsm);
            }
        }
        if self.django_settings_module.is_none()
            && let Some(env_val) = tbl.get("env")
        {
            let from_env = if let Some(env_tbl) = env_val.as_table() {
                env_tbl
                    .get("DJANGO_SETTINGS_MODULE")
                    .and_then(toml::Value::as_str)
                    .and_then(clean_settings_module_value)
                    .or_else(|| {
                        env_tbl
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("DJANGO_SETTINGS_MODULE"))
                            .and_then(|(_, v)| v.as_str())
                            .and_then(clean_settings_module_value)
                    })
            } else {
                extract_str_list(Some(env_val)).and_then(|items| {
                    extract_django_settings_from_env_lines(items.iter().map(String::as_str))
                })
            };
            if let Some(dsm) = from_env {
                self.django_settings_module = Some(dsm);
            }
        }
        if apply_addopts && let Some(addopts_val) = tbl.get("addopts") {
            let args = extract_toml_addopts_args(addopts_val);
            self.apply_addopts_args(&args);
        }
        set_testpaths
    }

    fn apply_pytest_toml_file(&mut self, text: &str) -> bool {
        let Ok(val) = toml::from_str::<toml::Value>(text) else {
            return false;
        };
        if let Some(tbl) = val.get("pytest") {
            return self.apply_pytest_toml_table(tbl, true);
        }
        false
    }

    fn apply_pyproject_pytest_options_tracking(&mut self, text: &str) -> bool {
        let Ok(val) = toml::from_str::<toml::Value>(text) else {
            return false;
        };
        let mut set_testpaths = false;
        if let Some(pytest_tbl) = val.get("tool").and_then(|t| t.get("pytest")) {
            let native_has_keys = pytest_tbl
                .as_table()
                .is_some_and(|t| t.keys().any(|k| k != "ini_options"));
            let native_has_addopts = pytest_tbl.get("addopts").is_some();
            if let Some(ini) = pytest_tbl.get("ini_options") {
                set_testpaths |= self.apply_pytest_toml_table(ini, !native_has_addopts);
            }
            if native_has_keys {
                set_testpaths |= self.apply_pytest_toml_table(pytest_tbl, true);
            }
        }
        set_testpaths
    }

    fn apply_pyproject_non_pytest_tracking(&mut self, text: &str) -> bool {
        let val = match toml::from_str::<toml::Value>(text) {
            Ok(v) => v,
            Err(err) => {
                if text.contains("tool.pyrn") {
                    let msg = format!("pyproject.toml: {err}");
                    eprintln!("pyrn warning: failed to parse {msg}");
                    self.config_errors.push(msg);
                }
                return false;
            }
        };
        // Hatch `[tool.hatch.build.targets.wheel].packages`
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
                {
                    self.push_source_root(prefix);
                }
            }
        }
        // Setuptools `[tool.setuptools.packages.find].where` and `[tool.setuptools.package-dir]`
        if let Some(st) = val.get("tool").and_then(|t| t.get("setuptools")) {
            if let Some(where_roots) = extract_str_list(
                st.get("packages")
                    .and_then(|p| p.get("find"))
                    .and_then(|f| f.get("where")),
            ) {
                for r in where_roots {
                    self.push_source_root(&r);
                }
            }
            if let Some(pkg_dir) = st.get("package-dir").and_then(toml::Value::as_table) {
                for (pkg_name, dir_val) in pkg_dir {
                    let Some(dir_str) = dir_val.as_str() else {
                        continue;
                    };
                    let pkg_trimmed = pkg_name.trim();
                    if pkg_trimmed.is_empty() {
                        self.push_source_root(dir_str);
                    } else {
                        let norm_dir = normalize_ignore_path(dir_str).trim_matches('/').to_owned();
                        if !norm_dir.is_empty() {
                            self.package_dir_aliases
                                .insert(pkg_trimmed.to_owned(), norm_dir);
                        }
                    }
                }
            }
        }
        // Poetry `[tool.poetry].packages = [{ include = "...", from = "src" }]`
        if let Some(pkgs) = val
            .get("tool")
            .and_then(|t| t.get("poetry"))
            .and_then(|p| p.get("packages"))
            .and_then(|p| p.as_array())
        {
            for pkg in pkgs {
                if let Some(from_dir) = pkg.get("from").and_then(toml::Value::as_str) {
                    self.push_source_root(from_dir);
                }
            }
        }
        let mut set_testpaths = false;
        if let Some(tool_pyrn) = val.get("tool").and_then(|t| t.get("pyrn")) {
            match tool_pyrn.clone().try_into::<PyrnTomlFile>() {
                Ok(parsed) => {
                    if parsed.testpaths.is_some() {
                        set_testpaths = true;
                    }
                    self.merge_toml_struct(parsed);
                }
                Err(err) => {
                    let msg = format!("pyproject.toml [tool.pyrn]: {err}");
                    eprintln!("pyrn warning: failed to parse {msg}");
                    self.config_errors.push(msg);
                }
            }
        }
        set_testpaths
    }

    /// Parse relevant sections from a `pyproject.toml` string.
    pub fn apply_pyproject_toml(&mut self, text: &str) {
        self.apply_pyproject_pytest_options_tracking(text);
        self.apply_pyproject_non_pytest_tracking(text);
    }

    /// Parse a standalone `.pyrn.toml` / `pyrn.toml` string.
    pub fn apply_pyrn_toml(&mut self, text: &str) {
        match toml::from_str::<PyrnTomlFile>(text) {
            Ok(parsed) => self.merge_toml_struct(parsed),
            Err(err) => {
                let msg = format!(".pyrn.toml: {err}");
                eprintln!("pyrn warning: failed to parse {msg}");
                self.config_errors.push(msg);
            }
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
        if let Some(v) = parsed
            .django_settings_module
            .as_deref()
            .and_then(clean_settings_module_value)
        {
            self.django_settings_module = Some(v);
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
        if let Some(v) = parsed.tia_exclude {
            self.tia_exclude = v;
        }
        if let Some(v) = parsed.exempt_dynamic_imports {
            self.exempt_dynamic_imports = v;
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
            if let Some(v) = tia
                .django_settings_module
                .as_deref()
                .and_then(clean_settings_module_value)
            {
                self.django_settings_module = Some(v);
            }
            if let Some(v) = tia.tia_exclude {
                self.tia_exclude = v;
            }
            if let Some(v) = tia.exempt_dynamic_imports {
                self.exempt_dynamic_imports = v;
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

    /// Append CLI or caller-supplied `tia_exclude` and `exempt_dynamic_imports` patterns without duplicates.
    pub fn extend_tia_exclusions(
        &mut self,
        tia_exclude: &[String],
        exempt_dynamic_imports: &[String],
    ) {
        for raw in tia_exclude {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !self.tia_exclude.iter().any(|x| x == trimmed) {
                self.tia_exclude.push(trimmed.to_owned());
            }
        }
        for raw in exempt_dynamic_imports {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !self.exempt_dynamic_imports.iter().any(|x| x == trimmed) {
                self.exempt_dynamic_imports.push(trimmed.to_owned());
            }
        }
    }

    /// Return `true` if `rel_path` matches any configured `tia_exclude` path, directory, or glob.
    #[must_use]
    pub fn is_tia_excluded(&self, rel_path: &str) -> bool {
        if self.tia_exclude.is_empty() {
            return false;
        }
        let norm = normalize_ignore_path(rel_path);
        if norm.is_empty() {
            return false;
        }
        self.tia_exclude
            .iter()
            .any(|pat| matches_path_or_glob(&norm, pat))
    }

    /// Return `true` if a module (identified by repo-relative `rel_path` and optional dotted
    /// `module_name`) matches any configured `exempt_dynamic_imports` entry.
    #[must_use]
    pub fn is_dynamic_import_exempt(&self, rel_path: &str, module_name: Option<&str>) -> bool {
        if self.exempt_dynamic_imports.is_empty() {
            return false;
        }
        let norm = normalize_ignore_path(rel_path);
        for raw in &self.exempt_dynamic_imports {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !norm.is_empty() && matches_path_or_glob(&norm, trimmed) {
                return true;
            }
            if let Some(mod_name) = module_name
                && !trimmed.contains('/')
                && !trimmed.contains('\\')
            {
                let mod_pat = trimmed.trim_end_matches('.');
                if mod_pat.is_empty() {
                    continue;
                }
                if mod_pat.contains('*') || mod_pat.contains('?') {
                    if simple_glob_match(mod_pat, mod_name) {
                        return true;
                    }
                } else if mod_name == mod_pat || mod_name.starts_with(&format!("{mod_pat}.")) {
                    return true;
                }
            }
        }
        false
    }

    /// Return `true` if `rel_path` matches any configured `ignore` path/directory or `ignore_globs` pattern.
    #[must_use]
    pub fn is_ignored(&self, rel_path: &str) -> bool {
        matches_ignore_lists(rel_path, &self.ignore, &self.ignore_globs)
    }

    /// Return `true` if `rel_path` is excluded from test discovery/collection by either explicit
    /// `pyrn` ignore rules (`ignore` / `ignore_globs`) or pytest config `addopts`
    /// (`pytest_ignore` / `pytest_ignore_globs`) relative to configured `self.testpaths` roots.
    ///
    /// Unlike [`Self::is_ignored`], pytest `addopts` `--ignore` / `--ignore-glob` entries only
    /// exclude files/directories from test collection, match root-relative paths using Python
    /// `fnmatch` semantics (no recursive basename fallback), exempt initial collection roots
    /// configured via `testpaths`, and do not exempt modified or deleted modules from TIA
    /// dynamic-import fan-out, fail-closed `unknown_path_policy = "full"` checks, or Django
    /// project detection.
    #[must_use]
    pub fn is_collection_ignored(&self, rel_path: &str) -> bool {
        self.is_collection_ignored_below(rel_path, &self.testpaths)
    }

    /// Return `true` if `rel_path` is excluded from test discovery/collection by either explicit
    /// `pyrn` ignore rules (`ignore` / `ignore_globs`, never exempted by roots) or pytest config
    /// `addopts` (`pytest_ignore` / `pytest_ignore_globs`) strictly below `collection_roots`.
    ///
    /// Mirrors pytest's `Dir.collect` + `pytest_ignore_collect`: initial collection roots (both
    /// explicit CLI targets and configured `testpaths` entries) and their ancestor directories
    /// bypass `--ignore` / `--ignore-glob`, while every descendant subdirectory and file strictly
    /// below a matching root is tested against root-relative `--ignore` paths and `fnmatch`
    /// `--ignore-glob` patterns. When multiple roots cover `rel_path`, it stays collected if at
    /// least one root reaches it without hitting an ignored prefix (fail-closed superset).
    #[must_use]
    pub fn is_collection_ignored_below(&self, rel_path: &str, collection_roots: &[String]) -> bool {
        self.is_collection_ignored_below_for_platform(rel_path, collection_roots, cfg!(windows))
    }

    /// Deterministic platform-parameterized variant of [`Self::is_collection_ignored_below`].
    ///
    /// When `windows_paths` is `true`, pytest ignores treat `\` as a path separator, reject
    /// Windows drive-prefixed paths, and apply `ntpath.normcase` folding (`/` -> `\` and
    /// `.to_lowercase()`) before matching. When `false` (POSIX), backslashes are preserved as
    /// literal filename characters and matching is case-sensitive.
    #[must_use]
    pub fn is_collection_ignored_below_for_platform(
        &self,
        rel_path: &str,
        collection_roots: &[String],
        windows_paths: bool,
    ) -> bool {
        self.is_ignored(rel_path)
            || self.is_pytest_ignored_below_roots(rel_path, collection_roots, windows_paths)
    }

    /// Return `true` if `rel_path` matches pytest config `addopts` (`pytest_ignore` /
    /// `pytest_ignore_globs`) while traversing strictly below an optional initial collection root
    /// `explicit_root` (an explicit CLI target or configured `testpaths` entry).
    ///
    /// Matches pytest 9 semantics: `explicit_root` itself and its ancestors bypass `--ignore` and
    /// `--ignore-glob` checks, while every descendant directory and file strictly below
    /// `explicit_root` is matched against root-relative `--ignore` paths and Python `fnmatch`
    /// `--ignore-glob` patterns (where `*` matches `/` and there is no basename fallback; on
    /// Windows, `\` acts as a path separator and both path and pattern are `normcase`-folded).
    #[must_use]
    pub fn is_pytest_ignored_below(&self, rel_path: &str, explicit_root: Option<&str>) -> bool {
        self.is_pytest_ignored_below_for_platform(rel_path, explicit_root, cfg!(windows))
    }

    /// Deterministic platform-parameterized variant of [`Self::is_pytest_ignored_below`].
    ///
    /// Considers both `explicit_root` and any positional initial collection targets recorded in
    /// `self.pytest_addopts_roots` (returning `false` if any matching root reaches `rel_path`
    /// without hitting an ignored prefix).
    #[must_use]
    pub fn is_pytest_ignored_below_for_platform(
        &self,
        rel_path: &str,
        explicit_root: Option<&str>,
        windows_paths: bool,
    ) -> bool {
        if self.pytest_ignore.is_empty() && self.pytest_ignore_globs.is_empty() {
            return false;
        }
        let NormalizedPytestPath::Relative(norm) =
            classify_pytest_rel_path(rel_path, windows_paths)
        else {
            return false;
        };
        let segments: Vec<&str> = norm.split('/').collect();
        let primary_ignored = match explicit_root {
            Some(root) => self
                .is_pytest_ignored_for_root(&norm, &segments, root, windows_paths)
                .unwrap_or_else(|| self.is_pytest_ignored_from_depth(&segments, 0, windows_paths)),
            None => self.is_pytest_ignored_from_depth(&segments, 0, windows_paths),
        };
        if !primary_ignored {
            return false;
        }
        for addopts_root in &self.pytest_addopts_roots {
            if self.is_pytest_ignored_for_root(&norm, &segments, addopts_root, windows_paths)
                == Some(false)
            {
                return false;
            }
        }
        true
    }

    /// Return `true` if directory `rel_dir` can be safely pruned during recursive collection below
    /// `explicit_root` under `pytest_ignore` / `pytest_ignore_globs`.
    ///
    /// Mirrors pytest's `Dir.collect` (`if not session.isinitpath(path, with_parents=True)`):
    /// directories equal to or strict ancestors of any `self.pytest_addopts_roots` target are never
    /// pruned so traversal can still reach the exempt nested target while sibling files outside
    /// that target remain ignored by [`Self::is_pytest_ignored_below`].
    #[must_use]
    pub fn is_pytest_dir_ignored_below(&self, rel_dir: &str, explicit_root: Option<&str>) -> bool {
        self.is_pytest_dir_ignored_below_for_platform(rel_dir, explicit_root, cfg!(windows))
    }

    /// Deterministic platform-parameterized variant of [`Self::is_pytest_dir_ignored_below`].
    #[must_use]
    pub fn is_pytest_dir_ignored_below_for_platform(
        &self,
        rel_dir: &str,
        explicit_root: Option<&str>,
        windows_paths: bool,
    ) -> bool {
        if self.pytest_ignore.is_empty() && self.pytest_ignore_globs.is_empty() {
            return false;
        }
        let NormalizedPytestPath::Relative(dir_norm) =
            classify_pytest_rel_path(rel_dir, windows_paths)
        else {
            return false;
        };
        if self.is_addopts_root_or_ancestor(&dir_norm, windows_paths) {
            return false;
        }
        self.is_pytest_ignored_below_for_platform(rel_dir, explicit_root, windows_paths)
    }

    fn is_addopts_root_or_ancestor(&self, dir_norm: &str, windows_paths: bool) -> bool {
        if self.pytest_addopts_roots.is_empty() {
            return false;
        }
        let dir_lc = windows_paths.then(|| dir_norm.to_lowercase());
        for raw_root in &self.pytest_addopts_roots {
            let NormalizedPytestPath::Relative(root_norm) =
                classify_pytest_rel_path(raw_root, windows_paths)
            else {
                continue;
            };
            let hit = match dir_lc.as_deref() {
                Some(dlc) => {
                    let rlc = root_norm.to_lowercase();
                    rlc == dlc || rlc.strip_prefix(dlc).is_some_and(|r| r.starts_with('/'))
                }
                None => {
                    root_norm == dir_norm
                        || root_norm
                            .strip_prefix(dir_norm)
                            .is_some_and(|r| r.starts_with('/'))
                }
            };
            if hit {
                return true;
            }
        }
        false
    }

    fn is_pytest_ignored_below_roots(
        &self,
        rel_path: &str,
        collection_roots: &[String],
        windows_paths: bool,
    ) -> bool {
        if self.pytest_ignore.is_empty() && self.pytest_ignore_globs.is_empty() {
            return false;
        }
        let NormalizedPytestPath::Relative(norm) =
            classify_pytest_rel_path(rel_path, windows_paths)
        else {
            return false;
        };
        let segments: Vec<&str> = norm.split('/').collect();
        let mut matched_any_root = false;
        if collection_roots.is_empty() {
            matched_any_root = true;
            if !self.is_pytest_ignored_from_depth(&segments, 0, windows_paths) {
                return false;
            }
        } else {
            for raw_root in collection_roots {
                if let Some(ignored) =
                    self.is_pytest_ignored_for_root(&norm, &segments, raw_root, windows_paths)
                {
                    matched_any_root = true;
                    if !ignored {
                        return false;
                    }
                }
            }
        }
        for raw_root in &self.pytest_addopts_roots {
            if let Some(ignored) =
                self.is_pytest_ignored_for_root(&norm, &segments, raw_root, windows_paths)
            {
                matched_any_root = true;
                if !ignored {
                    return false;
                }
            }
        }
        if !matched_any_root {
            return self.is_pytest_ignored_from_depth(&segments, 0, windows_paths);
        }
        true
    }

    fn is_pytest_ignored_for_root(
        &self,
        norm: &str,
        segments: &[&str],
        raw_root: &str,
        windows_paths: bool,
    ) -> Option<bool> {
        if raw_root.is_empty() {
            return Some(self.is_pytest_ignored_from_depth(segments, 0, windows_paths));
        }
        match classify_pytest_rel_path(raw_root, windows_paths) {
            NormalizedPytestPath::RepoRoot => {
                Some(self.is_pytest_ignored_from_depth(segments, 0, windows_paths))
            }
            NormalizedPytestPath::OutsideOrInvalid => None,
            NormalizedPytestPath::Relative(root_norm) => {
                let (is_same, is_descendant) = if windows_paths {
                    let norm_lc = norm.to_lowercase();
                    let root_lc = root_norm.to_lowercase();
                    let same = norm_lc == root_lc;
                    let desc = !same
                        && norm_lc
                            .strip_prefix(&root_lc)
                            .is_some_and(|rest| rest.starts_with('/'));
                    (same, desc)
                } else {
                    let same = norm == root_norm;
                    let desc = !same
                        && norm
                            .strip_prefix(&root_norm)
                            .is_some_and(|rest| rest.starts_with('/'));
                    (same, desc)
                };
                if is_same {
                    Some(false)
                } else if is_descendant {
                    let root_depth = root_norm.split('/').count();
                    Some(self.is_pytest_ignored_from_depth(segments, root_depth, windows_paths))
                } else {
                    None
                }
            }
        }
    }

    fn is_pytest_ignored_from_depth(
        &self,
        segments: &[&str],
        start_depth: usize,
        windows_paths: bool,
    ) -> bool {
        if start_depth >= segments.len() {
            return false;
        }
        let mut prefix = String::new();
        for (idx, seg) in segments.iter().enumerate() {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if idx < start_depth {
                continue;
            }
            let prefix_lc = windows_paths.then(|| prefix.to_lowercase());
            for raw in &self.pytest_ignore {
                if let NormalizedPytestPath::Relative(ign) =
                    classify_pytest_rel_path(raw, windows_paths)
                {
                    let eq = match prefix_lc.as_deref() {
                        Some(plc) => plc == ign.to_lowercase(),
                        None => prefix == ign,
                    };
                    if eq {
                        return true;
                    }
                }
            }
            for raw in &self.pytest_ignore_globs {
                if let NormalizedPytestPath::Relative(glob) =
                    classify_pytest_rel_path(raw, windows_paths)
                    && pytest_fnmatch(&glob, &prefix, windows_paths)
                {
                    return true;
                }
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
        self.has_norecursedir_ancestor_below(rel_path, &[])
    }

    /// Return `true` if any parent directory of `rel_path` strictly below `collection_roots`
    /// matches configured `norecursedirs`.
    ///
    /// When `collection_roots` is empty or contains `"."` / `""`, checks all parent directories
    /// from the repository root. When explicit directory targets or `testpaths` are active (for
    /// example `_darcs` or `build/tests`), ancestors belonging to the matching collection root
    /// itself are allowed while subdirectories beneath that root remain subject to `norecursedirs`.
    #[must_use]
    pub fn has_norecursedir_ancestor_below(
        &self,
        rel_path: &str,
        collection_roots: &[String],
    ) -> bool {
        if self.norecursedirs.is_empty() {
            return false;
        }
        let norm = normalize_ignore_path(rel_path);
        let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        if segments.len() <= 1 {
            return false;
        }
        if collection_roots.is_empty() {
            return self.has_norecursedir_ancestor_from_depth(&segments, 0);
        }

        let mut matched_any_root = false;
        for raw_root in collection_roots {
            let root_norm = normalize_ignore_path(raw_root);
            if root_norm.is_empty() || root_norm == "." {
                matched_any_root = true;
                if !self.has_norecursedir_ancestor_from_depth(&segments, 0) {
                    return false;
                }
                continue;
            }
            if norm == root_norm {
                return false;
            }
            if let Some(rest) = norm.strip_prefix(&root_norm)
                && rest.starts_with('/')
            {
                matched_any_root = true;
                let root_depth = root_norm.split('/').filter(|s| !s.is_empty()).count();
                if !self.has_norecursedir_ancestor_from_depth(&segments, root_depth) {
                    return false;
                }
            }
        }
        if !matched_any_root {
            return self.has_norecursedir_ancestor_from_depth(&segments, 0);
        }
        true
    }

    fn has_norecursedir_ancestor_from_depth(&self, segments: &[&str], start_depth: usize) -> bool {
        let mut prefix = String::new();
        for (idx, seg) in segments[..segments.len() - 1].iter().enumerate() {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if idx >= start_depth && self.is_norecursedir(seg, Some(&prefix)) {
                return true;
            }
        }
        false
    }
}

fn pyproject_has_pytest_config(text: &str) -> bool {
    let Ok(val) = toml::from_str::<toml::Value>(text) else {
        return false;
    };
    let Some(pytest_tbl) = val
        .get("tool")
        .and_then(|t| t.get("pytest"))
        .and_then(toml::Value::as_table)
    else {
        return false;
    };
    pytest_tbl.contains_key("ini_options") || !pytest_tbl.is_empty()
}

/// Pure linter/formatter tool names inside `pyproject.toml` `[tool.*]` whose changes cannot
/// affect pytest discovery, imports, or runtime behavior.
const NON_TEST_PYPROJECT_TOOLS: &[&str] = &[
    "ruff",
    "black",
    "isort",
    "mypy",
    "pyright",
    "flake8",
    "pylint",
    "bandit",
    "typos",
    "codespell",
    "pre-commit",
    "pydocstyle",
    "yapf",
    "interrogate",
];

/// Pure linter/formatter INI section names inside `setup.cfg` whose changes cannot affect pytest.
const NON_TEST_SETUP_CFG_SECTIONS: &[&str] = &[
    "flake8",
    "isort",
    "mypy",
    "pylint",
    "pycodestyle",
    "pydocstyle",
    "bandit",
    "yapf",
    "codespell",
];

/// Return `true` iff a modification to `pyproject.toml` or `setup.cfg` ONLY touched non-test
/// linter/formatter sections (fail-closed: returns `false` on any parse error or unknown section).
pub(crate) fn is_non_test_config_edit(
    rel_path: &str,
    before: &[u8],
    after: &[u8],
    config: &PyrnConfig,
) -> bool {
    if rel_path == "pyproject.toml" {
        let (Ok(b_str), Ok(a_str)) = (std::str::from_utf8(before), std::str::from_utf8(after))
        else {
            return false;
        };
        let (Ok(mut b_val), Ok(mut a_val)) = (
            toml::from_str::<toml::Value>(b_str),
            toml::from_str::<toml::Value>(a_str),
        ) else {
            return false;
        };
        for val in [&mut b_val, &mut a_val] {
            if let Some(tool) = val.get_mut("tool").and_then(toml::Value::as_table_mut) {
                for &k in NON_TEST_PYPROJECT_TOOLS {
                    tool.remove(k);
                }
            }
        }
        return b_val == a_val;
    }
    if rel_path == "setup.cfg" && config.pytest_config_source.as_deref() != Some("setup.cfg") {
        let (Ok(b_str), Ok(a_str)) = (std::str::from_utf8(before), std::str::from_utf8(after))
        else {
            return false;
        };
        let (Some(b_non_linter), Some(a_non_linter)) = (
            extract_non_linter_setup_cfg(b_str),
            extract_non_linter_setup_cfg(a_str),
        ) else {
            return false;
        };
        return b_non_linter == a_non_linter;
    }
    false
}

/// Validate `setup.cfg` INI syntax (fail-closed, returning `None` on any malformed line) and
/// return `(has_bom, verbatim_non_linter_lines)` with exact-case `NON_TEST_SETUP_CFG_SECTIONS`
/// stripped. Preserving every non-linter line verbatim (including section case/whitespace,
/// option indentation/case, and embedded blank lines inside multiline values, dropping only
/// trailing blank lines at section boundaries) prevents any `ConfigParser` normalization quirk
/// from hiding real edits.
fn extract_non_linter_setup_cfg(text: &str) -> Option<(bool, Vec<String>)> {
    let (has_bom, cleaned) = match text.strip_prefix('\u{feff}') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let mut out: Vec<String> = Vec::new();
    let mut pending_blanks: Vec<String> = Vec::new();
    let mut cur_is_linter: Option<bool> = None;
    let mut active_key_ws: Option<&str> = None;

    for raw_line in cleaned.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if cur_is_linter == Some(false) {
                pending_blanks.push(line.to_string());
            }
            continue;
        }
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            if cur_is_linter != Some(true) {
                out.append(&mut pending_blanks);
                out.push(line.to_string());
            }
            continue;
        }
        let ws_len = line
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count();
        let line_ws = &line[..ws_len];
        if ws_len == 0 && trimmed.starts_with('[') && trimmed.ends_with(']') {
            // Preserve exact raw section text between `[` and `]` (both case and internal
            // whitespace), matching Python's `ConfigParser` (`[options]` != `[OPTIONS]` != `[ options ]`).
            let raw_sec = &trimmed[1..trimmed.len() - 1];
            if raw_sec.is_empty() || raw_sec.contains(']') {
                return None;
            }
            // Trailing blank lines at the end of the previous section are ignored by ConfigParser.
            pending_blanks.clear();
            let is_linter = NON_TEST_SETUP_CFG_SECTIONS.contains(&raw_sec);
            cur_is_linter = Some(is_linter);
            active_key_ws = None;
            if !is_linter {
                out.push(line.to_string());
            }
            continue;
        }
        let is_linter = cur_is_linter?;
        if let Some(opt_ws) = active_key_ws
            && line_ws.len() > opt_ws.len()
            && line_ws.starts_with(opt_ws)
        {
            if !is_linter {
                out.append(&mut pending_blanks);
                out.push(line.to_string());
            }
            continue;
        }
        let _split_idx = trimmed
            .find(['=', ':'])
            .filter(|&i| !trimmed[..i].trim().is_empty())?;
        active_key_ws = Some(line_ws);
        if !is_linter {
            out.append(&mut pending_blanks);
            out.push(line.to_string());
        }
    }
    Some((has_bom, out))
}

/// Zero-dependency INI section parser matching pytest/`iniconfig` conventions:
/// - Matches `[section]` headers (exact trimmed name).
/// - Supports `key = value` and `key: value` delimiters (including indented option lines).
/// - Supports indented multiline continuations and `#` / `;` comments.
fn parse_ini_section(text: &str, target_section: &str) -> Option<BTreeMap<String, String>> {
    let cleaned = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut found_section = false;
    let mut in_target = false;
    let mut active_key: Option<(String, &str)> = None;
    let mut entries: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in cleaned.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        let ws_len = line
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count();
        let line_ws = &line[..ws_len];
        if ws_len == 0 && trimmed.starts_with('[') {
            let header_line = trimmed
                .split(['#', ';'])
                .next()
                .unwrap_or(trimmed)
                .trim_end();
            if header_line.ends_with(']') {
                let name = header_line[1..header_line.len() - 1].trim();
                in_target = name == target_section;
                if in_target {
                    found_section = true;
                }
                active_key = None;
                continue;
            }
        }

        if !in_target {
            continue;
        }

        if let Some((ref key, opt_ws)) = active_key
            && line_ws.len() > opt_ws.len()
            && line_ws.starts_with(opt_ws)
            && let Some(val) = entries.get_mut(key)
        {
            if !trimmed.is_empty() {
                if !val.is_empty() {
                    val.push('\n');
                }
                val.push_str(trimmed);
            }
            continue;
        }

        let split_idx = trimmed
            .find(['=', ':'])
            .filter(|&i| !trimmed[..i].trim().is_empty());
        if let Some(idx) = split_idx {
            let key = trimmed[..idx].trim().to_ascii_lowercase();
            let val = trimmed[idx + 1..].trim().to_owned();
            entries.insert(key.clone(), val);
            active_key = Some((key, line_ws));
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

fn strip_unquoted_ini_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev_ws = true;
    for (idx, ch) in line.char_indices() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                }
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                prev_ws = false;
            }
            None if (ch == '#' || ch == ';') && prev_ws => {
                return line[..idx].trim_end();
            }
            None => {
                prev_ws = ch.is_whitespace();
            }
        }
    }
    line.trim_end()
}

fn clean_settings_module_value(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        s = s[1..s.len() - 1].trim();
    }
    if s.is_empty() || s == "default" {
        None
    } else {
        Some(s.to_owned())
    }
}

fn clean_ini_scalar(raw: &str) -> Option<String> {
    let first_line = raw
        .lines()
        .map(strip_unquoted_ini_comment)
        .map(str::trim)
        .find(|l| !l.is_empty())?;
    clean_settings_module_value(first_line)
}

/// Split a pytest `addopts` string (from INI, `pyproject.toml`, or `-o addopts=...`) into tokens
/// using Python `shlex.split(raw, comments=False, posix=True)` semantics (which pytest applies to
/// all string `type="args"` options on every platform):
/// - single quotes preserve every character literally (including backslashes),
/// - double quotes interpret `\"` and `\\` escapes while keeping all other backslashes literal,
/// - unquoted backslashes escape the following character (e.g. `tests\ docs` -> `tests docs`),
/// - empty quoted tokens (`""` / `''`) are preserved,
/// - splits on ASCII `' '`, `'\t'`, `'\r'`, `'\n'` without stripping `#` comments,
/// - returns an empty `Vec` (fail-closed) on malformed unclosed quotes or a dangling trailing `\`.
#[must_use]
pub fn split_addopts_args(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut has_token = false;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    match chars.peek().copied() {
                        Some('"' | '\\') => {
                            if let Some(escaped) = chars.next() {
                                cur.push(escaped);
                            }
                        }
                        Some(_) => cur.push('\\'),
                        None => return Vec::new(),
                    }
                } else {
                    cur.push(ch);
                }
            }
            Some(_) => unreachable!(),
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                has_token = true;
            }
            None if ch == '\\' => match chars.next() {
                Some(escaped) => {
                    cur.push(escaped);
                    has_token = true;
                }
                None => return Vec::new(),
            },
            None if matches!(ch, ' ' | '\t' | '\r' | '\n') => {
                if has_token {
                    out.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            None => {
                cur.push(ch);
                has_token = true;
            }
        }
    }
    if quote.is_some() {
        return Vec::new();
    }
    if has_token {
        out.push(cur);
    }
    out
}

/// Parse a TOML `addopts` value (`String` or `Array` of `String`) into argument tokens.
///
/// String values are split with Python `shlex.split(..., posix=True)` semantics (matching pytest's
/// `type="args"` string parsing). Array values preserve each string element verbatim (matching
/// pytest 9 native TOML `type="args"` semantics, including paths containing spaces or backslashes).
#[must_use]
pub fn extract_toml_addopts_args(val: &toml::Value) -> Vec<String> {
    match val {
        toml::Value::String(s) => split_addopts_args(s),
        toml::Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

fn addopts_option_takes_separate_value(arg: &str) -> bool {
    matches!(
        arg,
        "-k" | "-m"
            | "-c"
            | "--config-file"
            | "-o"
            | "--override-ini"
            | "-p"
            | "-W"
            | "--pythonwarnings"
            | "--ds"
            | "--doctest-glob"
            | "--deselect"
            | "--junitxml"
            | "--junit-xml"
            | "--rootdir"
            | "--confcutdir"
            | "--basetemp"
            | "--log-file"
            | "--maxfail"
            | "--import-mode"
            | "--tb"
            | "--capture"
            | "--color"
            | "--durations"
            | "--durations-min"
            | "-r"
    )
}

enum NormalizedPytestPath {
    RepoRoot,
    Relative(String),
    OutsideOrInvalid,
}

/// Lexically normalize a pytest `--ignore`, `--ignore-glob`, or collection root path relative to
/// the repository root, mirroring pytest's `absolutepath(x)` (`os.path.abspath`) without stripping
/// significant escaped/quoted whitespace.
///
/// Only converts `\` to `/` and checks Windows drive-letter prefixes when `windows_paths` is
/// `true`; on POSIX (`windows_paths == false`), backslashes and `C:...` prefixes are preserved as
/// literal filename characters (matching `posixpath.abspath`). Absolute paths and paths escaping
/// above the repository root via `..` yield `OutsideOrInvalid` (fail-closed: never drops
/// repo-relative tests).
fn classify_pytest_rel_path(raw: &str, windows_paths: bool) -> NormalizedPytestPath {
    if raw.is_empty() {
        return NormalizedPytestPath::OutsideOrInvalid;
    }
    let normalized: std::borrow::Cow<'_, str> = if windows_paths && raw.contains('\\') {
        std::borrow::Cow::Owned(raw.replace('\\', "/"))
    } else {
        std::borrow::Cow::Borrowed(raw)
    };
    let s = normalized.as_ref();
    let bytes = s.as_bytes();
    if s.starts_with('/')
        || (windows_paths && bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
    {
        return NormalizedPytestPath::OutsideOrInvalid;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() {
                return NormalizedPytestPath::OutsideOrInvalid;
            }
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        NormalizedPytestPath::RepoRoot
    } else {
        NormalizedPytestPath::Relative(parts.join("/"))
    }
}

fn parse_fnmatch_char_class(pat: &[char], open_idx: usize) -> Option<(usize, bool, usize)> {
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
    if scan >= len {
        return None;
    }
    Some((start, negate, scan))
}

fn char_class_matches(
    pat: &[char],
    start: usize,
    close_idx: usize,
    negate: bool,
    ch: char,
) -> bool {
    let mut matched = false;
    let mut i = start;
    while i < close_idx {
        if i + 2 < close_idx && pat[i + 1] == '-' {
            let lo = pat[i];
            let hi = pat[i + 2];
            if lo <= ch && ch <= hi {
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

/// Exact Python `fnmatch.fnmatch` matcher used for root-relative pytest `--ignore-glob`
/// patterns (`*` and `?` cross path separators; `[seq]` / `[!seq]` support ranges, leading
/// literal `]`, literal `^`, literal `\`, and treat unclosed `[` as literal).
///
/// When `windows_paths` is `true`, applies Python `ntpath.normcase` (`/` -> `\` and
/// `.to_lowercase()`) to both pattern and text before matching so patterns such as `[!A-Z]` fold
/// to `[!a-z]` and separator character ranges use `\` ordering just like Windows pytest.
fn pytest_fnmatch(pattern: &str, text: &str, windows_paths: bool) -> bool {
    let p: Vec<char> = if windows_paths {
        pattern.replace('/', "\\").to_lowercase().chars().collect()
    } else {
        pattern.chars().collect()
    };
    let t: Vec<char> = if windows_paths {
        text.replace('/', "\\").to_lowercase().chars().collect()
    } else {
        text.chars().collect()
    };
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
            && let Some((start, negate, close_idx)) = parse_fnmatch_char_class(&p, pi)
        {
            if char_class_matches(&p, start, close_idx, negate, t[ti]) {
                pi = close_idx + 1;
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

fn push_normalized_ignore(dst: &mut Vec<String>, raw: &str, windows_paths: bool) {
    if let NormalizedPytestPath::Relative(norm) = classify_pytest_rel_path(raw, windows_paths) {
        let dup = if windows_paths {
            let norm_lc = norm.to_lowercase();
            dst.iter()
                .any(|existing| existing.to_lowercase() == norm_lc)
        } else {
            dst.iter().any(|existing| existing == &norm)
        };
        if !dup {
            dst.push(norm);
        }
    }
}

fn push_normalized_addopts_root(
    dst: &mut Vec<String>,
    raw: &str,
    pyargs: bool,
    windows_paths: bool,
) {
    let base = raw.split_once("::").map_or(raw, |(path_part, _)| path_part);
    push_normalized_ignore(dst, base, windows_paths);
    if pyargs
        && !base.is_empty()
        && !base.starts_with('.')
        && !base.contains('/')
        && !base.contains('\\')
        && !base.ends_with(".py")
        && base.split('.').all(|seg| !seg.is_empty())
    {
        let as_path = if base.contains('.') {
            let p = base.replace('.', "/");
            push_normalized_ignore(dst, &p, windows_paths);
            p
        } else {
            base.to_owned()
        };
        push_normalized_ignore(dst, &format!("{as_path}.py"), windows_paths);
    }
}

/// Extract normalized, deduplicated `(--ignore, --ignore-glob)` values from pytest CLI / `addopts`
/// arguments (`--ignore=<path>`, `--ignore <path>`, `--ignore-glob=<glob>`, `--ignore-glob <glob>`).
///
/// Stops scanning at `--` (end of options) and skips argument values belonging to known pytest
/// options that require a separate parameter. Preserves significant leading/trailing whitespace
/// in already-tokenized arguments (for example `tests\ ` or native TOML array entries). Uses the
/// host platform's path-separator and case-dedup rules (`cfg!(windows)`).
#[must_use]
pub fn extract_ignores_from_args(args: &[String]) -> (Vec<String>, Vec<String>) {
    extract_ignores_from_args_for_platform(args, cfg!(windows))
}

/// Deterministic platform-parameterized variant of [`extract_ignores_from_args`].
#[must_use]
pub fn extract_ignores_from_args_for_platform(
    args: &[String],
    windows_paths: bool,
) -> (Vec<String>, Vec<String>) {
    let (ignores, ignore_globs, _) = extract_addopts_ignore_rules_for_platform(args, windows_paths);
    (ignores, ignore_globs)
}

/// Extract normalized, deduplicated `(--ignore, --ignore-glob, positional_roots)` from pytest
/// `addopts` arguments using the host platform's path-separator and case-dedup rules.
///
/// Positional targets include non-`-` tokens outside known core pytest option-value slots, all
/// tokens after `--` (including `-`-prefixed paths such as `-dash`), nodeids stripped at `::`,
/// and dotted module/package paths when `--pyargs` is present. Values following unknown plugin
/// options are conservatively included as potential initial roots so ignore filtering fails safe
/// (never drops eligible tests). Repo-root `.` targets are excluded because `.` does not exempt
/// child directories in pytest.
#[must_use]
pub fn extract_addopts_ignore_rules(args: &[String]) -> (Vec<String>, Vec<String>, Vec<String>) {
    extract_addopts_ignore_rules_for_platform(args, cfg!(windows))
}

/// Deterministic platform-parameterized variant of [`extract_addopts_ignore_rules`].
#[must_use]
pub fn extract_addopts_ignore_rules_for_platform(
    args: &[String],
    windows_paths: bool,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut ignores = Vec::new();
    let mut ignore_globs = Vec::new();
    let mut raw_roots: Vec<&str> = Vec::new();
    let mut pyargs = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            raw_roots.extend(args[i + 1..].iter().map(String::as_str));
            break;
        }
        if arg == "--pyargs" {
            pyargs = true;
            i += 1;
            continue;
        }
        if (arg == "--ignore" || arg == "--ignore-glob")
            && let Some(raw) = args.get(i + 1)
        {
            let next = raw.as_str();
            if next == "--" {
                raw_roots.extend(args[i + 2..].iter().map(String::as_str));
                break;
            }
            if !next.starts_with('-') {
                if arg == "--ignore" {
                    push_normalized_ignore(&mut ignores, next, windows_paths);
                } else {
                    push_normalized_ignore(&mut ignore_globs, next, windows_paths);
                }
                i += 2;
                continue;
            }
        } else if let Some(raw) = arg.strip_prefix("--ignore=") {
            push_normalized_ignore(&mut ignores, raw, windows_paths);
        } else if let Some(raw) = arg.strip_prefix("--ignore-glob=") {
            push_normalized_ignore(&mut ignore_globs, raw, windows_paths);
        } else if addopts_option_takes_separate_value(arg)
            && let Some(next) = args.get(i + 1)
        {
            if next == "--" {
                raw_roots.extend(args[i + 2..].iter().map(String::as_str));
                break;
            }
            i += 2;
            continue;
        } else if !arg.is_empty() && !arg.starts_with('-') {
            raw_roots.push(arg);
        }
        i += 1;
    }
    let mut roots = Vec::new();
    for raw in raw_roots {
        push_normalized_addopts_root(&mut roots, raw, pyargs, windows_paths);
    }
    (ignores, ignore_globs, roots)
}

/// Return `true` if `args` contains a standalone `--pyargs` option before `--` (skipping values
/// belonging to known core pytest single-argument options).
#[must_use]
pub fn args_enable_pyargs(args: &[String]) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            return false;
        }
        if arg == "--pyargs" {
            return true;
        }
        if (arg == "--ignore" || arg == "--ignore-glob")
            && let Some(next) = args.get(i + 1)
        {
            if next == "--" {
                return false;
            }
            if !next.starts_with('-') {
                i += 2;
                continue;
            }
        } else if addopts_option_takes_separate_value(arg)
            && let Some(next) = args.get(i + 1)
        {
            if next == "--" {
                return false;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}

/// Expand already-extracted positional `roots` with `--pyargs` module/package candidate paths
/// (`mod` -> `mod.py`, `pkg.mod` -> `pkg/mod` + `pkg/mod.py`) using host-platform path rules.
pub fn expand_pyargs_roots(roots: &mut Vec<String>) {
    expand_pyargs_roots_for_platform(roots, cfg!(windows));
}

/// Deterministic platform-parameterized variant of [`expand_pyargs_roots`].
pub fn expand_pyargs_roots_for_platform(roots: &mut Vec<String>, windows_paths: bool) {
    let snapshot = roots.clone();
    for raw in snapshot {
        push_normalized_addopts_root(roots, &raw, true, windows_paths);
    }
}

fn matches_ignore_lists(rel_path: &str, ignore: &[String], ignore_globs: &[String]) -> bool {
    if ignore.is_empty() && ignore_globs.is_empty() {
        return false;
    }
    let norm = normalize_ignore_path(rel_path);
    if norm.is_empty() {
        return false;
    }
    for raw in ignore {
        let ign = normalize_ignore_path(raw);
        if ign.is_empty() {
            continue;
        }
        if norm == ign || norm.starts_with(&format!("{ign}/")) {
            return true;
        }
    }
    let fname = norm.rsplit('/').next().unwrap_or(&norm);
    for raw in ignore_globs {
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

fn extract_django_settings_from_env_lines<'a, I>(lines: I) -> Option<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut found = None;
    for raw_line in lines {
        let line = strip_unquoted_ini_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let mut key = raw_key.trim();
        for prefix in ["D:", "d:", "R:", "r:"] {
            if let Some(rest) = key.strip_prefix(prefix) {
                key = rest.trim();
                break;
            }
        }
        if key.eq_ignore_ascii_case("DJANGO_SETTINGS_MODULE")
            && let Some(clean) = clean_settings_module_value(raw_val)
        {
            found = Some(clean);
        }
    }
    found
}

fn parse_dsm_override_spec(spec: &str) -> Option<String> {
    let (k, v) = spec.split_once('=')?;
    if k.trim().eq_ignore_ascii_case("DJANGO_SETTINGS_MODULE") {
        clean_settings_module_value(v)
    } else {
        None
    }
}

/// Extract a `DJANGO_SETTINGS_MODULE` override from pytest CLI / `addopts` arguments
/// (`--ds=<mod>`, `--ds <mod>`, `-o DJANGO_SETTINGS_MODULE=<mod>`, or
/// `--override-ini=DJANGO_SETTINGS_MODULE=<mod>`).
#[must_use]
pub fn extract_django_settings_from_args(args: &[String]) -> Option<String> {
    let mut found = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].trim();
        if arg == "--" {
            break;
        }
        if arg == "--ds" {
            if i + 1 < args.len() {
                if let Some(v) = clean_settings_module_value(&args[i + 1]) {
                    found = Some(v);
                }
                i += 2;
                continue;
            }
        } else if let Some(raw) = arg.strip_prefix("--ds=") {
            if let Some(v) = clean_settings_module_value(raw) {
                found = Some(v);
            }
        } else if arg == "-o" || arg == "--override-ini" {
            if i + 1 < args.len() {
                if let Some(v) = parse_dsm_override_spec(&args[i + 1]) {
                    found = Some(v);
                }
                i += 2;
                continue;
            }
        } else if let Some(spec) = arg.strip_prefix("--override-ini=") {
            if let Some(v) = parse_dsm_override_spec(spec) {
                found = Some(v);
            }
        } else if let Some(spec) = arg
            .strip_prefix("-o")
            .filter(|s| !s.is_empty() && !s.starts_with('-'))
            && let Some(v) = parse_dsm_override_spec(spec)
        {
            found = Some(v);
        }
        i += 1;
    }
    found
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

fn matches_path_or_glob(norm: &str, raw_pat: &str) -> bool {
    let pat = normalize_ignore_path(raw_pat);
    if pat.is_empty() {
        return false;
    }
    if pat.contains('*') || pat.contains('?') {
        if simple_glob_match(&pat, norm) {
            return true;
        }
        if let Some(rest) = pat.strip_prefix("**/")
            && simple_glob_match(rest, norm)
        {
            return true;
        }
        if !pat.contains('/') {
            let fname = norm.rsplit('/').next().unwrap_or(norm);
            if simple_glob_match(&pat, fname)
                || norm.split('/').any(|seg| simple_glob_match(&pat, seg))
            {
                return true;
            }
        }
        return false;
    }
    norm == pat || norm.starts_with(&format!("{pat}/"))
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

fn extract_str_list_allow_empty(val: Option<&toml::Value>) -> Option<Vec<String>> {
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
        toml::Value::String(s) => Some(split_ini_list(s)),
        _ => None,
    }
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
