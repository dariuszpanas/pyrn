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

/// Tracks which pytest discovery settings were explicitly overridden by `.pyrn.toml` / `[tool.pyrn]`
/// (as opposed to pytest's own config files), so native `pytest` runs can forward them via `-o`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PyrnDiscoveryOverrides {
    pub testpaths: bool,
    pub python_files: bool,
    pub python_classes: bool,
    pub python_functions: bool,
    pub norecursedirs: bool,
}

impl PyrnDiscoveryOverrides {
    /// Return `true` when any pytest discovery setting was overridden by PyRN configuration.
    #[must_use]
    pub const fn any(self) -> bool {
        self.testpaths
            || self.python_files
            || self.python_classes
            || self.python_functions
            || self.norecursedirs
    }
}

/// Execution backend selection for `pyrn run`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendMode {
    /// Automatically route interactive/inspection flags and tiny cold runs to native `pytest`,
    /// while using PyRN's isolated worker engine for multi-file, TIA, cached, or daemon runs.
    #[default]
    Auto,
    /// Execute via PyRN's isolated worker engine (cold pool or warm daemon).
    Pyrn,
    /// Execute directly via native `python -m pytest` without starting PyRN workers.
    Pytest,
}

impl BackendMode {
    /// Canonical lowercase CLI/config name (`"auto"`, `"pyrn"`, or `"pytest"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Pyrn => "pyrn",
            Self::Pytest => "pytest",
        }
    }

    /// Parse a backend name from CLI or configuration input.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "pyrn" => Ok(Self::Pyrn),
            "pytest" => Ok(Self::Pytest),
            other => {
                anyhow::bail!("invalid backend '{other}' (expected 'auto', 'pyrn', or 'pytest')")
            }
        }
    }
}

impl std::fmt::Display for BackendMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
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
    /// Explicit ownership contract for an isolated uv workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<crate::workspace::WorkspaceConfig>,
    /// Test root directories (default: repository root `["."]`, matching pytest).
    pub testpaths: Vec<String>,
    /// Glob patterns matching test filenames (default: `["test_*.py", "*_test.py"]`).
    pub python_files: Vec<String>,
    /// Pytest text doctest globs. An empty list disables the collector.
    #[serde(default = "default_doctest_globs")]
    pub doctest_globs: Vec<String>,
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
    /// Exact Git-ignored text outputs whose contents affect only tests with traced reads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verify_cache_output_paths: Vec<String>,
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
    /// Unresolved absolute or parent-escaping (`..`) positional targets (stripped of `::nodeid`)
    /// from pytest `addopts`, `PYTEST_ADDOPTS`, or passthrough CLI args (for example `/repo/tests`
    /// or `../repo/tests`). Resolved against the project directory by
    /// [`Self::resolve_pytest_addopts_roots_in_dir`] (`load_from_dir` and `pyrn-runner` discovery);
    /// while non-empty (e.g. rootless `TreeSource` planning or Windows drive-relative `C:rel`),
    /// `pytest_ignore` / `pytest_ignore_globs` pruning fails open while `.pyrn.toml` `ignore`
    /// stays active.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pytest_addopts_unresolved_roots: Vec<String>,
    /// Absolute or parent-escaping (`..`) `testpaths` entries that have already been resolved
    /// against a concrete project directory (either promoted into `pytest_addopts_roots` or
    /// proved equal to repo root / outside the repository). Unresolved entries absent from this
    /// list cause `pytest_ignore*` collection checks to fail open on rootless configs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pytest_resolved_testpaths: Vec<String>,
    /// Repository-relative paths or glob patterns excluded from TIA impact triggering
    /// (edits or deletions matching these patterns never trigger tests or fail-closed fallbacks).
    #[serde(default)]
    pub tia_exclude: Vec<String>,
    /// Repository-relative module paths, dotted module names, or globs exempted from broad
    /// `dynamic_import_suspect` / `deleted_dynamic_import_suspect` fan-out (static imports,
    /// dynamic traces, and asset edges remain active).
    #[serde(default)]
    pub exempt_dynamic_imports: Vec<String>,
    /// Exact external imports that cannot supply a package fixture in a package conftest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_fixture_imports: Vec<String>,
    /// Runner-only hint. Active external plugins or options may request fixtures
    /// outside the project sources. Never read this from project configuration.
    #[serde(skip)]
    pub implicit_fixture_requests: bool,
    /// Expose the worker slot as `PYTEST_XDIST_WORKER=gw<N>` without loading pytest-xdist.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub xdist_worker_id: bool,
    /// Verify input receipts from isolated `pyrn.child` launches.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub follow_python_children: bool,
    /// Execution backend for `pyrn run` (`auto`, `pyrn`, or `pytest`, configured via `[runner].backend`).
    #[serde(default)]
    pub backend: BackendMode,
    /// Repository-relative test file paths or glob patterns quarantined to execute via native
    /// `pytest` while remaining files run in PyRN's parallel worker pool (`[runner].pytest_files`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pytest_files: Vec<String>,
    /// Tracks pytest discovery settings explicitly overridden by `.pyrn.toml` / `[tool.pyrn]`.
    #[serde(skip)]
    pub pyrn_discovery_overrides: PyrnDiscoveryOverrides,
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
            workspace: None,
            testpaths: vec![".".to_string()],
            python_files: vec!["test_*.py".to_string(), "*_test.py".to_string()],
            doctest_globs: default_doctest_globs(),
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
            verify_cache_output_paths: Vec::new(),
            serial_markers: Vec::new(),
            tainted_markers: Vec::new(),
            tainted_fixtures: vec!["live_server".to_string()],
            ignore: Vec::new(),
            ignore_globs: Vec::new(),
            pytest_ignore: Vec::new(),
            pytest_ignore_globs: Vec::new(),
            pytest_addopts_roots: Vec::new(),
            pytest_addopts_unresolved_roots: Vec::new(),
            pytest_resolved_testpaths: Vec::new(),
            tia_exclude: Vec::new(),
            exempt_dynamic_imports: Vec::new(),
            non_fixture_imports: Vec::new(),
            implicit_fixture_requests: false,
            xdist_worker_id: false,
            follow_python_children: false,
            backend: BackendMode::Auto,
            pytest_files: Vec::new(),
            pyrn_discovery_overrides: PyrnDiscoveryOverrides::default(),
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

impl PyrnConfig {
    /// True when `marker` statically taints a test from CAS result reuse.
    /// The built-in `no_cache` marker is always tainted even when not listed in `pyrn.toml`.
    pub fn is_tainted_marker(&self, marker: &str) -> bool {
        marker == "no_cache" || self.tainted_markers.iter().any(|tm| tm == marker)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PyrnTomlFile {
    #[serde(default)]
    workspace: Option<crate::workspace::WorkspaceConfig>,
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
    verify_cache_output_paths: Option<Vec<String>>,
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
    backend: Option<BackendMode>,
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
    backend: Option<BackendMode>,
    #[serde(default)]
    pytest_files: Option<Vec<String>>,
    #[serde(default)]
    non_fixture_imports: Option<Vec<String>>,
    #[serde(default)]
    xdist_worker_id: Option<bool>,
    follow_python_children: Option<bool>,
    #[serde(default)]
    norecursedirs: Option<Vec<String>>,
    #[serde(default)]
    pure_autouse_guards: Option<Vec<String>>,
    #[serde(default)]
    pure_collection_hooks: Option<Vec<String>>,
    #[serde(default)]
    verify_cache_output_paths: Option<Vec<String>>,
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
            let bytes = tree.get(rel).ok_or(std::io::ErrorKind::NotFound)?;
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
        })
    }

    /// Convenience helper when loading from a directory on disk (`fs` feature).
    #[cfg(feature = "fs")]
    #[must_use]
    pub fn load_from_dir(root: &std::path::Path) -> Self {
        let mut cfg = Self::load_with_reader(|rel| std::fs::read_to_string(root.join(rel)));
        cfg.resolve_pytest_addopts_roots_in_dir(root);
        cfg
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

    fn load_with_reader<F>(mut read_file: F) -> Self
    where
        F: FnMut(&str) -> std::io::Result<String>,
    {
        let mut cfg = Self::default();
        let mut pytest_meta = PytestConfigMeta::default();

        let mut read = |name: &str| read_file(name).ok();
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
            pytest_meta = cfg.apply_pytest_toml_file(text);
        } else if let Some(ref text) = dot_pytest_toml {
            cfg.pytest_config_source = Some(".pytest.toml".to_string());
            pytest_meta = cfg.apply_pytest_toml_file(text);
        } else if let Some(ref text) = pytest_ini {
            cfg.pytest_config_source = Some("pytest.ini".to_string());
            pytest_meta = cfg.apply_pytest_ini_tracking(text, "pytest").1;
        } else if let Some(ref text) = dot_pytest_ini {
            cfg.pytest_config_source = Some(".pytest.ini".to_string());
            pytest_meta = cfg.apply_pytest_ini_tracking(text, "pytest").1;
        } else if let Some(ref text) = pyproject_toml
            && pyproject_has_pytest_config(text)
        {
            cfg.pytest_config_source = Some("pyproject.toml".to_string());
            pytest_meta = cfg.apply_pyproject_pytest_options_tracking(text);
        } else if let Some(ref text) = tox_ini
            && parse_ini_section(text, "pytest").is_some()
        {
            pytest_meta = cfg.apply_pytest_ini_tracking(text, "pytest").1;
            cfg.pytest_config_source = Some("tox.ini".to_string());
        } else if let Some(ref text) = setup_cfg
            && parse_ini_section(text, "tool:pytest").is_some()
        {
            pytest_meta = cfg.apply_pytest_ini_tracking(text, "tool:pytest").1;
            cfg.pytest_config_source = Some("setup.cfg".to_string());
        }
        let mut explicit_testpaths = pytest_meta.set_testpaths;

        // 2. Always apply `[tool.hatch.build.targets.wheel]`, `[tool.setuptools*]`,
        //    `[tool.poetry]`, and `[tool.pyrn]` from `pyproject.toml` without clobbering pytest
        //    options loaded from a higher-precedence `pytest.toml`/`pytest.ini`/`.pytest.ini`.
        if let Some(ref text) = pyproject_toml {
            explicit_testpaths |= cfg.apply_pyproject_non_pytest_tracking(text);
        }

        // 3. Parse `pyrn.toml` then `.pyrn.toml` so `.pyrn.toml` deterministically takes
        //    precedence over `pyrn.toml` (matching `discovery.rs`), overriding pytest/pyproject.
        for candidate in ["pyrn.toml", ".pyrn.toml"] {
            match read_file(candidate) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                    cfg.config_errors
                        .push(format!("{candidate}: expected UTF-8 encoded TOML"));
                }
                Err(err) => cfg.config_errors.push(format!("{candidate}: {err}")),
                Ok(text) => match toml::from_str::<PyrnTomlFile>(&text) {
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
                },
            }
        }

        // 4. With no explicit testpaths, pytest searches the invocation root even
        //    when a tests/ directory also exists. Never infer a collection boundary
        //    from the presence of that conventional directory name.
        if !explicit_testpaths {
            cfg.testpaths = vec![".".to_string()];
        }

        // Expand `--pyargs` positional roots against all configured `pythonpath` / `source_roots`
        // entries (preserving raw absolute/`..` `pythonpath` values in `unresolved_roots`), and
        // record any absolute/`..`-escaping `testpaths` entries as unresolved until a concrete
        // repository root is supplied.
        let windows_paths = cfg!(windows);
        if pytest_meta.addopts_pyargs {
            cfg.expand_pyargs_roots_with_raw_pythonpath(
                &pytest_meta.all_pythonpath(),
                windows_paths,
            );
        }
        cfg.record_unresolved_testpaths(windows_paths);
        // Static plugin inventory checks only know the retained source roots.
        // A path stripped or replaced during normalization can hide pytest11.
        cfg.implicit_fixture_requests |= pytest_meta.raw_pythonpath.iter().any(|raw| {
            match classify_pytest_rel_path(raw, windows_paths) {
                NormalizedPytestPath::OutsideOrInvalid => true,
                NormalizedPytestPath::Relative(path) => !cfg.source_roots.contains(&path),
                NormalizedPytestPath::RepoRoot => false,
            }
        });

        cfg
    }

    fn record_unresolved_testpaths(&mut self, windows_paths: bool) {
        for tp in &self.testpaths {
            if !tp.is_empty()
                && matches!(
                    classify_pytest_rel_path(tp, windows_paths),
                    NormalizedPytestPath::OutsideOrInvalid
                )
            {
                push_dedup_pytest_entry(
                    &mut self.pytest_addopts_unresolved_roots,
                    tp.clone(),
                    windows_paths,
                );
            }
        }
    }

    fn expand_pyargs_roots_with_raw_pythonpath(
        &mut self,
        raw_pythonpath: &[String],
        windows_paths: bool,
    ) {
        let mut search_paths = Vec::new();
        for p in raw_pythonpath {
            if !p.is_empty() && !search_paths.iter().any(|existing| existing == p) {
                search_paths.push(p.clone());
            }
        }
        let stripped_outside: Vec<String> = raw_pythonpath
            .iter()
            .filter(|raw| {
                matches!(
                    classify_pytest_rel_path(raw, windows_paths),
                    NormalizedPytestPath::OutsideOrInvalid
                )
            })
            .map(|raw| normalize_ignore_path(raw).trim_matches('/').to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        for sr in &self.source_roots {
            if !stripped_outside.iter().any(|o| o == sr)
                && !search_paths.iter().any(|existing| existing == sr)
            {
                search_paths.push(sr.clone());
            }
        }
        if self.pytest_addopts_roots.is_empty() && self.pytest_addopts_unresolved_roots.is_empty() {
            expand_pyargs_candidates_with_search_paths_for_platform(
                &self.testpaths,
                &mut self.pytest_addopts_roots,
                &mut self.pytest_addopts_unresolved_roots,
                &search_paths,
                windows_paths,
            );
        } else {
            expand_pyargs_roots_with_search_paths_for_platform(
                &mut self.pytest_addopts_roots,
                &mut self.pytest_addopts_unresolved_roots,
                &search_paths,
                windows_paths,
            );
        }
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
        let (present, meta) = self.apply_pytest_ini_tracking(text, section);
        let windows_paths = cfg!(windows);
        if meta.addopts_pyargs {
            self.expand_pyargs_roots_with_raw_pythonpath(&meta.all_pythonpath(), windows_paths);
        }
        if meta.set_testpaths {
            self.pytest_resolved_testpaths.clear();
            self.record_unresolved_testpaths(windows_paths);
        }
        present
    }

    fn apply_pytest_ini_tracking(&mut self, text: &str, section: &str) -> (bool, PytestConfigMeta) {
        let Some(entries) = parse_ini_section(text, section) else {
            return (false, PytestConfigMeta::default());
        };
        let mut meta = PytestConfigMeta::default();
        if let Some(raw) = entries.get("testpaths") {
            let v = split_ini_list(raw);
            if !v.is_empty() {
                self.testpaths = v;
                meta.set_testpaths = true;
            }
        }
        if let Some(raw) = entries.get("python_files") {
            self.python_files = split_ini_list(raw);
        }
        if let Some(raw) = entries.get("doctest_glob") {
            self.doctest_globs = split_ini_list(raw);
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
            let pp = split_ini_list(raw);
            for p in &pp {
                self.push_source_root(p);
            }
            meta.raw_pythonpath = pp;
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
            let (pyargs, addopts_pp) = self.apply_addopts_args(&args);
            meta.addopts_pyargs = pyargs;
            meta.addopts_pythonpath = addopts_pp;
        }
        (true, meta)
    }

    fn apply_addopts_args(&mut self, args: &[String]) -> (bool, Vec<String>) {
        let mut globs = Vec::new();
        let mut args_iter = args.iter().map(String::as_str);
        while let Some(arg) = args_iter.next() {
            let glob = match arg {
                "--" => break,
                "-p" if args_iter.next() == Some("no:doctest") => {
                    self.doctest_globs.clear();
                    globs.clear();
                    break;
                }
                "-pno:doctest" => {
                    self.doctest_globs.clear();
                    globs.clear();
                    break;
                }
                "--doctest-glob" => args_iter.next(),
                arg => arg.strip_prefix("--doctest-glob="),
            };
            if let Some(pat) = glob.filter(|s| !s.is_empty()) {
                globs.push(pat.to_owned());
            }
        }
        if !globs.is_empty() {
            self.doctest_globs = globs;
        }
        if let Some(dsm) = extract_django_settings_from_args(args) {
            self.django_settings_module = Some(dsm);
        }
        let parsed = parse_addopts_ignore_rules(args);
        self.pytest_ignore = parsed.ignore;
        self.pytest_ignore_globs = parsed.ignore_globs;
        self.pytest_addopts_roots = parsed.roots;
        self.pytest_addopts_unresolved_roots = parsed.unresolved_roots;
        (
            args_enable_pyargs(args),
            extract_pythonpath_overrides_from_args(args),
        )
    }

    fn apply_pytest_toml_table(
        &mut self,
        tbl: &toml::Value,
        apply_addopts: bool,
        meta: &mut PytestConfigMeta,
    ) {
        if let Some(v) = extract_str_list(tbl.get("testpaths")) {
            self.testpaths = v;
            meta.set_testpaths = true;
        }
        if let Some(v) = extract_str_list_allow_empty(tbl.get("python_files")) {
            self.python_files = v;
        }
        if let Some(v) = extract_str_list(tbl.get("doctest_glob")) {
            self.doctest_globs = v;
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
            for p in &v {
                self.push_source_root(p);
            }
            meta.raw_pythonpath = v;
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
            let (pyargs, addopts_pp) = self.apply_addopts_args(&args);
            meta.addopts_pyargs = pyargs;
            meta.addopts_pythonpath = addopts_pp;
        }
    }

    fn apply_pytest_toml_file(&mut self, text: &str) -> PytestConfigMeta {
        let mut meta = PytestConfigMeta::default();
        let Ok(val) = toml::from_str::<toml::Value>(text) else {
            return meta;
        };
        if let Some(tbl) = val.get("pytest") {
            self.apply_pytest_toml_table(tbl, true, &mut meta);
        }
        meta
    }

    fn apply_pyproject_pytest_options_tracking(&mut self, text: &str) -> PytestConfigMeta {
        let mut meta = PytestConfigMeta::default();
        let Ok(val) = toml::from_str::<toml::Value>(text) else {
            return meta;
        };
        if let Some(pytest_tbl) = val.get("tool").and_then(|t| t.get("pytest")) {
            let native_has_keys = pytest_tbl
                .as_table()
                .is_some_and(|t| t.keys().any(|k| k != "ini_options"));
            let native_has_addopts = pytest_tbl.get("addopts").is_some();
            if let Some(ini) = pytest_tbl.get("ini_options") {
                self.apply_pytest_toml_table(ini, !native_has_addopts, &mut meta);
            }
            if native_has_keys {
                self.apply_pytest_toml_table(pytest_tbl, true, &mut meta);
            }
        }
        meta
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
        if parsed.workspace.is_some() {
            self.workspace = parsed.workspace;
        }
        if let Some(v) = parsed.testpaths {
            self.testpaths = v;
            self.pyrn_discovery_overrides.testpaths = true;
        }
        if let Some(v) = parsed.python_files {
            self.python_files = v;
            self.pyrn_discovery_overrides.python_files = true;
        }
        if let Some(v) = parsed.python_classes {
            self.python_classes = v;
            self.pyrn_discovery_overrides.python_classes = true;
        }
        if let Some(v) = parsed.python_functions {
            self.python_functions = v;
            self.pyrn_discovery_overrides.python_functions = true;
        }
        if let Some(v) = parsed.norecursedirs {
            self.norecursedirs = v;
            self.pyrn_discovery_overrides.norecursedirs = true;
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
        if let Some(v) = parsed.verify_cache_output_paths {
            self.verify_cache_output_paths = v;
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
        if let Some(v) = parsed.backend {
            self.backend = v;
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
            if let Some(v) = runner.backend {
                self.backend = v;
            }
            if let Some(v) = runner.pytest_files {
                self.pytest_files = v;
            }
            if let Some(names) = runner.non_fixture_imports {
                if let Some(invalid) = names.iter().find(|name| {
                    !name.contains('.') || !name.split('.').all(crate::parser::is_valid_py_ident)
                }) {
                    self.non_fixture_imports.clear();
                    self.config_errors.push(format!(
                        "[runner].non_fixture_imports requires exact dotted names like package.module.Name, got {invalid:?}"
                    ));
                } else {
                    self.non_fixture_imports = names;
                }
            }
            if let Some(v) = runner.xdist_worker_id {
                self.xdist_worker_id = v;
            }
            if let Some(v) = runner.follow_python_children {
                self.follow_python_children = v;
            }
            if let Some(v) = runner.norecursedirs {
                self.norecursedirs = v;
            }
            if let Some(v) = runner.pure_autouse_guards {
                self.pure_autouse_guards = v;
            }
            if let Some(v) = runner.pure_collection_hooks {
                self.pure_collection_hooks = normalize_pure_collection_hooks(v);
            }
            if let Some(v) = runner.verify_cache_output_paths {
                self.verify_cache_output_paths = v;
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

    /// Resolve pytest's configured initial paths without walking unrelated subtrees.
    /// Literal components use one lookup. Pattern components list only their parent.
    #[cfg(feature = "fs")]
    #[must_use]
    pub fn testpaths_in_dir(&self, root: &std::path::Path) -> Vec<String> {
        use std::fs;
        let paths = self.testpaths.iter().map(|raw| {
            match std::path::Path::new(raw)
                .strip_prefix(root)
                .ok()
                .and_then(|p| p.to_str())
            {
                Some("") => ".",
                Some(rel) => rel,
                None => raw.as_str(),
            }
        });
        expand_testpaths(paths, |prefix, literal, glob| {
            let parent = root.join(prefix);
            let entry = |name: String| {
                if std::path::Path::new(&name).file_name() != Some(std::ffi::OsStr::new(&name))
                    || name.eq_ignore_ascii_case(".git")
                    || name == "__pycache__"
                    || ((crate::tree::is_protected_repo_dir(&name)
                        || (cfg!(windows)
                            && crate::tree::is_protected_repo_dir(&name.to_lowercase())))
                        && self.is_norecursedir(&name, None))
                {
                    return None;
                }
                let path = parent.join(&name);
                // Do not recurse into links or junctions while expanding wildcards.
                // Ordinary, literal symlink targets retain the runner's alias handling.
                let metadata = if glob {
                    let metadata = fs::symlink_metadata(&path).ok()?;
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::MetadataExt;
                        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
                        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                            return None;
                        }
                    }
                    metadata
                } else {
                    fs::metadata(&path).ok()?
                };
                if metadata.is_dir() || metadata.is_file() {
                    Some((name, metadata.is_dir()))
                } else {
                    None
                }
            };
            if let Some(name) = literal {
                return entry(name.to_owned()).into_iter().collect();
            }
            fs::read_dir(&parent)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| entry(e.file_name().into_string().ok()?))
                .collect()
        })
    }

    /// Resolve the same roots against a sorted archive for source-only impact plans.
    pub(crate) fn testpaths_in_tree(&self, paths: &[String]) -> Vec<String> {
        expand_testpaths(
            self.testpaths.iter().map(String::as_str),
            |prefix, literal, _| {
                let start = format!("{prefix}{}", literal.unwrap_or(""));
                let offset = paths.partition_point(|p| p < &start);
                let mut result = Vec::new();
                for path in paths[offset..].iter().take_while(|p| p.starts_with(&start)) {
                    let child = &path[prefix.len()..];
                    let (name, dir) = child
                        .split_once('/')
                        .map_or((child, false), |(n, _)| (n, true));
                    if literal.is_some_and(|l| l != name) {
                        continue;
                    }
                    if result.last().is_none_or(|(previous, _)| previous != name) {
                        result.push((name.to_owned(), dir));
                    }
                    if literal.is_some() {
                        break;
                    }
                }
                result
            },
        )
    }

    /// Check whether a repository-relative path matches `python_files` (e.g. `test_*.py`, `*_test.py`).
    #[must_use]
    pub fn matches_test_filename(&self, rel_path: &str) -> bool {
        let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
        self.python_files
            .iter()
            .any(|pat| matches_pytest_path(pat, fname, Some(rel_path)))
    }

    /// Check whether a repository-relative path matches configured `doctest_globs` (default `["test*.txt"]`).
    #[must_use]
    pub fn matches_doctest_filename(&self, rel_path: &str) -> bool {
        let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
        self.doctest_globs
            .iter()
            .any(|pat| matches_pytest_path(pat, fname, Some(rel_path)))
    }

    /// Check whether a class name matches `python_classes` (pytest prefix or glob match, default `Test*`).
    #[must_use]
    pub fn matches_test_class(&self, class_name: &str) -> bool {
        self.python_classes.iter().any(|pat| {
            class_name.starts_with(pat) || pytest_fnmatch(pat, class_name, cfg!(windows))
        })
    }

    /// Check whether a function/method name matches `python_functions` (pytest prefix or glob match, default `test_*`).
    #[must_use]
    pub fn matches_test_function(&self, fn_name: &str) -> bool {
        self.python_functions
            .iter()
            .any(|pat| fn_name.starts_with(pat) || pytest_fnmatch(pat, fn_name, cfg!(windows)))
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

    /// Append CLI or caller-supplied `pytest_files` quarantine patterns without duplicates.
    pub fn extend_pytest_files(&mut self, patterns: &[String]) {
        for raw in patterns {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !self.pytest_files.iter().any(|x| x == trimmed) {
                self.pytest_files.push(trimmed.to_owned());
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

    /// Resolve any absolute or `..`-escaping targets in `self.pytest_addopts_unresolved_roots`
    /// (and any absolute/`..`-escaping entries in `self.testpaths`) against `root` using both
    /// lexical path normalization and `fs::canonicalize` (handling symlinks, junctions, and
    /// Windows 8.3 short paths).
    ///
    /// In-repository targets are promoted into `self.pytest_addopts_roots`; targets equal to the
    /// repository root or provably outside the repository are discarded; ambiguous or unreadable
    /// targets (e.g. Windows drive-relative `C:rel` or `PermissionDenied` paths) remain in
    /// `self.pytest_addopts_unresolved_roots` so `pytest_ignore*` pruning fails open.
    #[cfg(feature = "fs")]
    pub fn resolve_pytest_addopts_roots_in_dir(&mut self, root: &std::path::Path) {
        let windows_paths = cfg!(windows);
        self.pytest_resolved_testpaths.clear();
        let outside_testpaths: Vec<String> = self
            .testpaths
            .iter()
            .filter(|tp| {
                !tp.is_empty()
                    && matches!(
                        classify_pytest_rel_path(tp, windows_paths),
                        NormalizedPytestPath::OutsideOrInvalid
                    )
            })
            .cloned()
            .collect();
        if self.pytest_addopts_unresolved_roots.is_empty() && outside_testpaths.is_empty() {
            return;
        }
        let fail_open_testpaths = |dst: &mut Vec<String>, entries: Vec<String>| {
            for tp in entries {
                push_dedup_pytest_entry(dst, tp, windows_paths);
            }
        };
        let root_abs = if root.is_absolute() {
            root.to_path_buf()
        } else if let Ok(cwd) = std::env::current_dir() {
            cwd.join(root)
        } else {
            fail_open_testpaths(&mut self.pytest_addopts_unresolved_roots, outside_testpaths);
            return;
        };
        let Some(root_abs_str) = root_abs.to_str() else {
            fail_open_testpaths(&mut self.pytest_addopts_unresolved_roots, outside_testpaths);
            return;
        };
        let Some((root_abs_anchor, root_abs_segs)) =
            parse_abs_path_for_platform(root_abs_str, windows_paths)
        else {
            fail_open_testpaths(&mut self.pytest_addopts_unresolved_roots, outside_testpaths);
            return;
        };
        let root_canon = match std::fs::canonicalize(&root_abs) {
            Ok(p) => Some(p),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => {
                fail_open_testpaths(&mut self.pytest_addopts_unresolved_roots, outside_testpaths);
                return;
            }
        };
        let root_canon_info = match root_canon.as_deref() {
            Some(p) => {
                let Some(rc_str) = p.to_str() else {
                    // UTF-8 symlink pointing to a non-UTF-8 canonical directory: keep targets
                    // unresolved so ignore pruning fails open instead of skipping canonicalization.
                    fail_open_testpaths(
                        &mut self.pytest_addopts_unresolved_roots,
                        outside_testpaths,
                    );
                    return;
                };
                let Some((rc_anchor, rc_segs)) = parse_abs_path_for_platform(rc_str, windows_paths)
                else {
                    fail_open_testpaths(
                        &mut self.pytest_addopts_unresolved_roots,
                        outside_testpaths,
                    );
                    return;
                };
                Some((rc_anchor, rc_segs, rc_str))
            }
            None => None,
        };

        let resolve_one = |raw: &str,
                           roots: &mut Vec<String>,
                           unresolved: &mut Vec<String>,
                           keep_glob_unresolved: bool|
         -> bool {
            // Pytest expands `testpaths` with `glob.iglob`, including wildcards in parent
            // directories outside the repo root (`<parent>/*<suffix>/tests`); fail open up front.
            if keep_glob_unresolved && raw.contains(['*', '?', '[']) {
                push_dedup_pytest_entry(unresolved, raw.to_owned(), windows_paths);
                return false;
            }
            let Some((cand_anchor, cand_segs)) =
                resolve_pytest_candidate_abs(raw, &root_abs_anchor, &root_abs_segs, windows_paths)
            else {
                push_dedup_pytest_entry(unresolved, raw.to_owned(), windows_paths);
                return false;
            };
            let mut resolved = true;
            let mut matched_in_repo = false;
            if let ResolvedAddoptsRoot::InRepo(rel) = compare_abs_segments(
                &cand_anchor,
                &cand_segs,
                &root_abs_anchor,
                &root_abs_segs,
                windows_paths,
            ) {
                matched_in_repo = true;
                push_dedup_pytest_entry(roots, rel, windows_paths);
            }
            if let Some((ref rc_anchor, ref rc_segs, rc_str)) = root_canon_info {
                // Check lexical resolution against `root_canon` (e.g. `root` was a symlink and
                // `raw` already spelled the canonical path).
                let canon_cand =
                    resolve_pytest_candidate_abs(raw, rc_anchor, rc_segs, windows_paths);
                match canon_cand {
                    Some((ref cc_anchor, ref cc_segs)) => {
                        if let ResolvedAddoptsRoot::InRepo(rel) = compare_abs_segments(
                            cc_anchor,
                            cc_segs,
                            rc_anchor,
                            rc_segs,
                            windows_paths,
                        ) {
                            matched_in_repo = true;
                            push_dedup_pytest_entry(roots, rel, windows_paths);
                        }
                    }
                    None => {
                        resolved = false;
                        push_dedup_pytest_entry(unresolved, raw.to_owned(), windows_paths);
                    }
                }
                // Check kernel `canonicalize` on the lexically collapsed candidate path (matching
                // Python's lexical `os.path.abspath` for `nonexistent/..` and `symlink/..`, while
                // resolving parent symlinks, junctions, and Windows 8.3 short names and anchoring
                // single-slash rooted paths onto `root`'s drive).
                let mut check_canon_path = |cand_path: &std::path::Path| -> bool {
                    match canonicalize_nearest_existing(cand_path) {
                        CanonPathOutcome::Resolved(cand_canon) => {
                            if let Some(cand_str) = cand_canon.to_str() {
                                match resolve_pytest_root_lexically(cand_str, rc_str, windows_paths)
                                {
                                    ResolvedAddoptsRoot::InRepo(rel) => {
                                        push_dedup_pytest_entry(roots, rel, windows_paths);
                                        return true;
                                    }
                                    ResolvedAddoptsRoot::Unresolved => {
                                        resolved = false;
                                        push_dedup_pytest_entry(
                                            unresolved,
                                            raw.to_owned(),
                                            windows_paths,
                                        );
                                    }
                                    ResolvedAddoptsRoot::RepoRoot
                                    | ResolvedAddoptsRoot::Outside => {}
                                }
                            } else {
                                resolved = false;
                                push_dedup_pytest_entry(unresolved, raw.to_owned(), windows_paths);
                            }
                        }
                        CanonPathOutcome::MissingRoot => {}
                        CanonPathOutcome::Unresolved => {
                            resolved = false;
                            push_dedup_pytest_entry(unresolved, raw.to_owned(), windows_paths);
                        }
                    }
                    false
                };
                let lex_path = lexical_abs_path_buf(&cand_anchor, &cand_segs, windows_paths);
                matched_in_repo |= check_canon_path(&lex_path);
                if let Some((ref cc_anchor, ref cc_segs)) = canon_cand
                    && (cc_anchor != &cand_anchor || cc_segs != &cand_segs)
                {
                    let canon_lex_path = lexical_abs_path_buf(cc_anchor, cc_segs, windows_paths);
                    matched_in_repo |= check_canon_path(&canon_lex_path);
                }
                if !matched_in_repo
                    && windows_paths
                    && (raw.starts_with(r"\\?\") || raw.starts_with("//?/"))
                {
                    check_canon_path(&root_abs.join(raw));
                }
            }
            resolved
        };

        let pending = std::mem::take(&mut self.pytest_addopts_unresolved_roots);
        let mut still_unresolved = Vec::new();
        for raw in pending {
            if contains_pytest_entry(&outside_testpaths, &raw, windows_paths) {
                continue;
            }
            resolve_one(
                &raw,
                &mut self.pytest_addopts_roots,
                &mut still_unresolved,
                false,
            );
        }
        for tp in outside_testpaths {
            if resolve_one(
                &tp,
                &mut self.pytest_addopts_roots,
                &mut still_unresolved,
                true,
            ) {
                push_dedup_pytest_entry(&mut self.pytest_resolved_testpaths, tp, windows_paths);
            }
        }
        self.pytest_addopts_unresolved_roots = still_unresolved;
    }

    /// Deterministic pure lexical variant of [`Self::resolve_pytest_addopts_roots_in_dir`] usable
    /// without filesystem access (`--no-default-features`) and for dual-platform testing.
    pub fn resolve_pytest_addopts_roots_lexically_for_platform(
        &mut self,
        root_str: &str,
        windows_paths: bool,
    ) {
        self.pytest_resolved_testpaths.clear();
        let outside_testpaths: Vec<String> = self
            .testpaths
            .iter()
            .filter(|tp| {
                !tp.is_empty()
                    && matches!(
                        classify_pytest_rel_path(tp, windows_paths),
                        NormalizedPytestPath::OutsideOrInvalid
                    )
            })
            .cloned()
            .collect();
        let pending = std::mem::take(&mut self.pytest_addopts_unresolved_roots);
        let mut still_unresolved = Vec::new();
        for raw in pending {
            if contains_pytest_entry(&outside_testpaths, &raw, windows_paths) {
                continue;
            }
            match resolve_pytest_root_lexically(&raw, root_str, windows_paths) {
                ResolvedAddoptsRoot::InRepo(rel) => {
                    push_dedup_pytest_entry(&mut self.pytest_addopts_roots, rel, windows_paths);
                }
                ResolvedAddoptsRoot::Unresolved => {
                    push_dedup_pytest_entry(&mut still_unresolved, raw, windows_paths);
                }
                ResolvedAddoptsRoot::RepoRoot | ResolvedAddoptsRoot::Outside => {}
            }
        }
        for tp in outside_testpaths {
            if tp.contains(['*', '?', '[']) {
                push_dedup_pytest_entry(&mut still_unresolved, tp, windows_paths);
                continue;
            }
            match resolve_pytest_root_lexically(&tp, root_str, windows_paths) {
                ResolvedAddoptsRoot::InRepo(rel) => {
                    push_dedup_pytest_entry(&mut self.pytest_addopts_roots, rel, windows_paths);
                    push_dedup_pytest_entry(&mut self.pytest_resolved_testpaths, tp, windows_paths);
                }
                ResolvedAddoptsRoot::RepoRoot | ResolvedAddoptsRoot::Outside => {
                    push_dedup_pytest_entry(&mut self.pytest_resolved_testpaths, tp, windows_paths);
                }
                ResolvedAddoptsRoot::Unresolved => {
                    push_dedup_pytest_entry(&mut still_unresolved, tp, windows_paths);
                }
            }
        }
        self.pytest_addopts_unresolved_roots = still_unresolved;
    }

    /// Deterministic platform-parameterized variant of [`Self::is_pytest_ignored_below`].
    ///
    /// Considers both `explicit_root` and any positional initial collection targets recorded in
    /// `self.pytest_addopts_roots` (returning `false` if any matching root reaches `rel_path`
    /// without hitting an ignored prefix, or if `self.pytest_addopts_unresolved_roots` is
    /// non-empty).
    #[must_use]
    pub fn is_pytest_ignored_below_for_platform(
        &self,
        rel_path: &str,
        explicit_root: Option<&str>,
        windows_paths: bool,
    ) -> bool {
        if (self.pytest_ignore.is_empty() && self.pytest_ignore_globs.is_empty())
            || !self.pytest_addopts_unresolved_roots.is_empty()
        {
            return false;
        }
        let NormalizedPytestPath::Relative(norm) =
            classify_pytest_rel_path(rel_path, windows_paths)
        else {
            return false;
        };
        let segments: Vec<&str> = norm.split('/').collect();
        let primary_ignored = match explicit_root {
            Some(root)
                if !root.is_empty()
                    && matches!(
                        classify_pytest_rel_path(root, windows_paths),
                        NormalizedPytestPath::OutsideOrInvalid
                    ) =>
            {
                if !contains_pytest_entry(&self.pytest_resolved_testpaths, root, windows_paths) {
                    return false;
                }
                self.is_pytest_ignored_from_depth(&segments, 0, windows_paths)
            }
            Some(root) => self
                .is_pytest_ignored_for_root(&norm, &segments, root, windows_paths, false)
                .unwrap_or_else(|| self.is_pytest_ignored_from_depth(&segments, 0, windows_paths)),
            None => self.is_pytest_ignored_from_depth(&segments, 0, windows_paths),
        };
        if !primary_ignored {
            return false;
        }
        for addopts_root in &self.pytest_addopts_roots {
            if self.is_pytest_ignored_for_root(&norm, &segments, addopts_root, windows_paths, false)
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
        if (self.pytest_ignore.is_empty() && self.pytest_ignore_globs.is_empty())
            || !self.pytest_addopts_unresolved_roots.is_empty()
        {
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
        if (self.pytest_ignore.is_empty() && self.pytest_ignore_globs.is_empty())
            || !self.pytest_addopts_unresolved_roots.is_empty()
        {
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
                if !raw_root.is_empty()
                    && matches!(
                        classify_pytest_rel_path(raw_root, windows_paths),
                        NormalizedPytestPath::OutsideOrInvalid
                    )
                {
                    if !contains_pytest_entry(
                        &self.pytest_resolved_testpaths,
                        raw_root,
                        windows_paths,
                    ) {
                        return false;
                    }
                    continue;
                }
                if let Some(ignored) =
                    self.is_pytest_ignored_for_root(&norm, &segments, raw_root, windows_paths, true)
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
                self.is_pytest_ignored_for_root(&norm, &segments, raw_root, windows_paths, false)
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
        allow_glob: bool,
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
                } else if allow_glob && root_norm.contains(['*', '?', '[']) {
                    let mut prefix = String::new();
                    let mut matched_glob = false;
                    for (idx, seg) in segments.iter().enumerate() {
                        if !prefix.is_empty() {
                            prefix.push('/');
                        }
                        prefix.push_str(seg);
                        if pytest_fnmatch(&root_norm, &prefix, windows_paths) {
                            matched_glob = true;
                            if !self.is_pytest_ignored_from_depth(segments, idx + 1, windows_paths)
                            {
                                return Some(false);
                            }
                        }
                    }
                    matched_glob.then_some(true)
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
            if matches_pytest_path(&pat, dir_name, norm_rel.as_deref()) {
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
#[must_use]
pub fn parse_ini_section(text: &str, target_section: &str) -> Option<BTreeMap<String, String>> {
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

// Config._decide_args expands each testpaths entry with glob.iglob(recursive=True).
// Unlike fnmatch_ex, '*' cannot span components and only '**' can recurse. The
// directory prefix passed to children is empty or ends with '/'.
fn expand_testpaths<'a>(
    patterns: impl Iterator<Item = &'a str>,
    mut children: impl FnMut(&str, Option<&str>, bool) -> Vec<(String, bool)>,
) -> Vec<String> {
    use std::collections::BTreeSet;
    let mut roots = BTreeSet::new();
    for pattern in patterns {
        let path = match classify_pytest_rel_path(pattern, cfg!(windows)) {
            NormalizedPytestPath::RepoRoot => {
                roots.insert(".".to_owned());
                continue;
            }
            NormalizedPytestPath::Relative(path) => path,
            NormalizedPytestPath::OutsideOrInvalid => continue,
        };
        let dirs_only = pattern.ends_with('/') || (cfg!(windows) && pattern.ends_with('\\'));
        let glob = path.contains(['*', '?', '[']);
        let parts: Vec<_> = path.split('/').collect();
        let mut pending = vec![(String::new(), 0)];
        let mut visited = BTreeSet::new();
        while let Some((prefix, index)) = pending.pop() {
            if !visited.insert((prefix.clone(), index)) {
                continue;
            }
            let part = parts[index];
            let last = index + 1 == parts.len();
            let recursive = part == "**";
            if recursive {
                if !last {
                    pending.push((prefix.clone(), index + 1));
                } else if !prefix.is_empty() {
                    roots.insert(prefix.trim_end_matches('/').to_owned());
                }
            }
            let literal = (!part.contains(['*', '?', '['])).then_some(part);
            for (name, dir) in children(&prefix, literal, glob) {
                if literal.is_none()
                    && ((name.starts_with('.') && !part.starts_with('.'))
                        || !pytest_fnmatch(part, &name, cfg!(windows)))
                {
                    continue;
                }
                let matched = format!("{prefix}{name}");
                if last && (dir || !dirs_only) {
                    roots.insert(matched.clone());
                }
                if dir && (recursive || !last) {
                    pending.push((
                        format!("{matched}/"),
                        if recursive { index } else { index + 1 },
                    ));
                }
            }
        }
    }
    // pytest falls back only if *all* patterns were unmatched, not for an empty
    // directory or a matched root containing no test files.
    if roots.is_empty() {
        roots.insert(".".to_owned());
    }
    roots.into_iter().collect()
}

fn default_doctest_globs() -> Vec<String> {
    vec!["test*.txt".into()]
}

// pytest's fnmatch_ex matches a basename unless the pattern contains a separator.
// Relative path patterns match at any directory boundary, and '*' may span '/'.
fn matches_pytest_path(pattern: &str, name: &str, path: Option<&str>) -> bool {
    if !pattern.contains('/') && !(cfg!(windows) && pattern.contains('\\')) {
        return pytest_fnmatch(pattern, name, cfg!(windows));
    }
    path.is_some_and(|path| {
        pytest_fnmatch(pattern, path, cfg!(windows))
            || pytest_fnmatch(&format!("*/{pattern}"), path, cfg!(windows))
    })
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

enum ResolvedAddoptsRoot {
    RepoRoot,
    InRepo(String),
    Outside,
    Unresolved,
}

fn push_lexical_abs_segments(segs: &mut Vec<String>, rest: &str) {
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segs.pop();
            continue;
        }
        segs.push(seg.to_owned());
    }
}

fn is_windows_drive_relative_no_slash(norm_slashes: &str) -> bool {
    let b = norm_slashes.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && b.get(2) != Some(&b'/')
}

fn parse_abs_path_for_platform(raw: &str, windows_paths: bool) -> Option<(String, Vec<String>)> {
    if raw.is_empty() {
        return None;
    }
    if !windows_paths {
        let rest = raw.strip_prefix('/')?;
        let mut segs = Vec::new();
        push_lexical_abs_segments(&mut segs, rest);
        return Some(("/".to_owned(), segs));
    }
    let norm = raw.replace('\\', "/");
    let stripped = if let Some(unc) = norm
        .strip_prefix("//?/UNC/")
        .or_else(|| norm.strip_prefix("//?/unc/"))
        .or_else(|| norm.strip_prefix("//./UNC/"))
        .or_else(|| norm.strip_prefix("//./unc/"))
    {
        let mut parts = unc.split('/').filter(|s| !s.is_empty());
        let server = parts.next()?.to_lowercase();
        let share = parts.next()?.to_lowercase();
        let mut segs = Vec::new();
        for seg in parts {
            if seg == "." {
                continue;
            }
            if seg == ".." {
                segs.pop();
                continue;
            }
            segs.push(seg.to_owned());
        }
        return Some((format!("//{server}/{share}"), segs));
    } else if let Some(rest) = norm
        .strip_prefix("//?/")
        .or_else(|| norm.strip_prefix("//./"))
    {
        rest
    } else {
        norm.as_str()
    };
    if let Some(unc) = stripped.strip_prefix("//") {
        let mut parts = unc.split('/').filter(|s| !s.is_empty());
        let server = parts.next()?.to_lowercase();
        let share = parts.next()?.to_lowercase();
        let mut segs = Vec::new();
        for seg in parts {
            if seg == "." {
                continue;
            }
            if seg == ".." {
                segs.pop();
                continue;
            }
            segs.push(seg.to_owned());
        }
        return Some((format!("//{server}/{share}"), segs));
    }
    let b = stripped.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/' {
        let drive = format!("{}:", (b[0] as char).to_ascii_lowercase());
        let mut segs = Vec::new();
        push_lexical_abs_segments(&mut segs, &stripped[3..]);
        return Some((drive, segs));
    }
    None
}

#[derive(Default)]
struct PytestConfigMeta {
    set_testpaths: bool,
    raw_pythonpath: Vec<String>,
    addopts_pythonpath: Vec<String>,
    addopts_pyargs: bool,
}

impl PytestConfigMeta {
    fn all_pythonpath(&self) -> Vec<String> {
        let mut out = self.raw_pythonpath.clone();
        for p in &self.addopts_pythonpath {
            if !out.iter().any(|existing| existing == p) {
                out.push(p.clone());
            }
        }
        out
    }
}

fn resolve_pytest_candidate_abs(
    raw: &str,
    root_anchor: &str,
    root_segs: &[String],
    windows_paths: bool,
) -> Option<(String, Vec<String>)> {
    if windows_paths {
        let norm = raw.replace('\\', "/");
        if is_windows_drive_relative_no_slash(&norm) {
            return None;
        }
        if let Some(parsed) = parse_abs_path_for_platform(&norm, true) {
            Some(parsed)
        } else if norm.starts_with('/') && !norm.starts_with("//") {
            if root_anchor.starts_with("//") {
                return None;
            }
            let mut segs = Vec::new();
            push_lexical_abs_segments(&mut segs, &norm[1..]);
            Some((root_anchor.to_owned(), segs))
        } else if norm.starts_with("//") {
            None
        } else {
            let mut segs = root_segs.to_vec();
            push_lexical_abs_segments(&mut segs, &norm);
            Some((root_anchor.to_owned(), segs))
        }
    } else if let Some(parsed) = parse_abs_path_for_platform(raw, false) {
        Some(parsed)
    } else {
        let mut segs = root_segs.to_vec();
        push_lexical_abs_segments(&mut segs, raw);
        Some((root_anchor.to_owned(), segs))
    }
}

fn compare_abs_segments(
    cand_anchor: &str,
    cand_segs: &[String],
    root_anchor: &str,
    root_segs: &[String],
    windows_paths: bool,
) -> ResolvedAddoptsRoot {
    if cand_anchor != root_anchor || cand_segs.len() < root_segs.len() {
        return ResolvedAddoptsRoot::Outside;
    }
    for (c, r) in cand_segs.iter().zip(root_segs.iter()) {
        let eq = if windows_paths {
            c.to_lowercase() == r.to_lowercase()
        } else {
            c == r
        };
        if !eq {
            return ResolvedAddoptsRoot::Outside;
        }
    }
    if cand_segs.len() == root_segs.len() {
        ResolvedAddoptsRoot::RepoRoot
    } else {
        ResolvedAddoptsRoot::InRepo(cand_segs[root_segs.len()..].join("/"))
    }
}

fn resolve_pytest_root_lexically(
    raw: &str,
    root_str: &str,
    windows_paths: bool,
) -> ResolvedAddoptsRoot {
    let Some((root_anchor, root_segs)) = parse_abs_path_for_platform(root_str, windows_paths)
    else {
        return ResolvedAddoptsRoot::Unresolved;
    };
    let Some((cand_anchor, cand_segs)) =
        resolve_pytest_candidate_abs(raw, &root_anchor, &root_segs, windows_paths)
    else {
        return ResolvedAddoptsRoot::Unresolved;
    };
    compare_abs_segments(
        &cand_anchor,
        &cand_segs,
        &root_anchor,
        &root_segs,
        windows_paths,
    )
}

#[cfg(feature = "fs")]
fn lexical_abs_path_buf(anchor: &str, segs: &[String], windows_paths: bool) -> std::path::PathBuf {
    if !windows_paths {
        let mut p = std::path::PathBuf::from("/");
        for seg in segs {
            p.push(seg);
        }
        return p;
    }
    let mut s = if anchor.starts_with("//") {
        let mut unc = anchor.replace('/', "\\");
        unc.push('\\');
        unc
    } else {
        format!("{anchor}\\")
    };
    for (idx, seg) in segs.iter().enumerate() {
        if idx > 0 {
            s.push('\\');
        }
        s.push_str(seg);
    }
    std::path::PathBuf::from(s)
}

#[cfg(feature = "fs")]
enum CanonPathOutcome {
    Resolved(std::path::PathBuf),
    MissingRoot,
    Unresolved,
}

#[cfg(feature = "fs")]
fn canonicalize_nearest_existing(path: &std::path::Path) -> CanonPathOutcome {
    let mut cur = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match std::fs::canonicalize(&cur) {
            Ok(mut base) => {
                for seg in tail.into_iter().rev() {
                    base.push(seg);
                }
                return CanonPathOutcome::Resolved(base);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                let Some(last) = cur.components().next_back() else {
                    return CanonPathOutcome::MissingRoot;
                };
                match last {
                    std::path::Component::Normal(name) => {
                        tail.push(name.to_os_string());
                    }
                    std::path::Component::ParentDir => {
                        tail.push(std::ffi::OsString::from(".."));
                    }
                    std::path::Component::CurDir => {}
                    std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                        return CanonPathOutcome::MissingRoot;
                    }
                }
                if !cur.pop() {
                    return CanonPathOutcome::MissingRoot;
                }
            }
            Err(_) => return CanonPathOutcome::Unresolved,
        }
    }
}

fn contains_pytest_entry(entries: &[String], item: &str, windows_paths: bool) -> bool {
    if windows_paths {
        let lc = item.to_lowercase();
        entries.iter().any(|existing| existing.to_lowercase() == lc)
    } else {
        entries.iter().any(|existing| existing == item)
    }
}

fn push_dedup_pytest_entry(dst: &mut Vec<String>, item: String, windows_paths: bool) {
    if !contains_pytest_entry(dst, &item, windows_paths) {
        dst.push(item);
    }
}

fn is_pyargs_module_spec(base: &str) -> bool {
    !base.is_empty()
        && !base.starts_with('.')
        && !base.starts_with('-')
        && !base.contains('/')
        && !base.contains('\\')
        && !base.contains(['*', '?', '['])
        && !base.ends_with(".py")
        && base.split('.').all(|seg| !seg.is_empty())
}

fn join_raw_search_path(sp: &str, rel: &str, windows_paths: bool) -> String {
    if sp.ends_with('/')
        || (windows_paths
            && (sp.ends_with('\\') || (sp.len() == 2 && is_windows_drive_relative_no_slash(sp))))
    {
        format!("{sp}{rel}")
    } else {
        format!("{sp}/{rel}")
    }
}

/// Return `true` if `raw` classifies as a repository-relative (or repo-root) path under host
/// platform pytest path rules (i.e. neither absolute nor parent-escaping).
#[must_use]
pub fn is_pytest_rel_path(raw: &str) -> bool {
    !matches!(
        classify_pytest_rel_path(raw, cfg!(windows)),
        NormalizedPytestPath::OutsideOrInvalid
    )
}

fn push_normalized_ignore(dst: &mut Vec<String>, raw: &str, windows_paths: bool) {
    if let NormalizedPytestPath::Relative(norm) = classify_pytest_rel_path(raw, windows_paths) {
        push_dedup_pytest_entry(dst, norm, windows_paths);
    }
}

fn push_normalized_addopts_root(
    dst: &mut Vec<String>,
    unresolved: Option<&mut Vec<String>>,
    raw: &str,
    pyargs: bool,
    windows_paths: bool,
) {
    let base = raw.split_once("::").map_or(raw, |(path_part, _)| path_part);
    if base.is_empty() {
        return;
    }
    match classify_pytest_rel_path(base, windows_paths) {
        NormalizedPytestPath::Relative(norm) => {
            push_dedup_pytest_entry(dst, norm, windows_paths);
            if pyargs && is_pyargs_module_spec(base) {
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
        NormalizedPytestPath::RepoRoot => {}
        NormalizedPytestPath::OutsideOrInvalid => {
            if let Some(out) = unresolved {
                push_dedup_pytest_entry(out, base.to_owned(), windows_paths);
            }
        }
    }
}

/// Extracted `--ignore` / `--ignore-glob` filters and positional initial collection targets from
/// pytest `addopts`, `PYTEST_ADDOPTS`, or CLI arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedAddoptsIgnoreRules {
    /// Normalized repo-relative `--ignore` paths.
    pub ignore: Vec<String>,
    /// Normalized repo-relative `--ignore-glob` patterns.
    pub ignore_globs: Vec<String>,
    /// Normalized repo-relative positional initial collection roots.
    pub roots: Vec<String>,
    /// Raw (nodeid-stripped) absolute or parent-escaping (`..`) positional targets awaiting
    /// resolution against a concrete repository directory.
    pub unresolved_roots: Vec<String>,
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
    let parsed = parse_addopts_ignore_rules_for_platform(args, windows_paths);
    (parsed.ignore, parsed.ignore_globs)
}

/// Extract normalized, deduplicated `(--ignore, --ignore-glob, positional_roots)` from pytest
/// `addopts` arguments using the host platform's path-separator and case-dedup rules.
///
/// See [`parse_addopts_ignore_rules`] to also retrieve absolute or parent-escaping positional
/// targets (`unresolved_roots`).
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
    let parsed = parse_addopts_ignore_rules_for_platform(args, windows_paths);
    (parsed.ignore, parsed.ignore_globs, parsed.roots)
}

/// Parse normalized `--ignore`, `--ignore-glob`, repo-relative positional roots, and unresolved
/// absolute/`..`-escaping positional targets from pytest `addopts`, `PYTEST_ADDOPTS`, or CLI args.
///
/// Positional targets include non-`-` tokens outside known core pytest option-value slots, all
/// tokens after `--` (including `-`-prefixed paths such as `-dash`), nodeids stripped at `::`,
/// and single/dotted `--pyargs` module/package paths. Values following unknown plugin options are
/// conservatively recorded as potential initial roots so ignore filtering fails safe. Repo-root
/// `.` targets are excluded because `.` does not exempt child directories in pytest.
#[must_use]
pub fn parse_addopts_ignore_rules(args: &[String]) -> ParsedAddoptsIgnoreRules {
    parse_addopts_ignore_rules_for_platform(args, cfg!(windows))
}

/// Deterministic platform-parameterized variant of [`parse_addopts_ignore_rules`].
#[must_use]
pub fn parse_addopts_ignore_rules_for_platform(
    args: &[String],
    windows_paths: bool,
) -> ParsedAddoptsIgnoreRules {
    let mut out = ParsedAddoptsIgnoreRules::default();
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
                    push_normalized_ignore(&mut out.ignore, next, windows_paths);
                } else {
                    push_normalized_ignore(&mut out.ignore_globs, next, windows_paths);
                }
                i += 2;
                continue;
            }
        } else if let Some(raw) = arg.strip_prefix("--ignore=") {
            push_normalized_ignore(&mut out.ignore, raw, windows_paths);
        } else if let Some(raw) = arg.strip_prefix("--ignore-glob=") {
            push_normalized_ignore(&mut out.ignore_globs, raw, windows_paths);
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
    for raw in raw_roots {
        push_normalized_addopts_root(
            &mut out.roots,
            Some(&mut out.unresolved_roots),
            raw,
            pyargs,
            windows_paths,
        );
    }
    out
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
    let mut ignored_unresolved = Vec::new();
    expand_pyargs_roots_with_search_paths_for_platform(
        roots,
        &mut ignored_unresolved,
        &[],
        windows_paths,
    );
}

/// Expand already-extracted positional `roots` with `--pyargs` module/package candidate paths
/// across both the repository root and each configured `search_paths` entry (`pythonpath`,
/// `source_roots`, `PYTHONPATH`) using host-platform path rules.
///
/// Repo-relative search roots produce direct prefixed entries in `roots` (e.g. `src/pkg/mod` and
/// `src/pkg/mod.py`); absolute or parent-escaping (`..`) search roots produce joined candidate
/// paths in `unresolved` so rootless configs fail open and rooted configs resolve them against
/// the project directory.
pub fn expand_pyargs_roots_with_search_paths(
    roots: &mut Vec<String>,
    unresolved: &mut Vec<String>,
    search_paths: &[String],
) {
    expand_pyargs_roots_with_search_paths_for_platform(
        roots,
        unresolved,
        search_paths,
        cfg!(windows),
    );
}

fn expand_pyargs_spec_in_search_paths(
    base: &str,
    roots: &mut Vec<String>,
    unresolved: &mut Vec<String>,
    search_paths: &[String],
    windows_paths: bool,
) {
    let as_path = if base.contains('.') {
        base.replace('.', "/")
    } else {
        base.to_owned()
    };
    let as_file = format!("{as_path}.py");
    for sp in search_paths {
        let trimmed = sp.trim();
        if trimmed.is_empty() {
            continue;
        }
        match classify_pytest_rel_path(trimmed, windows_paths) {
            NormalizedPytestPath::Relative(sp_norm) => {
                push_normalized_ignore(roots, &format!("{sp_norm}/{as_path}"), windows_paths);
                push_normalized_ignore(roots, &format!("{sp_norm}/{as_file}"), windows_paths);
            }
            NormalizedPytestPath::RepoRoot => {}
            NormalizedPytestPath::OutsideOrInvalid => {
                push_dedup_pytest_entry(
                    unresolved,
                    join_raw_search_path(trimmed, &as_path, windows_paths),
                    windows_paths,
                );
                push_dedup_pytest_entry(
                    unresolved,
                    join_raw_search_path(trimmed, &as_file, windows_paths),
                    windows_paths,
                );
            }
        }
    }
}

/// Deterministic platform-parameterized variant of [`expand_pyargs_roots_with_search_paths`].
pub fn expand_pyargs_roots_with_search_paths_for_platform(
    roots: &mut Vec<String>,
    unresolved: &mut Vec<String>,
    search_paths: &[String],
    windows_paths: bool,
) {
    let snapshot = roots.clone();
    for raw in snapshot {
        push_normalized_addopts_root(roots, None, &raw, true, windows_paths);
        let base = raw.split_once("::").map_or(raw.as_str(), |(p, _)| p);
        if is_pyargs_module_spec(base) {
            expand_pyargs_spec_in_search_paths(
                base,
                roots,
                unresolved,
                search_paths,
                windows_paths,
            );
        }
    }
}

/// Expand dotted/single module-spec entries from `candidates` (such as configured `testpaths`
/// when `--pyargs` is enabled with no positional arguments, matching pytest `Config._decide_args`)
/// into `roots` and `unresolved` across the repository root and each `search_paths` entry.
pub fn expand_pyargs_candidates_with_search_paths(
    candidates: &[String],
    roots: &mut Vec<String>,
    unresolved: &mut Vec<String>,
    search_paths: &[String],
) {
    expand_pyargs_candidates_with_search_paths_for_platform(
        candidates,
        roots,
        unresolved,
        search_paths,
        cfg!(windows),
    );
}

/// Deterministic platform-parameterized variant of [`expand_pyargs_candidates_with_search_paths`].
pub fn expand_pyargs_candidates_with_search_paths_for_platform(
    candidates: &[String],
    roots: &mut Vec<String>,
    unresolved: &mut Vec<String>,
    search_paths: &[String],
    windows_paths: bool,
) {
    for raw in candidates {
        let base = raw.split_once("::").map_or(raw.as_str(), |(p, _)| p);
        if !is_pyargs_module_spec(base) {
            continue;
        }
        push_normalized_addopts_root(roots, None, raw, true, windows_paths);
        expand_pyargs_spec_in_search_paths(base, roots, unresolved, search_paths, windows_paths);
    }
}

fn parse_pythonpath_override_spec(spec: &str) -> Option<Vec<String>> {
    let (key, val) = spec.split_once('=')?;
    (key.trim() == "pythonpath").then(|| split_ini_list(val))
}

/// Extract the last `-o pythonpath=...` / `--override-ini=pythonpath=...` value list before `--`.
#[must_use]
pub fn extract_pythonpath_overrides_from_args(args: &[String]) -> Vec<String> {
    let mut found = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if (arg == "-o" || arg == "--override-ini")
            && let Some(next) = args.get(i + 1)
        {
            if next == "--" {
                break;
            }
            if let Some(pp) = parse_pythonpath_override_spec(next) {
                found = Some(pp);
            }
            i += 2;
            continue;
        } else if let Some(spec) = arg.strip_prefix("--override-ini=")
            && let Some(pp) = parse_pythonpath_override_spec(spec)
        {
            found = Some(pp);
        } else if let Some(spec) = arg.strip_prefix("-o")
            && !spec.is_empty()
            && let Some(pp) = parse_pythonpath_override_spec(spec)
        {
            found = Some(pp);
        } else if (arg == "--ignore" || arg == "--ignore-glob")
            && let Some(next) = args.get(i + 1)
        {
            if next == "--" {
                break;
            }
            if !next.starts_with('-') {
                i += 2;
                continue;
            }
        } else if addopts_option_takes_separate_value(arg)
            && let Some(next) = args.get(i + 1)
        {
            if next == "--" {
                break;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    found.unwrap_or_default()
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

/// Simple wildcard (`*` and `?`) matcher for PyRN exclusion patterns.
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

#[cfg(test)]
mod backend_config_tests {
    use super::*;
    use crate::tree::InMemoryTree;

    #[test]
    fn backend_mode_defaults_to_auto_and_loads_from_pyrn_toml_and_pyproject() {
        let empty = InMemoryTree::default();
        let cfg = PyrnConfig::try_from_tree(&empty).unwrap();
        assert_eq!(cfg.backend, BackendMode::Auto);

        let mut pyproj = InMemoryTree::default();
        pyproj.insert(
            "pyproject.toml",
            b"[tool.pyrn.runner]\nbackend = \"pytest\"\n".to_vec(),
        );
        let cfg = PyrnConfig::try_from_tree(&pyproj).unwrap();
        assert_eq!(cfg.backend, BackendMode::Pytest);

        let mut override_tree = pyproj.clone();
        override_tree.insert(".pyrn.toml", b"[runner]\nbackend = \"pyrn\"\n".to_vec());
        let cfg = PyrnConfig::try_from_tree(&override_tree).unwrap();
        assert_eq!(cfg.backend, BackendMode::Pyrn);

        let mut invalid = InMemoryTree::default();
        invalid.insert(".pyrn.toml", b"[runner]\nbackend = \"bogus\"\n".to_vec());
        let err = PyrnConfig::try_from_tree(&invalid).unwrap_err();
        assert!(err.to_string().contains("bogus"), "{err}");

        assert_eq!(BackendMode::parse("AUTO").unwrap(), BackendMode::Auto);
        assert_eq!(BackendMode::parse("pyrn").unwrap(), BackendMode::Pyrn);
        assert_eq!(BackendMode::parse("Pytest").unwrap(), BackendMode::Pytest);
        assert!(BackendMode::parse("other").is_err());
    }

    #[test]
    fn tracks_pyrn_discovery_overrides_separately_from_pytest_ini() {
        let mut pytest_only = InMemoryTree::default();
        pytest_only.insert(
            "pytest.ini",
            b"[pytest]\ntestpaths = suites\npython_files = check_*.py\n".to_vec(),
        );
        let cfg = PyrnConfig::try_from_tree(&pytest_only).unwrap();
        assert!(!cfg.pyrn_discovery_overrides.any());
        assert_eq!(cfg.python_files, vec!["check_*.py"]);

        let mut with_pyrn = pytest_only.clone();
        with_pyrn.insert(
            ".pyrn.toml",
            b"python_files = [\"spec_*.py\"]\npython_functions = [\"check_*\"]\nnorecursedirs = [\"vendor\"]\n"
                .to_vec(),
        );
        let cfg = PyrnConfig::try_from_tree(&with_pyrn).unwrap();
        assert!(cfg.pyrn_discovery_overrides.any());
        assert!(!cfg.pyrn_discovery_overrides.testpaths);
        assert!(cfg.pyrn_discovery_overrides.python_files);
        assert!(!cfg.pyrn_discovery_overrides.python_classes);
        assert!(cfg.pyrn_discovery_overrides.python_functions);
        assert!(cfg.pyrn_discovery_overrides.norecursedirs);
    }

    #[test]
    fn loads_and_extends_runner_pytest_files_in_pure_core() {
        let empty = InMemoryTree::default();
        let cfg = PyrnConfig::try_from_tree(&empty).unwrap();
        assert!(cfg.pytest_files.is_empty());

        let mut pyproj = InMemoryTree::default();
        pyproj.insert(
            "pyproject.toml",
            b"[tool.pyrn.runner]\npytest_files = [\"tests/legacy/*.py\", \"tests/test_old.py\"]\n"
                .to_vec(),
        );
        let cfg = PyrnConfig::try_from_tree(&pyproj).unwrap();
        assert_eq!(
            cfg.pytest_files,
            vec!["tests/legacy/*.py", "tests/test_old.py"]
        );

        let mut override_tree = pyproj.clone();
        override_tree.insert(
            ".pyrn.toml",
            b"[runner]\npytest_files = [\"tests/quarantine/**/*.py\"]\n".to_vec(),
        );
        let mut cfg = PyrnConfig::try_from_tree(&override_tree).unwrap();
        assert_eq!(cfg.pytest_files, vec!["tests/quarantine/**/*.py"]);

        cfg.extend_pytest_files(&[
            "  ".to_owned(),
            "tests/quarantine/**/*.py".to_owned(),
            "tests/test_flaky_env.py".to_owned(),
        ]);
        assert_eq!(
            cfg.pytest_files,
            vec!["tests/quarantine/**/*.py", "tests/test_flaky_env.py"]
        );

        // Reject unknown keys in [runner] while accepting valid pytest_files.
        let mut bad_type = InMemoryTree::default();
        bad_type.insert(
            ".pyrn.toml",
            b"[runner]\npytest_files = \"not-a-list\"\n".to_vec(),
        );
        assert!(PyrnConfig::try_from_tree(&bad_type).is_err());
    }
}
