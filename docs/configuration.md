# Configuration

`pyrn` auto-detects existing pytest configuration files following pytest's documented precedence (`pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `pyproject.toml` `[tool.pytest]` / `[tool.pytest.ini_options]`, `tox.ini` `[pytest]`, and `setup.cfg` `[tool:pytest]`), reads `pyproject.toml` (`[tool.hatch.build.targets.wheel]`, `[tool.setuptools]`, `[tool.poetry]`, and `[tool.pyrn]`), and supports optional repository overrides in `.pyrn.toml` or `pyrn.toml`. Configuration loading operates purely over repository bytes (`PyrnConfig::from_tree`), so local CLI runs and embedded zero-checkout planners evaluate identical rules.

## Project root and Python interpreter

When you omit `--repo`, `pyrn run` searches upward for pytest or PyRN configuration, stopping at the Git or Mercurial checkout boundary. A nearby `pyproject.toml` without pytest options or a `setup.py` can supply the root if no configuration matches. With `-c` / `--config-file`, an ancestor configuration directory becomes the root. Use `--repo .` to keep the current directory as the root.

Running from `tests/unit/` loads the project's configuration and ancestor `conftest.py` files while selecting only that subtree by default. Relative targets such as `test_cart.py::test_total` and file reads such as `Path("data.txt")` start in `tests/unit/`. Changing the invocation directory also changes the cache context. Run from the project root to use its configured `testpaths`.

Choose an interpreter with `--python` or `PYRN_PYTHON`. Otherwise PyRN checks `VIRTUAL_ENV`, `UV_PROJECT_ENVIRONMENT`, and `CONDA_PREFIX` in that order, followed by `.venv/`, `venv/`, and `env/` under the project root. It skips environments where it cannot find pytest, including empty pre-commit environments. It then searches `PATH`, ignoring Windows Store aliases.

## Precedence order

Settings merge from lowest to highest precedence:

1. **Built-in defaults** (`PyrnConfig::default()`, with `testpaths = ["."]` unless explicitly configured, including when a top-level `tests/` directory exists).
2. **Active pytest configuration file** — `pyrn` selects the first matching file in pytest's official precedence order and loads `testpaths`, `python_files`, `python_classes`, `python_functions`, `norecursedirs`, and `pythonpath` (and passes it as `-c` to workers when `-c` is omitted on the CLI, reading discovery `addopts` such as `--doctest-modules` strictly from the active source):
   1. `pytest.toml` (`[pytest]`, pytest 9 native TOML)
   2. `.pytest.toml` (`[pytest]`, pytest 9 native TOML)
   3. `pytest.ini` (`[pytest]`)
   4. `.pytest.ini` (`[pytest]`)
   5. `pyproject.toml` (when `[tool.pytest]` or `[tool.pytest.ini_options]` is present)
   6. `tox.ini` (only when `[pytest]` is present; falls through to `setup.cfg` if `[pytest]` is absent)
   7. `setup.cfg` (only when `[tool:pytest]` is present)
3. **`pyproject.toml` package source roots**: extracts `source_roots` from `[tool.hatch.build.targets.wheel].packages` (parent prefix before the final `/`), `[tool.setuptools.packages.find].where`, `[tool.setuptools.package-dir].""` (plus named `[tool.setuptools.package-dir]` aliases into `package_dir_aliases`), and `[tool.poetry].packages[].from`.
4. **`pyproject.toml` — `[tool.pyrn]`**: applies top-level keys, then nested `[tool.pyrn.runner]` and `[tool.pyrn.tia]` sections.
5. **`pyrn.toml`**: overrides values from pytest configs (including native `pytest.toml` / `[tool.pytest]`) and `pyproject.toml`; nested `[runner]` and `[tia]` override top-level keys within the same file.
6. **`.pyrn.toml`**: overrides `pyrn.toml` if both files exist in the repository root (`.pyrn.toml > pyrn.toml` consistently across `pyrn-core` and `pyrn-runner`).
7. **Environment variables and CLI flags**: runtime flags (`--workers`, `--tier`, `--role`, `--python`, `--cache-dir`, `--metrics-prefix`, `-c`, `-o`, `-m`, `-k`, `-W`) and environment variables (`PYRN_MAX_WORKERS`, `PYRN_ALLOW_SMT`, `PYRN_WORKER_MEM_MB`, `PYRN_PYTHON`, `PYRN_CACHE_DIR`, `PYRN_ENV_FP_CACHE_DIR`, `PYRN_METRICS_PREFIX`, and sanitized `PYTEST_ADDOPTS` for discovery and workers) apply at invocation time, with explicit CLI flags taking precedence over `PYTEST_ADDOPTS`.

!!! note "Custom pytest TOML files"
    For a custom file such as `-c tests.toml`, use `[tool.pytest]` with pytest 9.0 or 9.1,
    or `[tool.pytest.ini_options]` if you also need pytest 8.4 compatibility. Pytest 9.2
    added support for `[pytest]` in custom TOML files passed with `-c`.
    [pytest 9.2 changelog](https://docs.pytest.org/en/stable/changelog.html#pytest-9-2-0)

!!! note "Policy authority under `--base` and embedded zero-checkout planning"
    When `pyrn plan --base <ref>` or `pyrn run --tia --base <ref>` resolves a non-empty Git merge-base (and when `pyrn-core`'s [`plan_python_tests`](embedding.md#authoritative-base-vs-candidate-trees) receives a non-empty `base_tree`), `pyrn` loads authoritative configuration blobs (`pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `pyproject.toml`, `tox.ini`, `setup.cfg`, `pyrn.toml`, and `.pyrn.toml`) from the resolved base rather than the candidate checkout. A candidate pull request cannot weaken `unknown_path_policy`, `conftest_policy`, `ignore`, `testpaths`, `python_files`, `norecursedirs`, `tainted_markers`, or `extra_full_triggers` to suppress its own test selection.

!!! warning "Strict fail-closed TOML validation, `iniconfig` INI comments, and configured `addopts` reporting"
    PyRN rejects unknown keys, wrong types and invalid syntax in `.pyrn.toml`, `pyrn.toml` and the `[tool.pyrn]` section of `pyproject.toml`. Commands that read the configuration exit with code 2. Only `pyrn config init --force` can replace an invalid `.pyrn.toml`. It still reports errors in the other files. In-memory planning selects the full suite and marks test keys as unsafe to cache.

    Pytest INI settings follow `iniconfig` rules. Full-line comments and comments after a section header are stripped. Inline `#` and `;` characters in option values are preserved. PyRN applies supported coverage and JUnit options in `addopts` and `PYTEST_ADDOPTS` once for the whole run. Use `--no-cov` to opt out of configured coverage.

## Configuration file reference

Every field of `PyrnConfig` is listed below with its TOML placement, type, and built-in default.

| Field | TOML section(s) | Type | Default | Semantics |
| --- | --- | --- | --- | --- |
| `testpaths` | pytest config (`[pytest]` / `[tool.pytest]` / `[tool.pytest.ini_options]`), top-level | `list[str]` (or whitespace string in INI/`ini_options`) | `["."]` | Root directories walked for test discovery and zero-static test registration. Passing `-o testpaths=` clears configured paths and searches from `"."` (matching `pytest`). |
| `python_files` | pytest config (`[pytest]` / `[tool.pytest]` / `[tool.pytest.ini_options]`), top-level | `list[str]` (or whitespace string in INI/`ini_options`) | `["test_*.py", "*_test.py"]` | Wildcard (`*`, `?`) patterns matched against test basenames. |
| `python_classes` | pytest config (`[pytest]` / `[tool.pytest]` / `[tool.pytest.ini_options]`), top-level | `list[str]` (or whitespace string in INI/`ini_options`) | `["Test*"]` | Wildcard (`*`, `?`) patterns matched against Python test class names. |
| `python_functions` | pytest config (`[pytest]` / `[tool.pytest]` / `[tool.pytest.ini_options]`), top-level | `list[str]` (or whitespace string in INI/`ini_options`) | `["test_*"]` | Wildcard (`*`, `?`) patterns matched against test function and method names. |
| `norecursedirs` | pytest config (`[pytest]` / `[tool.pytest]` / `[tool.pytest.ini_options]`), top-level, `[runner]` | `list[str]` (or whitespace string in INI/`ini_options`) | `["*.egg", ".*", "_darcs", "build", "CVS", "dist", "node_modules", "venv", "{arch}"]` | Directory name or relative path wildcard patterns skipped during test discovery and TIA (matching `pytest`'s built-in defaults; explicit overrides including `norecursedirs = []`, INI `norecursedirs =`, or `-o norecursedirs=` replace or clear defaults). |
| `source_roots` | pytest `pythonpath`, `[tool.hatch.build.targets.wheel].packages`, `[tool.setuptools]`, `[tool.poetry].packages`, top-level, `[tia]` | `list[str]` | `[]` (+ auto `"src"` including PEP 420 namespaces when `src/` contains Python files and no `src/__init__.py`, plus repo root) | Source directories stripped when mapping file paths to dotted Python module names. Explicit entries in `.pyrn.toml` / `[tool.pyrn]` override auto-extracted roots; repo-root module names remain indexed alongside stripped source-root aliases so both package-qualified and source-root imports resolve cleanly. |
| `backend` | top-level, `[runner]` | `"auto"` \| `"pyrn"` \| `"pytest"` | `"auto"` | Default execution backend for `pyrn run` (`"auto"` delegates interactive/inspection flags and `<= 2`-file cold runs to native `pytest` while using PyRN workers for multi-file, TIA, cached, or daemon runs). Overridden by `--backend`. |
| `pytest_files` | `[runner]` | `list[str]` | `[]` | Repository-relative test file paths, directory prefixes, or segment-aware glob patterns quarantined to execute via native `pytest` while remaining files run on PyRN workers (merged with CLI `--pytest-files`; bypassed by `pyrn qualify`). |
| `pure_autouse_guards` | top-level, `[runner]` | `list[str]` | `[]` | Names of `conftest.py` autouse fixtures you have verified as pure database guards. Under `smart_fixture_scoped`, TIA treats their local imports as database-conditional. Pytest still runs the fixtures. |
| `xdist_worker_id` | `[runner]` | `bool` | `false` | Set `PYTEST_XDIST_WORKER=gw<slot>` before worker startup. See [per-worker resources](ci-adoption.md#per-worker-resources). |
| `follow_python_children` | `[runner]` | `bool` | `false` | Verify input files for supported [isolated Python children](tia.md#isolated-python-children) launched through the wheel's `pyrn.child` API. [New in 0.7.0](changelog.md#070-2026-12-14). |
| `non_fixture_imports` | `[runner]` | `list[str]` | `[]` | Exact external names imported by a package `conftest.py` that you have verified are not fixtures. Allows independent files in that package to run on separate workers. |
| `pure_collection_hooks` | top-level, `[runner]` | `list[str]` | `[]` | Opt-in repository-relative paths to deterministic `conftest.py` or pytest plugin modules whose collection/startup hooks are pure functions of the repository files and hashed environment. Required before `--cache` caches zero-item collection results (`collection_empty_cache`) when custom repository hooks or impure `conftest.py` modules are active. Paths outside the repository or using `..` traversal are rejected. |
| `verify_cache_output_paths` | top-level, `[runner]` | `list[str]` | `[]` | Exact repository-relative paths to Git-ignored regular text outputs whose contents may change between Verify runs. Applies to cold Verify result caching for plain project-root editable installs. |
| `serial_markers` | top-level, `[runner]` | `list[str]` | `[]` | Pytest marker names whose test files route to the dedicated single-worker `serial_external` lane (unless excluded via `-m "not <marker>"`). |
| `tainted_markers` | top-level, `[runner]`, `[tia]` | `list[str]` | `[]` | Pytest marker names whose tests are classified `TaintedAlwaysRun` and excluded from CAS cache hits and seeding. |
| `tainted_fixtures` | top-level, `[runner]`, `[tia]` | `list[str]` | `["live_server"]` | Pytest fixture names whose requesting tests are classified `TaintedAlwaysRun` and excluded from CAS cache hits and seeding. |
| `ignore` | top-level, `[runner]` | `list[str]` | `[]` | Repository-relative test file or directory paths excluded from discovery, `pyrn plan`, and TIA. |
| `ignore_globs` | top-level, `[runner]` | `list[str]` | `[]` | Wildcard glob patterns (`*`, `?`, `**/`) excluded from discovery, `pyrn plan`, and TIA. |
| `max_workers` | top-level, `[runner]` | `usize` (positive; `0` ignored) | unset | Hard upper cap on `-w auto` worker selection (`limiting_factor = "config_max_workers"`). |
| `worker_mem_mb` | top-level, `[runner]` | `u64` MiB (positive; `0` ignored) | unset (effective default `300`) | Estimated resident memory per worker used by the container cgroup OOM guard (`floor(mem_mb * 0.75 / worker_mem_mb)`). Overridden by `PYRN_WORKER_MEM_MB`. |
| `env_allowlist_prefixes` | top-level, `[tia]` | `list[str]` | `["DJANGO_"]` | Environment variable name prefixes always hashed into `pyrn.test-key.v3` cache keys whenever present in the environment. |
| `extra_full_triggers` | top-level, `[tia]` | `list[str]` | `[]` | Additional repo-relative paths whose modification forces `ConfidenceTier::FullVerified` (appended to the built-in global trigger list). |
| `tia_exclude` | top-level, `[tia]` | `list[str]` | `[]` | Repo-relative paths, directories, or glob patterns whose edits or deletions are skipped by TIA (recorded in `excluded_changed_files`, never triggering tests or fail-closed fallbacks). |
| `exempt_dynamic_imports` | top-level, `[tia]` | `list[str]` | `[]` | Repo-relative module paths, dotted module names, or globs exempted from speculative `dynamic_import_suspect` / `deleted_dynamic_import_suspect` fan-out while preserving real static imports, dynamic traces, and asset edges. |
| `conftest_policy` | top-level, `[tia]` | `"smart_fixture_scoped"` \| `"strict_all_imports"` | `"smart_fixture_scoped"` | Controls how `conftest.py` local fixture imports fan out under `strict` tier. `transitive` and `full` tiers always force `"strict_all_imports"`. |
| `unknown_path_policy` | top-level, `[tia]` | `"full"` \| `"mapped_only"` | `"full"` | Fail-closed policy when a changed file matches neither a known Python module/asset edge nor a known non-impacting file (`.md`, `.txt`, etc.). `"full"` upgrades the run to `FullVerified`; `"mapped_only"` runs only tests with explicit static or dynamic edges. |
| `symbol_level_tia` | top-level, `[tia]` | `bool` | `true` | Enables `def`/`class`/constant symbol-level AST diffing, reverse BFS edge pruning, and symbol-scoped closure hashing under `strict` tier. Always disabled under `transitive` and `full` tiers. |

!!! note "New in 0.6.0"
    In a standalone `.pyrn.toml`, set `verify_cache_output_paths` under `[runner]`.

    ```toml
    [runner]
    verify_cache_output_paths = ["log.txt"]
    ```

    Use the setting only when startup, collection, and any code that reads the files outside
    pyrn's tracing are independent of their contents. This includes native code, metadata reads,
    and reads through aliases. Pyrn still executes tests with traced content reads.

    Each declared path must identify an existing Git-ignored `.txt` file of at most 4 MiB using
    forward slashes and must be covered by the editable environment walk. Creation, deletion,
    and changes that make a path ineligible affect the Verify cache partition. Opaque startup
    uses full content hashing or disables result caching when startup cannot be fingerprinted.
    While the setting is active for a run, pyrn collects empty files directly.

### Isolated uv workspaces

[New in 0.7.0](changelog.md#070-2026-12-14). By default a root dependency change runs the
whole suite. If a workspace enforces private dependency boundaries, declare every
non-root member in `.pyrn.toml` and list the root dependency groups each member uses.

```toml
[workspace]
isolated = true
shared_packages = ["company-test-hooks"]

[workspace.members]
"packages/cli" = ["command-line"]
"packages/api" = []
```

This example assigns the root `command-line` group and its included groups to the CLI.
The API still owns its locked runtime dependencies. Both members depend on the shared
test hooks. Use `[tool.pyrn.workspace]` and `[tool.pyrn.workspace.members]` when
placing the same settings in the root `pyproject.toml`.

The root's default development group can also install workspace members.
Declare each member by its bare distribution name and match it to the workspace
source in the manifest and lock. For example, in the root `pyproject.toml` use

```toml
[dependency-groups]
dev = ["pytest", "company-cli", "company-api"]

[tool.uv.sources]
company-cli = { workspace = true }
company-api = { workspace = true }
```

This keeps pytest shared while allowing a private dependency of `company-cli`
to change independently. The root group itself stays shared. An extra, marker,
version constraint or uncertain lock entry keeps the broader selection.

Only enable this when tests and fixtures cannot rely on another member's private
packages, including through optional imports, environment inspection or startup
hooks. Declare all globally visible packages in `shared_packages`, including any
plugins with distribution names unrelated to pytest. PyRN uses your declaration
for selection and caching. It does not install packages or create separate virtual
environments. A wrong declaration can skip affected tests.

Use exact, non-overlapping, repository-relative paths. The root uv workspace must
list matching directories or one-level globs such as `packages/*`. Each member
needs a `pyproject.toml` with a static project name matching its locked editable or
virtual path. Keep the lock current. Use a trusted base with the same declaration
and disable pytest plugin autoload (`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`) when no
external hooks are needed. Without evidence that collection is isolated, the
[workspace checks](tia.md#workspace-dependency-changes) keep the global fallback.

### Worker identity

PyRN always supplies `PYRN_WORKER_ID` (for example, `w0-hermetic`). With
`xdist_worker_id = true` under `[runner]` or `[tool.pyrn.runner]`, each worker also gets
`PYTEST_XDIST_WORKER` based on its slot, including `gw0` for a single worker. The daemon
recycles its workers when this setting changes. Under `--base`, the base configuration
controls the setting. Test a new configuration with a full run before enabling it in CI.
The setting has no effect on actual package fixture lifetimes or xdist group markers.

When pytest-xdist is installed and enabled, the `worker_id` fixture returns
`gw<slot>` with `xdist_worker_id = true` and `master` by default. The
`testrun_uid` fixture has the same value across workers in one request.
The next request receives a new identifier, including in daemon mode.

### External imports in package conftests

An unresolved import in a package's `conftest.py` can be a package-scoped autouse fixture.
[Worker startup](execution-engine.md#django-startup-and-package-scope) can resolve
this uncertainty for ordinary local imports and classes with third-party bases. If you
have verified that `from widget_sdk.client import Client as Widget` imports an ordinary class,
declare its original dotted name in `.pyrn.toml` or under `[tool.pyrn.runner]` in `pyproject.toml`.

```toml
[runner]
non_fixture_imports = ["widget_sdk.client.Client"]
```

Use exact names, without aliases or globs. This is a static assertion about external
imports. Imports resolved in the repository or on
`PYTHONPATH`, relative imports, wildcards, plugins, and other fixture bindings still receive
their usual checks. This setting affects package grouping only. Recheck the declaration
after dependency upgrades. Declaring a real package fixture could cause it to run once per
worker and change test results.

### Execution backend and hybrid quarantine lane

Configure `[runner].backend` (also accepted top-level as `backend`) to set the default backend for
`pyrn run`: `"auto"` (default), `"pyrn"`, or `"pytest"`. To route specific incompatible files to
native `pytest` while keeping the rest of the suite parallel on PyRN workers, declare repository-relative
paths, directory prefixes, or segment-aware glob patterns under `[runner].pytest_files` (or
`[tool.pyrn.runner]` in `pyproject.toml`; `pytest_files` is strictly a `[runner]` key and is not
accepted top-level):

```toml
[runner]
backend = "auto"
pytest_files = [
  "tests/legacy/test_global_state.py",
  "tests/plugins/*",
]
```

CLI `--backend` overrides `[runner].backend`, and repeatable `--pytest-files <PATTERN>` flags merge
with `[runner].pytest_files`. `pyrn qualify` always bypasses `pytest_files` so both legs test pure
native `pytest` against pure PyRN workers. See
[Native `pytest` backend](execution-engine.md#native-pytest-backend) and
[Hybrid `pytest` quarantine lane](execution-engine.md#hybrid-pytest-quarantine-lane) for routing and
fail-closed rules.

### Standalone `.pyrn.toml` example

```toml
# .pyrn.toml
testpaths = ["tests"]
python_files = ["test_*.py", "*_test.py"]
python_classes = ["Test*"]
python_functions = ["test_*"]
source_roots = ["src"]

[tia]
symbol_level_tia = true
conftest_policy = "smart_fixture_scoped"
unknown_path_policy = "full"
env_allowlist_prefixes = ["DJANGO_", "APP_FEATURE_"]
extra_full_triggers = ["config/runtime_defaults.yaml"]
tia_exclude = ["charts/**", "scripts/release_notes.py"]
exempt_dynamic_imports = ["src/myapp/plugins.py"]
tainted_markers = ["live_cluster", "postgresql"]
tainted_fixtures = ["live_server", "external_cluster"]

[runner]
backend = "auto"
pytest_files = []
max_workers = 8
worker_mem_mb = 350
pure_autouse_guards = ["_reset_in_memory_registry"]
pure_collection_hooks = ["tests/conftest.py"]
serial_markers = ["live_cluster", "postgresql"]
```

!!! note "Configuring custom serial and tainted markers/fixtures"
    Declare project-specific external, cluster, or database markers and fixtures (for example, `live_cluster`, `postgresql`, or `external_service`) explicitly via `serial_markers`, `tainted_markers`, and `tainted_fixtures` in `.pyrn.toml` or `[tool.pyrn]`. Dynamic PEP 578 audit hooks (`subprocess.Popen` and `socket.connect`) continue to taint impure tests automatically without configuration.

### Embedded `pyproject.toml` example

```toml
# pyproject.toml
[tool.pytest.ini_options]
testpaths = ["tests"]
python_files = ["test_*.py", "*_test.py"]

[tool.hatch.build.targets.wheel]
packages = ["src/myservice"]

[tool.pyrn.tia]
symbol_level_tia = true
conftest_policy = "smart_fixture_scoped"
unknown_path_policy = "full"
env_allowlist_prefixes = ["DJANGO_", "MYSERVICE_"]

[tool.pyrn.runner]
worker_mem_mb = 300
```

## Environment variables

### Runtime CLI and scheduler variables

| Variable | Read by | Default / Fallback | Effect |
| --- | --- | --- | --- |
| `PYRN_PYTHON` | `run`, `daemon *`, `doctor` | [Interpreter discovery](#project-root-and-python-interpreter) | Default value for `--python`. Cache maintenance commands share one database across interpreter versions and do not require Python. |
| `PYRN_CACHE_DIR` | `run`, `daemon *`, `cache *`, `doctor` | `<OS temp>/pyrn-<uid>` (POSIX) / `<OS temp>/pyrn-cache` (Windows) | Default value for `--cache-dir` storing CAS SQLite DB, `daemon.json`, `timings.json`, and SQLite templates. |
| `PYRN_DAEMON_RUN_TIMEOUT_SECS` | `run --daemon` | `21600` (6 hours) | Positive integer deadline in seconds for the client to receive the full run report. This limit covers the whole request, including time in the queue. A client timeout does not cancel a running test. |
| `PYRN_ENV_FP_CACHE_DIR` | `pyrn-runner` (`env_fp.rs`) | `<default cache dir>/env-fp-v1` | Directory storing persistent environment file hashes (`PYRNFP02`) on Unix and eligible local NTFS volumes, plus cached interpreter layout probes. |
| `PYRN_MAX_WORKERS` | `pyrn-runner` (`resources.rs`) | unset | Positive integer cap applied during `-w auto` resolution (`limiting_factor = "env_PYRN_MAX_WORKERS"`). Ignored when explicit `-w N` is passed on the CLI. |
| `PYRN_ALLOW_SMT` | `pyrn-runner` (`resources.rs`) | unset (`false`) | Set to `1`, `true`, `yes`, or `on` to opt into I/O-heavy SMT headroom under `-w auto` (`limiting_factor = "logical_cpus_io"`, up to `min(logical_cpus, 2 * physical_cpus)` within all cgroup/memory/env/config caps). |
| `PYRN_SHARD_MODULE_FIXTURES` | `pyrn-runner` (`scheduler.rs`) | unset (`false`) | Set to `1`, `true`, `yes`, or `on` to allow sharding when discovery keeps a file together because of module fixtures or unverified fixture scope. The daemon uses the setting from each client run. Module fixture setup and teardown can run once per shard. Review fixture, parametrization, and event loop scopes across the suite before opting in. Detected stateful classes, imperative module hooks, package-scoped fixtures, and computed parametrization scopes retain their sharding restrictions. |
| `PYRN_WORKER_MEM_MB` | `pyrn-runner` (`resources.rs`) | config `worker_mem_mb`, else `300` | Positive integer MiB per worker for container memory OOM budgeting. Overrides `worker_mem_mb` in `.pyrn.toml` / `pyproject.toml`. |
| `PYRN_METRICS_PREFIX` | `run`, `plan` | `PYRN_METRIC` | Default value for `--metrics-prefix`. Empty or whitespace-only values fall back to `PYRN_METRIC`. |
| `DJANGO_SETTINGS_MODULE` | `run`, `plan` | `"default"` in `GraphConfig` | Included in `env_fingerprint` (`pyrn.env-fp.v1`) and allowlisted via `DJANGO_` prefix in `pyrn.test-key.v3` cache keys. |
| `VIRTUAL_ENV` | Interpreter discovery | unset | First environment checked, including virtual environments activated by `uv run`. |
| `UV_PROJECT_ENVIRONMENT` | Interpreter discovery | unset | Custom uv environment directory, resolved relative to the project root when given as a relative path. |
| `CONDA_PREFIX` | Interpreter discovery | unset | Active Conda environment, including a root-level `python.exe` on Windows. |
| `PYTEST_ADDOPTS` | `pyrn-runner` discovery, CAS & workers | unset | Sanitized and forwarded once (preserving `-c`, `-o`, `-m`, `-k`, `-W`, `--doctest-modules`, quoted empty arguments, and Windows backslashes while stripping conflicting `xdist` 2.x/3.x, `pytest-cov`, worker-owned `--basetemp`, and disabled-plugin `-p` flags); hashed into `pyrn.runtime-env.v2` (`cas_env_fp` and `collection_env_fp`), suppressed during worker pytest config boot so options never double-apply, restored for tests, and overridden by explicit CLI flags. |
| `COVERAGE_FILE` | `pyrn run` (only when coverage is enabled via CLI flags) | `<cache>/.../coverage/.coverage` | Default destination for `--cov-out` when coverage is enabled via CLI flags and `--cov-out` is omitted. Ignored when no coverage flag is active. |
| `COVERAGE_CORE` | `pyrn-runner` workers (when coverage is active) | `sysmon` for lines or `coverage.py` default for branches | Explicit coverage measurement core forwarded into workers when coverage is enabled (`sysmon`, `ctrace`, or `pytrace`). |

### Pre-push hook and terminal/CI variables

| Variable | Read by | Default | Effect |
| --- | --- | --- | --- |
| `PRE_COMMIT_FROM_REF` | `pyrn pre-push` | unset | Outgoing base commit SHA supplied by `pre-commit` during `pre-push` hook execution. |
| `PRE_COMMIT_TO_REF` | `pyrn pre-push` | unset | Outgoing candidate commit SHA supplied by `pre-commit` (verified against checked-out `HEAD`). |
| `PRE_COMMIT_LOCAL_BRANCH` | `pyrn pre-push` | unset | Local branch ref supplied by `pre-commit` when formatting pre-push diagnostics. |
| `NO_COLOR` | `pyrn-cli` (`presentation.rs`), `pyrn-runner` (`progress.rs`) | unset | Disables ANSI color styling when set (per [no-color.org](https://no-color.org/)). |
| `FORCE_COLOR` / `CLICOLOR_FORCE` | `pyrn-cli` (`presentation.rs`) | unset | Forces ANSI color output on `stdout` even when piped (stripped inside worker sandboxes so test assertions stay deterministic). |
| `CI` / `GITHUB_ACTIONS` | `pyrn-runner` (`progress.rs`) | unset | A truthy value selects line-oriented progress in [automatic mode](commands.md#following-a-run). Use `--progress off` to suppress updates. |
| `TERM` | `pyrn-runner` (`progress.rs`) | unset | `dumb` and `unknown` select log lines in automatic mode. |
| `TERMINAL_WIDTH` / `COLUMNS` | `pyrn-runner` (`terminal.rs`) | Terminal width or `96` for tables | PyRN checks `TERMINAL_WIDTH` first, then `COLUMNS`. It skips invalid or zero values, then measures stderr and stdout separately. In CI and redirected output, verbose results stay on one line unless you specify a width. Widths are limited to 24–4096 columns. |

### Python, pytest, and coverage runtime variables hashed into `cas_env_fp`

When `--cache` is enabled, `pyrn-runner` folds the following Python, pytest, and coverage runtime variables into `pyrn.runtime-env.v2` (`cas_env_fp`) so interpreter or plugin changes invalidate cached passes automatically:

| Variable(s) | Behavior in `--cache` (`env_fp.rs`) |
| --- | --- |
| `PYTHONHOME` | Fails closed (`compute_runtime_env_fingerprint -> None`), printing a `stderr` warning and disabling CAS reads and seeding when set. |
| `PYTHONPATH`, `PYTHONUSERBASE` | Resolved search-path directories and user-site trees are content-fingerprinted directly into `pyrn.runtime-env.v2` (and `PYTHONNOUSERSITE` disables user-site scanning). |
| `PYTHONOPTIMIZE`, `PYTHONDEVMODE`, `PYTHONWARNINGS`, `PYTHONHASHSEED`, `PYTHONSAFEPATH`, `PYTHONNOUSERSITE`, `PYTHON_GIL`, `PYTHON_FROZEN_MODULES`, `PYTHONINTMAXSTRDIGITS`, `PYTHONLEGACYWINDOWSFSENCODING`, `PYTHONCOERCECLOCALE` | Hashed verbatim into `pyrn.runtime-env.v2` (note non-numeric `PYTHONHASHSEED` also disables `collection_empty_cache` seeding). |
| `PYTEST_DISABLE_PLUGIN_AUTOLOAD`, `PYTEST_PLUGINS` | Hashed into `pyrn.runtime-env.v2` (and `PYTEST_DISABLE_PLUGIN_AUTOLOAD` controls `[pytest11]` entry-point scanning). |
| `COVERAGE_PROCESS_START`, `COVERAGE_PROCESS_CONFIG`, `SETUPTOOLS_USE_DISTUTILS` | Hashed into `pyrn.runtime-env.v2` alongside `COVERAGE_CORE`. |

### Standalone installer, `pyrn self`, launcher, and wheel build variables

| Variable | Read by | Default | Effect |
| --- | --- | --- | --- |
| `PYRN_VERSION` | `install.sh`, `install.ps1` | Latest verified GitHub Release | Target `pyrn` release version installed when piping the standalone installer. |
| `PYRN_INSTALL_DIR` | `install.sh`, `install.ps1`, `pyrn self status\|update` | `~/.local/bin` | Destination directory for standalone binary installs and `.pyrn-native-receipt` verification. |
| `PYRN_INSTALL_METHOD` | `install.sh`, `install.ps1` | `standalone` | Set to `python` to delegate installation to `uv tool install`. |
| `PYRN_NO_MODIFY_PATH` | `install.sh`, `install.ps1` | unset (`false`) | Set to `1` to skip shell profile / Windows `HKCU\Environment` `Path` updates. |
| `PYRN_NO_COMPLETIONS` | `install.sh`, `install.ps1`, `pyrn self update` | unset (`false`) | Set to `1` to opt out of automatic user-level shell completion installation and refresh. |
| `PYRN_COMPLETION_PROFILE` | `pyrn completion --install\|--uninstall` | Standard PowerShell profile | Override the PowerShell profile file updated with the `# >>> pyrn completion >>>` fenced block. |
| `PYRN_RELEASE_BASE_URL` | `install.sh`, `install.ps1`, `pyrn self update` | GitHub Releases URL | Trusted HTTPS release mirror base URL used for binary and SHA-256 manifest downloads. |
| `UV_PROJECT_ENVIRONMENT` | `pyrn self status\|update` | `.venv` | Custom `uv` project environment path used to classify `uv-project` vs `uv-venv` / `pip` ownership. |
| `PYRN_BIN` | `src/pyrn/entrypoint.py` | Bundled `pyrn/_bin/pyrn(.exe)` | Overrides the path to the native `pyrn` executable invoked by the Python wheel console script (`pyrn` / `python -m pyrn`). |
| `PYRN_LAUNCHER_BINARY`, `PYRN_LAUNCHER_PYTHON`, `PYRN_LAUNCHER_PREFIX`, `PYRN_LAUNCHER_INSTALLER` | `src/pyrn/entrypoint.py` -> `pyrn self status\|update` | Populated automatically by wheel launcher | Internal launcher metadata passed from the Python wheel entrypoint so `pyrn self` accurately identifies `uv-tool`, `uv-venv`, `uv-project`, `uvx`, or `pip` ownership. |
| `PYRN_PREBUILT_BINARY` | `scripts/native_wheel.py` | unset (compiles via `cargo build --release`) | Packages an already-compiled `pyrn` / `pyrn.exe` binary into the `py3-none-<platform>` wheel without running Cargo. |
| `PYRN_WHEEL_PLATFORM` | `scripts/native_wheel.py` | Derived from `rustc --print host-tuple` and `sysconfig.get_platform()` | Explicit wheel platform tag (for example, `manylinux_2_17_x86_64`, `macosx_11_0_arm64`, `win_amd64`). Required if using `PYRN_PREBUILT_BINARY` without `rustc` on `PATH`. |
| `PYRN_CARGO_TARGET` | `scripts/native_wheel.py` | Host target triple from `rustc` | Cross-compilation `--target` triple passed to `cargo build --release --package pyrn-cli`. |

### Test suite and benchmark variables

| Variable | Read by | Default | Effect |
| --- | --- | --- | --- |
| `PYRN_TEST_PYTHON` | `crates/pyrn-runner/tests/` | Active `VIRTUAL_ENV`, then `python` / `python3` with `pytest` | Selects the Python interpreter used by `pyrn-runner` and `pyrn-cli` Rust integration tests. |
| `PYRN_REQUIRE_DJANGO_TESTS` | `crates/pyrn-runner/tests/sqlite_template_tests.rs` | unset (`false`) | Fails rather than skipping Django SQLite template integration tests if `django` / `pytest-django` are missing from `PYRN_TEST_PYTHON`. |
| `PYRN_BENCH_REPO` | `crates/pyrn-core/tests/integration/core_tests.rs` | unset (benchmark test skipped) | Points optional ignored benchmark tests at an external Python repository. |
| `PYRN_BENCH_TIMINGS_CSV` | `crates/pyrn-core/tests/integration/core_tests.rs` | unset | Optional per-file durations CSV for duration-weighted TIA benchmark tests. |

### Worker-injected and sanitized variables

Workers inherit `PYTHONUTF8`, including when it is unset. An explicit
`DJANGO_LIVE_TEST_SERVER_ADDRESS` overrides the generated loopback range.
PyRN includes this setting in the runtime fingerprint.

Each worker process spawned by `pyrn-runner` receives a sterile sandbox environment with `PYTEST_XDIST_*`, `PYTEST_CURRENT_TEST`, `PYTHONDONTWRITEBYTECODE`, `FORCE_COLOR`, `CLICOLOR_FORCE`, and ambient `COVERAGE_*` stripped, `PYTEST_ADDOPTS` sanitized to remove conflicting `xdist`/`pytest-cov` flags, and receives a per-repository persistent external `PYTHONPYCACHEPREFIX`, `PYRN_WORKER_ID`, `PYRN_PORT_START`, `PYRN_PORT_END`, `DJANGO_LIVE_TEST_SERVER_ADDRESS`, isolated `TMPDIR`/`TEMP`/`TMP`, and (under `--cov-sysmon`) `COVERAGE_CORE` + per-worker `COVERAGE_FILE`. See [Execution engine](execution-engine.md#per-worker-sandboxing-and-environment-sanitization) for the complete list.

## Related guides

- [Resource budgeting](resource-budgeting.md) — exact precedence between `-w`, `PYRN_MAX_WORKERS`, `max_workers`, `PYRN_WORKER_MEM_MB`, and Linux cgroups.
- [Test Impact Analysis](tia.md) — `conftest_policy`, `unknown_path_policy`, `symbol_level_tia`, and `extra_full_triggers`.
- [Content-addressed caching](caching.md) — `env_allowlist_prefixes` and environment-dependent cache keys.
- [CI adoption](ci-adoption.md) — recommended settings for PR vs merge-queue pipelines.
