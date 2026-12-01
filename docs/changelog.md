# Changelog

All notable changes to `pyrn` are recorded here and summarized in the root
[CHANGELOG.md](https://github.com/dariuszpanas/pyrn/blob/main/CHANGELOG.md). This project follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.1] - 2026-12-01

### Added

- **Fail-closed empty-collection caching (`crates/pyrn-core`, `crates/pyrn-runner`, `crates/pyrn-cli`):**
  - Added `[runner].pure_collection_hooks` (and `[tool.pyrn.runner].pure_collection_hooks`) with
    path normalization, deduplication, and traversal/absolute path rejection.
  - Added `collection_empty_cache` SQLite WAL storage and dual-table pruning in `CasTestCache`,
    static collection-surface and import-surface AST proving (handling PEP 563 annotations,
    `TestCase`/`Enum` hooks, ancestor `__init__.py` packages, PEP 420 namespaces, PEP 562
    `__getattr__`/`__path__`, trusted-library shadowing, and pytest prepend-mode sibling imports),
    and `compute_file_collection_keys` (`pyrn.collection-key.v1`).
  - Integrated `collection_empty_cache` into `pyrn-runner` with fail-closed `collection_env_fp`
    hashing (covering `cas_env_fp`, `PYTHONHASHSEED`, `pure_collection_hooks`, ancestor
    `conftest.py` static proofs, hook closures, and active Django settings), startup and
    collection hook verification via `pluginmanager.hook`, priority batching of likely-empty
    candidates on clean unexecuted cold workers, monotonic cross-tier dual-seeding, exact
    `deselected` and `--fail-on-empty` parity, and full fallback re-execution preserving Pass 1
    failures when dynamic non-conftest plugins are registered (including across flake retries).

### Fixed

- **Portable zero-subprocess CAS runtime environment fingerprinting (`crates/pyrn-runner`):**
  - Fingerprinted the resolved Python interpreter binary, stdlib, `site-packages`, `[pytest11]`
    entry points, user-site, `.pth`/editable targets, `PYTHONPATH`, and auto-discovered or
    explicit pytest configs (including `pythonpath` and pytest 9 TOML configs) into
    `pyrn.cas-env.v2` and warm-daemon worker recycling, failing closed on `PYTHONHOME`, missing
    stdlib/`site-packages`, or unallowlisted executable `.pth` lines.
- **Monotonic cross-tier CAS dual-seeding (`crates/pyrn-runner`):**
  - Dual-seeded strictly weaker confidence tiers (`FullVerified` -> `TransitiveImpacted` ->
    `StrictImpacted`) when seeding `test_cache` and `collection_empty_cache` so PR `--tier strict`
    runs reuse `main`-seeded `--tier full` caches while weaker runs never satisfy stronger tiers.
- **Graph precision, package indexing, and serial-only scheduling (`crates/pyrn-core`, `crates/pyrn-runner`):**
  - Kept non-executable asset literal edges local instead of expanding transitively, pruned
    `TYPE_CHECKING` and PEP 562 lazy `__init__.py` fanout, indexed Python packages named
    `target`/`build`/`dist` with own-package ancestor `PackageInit` closures, and avoided spawning
    idle parallel workers on serial-only suites.

## [0.3.0] - 2026-11-29

### Added

- **Pytest-style CLI ergonomics and live `-s` stdout streaming (`crates/pyrn-cli`, `crates/pyrn-runner`, `action.yml`):**
  - Allowed `pyrn run` options to appear freely before or after positional targets (matching `pytest`
    CLI order) while preserving `-- <extra pytest args>` passthrough.
  - Added `-q` / `--quiet` (suppressing the `Diagnostics` panel unless `--top-slow` / `--durations`
    is explicitly passed), `--durations` alias on `--top-slow` (removing the 5-item display cap),
    `-n` short alias on `-w` / `--workers`, `--rootdir` alias on `--repo`, repeatable
    `-o` / `--override-ini`, and repeatable `-W` / `--pythonwarnings`.
  - Added `-s` / `--no-capture` and `--capture=<fd|sys|no|tee-sys>`, disabling direct fast-path
    redirection under `--capture=no` and streaming worker stdout live in human mode (suppressed
    under `--json` / `--ndjson`), plus `quiet`, `no-capture`, `override-ini`, and `top-slow` inputs
    on `action.yml`.
- **Multi-phase coverage pipelines and `pytest-cov` parity (`crates/pyrn-runner`, `crates/pyrn-cli`, `action.yml`):**
  - Added `--cov-append` (and `cov-append` on `action.yml`) to preserve existing merged `.coverage`
    files and combine new shards with `coverage combine --append` (including 0-test phases), while
    propagating combine errors instead of ignoring them.
  - Added `--cov` alias on `--cov-source`, `--no-cov` override flag, `--cov-report=` /
    `--cov-report=none` terminal-table suppression (still enforcing `--cov-fail-under`),
    `COVERAGE_FILE` fallback when coverage is explicitly enabled via CLI flags, and warning-free
    branch-mode `COVERAGE_CORE` selection on Python 3.12/3.13.
- **Live interactive TTY progress indicator (`crates/pyrn-runner`, `crates/pyrn-cli`):**
  - Added a single-line `stderr` progress indicator during `pyrn run` when `stderr` is an
    interactive TTY, showing live completed/collected counts, passed/failed/skipped tallies, active
    workers, elapsed time, and truncated latest nodeid (plus a warm-daemon client spinner), then
    clearing the line cleanly (`\r\x1b[2K`) before rendering the final Rich summary panel.
  - Automatically suppressed under non-TTY pipes, `--plain`, `--json`, `--ndjson`, `CI` /
    `GITHUB_ACTIONS`, and `TERM=dumb`/`unknown` (and respects `NO_COLOR`).
- **Configurable serial-lane and tainted markers/fixtures (`crates/pyrn-core`, `crates/pyrn-runner`, `crates/pyrn-cli`):**
  - Added `serial_markers`, `tainted_markers`, and `tainted_fixtures` (default `["live_server"]`)
    to `PyrnConfig` in `.pyrn.toml` / `[tool.pyrn]`, replacing hardcoded repository-specific
    marker and fixture names across `pyrn-core`, `discovery.rs`, `pyrn_worker.py`, and
    `pytest_pyrn_trace.py`.
  - Forwarded configured `tainted_markers` and `tainted_fixtures` into workers via boot JSON,
    wired `serial_markers` into lane classification with per-marker `-m "not <marker>"` exclusion,
    and surfaced all three lists in `pyrn config show` and `pyrn config init`.
- **Auto-detect `pytest.ini`, `.pytest.ini`, `tox.ini`, and `setup.cfg` (`crates/pyrn-core`, `crates/pyrn-runner`, `crates/pyrn-cli`):**
  - Extended `PyrnConfig` (`from_tree` and `load_from_dir`) with a zero-dependency INI parser following
    pytest's standard config discovery precedence (`pytest.ini`, `.pytest.ini`, `pyproject.toml`
    `[tool.pytest.ini_options]`, `tox.ini` `[pytest]`, `setup.cfg` `[tool:pytest]`), parsing
    `testpaths`, `python_files`, `python_classes`, `python_functions`, and `norecursedirs` while
    preserving `.pyrn.toml` overrides.
  - Auto-selected the active pytest config file for worker `-c` invocation in both cold and
    `--daemon` runs, added `tox.ini` / `setup.cfg` / `.pytest.ini` to `core_epoch` / TIA global
    invalidation triggers, surfaced the active pytest config source in `pyrn config show` and
    `pyrn doctor`, and bounded worker pytest traversal with `--confcutdir` at `project_root`.
- **Branch coverage, post-merge coverage reports/thresholds, and `--cache` + coverage safeguard (`crates/pyrn-runner`, `crates/pyrn-cli`, `action.yml`):**
  - Added `--cov-branch`, repeatable `--cov-report <SPEC>` (`term`, `term-missing`, `xml[:PATH]`,
    `json[:PATH]`, `html[:DIR]`, plus `:skip-covered`), and `--cov-fail-under <PCT>` on `pyrn run`
    (and matching inputs on `action.yml`) across both cold and `--daemon` runs, forwarding
    `--rcfile` when `--cov-config` is set and failing with exit code `1` when total coverage is
    below threshold.
  - Added a fail-fast safeguard rejecting `--cache` combined with any `--cov-*` flag (exit code
    `2`) unless `--allow-partial-cov` is explicitly passed, preventing silently incomplete
    coverage reports when cached tests skip Python execution.
- **Standard JUnit XML output (`crates/pyrn-runner`, `crates/pyrn-cli`, `action.yml`):**
  - Added `--junitxml <PATH>` and `--junit-suite-name <NAME>` on `pyrn run` (plus `junitxml`,
    `junit-suite-name`, and `junitxml-path` on `action.yml`) emitting XML 1.0 compliant reports
    covering passed, failed, errored, timed-out, crashed, skipped, xfailed, flaky, cached, and
    collection-error outcomes with full escaping and control-character sanitization.
- **Empty-selection guard and pytest exit code 5 parity (`crates/pyrn-cli`, `crates/pyrn-runner`, `action.yml`):**
  - Added `--fail-on-empty` and `--no-tests-exit-code <CODE>` on `pyrn run` (plus `fail-on-empty` and
    `no-tests-exit-code` inputs on `action.yml`) to exit with pytest code `5` (or a custom code)
    when a non-TIA run collects 0 tests and serves 0 cache hits while preserving exit `0` for
    legitimate 0-impact `--tia` runs.
  - Surfaced a clear empty-selection diagnostic warning in human output, `empty_selection` in
    `--json`, and `no_tests_collected=true` in `CompactReceipt.summary`.
- **Ignore filters (`--ignore`, `--ignore-glob`) and `--collect-only` / `--co` (`crates/pyrn-core`, `crates/pyrn-runner`, `crates/pyrn-cli`, `action.yml`):**
  - Added repeatable `--ignore <PATH>` and `--ignore-glob <PATTERN>` flags to `pyrn run` and `pyrn plan`,
    plus `ignore` and `ignore_globs` in `.pyrn.toml` / `[tool.pyrn]` (shown in `pyrn config show` and
    enforced consistently across `discover_test_files` and `DependencyGraph`).
  - Added `--collect-only` / `--co` to `pyrn run` (and `ignore` / `ignore-glob` / `collect-only` inputs
    on `action.yml`) to perform real pytest collection inside workers and report collected nodeids in
    human or `--json` output without executing test bodies.
- **Last-failed and failed-first selection (`crates/pyrn-runner`, `crates/pyrn-cli`):**
  - Persisted failed/errored/timed-out/crashed nodeids to `last_failed.json` inside each project's
    isolated cache directory, clearing passed tests incrementally on partial reruns and resetting
    cleanly on full runs.
  - Added `--lf` / `--last-failed`, `--lfnf <all|none>` (default `all`), and `--ff` / `--failed-first`
    on `pyrn run` across cold runs, warm `--daemon` pools, and unified `--tia`/`--cache` pipelines.
- **Fail-fast execution flags (`crates/pyrn-cli`, `crates/pyrn-runner`, `action.yml`):**
  - Added `-x` / `--exitfirst` and `--maxfail <N>` on `pyrn run` (and `exitfirst` / `maxfail`
    inputs on `action.yml`) across cold runs and warm `--daemon` pools, stopping both inter-unit
    scheduling and intra-unit execution cleanly once the failure threshold is reached.
  - Verified failing tests inline when `--maxfail` is combined with `--reruns` so flaky tests that
    recover on rerun do not prematurely trip `--maxfail`, while exhausted deterministic failures
    halt remaining units immediately.
- **Captured stdout/stderr/logs on full-pytest failures, `--tb`, and `-v`/`-vv` (`crates/pyrn-runner`, `crates/pyrn-cli`, `action.yml`):**
  - Appended deduplicated pytest captured `stdout`, `stderr`, and `logging` sections across `setup`,
    `call`, and `teardown` phases on failure/error in `_run_full_pytest_item`.
  - Added `--tb <auto|short|long|full|line|no>` and repeatable `-v` / `-vv` (`--verbose`) flags on
    `pyrn run` (plus `tb` and `verbose` inputs on `action.yml`) for per-test outcome lines and
    configurable traceback verbosity.
- **Pytest-style `file::nodeid` target selection and missing-target validation (`crates/pyrn-runner`, `crates/pyrn-cli`):**
  - Added support for `file.py::test_fn`, `file.py::TestClass`, `file.py::TestClass::test_method`,
    and parametrized `file.py::test_fn[param]` targets (including `::` inside parameter IDs and
    mixed whole-file + nodeid targets) across cold runs, warm `--daemon` pools, and `--tia`/`--cache`.
  - Fail fast with exit code `2` and an actionable error when an explicitly supplied target path
    does not exist on disk or uses a malformed `::nodeid` selector.
- **Per-module coverage filters and config overrides (`crates/pyrn-cli`, `crates/pyrn-runner`, `action.yml`):**
  - Added `--cov-source`, `--cov-include`, `--cov-omit`, and `--cov-config` to `pyrn run` (and
    matching `action.yml` inputs), automatically implying `--cov-sysmon`.
  - Supported per-invocation coverage filter overrides in both cold runs (preserving import-time
    coverage parity) and warm `--daemon` runs without restarting workers or leaking filters across
    runs, while forwarding `--rcfile` to `python -m coverage combine` when `--cov-config` is set.

### Fixed

- **Honor `source_roots` in `.pyrn.toml` and `[tool.pyrn]` (`crates/pyrn-core`):**
  - Deserialized and normalized `source_roots` from top-level and `[tia]` sections of `.pyrn.toml`
    and `[tool.pyrn]`, and indexed both stripped source-root names and repo-root package names in
    `DependencyGraph` while keeping package directories (`__init__.py`) qualified for relative
    imports.
- **Unwrapped terminal `Coverage Report` and zero-reduction formatting (`crates/pyrn-cli`):**
  - Rendered `coverage.py`'s pre-aligned terminal table verbatim under a `Coverage Report` section
    rule instead of boxing it in a width-constrained panel, preventing mid-row wrapping on long
    source paths, and formatted `0.0%` TIA reductions without a leading minus sign (`-0.0%`).
- **Clean Windows standalone `pyrn self update` and installer arguments (`docs/install.ps1`, `crates/pyrn-cli`):**
  - Handle Windows executable image locks (`UnauthorizedAccessException` / `IOException`) when
    cleaning up `previous.exe` after atomically replacing a running `pyrn.exe`, and safely prune
    unlocked stale `.pyrn-install.<guid>` directories on subsequent installs or `pyrn self` commands.
  - Pass bare `X.Y.Z` (without a leading `v`) in `PYRN_VERSION` and forward the running standalone
    executable's directory via `PYRN_INSTALL_DIR`.

## [0.2.3] - 2026-11-27

### Fixed

- **Enforce `testpaths` in `DependencyGraph` (`crates/pyrn-core`):**
  - Exclude `test_*.py` scripts outside configured `testpaths` (such as `scripts/test_*.py`) from
    `tests_by_file` so `--tia` and `--cache` match `pytest` discovery and never try to collect CLI
    scripts as test modules.

## [0.2.2] - 2026-11-27

### Fixed

- **Fail-closed TIA on git diff errors (`crates/pyrn-runner`):**
  - Fall back to `FullVerified` (running the full suite) instead of selecting zero tests when
    `git merge-base` or `git diff` against `--base` fails (such as shallow CI clones).
- **Exact `merge-base` diffing (`crates/pyrn-core`):**
  - Resolve `git merge-base <base> HEAD` when `--base` is not `HEAD` so PR merge commits and
    branches behind `origin/main` diff only their own changes.
- **Bypass CAS reads on TIA `FullVerified` fallback (`crates/pyrn-runner`):**
  - Skip serving cached passing hits when TIA fails closed to `FullVerified` due to an unmapped
    non-Python file, global trigger, or git diff error, executing selected tests cold while still
    seeding fresh cache entries afterwards.

## [0.2.1] - 2026-11-26

### Fixed

- **Prevent `FORCE_COLOR` / `CLICOLOR_FORCE` bleed into worker subprocesses (`action.yml`, `crates/pyrn-runner`):**
  - Removed `export FORCE_COLOR=1` from `action.yml` (`RichOutput` already detects `GITHUB_ACTIONS`
    without mutating worker environments) and added `FORCE_COLOR` / `CLICOLOR_FORCE` to
    `STRIPPED_ENV_KEYS` so tests asserting on subprocess `pytest` stdout never see unexpected ANSI
    escape codes.
- **Actionable failure tracebacks (`crates/pyrn-cli`):**
  - Show the trailing 14 lines (highlighting `E ` assertion lines in red) inside the Rich
    `Failures / Faults / Flakes` panel rather than stopping after the first 6 header lines.

## [0.2.0] - 2026-11-26

### Added

- **First-party GitHub Action (`action.yml`) and ecosystem integration:**
  - Added a reusable composite GitHub Action (`dariuszpanas/pyrn`) supporting `run`, `plan`,
    `doctor`, and `config` with SHA-256 verified standalone binary downloads cached in
    `$RUNNER_TEMP`, safe bash array argument assembly, structured `$GITHUB_OUTPUT` metrics from
    `CompactReceipt`, and `$GITHUB_STEP_SUMMARY` Markdown tables.
  - Added `.pre-commit-hooks.yaml` (`pyrn-doctor`, `pyrn-tia`), copy-paste examples under
    `examples/` (`ci-pytest-coverage.yml`, `tia-shadow.yml`, `pyrn.toml`), and a dedicated
    [GitHub Actions](github-actions.md) guide.
- **Rich CLI presentation and lifecycle subcommands (`crates/pyrn-cli`):**
  - Integrated `fast-rich` (`=0.4.0`) for rounded Unicode panels, aligned key-value tables, styled
    verdict indicators, framed Rich `--help` and stderr error panels, and a global `--plain` flag
    respecting `NO_COLOR`, `FORCE_COLOR`, `GITHUB_ACTIONS`, and TTY width while keeping `--json`,
    `--ndjson`, and `--metrics-kv` completely unframed.
  - Added `pyrn config show|init`, `pyrn self status|update` (detecting `standalone`, `uv-tool`, and
    `cargo` installs), and `pyrn completion bash|zsh|fish|powershell|elvish`.

### Changed

- **Continuous cold `--cov-sysmon` coverage and large-suite batching (`crates/pyrn-runner`):**
  - Keep per-worker `coverage.Coverage` active continuously across work units in cold runs and
    commit once at graceful worker shutdown (extending shutdown drain timeout to `15 s`), removing
    hundreds of per-unit `stop()`/`save()`/`start()` cycles.
  - Avoid over-sharding medium files when large suites already have abundant file-level parallelism,
    and pack consecutive tiny files (up to 6 files / `1,200 ms`) per unit to cut per-unit collection
    overhead and raise worker efficiency.

## [0.1.1] - 2026-11-26

### Fixed

- **Import-time `--cov-sysmon` coverage parity (`crates/pyrn-runner`):**
  - Start the `coverage.Coverage` controller at worker boot before importing `pytest`, framework
    setup hooks, `conftest.py`, or running test collection, and keep it active through
    module/class/function fixture teardown so top-level `import`, `class`, `def`, and module
    constant statements are recorded with `pytest-cov` parity under CPython 3.12+ `sys.monitoring`.
  - Scope per-unit coverage activation cleanly so warm daemon workers do not accidentally reuse a
    previous request's coverage controller when a subsequent run disables `--cov-sysmon`.
- **Relative `--cov-out` path resolution (`crates/pyrn-runner`):**
  - Resolve relative `--cov-out` paths (such as bare `--cov-out .coverage`) against `project_root`
    and skip empty parent directory creation before calling `coverage combine`.

## [0.1.0] - 2026-11-26

First public beta release of `pyrn`.

### Added

- **Pure-Rust symbol-level Test Impact Analysis (`crates/pyrn-core`):**
  - Parallel Python AST parser (`rustpython-parser` + `rayon`) with `def`/`class` symbol-level
    diffs and module-preamble fail-closed guards.
  - Fixture-scoped `conftest.py` resolution (`smart_fixture_scoped` and `strict_all_imports`),
    Django settings/migration/template rules, zero-static inherited `unittest.TestCase` handling,
    confidence tiers (`strict`, `transitive`, `full`), and fail-closed `UnknownPathPolicy::Full`.
  - Pure in-memory default build (`default-features = false`, `#![forbid(unsafe_code)]`) exposing
    `TreeSource`, `InMemoryTree`, and `plan_python_tests` with authoritative `base_tree` policy
    loading and zero FS, SQLite/C FFI, or subprocess dependencies.
  - Optional `fs` (parallel filesystem tree loader), `cache` (SQLite WAL `CasTestCache`), and
    `process` (read-only Git symbol diffing and `replay-git`) Cargo features.
- **Role-segregated BLAKE3 content-addressed test cache (`CasTestCache`):**
  - Multi-process ACID SQLite WAL cache keyed by 64-hex domain-separated `pyrn.test-key.v1`
    closure digests incorporating static/dynamic `os.environ` reads and PEP 669 + PEP 578 traces.
  - Strict `SlotRole::{Agent, Verify}` directory and primary-key isolation; failed, errored,
    skipped, flaky, and tainted tests are never served as cache hits.
- **Isolated cold & warm-pool execution engine (`crates/pyrn-runner`):**
  - Persistent live `pytest.Session` workers with affinity lanes (`hermetic`, `sqlite_django`,
    `serial_external`), LPT + heavy-file sharding, and sticky work-stealing.
  - Container- and SMT-aware `-w auto` worker budgeting (`ResourceBudget`) computing the minimum of
    physical CPU cores, `available_parallelism`, Linux cgroups v2/v1 CPU quota and cpuset,
    container memory OOM guard (`75% / worker_mem_mb`), `PYRN_MAX_WORKERS`, config `max_workers`,
    and scheduled units.
  - BLAKE3-keyed `:memory:` (`sqlite3.backup()`) and file-backed SQLite migration template cloning.
  - Compact Windows `MAX_PATH`-safe RAII sandboxes, stripped ambient pytest/xdist/coverage env
    vars, disjoint loopback port ranges, authenticated loopback TCP IPC (128-bit `getrandom`
    tokens), hard per-test watchdogs (`--test-timeout`), crash respawn with sibling requeue,
    `--reruns` flake detection, opt-in `pure_autouse_guards` hybrid direct fast-path, and built-in
    `--cov-sysmon` shard merging.
  - Strict negative CAS skip-list execution guaranteeing inherited `unittest.TestCase` and
    dynamically generated tests are never silently dropped.
- **Standalone CLI (`crates/pyrn-cli`) and zero-dependency Python wheel (`src/pyrn/`):**
  - Unified `pyrn` subcommands: `run`, `plan`, `daemon start|status|stop`, `cache status|prune`,
    `doctor`, and `replay-git` with stable `0`/`1`/`2` exit codes.
  - Bounded `<= 2,048 B` `CompactReceipt` (`pyrn.receipt.v1`), `<= 128 B` `CrashCapsule`,
    `--ndjson` `StreamEvent` output, and configurable `--metrics-kv` / `--metrics-prefix`
    (`PYRN_METRIC` default, `PYRN_METRICS_PREFIX` env var).
  - Zero-dependency `py3-none-<platform>` Python wheel bundling the standalone Rust `pyrn`
    executable without PyO3.
- **Documentation site:**
  - Complete Zensical documentation with light/dark/system Rust-amber theme, animated `PyRn`
    wordmark, stdlib-only link and fragment checker (`scripts/check_docs.py`), CI docs job, and
    GitHub Pages deployment workflow.

## How entries are organized

Keep new user-visible changes under `## [Unreleased]` using the standard Keep a Changelog headings:

| Heading | Use it for |
| --- | --- |
| `Added` | New commands, configuration keys, library APIs, or capabilities |
| `Changed` | Changes to existing behavior, defaults, or output contracts |
| `Deprecated` | Supported behavior scheduled for removal |
| `Removed` | Behavior or interfaces no longer present |
| `Fixed` | Bug fixes and soundness or parity regressions |
| `Security` | Vulnerability fixes or trust-boundary changes |
