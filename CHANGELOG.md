# Changelog

All notable changes to `pyrn` are maintained in [docs/changelog.md](docs/changelog.md) and
published at [dariuszpanas.github.io/pyrn/changelog.html](https://dariuszpanas.github.io/pyrn/changelog.html).

This project follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.1] - 2026-12-01

### Added

- **Fail-closed empty-collection caching (`crates/pyrn-core`, `crates/pyrn-runner`, `crates/pyrn-cli`):**
  - Added `[runner].pure_collection_hooks` (and `[tool.pyrn.runner].pure_collection_hooks`) with
    path normalization, deduplication, and traversal/absolute path rejection.
  - Added `collection_empty_cache` SQLite WAL storage (`CasTestCache`), static collection-surface
    and import-surface AST proving (handling PEP 563 annotations, `TestCase`/`Enum` hooks,
    ancestor `__init__.py` packages, PEP 420 namespaces, PEP 562 `__getattr__`/`__path__`,
    trusted-library shadowing, and pytest prepend-mode sibling imports), and
    `compute_file_collection_keys` (`pyrn.collection-key.v1`).
  - Integrated `collection_empty_cache` into `pyrn-runner` with fail-closed `collection_env_fp`
    hashing, startup and collection hook verification in `pyrn_worker.py`, priority batching of
    likely-empty candidates on clean unexecuted cold workers, monotonic cross-tier dual-seeding,
    `deselected` and `--fail-on-empty` parity, and full fallback re-execution when dynamic
    non-conftest plugins are registered.

### Fixed

- **Portable zero-subprocess CAS runtime environment fingerprinting (`crates/pyrn-runner`):**
  - Fingerprinted the resolved Python interpreter binary, stdlib, `site-packages`, `[pytest11]`
    entry points, user-site, `.pth`/editable targets, `PYTHONPATH`, and auto-discovered or
    explicit pytest configs (including `pythonpath`) into `pyrn.cas-env.v2` and daemon worker
    recycling, failing closed on `PYTHONHOME`, missing stdlib/`site-packages`, or unallowlisted
    executable `.pth` lines.
- **Monotonic cross-tier CAS dual-seeding (`crates/pyrn-runner`):**
  - Dual-seeded strictly weaker confidence tiers (`FullVerified` -> `TransitiveImpacted` ->
    `StrictImpacted`) when seeding `test_cache` and `collection_empty_cache` so PR `--tier strict`
    runs reuse `main`-seeded `--tier full` caches without weakening stronger tiers.
- **Graph precision and package indexing (`crates/pyrn-core`, `crates/pyrn-runner`):**
  - Kept non-executable asset literal edges local instead of expanding transitively, pruned
    `TYPE_CHECKING` and PEP 562 lazy `__init__.py` fanout, indexed Python packages named
    `target`/`build`/`dist` with own-package ancestor `PackageInit` closures, and avoided spawning
    idle parallel workers on serial-only suites.

## [0.3.0] - 2026-11-29

### Added

- **Drop-in `pytest` / `pytest-xdist` / `pytest-cov` CLI parity (`crates/pyrn-cli`, `crates/pyrn-runner`, `action.yml`):**
  - **Targets & selectors**: Pytest-style `file::nodeid` targets (functions, classes, methods,
    parametrized items) with fail-fast exit code `2` on missing paths or malformed selectors, plus
    interspersed flags before or after positional targets while keeping `-- <extra args>`
    passthrough.
  - **Execution control & selection**: `-x` / `--exitfirst`, `--maxfail <N>` (with inline flake
    rerun verification), persistent `--lf` / `--last-failed`, `--lfnf <all|none>`,
    `--ff` / `--failed-first`, repeatable `--ignore` / `--ignore-glob` (CLI + `.pyrn.toml`),
    `--collect-only` / `--co`, and `--fail-on-empty` / `--no-tests-exit-code` (pytest exit code `5`
    parity while keeping 0-impact `--tia` runs exit `0`).
  - **Common flags & live output**: `-q` / `--quiet`, `-v` / `-vv`, `--tb <auto|short|long|full|line|no>`,
    captured `stdout`/`stderr`/`logging` sections on full-pytest failures, `--durations` alias on
    `--top-slow` (unbounded), `-n` short alias on `--workers`, `--rootdir` alias on `--repo`,
    repeatable `-o` / `--override-ini` and `-W` / `--pythonwarnings`, `-s` / `--no-capture` +
    `--capture=<fd|sys|no|tee-sys>` live worker stdout streaming, and a single-line interactive TTY
    `stderr` progress indicator (suppressed automatically on pipes, `--plain`, `--json`, `--ndjson`,
    `CI`, and `TERM=dumb`).
  - **Reporting**: Standard XML 1.0 `--junitxml` and `--junit-suite-name` (plus `action.yml` inputs
    and `junitxml-path` output).
  - **Coverage pipelines**: `--cov-branch`, repeatable `--cov-report` (`""`/`none`, `term`,
    `term-missing`, `:skip-covered`, `xml[:PATH]`, `json[:PATH]`, `html[:DIR]`),
    `--cov-fail-under`, `--cov-source` / `--cov`, `--cov-include`, `--cov-omit`, `--cov-config`,
    `--cov-append` (multi-phase `coverage combine --append`), `--no-cov`, `COVERAGE_FILE` fallback
    when coverage flags are active, warning-free branch-mode `COVERAGE_CORE` selection on Python
    3.12/3.13, and fail-fast `--cache` + `--cov-*` guard with `--allow-partial-cov`.
- **Zero-config pytest INI discovery & generic lane/taint rules (`crates/pyrn-core`, `crates/pyrn-runner`, `crates/pyrn-cli`):**
  - Auto-detected `pytest.ini`, `.pytest.ini`, `pyproject.toml` `[tool.pytest.ini_options]`,
    `tox.ini` `[pytest]`, and `setup.cfg` `[tool:pytest]` in pytest's official precedence order
    (`testpaths`, `python_files`, `python_classes`, `python_functions`, `norecursedirs`) and bounded
    worker traversal with `--confcutdir`.
  - Replaced hardcoded lane/taint names with configurable `serial_markers`, `tainted_markers`, and
    `tainted_fixtures` (default `["live_server"]`) in `.pyrn.toml` / `[tool.pyrn]`.

### Fixed

- **Honor `source_roots` in `.pyrn.toml` and `[tool.pyrn]` (`crates/pyrn-core`)**:
  - Parsed and normalized `source_roots` from `.pyrn.toml` / `[tool.pyrn]` and indexed both stripped
    source-root names and repo-root package names while keeping `__init__.py` packages qualified for
    relative imports.
- **Terminal coverage report alignment & plan formatting (`crates/pyrn-cli`)**:
  - Rendered `Coverage Report` verbatim under a section rule without `Panel` mid-row line-wrapping,
    and formatted zero TIA reduction as `0.0% reduction` rather than `-0.0% reduction`.
- **Windows standalone `pyrn self update` (`docs/install.ps1`, `crates/pyrn-cli`)**:
  - Handled locked Windows executable backups safely on in-place replacement, pruned stale
    `.pyrn-install.<guid>` directories, and forwarded bare `PYRN_VERSION` + `PYRN_INSTALL_DIR`.

## [0.2.3] - 2026-11-27

### Fixed

- **Enforce `testpaths` in `DependencyGraph` (`crates/pyrn-core`)**:
  - Exclude `test_*.py` helper scripts outside configured `testpaths` (e.g. `scripts/test_*.py`)
    from `tests_by_file` so `--tia` and `--cache` match pytest/discovery test selection and never
    attempt to execute CLI helper scripts as pytest test modules.

## [0.2.2] - 2026-11-27

### Fixed

- **Fail-closed TIA on git diff errors (`crates/pyrn-runner`)**:
  - Fall back to `FullVerified` (running the entire suite) instead of selecting zero tests when
    `git merge-base` or `git diff` against `--base` fails (e.g. shallow CI checkouts).
- **Exact `merge-base` diffing for branches (`crates/pyrn-core`)**:
  - Resolve `git merge-base <base> HEAD` whenever `--base` is not `HEAD` so PR merge commits and
    branches behind `origin/main` diff only their own changes.
- **Bypass CAS reads on TIA `FullVerified` fallback (`crates/pyrn-runner`)**:
  - Skip serving cached passing hits whenever TIA fails closed to `FullVerified` (e.g. unmapped
    non-Python file or global trigger change), executing all selected tests cold while still
    seeding fresh cache entries afterwards.

## [0.2.1] - 2026-11-26

### Fixed

- **Prevent `FORCE_COLOR`/`CLICOLOR_FORCE` bleed into test workers (`action.yml`, `crates/pyrn-runner`)**:
  - Stop exporting `FORCE_COLOR=1` in `action.yml` (Rich presentation already detects
    `GITHUB_ACTIONS`) and strip ambient `FORCE_COLOR`/`CLICOLOR_FORCE` from worker environments
    so subprocess pytest assertions inside user test suites never receive unexpected ANSI escape
    codes.
- **Actionable failure diagnostics (`crates/pyrn-cli`)**:
  - Display the trailing 14 lines (including highlighted `E ` assertion lines) in the Rich
    `Failures / Faults / Flakes` panel instead of truncating after the first 6 lines of traceback
    header.

## [0.2.0] - 2026-11-26

### Added

- **First-party GitHub Action (`action.yml`) & ecosystem templates**:
  - Reusable composite action (`dariuszpanas/pyrn`) supporting `run`, `plan`, `doctor`, and
    `config`, SHA-256 verified standalone binary bootstrap cached in `$RUNNER_TEMP`, `$GITHUB_OUTPUT`
    receipt metrics, and rich `$GITHUB_STEP_SUMMARY` Markdown tables.
  - Added `.pre-commit-hooks.yaml` (`pyrn-doctor`, `pyrn-tia`), ready-to-copy workflow/config
    templates under `examples/`, and [docs/github-actions.md](docs/github-actions.md).
- **Rich terminal UI & new CLI subcommands (`crates/pyrn-cli`)**:
  - Powered by `fast-rich` (`=0.4.0`): rounded Unicode panels, styled tables, verdict badges,
    framed Rich `--help` / error output, and global `--plain` flag honoring `NO_COLOR`,
    `FORCE_COLOR`, `GITHUB_ACTIONS`, and TTY state (while keeping `--json`, `--ndjson`, and
    `--metrics-kv` pure).
  - Added `pyrn config show|init`, `pyrn self status|update`, and
    `pyrn completion bash|zsh|fish|powershell|elvish`.

### Changed

- **Continuous cold `--cov-sysmon` coverage & large-suite scheduler (`crates/pyrn-runner`)**:
  - Keep the per-worker `coverage.Coverage` controller running continuously across units during cold
    runs and save once on graceful worker shutdown, eliminating hundreds of per-unit SQLite flush
    cycles and increasing statement coverage parity.
  - Tail-aware heavy-file sharding and tiny-file batching (`<= 6` files / `1,200 ms` budget) cut
    per-file collection overhead and improve worker parallel efficiency on large multi-hundred-file
    suites.

## [0.1.1] - 2026-11-26

### Fixed

- **Import-time `--cov-sysmon` coverage parity (`crates/pyrn-runner`)**: start worker coverage
  controllers at worker boot before importing `pytest`, framework hooks (`django.setup()`),
  `conftest.py`, or collecting test modules, and keep coverage active through module/class/function
  fixture teardown so top-level imports, `class`/`def` definitions, constants, and teardown paths
  match `pytest-cov` totals under CPython 3.12+ `sys.monitoring`.
- **Relative `--cov-out` path handling (`crates/pyrn-runner`)**: resolve relative `--cov-out`
  paths (including bare filenames such as `--cov-out .coverage`) against the project root before
  creating parent directories and invoking `coverage combine`.

## [0.1.0] - 2026-11-26

First public beta release of `pyrn`.

### Added

- **Pure-Rust symbol-level Test Impact Analysis (`crates/pyrn-core`)**: parallel AST parser
  (`rustpython-parser` + `rayon`), `def`/`class` symbol-level diffs with preamble fail-closed
  guards, fixture-scoped `conftest.py` resolution, Django settings/migration/template rules,
  fail-closed `UnknownPathPolicy::Full`, and zero-checkout in-memory embedding via `TreeSource`
  and `plan_python_tests` (`default-features = false`, `#![forbid(unsafe_code)]`).
- **Role-segregated BLAKE3 content-addressed test cache (`CasTestCache`)**: multi-process SQLite
  WAL cache keyed by domain-separated 64-hex `pyrn.test-key.v1` digests, strictly segregated by
  `SlotRole::{Agent, Verify}` and refusing to cache failed, skipped, errored, flaky, or tainted
  tests.
- **Isolated cold & warm-pool execution engine (`crates/pyrn-runner`)**: persistent `pytest.Session`
  workers, container- and SMT-aware `-w auto` worker budgeting (physical cores,
  `available_parallelism`, Linux cgroups v2/v1 CPU/cpuset/memory OOM guard), `:memory:` and
  file-backed SQLite migration template cloning, compact Windows-safe sandboxes, disjoint loopback
  ports, built-in PEP 669 + PEP 578 + `os.environ` tracing, `--cov-sysmon` coverage shard merging,
  hard watchdogs, crash respawn, and `--reruns` flake detection.
- **Standalone CLI (`crates/pyrn-cli`) & zero-dependency Python wheel (`src/pyrn/`)**: unified
  `pyrn` binary (`run`, `plan`, `daemon`, `cache`, `doctor`, `replay-git`), bounded `<= 2,048 B`
  `CompactReceipt` (`pyrn.receipt.v1`), `<= 128 B` `CrashCapsule`, `--ndjson` streaming,
  configurable `--metrics-kv` / `--metrics-prefix`, deterministic `0`/`1`/`2` exit codes, and a
  `py3-none-<platform>` wheel with zero PyO3 or Python runtime dependencies.
- **Documentation site**: full Zensical documentation published to GitHub Pages with offline link
  and anchor verification (`scripts/check_docs.py`).
