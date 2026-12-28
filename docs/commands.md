# Command reference

`pyrn` exposes eleven subcommand groups covering test execution, differential parity qualification, pure in-memory Test Impact Analysis, pre-push revision validation, warm worker pool lifecycle, content-addressed cache maintenance, configuration inspection/scaffolding, environment diagnostics, read-only Git history replay, self-management, and shell completions.

Run `pyrn <command> --help` (or `pyrn <group> <subcommand> --help`) to inspect the exact options supported by your installed binary.

## Command index

| Command | Purpose | Executes tests | Reads Git |
| --- | --- | --- | --- |
| [`pyrn run`](#pyrn-run) | Execute tests via `--backend=auto\|pyrn\|pytest` (isolated cold or warm-daemon workers, native `pytest`, or hybrid `--pytest-files` quarantine) with optional `--tia` and experimental `--cache`. | Yes (unless 100% CAS hit) | With `--tia`/`--cache` (`git ls-files` when `.git` exists; `git cat-file` symbol diff with `--base`) |
| [`pyrn qualify`](#pyrn-qualify) | Compare native `pytest` against pure `pyrn` workers on the exact same test selection and report parity, timing speedup, and `quarantine_candidates`. | Yes (both legs, isolated caches) | No |
| [`pyrn plan`](#pyrn-plan) | Pure in-memory symbol-level TIA and cache-key planning. | No | Read-only (`git ls-files` when `.git` exists; `git cat-file` symbol diff with `--base`) |
| [`pyrn pre-push`](#pyrn-pre-push) | Validate the outgoing revision range supplied by pre-commit or Git. | Yes (unless no impact/CAS hit) | Yes (read-only) |
| [`pyrn daemon start`](#pyrn-daemon-start) | Run a persistent warm Python worker pool in the foreground. | Serves `pyrn run --daemon` | No |
| [`pyrn daemon status`](#pyrn-daemon-status) | Query liveness, worker split, and code/migration epoch of the active daemon. | No | No |
| [`pyrn daemon stop`](#pyrn-daemon-stop) | Gracefully shut down the active warm daemon and its worker processes. | No | No |
| [`pyrn cache status`](#pyrn-cache-status) | Show SQLite WAL CAS cache entry counts (including `Empty-collect` and its hit counter), distinct projects, and disk footprint (alias: `pyrn cache stats`). | No | No |
| [`pyrn cache prune`](#pyrn-cache-prune) | Remove stale CAS cache entries older than `--max-age-days`. | No | No |
| [`pyrn cache clear`](#pyrn-cache-clear) | Remove the SQLite CAS database (and WAL/SHM sidecars), recovering even corrupt databases. | No | No |
| [`pyrn config show`](#pyrn-config) | Display effective merged configuration from pytest configs, `pyproject.toml`, and `.pyrn.toml`. | No | No |
| [`pyrn config init`](#pyrn-config) | Scaffold a starter `.pyrn.toml` in the repository root. | No | No |
| [`pyrn doctor`](#pyrn-doctor) | Inspect worker resource budget, Python/pytest/coverage/`sys.monitoring`, config, cache, daemon, and slow history. | No | No |
| [`pyrn replay-git`](#pyrn-replay-git) | Replay recent non-merge commits (read-only) to measure TIA recall and reduction. | No | Yes (read-only) |
| [`pyrn self status`](#pyrn-self) | Show version, executable path, target triple, and detected install channel. | No | No |
| [`pyrn self update`](#pyrn-self) | Update `pyrn` via the detected installation channel (`--dry-run`, `--version`). | No | No |
| [`pyrn completion`](#pyrn-completion) | Emit shell completion scripts (`bash`, `zsh`, `fish`, `powershell`, `elvish`). | No | No |

Global flags accepted on every command:

| Flag | Short | Effect |
| --- | --- | --- |
| `--plain` | — | Disable ANSI colors and Unicode box borders in human-readable output. |
| `--help` | `-h` | Print Rich-formatted help and exit `0`. |
| `--version` | `-V` | Print package version and exit `0`. |

## `pyrn pre-push`

The `pyrn-tia` hook in `.pre-commit-hooks.yaml` invokes `pyrn pre-push`. It reads
`PRE_COMMIT_FROM_REF`, `PRE_COMMIT_TO_REF`, and optional `PRE_COMMIT_LOCAL_BRANCH`, verifies that the outgoing candidate is the
checked-out `HEAD`, and runs TIA against the supplied base with the agent CAS cache. It includes
the complete outgoing range, even when the last commit changes only documentation. It never
substitutes `HEAD` or `HEAD~1` for the supplied base.

If no base is supplied, the base object is unavailable locally, the base cannot be verified as
an ancestor of `HEAD` (including rollback or divergent force pushes), or the native mode receives
different bases for the same candidate, it runs the full suite without CAS reads. No fetch is
performed. The checkout must have no tracked or untracked changes (Git-ignored files are allowed).
An unavailable candidate or a candidate other than `HEAD` exits `2` before tests run: check out
that candidate and push its ref separately. The adapter does not check out other revisions.

| Flag | Effect |
| --- | --- |
| `--repo <PATH>` | Git repository root to validate; defaults to `.`. Subdirectories are rejected. |
| `--python <EXE>` | Test interpreter; also accepts `PYRN_PYTHON`. Otherwise uses normal project detection. |
| `-w`, `--workers <N\|auto>` | Normal worker budget; defaults to `auto`. |
| `--json` | Emit the delegated run's JSON result. |
| `--git-hook [REMOTE URL]` | Read every native pre-push update from stdin instead of pre-commit environment metadata. |

**Scope of the pre-commit integration:** pre-commit exposes only one outgoing revision pair to
its child hooks. Its current adapter selects the first applicable ref update; the remaining
updates are not forwarded. Therefore `pyrn-tia` validates that supplied candidate and range, not
an entire multi-ref push. Use the native mode below when a push can update several refs. See
[pre-commit's environment contract](https://pre-commit.com/#pre-push) and
[its push adapter](https://github.com/pre-commit/pre-commit/blob/main/pre_commit/commands/hook_impl.py).

A dedicated native `.git/hooks/pre-push` can invoke:

```sh
#!/bin/sh
exec pyrn pre-push --git-hook "$@"
```

Make the hook executable on POSIX systems. If another hook is already installed, integrate this
invocation into that hook rather than replacing it. Native mode parses and validates **all**
updates before executing tests. It allows multiple refs pointing at the checked-out candidate;
if any outgoing candidate differs from `HEAD`, it rejects the push so each candidate can be
checked out and pushed separately. Deleted refs need no test execution. Malformed input exits `2`.

For pre-commit configurations, the supplied hook has `always_run: true`, so deleting a file does
not make the framework skip the adapter just because there are no remaining filenames to pass.
An explicit manual `pyrn pre-push` invocation without ref metadata runs the full uncached suite.

## Exit codes and stream contract

Every subcommand follows one deterministic exit code contract:

| Exit code | Meaning |
| --- | --- |
| `0` | All selected tests passed (`pass`), every failing test passed on rerun (`flaky`), `pyrn qualify` verified full parity, or an informational/management command succeeded (`plan`, `daemon start`, running `daemon status`, `daemon stop`, `cache status`/`stats`, `cache prune`, `cache clear`, healthy `doctor`, `replay-git`). |
| `1` | Deterministic test failure, setup/teardown error, worker crash, or timeout (`failed` / `timed_out`), `pyrn qualify` parity divergence, `pyrn daemon status` when no active daemon is running, or `pyrn doctor` when Python or `pytest` is missing/unusable. |
| `2` | Collection error (pytest exit code 2 parity, including shared collection errors in `pyrn qualify`), invalid CLI arguments, invalid `--role` / `--tier` / `--workers` / `--backend` value, missing repository or target file path, malformed `file::nodeid` selector, missing daemon on `daemon stop`, missing `coverage` or malformed `--cov-config`, missing native executable in the Python launcher, or any other configuration/operational error. |
| `4` | Pytest usage error such as an invalid `-m` / `-k` filter expression or a missing explicit `file::nodeid` target during collection (pytest exit code 4 parity). |
| `5` | Unexpected empty collection (including shared empty collection in `pyrn qualify` or a filter matching nothing). Use `--allow-empty` or `--no-tests-exit-code 0` to allow it. A verified zero-impact plan and actual cache hits still succeed. |

Stream conventions:

- **`stdout`** carries human-readable summaries, `--json` envelopes, `--ndjson` events and `--metrics-kv` lines.
- **`stderr`** carries [run progress](#following-a-run), CLI argument errors, operational errors, warnings and the readiness banner printed by `pyrn daemon start`.
- **Output mode interactions in `pyrn run`**:
  - `--json` prints a single JSON envelope to `stdout` (which includes `metrics_kv`) and suppresses both the human summary and standalone `--metrics-kv` output.
  - `--ndjson` suppresses both the human summary and standalone `--metrics-kv` stdout lines so `stdout` remains strictly valid JSONL.
  - `--receipt-out <PATH>` and `--json-out <PATH>` create parent directories automatically and write files without altering `stdout`.

## Python interpreter resolution

Every subcommand that accepts `--python` resolves the target interpreter in this exact order:

1. Explicit `--python <PATH>` flag or non-empty `PYRN_PYTHON` environment variable. Relative paths containing a path separator (such as `.venv/bin/python` or `..\venv\Scripts\python.exe`) are resolved upfront against `--repo` and caller CWD so `run`, `doctor`, `daemon`, and `cache` behave consistently across working directories and platforms.
2. Active environments from `VIRTUAL_ENV`, `UV_PROJECT_ENVIRONMENT`, then `CONDA_PREFIX`.
3. Project-local environments in `.venv`, `venv`, then `env`.
4. Python on the system path. Windows Store aliases are skipped.

The `run`, `plan`, `doctor`, `config`, `cache` and `daemon` commands look upward
for project configuration. A run keeps default test selection within
the directory where you launched the command. Pass
`--repo .` to keep the project root at the current directory.

---

## `pyrn run`

!!! note "Changed in 0.8.0"
    PyRN 0.8.0 adds implicit `run`, exit `5` on unexpected empty collection,
    configured coverage/JUnit reporting, the native `pytest` backend
    (`--backend=auto|pyrn|pytest`), per-file hybrid quarantine (`--pytest-files`),
    `Summed test phase time` / active-worker `Worker balance` diagnostics, and
    the call-based experimental `--cache` behavior. Check the installed CLI
    version before relying on these defaults in CI.

Execute pytest targets across an isolated cold worker pool or a running warm daemon, optionally combining symbol-level TIA (`--tia`), SQLite WAL CAS caching (`--cache`), PEP 669 + PEP 578 + `os.environ` tracing (`--trace`), flake reruns (`--reruns`), and Python 3.12+ `sys.monitoring` coverage (`--cov-sysmon`).

```sh
pyrn [run] [OPTIONS] [TARGETS]... [-- <EXTRA_PYTEST_ARGS>...]
```

The default command is `run`. Try `pyrn`, `pyrn -k login` or
`pyrn tests/test_login.py -vv`. Named subcommands retain their own options.
Use `pyrn run ./plan` for a path that would otherwise be read as a subcommand.

Run commands and daemon startup require Python 3.12+ and pytest 8.4+.
Use `pyrn doctor` to check the selected environment. An unsupported runtime
exits before collection with status 2 for a run or 1 for doctor. With
`--json`, look for `ok: false` and the upgrade message in `error`.

Test paths and node IDs in pytest's `addopts`, `PYTEST_ADDOPTS` and the
arguments after `--` combine with explicit targets. Relative paths use the directory
where you invoked PyRN. For example, `addopts = integration` selects that
directory even when `testpaths` points to `unit`. If a plugin argument
could be either an option value or a test path, PyRN reports the ambiguity.
Write a value as `--option=value` or place a target before the plugin flag.

PyRN combines coverage and JUnit options from pytest configuration,
`PYTEST_ADDOPTS`, the command line and the arguments after `--`. Coverage
sources accumulate until `--cov-reset`. Explicit report paths and thresholds
take precedence. PyRN writes one combined JUnit report across workers,
with one error per failed collector even when several workers see it.
For example, a configured `--cov-fail-under=95` still applies when you pass
`--cov-report=term`. A failed coverage gate returns 1 even if all tests pass.
Explicitly disable coverage with `--no-cov` or clear configured options with
`-o addopts=`. Unsupported reporting options such as `--cov-context` produce
an error. Use pytest directly if the project requires those features.

A bare `--cov` measures all sources. An explicitly empty source such as
`--cov=` leaves other named sources in effect and raises a usage error
if it is the only source. This can catch an empty variable in CI.
A final `--cov-reset` without a new source leaves inherited pytest-cov
reports and thresholds inactive. JUnit reporting remains independent.

When you start PyRN below a project root, it keeps your working directory
for relative pytest ignore rules, coverage configuration, and report paths.
For example, a run from `tests/` can inherit `--cov=src` from a parent
`pytest.ini` and enforce a threshold in `tests/.coveragerc`. An explicit
`--repo` sets the working directory for that run.

### Target and pass-through argument parsing

Positional arguments before `--` are treated as target test files, directories, or pytest-style `file::nodeid` selectors (functions, classes, methods, and parametrized items), and may appear before or after `pyrn` flags just like `pytest`. Any explicitly supplied target path that does not exist on disk exits with code `2`. Additional pytest flags not handled directly by `pyrn` can be passed verbatim after `--`:

```sh
pyrn run tests/unit/test_billing.py::TestInvoice::test_tax[eu] -vv --durations=20 -- --setup-show
```

PyRN reserves top-level `--trace` for dependency tracing. Under `--backend=auto` (the default)
or `--backend=pytest`, interactive debugging and inspection flags delegate directly to native
`python -m pytest` with inherited TTY stdio:

```sh
pyrn --pdb tests/test_billing.py
pyrn -- --trace tests/test_billing.py
pyrn --markers
pyrn --fixtures tests/test_billing.py
pyrn --fixtures-per-test tests/test_billing.py
```

Interactive/inspection passthrough is rejected with exit code `2` when combined with
`--backend=pyrn`, structured output flags (`--json`, `--ndjson`, `--receipt-out`, `--json-out`,
`--metrics-kv`), explicit CLI `--cov*` flags, `--daemon`, `--cache`, `--tia`/`--base`/`--changed`,
`--trace`/`--trace-out`, or `--reruns` (and explicit `--junitxml` for `--markers`, `--fixtures`,
or `--fixtures-per-test`).

If permissions prevent creating the cache directory, an ordinary run uses
temporary storage and warns on stderr. The next run cannot reuse that
temporary data. Daemon and failure-history commands still need persistent storage.
For coverage, set `--cov-out` or `COVERAGE_FILE` to a writable, persistent
location. PyRN stops if the coverage database would disappear after the run.

### Options

| Flag | Short / Alias | Env var | Default | Description |
| --- | --- | --- | --- | --- |
| `--repo <REPO>` | `--project`, `--rootdir` | — | inferred | Target repository root directory. |
| `--python <PYTHON>` | — | `PYRN_PYTHON` | auto-detected | Python interpreter executable used by workers. |
| `--tia` | — | — | `false` | Enable symbol-level TIA (`pyrn-core`) to select only impacted test files. |
| `--base <BASE>` | — | — | unset (`HEAD` if `--tia` without `--changed`) | Git base ref for read-only symbol diffing (e.g., `HEAD`, `main`, `origin/main`). Implies `--tia`. |
| `--changed <CHANGED>` | — | — | empty | Explicit changed repo-relative paths (repeatable or comma-separated). Implies `--tia`, marks present paths `ChangedSymbols::All` and absent paths `ChangedSymbols::Deleted`, and still consults `--base` when supplied for base-tree policy/Django authority. |
| `--cache` | — | — | `false` | Enable experimental, best-effort SQLite WAL content-addressed test result caching (`CasTestCache`); declines reuse when suites mutate plugins, read `os.getcwd()`/`os.environ` at startup, or require session finalization. Cache-only tracing can stop early if a session cannot save results; add `--trace` or `--trace-out` for a complete trace. Incompatible with `--backend=pytest`. |
| `--daemon` | — | — | `false` | Route test execution through a running warm daemon for `(role, repo, python)`, streaming live progress, `-v`/`-vv` rows, `--progress log`, `--ndjson`, and lossless `-s` stdout during the run. Incompatible with `--backend=pytest`. |
| `--backend <MODE>` | — | — | `[runner].backend` (`auto`) | Execution backend: `auto`, `pyrn`, or `pytest`. Under `auto`, interactive/inspection flags (`--pdb`, `--markers`, `--fixtures`, `--fixtures-per-test`, `-- --trace`) and `<= 2`-file cold runs without PyRN-only options (including `-w > 1`) delegate to native `pytest` (with deferred in-process runtime-floor validation on `auto` tiny cold runs), while multi-file, `-w > 1`, TIA, cached, or daemon runs use PyRN workers. Explicit `--backend=pytest` runs native `pytest` (preserving `pytest-xdist` flags such as `-n` / `-p xdist` and configured xdist `addopts` when requested) and rejects `--daemon`, `--cache`, `--tia`/`--base`/`--changed`, `--trace`/`--trace-out`, and `--reruns` with exit code `2`. |
| `--pytest-files <PATTERN>` | — | — | empty | Test file path, directory prefix, or segment-aware glob pattern quarantined to native `pytest` while remaining files execute on PyRN workers (repeatable; merged with `[runner].pytest_files` and rebased relative to `--repo` when invoked from a subdirectory). See [Hybrid `pytest` quarantine lane](execution-engine.md#hybrid-pytest-quarantine-lane). |
| `--role <ROLE>` | — | — | `agent` | Cache and daemon isolation role: `agent` or `verify`. |
| `--tier <TIER>` | — | — | `strict` | TIA/cache confidence tier: `strict` (`strict_impacted`), `transitive` (`transitive_impacted`), or `full` (`full_verified`). |
| `--workers <WORKERS>` | `-w`, `-n` | `PYRN_MAX_WORKERS` (cap under `auto`) | `auto` | Worker count: `auto` (physical cores + cgroup CPU/memory budget) or positive integer `>= 1`. |
| `--cov-sysmon` | — | `COVERAGE_CORE` (optional override) | `false` | Capture Python 3.12+ `COVERAGE_CORE=sysmon` coverage into per-worker shards and merge at run end. Authoritative coverage gates should run in cold mode (without `--daemon`) so module import-time lines are measured cleanly. |
| `--cov-branch` | — | `COVERAGE_CORE` (auto-selected when unset) | `false` | Enable branch coverage measurement (`branch=True`). Implies `--cov-sysmon` and lets `coverage.py` choose its branch-capable core when `COVERAGE_CORE` is unset (avoiding `no-sysmon` warnings on Python 3.12/3.13). |
| `--cov-append` | — | — | `false` | Preserve and append newly measured shards into an existing `.coverage` data file (`coverage combine --append`). Implies `--cov-sysmon`. |
| `--no-cov` | — | — | `false` | Disable coverage collection even if `--cov` / `--cov-*` flags are also passed. |
| `--cov-out <COV_OUT>` | — | `COVERAGE_FILE` (when coverage is active) | `<cache>/<role>/<proj>/<rt>/coverage/.coverage` | Destination path for merged `--cov-sysmon` coverage file (implies `--cov-sysmon`; falls back to `COVERAGE_FILE` only when coverage is enabled via CLI flags). |
| `--cov[=<MODULE_OR_PATH>]` | — | — | unset | Add a source such as `--cov src` or `--cov .`. A test file, node ID or `tests/` following bare `--cov` stays a test target. Use `=` for an ambiguous source. |
| `--cov-reset` | — | — | unset | Clear coverage sources specified earlier. |
| `--cov-source <MODULE_OR_PATH>` | — | — | unset | Module/package names or paths to measure under `--cov-sysmon` (repeatable or comma-separated; overrides `source`/`source_pkgs` in config and implies `--cov-sysmon`). |
| `--cov-include <PATTERN>` | — | — | unset | Filename glob patterns to include under `--cov-sysmon` (repeatable or comma-separated; mutually exclusive with `--cov-source` and implies `--cov-sysmon`). |
| `--cov-omit <PATTERN>` | — | — | unset | Filename glob patterns to omit under `--cov-sysmon` (repeatable or comma-separated; implies `--cov-sysmon`). |
| `--cov-config <PATH>` | — | — | auto-discovered | Explicit `coverage.py` configuration file (`.coveragerc` / `pyproject.toml`) forwarded to worker capture and `coverage combine --rcfile` (resolved relative to `--repo`; fails with exit `2` if missing/malformed; implies `--cov-sysmon`). |
| `--cov-report <SPEC>` | — | — | empty | Generate post-merge coverage reports (`""`/`none` to suppress terminal table while preserving `--cov-fail-under`, `term`, `term-missing`, `term[:skip-covered]`, `term-missing:skip-covered`, `xml[:PATH]`, `json[:PATH]`, `html[:DIR]`; repeatable; implies `--cov-sysmon`). |
| `--cov-fail-under <PCT>` | — | — | unset | Fail with exit code `1` when total coverage percentage is below `PCT` (`0..=100`; implies `--cov-sysmon`; `.coveragerc` / `pyproject.toml` `fail_under` is also enforced automatically even when this flag and `--cov-report` are omitted). |
| `--allow-partial-cov` | — | — | `false` | Explicitly allow combining `--cache` or `--tia` with coverage capture even though cached or unimpacted tests skip Python execution (by default `--cache` or `--tia` + any `--cov-*` flag fails fast with exit code `2`). |
| `--metrics-kv` | — | — | `false` | Emit `<PREFIX> key=<i64> ...` telemetry line to `stdout` (suppressed under `--json` and `--ndjson`). |
| `--metrics-prefix <PREFIX>` | — | `PYRN_METRICS_PREFIX` | `PYRN_METRIC` | Prefix for `--metrics-kv` output. |
| `--receipt-out <PATH>` | — | — | unset | Write bounded `<= 2,048 B` `CompactReceipt` JSON (`pyrn.receipt.v1`) to `PATH`. |
| `--json-out <PATH>` | — | — | unset | Write a detailed JSON report to `PATH`, with `impact`, `full_fallback_reasons` (when TIA is active), and `cas_reads_bypassed` (when caching or CAS bypass is active). The report omits the daemon's internal startup environment. |
| `--junitxml <PATH>` | `--junit-xml` | — | unset | Write standard XML 1.0 JUnit report (`<testsuites>` / `<testsuite>` / `<testcase>`) to `PATH`, including cached and flaky test metadata. |
| `--junit-suite-name <NAME>` | — | — | `pyrn` | Suite name recorded in `--junitxml` output. |
| `--json` | — | — | `false` | Print structured `pyrn.v1` JSON envelope (receipt, budget, metrics, impact) to `stdout`. |
| `--ndjson` | — | — | `false` | Stream `StreamEvent` NDJSON lines to `stdout` (suppresses human summary and `--metrics-kv`). |
| `--reruns <N>` | — | — | `0` | Auto-rerun non-`TimedOut` failing tests up to `N` times to classify flakes (`ExecVerdict::Flaky`). |
| `--exitfirst` | `-x` | — | `false` | Stop scheduling, cancel in-flight sibling workers, and exit immediately on the first deterministic failure (equivalent to `--maxfail=1`). |
| `--maxfail <N>` | — | — | unset | Stop execution and cancel in-flight siblings once `N` deterministic failures occur (`0` disables the limit). Flaky tests that recover on `--reruns` do not prematurely trip `--maxfail`. |
| `--lf` | `--last-failed` | — | `false` | Re-run only tests that failed on the previous run (persisted in `last_failed.json` inside the project cache directory). |
| `--lfnf <MODE>` | — | — | `all` | Behavior of `--lf` when no prior failures are recorded: `all` (run all selected tests) or `none` (skip execution and exit `0`). |
| `--ff` | `--failed-first` | — | `false` | Prioritize previously failed test files at the front of the work queue, followed by the rest of the suite. |
| `--test-timeout <SECS>` | — | — | `60` | Hard per-test watchdog timeout in seconds (clamped to `>= 1`). Collection watchdog scales with `2 * test_timeout` (no hardcoded 45 s floor). |
| `--markers <EXPR>` | `-m` | — | unset | Filter by a marker expression. Bare `--markers` lists markers without running tests. |
| `-p <PLUGIN>` | — | — | empty | Load a plugin or use `no:NAME` to disable it. Repeat for multiple plugins. |
| `--showlocals` | `-l` | — | `false` | Include local values in pytest tracebacks. |
| `-r <CHARS>` | — | — | unset | Pass the short summary selection to pytest plugins. PyRN formats the final summary. |
| `--color <MODE>` | — | — | unset | Choose `yes`, `no` or `auto` for pytest. The `no` option also selects plain PyRN output. |
| `--keyword <EXPR>` | `-k` | — | unset | Pytest keyword expression (`-k`). Included in CAS environment fingerprint when caching. |
| `--deselect <NODEID>` | — | — | empty | Deselect a specific pytest nodeid during collection (repeatable; forwarded to pytest workers). |
| `--ignore <PATH>` | — | — | empty | Exclude a test file or directory from discovery and TIA (repeatable; merged with `.pyrn.toml` `ignore`). |
| `--ignore-glob <PATTERN>` | — | — | empty | Exclude test paths matching a wildcard glob from discovery and TIA (repeatable; merged with `.pyrn.toml` `ignore_globs`). |
| `--tia-exclude <PATH_OR_GLOB>` | — | — | empty | Exclude changed or deleted paths/globs from TIA impact triggering (repeatable; merged with `.pyrn.toml` `[tia].tia_exclude`). |
| `--exempt-dynamic-import <MODULE_OR_PATH>` | — | — | empty | Exempt a module path, dotted module name, or glob from speculative `dynamic_import_suspect` fan-out (repeatable; merged with `.pyrn.toml` `[tia].exempt_dynamic_imports`). |
| `--collect-only` | `--co` | — | `false` | Collect exact pytest nodeids inside workers (honoring `conftest.py`, `-m`, `-k`, and parametrization) without executing any test bodies. |
| `--fail-on-empty` | — | — | `true` | Retained for compatibility. An unexpected empty collection exits 5 by default. |
| `--allow-empty` | — | — | `false` | Accept an empty suite or filter result. Collection and usage errors still fail. |
| `--no-tests-exit-code <CODE>` | — | — | `5` | Override the exit code for an unexpected empty collection. |
| `--config-file <PATH>` | `-c` | — | auto (`pytest.toml` / `.pytest.toml` / `pytest.ini` / `.pytest.ini` / `pyproject.toml` / `tox.ini` / `setup.cfg`) | Explicit pytest configuration file passed to discovery and workers (takes precedence over `PYTEST_ADDOPTS`). |
| `--cache-dir <DIR>` | — | `PYRN_CACHE_DIR` | `<OS temp>/pyrn-<uid>` (POSIX) / `<OS temp>/pyrn-cache` (Windows) | Base directory for CAS DB, daemon state, timing history, and SQLite templates. |
| `--trace` | — | — | `false` | Collect PEP 669 + PEP 578 + `os.environ` dynamic traces inside workers. |
| `--trace-in <PATH>` | — | — | unset | Load pre-existing `DynamicTraceFile` JSON to enrich TIA edges and cache keys (fails fast if missing). |
| `--trace-out <PATH>` | — | — | unset | Enable tracing and write merged `DynamicTraceFile` JSON to `PATH`. Pyrn prunes deleted or renamed tests. Input changes during a run can prevent export. [Trace contents](tia.md#sharing-traces) |
| `--redact-trace-env` | — | — | `false` | Remove environment variable names from trace records in `--trace-out` and `--json-out`. [Replaying a redacted trace](tia.md#sharing-traces) prevents cache reuse for affected tests. |
| `--trace-granularity <MODE>` | — | — | `file` | Accumulate executed files per file, per test (`test`), or per test with function names (`symbol`). |
| `--trace-symbols` | — | — | `false` | Also capture per-code-object `rel_path::qualname` symbols during `--trace` (implied by `--trace-granularity symbol`). |
| `--commit-sha <SHA>` | — | — | `"working-tree"` | Commit SHA metadata recorded when seeding CAS cache rows. |
| `--no-fast-path` | — | — | `false` | Compatibility flag. All executed tests use the full pytest protocol. |
| `--no-shard-heavy` | — | — | `false` | Disable deterministic sub-file sharding for heavy-tail files. |
| `--no-sqlite-template` | — | — | `false` | Disable SQLite `:memory:` and file-backed migration template cloning. |
| `--top-slow <N>` | — | — | `5` (or `0` under `-q`) | Number of slowest tests and files shown in the Diagnostics panel (`Summed test phase time`, active-worker `Worker balance`, and slow tables). Use `0` to disable timing diagnostics. |
| `--durations <N>` | — | — | unset | Separate pytest-compatible flag overriding `--top-slow`. Use `--durations=0` to show all timings. |
| `--show-failures <N>` | — | — | `20` | Maximum failure/fault/flake entries printed in human diagnostics. |
| `--tb <STYLE>` | — | — | `auto` | Failure and collection-error traceback format: `auto` (compact trailing lines + captured sections; expands under `-vv`), `short`, `native` (Python traceback), `long`/`full` (complete untruncated output), `line` (single-line summary), or `no` (headers only). |
| `--progress <MODE>` | — | — | `auto` | Select `auto`, `log` or `off` for progress on stderr. |
| `--verbose` | `-v` / `-vv` | — | `0` | Show per-test output and forward verbosity to pytest for expanded assertion details (repeatable count). |
| `--quiet` | `-q` | — | `0` | Decrease output verbosity (repeatable count; suppresses the `Diagnostics` panel unless `--top-slow`/`--durations` is explicitly set). |
| `--no-capture` | `-s` | — | `false` | Disable pytest stdout/stderr capture (`-s` / `--capture=no`) and stream live worker stdout in human mode (suppressed under `--json` / `--ndjson`). Supported in both cold and `--daemon` runs. |
| `--capture <METHOD>` | — | — | pytest default (`fd`) | Pytest capture method (`fd`, `sys`, `no`, or `tee-sys`). `--capture=no` streams live worker stdout in human mode. Supported in both cold and `--daemon` runs. |
| `--override-ini <KEY=VAL>` | `-o` | — | empty | Override a pytest ini option (repeatable; honored by Rust test discovery—including empty `-o testpaths=` / `-o norecursedirs=`—and forwarded to cold and `--daemon` workers as `-o KEY=VAL`). |
| `--pythonwarnings <SPEC>` | `-W` | — | empty | Forward a Python warning filter to cold and `--daemon` workers (repeatable; e.g., `-W error`). |
| `--disable-warnings` | `--disable-pytest-warnings` | — | `false` | Keep the [pytest warning count](execution-engine.md#pytest-warnings) in the terminal and details in JSON. Does not change which warnings are errors. |

### Following a run

In an interactive terminal, `pyrn run` updates the progress line in place. Each
update replaces the previous text and clears any remaining characters at the
end of the line, keeping the bar visible between updates.

The progress bar appears when space permits. Add `-v` to print the result
list at the end. To see each test finish, run `pyrn run -v --progress log`.
Each streamed test line starts with the test ID so you can copy it directly.
The outcome follows in color. The duration in milliseconds and percentage
complete line up at the right edge of the terminal. Narrow windows wrap
without dropping text.

PyRN rounds the percentage of completed tests down to a whole number.
While workers are still collecting tests, the estimated total can change.
Progress stays below 100% until collection finishes.

In CI, GitHub Actions, a dumb terminal or a redirected stderr stream,
`--progress auto` flushes complete lines with elapsed time, completed tests,
failures and worker activity. A status line appears about every five seconds
even during a long test. Non-interactive and `--plain` progress logs contain
no ANSI escapes.

The CLI defaults to compact updates in CI. The [GitHub Action](github-actions.md#following-long-runs)
adds `-v` by default. Set `verbose: "0"` in the Action for compact updates.

| Command | What to expect |
| --- | --- |
| `pyrn run --progress log` | Compact updates on stderr, even at a terminal. |
| `pyrn run -v --progress log` | Individual outcomes as they arrive. The final report includes pending results, the summary and failure details. Use `--top-slow 0` to hide the slowest tests. |
| `pyrn run --progress log -vv` | The same updates with full tracebacks and captured output under `--tb=auto`. Explicit traceback styles take precedence. |
| `pyrn run --progress off -v` | A complete verbose list in the final report only. |
| `pyrn run -q` | No routine progress or per-test lines. Use `--top-slow` to request diagnostics. |

Progress stays off for `--json`, `--ndjson` and live worker output
(`-s` or `--capture=no`). Use `--json-out report.json` to save a structured
report while following the human log. Starting in 0.8.1, `--daemon` runs stream
live progress, verbose rows, `--ndjson` events, and lossless `-s` output as
tests execute, while cache hits and retries appear once their outcomes are known.

At the terminal's native width, streamed test IDs wrap naturally so you
can copy the entire selector. In CI and redirected output, each verbose
result stays on one line by default, even for long parameter IDs.
To wrap long rows onto indented continuation lines, try
`TERMINAL_WIDTH=200 pyrn run -v`. PyRN uses the first valid setting from
`TERMINAL_WIDTH` and `COLUMNS`, then the destination terminal's width,
then 96 columns for tables. See [configuration](configuration.md) for limits and
[terminal coverage](execution-engine.md#terminal-coverage) for tables that
need more space.

!!! note "Tracing granularity and symbol capture"
    The worker records project calls using `sys.monitoring`. If no monitoring
    slot is available, PyRN skips reuse and leaves application profilers alone.
    `--trace-out <PATH>` enables tracing and writes the merged observations.

See [Execution engine](execution-engine.md), [Test Impact Analysis](tia.md), [Content-addressed caching](caching.md), and [Receipts and telemetry](receipts-and-telemetry.md) for detailed semantics.

---

## `pyrn qualify`

Execute the exact same test selection through both native `pytest` (`BackendMode::Pytest`) and pure `pyrn` workers (`BackendMode::Pyrn`) to verify differential parity across normalized node IDs, per-node outcomes, collection status, exit codes, and wall-clock speedup.

```sh
pyrn qualify [OPTIONS] [TARGETS]... [-- <EXTRA_PYTEST_ARGS>...]
```

Key guarantees and rules:

- **Isolated ephemeral caches:** Each leg runs with its own ephemeral PyRN `cache_dir` and pytest `cache_dir` (and without `--cache`, `--tia`, `--daemon`, `--reruns`, or `--trace`) so leg 1 cannot mutate persistent user state or bleed into leg 2.
- **Hybrid lane bypass:** `pyrn qualify` always ignores `[runner].pytest_files` so both legs measure true pure `pytest` vs pure `pyrn` parity (including re-checking previously quarantined files).
- **Collection-only parity:** Passing `-- --collect-only`, `-- --co`, or `-- --collectonly` compares normalized collected node IDs, counts, and collection errors without running test bodies.
- **Rejected stateful / fail-fast / interactive flags:** Flags that break cross-leg determinism or require interactive TTY input—`-x`/`--exitfirst`, `--maxfail > 0`, `--lf`/`--last-failed`, `--ff`/`--failed-first`, `--sw`/`--stepwise`/`--stepwise-skip`/`--stepwise-reset`, `--pdb`, `--trace`, `--markers`, `--fixtures`, `--fixtures-per-test`, and `--funcargs`—are rejected with exit code `2` before either leg starts (checked across config `addopts`, `-o addopts=...`, `PYTEST_ADDOPTS`, and passthrough args).
- **Normalized diffing & quarantine candidates:** Normalizes node ID paths to POSIX repo-relative form, flags `false_green`, `outcome_mismatch`, `missing_in_pyrn`, `extra_in_pyrn`, `count_mismatch`, `collection_error_mismatch`, and `exit_code_mismatch`, and emits deduplicated diverging files under `quarantine_candidates` ready to paste into `[runner].pytest_files`.
- **Exit codes:** `0` when both legs agree cleanly; `1` on any parity divergence; `2` on invalid usage or identical collection failure in both backends; `5` when both backends collect zero tests.

### Options

| Flag | Short / Alias | Env var | Default | Description |
| --- | --- | --- | --- | --- |
| `--repo <REPO>` | `--project`, `--rootdir` | — | inferred | Target repository root directory. |
| `--python <PYTHON>` | — | `PYRN_PYTHON` | auto-detected | Python interpreter executable used by both legs. |
| `--workers <WORKERS>` | `-w`, `-n` | `PYRN_MAX_WORKERS` (cap under `auto`) | `auto` | Worker count for the `pyrn` leg (`auto` or positive integer `>= 1`). |
| `--json` | — | — | `false` | Emit structured `pyrn.v1` JSON qualification report (`"command": "qualify"` with flattened `QualifyReport` fields) to `stdout`. |
| `[TARGETS]...` | — | — | inferred | Target test files, directories, or pytest nodeids executed identically by both legs. |
| `-- <EXTRA_PYTEST_ARGS>...` | — | — | empty | Extra pytest arguments forwarded identically to both `pytest` and `pyrn` (e.g., `-- -m "not slow"` or `-- --collect-only`). |

---

## `pyrn plan`

Evaluate pure in-memory symbol-level Test Impact Analysis and compute BLAKE3 cache keys without spawning Python workers or executing tests.

```sh
pyrn plan [OPTIONS]
```

If neither `--base` nor `--changed` is provided, `pyrn plan` conservatively selects the full test suite (`effective_tier = "full_verified"`).

### Options

| Flag | Alias | Env var | Default | Description |
| --- | --- | --- | --- | --- |
| `--repo <REPO>` | `--project` | — | inferred | Target repository root directory. |
| `--python <PYTHON>` | — | — | unset | Inspect the selected interpreter's plugin search paths without starting Python. An isolated environment with a verified empty pytest plugin inventory can enable [fixture-specific selection](tia.md#selecting-individual-fixture-consumers). |
| `--base <BASE>` | — | — | unset | Git base ref to diff the working tree against (read-only symbol-level AST diff). |
| `--changed <CHANGED>` | — | — | empty | Explicit changed repo-relative paths (repeatable or comma-separated). Marks present paths `ChangedSymbols::All` and absent paths `ChangedSymbols::Deleted` (while consulting `--base` when supplied for base-tree policy/Django authority). |
| `--tier <TIER>` | — | — | `strict` | Confidence tier: `strict`, `transitive`, or `full`. |
| `--role <ROLE>` | — | — | `agent` | Slot role recorded in the plan receipt (`agent` or `verify`). |
| `--trace-in <PATH>` | — | — | unset | Optional `DynamicTraceFile` JSON to merge runtime Python, asset, directory, and env edges. |
| `--ignore <PATH>` | — | — | empty | Exclude a test file or directory from planning (repeatable; merged with `.pyrn.toml` `ignore`). |
| `--ignore-glob <PATTERN>` | — | — | empty | Exclude test paths matching a wildcard glob from planning (repeatable; merged with `.pyrn.toml` `ignore_globs`). |
| `--tia-exclude <PATH_OR_GLOB>` | — | — | empty | Exclude changed or deleted paths/globs from TIA impact triggering (repeatable; merged with `.pyrn.toml` `[tia].tia_exclude`). |
| `--exempt-dynamic-import <MODULE_OR_PATH>` | — | — | empty | Exempt a module path, dotted module name, or glob from speculative `dynamic_import_suspect` fan-out (repeatable; merged with `.pyrn.toml` `[tia].exempt_dynamic_imports`). |
| `--json` | — | — | `false` | Emit structured `pyrn.v1` JSON plan to `stdout`. |
| `--metrics-kv` | — | — | `false` | Emit `<PREFIX> key=<i64> ...` line to `stdout` (when `--json` is not set). |
| `--metrics-prefix <PREFIX>` | — | `PYRN_METRICS_PREFIX` | `PYRN_METRIC` | Prefix for `--metrics-kv`. |
| `--receipt-out <PATH>` | — | — | unset | Write bounded `<= 2,048 B` `CompactReceipt` JSON to `PATH`. |
| `--all-files` | — | — | `false` | Print every selected test file in human mode (default prints up to `30`). |

---

## `pyrn daemon`

Manage the persistent warm Python worker pool daemon segregated by `(role, repo, python)`. See [Execution engine](execution-engine.md#warm-daemon-lifecycle-and-invalidation) for pool recycling and module invalidation guarantees.

### `pyrn daemon start`

Boot the affinity-partitioned worker pool, serving RPC requests in the foreground until `pyrn daemon stop` or `Ctrl-C`.

```sh
pyrn daemon start [OPTIONS] [-- <EXTRA_PYTEST_ARGS>...]
```

| Flag | Short / Alias | Env var | Default | Description |
| --- | --- | --- | --- | --- |
| `--repo <REPO>` | `--project` | — | inferred | Target repository root directory. |
| `--python <PYTHON>` | — | `PYRN_PYTHON` | auto-detected | Python interpreter executable. |
| `--workers <WORKERS>` | `-w`, `-n` | `PYRN_MAX_WORKERS` (cap under `auto`) | `auto` | Total worker count (`auto` or integer `>= 1`). |
| `--role <ROLE>` | — | — | `agent` | Isolation role (`agent` or `verify`). |
| `--cache-dir <DIR>` | — | `PYRN_CACHE_DIR` | `<OS temp>/pyrn-<uid>` (POSIX) / `<OS temp>/pyrn-cache` (Windows) | Base cache directory holding `daemon.json`. |
| `--markers <EXPR>` | `-m` | — | unset | Default pytest marker expression configured at worker boot. |
| `--config-file <PATH>` | `-c` | — | auto (`pytest.toml` / `.pytest.toml` / `pytest.ini` / `.pytest.ini` / `pyproject.toml` / `tox.ini` / `setup.cfg`) | Explicit pytest config file. |
| `--no-sqlite-template` | — | — | `false` | Disable SQLite template cloning in daemon workers. |
| `-- <EXTRA_PYTEST_ARGS>...` | — | — | empty | Extra pytest arguments forwarded at worker boot. |

### `pyrn daemon status`

Query status of the active warm daemon for `(role, repo, python)`. Exits `0` when running, `1` when stopped or unreachable, and `2` on invalid arguments.

```sh
pyrn daemon status [OPTIONS]
```

| Flag | Alias | Env var | Default | Description |
| --- | --- | --- | --- | --- |
| `--repo <REPO>` | `--project` | — | inferred | Target repository root directory. |
| `--python <PYTHON>` | — | `PYRN_PYTHON` | auto-detected | Python interpreter executable. |
| `--role <ROLE>` | — | — | `agent` | Isolation role (`agent` or `verify`). |
| `--cache-dir <DIR>` | — | `PYRN_CACHE_DIR` | `<OS temp>/pyrn-<uid>` (POSIX) / `<OS temp>/pyrn-cache` (Windows) | Base cache directory. |
| `--json` | — | — | `false` | Print `pyrn.v1` JSON status envelope (`running: true\|false`). |

The client waits up to five seconds for a status reply and 30 seconds for a stop
reply. A run that takes longer than ten seconds triggers one separate status
check. The client keeps waiting for the original report if the daemon responds.
Set `PYRN_DAEMON_RUN_TIMEOUT_SECS` to change the six-hour run deadline. The
client rejects incomplete replies and replies larger than 256 MiB. If a request
times out, check the daemon before retrying. The original tests may still be running.

### `pyrn daemon stop`

Send a graceful shutdown RPC to the active daemon, terminate all warm Python workers in parallel, and remove `daemon.json`. Exits `0` on success, `2` if no active daemon is reachable.

```sh
pyrn daemon stop [OPTIONS]
```

Accepts the same flags as [`pyrn daemon status`](#pyrn-daemon-status) (`--repo`, `--python`, `--role`, `--cache-dir`, `--json`).

---

## `pyrn cache`

Inspect or prune the multi-process SQLite WAL content-addressed test cache (`cas_cache.sqlite3`). See [Content-addressed caching](caching.md).

### `pyrn cache status`

Print cache DB path, file size in KiB, entry counts by role and outcome (counted per static AST base nodeid, so a parametrized test function counts as `1` entry rather than `N` expanded pytest items; also includes the `Empty-collect` row and its hit counter), and distinct project count. Because lock-free `lookup_passing_hits` reads skip write-locking `test_cache.hit_count`, human output reports `Cache hits` as not tracked (or shows pre-existing recorded counts with a note) while JSON `stats` sets `"hits_tracked": false` and preserves `stats.total_hits` (`0` unless rows hold pre-existing counts) for `pyrn.v1` schema compatibility. Alias: `pyrn cache stats`. Automatically quarantines and recreates a corrupt SQLite cache database with a `stderr` warning.

```sh
pyrn cache status [OPTIONS]
pyrn cache stats [OPTIONS]
```

| Flag | Alias | Env var | Default | Description |
| --- | --- | --- | --- | --- |
| `--repo <REPO>` | `--project` | — | inferred | Target repository root directory. |
| `--python <PYTHON>` | — | `PYRN_PYTHON` | auto-detected | Python interpreter executable. |
| `--role <ROLE>` | — | — | `agent` | Isolation role selecting `<cache_dir>/<role>/<project_fp>/cas_cache.sqlite3`. |
| `--cache-dir <DIR>` | — | `PYRN_CACHE_DIR` | `<OS temp>/pyrn-<uid>` (POSIX) / `<OS temp>/pyrn-cache` (Windows) | Base cache directory. |
| `--json` | — | — | `false` | Print `pyrn.v1` JSON cache statistics envelope. |

### `pyrn cache prune`

Delete cache entries older than `--max-age-days` (`0` deletes all matching entries). Automatically recovers corrupt SQLite cache databases.

```sh
pyrn cache prune [OPTIONS]
```

| Flag | Alias | Env var | Default | Description |
| --- | --- | --- | --- | --- |
| `--repo <REPO>` | `--project` | — | inferred | Target repository root directory. |
| `--python <PYTHON>` | — | `PYRN_PYTHON` | auto-detected | Python interpreter executable. |
| `--role <ROLE>` | — | — | `agent` | Isolation role selecting the cache DB file (and filter target when `--only-role` is set). |
| `--cache-dir <DIR>` | — | `PYRN_CACHE_DIR` | `<OS temp>/pyrn-<uid>` (POSIX) / `<OS temp>/pyrn-cache` (Windows) | Base cache directory. |
| `--max-age-days <DAYS>` | — | — | `30` | Maximum age in days (`0` clears all matching rows). |
| `--only-role` | — | — | `false` | Restrict deletion inside the SQLite table strictly to `--role` instead of all roles. |
| `--json` | — | — | `false` | Print `pyrn.v1` JSON prune summary envelope. |

### `pyrn cache clear`

Remove the SQLite CAS cache database file (along with its `-wal` and `-shm` sidecars) for `(role, repo)`. Works cleanly even if the SQLite database file is corrupt.

```sh
pyrn cache clear [OPTIONS]
```

Accepts the same flags as [`pyrn cache status`](#pyrn-cache-status) (`--repo`, `--python`, `--role`, `--cache-dir`, `--json`).

---

## `pyrn doctor`

Probe host and container worker resource limits, Python/pytest/coverage/`sys.monitoring` availability, effective discovery configuration, cache and SQLite template status, warm daemon liveness, and the slowest historical test files from `timings.json`. Exits `0` (`"ok": true`) when both Python and `pytest` are available, or `1` (`"ok": false`) when either is missing or unusable.

```sh
pyrn doctor [OPTIONS]
```

| Flag | Alias | Env var | Default | Description |
| --- | --- | --- | --- | --- |
| `--repo <REPO>` | `--project` | — | inferred | Target repository root directory. |
| `--python <PYTHON>` | — | `PYRN_PYTHON` | auto-detected | Python interpreter executable to probe. |
| `--role <ROLE>` | — | — | `agent` | Cache and daemon isolation role (`agent` or `verify`). |
| `--cache-dir <DIR>` | — | `PYRN_CACHE_DIR` | `<OS temp>/pyrn-<uid>` (POSIX) / `<OS temp>/pyrn-cache` (Windows) | Base cache directory. |
| `--top-slow <N>` | — | — | `10` | Number of slowest historical test files to list from `timings.json`. |
| `--json` | — | — | `false` | Emit structured `pyrn.v1` JSON diagnostics (`DoctorReport` + `slowest_historical_files_ms`). |

See [Resource budgeting](resource-budgeting.md#inspecting-budgets-with-pyrn-doctor) for how to interpret the worker budget line.

---

## `pyrn replay-git`

Replay the most recent non-merge commits in a Git repository in strictly read-only mode (`git log`, `git diff-tree`, `git show`) against the current dependency graph to measure co-change recall, node reduction, symbol-pruned edges, and optional duration-weighted speedup.

```sh
pyrn replay-git [OPTIONS]
```

| Flag | Alias | Default | Description |
| --- | --- | --- | --- |
| `--repo <REPO>` | `--project` | `.` | Target Git repository root directory (never modified). |
| `--limit <N>` | — | `30` | Number of recent non-merge commits to replay. |
| `--tier <TIER>` | — | `strict` | Confidence tier evaluated on each commit (`strict`, `transitive`, or `full`). |
| `--trace-in <PATH>` | — | unset | Optional `DynamicTraceFile` JSON enriching static TIA edges and duration hints. |
| `--durations-csv <PATH>` | — | unset | Optional CSV of per-file timings for duration-weighted speedup estimates. |
| `--json` | — | `false` | Emit full `ReplaySummary` JSON to `stdout`. |

`--durations-csv` accepts a header row matching any of `file`, `file_path`, `test_file`, or `path` for the path column, and any of `total_ms`, `duration_ms`, `wall_ms`, `total_s`, `duration_s`, or `seconds` for the duration column (columns ending in `_s` or named `seconds` are multiplied by `1000.0`).

---

## `pyrn config`

Inspect effective repository configuration or scaffold a starter `.pyrn.toml`.

```sh
pyrn config show --repo . [--json]
pyrn config init --repo . [--force] [--json]
```

- `config show` merges the active pytest config (`pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `pyproject.toml` `[tool.pytest]` / `[tool.pytest.ini_options]`, `tox.ini`, or `setup.cfg`), `pyproject.toml` (`[tool.hatch]`, `[tool.setuptools]`, `[tool.poetry]`, `[tool.pyrn]`), and `.pyrn.toml` / `pyrn.toml` and prints the active settings.
- `config init` writes a commented `.pyrn.toml` preserving detected `testpaths` (`["."]` when no pytest config sets `testpaths`) and `python_files`; fails with exit `2` if `.pyrn.toml` already exists unless `--force` is passed. With `--force`, PyRN can replace a malformed `.pyrn.toml` if the other configuration files are valid.

| Subcommand | Flag | Alias | Default | Description |
| --- | --- | --- | --- | --- |
| `show`, `init` | `--repo <REPO>` | `--project` | inferred | Target repository root directory. |
| `init` | `--force` | — | `false` | Overwrite an existing `.pyrn.toml` file. |
| `show`, `init` | `--json` | — | `false` | Emit structured `pyrn.v1` JSON (`config.show` or `config.init`) to `stdout`. |

---

## `pyrn self`

Inspect the current `pyrn` installation or upgrade in place through the detected installation channel (`standalone` verified via `.pyrn-native-receipt`, `uv-tool`, `uv-venv`, `pip`, or `cargo`), staging Windows standalone updates and mapped `.exe` replacements safely and refusing silent version downgrades unless `--version` is explicitly requested. Environments that should not be mutated in place (`uv-project`, `uvx`, `python-env`, unowned `external` binaries lacking `.pyrn-native-receipt`, and local `cargo-build` binaries) report their detected owner in `pyrn self status` and decline automatic updates with an environment-specific instruction.

```sh
pyrn self status [--json]
pyrn self update [--dry-run] [--version <VERSION>] [--json]
```

| Subcommand | Flag | Default | Description |
| --- | --- | --- | --- |
| `status`, `update` | `--json` | `false` | Emit structured `pyrn.v1` JSON (`self.status` or `self.update`) to `stdout`. |
| `update` | `--dry-run` | `false` | Print the planned update command without modifying the installation. |
| `update` | `--version <VERSION>` | latest release | Target release version (e.g., `0.8.1` or `v0.8.1`). |

---

## `pyrn completion`

Generate shell completion scripts to `stdout`, or install/uninstall them into standard user-level completion directories:

```sh
pyrn completion bash              # print script to stdout (bash, zsh, fish, powershell, elvish)
pyrn completion --install         # auto-detect shell and install user-level completions
pyrn completion --install zsh     # install for an explicit shell
pyrn completion --uninstall       # remove installed completions for the detected shell
```

| Argument / Flag | Values | Description |
| --- | --- | --- |
| `[SHELL]` | `bash`, `zsh`, `fish`, `powershell`, `elvish` | Target shell (required when printing to `stdout`; auto-detected when omitted with `--install` or `--uninstall`). |
| `--install` | flag | Idempotently install user-level completions for `[SHELL]` or the detected shell (conflicts with `--uninstall`). |
| `--uninstall` | flag | Remove user-level completions for `[SHELL]` or the detected shell (conflicts with `--install`). |

Standalone installers run `pyrn completion --install` automatically unless `PYRN_NO_COMPLETIONS=1` is set; on Windows PowerShell, set `PYRN_COMPLETION_PROFILE` to target a custom profile path.

---

## Related guides

- [Getting started](getting-started.md) — installation and first run.
- [GitHub Actions](github-actions.md) — first-party composite CI action.
- [Configuration](configuration.md) — `.pyrn.toml`, `pyproject.toml`, and environment variables.
- [Recipes](recipes.md) — copy-paste workflows for local development, Django, and CI.
- [Troubleshooting](troubleshooting.md) — diagnosing failures, exit codes, and cache misses.
