# GitHub Actions integration

`pyrn` ships a first-party composite GitHub Action at the root of `dariuszpanas/pyrn` (`action.yml`) so any repository can run `pyrn run`, `pyrn plan`, `pyrn doctor`, or `pyrn config` without bootstrapping Python tools or compiling Rust in CI.

## What the action does

1. **Verifies a standalone native release binary**: downloads the matching static binary archive (`x86_64` / `aarch64` across Linux musl, macOS, and Windows) from GitHub Releases and verifies its SHA-256 digest against `pyrn-v<version>-sha256.txt`.
2. **Caches the binary in `$RUNNER_TEMP`**: multiple `pyrn` steps inside the same job reuse the already verified binary with zero extra downloads and prepend it to `$GITHUB_PATH`.
3. **Executes safely without shell injection**: all inputs pass through environment variables and bash arrays (never `eval`), and ambient `GITHUB_TOKEN` / `GH_TOKEN` are unset during test execution.
4. **Publishes structured outputs and step summaries**: reads the bounded `<= 2,048 B` `CompactReceipt` to populate `$GITHUB_OUTPUT` (`exit-code`, `verdict`, `passed`, `failed`, `cached`, `skipped`, `wall-ms`, `fast-path-pct`, `receipt-path`, `coverage-path`, `junitxml-path`, `trace-path`) and appends a concise Markdown summary table to `$GITHUB_STEP_SUMMARY`.

## Selecting the pyrn version

!!! warning "Version input for v0.5.0"
    Set `version: "0.5.0"` with `dariuszpanas/pyrn@v0.5.0`. The published action defaults to
    the 0.4.0 binary. The Unreleased action reads the package version from its own checkout
    when `version` is omitted. Selecting the action from `main` still downloads the
    corresponding published binary. Features marked Unreleased require a source build.
    [Release notes](https://github.com/dariuszpanas/pyrn/releases/tag/v0.5.0)

## Following long runs (Unreleased)

With a matching Action and CLI, the default `progress: auto` prints
elapsed time and running totals to the job log every few seconds. You
can follow individual tests by adding these settings under `with`.

```yaml
progress: log
verbose: "1"
```

Use `verbose: "2"` for full failure details with the default traceback
style. Set `progress: off` to keep the final report only, or `quiet: "true"`
to suppress routine updates and per-test rows. Test output, report files,
step outputs and the exit status keep their usual meanings.

The v0.5.0 binary predates `--progress`. The Action omits the flag for
`auto` so existing pins still work. Explicit `log` and `off` require a
binary with this option. See [version selection](#selecting-the-pyrn-version).

## Basic CI workflow with `--cov-sysmon`

Pin to a full commit SHA (recommended for supply-chain hygiene) or a release tag:

```yaml
- name: Run pytest suite via pyrn
  id: pyrn
  uses: dariuszpanas/pyrn@v0.5.0
  with:
    version: "0.5.0"
    command: run
    workers: "4"
    role: verify
    tier: full
    cov-sysmon: "true"
    cov-out: .coverage
    metrics-kv: "true"
    receipt-out: artifacts/pyrn-receipt.json
```

!!! tip "Worker sizing on hosted 4-vCPU runners"
    Standard hosted `ubuntu-latest` runners expose 2 physical / 4 logical cores (`physical=2, logical=4`). Passing `workers: "4"` utilizes all 4 vCPUs on hosted CI runners, while leaving `workers: auto` uses the physical-core anti-SMT + cgroup budget ideal for bare-metal workstations and Kubernetes pods.

!!! note "`pytest-cov` flags in `addopts` are stripped automatically"
    `pyrn` boots workers with `-p no:cov` and strips `--cov*` flags from `pyproject.toml`, `pytest.toml`, `pytest.ini`, and `PYTEST_ADDOPTS`. Always enable coverage explicitly via `cov-sysmon: "true"` or one of the `cov-*` action inputs (`cov-out`, `cov-source`, `cov-report`, `cov-fail-under`).

## TIA + CAS cache workflow

Combine `actions/checkout@v4` (`fetch-depth: 0`) and `actions/cache@v4` with `tia: "true"` and `cache: "true"` to skip unaffected tests and serve unchanged passing test closures in milliseconds:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
    persist-credentials: false

- name: Restore pyrn CAS cache
  uses: actions/cache@v4
  with:
    path: ${{ runner.temp }}/pyrn-cache
    key: pyrn-cas-${{ runner.os }}-py312-${{ hashFiles('uv.lock') }}-${{ github.sha }}
    restore-keys: |
      pyrn-cas-${{ runner.os }}-py312-${{ hashFiles('uv.lock') }}-

- name: Run impacted tests with CAS cache
  uses: dariuszpanas/pyrn@v0.5.0
  with:
    version: "0.5.0"
    command: run
    tia: "true"
    base: origin/${{ github.base_ref }}
    cache: "true"
    cache-dir: ${{ runner.temp }}/pyrn-cache
    workers: "4"
    role: verify
    tier: strict
```

!!! warning "Shallow checkouts (`fetch-depth: 1`) force full uncached fallbacks"
    `actions/checkout` defaults to `fetch-depth: 1`, which omits `origin/${{ github.base_ref }}` locally. Without `fetch-depth: 0`, `git merge-base` fails closed: `pyrn` escalates `effective_tier` to `full_verified` and sets `bypass_cas_reads = true` (skipping all CAS cache reads for that run).

## Dynamic tracing workflow (`trace-out` and `trace-in`)

To capture runtime imports, dynamically opened repo assets (PEP 578), and `os.environ` reads once and reuse them across PR planning and incremental runs, pass `trace-out` (which automatically enables `--trace`) and optionally feed a restored trace file back via `trace-in`:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
    persist-credentials: false

- name: Restore pyrn dynamic trace
  id: trace-cache
  uses: actions/cache@v4
  with:
    path: artifacts/pyrn-trace.json
    key: pyrn-trace-${{ runner.os }}-py312-${{ github.sha }}
    restore-keys: |
      pyrn-trace-${{ runner.os }}-py312-

- name: Check restored dynamic trace
  id: trace-file
  shell: bash
  run: |
    if [[ -f artifacts/pyrn-trace.json ]]; then
      echo "path=artifacts/pyrn-trace.json" >> "$GITHUB_OUTPUT"
    else
      echo "path=" >> "$GITHUB_OUTPUT"
    fi

- name: Run impacted tests and update dynamic trace
  id: pyrn
  uses: dariuszpanas/pyrn@v0.5.0
  with:
    version: "0.5.0"
    command: run
    tia: "true"
    base: origin/${{ github.base_ref }}
    cache: "true"
    cache-dir: ${{ runner.temp }}/pyrn-cache
    trace-in: ${{ steps.trace-file.outputs.path }}
    trace-out: artifacts/pyrn-trace.json
    workers: "4"
    role: verify
    tier: strict
```

Checking for the restored file covers both a first run and a `restore-keys` prefix match.
With a prefix match, `actions/cache@v4` sets `cache-hit: false` even when it restores a file.
Pyrn can merge newly executed traces with previous entries, including on incremental runs.
For downstream steps, check `${{ steps.pyrn.outputs.trace-path }}` and verify that the
current step produced a trace. A previously restored file can still exist if export was skipped.

Review [trace contents](tia.md#sharing-traces) before uploading them. The v0.5.0
binary can include subprocess arguments and environment variable names. The action
forwards `extra-args` to pytest, so use the Unreleased CLI directly for `--redact-trace-env`.

See the copy-paste templates under [`examples/`](https://github.com/dariuszpanas/pyrn/tree/main/examples):

- `examples/ci-pytest-coverage.yml` — full-suite run with `--cov-sysmon` and coverage threshold check
- `examples/tia-shadow.yml` — PR Test Impact Analysis preview (`plan`) + cached execution (`run`)
- `examples/pyrn.toml` — starter `.pyrn.toml` configuration

## Action inputs

| Input | Default | Description |
| --- | --- | --- |
| `command` | `run` | Subcommand to invoke: `run`, `plan`, `doctor`, or `config` (`config show`). |
| `repo` | `.` | Target repository root directory. |
| `python` | `""` | Python interpreter executable (auto-detects `.venv` when omitted). |
| `workers` | `auto` | Worker count for `run`: `auto` or positive integer (`>= 1`). |
| `role` | `verify` | Cache/isolation role (`verify` or `agent`). |
| `tier` | `strict` | TIA confidence tier (`strict`, `transitive`, or `full`). |
| `markers` | `""` | Pytest marker expression (`-m`) for `run`. |
| `keyword` | `""` | Pytest keyword expression (`-k`) for `run`. |
| `deselect` | `""` | Newline-separated pytest nodeids to deselect (`--deselect`) for `run`. |
| `config-file` | `""` | Explicit pytest configuration file (`-c`) for `run`. |
| `ignore` | `""` | Newline-separated test paths or directories to ignore (`--ignore`) for `run` and `plan`. |
| `ignore-glob` | `""` | Newline-separated glob patterns to ignore (`--ignore-glob`) for `run` and `plan`. |
| `collect-only` | `"false"` | Collect matching tests inside workers without executing test bodies (`--collect-only`). |
| `fail-on-empty` | `"false"` | Fail with exit code `5` (or `no-tests-exit-code`) when a non-TIA run collects 0 tests (`--fail-on-empty`). |
| `no-tests-exit-code` | `""` | Custom exit code when a non-TIA run collects 0 tests (`--no-tests-exit-code`). |
| `targets` | `""` | Space- or newline-separated test files, directories, or parametrized nodeids for `run` (preserves spaces inside `[...]` brackets and quotes). |
| `cov-sysmon` | `"false"` | Enable built-in Python 3.12+ `COVERAGE_CORE=sysmon` capture and shard merge. |
| `cov-branch` | `"false"` | Enable branch coverage measurement (`--cov-branch`; implies `--cov-sysmon`). |
| `cov-append` | `"false"` | Append measured shards into an existing coverage data file (`--cov-append`; implies `--cov-sysmon`). |
| `cov-out` | `""` | Destination path for merged `--cov-sysmon` `.coverage` file (implies `--cov-sysmon`; falls back to `COVERAGE_FILE` when coverage is active). |
| `cov-source` | `""` | Comma- or newline-separated module/package names or paths to measure (`--cov-source`; implies `--cov-sysmon`). |
| `cov-include` | `""` | Comma- or newline-separated filename glob patterns to include (`--cov-include`; implies `--cov-sysmon`). |
| `cov-omit` | `""` | Comma- or newline-separated filename glob patterns to omit (`--cov-omit`; implies `--cov-sysmon`). |
| `cov-config` | `""` | Explicit `coverage.py` configuration file path (`--cov-config`; implies `--cov-sysmon`). |
| `cov-report` | `""` | Newline-separated post-merge coverage report specs (`--cov-report`; e.g., `none`, `term-missing`, `xml:coverage.xml`, `json:coverage.json`, `html:htmlcov`; implies `--cov-sysmon`). |
| `cov-fail-under` | `""` | Minimum coverage percentage required to pass (`--cov-fail-under`; exits `1` when below threshold; implies `--cov-sysmon`). |
| `allow-partial-cov` | `"false"` | Explicitly allow combining `cache: "true"` or `tia: "true"` with coverage capture (`--allow-partial-cov`). |
| `no-cov` | `"false"` | Override and disable coverage capture enabled by CLI/action `cov-*` inputs (`--no-cov`; note `pytest-cov` flags in `addopts` / `PYTEST_ADDOPTS` are already stripped automatically). |
| `tia` | `"false"` | Enable symbol-level Test Impact Analysis for `run`. |
| `base` | `""` | Git base ref for TIA symbol diffing (e.g., `origin/main`). |
| `changed` | `""` | Comma- or newline-separated explicit changed repository-relative paths. |
| `tia-exclude` | `""` | Newline-separated paths or globs excluded from triggering TIA selection (`--tia-exclude`; supported by `run` and `plan`). |
| `exempt-dynamic-import` | `""` | Newline-separated module paths, dotted names, or globs exempted from `dynamic_import_suspect` fan-out (`--exempt-dynamic-import`; supported by `run` and `plan`). |
| `trace` | `"false"` | Collect PEP 669 + PEP 578 + `os.environ` dynamic traces inside workers (`--trace`). |
| `trace-out` | `""` | Output path to write collected dynamic trace JSON (`--trace-out`; implies `--trace`). |
| `trace-in` | `""` | Pre-existing dynamic trace JSON path to refine TIA edges and cache keys (`--trace-in`; supported by `run` and `plan`). |
| `trace-granularity` | `""` | Dynamic tracing granularity for `run`: `file` (default), `test`, or `symbol` (`--trace-granularity`). |
| `trace-symbols` | `"false"` | Enable per-symbol `rel_path::qualname` tracing when tracing is active (`--trace-symbols`). |
| `cache` | `"false"` | Enable role-segregated SQLite WAL CAS test cache for `run`. |
| `cache-dir` | `""` | Override base cache directory (pair with `actions/cache`). |
| `commit-sha` | `""` | Commit SHA metadata recorded when seeding CAS cache entries (`--commit-sha`). |
| `reruns` | `"0"` | Auto-rerun failing tests up to `N` times (`ExecVerdict::Flaky`). |
| `exitfirst` | `"false"` | Exit immediately on the first deterministic failure (`-x` / `--exitfirst`). |
| `maxfail` | `""` | Stop execution after `N` deterministic failures (`--maxfail`; `0` disables). |
| `last-failed` | `"false"` | Re-run only the tests that failed on the previous run (`--lf` / `--last-failed`). |
| `last-failed-no-failures` | `""` | Behavior for `--lf` when no prior failures are recorded: `all` or `none` (`--lfnf`). |
| `failed-first` | `"false"` | Run previously failed test files first (`--ff` / `--failed-first`). |
| `test-timeout` | `"60"` | Hard per-test watchdog timeout in seconds. |
| `metrics-kv` | `"true"` | Emit `PYRN_METRIC key=value` line to stdout. |
| `metrics-prefix` | `""` | Custom prefix for `--metrics-kv` output. |
| `receipt-out` | `""` | Path to persist the bounded `<= 2,048 B` `CompactReceipt` JSON. |
| `json-out` | `""` | Path to persist the full `RunReport` JSON. |
| `junitxml` | `""` | Path to write a standard JUnit XML report (`--junitxml`). |
| `junit-suite-name` | `""` | Custom suite name recorded in `--junitxml` output (default `pyrn`). |
| `plain` | `"false"` | Disable ANSI colors and Unicode box borders (`--plain`). |
| `tb` | `""` | Failure traceback format for `run`: `auto`, `short`, `long`, `full`, `line`, or `no`. |
| `progress` | `"auto"` | Select [run progress](#following-long-runs-unreleased) with `auto`, `log` or `off` (Unreleased). |
| `verbose` | `""` | Output verbosity for `run`: `0`/`false` (default), `1`/`true` (`-v`), or `2` (`-vv`). |
| `quiet` | `"false"` | Decrease output verbosity and suppress the `Diagnostics` panel (`-q` / `--quiet`). |
| `no-capture` | `"false"` | Disable pytest capture and stream live worker stdout (`-s` / `--no-capture`). |
| `capture` | `""` | Pytest output capturing method for `run`: `fd`, `sys`, `no`, or `tee-sys` (`--capture`). |
| `override-ini` | `""` | Newline-separated pytest ini overrides forwarded as `-o KEY=VAL`. |
| `pythonwarnings` | `""` | Newline-separated Python warning filters forwarded as `-W SPEC`. |
| `top-slow` | `""` | Number of slowest tests/files shown in diagnostics (`--top-slow` / `--durations`; `0` disables). |
| `show-failures` | `""` | Maximum failures/flakes displayed in human diagnostics (`--show-failures`). |
| `no-fast-path` | `"false"` | Disable direct fast-path execution (`--no-fast-path`; note pytest 8+'s built-in `threadexception` and `unraisableexception` plugins already use full protocol unless disabled via `extra-args`). |
| `no-shard-heavy` | `"false"` | Disable heavy-file sharding in the affinity LPT scheduler (`--no-shard-heavy`). |
| `no-sqlite-template` | `"false"` | Disable SQLite migration template cloning (`--no-sqlite-template`). |
| `all-files` | `"false"` | List every selected file in `plan` output (`--all-files`). |
| `extra-args` | `""` | Extra pytest arguments forwarded after `--` (supports multiline inputs, quoted arguments, and Windows backslash paths). |
| `version` | See [version note](#selecting-the-pyrn-version) | Verified release version of `pyrn` to install. |
| `step-summary` | `"true"` | Append a structured Markdown summary table to `$GITHUB_STEP_SUMMARY`. |

## Action outputs

| Output | Description |
| --- | --- |
| `exit-code` | Exit code (`0` pass/flaky, `1` test failure/timeout, `2` collection/config/operational error, `4` pytest usage error, `5` no tests collected when `fail-on-empty` / `no-tests-exit-code` is enabled). |
| `verdict` | Receipt verdict (`pass`, `flaky`, `failed`, `timed_out`, `config_error`). |
| `passed` | Number of passed tests. |
| `failed` | Number of failed, errored, crashed, or timed-out tests. |
| `cached` | Number of tests served from CAS cache. |
| `skipped` | Number of skipped tests. |
| `wall-ms` | End-to-end wall-clock runtime in milliseconds. |
| `fast-path-pct` | Percentage of executed tests handled by the direct fast-path (`0.0` on standard pytest 8+ runs unless `-p no:threadexception -p no:unraisableexception` is passed in `extra-args`). |
| `receipt-path` | Persisted `CompactReceipt` path when `receipt-out` is set and written by the current invocation. |
| `coverage-path` | Merged coverage path when `command: run`, `cov-out` (or `COVERAGE_FILE` with coverage enabled) is set, and written by the current invocation. |
| `junitxml-path` | Written JUnit XML report path when `command: run`, `junitxml` is set, and written by the current invocation. |
| `trace-path` | Written dynamic trace JSON path when `command: run`, `trace-out` is set, and written by the current invocation. |

!!! note "Per-invocation report staging"
    All report files (`receipt-out`, `cov-out`, `junitxml`, `trace-out`, and `json-out`) are staged in a fresh per-invocation temporary directory and moved to their configured destinations only when produced by the current invocation. Early startup, target, configuration, or interrupted failures leave artifact outputs and verdict counts empty instead of republishing stale reports from an earlier invocation, while deterministic test failures and collection errors continue publishing current reports. When `cov-append: "true"` or when `trace-out` aliases `trace-in`, pre-existing input files are preserved on disk if the invocation fails early without publishing them as newly produced outputs.

## Repository review automation

This repository's workflows pin YAGA to the verified v0.7.2 release commit, including both
review actions, tiered bounded `gh` stdout limits for paginated review/triage pages, and the
receipt compatibility fix. An authenticated, unedited clean Codex
security receipt is neutral evidence:
it cannot approve code, clear a finding, or advance the review's completion time. Required
current-head code-review evidence and the existing admission policies still determine the
verdict.

The pinned source Action builds its own locked Rust sources in an isolated environment on the
hosted runner; it does not require a bundled binary. The write-capable job keeps
the trusted default-branch checkout and never checks out the pull-request head. See
[YAGA's source Action requirements](https://dariuszpanas.github.io/yaga/github-actions.html)
for the build isolation and runner prerequisites.

## Related guides

- [Assess and adopt in CI](ci-adoption.md) — staged rollout strategy from `pytest-xdist`.
- [Commands](commands.md) — complete CLI subcommand and flag reference.
- [Configuration](configuration.md) — `.pyrn.toml` and `pyproject.toml` schema.
- [Receipts and telemetry](receipts-and-telemetry.md) — `CompactReceipt` and `--metrics-kv` schemas.
