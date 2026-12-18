# GitHub Actions integration

The [PyRN composite Action](https://github.com/dariuszpanas/pyrn/blob/main/action.yml)
runs `run`, `plan`, `doctor` or `config` without compiling Rust on the runner.
For test runs, check out the project and install its Python dependencies first.
PyRN detects a project `.venv`. You can also set the `python` input.

## What the action does

1. Downloads the standalone release for the runner and checks its SHA-256 digest.
2. Reuses the verified binary across steps in the same job and adds it to `GITHUB_PATH`.
3. Runs the selected command. The default is `run` with the `verify` role and `strict` tier.
4. Publishes [step outputs](#action-outputs) and a job summary from the run receipt.

## Selecting the pyrn version

!!! note "Changed in 0.8.0 and 0.8.1"
    Starting in 0.8.0, the Action defaults to failing empty test selections (`fail-on-empty: true`).
    Starting in 0.8.1, when `--tia` narrows files and `-m`/`-k` matches zero items inside those
    impacted files, PyRN treats the run as zero-impact (`exit 0`) while keeping fail-closed `exit 5`
    for non-TIA, `--tier full`, full-fallback, and empty suites.
    For a workflow pinned to `v0.7.0`, set `fail-on-empty: true` explicitly.

Use `dariuszpanas/pyrn@v0.8.1` to install the 0.8.1 CLI. When you omit `version`,
the Action reads the package version from its own checkout. Even `@main` downloads
a published binary. Set `version` explicitly to select a different release.

!!! warning "Workflows pinned to v0.5.0"
    If you still use `dariuszpanas/pyrn@v0.5.0`, set `version: "0.5.0"`.
    That Action tag defaults to the 0.4.0 binary.

## Following long runs

The [0.8.1 Action](changelog.md#081-2026-12-18) defaults to `verbose: "1"` and
`progress: auto`. GitHub Actions selects line-by-line output automatically.
Test IDs, outcomes, durations and whole percentages appear on stderr as tests
finish. PyRN keeps each result on one line so you can search for a full test
ID. Set `TERMINAL_WIDTH` or `COLUMNS` to wrap long results at a fixed width.
A status line reports worker activity about every five seconds, even during
a long test.

| Desired job log | Inputs under `with` |
| --- | --- |
| Each result as it finishes | Use the defaults. |
| Running totals without individual rows | `verbose: "0"` |
| Each result and full failure details | `verbose: "2"` with the default traceback style |
| Verbose list only at the end | `progress: "off"` |
| Summary without routine progress or individual rows | `quiet: "true"` |

Use `progress: log` to force line-by-line output outside CI. With `no-capture: "true"`
or `capture: "no"`, worker output takes the place of progress. Log settings leave
the exit status, reports, metrics and step outputs unchanged.

The published 0.5.0 CLI accepts `-v` but prints its test list at the end.
The Action omits the `--progress` flag for `auto`, so older pins keep working.
Explicit `log` and `off` require a binary with that flag.
See [version selection](#selecting-the-pyrn-version).

## Basic CI workflow with `--cov-sysmon`

This step assumes Python 3.12 or newer with pytest and coverage installed.
The [complete workflow](https://github.com/dariuszpanas/pyrn/blob/main/examples/ci-pytest-coverage.yml)
includes checkout, dependency installation and a pinned Action commit.

```yaml
- name: Run pytest suite via pyrn
  id: pyrn
  uses: dariuszpanas/pyrn@v0.8.1
  with:
    command: run
    workers: "4"
    role: verify
    tier: full
    cov-sysmon: "true"
    cov-out: .coverage
    metrics-kv: "true"
    receipt-out: artifacts/pyrn-receipt.json
```

!!! tip "Worker sizing"
    Omit `workers` to use the detected CPU and memory budget. The example
    requests four workers explicitly. Check [worker sizing](resource-budgeting.md)
    before choosing a count for a hosted runner or container.

!!! note "Configured coverage"
    Starting in 0.8.0, PyRN applies supported `pytest-cov` options from project
    `addopts` and `PYTEST_ADDOPTS` to the combined report. Additional coverage
    sources accumulate. Use `--cov-reset` to clear earlier sources. If the
    Action runs an older PyRN version, set the coverage inputs explicitly.

## TIA + CAS cache workflow

For pull requests, fetch the base history and restore the result cache before
running the affected tests. The [full example](https://github.com/dariuszpanas/pyrn/blob/main/examples/tia-shadow.yml)
also previews the selection.

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    fetch-depth: 0
    persist-credentials: false

- name: Restore pyrn CAS cache
  uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
  with:
    path: ${{ runner.temp }}/pyrn-cache
    key: pyrn-cas-${{ runner.os }}-py312-${{ hashFiles('uv.lock') }}-${{ github.sha }}
    restore-keys: |
      pyrn-cas-${{ runner.os }}-py312-${{ hashFiles('uv.lock') }}-

- name: Run impacted tests with CAS cache
  uses: dariuszpanas/pyrn@v0.8.1
  with:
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
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    fetch-depth: 0
    persist-credentials: false

- name: Restore pyrn dynamic trace
  id: trace-cache
  uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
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
  uses: dariuszpanas/pyrn@v0.8.1
  with:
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
With a prefix match, `actions/cache` sets `cache-hit: false` even when it restores a file.
Pyrn can merge newly executed traces with previous entries, including on incremental runs.
For downstream steps, check `${{ steps.pyrn.outputs.trace-path }}` and verify that the
current step produced a trace. A previously restored file can still exist if export was skipped.

Review [trace contents](tia.md#sharing-traces) before uploading them. PyRN 0.6.0
omits subprocess arguments from new traces. Older traces can retain those arguments.
To omit environment variable names, run the CLI directly with `--redact-trace-env`.
The Action forwards `extra-args` to pytest.

See the copy-paste templates under [`examples/`](https://github.com/dariuszpanas/pyrn/tree/main/examples):

- `examples/ci-pytest-coverage.yml` — full-suite run with `--cov-sysmon` and coverage threshold check
- `examples/tia-shadow.yml` — PR Test Impact Analysis preview (`plan`) + cached execution (`run`)
- `examples/pyrn.toml` — starter `.pyrn.toml` configuration

## Action inputs

| Input | Default | Description |
| --- | --- | --- |
| `command` | `run` | Subcommand to invoke: `run`, `plan`, `doctor`, or `config` (`config show`). |
| `repo` | `.` | Target repository root directory. |
| `python` | `""` | Interpreter path for `run` and `doctor`. With PyRN 0.7 or later, `plan` can also read plugin metadata from an explicit environment path without running its Python. Older versions ignore this input for `plan`. |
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
| `fail-on-empty` | `"true"` | Fail on unexpected empty selection (since 0.8.1, TIA-narrowed empty `-m`/`-k` runs exit `0` as zero-impact). Set to `false` to allow an empty suite. |
| `no-tests-exit-code` | `""` | Override the empty selection exit code, including when `fail-on-empty` is false. |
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
| `no-cov` | `"false"` | Override and disable coverage capture, including `pytest-cov` options from `addopts` / `PYTEST_ADDOPTS` and Action `cov-*` inputs (`--no-cov`). |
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
| `cache` | `"false"` | Enable experimental, best-effort role-segregated SQLite WAL CAS test cache for `run`. |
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
| `progress` | `"auto"` | Select [run progress](#following-long-runs) with `auto`, `log` or `off`. |
| `verbose` | `"1"` | For `run`, use `1`/`true` for individual results, `0`/`false` for compact updates or `2` for full failure details. |
| `quiet` | `"false"` | Override verbosity and suppress routine progress, individual results and automatic diagnostics (`-q`). |
| `no-capture` | `"false"` | Disable pytest capture and stream live worker stdout (`-s` / `--no-capture`). |
| `capture` | `""` | Pytest output capturing method for `run`: `fd`, `sys`, `no`, or `tee-sys` (`--capture`). |
| `override-ini` | `""` | Newline-separated pytest ini overrides forwarded as `-o KEY=VAL`. |
| `pythonwarnings` | `""` | Newline-separated Python warning filters forwarded as `-W SPEC`. |
| `top-slow` | `""` | Number of slowest tests/files shown in diagnostics (`--top-slow` / `--durations`; `0` disables). |
| `show-failures` | `""` | Maximum failures/flakes displayed in human diagnostics (`--show-failures`). |
| `no-fast-path` | `"false"` | Compatibility input. Every executed item uses pytest. |
| `no-shard-heavy` | `"false"` | Disable heavy-file sharding in the affinity LPT scheduler (`--no-shard-heavy`). |
| `no-sqlite-template` | `"false"` | Disable SQLite migration template cloning (`--no-sqlite-template`). |
| `all-files` | `"false"` | List every selected file in `plan` output (`--all-files`). |
| `extra-args` | `""` | Extra pytest arguments forwarded after `--` (supports multiline inputs, quoted arguments, and Windows backslash paths). |
| `version` | `""` | Install a specific release. An empty value uses the version in the Action checkout. See the [v0.5.0 exception](#selecting-the-pyrn-version). |
| `step-summary` | `"true"` | Append a structured Markdown summary table to `$GITHUB_STEP_SUMMARY`. |

!!! tip "Backend selection, hybrid quarantine, and `pyrn qualify` in GitHub Actions"
    `action.yml` exposes `command: run | plan | doctor | config`. To configure the execution
    backend or hybrid quarantine lane for Action-driven runs, set `[runner].backend` and
    `[runner].pytest_files` in `.pyrn.toml` (or `[tool.pyrn.runner]` in `pyproject.toml`). Because
    the Action adds the verified `pyrn` binary to `GITHUB_PATH`, subsequent shell steps can invoke
    `pyrn qualify`, `pyrn run --backend ...`, or `pyrn run --pytest-files ...` directly.

## Action outputs

| Output | Description |
| --- | --- |
| `exit-code` | Exit code (`0` pass/flaky, `1` test failure/timeout, `2` collection/config/operational error, `4` pytest usage error, `5` unexpected empty selection by default). |
| `verdict` | Receipt verdict (`pass`, `flaky`, `failed`, `timed_out`, `config_error`). |
| `passed` | Number of passed tests. |
| `failed` | Number of failed, errored, crashed, or timed-out tests. |
| `cached` | Number of tests served from CAS cache. |
| `skipped` | Number of skipped tests. |
| `wall-ms` | End-to-end wall-clock runtime in milliseconds. |
| `fast-path-pct` | Compatibility output, zero for runs using the full pytest protocol. |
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
