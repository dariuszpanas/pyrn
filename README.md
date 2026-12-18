# `pyrn`

![pyrn terminal P logo](https://dariuszpanas.github.io/pyrn/assets/branding/pyrn_logo.png)

**Run pytest in parallel, select tests affected by your changes, and reuse verified passes.**
PyRN is a Rust command-line tool that runs tests in your project's Python environment.
The standalone installer and the Python wheel ship the same executable.

## Why `pyrn`?

- **Run a suite in parallel — or fall back to native `pytest` automatically.**
  `pyrn run` starts isolated workers with
  [automatic sizing](https://dariuszpanas.github.io/pyrn/resource-budgeting.html)
  for physical cores, memory, and container limits. With `--backend=auto` (the default),
  cold runs of `<= 2` files and interactive/inspection flags (`--pdb`, `--markers`,
  `--fixtures`, `-- --trace`) delegate directly to native `pytest`, while
  `--pytest-files` / `[runner].pytest_files` lets you quarantine incompatible files
  into a hybrid native `pytest` lane. A [warm daemon](https://dariuszpanas.github.io/pyrn/recipes.html#local-warm-daemon-tdd-loop)
  keeps workers ready between edits. If your suite names databases by worker,
  [check worker IDs](https://dariuszpanas.github.io/pyrn/ci-adoption.html#per-worker-resources)
  before running in parallel. If the worker count looks low,
  [check the collection schedule](https://dariuszpanas.github.io/pyrn/ci-adoption.html#why-does-w-8-show-11).
- **Verify parity before rolling out.** `pyrn qualify` runs the exact same test
  selection through both native `pytest` and pure `pyrn` workers, checking every
  node ID, outcome, collection status, and exit code, and reporting
  `quarantine_candidates` for any diverging files.
- **See which tests a change affects.** `pyrn plan --base HEAD` previews the selection
  without executing tests. [Test impact analysis](https://dariuszpanas.github.io/pyrn/tia.html)
  follows imports, changed Python symbols, pytest fixtures and other dependencies.
  When PyRN cannot safely narrow the selection, it can run the full suite.
- **Reuse passing results (experimental, best-effort).** `pyrn run --cache` is an
  opt-in, experimental, best-effort content-addressed cache that favors soundness
  over hit rate and declines reuse when suites mutate plugins dynamically, read
  `os.getcwd()`/`os.environ` during startup, or require session finalization.
  [The cache](https://dariuszpanas.github.io/pyrn/caching.html) keeps the local
  `agent` role separate from the `verify` role used by the GitHub Action.

[PyRN 0.8.1](https://dariuszpanas.github.io/pyrn/changelog.html#081-2026-12-18) builds on [0.8.0](https://dariuszpanas.github.io/pyrn/changelog.html#080-2026-12-17) (Python 3.12+ and pytest 8.4+, implicit `run`, `--backend=auto|pyrn|pytest`, `--pytest-files`, `pyrn qualify`, `pyrn_runner::facade`, and `pyrn-win32`) with live `--daemon` streaming, auto-installed shell completions, `pytest-xdist` passthrough under `--backend=pytest`, 3-tier Django transactional scheduling with runtime flush isolation, zero-overhead `CALL` tracing skips on tainted and cache-blocked `--tia --cache` runs, `tryfirst` collection-hook and empty-conftest grouping fixes, and zero-impact handling for narrowed `--tia` marker/keyword filters. See the changelog for setup and limits.

## Benchmarks

Measured on a 12-core / 24-thread AMD EPYC 7B13 host across five public suites
(**32,945 cases**: Flask, Rich, Pydantic, FastAPI, django-ray; pre-warmed `.pyc`; 100% normalized ID & outcome parity,
0 worker restarts) plus targeted `--tia --cache` and clean cacheable-suite benchmarks:

| Workload | PyRN 0.8.1 | Baseline | Comparison |
| --- | ---: | ---: | --- |
| 5 suites, 12 workers (uncached) | **67.77 s** | `pytest-xdist`: **86.20 s** (`0.8.0`: 69.09 s) | **-21.4%** vs xdist (**1.27x**; faster on all 5 suites) |
| 5 suites, 24 workers (uncached) | **63.94 s** | `pytest-xdist`: **91.44 s** (`0.8.0`: 64.52 s) | **-30.1%** vs xdist (**1.43x**; faster on all 5 suites) |
| 5 suites, 12w / 24w (`--cache` warm) | **71.56 s / 69.04 s** | `0.8.0`: **79.59 s / 87.27 s** | **-10.1% / -20.9%** vs `0.8.0` |
| `django-ray` 8-file / full `--tia --cache` (12w) | **6.33 s / 36.84 s** | `0.8.0`: **38.03 s / >240 s timeout** | **6.0x / >6.5x** faster (`0` failures) |
| Clean cacheable suite (360 tests, 12w warm `--cache`) | **0.147 s** (`360/360` hits) | `pytest-xdist`: **1.695 s** (uncached: 1.315 s) | **11.50x** vs xdist (**8.92x** vs uncached, `0` workers) |

Experimental `--cache` recorded `0` warm hits across the five full framework suites due to
dynamic plugin, startup, and session-finalization safeguards, while delivering `360/360` verified hits
on clean cacheable suites. See the full per-suite tables, methodology, and controls in
[Benchmarks](https://dariuszpanas.github.io/pyrn/benchmarks.html).

## Documentation

- [Get started](https://dariuszpanas.github.io/pyrn/getting-started.html) — install via standalone script, PyPI (`uvx`/`pip`), or Cargo, then run `pyrn doctor`, `pyrn plan`, and a warm daemon.
- [GitHub Actions](https://dariuszpanas.github.io/pyrn/github-actions.html) — drop-in composite action with SHA-256 verified native binaries, `$GITHUB_OUTPUT` metrics, and step summaries.
- [Assess and adopt in CI](https://dariuszpanas.github.io/pyrn/ci-adoption.html) — move from `pytest-xdist` / C-trace coverage to a staged `pyrn` rollout.
- [Recipes](https://dariuszpanas.github.io/pyrn/recipes.html) — copy-paste workflows for warm local loops, Django + SQLite, GitHub Actions, container pods, and `--cov-sysmon`.
- [Command reference](https://dariuszpanas.github.io/pyrn/commands.html) — complete flags, defaults, and exit codes for every subcommand.
- [Configuration reference](https://dariuszpanas.github.io/pyrn/configuration.html) — `.pyrn.toml`, `pyproject.toml`, and environment variables.
- [Full documentation](https://dariuszpanas.github.io/pyrn/) — TIA, caching, execution engine, resource budgeting, receipts, and `pyrn-core` & `pyrn_runner::facade` embedding.

## Quickstart

### Install `pyrn`

PyRN 0.8.1 requires **Python 3.12 or newer and pytest 8.4 or newer**
in the project's test environment. Use `pyrn doctor` to check the selected
interpreter. Install `coverage` there if you plan to collect coverage.

Choose one installation method.

```sh
# Python wheel
uv tool install pyrn

# Or install from crates.io
cargo install --locked pyrn-cli
```

The [standalone installer](https://dariuszpanas.github.io/pyrn/getting-started.html#standalone-installer)
also works without a Rust toolchain.

```sh
# Linux or macOS
curl -fsSL https://dariuszpanas.github.io/pyrn/install.sh | sh
```

```powershell
# Windows PowerShell
irm https://dariuszpanas.github.io/pyrn/install.ps1 | iex
```

### Everyday CLI Usage

Activate the environment you use for pytest. You can omit `run`, as in
`pyrn tests/test_cli.py -vv`. In a subdirectory, PyRN looks upward for project
configuration and limits default discovery to the current subtree.

PyRN honors configured coverage thresholds and JUnit reports. A selection
that unexpectedly collects no tests exits 5. Result caching (`--cache`) is
opt-in, experimental, and best-effort. Use `@pytest.mark.no_cache` for a test
that depends on external state. For a fresh verification run, omit both
`--cache` and `--tia`. When a plugin needs to see the full collection or assigns
groups during collection, PyRN can keep those tests on one worker. Use
`pyrn run --collect-only` to inspect the worker plan, and inspect the
Diagnostics panel's `Summed test phase time` and active-worker `Worker balance`
rows to spot stragglers.

```sh
pyrn doctor
pyrn qualify
pyrn run -w auto
```

Use `pyrn qualify` to verify differential parity with native `pytest`. If any
files diverge, quarantine them with `--pytest-files` (or `[runner].pytest_files`
in `.pyrn.toml`) or [check the active plugins](https://dariuszpanas.github.io/pyrn/troubleshooting.html#pytest-plugin-compatibility).
For a FastAPI or Typer project, check whether
[a shared import selects most tests](https://dariuszpanas.github.io/pyrn/tia.html#when-a-shared-import-selects-most-of-the-suite)
or [package fixtures keep tests together](https://dariuszpanas.github.io/pyrn/execution-engine.html#application-imports-in-package-conftests).

```sh
# Preview what changed since HEAD, then run the selected tests with experimental caching
pyrn plan --base HEAD
pyrn run --tia --base HEAD --cache

# Run one test file (auto-delegates <= 2-file cold runs to native pytest)
pyrn tests/test_billing.py

# Interactive debugging / inspection passthrough to native pytest
pyrn --pdb tests/test_billing.py
pyrn -- --trace tests/test_billing.py

# Hybrid quarantine: run legacy files on native pytest, everything else on PyRN workers
pyrn run --pytest-files "tests/legacy/*"

# Collect coverage for the full suite
pyrn run --cov-sysmon --cov-report term-missing
```

### Follow a run

In a terminal, `pyrn run -v` updates one line and lists results at the end.
Use both flags below to see tests finish as you go.

```sh
pyrn run -v --progress log
```

Each row starts with the test ID for easy copying. The outcome follows in color,
with the duration in milliseconds and completion percentage on the right.
[More output options](https://dariuszpanas.github.io/pyrn/commands.html#following-a-run)
include compact updates, plain logs and a final report only.

### GitHub Actions

After checking out your project and installing its test dependencies, add this step.
The `v0.8.1` Action installs the matching CLI automatically.

```yaml
- uses: dariuszpanas/pyrn@v0.8.1
  with:
    command: run
    role: verify
    tier: full
```

The Action logs each test as it finishes and reports worker activity during long tests.
Set `verbose: "0"` for compact progress. See the
[GitHub Actions guide](https://dariuszpanas.github.io/pyrn/github-actions.html#following-long-runs)
and [example workflows](https://github.com/dariuszpanas/pyrn/tree/main/examples).

## Configuration (`.pyrn.toml` / `pyproject.toml`)

`pyrn` automatically detects `pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `pyproject.toml` (`[tool.pytest]` / `[tool.pytest.ini_options]`, `[tool.pyrn]`, and Hatch/Setuptools/Poetry source roots), `tox.ini`, and `setup.cfg`, with optional overrides in `.pyrn.toml` (see the [Configuration reference](https://dariuszpanas.github.io/pyrn/configuration.html)):

```toml
testpaths = ["tests"]
python_files = ["test_*.py", "*_test.py"]

[tia]
symbol_level_tia = true
conftest_policy = "smart_fixture_scoped"   # or "strict_all_imports"
unknown_path_policy = "full"               # fail closed on unmapped files
env_allowlist_prefixes = ["DJANGO_"]
extra_full_triggers = []

[runner]
backend = "auto"                           # "auto", "pyrn", or "pytest"
pytest_files = []                          # repo-relative paths or globs routed to native pytest
worker_mem_mb = 300
pure_autouse_guards = []
```

## Embedding `pyrn-core` & `pyrn-runner` (Rust Library APIs)

- **Zero-checkout TIA planning (`pyrn-core`):** Downstream Rust tools can depend on `pyrn-core` with `default-features = false` (zero C/SQLite FFI, zero subprocesses, zero disk checkout) and evaluate `plan_python_tests(base_tree, candidate_tree, dynamic_traces, &PlanOptions::default())` directly over any `TreeSource` implementation.
- **Programmatic test execution & qualification (`pyrn_runner::facade`):** Embed PyRN execution directly via value-typed `ExecutionRequest`, `execute`, `execute_with_events`, and `qualify` (with both async and blocking variants) without spawning `pyrn-cli`.
- **Safe-Rust boundary:** `pyrn-core`, `pyrn-runner`, and `pyrn-cli` enforce `#![forbid(unsafe_code)]`, while Windows-only NTFS metadata and worker Job Object FFI live isolated inside `pyrn-win32`.

See [Embedding `pyrn-core` & `pyrn-runner`](https://dariuszpanas.github.io/pyrn/embedding.html).

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | All selected tests passed (or passed on rerun as `flaky`), `pyrn qualify` verified full parity, or informational command succeeded |
| `1` | Deterministic test failure, timeout, crash (`failed` / `timed_out`), `pyrn qualify` parity divergence, stopped daemon status, or unhealthy `pyrn doctor` |
| `2` | Collection error (including shared collection error in `pyrn qualify`), invalid CLI usage, configuration error, or operational/runtime error |
| `4` | Pytest usage error (invalid `-m` / `-k` filter expression or missing explicit `file::nodeid` target) |
| `5` | Unexpected empty collection (including shared empty collection in `pyrn qualify` or a non-TIA filter matching nothing). Use `--allow-empty` or `--no-tests-exit-code 0` to allow it. A verified zero-impact plan (including TIA-narrowed marker/keyword selections that match zero items inside impacted files) and actual cache hits still succeed. |

## Project Status

PyRN is in beta. See the [latest release](https://github.com/dariuszpanas/pyrn/releases/latest)
and the [changelog](https://dariuszpanas.github.io/pyrn/changelog.html).

- [Troubleshooting](https://dariuszpanas.github.io/pyrn/troubleshooting.html) and
  [issue forms](https://github.com/dariuszpanas/pyrn/issues/new/choose)
- [Contributing](https://github.com/dariuszpanas/pyrn/blob/main/CONTRIBUTING.md) and
  [code of conduct](https://github.com/dariuszpanas/pyrn/blob/main/CODE_OF_CONDUCT.md)
- [Security policy](https://github.com/dariuszpanas/pyrn/blob/main/SECURITY.md) and
  [guidance on sharing traces](https://dariuszpanas.github.io/pyrn/tia.html#sharing-traces)

Licensed under [Apache-2.0](https://github.com/dariuszpanas/pyrn/blob/main/LICENSE).
