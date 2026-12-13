# `pyrn`

![pyrn terminal P logo](https://dariuszpanas.github.io/pyrn/assets/branding/pyrn_logo.png)

**Rust-powered Python/pytest Test Impact Analysis (TIA), content-addressed test caching, and isolated warm-pool execution engine** — built in pure safe Rust (`edition = "2024"`, `#![forbid(unsafe_code)]`) and packaged as both a standalone Rust CLI and a zero-dependency Python platform wheel.

## Why `pyrn`?

`pyrn` combines test impact analysis, passing-result caching, and isolated parallel pytest workers.

1. **[Zero-Checkout Symbol-Level Python TIA](https://dariuszpanas.github.io/pyrn/tia.html) (`crates/pyrn-core`)**:
   - Pure-Rust Python AST parsing (`ruff_python_parser 0.0.23` + `rayon`) with symbol-level diffs (`def`/`class` granularity), fixture-scoped `conftest.py` resolution, Django settings/migration/template rules, and fail-closed `FullVerified` fallback (`UnknownPathPolicy::Full`).
   - Unreleased tracks [scope declarations](https://dariuszpanas.github.io/pyrn/caching.html#reflective-namespaces-and-generic-declarations) in imported modules. Removing the binding for a nested `nonlocal` makes Verify rerun the importer so pytest can report the error.
   - Compiles cleanly with **`--no-default-features`** (zero subprocesses, zero SQLite/C FFI, zero filesystem walking) so host tools and CI services can [embed `pyrn-core`](https://dariuszpanas.github.io/pyrn/embedding.html) directly over in-memory or virtual repository trees via `TreeSource` and `plan_python_tests`.
2. **[Role-Segregated BLAKE3 Content-Addressed Test Cache](https://dariuszpanas.github.io/pyrn/caching.html) (`CasTestCache`)**:
   - In Unreleased, removing a pytest parameter and rerunning its file can give a cache hit on the next unchanged run. See [how Verify merges parameter traces](https://dariuszpanas.github.io/pyrn/caching.html#when-a-parameter-disappears).
   - In Unreleased, strict Verify can keep a result after an unrelated file edit when a test only checked for package metadata. This also works alongside verified Python and pytest scans on Linux with CPython 3.12.15 and pytest 9.1.1.
   - On CPython 3.12, the Unreleased worker recognizes [resolved classes in Pydantic v1’s annotation loop](https://dariuszpanas.github.io/pyrn/caching.html). Verify also checks which compatibility wrapper the module defined. A test that evaluates a forward reference still runs. An independent test in the same file can stay cached.
   - Unreleased tracks directories scanned by external pytest hooks. On Linux, [verified imports and `runpy.run_module` calls](https://dariuszpanas.github.io/pyrn/caching.html#what-a-cache-hit-verifies) can preserve cached tests after a change to a dependency used only by a neighboring module.
   - Multi-process ACID SQLite WAL cache keyed by 64-hex domain-separated BLAKE3 closure digests (`pyrn.test-key.v3`), incorporating static and dynamic `os.environ` reads (`DJANGO_*` allowlist + runtime proxy) and PEP 669 `sys.monitoring` + PEP 578 audit traces.
   - Strictly segregated by `SlotRole::{Agent, Verify}`: failed, skipped, errored, or tainted tests are never cached, interactive `agent` entries never bleed into clean `verify` runs, and cached entries/hits (`tests_cached`) are counted per static AST base nodeid (a parametrized test function counts as `1` hit rather than `N` expanded pytest items).
3. **[Isolated Warm Execution Engine & SQLite Template Cloning](https://dariuszpanas.github.io/pyrn/execution-engine.html) (`crates/pyrn-runner`)**:
   - In Unreleased, interrupting a run on Unix stops subprocesses that remain in the [worker's process group](https://dariuszpanas.github.io/pyrn/execution-engine.html#watchdogs-crash-isolation-and-multi-fault-flake-reruns), even on systems where the external `kill` command misreads a group ID.
   - Affinity-partitioned persistent worker pool (`--daemon`) and cold pool with short isolated sandboxes (preventing Windows `MAX_PATH` failures), `:memory:` `sqlite3.backup()` + file-backed SQLite migration template cloning, automatic crash/timeout worker respawn + remaining-item requeue, `--reruns` flake detection (`ExecVerdict::Flaky`), and built-in `--cov-sysmon` (`COVERAGE_CORE=sysmon`).
   - **[Container- & SMT-aware `-w auto`](https://dariuszpanas.github.io/pyrn/resource-budgeting.html)** uses physical CPU counts, CPU quotas, cpusets, and memory limits to select a worker budget.
4. **Zero-Dependency Python Platform Wheel (`src/pyrn/` + `scripts/native_wheel.py`)**:
   - Ships a `py3-none-<platform>` wheel with zero PyO3 and zero Python runtime dependencies, launching the bundled `pyrn(.exe)` binary directly via `os.execve` (POSIX) or `subprocess.call` (Windows).

## Benchmarks

[Compare cold and warm runs](https://dariuszpanas.github.io/pyrn/benchmarks.html)
for the current release and latest measured unreleased build. The Linux results
show 12 and 24 workers side by side on the same 12-core machine.

## Documentation

- [Get started](https://dariuszpanas.github.io/pyrn/getting-started.html) — install via standalone script, PyPI (`uvx`/`pip`), or Cargo, then run `pyrn doctor`, `pyrn plan`, and a warm daemon.
- [GitHub Actions](https://dariuszpanas.github.io/pyrn/github-actions.html) — drop-in composite action with SHA-256 verified native binaries, `$GITHUB_OUTPUT` metrics, and step summaries.
- [Assess and adopt in CI](https://dariuszpanas.github.io/pyrn/ci-adoption.html) — move from `pytest-xdist` / C-trace coverage to a staged `pyrn` rollout.
- [Recipes](https://dariuszpanas.github.io/pyrn/recipes.html) — copy-paste workflows for warm local loops, Django + SQLite, GitHub Actions, container pods, and `--cov-sysmon`.
- [Command reference](https://dariuszpanas.github.io/pyrn/commands.html) — complete flags, defaults, and exit codes for every subcommand.
- [Configuration reference](https://dariuszpanas.github.io/pyrn/configuration.html) — `.pyrn.toml`, `pyproject.toml`, and environment variables.
- [Full documentation](https://dariuszpanas.github.io/pyrn/) — TIA, caching, execution engine, resource budgeting, receipts, and `pyrn-core` embedding.

## Quickstart

### Install `pyrn`

**Standalone installer (no Python or Rust required):**

```sh
# Linux / macOS
curl -fsSL https://dariuszpanas.github.io/pyrn/install.sh | sh
```

```powershell
# Windows PowerShell
irm https://dariuszpanas.github.io/pyrn/install.ps1 | iex
```

**Python / PyPI (zero-dependency native wheel):**

```sh
uvx pyrn --version        # run on demand
uv tool install pyrn      # global CLI install
pip install pyrn          # inside a virtual environment
```

**Rust / Cargo (crates.io):**

```sh
cargo install --locked pyrn-cli
```

Start with a plain run in your project's pytest environment. Installed plugins can affect
collection, worker count, and result reuse. [Check pytest plugin compatibility](https://dariuszpanas.github.io/pyrn/troubleshooting.html#pytest-plugin-compatibility)

For FastAPI and Typer projects, distinguish a [broad impact plan](https://dariuszpanas.github.io/pyrn/tia.html#when-a-shared-import-selects-most-of-the-suite)
from [tests sharing one worker](https://dariuszpanas.github.io/pyrn/execution-engine.html#application-imports-in-package-conftests).
With the Unreleased build, Verify can [reuse tests that inspect bound Python methods](https://dariuszpanas.github.io/pyrn/caching.html)
when CPython 3.12 reads resolved annotations. An edit to the method source invalidates those results.
For a separate class of independent assertions, strict Verify can also
[check inputs after pytest setup](https://dariuszpanas.github.io/pyrn/caching.html#reuse-after-pytest-setup)
and reuse a pass across a dataclass method edit. Setup and teardown still run.
Review the
[trace export guidance](https://dariuszpanas.github.io/pyrn/tia.html#sharing-traces)
before sharing a run report.

### Everyday CLI Usage

```sh
# Inspect host/container worker budget, Python/pytest/sys.monitoring, cache & slow history
pyrn doctor --repo .

# Pure in-memory Test Impact Analysis plan (no test execution)
pyrn plan --repo . --base HEAD --tier strict --json

# Fast full run with automatic physical-core + cgroup sizing
pyrn run --repo . -w auto

# Follow results as they finish, including in CI logs (Unreleased)
pyrn run --progress log -v

# Unified TIA + CAS cache + warm daemon run with structured receipt & KV metrics
# Note: `pyrn daemon start` runs in the foreground (start it in a separate terminal; stop via Ctrl-C or `pyrn daemon stop`)
pyrn daemon start --repo . -w auto --role agent
# In a second terminal:
pyrn run --repo . --tia --base HEAD --cache --daemon --role agent --metrics-kv --receipt-out receipt.json
pyrn daemon status --repo .
pyrn daemon stop --repo .

# Customize CI key-value metrics prefix (or set PYRN_METRICS_PREFIX env var)
pyrn run --repo . --tia --base HEAD --role verify --metrics-kv --metrics-prefix CI_METRIC

# Built-in Python 3.12+ sys.monitoring coverage
pyrn run --repo . --cov-sysmon --cov-out .coverage

# Inspect, prune, or clear SQLite WAL CAS test cache
pyrn cache status --repo .   # alias: `pyrn cache stats`
pyrn cache prune --repo . --max-age-days 30
pyrn cache clear --repo .

# Read-only Git commit history TIA replay
pyrn replay-git --repo . --limit 30 --tier strict

# Inspect or scaffold .pyrn.toml, check install status, or generate shell completions
pyrn config show --repo .
pyrn config init --repo .
pyrn self status
pyrn self update --dry-run
pyrn completion bash
```

### GitHub Actions

Set `version: "0.5.0"` when using the `v0.5.0` action. That tag defaults to the 0.4.0 binary.
The action downloads a published binary even when the action itself comes from `main`.

```yaml
- uses: dariuszpanas/pyrn@v0.5.0
  with:
    version: "0.5.0"
    command: run
    workers: "4"
    role: verify
    tier: full
    cov-sysmon: "true"
    cov-out: .coverage
```

See the [GitHub Actions guide](https://dariuszpanas.github.io/pyrn/github-actions.html) and [`examples/`](https://github.com/dariuszpanas/pyrn/tree/main/examples) for TIA + CAS cache templates and pre-commit hooks (`.pre-commit-hooks.yaml`).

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
worker_mem_mb = 300
pure_autouse_guards = []
```

## Embedding `pyrn-core` (Zero-Checkout Library API)

Downstream Rust tools can depend on `pyrn-core` with `default-features = false` (zero C/SQLite FFI, zero subprocesses, zero disk checkout) and evaluate `plan_python_tests(base_tree, candidate_tree, dynamic_traces, &PlanOptions::default())` directly over any `TreeSource` implementation. See [Embedding `pyrn-core`](https://dariuszpanas.github.io/pyrn/embedding.html).

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | All selected tests passed (or passed on rerun as `flaky`), or informational command succeeded |
| `1` | Deterministic test failure, timeout, crash (`failed` / `timed_out`), stopped daemon status, or unhealthy `pyrn doctor` |
| `2` | Collection error, invalid CLI usage, configuration error, or operational/runtime error |
| `4` | Pytest usage error (invalid `-m` / `-k` filter expression or missing explicit `file::nodeid` target) |
| `5` | Non-TIA `pyrn run` collected 0 tests and served 0 cache hits with `--fail-on-empty` (or `--no-tests-exit-code 5`) |

## Project Status

`pyrn` is in beta. See the [latest release](https://github.com/dariuszpanas/pyrn/releases/latest), [Security model](https://dariuszpanas.github.io/pyrn/security.html), [Contributing guide](https://dariuszpanas.github.io/pyrn/contributing.html), [Troubleshooting guide](https://dariuszpanas.github.io/pyrn/troubleshooting.html), and [Changelog](https://dariuszpanas.github.io/pyrn/changelog.html).

Licensed under [Apache-2.0](https://github.com/dariuszpanas/pyrn/blob/main/LICENSE).
