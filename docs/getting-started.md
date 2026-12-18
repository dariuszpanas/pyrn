# Get started

`pyrn` ships from a single Rust workspace as both a standalone `pyrn` CLI executable and a
zero-dependency `py3-none-<platform>` Python platform wheel (no PyO3 and no Python runtime
dependencies). Both launch the exact same Rust binary and share identical commands, configuration,
and exit codes.

## Prerequisites

- The test environment needs **Python 3.12+ and pytest 8.4+**. Install `coverage`
  there for coverage reports.
- The Python wheel requires Python 3.12+. The standalone CLI can select
  a different project interpreter using `--python`.
- **Building from source:** Rust stable toolchain (edition 2024) and `uv` if building the Python
  wheel.

## Install `pyrn`

### Standalone installer

On Linux and macOS:

```bash
curl -fsSL https://dariuszpanas.github.io/pyrn/install.sh | sh
```

With GNU Wget:

```bash
wget -qO- https://dariuszpanas.github.io/pyrn/install.sh | sh
```

On Windows PowerShell:

```powershell
irm https://dariuszpanas.github.io/pyrn/install.ps1 | iex
```

Standalone releases cover x86-64 and ARM64 on Linux (static musl), macOS, and Windows. Inspect
the [shell installer](install.sh) or [PowerShell installer](install.ps1) before running. The
installer verifies the versioned SHA-256 manifest, the downloaded archive checksum, and the
executable's reported `pyrn --version` before replacing any previous installation, and refuses to
overwrite binaries owned by other package managers.

Pin a specific release or override the destination directory:

- Pass `--version X.Y.Z` / `-Version X.Y.Z` (or set `PYRN_VERSION=X.Y.Z` when piping).
- Pass `--install-dir /absolute/path` / `-InstallDir C:\absolute\path` (or set `PYRN_INSTALL_DIR`;
  defaults to `~/.local/bin`).
- Set `PYRN_NO_MODIFY_PATH=1` to manage `PATH` yourself.
- Set `PYRN_NO_COMPLETIONS=1` to opt out of automatic shell-completion installation (or manage completions later with `pyrn completion --install` / `--uninstall`).
- Pass `--python` / `-Python` (or set `PYRN_INSTALL_METHOD=python`) to install via `uv tool`.
- Private mirrors may set `PYRN_RELEASE_BASE_URL` to a trusted HTTPS releases base.

### Python with `uv` or `pip` (PyPI)

`pyrn` ships zero-dependency `py3-none-<platform>` wheels on PyPI (no PyO3, no Python runtime
dependencies):

```bash
# Run on demand without installing globally
uvx pyrn --version

# Install globally as a uv tool
uv tool install pyrn
pyrn --version

# Or install into an active virtual environment
pip install pyrn
python -m pyrn --version
```

### Cargo (crates.io)

With a Rust toolchain (edition 2024), install the standalone `pyrn` executable from crates.io:

```bash
cargo install --locked pyrn-cli
pyrn --version
```

### Build from source

From a reviewed checkout of the repository:

```sh
cargo install --locked --path crates/pyrn-cli
pyrn --version
```

Or build the release binary and zero-dependency wheel in place:

```sh
cargo build --release --locked -p pyrn-cli
PYRN_PREBUILT_BINARY=target/release/pyrn uv build --wheel
```

## 1. Inspect your environment with `pyrn doctor`

Run `pyrn doctor` inside your target Python repository before your first test run:

```sh
pyrn doctor --repo .
```

`pyrn doctor` reports:

- **Worker budget:** the worker count `-w auto` will select and the exact limiting factor
  (physical cores, scheduler affinity, Linux cgroup v2/v1 CPU quota, cpuset, memory OOM guard,
  `PYRN_MAX_WORKERS`, or `.pyrn.toml` `max_workers`).
- **Python environment:** auto-detected interpreter (active environment, then `.venv`, `venv` or `env`, or explicit
  `--python` / `PYRN_PYTHON`), Python version, `pytest` version, `coverage` version, and whether
  `sys.monitoring` is available.
- **Discovery and cache layout:** active pytest config source, effective `testpaths`,
  `python_files`, opt-in `pure_autouse_guards`, cache directory (`cas_db_path` is included under
  `--json` and in `pyrn cache status`), SQLite template status, and warm daemon state.
- **Historical slow files:** top slowest files once timing history exists (controlled with
  `--top-slow`).

Pass `--json` for structured machine output.

## 2. Preview impacted tests with `pyrn plan`

`pyrn plan` performs pure in-memory symbol-level Test Impact Analysis without spawning Python or
running tests:

```sh
# Diff working tree against HEAD at default strict tier
pyrn plan --repo . --base HEAD --tier strict

# Or test explicit repository-relative changed paths
pyrn plan --repo . --changed src/app/service.py --tier strict --json
```

`pyrn plan` prints selected test files, test node reduction percentage, symbol-pruned edges,
AST parse/graph timings, and any fail-closed `FullVerified` fallback reasons (such as edits to
`pyproject.toml`, lockfiles, or unmapped non-Python files).

## 3. Run tests in parallel with `-w auto`

Execute your suite using isolated cold workers sized automatically to your machine or container:

```sh
pyrn run --repo . -w auto
```

Target specific paths, pytest markers, or keyword filters just like `pytest`:

```sh
pyrn run --repo . -w auto -m "not slow" -k "auth" tests/unit/
```

Use PyRN's `--maxfail` option to stop after a fixed number of failures.
Pass extra pytest options after `--`.

```sh
pyrn run --maxfail 3 tests/unit/ -- -p no:doctest
```

The default report includes outcomes, wall time and a breakdown of the slowest
tests and files. Use `--top-slow 0` to omit that list.

!!! note "New in 0.6.0"
    In an interactive terminal, `pyrn run -v` redraws one line and lists results
    at the end. Use `pyrn run -v --progress log` to see individual results with
    timings and percentages as they arrive. The [GitHub Action](github-actions.md#following-long-runs)
    streams individual results by default.
    [More progress options](commands.md#following-a-run) · [Changelog](changelog.md#060-2026-12-12)

### Verify parity and check pytest plugins on your first run

Start with `pyrn qualify` in the same Python environment you use for pytest to run the exact same
selection through both native `pytest` and pure `pyrn` workers and compare every node ID, outcome,
collection error, and exit code. If any specific files diverge because of plugin or fixture
semantics, quarantine them with `--pytest-files` (or `[runner].pytest_files` in `.pyrn.toml`) so
they run on native `pytest` while the rest of the suite runs in parallel on PyRN workers. If
`pyrn run` uses fewer workers than expected, check which plugins or package fixtures are active.
[Diagnose pytest plugin compatibility](troubleshooting.md#pytest-plugin-compatibility)

### Stable exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | All selected tests passed (or passed on rerun as `flaky`), or informational command succeeded |
| `1` | Deterministic test failure, timeout, crash (`failed` / `timed_out`), stopped daemon status, or unhealthy `pyrn doctor` |
| `2` | Collection error, invalid CLI usage, configuration error, or operational/runtime error |
| `4` | Pytest usage error (invalid `-m` / `-k` filter expression or missing explicit `file::nodeid` target) |
| `5` | Unexpected empty collection, including a filter matching nothing. Use `--allow-empty` or `--no-tests-exit-code 0` to allow it. A verified zero-impact plan and actual cache hits still succeed. |

## 4. Enable the persistent warm-daemon TDD loop

For iterative local development, start a persistent warm worker pool so Python startup,
`conftest.py` loading, `django.setup()`, and SQLite templates stay resident across runs:

```sh
# Terminal 1 (foreground daemon; stops on Ctrl-C or `pyrn daemon stop`)
pyrn daemon start --repo . -w auto --role agent
```

In another terminal, combine symbol-level TIA, the BLAKE3 content-addressed cache, and the warm
pool:

```sh
# Run only impacted, uncached tests on warm workers
pyrn run --repo . --tia --base HEAD --cache --daemon --role agent

# Check daemon health and runs served
pyrn daemon status --repo .

# Inspect or prune the SQLite WAL cache
pyrn cache status --repo .
pyrn cache prune --repo . --max-age-days 30

# Stop the daemon cleanly when finished
pyrn daemon stop --repo .
```

The warm daemon automatically detects edits to source files, `conftest.py`, pytest/project config
files (`pyproject.toml`, `pytest.toml`, `pytest.ini`, `tox.ini`, `setup.cfg`, `.pyrn.toml`),
migrations, or the Python runtime/`site-packages` environment via content-hashed BLAKE3 epochs and
recycles workers transparently. When only test files change (including same-size edits or
deletions), it unlinks stale external `.pyc` entries and broadcasts `Invalidate` to every worker
without restarting Python.

## Next steps

- Rolling `pyrn` into a team repository? Read [Assess and adopt in CI](ci-adoption.md).
- Looking for copy-paste workflows? Browse [Recipes](recipes.md).
- Need full CLI flags or config keys? See [Commands](commands.md) and
  [Configuration](configuration.md).
