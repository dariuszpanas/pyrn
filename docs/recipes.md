# Recipes

Copy-paste configurations and command lines for common `pyrn` workflows. Every flag below matches
the current CLI contract; see [Commands](commands.md) and [Configuration](configuration.md) for the
complete flag and schema references.

## Local warm-daemon TDD loop

Keep a persistent worker pool warm in one terminal while running sub-second incremental TIA + CAS
checks in another:

```sh
# Terminal 1: boot warm pool sized to physical cores
pyrn daemon start --repo . -w auto --role agent
```

```sh
# Terminal 2: run only tests impacted since HEAD, serving unchanged passes from CAS cache
pyrn run --repo . --tia --base HEAD --cache --daemon --role agent

# Filter to a single area while keeping the warm pool
pyrn run --repo . --daemon --role agent -k "billing" tests/unit/

# Inspect daemon worker lanes, code epoch, and runs served
pyrn daemon status --repo .

# Stop cleanly when finished
pyrn daemon stop --repo .
```

The daemon automatically recycles workers when source modules, `conftest.py`, config files, or
migrations change, and broadcasts `Invalidate` when only test files are modified or deleted.

## Django and SQLite test suites

`pyrn` automatically clones BLAKE3-keyed SQLite migration templates for both `:memory:` Django test
databases (`sqlite3.backup()`) and fresh file-backed SQLite databases when there is one standard
`default` alias and no database routers. Multiple aliases and router-controlled schemas always
use Django's normal migrations. Templates include effective Django settings and environment in
their identity; unsupported setting objects disable template reuse. `pyrn` also hashes `DJANGO_*`
environment variables (including `DJANGO_SETTINGS_MODULE`) into cache keys.

Add a `.pyrn.toml` at your repository root when you want to tune Django discovery, extra env
prefixes, or verified opt-in autouse guards:

```toml
testpaths = ["tests"]
python_files = ["test_*.py", "*_test.py"]

[tia]
symbol_level_tia = true
conftest_policy = "smart_fixture_scoped"
unknown_path_policy = "full"
env_allowlist_prefixes = ["DJANGO_", "APP_FEATURE_"]
extra_full_triggers = ["config/routes.yaml"]

[runner]
worker_mem_mb = 350
# Optional: only list project autouse fixtures proven to be pure/DB-conditional guards
pure_autouse_guards = []
```

Run with an explicit settings module:

```sh
DJANGO_SETTINGS_MODULE=myproject.settings.test \
  pyrn run --repo . --tia --base HEAD --cache -w auto
```

To bypass SQLite template cloning while debugging a custom migration hook, pass
`--no-sqlite-template`:

```sh
pyrn run --repo . -w auto --no-sqlite-template tests/integration/test_migrations.py
```

## GitHub Actions CI workflow

Start from one of the complete workflows. Both install the project's test
dependencies with `uv` and pin the Action to a specific commit.

- [Full suite with coverage](https://github.com/dariuszpanas/pyrn/blob/main/examples/ci-pytest-coverage.yml)
  runs on pull requests and pushes to `main`. Adjust the coverage threshold for your project.
- [Preview and run affected tests](https://github.com/dariuszpanas/pyrn/blob/main/examples/tia-shadow.yml)
  fetches the base history, restores the result cache and runs the selected tests
  with the `verify` role.

Once your workflow has checked out the project and installed its test dependencies,
this step runs the full suite using the detected worker budget.

```yaml
- name: Run tests
  uses: dariuszpanas/pyrn@v0.8.0
  with:
    command: run
    tier: full
    receipt-out: artifacts/receipt.json
```

The [0.8.0 Action](changelog.md#080-2026-12-17) installs the matching CLI and
[streams each test result](github-actions.md#following-long-runs) by default.
Set `verbose: "0"` for compact updates or `quiet: "true"` for a summary without
routine progress.

## Qualify parity and quarantine legacy files (`pyrn qualify` + `pytest_files`)

Before enabling PyRN across a repository with custom pytest plugins or legacy session hooks,
verify exact differential parity against native `pytest`:

```sh
# Compare pure pytest vs pure pyrn workers on the same selection
pyrn qualify --repo . -w auto

# Machine-readable parity diff with deduplicated quarantine_candidates
pyrn qualify --repo . -w auto --json
```

If `pyrn qualify` reports diverging files in `quarantine_candidates`, route only those files to
native `pytest` via `.pyrn.toml` while keeping the rest of the suite parallel on PyRN workers:

```toml
[runner]
backend = "auto"
pytest_files = [
  "tests/legacy/test_global_monkeypatch.py",
  "tests/plugins/*",
]
```

You can also test a quarantine pattern from the command line without editing `.pyrn.toml`:

```sh
pyrn run --repo . -w auto --pytest-files "tests/legacy/*"
```

`pyrn qualify` automatically bypasses `[runner].pytest_files` so you can re-check quarantined files
later after upgrading plugins or fixing test isolation.

## Docker and Kubernetes ARC runner pods

Inside container pods with strict cgroup CPU/memory limits, verify the resolved budget with
`pyrn doctor` and configure `PYRN_WORKER_MEM_MB` (or `[runner].worker_mem_mb`) to match your
application's resident worker footprint:

```sh
# Inspect detected cgroup v2/v1 CPU quota, cpuset, and memory OOM cap
pyrn doctor --repo . --json

# Run with memory-aware auto-sizing (e.g. 512 MiB/worker budget) and an explicit cache volume
PYRN_WORKER_MEM_MB=512 \
  pyrn run --repo . \
    -w auto \
    --cache --cache-dir /var/cache/pyrn \
    --role verify \
    --test-timeout 90
```

To enforce a hard upper bound on shared runners regardless of host cores:

```sh
PYRN_MAX_WORKERS=4 pyrn run --repo . -w auto
```

See [Resource budgeting](resource-budgeting.md) for how cgroup limits and overrides interact.

## Fast Python 3.12+ coverage with `--cov-sysmon`

`pyrn` sets `COVERAGE_CORE=sysmon` per worker, writes isolated `.coverage.<worker>` shards into an
ephemeral sandbox, and combines them automatically via `python -m coverage combine` at the end of
the run:

```sh
pyrn run --repo . -w auto --cov-sysmon --cov-out .coverage
python -m coverage report --show-missing
```

Scope measurement to specific modules, glob patterns, or an alternate coverage config per invocation
(including under `--daemon` without restarting the pool):

```sh
# Measure only selected dotted modules/packages (overrides pyproject source/source_pkgs)
pyrn run --repo . -w auto --cov-source mypkg.billing,mypkg.auth --cov-omit "*/migrations/*" --cov-out .coverage

# Or use an explicit rcfile (resolved against --repo and forwarded to `coverage combine --rcfile`)
pyrn run --repo . -w auto --cov-config testproject/.coveragerc --cov-out .coverage
```

When `--cov-out` is omitted, the merged coverage file is written inside `pyrn`'s cache directory
so your working tree stays clean. Confirm `sys.monitoring=true` and `coverage` presence beforehand
with `pyrn doctor --repo .`.

## Custom CI telemetry (`--metrics-kv`, `--metrics-prefix`, `--ndjson`)

By default, `--metrics-kv` prints a single deterministic key-value metrics line prefixed with
`PYRN_METRIC`. Override the prefix via CLI flag or `PYRN_METRICS_PREFIX` to integrate with any
existing CI log parser:

```sh
# Explicit CLI prefix
pyrn run --repo . --tia --base HEAD --role verify --metrics-kv --metrics-prefix CI_METRIC

# Equivalent environment variable
PYRN_METRICS_PREFIX=CI_METRIC pyrn plan --repo . --base HEAD --metrics-kv
```

For real-time progress consumers, stream structured NDJSON events while still writing a bounded
`<= 2,048 B` receipt and full report JSON:

```sh
pyrn run --repo . -w auto \
  --ndjson \
  --receipt-out artifacts/receipt.json \
  --json-out artifacts/report.json
```

See [Receipts and telemetry](receipts-and-telemetry.md) for the exact schemas and key catalog.

## Flake detection and crash/timeout resilience

Guard CI against transient flakes and hung or segfaulting C extensions:

```sh
pyrn run --repo . -w auto --reruns 2 --test-timeout 45 --receipt-out receipt.json
```

- Tests that fail initially and pass on a rerun are reported as `flaky` (`ExecVerdict::Flaky`,
  exit `0` when no deterministic failures remain) and are **never** seeded into the CAS cache.
- Hung tests exceeding `--test-timeout` or hard worker crashes trigger worker termination, respawn,
  and re-queue of all remaining unit items without losing sibling test results.

## Read-only Git commit history TIA replay

Audit TIA precision and speedup across recent Git history without modifying the repository or
executing tests:

```sh
# Replay the last 30 non-merge commits
pyrn replay-git --repo . --limit 30 --tier strict

# Include per-file timing weights and dump JSON summary
pyrn replay-git --repo . --limit 50 --tier strict --durations-csv per_file_timings.csv --json
```
