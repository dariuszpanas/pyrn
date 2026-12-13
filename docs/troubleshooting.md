# Troubleshooting

Start with the exit code and `pyrn doctor` output. Most unexpected results come from environment
resolution, cache/daemon scoping, or fail-closed TIA fallbacks.

## Read the exit code first

| Exit code | Meaning | Typical response |
| --- | --- | --- |
| `0` | All selected tests passed (or passed on rerun as `flaky`), or informational command succeeded | Continue the workflow; inspect `tests_flaky` if reruns are enabled |
| `1` | Deterministic test failure, timeout, crash (`failed` / `timed_out`), stopped daemon status, or unhealthy `pyrn doctor` (missing Python/`pytest`) | Inspect failure summaries, `CrashCapsule`, `pyrn doctor`, or start the daemon |
| `2` | Collection error, invalid CLI usage, configuration/coverage config error, or operational/runtime error | Fix collection/syntax errors, flags, `--cov-config`, Python path, Git ref, or cache permissions |
| `4` | Pytest usage error (invalid `-m` / `-k` filter expression or missing explicit `file::nodeid` target) | Fix the marker/keyword expression or verify the nodeid path |
| `5` | Non-TIA `pyrn run` collected 0 tests and served 0 cache hits with `--fail-on-empty` (or `--no-tests-exit-code 5`) | Check `testpaths`, `-m`/`-k` selectors, or target paths |

When using `--json`, inspect stderr separately on exit `2`—CLI argument errors and operational
errors write diagnostics to stderr.

## Run `pyrn doctor` first

`pyrn doctor` verifies the interpreter, `pytest`/`coverage` availability, `sys.monitoring`
support, container/host worker budget, discovered `testpaths`, cache paths, and warm daemon state
in one call:

```sh
pyrn doctor --repo .
pyrn doctor --repo . --json
```

If `pyrn` picked the wrong Python interpreter, pass `--python /path/to/python` or set
`PYRN_PYTHON`. By default, `pyrn` checks `.venv`, `venv`, and `VIRTUAL_ENV` inside `--repo` before
falling back to `python` (Windows) or `python3` (POSIX).

## Pytest plugin compatibility

Start in the project's activated virtual environment. Keep the same target paths, markers, and
keyword filters in all comparisons. Begin with a plain run before adding TIA, caching, or daemon reuse.

1. **Confirm the interpreter and list plugins.** The pytest command shows active plugins,
   including those loaded from `conftest.py`. Use the name by which pytest registered the plugin
   when testing `-p no:NAME`. [Pytest plugin loading](https://docs.pytest.org/en/stable/how-to/plugins.html)

   ```sh
   pyrn doctor --repo . --python python
   python -m pytest --trace-config --collect-only tests/
   ```

2. **Record a baseline and isolate one optional plugin.** For example, compare these runs if
   your environment loads `devtools`. Keep the tests that depend on plugin fixtures, selection,
   or assertions in your normal verification run. The example saves the reports outside the checkout.

   ```sh
   pyrn run --repo . --python python -w 4 --metrics-kv --json-out ../pyrn-baseline.json tests/
   pyrn run --repo . --python python -w 4 --metrics-kv --json-out ../pyrn-no-devtools.json tests/ -- -p no:devtools
   ```

3. **Read the comparison.** Compare case IDs and outcomes before comparing elapsed times.
   `workers_selected` in the metrics line reports the selected worker count, and
   `results[].worker_id` in the JSON shows which workers executed tests. Check
   `schedule_diagnostics.package_grouped_files` if the run used fewer workers than requested.
   Package-scoped fixtures and plugins that may introduce them can keep files in a single work unit.

If a repeat with `--cache` still runs every case, check `tests_cached`, `dynamic_plugin_registered`,
and `session_finalization_required` in the report. Late plugin registration or required session
finalization can prevent reuse. [Cache eligibility rules](caching.md#what-a-cache-hit-verifies)

In inline-snapshot 0.37.0, `--inline-snapshot=disable` leaves the plugin's session hook registered.
For a run that can omit snapshot reporting, compare with `-p no:inline_snapshot` in the pytest
arguments after `--`. Check case outcomes and elapsed time before keeping that profile.
Excluding a plugin can also change fixture availability or test behavior.

!!! note "Disabling inline-snapshot in 0.6.0"
    Verify can reuse results with the verified inline-snapshot 0.37.0 implementation on CPython
    3.12 when you explicitly pass `--inline-snapshot=disable`. CI's implicit disable mode
    can still print a diagnostic at session finish and keeps the full-execution requirement.
    Check `session_finalization_required` on the **cold** run. A value of `true` can prevent
    seeding even if the next run reports `false`. A live AnyIO worker can cause this.
    [Cache eligibility rules](caching.md#what-a-cache-hit-verifies)
    · [Native Windows comparison](https://github.com/dariuszpanas/pyrn/pull/296)

On Windows, pytest-timeout's background timer can contribute to `dynamic:reflect_line`
taints on calls to `inspect.signature`. PyRN 0.6.0 verifies stock timers
that stay parked during a resolved signature read.
[FastAPI timer comparison](https://github.com/dariuszpanas/pyrn/pull/298)

### Investigating Windows worker exits

If the supervisor reports EOF or a connection reset, check the crashed case's
`longrepr` in the detailed report. On Windows, PyRN 0.6.0 records the worker
PID and waits up to 250 ms for its exit status before cleanup. A reported exit code
belongs to the worker. If the process is still running, the diagnostic says that no
exit was observed. A reset alone cannot identify a timeout.

On a Windows host running the FastAPI suite repeatedly, both pyrn and pytest-xdist
lost workers while Python was creating loopback socket pairs. In one instrumented
pyrn run, the affected workers and a telemetry subprocess were all waiting in
`socket._fallback_socketpair` at `accept()`. The subprocess hit its 15-second
deadline. The workers hit pytest-timeout's separate 20-second deadline and exited
before supervisor cleanup.

If the first run succeeds and later runs fail, check the number of loopback
connections in `TIME_WAIT` before each run. In PowerShell, use

```powershell
@(Get-NetTCPConnection | Where-Object {
    $_.State -eq 'TimeWait' -and $_.LocalAddress -in '127.0.0.1', '::1'
}).Count
```

Run each command separately and let the count return near its starting level
between runs. Keep the wait outside the measured time. For an xdist comparison,
use the same worker count and plugin options with `--dist loadgroup` and
`--max-worker-restart=0`. Compare test IDs, outcomes and worker restarts before
comparing times. A high connection count alone cannot diagnose another failure.
[Windows FastAPI investigation](https://github.com/dariuszpanas/pyrn/issues/259)

In the Pydantic benchmarks, the standard plugin set used one worker. The Windows diagnostic
restored parallelism with `-p no:devtools`. The WSL 2 diagnostic also passed `-p no:memray`.
Both diagnostics checked test outcomes before comparing times. [Pydantic plugin investigation](https://github.com/dariuszpanas/pyrn/pull/249)

For a bug report, include the exact commands, pyrn and Python versions, pytest and plugin versions,
and the worker count or collection difference you observed.

## Windows `MAX_PATH` (260-character) errors

Tests that create deeply nested `tmp_path` directories or SHA-256 filenames can hit Windows'
260-character path limit under `pytest-xdist`.

`pyrn` mitigates this automatically in two ways:

1. Ephemeral worker sandboxes are created under a compact short root
   (`<TEMP>/pr/w<slot>-<hex>`, typically under 48 characters) rather than long nested project
   directories.
2. Canonicalized repository and cache paths strip Windows verbatim `\\?\` prefixes
   (`clean_canonical_path`) so Python, Git, and child processes receive standard native paths.

For failures inside paths produced by `tmp_path`, set `TMPDIR`, `TEMP`, and `TMP` to the same
short, writable directory in the PowerShell session that launches pytest or pyrn. Use the same
temporary root for both runners when comparing performance. An xdist temporary directory adds
worker and session names, which can make its paths longer than pyrn's for the same test.

The repository checkout and cache path can also contribute.

- Check whether `--cache-dir` or `PYRN_CACHE_DIR` points to a deeply nested path; move it to a
  short directory such as `C:\pyrn-cache`.
- Enable Windows Long Paths (`LongPathsEnabled=1`) if the repository checkout itself sits deep in
  the directory tree.

## Windows Store Python (`WindowsApps`), `uv venv`, and `--cache` warnings

`pyrn --cache` fingerprints the resolved Python interpreter, stdlib, and `site-packages` via a
zero-subprocess filesystem walk for standard interpreters. On Windows Store `WindowsApps`
`AppExecAlias` stubs or `uv venv` environments whose `pyvenv.cfg` `home` directory lacks a static
stdlib tree, `pyrn` automatically falls back to a cached isolated UTF-8 interpreter probe
(`-I -S -X utf8`, stored under `PYRN_ENV_FP_CACHE_DIR`) to resolve the real `base_prefix` and
stdlib.

If `pyrn run --cache` prints a `stderr` warning that `--cache` was disabled (fail-closed) because
the runtime environment could not be fingerprinted:

1. Check whether `PYTHONHOME` is set in your shell (unset it unless strictly required).
2. Check for unallowlisted executable `.pth` files in `site-packages` (lines starting with
   `import ...` outside standard editable-install hooks).
3. Run `pyrn doctor --repo .` to inspect the resolved interpreter path and environment probe, or
   point `--python` / `PYRN_PYTHON` at a standard `.venv` interpreter.

If a worker fails during startup (for example, a syntax error in `conftest.py` or a missing
`pytest` plugin), `pyrn` polls child process exit status during the handshake and fails fast with
the captured Python `stderr` instead of waiting for the 60-second startup timeout.

!!! note "Worker script checks on Windows in 0.6.0"
    On Windows, worker script verification retries briefly if another process holds the file
    with a sharing mode that blocks reads. A persistent sharing failure identifies the failing
    operation and includes the Windows error.
    [0.6.0 release notes](changelog.md#060-2026-12-12)

## Warm daemon invalidation and stale state

The warm daemon (`pyrn daemon start`) tracks repository state automatically:

- **Source, `conftest.py`, repo asset, config, or migration edits:** `pyrn` computes a BLAKE3
  `core_epoch` (walking unlimited directory depth, including non-Python repo data assets and
  cycle-safe symlinks while excluding configured in-repo report, log, coverage, cache, and runtime
  state outputs so warm pools stay reusable) and `migrations_hash` before every warm run and
  transparently recycles the entire worker pool whenever either changes.
- **Test-only edits or deletions:** including same-second, same-size edits, `pyrn` broadcasts
  `Invalidate` to every worker (busy or idle) before dispatch, evicting modified modules,
  transitive repository importers, and parent package attributes while invalidating import caches;
  any worker that fails to acknowledge is killed and respawned automatically.
- **Daemon stability and diagnostics:** `pyrn daemon start` refuses duplicate starts for the same
  `(role, repo, python)`, automatically cleans stale `daemon.json` files, keeps `pyrn daemon
  status` non-blocking during active runs, and isolates transient `conftest.py` or RPC errors via
  `DaemonResponse::Error` without terminating the daemon.

If `pyrn run --daemon` reports `no active warm daemon found` or connection refused:

1. Check `--role`, `--python`, and `--cache-dir`: daemons are isolated per
   `(role, project_fp, runtime_fp)`. A daemon started with `--role agent` will not serve a
   `--role verify` run.
2. Check status and restart cleanly:

```sh
pyrn daemon status --repo . --role agent
pyrn daemon stop --repo . --role agent
pyrn daemon start --repo . -w auto --role agent
```

## `DJANGO_SETTINGS_MODULE` cache misses or wrong settings

By default, `pyrn` includes `DJANGO_*` environment variables (via
`env_allowlist_prefixes`) and `DJANGO_SETTINGS_MODULE` in `env_fingerprint` and CAS cache keys,
and preserves `DJANGO_SETTINGS_MODULE` across dynamic trace re-keying.

- Ensure `DJANGO_SETTINGS_MODULE` is set consistently between `pyrn daemon start` and
  `pyrn run --daemon`.
- If a test reads custom environment variables outside `DJANGO_*`, either enable `--trace`
  (automatic `os.environ` read proxy) or add their prefixes to `[tia].env_allowlist_prefixes` in
  `.pyrn.toml`.
- To inspect, prune, or completely reset the cache for one role (for example, after manual edits
  or filesystem issues—note `pyrn` also auto-quarantines and recreates corrupt SQLite cache DBs
  with a `stderr` warning):

```sh
pyrn cache status --repo . --role agent   # or `pyrn cache stats`
pyrn cache prune --repo . --role agent --only-role --max-age-days 0
pyrn cache clear --repo . --role agent
```

## Python 3.12+ `sys.monitoring` and `--cov-sysmon`

- `--cov-sysmon` uses `COVERAGE_CORE=sysmon`, which requires **Python 3.12+** and the `coverage`
  package installed in the target environment.
- Run `pyrn doctor --repo .` and confirm `sys.monitoring=true` and a valid `coverage=` version.
- On Python 3.11, `sys.monitoring` is unavailable (`sys.monitoring=false`): `pyrn` omits
  default `COVERAGE_CORE=sysmon` injection so `--cov` runs cleanly via `coverage.py`'s default
  `ctrace`/`pytrace` core, and `--cache` fails closed with a clear `stderr` warning (`dynamic:sys_monitoring_unavailable`)
  rather than seeding unverified cache entries. Upgrade the test interpreter to Python 3.12+ to
  enable `COVERAGE_CORE=sysmon` and PEP 669 dynamic-traced CAS caching.
- When `--cov-out` is omitted, `pyrn` writes the merged `.coverage` file inside its cache directory
  so your repository stays clean. Pass `--cov-out .coverage` to write to the repository root.

## Inherited `unittest.TestCase` and dynamically generated tests

Static AST parsers cannot always enumerate test methods inherited from base classes or generated
at collection time via `pytest_generate_tests`.

`pyrn` protects against silent test drops with two mechanisms:

1. **Zero-static file safety net:** test files discovered on disk with zero static `def test_*`
   functions are included whenever `FullVerified` triggers or whenever they are reverse-reachable
   in the dependency graph from a changed file.
2. **Strict negative CAS skip-list:** when `--cache` is active, `pyrn` passes only proven cached
   nodeids as an exclusion list (`exclude_nodeids`) and refuses to skip an entire file if its
   source may contain subclassed `Test*` classes or dynamic generators, or if prior dynamic traces
   observed uncached base nodeids.

If a dynamically generated test file still misses TIA selection, verify it matches `testpaths` and
`python_files` in `pyrn doctor --repo .`. For a standalone plan, save a trace before editing
and pass it back with `--trace-in`. [Baseline and plan commands](tia.md#when-a-shared-import-selects-most-of-the-suite)

## Debugging with `--no-fast-path`, `--no-sqlite-template`, and `--no-shard-heavy`

`pyrn` enables three performance optimizations by default that can each be disabled independently
for bisecting an issue:

```sh
# Route every test through full pytest protocol (disables direct pure-function fast-path)
pyrn run --repo . --no-fast-path path/to/test_file.py

# Disable :memory: and file-backed SQLite migration template cloning
pyrn run --repo . --no-sqlite-template path/to/test_file.py

# Disable heavy-file sharding in the LPT scheduler
pyrn run --repo . --no-shard-heavy path/to/test_file.py
```

The hybrid direct fast-path only accelerates provably pure zero-fixture functions (plus opt-in
`pure_autouse_guards` listed in `.pyrn.toml`), and on standard pytest 8+ environments its built-in
`threadexception` and `unraisableexception` plugins already route tests through the full pytest
protocol (`fast_path_tests = 0`) unless explicitly disabled via
`-- -p no:threadexception -p no:unraisableexception`. If a custom pytest plugin hook or autouse
fixture behaves unexpectedly when fast-path is opted into, re-run with `--no-fast-path` and remove
any non-pure fixture from `pure_autouse_guards`.

## One worker finishes much later than the others

In a `--json-out` report, check `worker_stats` for the longest worker and
`schedule_diagnostics.slowest_file_unsharded_reason` for the scheduler's reason.
A value of `module_fixture` can come from a declared fixture or from conservative
discovery of an async test or plugin. Keeping the file together preserves its
fixture lifecycle on one worker.

The module fixture sharding opt-in applies to the suite. Review the affected
fixtures and compare case IDs and outcomes before using it.
[Scheduler environment variables](configuration.md#runtime-cli-and-scheduler-variables) ·
[FastAPI telemetry comparison](https://github.com/dariuszpanas/pyrn/issues/322)

## Unexpected full-suite TIA fallbacks

When `pyrn plan` or `pyrn run --tia` selects the entire suite unexpectedly, inspect the fallback
reasons directly:

```sh
pyrn plan --repo . --base HEAD --json
```

Look at `impact.full_fallback_reasons`. Common fail-closed triggers include:

- Changes to global configuration (`pyproject.toml`, `.pyrn.toml`, lockfiles, or root
  `conftest.py`).
- Changes to non-Python files without a mapped static/dynamic asset edge under the default
  `unknown_path_policy = "full"`.
- Passing neither `--base` nor `--changed` to `pyrn plan`.

See [Test Impact Analysis](tia.md) for the complete list of fail-closed triggers and tier rules.

## Container CPU throttling or OOMKill (`exit 137`)

If workers are killed by the kernel OOM killer inside Docker or Kubernetes pods:

1. Run `pyrn doctor --repo . --json` inside the pod to verify detected `cgroup_cpu_limit`,
   `cpuset_limit`, and `cgroup_mem_limit_mb`.
2. Increase `[runner].worker_mem_mb` in `.pyrn.toml` (default `300` MiB) or export
   `PYRN_WORKER_MEM_MB=600` to match your actual per-worker RSS footprint.
3. Alternatively set a hard ceiling via `PYRN_MAX_WORKERS` or `[runner].max_workers`.

See [Resource budgeting](resource-budgeting.md) for the full budgeting algorithm.
