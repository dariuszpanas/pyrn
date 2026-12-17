# Assess and adopt in CI

Use this guide when evaluating `pyrn` for an existing Python repository and CI pipeline. Measure
your current bottlenecks first, verify TIA accuracy in read-only shadow mode, and roll out
selective execution and caching in stages without weakening merge gates.

## 1. Diagnose current suite bottlenecks

Before changing CI jobs, inspect where your suite currently spends wall time:

1. **Environment and worker budget:** run `pyrn doctor --repo .` locally and inside your CI
   container image to confirm Python version, `sys.monitoring` support, and effective cgroup CPU
   and memory limits.
2. Run `pyrn run --repo . -w auto` once. Check the Diagnostics panel (`Summed test phase time`,
   active-worker `Worker balance`, and **Optimization Hints**). Look for
   - high `collect` time (redundant collection across workers),
   - high `setup` percentage or `db` (repeated Django/SQLite migrations),
   - high `tail_skew` or straggler ratio in `Worker balance` (straggler test files not sharded cleanly),
   - low `efficiency` (SMT or container CPU throttling).
3. **Historical TIA accuracy:** run a read-only Git history replay over your recent commits:

```sh
pyrn replay-git --repo . --limit 30 --tier strict
```

Supply a CSV of per-file durations (`file_path,duration_s` or `file,total_ms`) via
`--durations-csv` to estimate real wall-time savings alongside co-change recall:

```sh
pyrn replay-git --repo . --limit 30 --tier strict --durations-csv per_file_timings.csv --json
```

Review `cochange_recall_pct` and `full_fallback_commits` before enabling selective execution in CI.

## 2. Moving from `pytest-xdist` and C-trace coverage

| Problem area | Typical `pytest-xdist` / C-trace setup | `pyrn` behavior |
| --- | --- | --- |
| Worker sizing (`auto`) | Uses logical SMT threads or host CPUs inside containers; often thrashes or OOMKills (`exit 137`) | Computes `min(physical_cpus, available_parallelism, cgroup v2/v1 CPU quota, cpuset, 75% memory OOM guard)` |
| Test collection | Every worker collects the entire test tree up front | Incremental per-unit collection on persistent `pytest.Session` workers, with LPT + heavy-file sharding |
| Django / SQLite DB setup | Repeats migrations per worker or per fixture | BLAKE3-keyed `:memory:` (`sqlite3.backup()`) and file-backed SQLite migration template cloning |
| Worker crashes & hangs | A single segfault (`os._exit(139)`) or hang can abort sibling tests or stall the job | Per-test watchdogs (`--test-timeout`), instant worker respawn, and automatic re-queue of remaining tests |
| Temp dirs & ports | Shared temp prefixes and colliding server ports; Windows `MAX_PATH` failures | Short RAII per-worker sandboxes (`<TEMP>/pr/w<slot>-<hex>`), stripped ambient pytest/xdist env, disjoint 100-port blocks |
| Coverage | pytest-cov reads coverage options from the project and command line | PyRN merges worker coverage before enforcing the configured threshold. Use `--no-cov` to disable coverage for a run. |
| Incremental runs | Re-runs full suite on small edits | Symbol-level Rust TIA (`--tia`) + role-segregated BLAKE3 SQLite WAL cache (`--cache`) |

### Per-worker resources

Check the names your suite computes **before** connecting to a shared service. By default
PyRN removes inherited xdist variables. An xdist-only lookup such as
`os.getenv("PYTEST_XDIST_WORKER", "master")` can therefore give every worker the same name.

!!! note "New in 0.7.0"
    [PyRN 0.7.0](changelog.md#070-2026-12-14) can supply `gw0`, `gw1` and so on
    before Python starts. Enable this option in `.pyrn.toml` for suites that parse those names.

```toml
[runner]
xdist_worker_id = true
```

With PyRN 0.6.0, or to support both runners in Python, read the PyRN slot first.
The following example computes the name and numeric slot locally.

```python
import os

slot = os.getenv("PYRN_WORKER_ID", "").split("-")[0]
worker = "gw" + slot[1:] if slot else os.getenv("PYTEST_XDIST_WORKER", "master")
database = f"test_app_{worker}"
slot_index = int(worker[2:]) if worker.startswith("gw") else 0
```

Run a small suite with `pyrn run -w 2 --json-out run.json` and check that distinct
`results[].worker_id` values map to distinct resources. Reserve enough resources
for every slot, including a dedicated serial worker if used. Concurrent jobs need separate
namespaces or service instances because slot numbering starts over in each pool. This option
does not load pytest-xdist. When the xdist plugin is installed and enabled,
PyRN provides the `worker_id` and `testrun_uid` fixtures. The option alone
does not install fixtures or set the worker count.

### Why does `-w 8` show `1/1`?

The worker count sets a budget. A cold run starts only as many workers as it
can give independent work. Inspect the schedule without running test bodies
by using the same Python environment, targets and filters as the slow run.

```bash
pyrn run -w 8 --collect-only --json-out schedule.json tests/
```

Read `worker_limit_reason` and `schedule_diagnostics` in the report. Keep the
report local if test names or paths are private.

| What the schedule shows | What to check |
| --- | --- |
| `worker_budget` is 8, `scheduled_units` is 1 and `package_grouped_files` covers the suite | Inspect the listed `package_fixture_roots` and their ancestor conftests. Shared fixtures, package setup hooks and calls that PyRN cannot rule out as fixture registration can all keep files together. |
| `serial_external_files` covers the suite | Review `[runner].serial_markers` and any inherited marks. |
| `files_scheduled` is 1 | Check the selected paths. A single file with a stateful Django `TestCase` stays on one worker. |

Verify database isolation before running in parallel. When using `--daemon`, check
`pyrn daemon status` as well. The daemon's worker count is set at startup.

!!! note "New in 0.8.0"
    The [collection summary](changelog.md#080-2026-12-17) shows the worker
    budget, file count and work units when a larger budget results in one
    worker. It also identifies package grouping and serial markers where applicable.
    When a source location is known, check `schedule_diagnostics.package_grouping_causes`
    for the conftest path, line number and reason. PyRN shows up to three locations.
    Ordinary Django startup calls such as `django.setup()` and
    `User = get_user_model()` can stay at the top of `conftest.py`. See
    [Django startup and package scope](execution-engine.md#django-startup-and-package-scope).

### Checking shared fixtures

A package grouping warning can mean discovery found a possible shared fixture. Inspect
imports, calls and plugin registration in the enclosing `conftest.py`. Ordinary function
and session fixtures can stay in place. For more precise impact selection, move expensive
imports used only by a particular fixture inside it when the application permits deferred
initialization. Keep imports needed by hooks and autouse fixtures available when they run.
PyRN reads pytest's `pythonpath` setting. If you configure PyRN `source_roots` explicitly,
include the directories that your script tests import from.

### Keeping warning counts in CI

Use `pyrn run --disable-warnings --json-out results.json tests` to keep the
warning count in logs and the individual messages in the JSON artifact.
For a project-wide default, append `--disable-warnings` to pytest's `addopts`.
Both options preserve the project's [warning filters](execution-engine.md#pytest-warnings),
including warnings treated as errors.

## 3. Container and Kubernetes / ARC runner pod safety

Hosted Linux containers, Docker builds, and Kubernetes Actions Runner Controller (ARC) pods often
expose the host's full physical/logical core count (e.g., 64 cores) while capping the container to
2–4 CPUs and a few GiB of RAM. Spawning 32–64 Python workers in that environment causes severe CPU
throttling and kernel OOMKills (`exit 137`).

With `-w auto`, `pyrn` walks the process's Linux cgroup v2 hierarchy (via `/proc/self/cgroup` and
`/sys/fs/cgroup/.../cpu.max`, `cpuset.cpus.effective`, `memory.max`) with cgroup v1 fallback, and
enforces a memory headroom cap of `floor(cgroup_mem_mb * 0.75 / worker_mem_mb)`.

Before enabling CI jobs on a new runner pool:

- Run `pyrn doctor --repo . --json` inside the exact container image and pod spec.
- If your suite loads heavy ML/data libraries (such as Ray, PyTorch, or large fixtures), increase
  `worker_mem_mb` in `.pyrn.toml` (`[runner].worker_mem_mb`, default `300`) or set
  `PYRN_WORKER_MEM_MB`.
- Use `PYRN_MAX_WORKERS` or `[runner].max_workers` if a shared runner reserves capacity for
  sidecar services.

See [Resource budgeting](resource-budgeting.md) for exact formulas and override precedence.

## 4. Three-stage CI rollout

Adopt `pyrn` incrementally so every step is observable and reversible.

### Stage 1: Shadow TIA and baseline full execution

Keep your existing CI gate intact while running `pyrn` in shadow mode to measure plan precision and
execution parity:

1. Check out PR branches with full history (`fetch-depth: 0`) so `git diff` against the base
   branch succeeds locally without fetching.
2. Run read-only planning alongside CI and archive bounded receipts:

```sh
pyrn plan --repo . --base origin/main --tier strict --metrics-kv --receipt-out plan-receipt.json
```

3. Run `pyrn qualify --repo . -w auto` to verify exact differential parity (node IDs, outcomes,
   collection errors, and exit codes) against native `pytest`. If any outlier files diverge,
   quarantine them in `.pyrn.toml` under `[runner].pytest_files` (see
   [Hybrid pytest quarantine lane](execution-engine.md#hybrid-pytest-quarantine-lane)) and verify
   `pyrn run --repo . -w auto --role verify --metrics-kv --receipt-out run-receipt.json` matches
   your baseline `pytest` run.

### Stage 2: Fast PR feedback with TIA and experimental role-segregated CAS cache

Once shadow plans show high recall and full-run parity is verified, switch pull-request feedback
jobs to unified TIA and (optionally) experimental, best-effort CAS caching (`--cache` favors
soundness over hit rate and automatically declines reuse when suites mutate plugins dynamically,
read `os.getcwd()`/`os.environ` at startup, or require session finalization):

```sh
pyrn run --repo . \
  --tia --base origin/main \
  --cache --cache-dir .pyrn-cache \
  --role agent \
  --tier strict \
  -w auto \
  --metrics-kv \
  --receipt-out pr-receipt.json
```

- Persist `.pyrn-cache` between workflow runs with your CI cache action (keyed by OS, Python
  version, and lockfile hash), and prune aged entries periodically with
  `pyrn cache prune --repo . --cache-dir .pyrn-cache --max-age-days 30`.
- Keep fail-closed `unknown_path_policy = "full"` (the default) so edits to dependency manifests,
  Dockerfiles, settings, or unmapped assets automatically upgrade the run to `full_verified`.
- Add repository-specific global triggers to `[tia].extra_full_triggers` and custom runtime
  environment prefixes to `[tia].env_allowlist_prefixes` in `.pyrn.toml`.
- Pass `--trace-in` and `--trace-out` (or the `trace-in` / `trace-out` inputs in the GitHub Action)
  if tests load repo data files or modules dynamically at runtime so those edges persist across CI
  runs without triggering unnecessary `full_verified` fallbacks.

!!! note "Interpreting cache hit rates under `--tia --cache`"
    On the **first** PR run after editing code, low or `0` cache hits are expected: `--tia` selects
    only the tests impacted by your diff, whose closure hashes changed. If an entire suite runs
    with `0` cached tests unexpectedly, check whether TIA escalated to `full_verified` (which sets
    `bypass_cas_reads = true` to stay fail-closed) by running `pyrn plan --repo . --base
    origin/main` and reading the **`Fallback`** row, or inspecting `impact.full_fallback_reasons`
    in `--json` output. See [When cache reads are skipped](caching.md#when-cache-reads-are-skipped)
    for details.

### Stage 3: Authoritative merge gate with `--role verify`

Reserve `--role verify` for clean merge-queue, `main`, or release-gate workflows. Because `agent`
and `verify` roles maintain completely separate on-disk directories and SQLite primary-key
partitions, interactive developer or PR-agent caches can never satisfy a `verify` run:

```sh
pyrn run --repo . \
  --role verify \
  --tier full \
  -w auto \
  --reruns 1 \
  --test-timeout 60 \
  --metrics-kv \
  --receipt-out verify-receipt.json
```

If you want faster pre-merge verification on large monorepos while keeping conservative file-level
closure, use `--tia --base origin/main --tier transitive --role verify` on PRs and `--tier full
--role verify` on the merge queue or `main`.

Preserve the deterministic exit-code contract in every CI script: `0` passes (`pass` or `flaky`), `1`
blocks on test failures, timeouts, crashes, or `--cov-fail-under` threshold failures, `2` alerts on
collection, configuration, or operational errors, `4` flags pytest filter/target usage errors, and
`5` flags an unexpected empty collection by default. Set `--allow-empty` only for jobs that may select no tests.

## Related references

- Copy-paste CI and container configs: [Recipes](recipes.md)
- TIA rules and fallback triggers: [Test Impact Analysis](tia.md)
- Cache keys and role isolation: [Content-addressed cache](caching.md)
- Machine-readable CI outputs: [Receipts and telemetry](receipts-and-telemetry.md)
