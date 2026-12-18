# Execution engine

`pyrn-runner` (`crates/pyrn-runner`) is an async Tokio supervisor controlling a pool of isolated, persistent Python workers (`crates/pyrn-runner/python/pyrn_worker.py`) over authenticated loopback TCP NDJSON, alongside a native `pytest` backend (`crates/pyrn-runner/src/pytest_backend.rs`) and per-file hybrid quarantine orchestrator (`crates/pyrn-runner/src/hybrid.rs`). The worker pool powers both one-shot cold runs (`pyrn run`) and persistent warm daemon runs (`pyrn daemon start` + `pyrn run --daemon`).

## Native `pytest` backend

`pyrn run --backend <auto|pyrn|pytest>` (defaulting to `[runner].backend = "auto"`) integrates native `python -m pytest` execution directly into `pyrn-runner` without starting PyRN worker pools:

- **Two execution paths (`pytest_backend.rs`)**:
  - **Interactive / inspection TTY passthrough** (`--pdb`, bare `--markers`, `--fixtures`, `--fixtures-per-test`, `-- --trace`): spawns `python -m pytest` directly with inherited TTY stdio, caller CWD, resolved Python interpreter, and process-tree cleanup (`pyrn-win32` Job Objects on Windows, Unix process groups on POSIX). Rejected with exit `2` when combined with `--backend=pyrn`, structured output flags (`--json`, `--ndjson`, `--receipt-out`, `--json-out`, `--metrics-kv`), explicit CLI `--cov*`, `--daemon`, `--cache`, `--tia`/`--base`/`--changed`, `--trace`/`--trace-out`, or `--reruns` (and explicit `--junitxml` for `--markers`/`--fixtures`/`--fixtures-per-test`).
  - **Structured native `pytest` runner (`NATIVE_PYTEST_RUNNER_PY`)**: used for explicit `--backend=pytest`, 100%-matched hybrid runs, and `Auto` tiny cold runs. Drives `pytest.main(...)` in-process through a minimal self-contained plugin to emit normalized `RunReport` outcomes, timings, warnings, subtest diagnostics, collection skips/errors, live NDJSON/progress streaming, optional `coverage.py` (`COVERAGE_CORE=sysmon`) data, JUnit XML, and shared `LastFailedStore` updates. Under explicit `--backend=pytest`, `pytest-xdist` flags (`-n`, `-p xdist`, configured xdist `addopts`) are preserved with deselection/module-skip forwarding, worker coverage started before conftest imports, `no_cache`/`--lf`/`--ff` propagation, and pre-setup crash isolation.
- **`Auto` tiny cold threshold (`AUTO_TINY_MAX_TEST_FILES = 2`)**: Under `--backend=auto`, cold runs discovering `<= 2` test files route to `AutoTinyCold` native `pytest` to eliminate worker-pool startup overhead on single-file and two-file TDD loops. On `AutoTinyCold`, runtime-floor validation (Python `>= 3.12`, pytest `>= 8.4`) runs in-process inside the runner subprocess—avoiding a redundant upfront Python probe—and coverage output cleanup is deferred until runtime-floor validation passes.
- **PyRN-runtime features that stay on PyRN in `Auto`**: `Auto` always keeps runs on PyRN's isolated worker pool whenever any PyRN-specific feature is active: explicit `-w > 1`, `--daemon`, `--cache`, `--tia`, `--trace`, `--reruns`, `--lf`, `--ff`, `[runner].xdist_worker_id = true`, `[runner].follow_python_children = true`, configured `django_settings_module`, or caller-supplied `explicit_nodeids_by_file`.
- **Parity, isolation, and recovery**: Pins authoritative pytest configuration (`--rootdir`, `-c`, `--confcutdir` with symlink canonicalization), forwards `.pyrn.toml` discovery overrides via `-o`, sanitizes managed flags in explicit `addopts` overrides, enforces the per-test watchdog (`--test-timeout`) with Windows Job Object / Unix process-group termination, aggregates subtest diagnostics, and recovers streamed results plus `LastFailedStore` state if the native `pytest` process crashes mid-run.

## Hybrid `pytest` quarantine lane

When `[runner].pytest_files` or CLI `--pytest-files <PATTERN>` is configured, `crates/pyrn-runner/src/hybrid.rs` partitions discovered repo-relative POSIX test files into a PyRN parallel worker lane and a native `pytest` quarantine lane:

- **Pattern matching**: Supports exact repo-relative paths (`tests/test_legacy.py`), directory prefixes (`tests/legacy`), and segment-aware glob patterns (`tests/legacy/*.py`, `tests/**/test_old_*.py`). CLI `--pytest-files` values passed from a subdirectory are rebased relative to `--repo`.
- **Fast paths**: If `0` discovered files match, execution continues unchanged on the normal path with zero overhead. If `100%` of discovered files match, the run delegates directly to the native `pytest` backend.
- **Fail-closed guards (`HybridLaneSummary.skipped_reason`)**: Hybrid splitting is skipped fail-closed with a warning and diagnostic reason whenever splitting would break whole-suite semantics or conflict with active execution modes: `CollectionScope::PerWorker` or `CollectionScope::Serial` (whole-suite collection hooks), `--backend=pytest` (already pure native pytest), `--daemon`, `--cache`, `--tia`, `--trace`, `--reruns`, `--stepwise`, interactive/inspection flags, configured `addopts` positional targets, cross-lane explicit `file::nodeid` selectors, or caller-supplied `explicit_nodeids_by_file`.
- **Unified merging and reporting**: Executes the PyRN lane and native `pytest` lane, merges normalized `RunReport` counts, failures, warnings, timings, and exit codes, updates `LastFailedStore` atomically across both lanes, emits a single JUnit XML / JSON / NDJSON stream, combines all coverage shards once before enforcing `--cov-fail-under`, and prints a 1-line `Hybrid` lane summary in human output.
- **Bypass in `pyrn qualify`**: `pyrn qualify` sets `disable_hybrid_lane = true` so differential parity always tests pure native `pytest` against pure PyRN workers.

## Architecture and control plane

- **Self-contained worker materialization**: `pyrn_worker.py` is embedded into the Rust binary via `include_str!` and materialized outside the target repository at `<cache_dir>/<role>/<project_fp>/<runtime_fp[:16]>/pyrn_worker_<16hex>.py` using an atomic write-and-rename.
- **Dedicated loopback TCP NDJSON channel & streaming cold dispatch**: The Rust supervisor binds `127.0.0.1:0` (`TCP_NODELAY`) and generates a random 128-bit hex `auth_token`. Workers connect back and authenticate with a `WorkerEvent::Hello` handshake; cold runs dispatch units as soon as each worker sends `Hello` (`spawn_and_execute_cold_streaming`) and clean up ephemeral sandboxes asynchronously after deterministic child exit waits and teardown error collection. Startup handshakes poll child exit status so worker boot errors fail fast with captured Python `stderr` instead of waiting for the startup timeout. Test `stdout` and `stderr` are drained independently on pipes with UTF-8 char-boundary-safe tail slicing, and lone UTF-16 surrogates are sanitized before TCP JSON serialization so test output can never corrupt the control protocol.
- **Supervisor commands (`WorkerCommand`)**: `run_unit`, `invalidate`, `ping`, `shutdown`.
- **Worker events (`WorkerEvent`)**: `hello`, `pong`, `invalidated`, `unit_collected`, `unit_collect_error`, `test_start`, `test_result`, `unit_done`, `session_finalization_required`, `worker_error`.

## Persistent live `pytest.Session` and pytest 9.2 `FixtureManager` rebinding

Each worker boots a single persistent `pytest.Config` and `pytest.Session` once at process startup (deferring heavy stdlib imports and skipping redundant `determine_setup()` calls for faster boot):

- Each worker passes a project root, a configuration boundary and its own temporary directory to pytest. PyRN applies project `addopts`, `PYTEST_ADDOPTS` and explicit options in that order. It handles shared outputs such as coverage and JUnit XML centrally. It disables xdist scheduling inside workers.
- Workers expose pytest's `cache` fixture and `pytestconfig.cache` using the configured cache directory. Mutable pytest cache reads prevent result reuse. PyRN manages last-failed state and avoids rewriting pytest's shared node ID list from a partial collection.
- For `--stepwise`, use pytest's `addopts` or `pyrn run -- --stepwise`. PyRN runs one ordered pytest collection and bypasses impact selection and result caching so pytest can resume at the first failure.
- Explicit `PYTHONUTF8` settings are preserved. With pytest's `--import-mode=importlib`, install the project or configure its Python path as you would for pytest.
- Pre-loads a canonicalized concrete file anchor from `find_conftest_seed_dir` (`<lca_conftest_dir>/conftest.py`, a root config file, or an ephemeral `_seed` anchor when no shared ancestor `conftest.py` applies—never falling back to an unrelated sibling test leaf) scoped to the targeted files' LCA directory once during `pytest_sessionstart`, amortizing interpreter startup, `django.setup()`, and session-scoped fixtures without preloading unrelated broken sibling or child `test*/conftest.py` directories (and avoiding duplicate loads on symlinked roots or Windows 8.3 short paths).
- **`O(N)` incremental collection filtering (`_WorkerPlugin.pytest_ignore_collect`)**: restricts each incremental `session.perform_collect(args=paths, genitems=True)` to the requested target files (including built-in `doctest_glob` `test*.txt` / `--doctest-glob` files, fail-closed custom `pytest_collect_file` non-`.py` targets, cycle-safe symlinked test files and directories preserving lexical repository-relative nodeids, and explicitly targeted gitignored CLI directories) and their ancestor packages/directories, eliminating `O(N^2)` sibling directory re-scans while preserving `conftest.py`, package, nested directory, and nodeid parity. `_has_unverified_collection_hooks()` is cached per worker keyed by the active plugin set, and worker working directory (`os.chdir(project_root)`) is reset before each unit.
- **Session keep-alive and teardown error propagation**: A synthetic `_KeepAliveItem` (`__pyrn_session_keepalive__`) attached to `session` is passed to `session._setupstate.teardown_exact(keepalive_sentinel)` after every work unit. Function, class, and module fixtures tear down cleanly between units while session-scoped fixtures stay alive; on graceful shutdown, `pyrn` passes the real `exitstatus` to `pytest_sessionfinish` (never passing `ExitCode.INTERRUPTED` on collection errors or when `TerminalReporter._keyboardinterrupt_memo is None`) and surfaces any session-fixture teardown failure in `RunReport` and the CLI exit code.
- **Pytest 9.2+ `FixtureManager` node-identity rebinding (`_prepare_fixturemanager_for_unit`)**: Before each incremental collection, the worker prunes non-session node keys from `session._fixturemanager._node_autousenames` and `_arg2node2fixturedefs`, saves and rebinds session-lifetime `FixtureDef` instances—both `scope="session"` fixtures and `scope="package"` fixtures defined on non-`Package` directories without `__init__.py` (which pytest's `get_scope_package` scopes to `Session`)—preserving their `cached_result` and finalizers across `WorkUnit`s while letting pytest finalize the previous parameter instance before setting up a new parameter, and repopulates `_pending_conftests` for both resolved and un-resolved/junctioned subdirectory `conftest.py` paths. Fresh `Directory` collector nodes therefore receive exact directory-scoped fixtures without losing session-lifetime fixtures or weakening sibling `conftest.py` isolation.
- **Lifecycle-aware package-fixture grouping (`discovery.rs` + `scheduler.rs`)**: Discovery tracks enclosing pytest `Package` directories with `__init__.py`, including the checkout root, whose `conftest.py` defines `scope="package"` (or transitive/autouse/fail-closed dynamic) fixtures in `DiscoveredFile.package_fixture_roots`. `AffinityWorkQueue` groups connected components of selected files sharing any active `Package` fixture scope into a single unsharded, tree-preorder-sorted `WorkUnit` (combining any file/nodeid subsets and using the strictest member lane). Every package fixture—including nested packages and parametrized package fixtures—therefore initializes once, runs all selected tests contiguously without LPT interleaving, and executes its finalizer once immediately after the last selected test in that package. Independent packages remain separate `WorkUnit`s that execute in parallel across workers (`-w N`) without requiring global cross-worker fixture sharing, while non-`Package` `scope="package"` fixtures follow per-worker `Session` lifetime semantics just like `scope="session"` fixtures.

Pytest 9.1 attaches fixtures from the root `conftest.py` to its directory collector.
Pyrn refreshes that binding for each work unit and carries over any active fixture instance
whose lifetime reaches the worker session. Pytest 9.2 binds the root conftest to Session.

!!! note "Package setup and teardown in 0.6.0"
    Pytest also runs `setup_module` and `teardown_module` hooks from a package's
    `__init__.py`. When discovery finds those hooks or their unittest-style names,
    Pyrn keeps the package's selected files on one worker, including nested tests.
    Packages with independent lifecycles can run in parallel.
    [Issue #334](https://github.com/dariuszpanas/pyrn/issues/334)

### Application imports in package conftests

`pyrn plan` reports dependency impact. During `pyrn run`, discovery can bring in
additional tests that share a package fixture's setup and teardown. This also applies
when a package's `conftest.py` imports code that might register fixtures dynamically.

!!! note "New in 0.7.0"
    [Worker grouping](changelog.md#070-2026-12-14) recognizes a class-only module that
    imports a single ordinary base from another local module. It also recognizes a
    SQLAlchemy module that declares a `DeclarativeBase` and models using
    `Mapped[int]` or other basic scalar types with `mapped_column()` and literal
    boolean options. Independent files can run on separate workers in these cases.
    A package fixture, an ambiguous import, a custom metaclass or an
    `__init_subclass__` hook can still keep the package together. The import
    remains a collection dependency when planning changes to the model.

!!! note "Grouping files by shared imports in 0.6.0"
    The simple application patterns below and the [external import setting](configuration.md#external-imports-in-package-conftests)
    apply to worker grouping. For a broad `pyrn plan` selection, investigate
    [shared imports and runtime reads](tia.md#when-a-shared-import-selects-most-of-the-suite).

For example, a package conftest may import `app` from a module like this one.

```python
from fastapi import FastAPI

app = FastAPI()

@app.get("/health")
async def health():
    return "ready"
```

Pyrn recognizes a single `FastAPI()` or `Typer()` instance constructed without
arguments, followed by handlers registered with `@app.get("/literal")` or
`@app.command()`. Handler signatures may use built-in scalar types and literal defaults.
These registrations alone do not require a shared pytest package lifetime.
The check assumes the standard framework implementations and a small set of
ordinary imports. Project-local replacements, executable package initializers,
unknown decorators and additional import-time behavior can still require grouping.

If importing a more complex application at collection time is unnecessary, a fixture
can import it when the fixture first runs. Check that delaying startup preserves the
application's behavior. This keeps tests that never request the fixture independent
of its import-time setup.

## Completion hooks and warm runs

Project and third-party `pytest_sessionfinish` and `pytest_terminal_summary` hooks must complete
before `pyrn` accepts a run. Pytest's built-in terminal reporter dispatches summary hooks during
session completion, so custom summary validation requires the same finalization boundary.
On shutdown, a new nonzero `session.exitstatus` set by a hook becomes a session teardown error
in the run report and receipt, with CLI exit code `1`. Hook exceptions remain errors; an
existing test failure is not counted again simply because its exit status remains nonzero.
The diagnostic includes the status chosen by the hook. A shutdown that cannot complete
within 15 seconds also fails the run.

When these hooks are present, warm daemon runs finalize their worker sessions before returning
the response, and the next request starts fresh workers. Each hook runs once per worker
session, as in cold execution. Sessions using only pytest's built-in completion hooks retain
the normal warm lifecycle. Restart older daemons after upgrading; clients reject responses
that lack the session completion contract.

Runs that require session finalization skip test and empty-collection CAS seeding. If a partial
cache hit encounters a worker that requires finalization, `pyrn` reruns the selection without
the cache exclusions. `RunReport.session_finalization_required` records this condition. The cache
identity excludes entries produced before the session completion contract.

Options such as `--no-logfire` can leave the plugin's `pytest_sessionfinish`
hook installed. PyRN still finalizes those sessions and skips result reuse.

The `cache_session_blocked` diagnostic explains when a session needs executed
results or the plugin set changes during a run. Restoring the plugin set
does not make earlier results safe to reuse. On a cold `--cache` run without
hits, PyRN can stop tracing later units once it knows the session cannot
save results. Tests and completion hooks still run. Pass `--trace` or
`--trace-out` for a complete trace even in a blocked session. Impact
analysis also keeps tracing.

Between daemon requests PyRN checks for imports under temporary environment
changes and mutations of retained conftest objects. A worker with a detected
change is replaced before the next request. Checks include private conftest
variables, mutable buffers, ordinary local instances, and the defaults and
closure variables of local functions.

Compiled regular expressions, fixed time zones, `Decimal`, `UUID` and enum
constants can stay warm. PyRN checks imported enum class attributes and
the logger registry, including child loggers and standard `NullHandler`
instances, while ignoring routine log-level cache updates.

A Starlette or FastAPI test client already initialized in `conftest.py` can
stay warm after a stateless request. If the only changes are the standard
cookie jar and policy's integer timestamps, PyRN restores their original
values. Changed cookies, headers or lazily initialized middleware cause a
restart. An idle SQLAlchemy engine or a previously initialized `NullPool`
can stay warm when its state matches. A pool holding live SQLite connections
or a pool replaced by `engine.dispose()` requires a fresh worker.

If every worker retires after a plain run, the daemon gives a queued request
50 ms to claim the empty pool before it starts an idle refill. A repeat of
the same targets can start fresh workers without recording imports for
future reuse. Those workers finish session teardown before returning the
result, including teardown errors and warnings. No test or HTTP call is
replayed to prepare a replacement. A later idle run can use the refilled pool.
Trace, result cache and coverage runs retain their usual startup checks.

The run report's `wall_ms` includes the time the client spends preparing the
daemon request and waiting for the response. The `daemon_queue_ms` field
shows how much of that time the request spent waiting for exclusive access
to the pool. This can include a previous run's worker reset or refill. A
request that needs to start workers after it acquires the pool reports that
time in `pool_ready_ms`. Runs that never request a daemon pool omit
`daemon_queue_ms`.

Inspection stops at an unsupported object or when a conftest exceeds its
budget of 4,096 visits, 16 levels or 64 KiB of mutable buffers. In those cases
PyRN starts a fresh worker for the next request. These checks do not inspect
arbitrary state inside imported modules or external services. Run without
`--daemon` when a fresh process is required.

## Affinity lanes and worker pool sizing

`discovery.rs` classifies every discovered test file statically into one of three `ResourceLane` values:

| Lane | Static classification rules | Worker behavior |
| --- | --- | --- |
| `hermetic` | Default when neither Django/DB nor external markers are present (including plain `unittest.TestCase` suites without Django imports/markers). | Runs pure Python, `unittest.TestCase`, and mocked unit tests. Steals from `sqlite_django` only after the `hermetic` queue drains. |
| `sqlite_django` | File uses a Django-specific marker, fixture or class such as `django_db`, `transactional_db`, `admin_client`, `MigrationExecutor` or Django `TestCase`. The names `db`, `live_server` and `admin_user` count only when the file or project also shows Django usage, such as a Django import or a configured settings module. | Keeps warm Django/SQLite session state together. Steals from `hermetic` only after the `sqlite_django` queue drains. |
| `serial_external` | File uses a pytest marker configured in `serial_markers` in `.pyrn.toml` / `[tool.pyrn]` (detected via `@pytest.mark.<m>`, aliased `from pytest import mark` / `import pytest as pt`, or ancestor `conftest.py` `pytestmark`, unless `-m <expr>` is provably boolean-unsatisfiable when `<marker>` is true). | Runs sequentially on a single dedicated worker (never sharded, never steals across lanes). |

Worker allocation differs by mode:

- **Cold runs (`plan_worker_split`)**: splits `effective_workers` proportionally to total estimated CPU time across `hermetic` vs `sqlite_django`, clamping both lanes to `[1, total - 1]` when both have work (and adds 1 dedicated `serial_external` worker if `serial_external` units exist).
- **Warm daemon (`serve_daemon`)**: pre-allocates `sqlite_w = max(1, (w * 2) / 5)` (or `1` when `w == 1`) `sqlite_django` workers and `w - sqlite_w` `hermetic` workers, and lazily spawns a dedicated `serial_external` worker whenever a warm run schedules `serial_external` units.

Discovery checks package `conftest.py` assignments for possible fixture factories.
When [`xdist_worker_id`](configuration.md#worker-identity) is enabled and the file uses
`PYTEST_XDIST_WORKER`, PyRN checks simple calculations at the beginning of the module.
A local helper that returns a formatted string or converts a worker suffix to an integer
can leave independent files eligible for parallel execution. Rebinding a name, using an
unknown factory or calling a helper after unverified startup code can still cause grouping.

Reading a worker ID never overrides a package fixture, setup hook or unresolved plugin
registration. An imported base class can run `__init_subclass__` at import time and
install a fixture, so unknown bases can also cause grouping.

### Django startup and package scope

When a package's fixture lifetime is uncertain, PyRN starts one real worker
first. Its loaded conftests determine whether the remaining files can run in
parallel. Peers using the same bytecode directory reuse that pool's initial
checkout scan. Each new run rechecks the checkout. While inspecting installed
plugins, PyRN can reuse syntax and file lookups across cyclic imports within
one plugin. Each plugin keeps its own record of sources and missing files so
that changing a shared helper invalidates every affected plugin.

PyRN can schedule independent test files on separate workers with this
`conftest.py` in the project root or in a Python package. No PyRN setting is needed.

```python
import django
from django.contrib.auth import get_user_model

django.setup()
User = get_user_model()
```

When static discovery cannot tell whether an import, class or helper creates
a package fixture, PyRN checks the fixtures and conftests loaded by the first
worker. That worker also runs tests. PyRN does not import the application in a
separate probe. A warm daemon checks the evidence from its existing workers.
The check also covers local models, classes with third-party bases and helpers
that parse worker IDs. No list of their names is required.

PyRN can split a tentative group when the relevant conftests loaded, no fixture
belongs to a shared package and no additional application plugin registered
during startup. A plugin can declare package scope while pytest attaches its
fixture to the session. That fixture can run independently in each worker.
It keeps groups when evidence is missing, including for conftests outside the
worker's startup path. Explicit worker groups, package setup hooks and
parametrization that can promote a fixture to package scope still take priority.
Static impact and cache checks keep their conservative dependencies.

An empty `tests/__init__.py` makes `tests` a possible fixture owner. Tests
can still run and cache independently with an ordinary function-scoped
fixture. If a conftest import can register a package fixture and discovery
cannot verify its behavior, a cold run waits for the first worker's startup
check before starting additional workers. The cache decides which tests to
run earlier. It can reuse a complete package when all selected members have
matching passes. One uncacheable member makes the whole uncertain group
run, even if the worker later finds that the files can run in parallel.

A literal `pytest_plugins` entry for the installed `pytest_django.plugin` uses the
same fixture dependencies as the plugin loaded with `-p`.

PyRN keeps package owners together when `pytest_generate_tests` delegates
parametrization or a fixture registration can request package scope. If an
opaque plugin adds a package fixture after scheduling, pytest still runs its
setup and teardown. PyRN warns that setup may repeat across units and stops
caching results in that unit from the first affected test onward. It never
replays completed tests to regroup them.

!!! note "Worker groups in 0.6.0"
    Pyrn keeps files that declare the same `xdist_group("name")` on one worker. Static discovery
    recognizes literal markers in decorators, `pytestmark`, and literal parameter lists. It also
    follows a `from … import …` alias to a direct marker assignment in the repository.
    The bare marker and an empty call use pytest-xdist's `default` group. A named marker alias
    keeps its name when called without arguments. If collection crashes before reporting any
    tests, Pyrn retries a multi-file worker group together once.
    A group covers the whole file, so files with multiple group names connect those groups.
    The resulting work unit stays unsharded and uses the strongest resource lane required by its
    files. Computed markers and marks added by collection hooks are outside static discovery's
    coverage. [Issue #257](https://github.com/dariuszpanas/pyrn/issues/257)

## Collection hooks and worker groups

PyRN checks what a `pytest_collection_finish` hook does. For example,
printing each collected ID allows independent batches. Asserting that
the session contains a specific number of items requires the full selection.
When PyRN cannot establish that a hook works independently, it keeps
the complete inventory.

Check `schedule_diagnostics.collection_hook_scope` in the JSON report.
The values `independent`, `per_worker` and `serial` distinguish incremental
collection from a full selection on each worker or a single shared session.
Fixture ownership and the worker budget can further limit parallelism.

For a parallel run that needs this inventory, each worker collects once.
PyRN passes pytest directory roots when they cover the selected files
and preserve ignore rules. Explicit file selections and ambiguous directory
patterns keep their file arguments. Workers index the final items by file,
connect files that share package fixtures or `xdist_group` marks, and
split eligible heavy files. Two files linked by a new mark stay on one
worker. Other files remain available to any free worker.

The coordinator compares each worker’s inventory with the first one
before assigning it work. A mismatch fails the run. Workers draw batches
from a shared queue, starting with expensive groups. They keep the same
pytest session when they request more work, so finish hooks see the
complete selection only once per worker. Retries collect the original
selection and execute just the requested items.

## LPT scheduling, heavy-file sharding, adaptive batching, and sticky work-stealing

For a cold run with up to two short, similarly sized files per worker, one
worker can finish several files before the others finish starting. After
its second file, PyRN may briefly let a peer claim its next file. A worker
can still take queued work when a peer is slow or fails. This preference
only applies to independent whole files in one lane with compatible
conftests. Package groups, partial files and priority work bypass it.

When a test module registers a fixture during collection, discovery follows imports
such as `from pytest import register_fixture as attach` and simple assignments such
as `attach = pytest.register_fixture`. A module scope, a computed scope, or unpacked
keyword arguments keep the file together by default. A literal `scope="function"`
allows sharding if the other checks pass. These checks apply to imperative calls
and leave the rules for plugin hooks and fixture decorators unchanged.

When pytest collects a batch, it imports every file before running the first test.
If importing a schema evaluates a forward reference, every test in the batch can
inherit the resulting reflection warning. The same worker can also carry the
import into later batches.

One-shot strict Verify runs with symbol tracing use the parsed project to identify
likely sources of reflection before batching small files. In projects with
reflection sites, the scheduler looks for the following patterns in files without
timing history.

- A test file or a module it imports directly calls its own reflective helper
  in a top-level expression or assignment. Storing that helper in a list
  does not count as a call.
- A decorated function passes a name to a call in a parameter default or annotation,
  as in `def endpoint(user=Depends(current_user))`. The decorator may inspect the
  signature of `current_user`.

!!! note "Type annotations during collection in 0.6.0"
    [Strict Verify](changelog.md#060-2026-12-12) also looks for a top-level class
    that inherits from a base imported from a module in the project. Constructing
    the class can resolve annotations such as `items: list["Item"]` or
    `label: str | None`. The scheduler checks for a subscript or union on a
    field declared directly in the class. A scalar field, a class inside a test
    or an external base alone leaves placement unchanged.

    This check also applies when a test imports a different name from the module
    that defines the class. Python still constructs the class when it loads that
    module. The scheduler follows one direct import for this purpose.

These hints let pytest collect a test that imports a schema with a module-level
type lookup separately from a small test of a color formatter. Small untimed
units with these hints run later. Long, sharded and grouped units keep their
usual priority. A base class alone does not trigger this preference.

Pyrn saves collection observations alongside local timings. In 0.6.0,
the worker counts new reflection events while pytest collects each test module.
When all events fall within known, nonoverlapping pytest module collections,
the scheduler can separate the files that triggered reflection from their
batch neighbors on the next run. If a hook triggers reflection outside those
collections, the scheduler keeps the preference for the whole batch.

Workers prefer different groups based on their share of the estimated
duration. A single worker prefers other files first. This preference applies to
the hermetic queue without SQLite work.
Failed-first scheduling, worker compatibility and warm module affinity still take
priority. Workers can take other compatible work as the queues empty.

Suppose a worker handling reflection has finished its preferred work. It
can help with either a partially cached file or one with no cached cases.
Within the first 32 queued units, the worker can take an unfiltered
unit that needs no additional subdirectory hooks.
This gives another worker a chance to run the remaining cases in the
partially cached file. After one such choice, the scheduler limits further
delays to a worker's share of the visible jobs. For example, with four
workers and 32 jobs in view, at most eight jobs can go ahead of the same
file for this reason. The limit drops as the queue shrinks. If the file
alone exceeds a worker's share of the estimated time, it goes next.

This matters because all the tests in a file share part of their cache
key. A directory listing inherited from an earlier import can change that
key on the next run even for a test that was cached this time. All
dependencies observed during execution still apply.

An independent test that inherited a reflection warning still has to run again and
produce a clean trace before it can be reused. The scheduling history provides no
evidence for cache eligibility.
[Pydantic collection and reuse](https://github.com/dariuszpanas/pyrn/issues/312)

!!! note "Scheduling subprocess tests in 0.6.0"
    Starting a child process for each test can make a small file finish last.
    On a fresh cache, parallel strict Verify with symbol tracing can start that
    file earlier. The scheduler looks for two or more top-level tests that
    reference the same directly imported project function containing a
    `subprocess.run` call. For example, both tests might use the function
    as a decorator.

    Before other files load shared imports, the scheduler can start one
    independent file first. It looks for a file that imports names from just one
    project module. That module must have no project dependencies and no
    other importer. Failed-first work disables the independent start.
    Files using a repeated subprocess helper keep their separate preference.

    With room before the last worker slot, Verify can start one existing
    batch early too. More than half of its files must each import names
    directly from a single project module whose only project dependencies,
    if any, are empty package initializers. A reference from a documentation
    script does not disqualify that module. The batch keeps its membership,
    collection order and fixture scopes.

    The scheduler then considers the file with the longest estimate among
    those using a repeated subprocess helper. If it would start later, it
    gets the last place in the initial group of workers.
    Failed-first priority and worker affinity still apply.

    Only whole, unsharded files in the hermetic queue qualify. The scheduler
    skips package fixture groups, declared worker groups and files deferred
    for reflection. SQLite work or existing timings disable these preferences.
    A start preference never authorizes reuse. For example, changing a helper
    still invalidates a test that imports it.

1. **Historical EWMA timing (`timings.json`)**:
   - Stored outside the repository at `<cache_dir>/<role>/<project_fp>/timings.json` (updated atomically after every run with `0.6 * old + 0.4 * new`). Per-nodeid durations (`test_ms[nodeid]`) update on every executed test, while whole-file EWMA durations (`file_ms[file]`) update **only** on unfiltered whole-file executions (excluding single-nodeid selectors, `-k`, `-m`, `--deselect`, `--lf`, partial CAS skip-lists, collection errors, and `--maxfail` early aborts) so targeted smoke runs never collapse subsequent `-w auto` pool sizing or heavy-file sharding.
   - When no historical timing exists for a file, `estimate_file_ms` uses static `@pytest.mark.parametrize` cardinality and class-method estimation honoring configured `python_functions` and `python_classes` (`estimated_tests * per_test_ms + line_count * 0.08`, floor `15.0 ms`), with `per_test_ms = 1.5` (`hermetic`), `22.0` (`sqlite_django`), or `500.0` (`serial_external`).
2. **Safe deterministic heavy-file sharding** (disable with `--no-shard-heavy`):
   - Active when `workers >= 2` and lane is not `serial_external`. Discovery inspects inline fixtures, ancestor `conftest.py` files (recursively across imported helper modules, module-attribute rebindings, module-level control flow, and non-stdlib factories/dynamic hooks while skipping `if TYPE_CHECKING:`, resuming bracket/comment scanning after closing multiline triple-quoted strings, and parsing Python 3.12+ PEP 695 `[...]` generic class and function headers), `pytest_plugins`, `-p <plugin>`, `PYTEST_PLUGINS`, auto-loaded `[pytest11]` entry points (with verified summaries for `pytest-django`, `hypothesis`, `faker`, `pytest-asyncio`, `pytest-mock`, `anyio`, and startup-hook plugins so `pytest_configure` setup in `site-packages` plugins does not disable sharding unless it registers dynamic plugins or `usefixtures`), and config `usefixtures`. Files with `scope="module"` or `scope="package"` fixtures (including transitive, autouse, and fail-closed dynamic fixture patterns), module lifecycle hooks (`def setup_module`, `def teardown_module`, `def setUpModule`, `def tearDownModule`), or stateful classes (`setup_class`/`setUpClass`/`teardown_class`/`tearDownClass`, `django.test.*TestCase` / `TransactionTestCase` / `LiveServerTestCase` subclasses, or `scope="class"` fixtures) stay **unsharded (`1` shard)** by default so stateful fixtures never re-run across workers, while stateless `@pytest.mark.django_db` function and plain-class suites shard across workers. Setting `PYRN_SHARD_MODULE_FIXTURES=1` opts into sharding known-stateless `scope="module"` fixtures while still keeping stateful classes, imperative module hooks, and `scope="package"` fixtures pinned to `1` shard. `scope="session"` fixtures do not block sharding.
   - Parametrization can override a fixture's declared scope. Files with a package scope override
     or a computed override that could select package scope stay together under their package
     ancestors.
   - `max_shards = clamp(workers, 2, 32)`.
   - For eligible whole files of plain functions, the 0.6.0 scheduler estimates the cost of
     each position from source order, historical parameter counts and mean durations. It sends
     the same assignment to every worker if the predicted longest shard improves by more than
     5%. The assignment preserves collection order inside each shard. If the collected count
     changes, workers use the ordinary split. A plugin that reorders collection can affect the
     estimate. Fixture and lifecycle checks still decide whether the file can split.
     [FastAPI telemetry scheduling](https://github.com/dariuszpanas/pyrn/issues/322)
   - **Warm runs (measured history)**: shard any stateless tail straggler exceeding `max(worker_share_ms * 1.15, 450 ms)` into target shards around `max(worker_share_ms * 0.6, 180 ms)` (bounded by `item_count / 2` and `max_shards`), removing the old `3,000 ms` floor.
   - **Cold runs (no history yet)**: proactively shard stateless heavy parametrized or class-method files even in small `< 6`-file suites (no `file_count >= 6` cliff), avoid over-sharding balanced suites (`file_count >= workers * 4`), and fall back to lane-specific duration/line-count thresholds (`sqlite_django`: `>= 1,500 ms` / `1,200` lines -> `2`, `>= 3,000 ms` / `2,500` lines -> `4`, `>= 12,000 ms` -> `max_shards`; `hermetic`: `>= 1,800 ms` / `1,800` lines -> `2`, `>= 4,000 ms` / `3,500` lines -> `4`, `>= 12,000 ms` -> `max_shards`).
   - Inside workers, `_select_shard` groups contiguous `(module, cls)` items and greedily balances group sizes across shard buckets while splitting oversized stateless classes evenly across shards (keeping classes with `scope="class"` fixtures intact), preserving 100% disjoint coverage.
3. **Smooth wave-aligned adaptive batching (`batch_small_units`)**:
   - Packs small unsharded single-file units (`<= 400 ms`) deterministically by directory order up to `1,200 ms` per batch—up to `6` (cold) / `8` (warm) files per batch normally, scaling up to `16` (cold) / `24` (warm) files per unit on large fast suites (`avg_ms <= 60 ms`)—targeting a smooth monotonic wave count so large worker pools avoid batching cliffs.
   - Keeps tiny suites (`<= 8` files) unbatched to preserve single-file `-x`/`--maxfail` and crash granularity, and isolates heavier cold static outlier files (`> max(median * 1.75, 30 ms)`) from being glued into multi-file batches.
4. **LPT ordering, 3-tier Django transactional isolation, and sticky work-stealing**:
   - Each lane queue is sorted priority-first (`--ff` and empty-collection candidates) then longest-processing-time-first so stragglers launch at `t = 0`.
   - For Django projects (skipped with zero overhead on non-Django repos), `AffinityWorkQueue` orders `sqlite_django` units in three tiers—`0` ordinary DB -> `1` mixed ordinary+transactional -> `2` pure-transactional—and dispatches flushed workers onto pure-transactional units when clean workers can absorb remaining mixed units (proactively recycling excess mixed units ahead of time). Exact runtime inspection in `pyrn_worker.py` tracks table flushes (transactional markers/fixtures, `TransactionTestCase` excluding `TestCase`, dynamic `getfixturevalue`, and `call_command("flush")`) and enforces clean-worker isolation before item 0 whenever a collected item needs an unflushed DB.
   - `AffinityWorkQueue::pop_for_sticky` scans the top 16 units in the worker's preferred lane for a unit whose files are already imported in `worker.warm_files`, avoiding re-imports on warm workers before falling back to queue head and cross-lane stealing.

## SQLite migration template cloning

Enabled by default (disable with `--no-sqlite-template`), `pyrn_worker.py` accelerates eligible Django SQLite schema creation through two hooks. Both require exactly one `default` alias using Django's standard SQLite backend, no configured or active database routers, and settings composed of deterministic immutable representations (`None`, scalars, `bytes`, `PathLike`, `datetime.timedelta`, `Decimal`, `re.Pattern`, `list`, `tuple`, `set`, `frozenset`, `str`/`int`/`bool`-keyed `dict`, and `pytest-django`'s `--nomigrations` `DisableMigrations` sentinel, with Django deprecation warnings suppressed during internal settings inspection so `-W error` runs remain eligible). Multiple aliases, routers, custom backends, arbitrary custom setting objects, and `create_test_db(keepdb=True)` fall back cleanly to Django's normal creation or migration path.

Templates combine two layers of schema invalidation:

- **Repository BLAKE3 `migrations_hash` (`pyrn.sqlite-template.v3`)**: covers root and nested `migrations/` files (`.py`, `.sql`, and migration data assets), `models.py` and `models/*.py` packages, `apps.py`, `fixtures/` data files, `settings.py` and split `settings/` packages, `conftest.py`, `pyproject.toml`, `pytest.toml`/`.pytest.toml`, `pytest.ini`/`.pytest.ini`, `tox.ini`, `setup.cfg`, and `pyrn.toml`/`.pyrn.toml`.
- **Runtime BLAKE2b qualification digest**: hashes installed Django app schema inputs (`models.py`, `models/*.py`, `apps.py`, `migrations/*`, `fixtures/*`, custom `MIGRATION_MODULES`, and active `DJANGO_SETTINGS_MODULE`), normalized `DATABASES["default"]` settings, uppercase Django settings, Python/Django versions, non-volatile environment variables, and migration options. Settings and environment values are hashed in memory and never persisted to metadata files.

`WorkerSandbox`-managed volatile environment variables (`PYRN_WORKER_ID`, `TMPDIR`/`TEMP`/`TMP`, `PYRN_PORT_START`/`PYRN_PORT_END`, `DJANGO_LIVE_TEST_SERVER_ADDRESS`, `PYTHONPYCACHEPREFIX`, `COVERAGE_*`) and `PYTEST_CURRENT_TEST` are excluded from the runtime environment digest. Per-worker sandbox/worker-ID database paths are normalized while keeping distinct non-worker database paths separate, and verified-empty file-backed `migrate` target filenames are normalized so sibling workers, repeat cold runs, `--nomigrations` syncdb suites, and per-test `call_command("migrate", verbosity=0)` fixtures reuse templates across workers. Parallel workers coordinate cold template creation through an atomic `<template>.lock` single-flight guard so one worker migrates and waiting sibling workers clone the published snapshot, while `_cleanup_stale_sqlite_templates` bounds retained `_v3_create_*` and `_v3_migrate_*` snapshots independently (`8` newest per kind per cache directory, protecting any active in-process snapshot) and sweeps evicted or orphaned `.meta.json`, `.lock`, and SQLite journal/WAL sidecars. Unrelated volatile user environment variables still participate in the runtime digest and can reduce reuse if varied across runs.

`pyrn doctor` reports the template namespace path and whether a nonempty qualified snapshot exists under it. Presence alone does not establish eligibility for every runtime settings or environment override.

1. **`BaseDatabaseCreation.create_test_db` hook** (qualified `_v3_create_<digest>.sqlite3` filename):
   - **`:memory:` SQLite**: opens the read-only template via SQLite URI, clones into the live in-memory connection using `sqlite3.Connection.backup()`, and retains an independent in-memory reset image on the connection so cross-worker template eviction on disk can never disrupt between-unit resets. Between units, `_reset_sqlite_from_template_if_active` restores only the same connection with the same eligible settings/schema/environment identity that created or loaded the snapshot (refreshing the disk snapshot `mtime` when present). It skips reset when aliases, routers, settings, or environment change.
   - **File-backed SQLite**: removes `-wal`, `-shm`, and `-journal` sidecars and copies the template via `shutil.copyfile`.
   - **Cache miss**: acquires the single-flight template `.lock`, re-checks for a snapshot published by a sibling worker, otherwise runs Django's original `create_test_db` and atomically snapshots the freshly migrated SQLite connection (`src_conn.backup(dst_conn)` -> `os.replace`) for sibling workers and future runs.
2. **`django.core.management.commands.migrate.Command.handle` hook** (qualified `_v3_migrate_<digest>.sqlite3` filename):
   - Accelerates repeated fresh empty file-backed `call_command("migrate", verbosity=0)` calls (such as per-test owned SQLite fixtures).
   - Strictly gated: runs only when `app_label`, `migration_name`, `fake`, `fake_initial`, `plan`, `check_unapplied`, `prune` are unset/false, `verbosity == 0`, the target connection is a plain non-`:memory:` non-URI SQLite file with `0` rows in `sqlite_master`, and not already inside a template build.
   - Uses the same eligibility checks, single-flight `.lock` coordination, and runtime identity as test database creation (normalizing the verified-empty target filename and hashing migration options such as `run_syncdb`).

Both hooks clear `django.contrib.contenttypes.models.ContentType.objects` cache after cloning and fall back cleanly to original Django execution on any exception.

## Per-worker sandboxing and environment sanitization

Each worker owns a `WorkerSandbox` with RAII cleanup on worker drop:

- **Compact sandbox directory**: `<OS temp>/pr-<uid>/w<slot>-<12hex>` on POSIX (`0700`, UID-verified) or `<OS temp>/pr/w<slot>-<12hex>` on Windows (intentionally `< 48` characters with 48-bit CSPRNG exclusive creation to prevent collisions and Windows 260-character `MAX_PATH` failures under pytest's `tmp_path`), passed as `TMPDIR`, `TEMP`, `TMP`, and pytest `--basetemp <tmp>/t`.
- **Disjoint port range**. Each worker uses a process-seeded atomic cursor
  and a loopback bind probe to select a 100-port block in `[20000..49000)`.
  PyRN exports the range through
  `PYRN_PORT_START` and `PYRN_PORT_END`. It sets
  `DJANGO_LIVE_TEST_SERVER_ADDRESS=127.0.0.1:<start>-<end>` only when the
  address is unset. An explicit value or removal takes precedence.
- **Sanitized / stripped ambient environment variables** (cleaned before spawn to eliminate bleed):
  With [`xdist_worker_id`](configuration.md#worker-identity) enabled, PyRN assigns
  `PYTEST_XDIST_WORKER=gw<slot>` after removing the inherited xdist environment.
  The sandbox strips `PYTEST_CURRENT_TEST`, `PYTEST_XDIST_WORKER`, `PYTEST_XDIST_WORKER_COUNT`, `PYTEST_XDIST_TESTRUNUID`, `PYTHONDONTWRITEBYTECODE`, `COVERAGE_FILE`, `COVERAGE_CORE`, `COV_CORE_SOURCE`, `COV_CORE_CONFIG`, `COV_CORE_DATAFILE`, `FORCE_COLOR`, `CLICOLOR_FORCE`. `PYTEST_ADDOPTS` is sanitized via `sanitize_pytest_addopts` (preserving `-c`, `-o`, `-m`, `-k`, `-W`, `--doctest-modules`, quoted empty arguments, and Windows backslashes while stripping conflicting `xdist` 2.x/3.x, `pytest-cov`, worker-owned `--basetemp`, and disabled-plugin `-p` flags) and applied once during pytest config boot before restoring `os.environ["PYTEST_ADDOPTS"]` for tests.
- **Python startup settings**. Workers inherit `PYTHONUTF8` from the caller.
  When it is unset, the interpreter chooses its default UTF-8 mode.
  PyRN sets `PYTHONFAULTHANDLER=1`, `PYTHONUNBUFFERED=1` and
  `PYRN_WORKER_ID=w<slot>-<lane>`.
- **Bytecode cache**. PyRN sets `PYTHONPYCACHEPREFIX` to
  `<OS temp>/pc-<uid>/<12hex>` on POSIX and `<OS temp>/pc/<12hex>` on Windows.
  This persistent external cache (`pyrn.pycache.v2`) is keyed by OS,
  architecture, canonical interpreter and canonical repository root. It
  keeps `__pycache__` outside the repository, including during startup hooks
  such as `sitecustomize.py` and `.pth` files. After startup a selective
  `sys.meta_path` hook uses prebuilt `.pyc` files for standard library and
  `site-packages` imports. PyRN checks file contents and modification times
  with a BLAKE3 manifest covering symlinked Python files and retargeted
  directory symlinks. It also checks 16-byte PEP 552 headers with a two-second
  window for external packages and the standard library, and a 30-second
  window for virtual environments in the repository and local `PYTHONPATH` trees.

## Warm daemon lifecycle and invalidation

With automatic sizing, PyRN caps the initial pool at the number of Python
test files in its checkout inventory when that count is available. An
explicit worker count keeps its normal resource limits. A request for one
file keeps the pool's size and can reuse the same package conftest as a
full run. A target outside the package still gets its own startup context.

`pyrn daemon start` writes its RPC endpoint and 128-bit `auth_token` atomically (mode `0600` on POSIX) to `<cache_dir>/<role>/<project_fp>/<runtime_fp[:16]>/daemon.json` (refusing duplicate starts on the same `(role, repo, python)`, auto-cleaning stale `daemon.json` files, rejecting symlinked or non-loopback `daemon.json` files on client connect, serving non-blocking `pyrn daemon status` via a snapshot lock, and isolating malformed TCP frames and per-request errors via `DaemonResponse::Error` so transient errors never crash the daemon):

- **Stable `runtime_fp`, root-scoped seeding, and multi-`conftest` warm pool preservation**: `pyrn.runtime.v1` hashes `(OS, ARCH, canonical python_exe)` only—so code, config, and migration edits do not break daemon discovery for `pyrn run --daemon` or `pyrn daemon stop`. Workers boot anchored at the repository root (`find_daemon_root_seed_anchor`) rather than unconditionally preloading `tests/conftest.py` or latching the first run's target directory. On pytest 9.2+, pure-fixture subdirectory `conftest.py` files (without `pytest_*` hooks, `pytest_plugins`, or module-level imperative side effects) coexist across sibling directory trees on warm workers with zero pool recycling; hook-bearing or top-level-stateful subdirectory `conftest.py` directories are tracked per worker rather than globally, keeping compatible workers warm across runs and recycling only incompatible workers when needed.
- **Per-request override & env parity**: `pyrn run --daemon` forwards client environment diffs, `-c`, `-W`, `-o`, `--` extra pytest args (appending client `--` arguments after daemon startup `--` arguments so startup flags like `--strict-markers -W error` stay active unless overridden, while stripping duplicate daemon `-c` flags when the client specifies `-c`), `-s`/`--capture=no` live stdout passthrough, `--cov-report`, and `--cov-fail-under` per request, advertises startup `config_file`, `extra_pytest_args`, and `daemon_runtime_env_fp` via `DaemonResponse::Status`, recycles the warm pool before `--cov` for import-time accuracy, stops coverage cleanly on `UnitCollectError` or non-cov runs, and lazily spawns a `serial_external` worker when serial units exist.
- **Unlimited-depth `core_epoch` and runtime-environment auto-recycle**: Before every run, the daemon runs `scan_repo_fingerprint_excluding` (unlimited directory depth, cycle-safe symlinks, covering both Python files and non-Python repository data assets via Unix `ctime_ns` stat caching / Windows 8-thread parallel BLAKE3 while excluding configured in-repo report, log, coverage, cache, and runtime state output paths—such as pytest `log_file`, `--junit-xml`, `--json-out`, `--trace-out`, `--cov-out`, `--cov-report` paths, `COVERAGE_FILE`, `cache_dir` / `PYRN_CACHE_DIR`, `PYTHONPYCACHEPREFIX`, and sandbox directories—so warm workers stay reusable across runs) and checks `compute_runtime_env_fingerprint`. `core_epoch` (`pyrn.core-epoch.v3`) covers non-test `.py` files (including gitignored runtime modules imported by tracked tests), `conftest.py`, repo data assets, `pyproject.toml`, `.pyrn.toml`, `pyrn.toml`, `pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `tox.ini`, `setup.cfg`, and `uv.lock`. If `core_epoch` changed, the runtime interpreter/`site-packages`/config fingerprint changed (`runtime_env_changed`), or the pool has shrunk, the daemon shuts down all workers in parallel, clears mirrored `site-packages` `.pyc` subtrees on runtime changes, refreshes `migrations_hash` and `PyrnConfig` settings, and spawns a fresh pool transparently.

    !!! note "Daemon file checks in 0.6.0"
        The daemon includes observed file versions in its repository fingerprints. An updated
        version invalidates resident imports and mirrored Python bytecode even when the file has
        returned to its earlier contents. Test-only edits still invalidate affected modules,
        and source or configuration edits recycle the pool.
        [0.6.0 release notes](changelog.md#060-2026-12-12)
        · [Concurrent dependency edit](https://github.com/dariuszpanas/pyrn/issues/315)

- **Broadcast `Invalidate` for test-only edits and per-run abort-state reset**: If `core_epoch` is unchanged, `diff_changed_test_files` compares BLAKE3 content hashes across all test files (including explicitly targeted gitignored test files)—catching additions, deletions, and same-second, same-size edits. When any test file changed, the daemon unlinks persistent `.pyc` / pytest-rewritten `.pyc` files (and symlink aliases) and broadcasts `WorkerCommand::Invalidate { changed_paths }` to **every** worker in parallel (10-second timeout per worker; unresponsive workers are hard-killed and respawned). Workers evict matching modules and transitive repository importers from `sys.modules`, clear parent package attributes, call `importlib.invalidate_caches()`, prune stale tracer captures, and clear pytest's `session._collection_cache`. After each warm run, surviving workers also receive a non-destructive empty-path `Invalidate` reset so per-run pytest abort state (`session_exited`, `session.testsfailed`, `_shouldstop`, `_shouldfail`) never leaks into subsequent unchanged invocations.

## Pytest execution and optional worker features

Every executed item goes through pytest's runtest protocol, including its
setup, call, teardown and reporting hooks. Existing scripts can still pass
`--no-fast-path`. The corresponding receipt count is always zero.

Cold workers load the observer when tracing or result caching is requested.
A daemon captures startup observations for future requests. Django template
support loads separately. A plain cold run can use one worker for a small
selection. An explicit `-w N` keeps the requested parallelism subject to
available work units and fixture grouping.

## Pytest warnings

During collection and execution, pytest decides which warnings to ignore, report
or promote to errors. PyRN shows recorded warnings after the run. It groups
identical messages by category and source location and shows repeat counts.
Use `-v` to show more than ten groups. The report retains up to 256 distinct
records, bounds individual fields and counts additional occurrences it drops.

Use `pyrn run --disable-warnings tests` to show only the count in the terminal.
For a lasting project preference, add `--disable-warnings` to pytest's `addopts`.
The `warnings` array in `--json` and `--json-out` still includes the phase, node ID
when available, location, category, message and count. A warning promoted by
`filterwarnings = error` or `-W error` can still fail startup, collection or a test.
Use a targeted pytest filter for a known warning if needed. Review warning
messages before sharing a report, since they can include application data.

## Built-in `--cov-sysmon` coverage

!!! note "New in 0.8.0"
    When pytest-cov is installed and would normally load, PyRN
    [preserves its `no_cover` marker and fixture](changelog.md#080-2026-12-17).
    Use `@pytest.mark.no_cover` or request the `no_cover` fixture to pause
    measurement during the test call. Setup and teardown still count. Both forms
    work with strict markers and warnings treated as errors. Explicitly disabling
    the plugin with `-p no:cov` also disables this compatibility behavior.

Passing `--cov-sysmon`, bare `--cov`, or any `--cov-*` flag enables CPython 3.12+ `COVERAGE_CORE=sysmon` coverage without `pytest-cov`:

- Each cold-run worker starts coverage right after `import pytest` and before `_prepareconfig` (recording import-time project/conftest lines without wasting cycles tracing pytest's own boot), writes to its own isolated `.coverage.<worker_id>.g<restarts>` shard in an ephemeral temp directory outside the repository, checkpoints durably after each unit's fixture teardown (`collector.flush_data() + data.write()`) so hard crashes preserve completed test and module/package teardown coverage, and keeps coverage active through final session fixture teardown, `pytest_sessionfinish`, and `pytest_unconfigure` before persisting inside a shutdown `finally` block (so failing session teardown hooks still persist their measured lines while failing the run).
- Under `--cov-branch`, `pyrn` leaves core selection to `coverage.py` unless you set `COVERAGE_CORE`. Line coverage defaults to `sysmon`.
- Warm daemons preserve explicit `COVERAGE_CORE` overrides across all Python versions and, on Python `>= 3.12` without `--cov-branch`, export `COVERAGE_CORE=sysmon` at boot and recycle the pool before a `--cov` run for import-time parity. Because standard warm daemon runs intentionally keep session-scoped fixtures alive across runs, per-unit/module teardown is measured during each run while deferred session teardown is excluded (and later daemon shutdown or pool recycling never mutates an already-completed run's coverage artifact); when a custom `pytest_sessionfinish` or `pytest_terminal_summary` hook forces immediate session finalization before returning, warm workers resume coverage across session teardown, `pytest_sessionfinish`, and `pytest_unconfigure` before merging shards.
- The worker uses an available `sys.monitoring` tool ID from `(5, 4, 3, 2)`, leaving ID 1 available for coverage. If all four slots are occupied, affected tests run without result reuse.
- After execution completes, Rust invokes a single Python subprocess (`merge_and_report_coverage_shards`) that combines shards (with `--append` under `--cov-append` and `--rcfile` under `--cov-config`), generates all requested `--cov-report` outputs, enforces both CLI `--cov-fail-under` and `.coveragerc` / `pyproject.toml` `fail_under` (even when `--cov-report` is omitted), surfaces missing `coverage` or malformed `--cov-config` errors as exit `2`, and removes the temporary shard directory.

### Terminal coverage

!!! note "Terminal coverage in 0.6.0"
    The [updated coverage layout](changelog.md#060-2026-12-12) places the table immediately
    after the run summary. A failed coverage threshold turns the border red when
    colors are enabled. The summary shows the reason under `Cov Gate`.

For example, `pyrn --plain run --role agent --cov-source pkg --cov-report term`
at `TERMINAL_WIDTH=52` shows a framed table.

```text
+- Coverage Report --------------------------------+
| Name          Stmts   Miss  Cover                |
| ---------------------------------                |
| pkg/calc.py       4      1    75%                |
| ---------------------------------                |
| TOTAL             4      1    75%                |
+--------------------------------------------------+
```

At the same width, `pyrn --plain run --role verify --cov-source pkg --cov-branch --cov-report term-missing`
needs more space. The side borders disappear for the whole table so each row
stays on one line in a log. Increase `TERMINAL_WIDTH` to fit wider tables inside a frame.

```text
-- Coverage Report ---------------------------------
Name          Stmts   Miss Branch BrPart  Cover   Missing
---------------------------------------------------------
pkg/calc.py       4      1      2      1    67%   4
---------------------------------------------------------
TOTAL             4      1      2      1    67%
----------------------------------------------------
```

Use `--cov-report term-missing:skip-covered` to hide files with complete coverage.
Use `--cov-report=none` to suppress the section while enforcing `--cov-fail-under`.
With `--json`, `coverage_term_report` contains the original coverage.py text.

## Watchdogs, crash isolation, and multi-fault flake reruns

- **Hard watchdogs & fast `-x`/`--maxfail` cancellation**: Workers emit `WorkerEvent::TestStart` before every test. The Rust supervisor enforces `--test-timeout` (default `60` s, clamped `>= 1` s) while a test is active, and `2 * test_timeout` seconds during unit collection (no hardcoded 45 s floor). Once `-x` or `--maxfail` is tripped, in-flight sibling workers are canceled immediately.
- **Process-tree termination, batch bisection & requeue**: On timeout, segfault, `os._exit(...)`, or unexpected EOF:
  1. The supervisor stops the worker and waits for it to exit. On Windows the supervisor closes the worker’s job object to terminate its processes. If job assignment failed, it falls back to `taskkill /F /T /PID`. On Unix, each worker starts in a dedicated process group. In 0.6.0, the supervisor signals that group directly through `rustix`, including during interruption and failed pool startup. This reaches subprocesses that remain in the group. A subprocess that starts a separate session can outlive the worker.
  2. If the crash or timeout occurred during a multi-file batch before `unit_collected`, the supervisor bisects and requeues remaining files so sibling tests still execute while attributing the crashing file in `collection_errors`; otherwise, only the active test is recorded as `timed_out` or `crashed` (with the last 2 KiB of captured `stderr`).
  3. All remaining unexecuted `collected_nodeids` from that unit are pushed to the front of the queue as a `recover-NNNN` unit with `explicit_nodeids`.
  4. The slot respawns a clean worker (using a fresh `.coverage.<worker_id>.g<restarts>` shard when coverage is active) up to `MAX_RESTARTS_PER_SLOT = 16`, guaranteeing termination instead of infinite crash loops.
- **Authenticated, bounded worker `Hello` handshakes**: Initial cold and warm-daemon worker pools (`boot_listener` / `worker_listener`) evaluate each incoming loopback TCP connection concurrently under a 5-second authentication timeout and 64 KiB frame bound, dropping unauthenticated, stalled, non-UTF-8, or malformed local probes without blocking sibling worker startup or aborting the test run.
- **Crash-safe flake reruns (`--reruns N`) & `--lf` collection-error persistence**: After the main pool finishes, non-`timed_out` failing tests (`failed`, `error`, `crashed`) are rerun up to `N` times per file while forwarding active worker coverage shards and filters (`cov_data_file` + `cov_filters`). Any failing test that recovers (`passed`, `xfailed`, or non-strict `xpassed`) on rerun is reclassified as `TestOutcome::Flaky`; tests that time out (`timed_out`) on initial execution or on a rerun are never rerun again, `WorkerError` aborts the rerun unit immediately without waiting for `--test-timeout`, and live `--ndjson` streams emit exact 1-to-1 `TestFinished` outcomes (`flaky`, `crashed`, `timed_out`) reconciled with `RunFinished`. Across cold, daemon, and unified/CAS-hit runs, `LastFailedStore` persists `collection_errors` (`SyntaxError`/`ImportError`) and ignores synthetic `<session teardown:...>` / `<unit teardown:...>` pseudo-paths so `pyrn run --lf` reliably re-runs broken collection files until fixed.

## Related guides

- [Resource budgeting](resource-budgeting.md) — how `-w auto` sizes the worker pool.
- [Receipts and telemetry](receipts-and-telemetry.md) — `RunReport`, `CompactReceipt`, `StreamEvent`, and `--metrics-kv`.
- [Benchmarks](benchmarks.md) — cold and warm Verify CAS results compared with pytest-xdist.
- [Troubleshooting](troubleshooting.md) — handling custom fixtures, hangs, and daemon resets.
