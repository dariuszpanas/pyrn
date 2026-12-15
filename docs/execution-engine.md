# Execution engine

`pyrn-runner` (`crates/pyrn-runner`) is an async Tokio supervisor controlling a pool of isolated, persistent Python workers (`crates/pyrn-runner/python/pyrn_worker.py`) over authenticated loopback TCP NDJSON. The same execution pool powers both one-shot cold runs (`pyrn run`) and persistent warm daemon runs (`pyrn daemon start` + `pyrn run --daemon`).

## Architecture and control plane

- **Self-contained worker materialization**: `pyrn_worker.py` is embedded into the Rust binary via `include_str!` and materialized outside the target repository at `<cache_dir>/<role>/<project_fp>/<runtime_fp[:16]>/pyrn_worker_<16hex>.py` using an atomic write-and-rename.
- **Dedicated loopback TCP NDJSON channel & streaming cold dispatch**: The Rust supervisor binds `127.0.0.1:0` (`TCP_NODELAY`) and generates a random 128-bit hex `auth_token`. Workers connect back and authenticate with a `WorkerEvent::Hello` handshake; cold runs dispatch units as soon as each worker sends `Hello` (`spawn_and_execute_cold_streaming`) and clean up ephemeral sandboxes asynchronously after deterministic child exit waits and teardown error collection. Startup handshakes poll child exit status so worker boot errors fail fast with captured Python `stderr` instead of waiting for the startup timeout. Test `stdout` and `stderr` are drained independently on pipes with UTF-8 char-boundary-safe tail slicing, and lone UTF-16 surrogates are sanitized before TCP JSON serialization so test output can never corrupt the control protocol.
- **Supervisor commands (`WorkerCommand`)**: `run_unit`, `invalidate`, `ping`, `shutdown`.
- **Worker events (`WorkerEvent`)**: `hello`, `pong`, `invalidated`, `unit_collected`, `unit_collect_error`, `test_start`, `test_result`, `unit_done`, `session_finalization_required`, `worker_error`.

## Persistent live `pytest.Session` and pytest 9.2 `FixtureManager` rebinding

Each worker boots a single persistent `pytest.Config` and `pytest.Session` once at process startup (deferring heavy stdlib imports and skipping redundant `determine_setup()` calls for faster boot):

- Launches pytest internally with `-p no:cacheprovider -p no:xdist -p no:xdist.looponfail -p no:cov --rootdir <project_root> --confcutdir <project_root>`, plus `--basetemp <worker_tmp>/t`, optional `-c <config_file>`, optional `-m <markers>`, and any extra pytest args. Project `addopts` and `PYTEST_ADDOPTS` are **preserved** with single-application semantics: `_compute_sanitized_addopts_override` and `sanitize_pytest_addopts` strip only conflicting worker-plugin, sandbox, or shared-output flags (`xdist` 2.x/3.x including `--maxschedchunk` and `--testrunuid`, `pytest-cov`, `cacheprovider`, worker-owned `--basetemp`, conflicting `-p` disabled-plugin flags, `--junitxml`, `--junit-xml`, `--junit-prefix`), preserve quoted empty tokens (`-k ""`, `-m ''`), suppress `os.environ["PYTEST_ADDOPTS"]` during pytest config boot when Rust already forwarded sanitized tokens (restoring it afterward for tests), and let explicit CLI flags take precedence over `PYTEST_ADDOPTS`.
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

With `--no-logfire`, the installed Logfire `pytest_sessionfinish` hook can retain CAS eligibility
when its early return and pytest option lookup are verified and no session fixture teardown
can change the option. Active or unrecognized Logfire completion hooks require finalization.
On the verified CPython 3.12 and pytest 9.1.1 implementation, this also covers stock
`tmp_path_factory` cleanup when its only pending work is worker trace cleanup, already-finished
`tmp_path` callbacks, and pytest's built-in teardown display hook with display disabled. Custom
post-finalizer hooks and unverified teardown still require finalization.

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

A literal `pytest_plugins` entry for the installed `pytest_django.plugin` uses the
same fixture dependencies as the plugin loaded with `-p`.

If an independently scheduled unit encounters an unexpected fixture owned by
a pytest package, the worker reports a setup error before running the fixture.
This protects against duplicate setup when application startup installs a fixture
dynamically. A package fixture that pytest attaches to the session still works
once per worker.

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

## LPT scheduling, heavy-file sharding, adaptive batching, and sticky work-stealing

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
4. **LPT ordering and sticky work-stealing**:
   - Each lane queue is sorted priority-first (`--ff` and empty-collection candidates) then longest-processing-time-first so stragglers launch at `t = 0`.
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
- **Disjoint port range**: each worker allocates a 100-port block in `[20000..49000)` from a process-seeded atomic cursor with a loopback bind probe so concurrent `pyrn run` invocations do not collide, exported via `PYRN_PORT_START`, `PYRN_PORT_END`, and `DJANGO_LIVE_TEST_SERVER_ADDRESS=127.0.0.1:<start>-<end>`.
- **Sanitized / stripped ambient environment variables** (cleaned before spawn to eliminate bleed):
  With [`xdist_worker_id`](configuration.md#worker-identity) enabled, PyRN assigns
  `PYTEST_XDIST_WORKER=gw<slot>` after removing the inherited xdist environment.
  The sandbox strips `PYTEST_CURRENT_TEST`, `PYTEST_XDIST_WORKER`, `PYTEST_XDIST_WORKER_COUNT`, `PYTEST_XDIST_TESTRUNUID`, `PYTHONDONTWRITEBYTECODE`, `COVERAGE_FILE`, `COVERAGE_CORE`, `COV_CORE_SOURCE`, `COV_CORE_CONFIG`, `COV_CORE_DATAFILE`, `FORCE_COLOR`, `CLICOLOR_FORCE`. `PYTEST_ADDOPTS` is sanitized via `sanitize_pytest_addopts` (preserving `-c`, `-o`, `-m`, `-k`, `-W`, `--doctest-modules`, quoted empty arguments, and Windows backslashes while stripping conflicting `xdist` 2.x/3.x, `pytest-cov`, worker-owned `--basetemp`, and disabled-plugin `-p` flags) and applied once during pytest config boot before restoring `os.environ["PYTEST_ADDOPTS"]` for tests.
- **Injected sterile Python variables**:
  `PYTHONPYCACHEPREFIX=<OS temp>/pc-<uid>/<12hex>` on POSIX (`<OS temp>/pc/<12hex>` on Windows; per-repository persistent external bytecode cache `pyrn.pycache.v2` keyed by OS, arch, canonical interpreter, and canonical repository root—preventing sibling-repo cache bloat while keeping `__pycache__` out of the repository. It stays active during Python startup (`sitecustomize.py` and `.pth` hooks) and then delegates post-startup stdlib and `site-packages` imports to prebuilt `.pyc` files via a selective `sys.meta_path` bootstrap, while a BLAKE3 + racy-mtime manifest covering symlinked `.py` files and retargeted directory symlinks plus two-tier PEP 552 16-byte header pruning—`2 s` for external stdlib/`site-packages`, `30 s` for in-repo virtualenvs and local `PYTHONPATH` trees—guarantees zero stale bytecode), `PYTHONFAULTHANDLER=1`, `PYTHONUNBUFFERED=1`, `PYTHONUTF8=1`, `PYRN_WORKER_ID=w<slot>-<lane>`.

## Warm daemon lifecycle and invalidation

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

- **Broadcast `Invalidate` for test-only edits and per-run abort-state reset**: If `core_epoch` is unchanged, `diff_changed_test_files` compares BLAKE3 content hashes across all test files (including explicitly targeted gitignored test files)—catching additions, deletions, and same-second, same-size edits. When any test file changed, the daemon unlinks persistent `.pyc` / pytest-rewritten `.pyc` files (and symlink aliases) and broadcasts `WorkerCommand::Invalidate { changed_paths }` to **every** worker in parallel (10-second timeout per worker; unresponsive workers are hard-killed and respawned). Workers evict matching modules and transitive repository importers from `sys.modules`, clear parent package attributes, call `importlib.invalidate_caches()`, prune stale tracer captures, and clear `session._collection_cache` and `module_safe_cache`. After each warm run, surviving workers also receive a non-destructive empty-path `Invalidate` reset so per-run pytest abort state (`session_exited`, `session.testsfailed`, `_shouldstop`, `_shouldfail`) never leaks into subsequent unchanged invocations.

## Hybrid direct fast-path and `pure_autouse_guards`

When active (disable explicitly with `--no-fast-path`, and automatically bypassed under `--capture=no` / `-s`), `_check_fast_path` executes provably pure zero-fixture pytest functions directly, bypassing per-item pytest hook and fixture resolution overhead while preserving full parity (setting `PYTEST_CURRENT_TEST` during setup/call, passing `item`/`nextitem` rather than `keepalive_sentinel` so enclosing module/class fixtures stay intact, surfacing unit-end teardown errors cleanly, emitting `PytestReturnNotNoneWarning` on non-`None` returns, honoring `pytest.exit()` and `addopts --maxfail`, and wrapping execution in pytest warning-filter and `_reprcompare` assertion-diff contexts).

!!! note "Opting in on pytest 8+ (`threadexception` and `unraisableexception`)"
    Pytest 8.x and 9.x enable built-in `_pytest.threadexception` and `_pytest.unraisableexception` plugins by default. Because preserving their per-test warning filters and background failure attribution requires the full pytest runtest hook chain, standard pytest 8+ runs report `fast_path_tests = 0` unless both plugins are explicitly disabled via `-- -p no:threadexception -p no:unraisableexception` (which also disables pytest's background thread and unraisable exception checks).

An item qualifies **only** if every conservative check passes:

1. `type(item).__name__ == "Function"`, not a `unittest.TestCase` subclass, and no custom `pytest_runtest_*`, `pytest_pyfunc_call`, or `pytest_exception_interact` hooks are active for the item. Pytest's built-in `threadexception` and `unraisableexception` plugins also require the full protocol so background failures retain their warning policy and test attribution. These plugins are enabled by default, so normal pytest environments use full execution even when the fast-path option is enabled. Direct execution remains available when the project explicitly disables both plugins; doing so removes their background-exception checks just as it does in ordinary pytest.
2. No xUnit hooks on the class (`setup_method`, `teardown_method`, `setup_class`, `teardown_class`, `setup`, `teardown`) or module (`setup_module`, `teardown_module`, `setup_function`, `teardown_function`); class methods must be plain functions, `@staticmethod`, or `@classmethod`.
3. Module source contains none of `django.core.mail`, `override_settings`, `modify_settings`, `django.contrib.sites`, `set_urlconf`, or `django.template`.
4. No markers other than `parametrize`; function is not a coroutine (`async def`).
5. Every test parameter in `fixtureinfo.argnames` is supplied directly by `callspec.params`.
6. **`indirect=True` safety**: `name2fixturedefs` is inspected *before* accepting any name in `callspec.params`. Only pytest's `get_direct_param_fixture_func` wrapper passes; any parameter backed by a real fixture definition (`@pytest.mark.parametrize(..., indirect=True)`) is rejected and routed through full `pytest_runtest_protocol`.
7. Every active autouse fixture falls into one of three verified buckets (and is **never** a class-defined fixture binding `self`/`cls`):
   - Built-in `_pytest.*` / `pytest_django.*` no-op guards (module origin is verified at runtime so user-defined fixtures can never collide by name).
   - Opt-in project fixture names explicitly listed in `.pyrn.toml` `pure_autouse_guards` (only when autouse, never when requested as a parameter).
   - Zero-argument, non-generator, non-async, function-scoped autouse cleanup functions, which `_run_direct_fast_path` invokes explicitly before calling the test.

Any item that fails any check runs through pytest's full `item.ihook.pytest_runtest_protocol(item=item, nextitem=nextitem)` hook chain with `_WorkerPlugin.pytest_runtest_logreport` collecting `TestReport` and pytest 9 `SubtestReport` instances—preserving `@pytest.mark.filterwarnings`, warning filter isolation, `_reprcompare` assertion diffs, rerun plugin compatibility (while preserving genuine non-rerun failures across multi-attempt runs), teardown error propagation on `skipped`/`xfailed`/`xpassed` items, and `unittest.TestCase.subTest()` / `subtests` failure reporting.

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

!!! note "Unreleased"
    When pytest-cov is installed and would normally load, PyRN
    [preserves its `no_cover` marker and fixture](changelog.md#unreleased).
    Use `@pytest.mark.no_cover` or request the `no_cover` fixture to pause
    measurement during the test call. Setup and teardown still count. Both forms
    work with strict markers and warnings treated as errors. Explicitly disabling
    the plugin with `-p no:cov` also disables this compatibility behavior.

Passing `--cov-sysmon`, bare `--cov`, or any `--cov-*` flag enables CPython 3.12+ `COVERAGE_CORE=sysmon` coverage without `pytest-cov`:

- Each cold-run worker starts coverage right after `import pytest` and before `_prepareconfig` (recording import-time project/conftest lines without wasting cycles tracing pytest's own boot), writes to its own isolated `.coverage.<worker_id>.g<restarts>` shard in an ephemeral temp directory outside the repository, checkpoints durably after each unit's fixture teardown (`collector.flush_data() + data.write()`) so hard crashes preserve completed test and module/package teardown coverage, and keeps coverage active through final session fixture teardown, `pytest_sessionfinish`, and `pytest_unconfigure` before persisting inside a shutdown `finally` block (so failing session teardown hooks still persist their measured lines while failing the run).
- Under `--cov-branch`, when `COVERAGE_CORE` is unset, `pyrn` leaves core selection to `coverage.py` so Python 3.12/3.13 branch coverage runs without `no-sysmon` warnings. Likewise, `COVERAGE_CORE=sysmon` is injected by default **only** when the detected interpreter is Python `>= 3.12`, so Python 3.11 environments fall back cleanly to `coverage.py`'s `ctrace`/`pytrace` core instead of raising `Can't use core 'sysmon'`.
- Warm daemons preserve explicit `COVERAGE_CORE` overrides across all Python versions and, on Python `>= 3.12` without `--cov-branch`, export `COVERAGE_CORE=sysmon` at boot and recycle the pool before a `--cov` run for import-time parity. Because standard warm daemon runs intentionally keep session-scoped fixtures alive across runs, per-unit/module teardown is measured during each run while deferred session teardown is excluded (and later daemon shutdown or pool recycling never mutates an already-completed run's coverage artifact); when a custom `pytest_sessionfinish` or `pytest_terminal_summary` hook forces immediate session finalization before returning, warm workers resume coverage across session teardown, `pytest_sessionfinish`, and `pytest_unconfigure` before merging shards.
- Because the worker's PEP 669 dynamic tracer allocates tool IDs from `(5, 4, 3, 2)` and avoids `COVERAGE_ID (1)`, `--cov-sysmon` and `--trace` / `--cache` compose simultaneously without conflict.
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
  1. The supervisor stops the worker and waits for it to exit. Windows uses `taskkill /F /T /PID`. On Unix, each worker starts in a dedicated process group. In 0.6.0, the supervisor signals that group directly through `rustix`, including during interruption and failed pool startup. This reaches subprocesses that remain in the group. A subprocess that starts a separate session can outlive the worker.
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
