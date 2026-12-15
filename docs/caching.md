# Content-addressed caching

`pyrn run --cache` reuses passing test results through a multi-process SQLite WAL cache
(`CasTestCache`). Entries use domain-separated BLAKE3 closure digests (`pyrn.test-key.v3`).
Tests that observe checkout location include a digest of the checkout path in their keys.

## What a cache hit verifies

A hit reuses an earlier passing result for the same static test family in the same cache role,
project, and runtime fingerprint. The key covers tracked test code, dependencies, assets, and
environment inputs. Each role (`agent` or `verify`) has independent passing results.

| Tier | Dependency tracking for cache keys | Selection with `--tia` |
| --- | --- | --- |
| `strict` | Hashes Python ASTs and can narrow dependencies to verified symbols. Source-sensitive tests use raw bytes. | Selects impacted tests with symbol-level pruning when enabled. |
| `transitive` | Hashes raw bytes across the file-level dependency closure. | Selects impacted tests at file granularity. |
| `full` | Uses the same raw-byte closure rules as `transitive`. | Selects the full suite within configured test targets and pytest selectors. |

All tiers require passing, untainted results and a fingerprinted Python runtime. Dynamic plugin
registration and completion hooks that need the selected test bodies to run prevent seeding.
When a worker detects either condition, the runner also reruns the selection with its provisional
cache exclusions removed.

!!! note "Package initializer hooks in 0.6.0"
    Passing results for a package with initializer hooks are reused together. The keys
    include the selected files and the dependency keys of all their tests. A miss in
    one file reruns the selected tests in the package. An explicit node ID runs the
    package selection without result reuse, and independent files keep their own cache hits.
    Impact analysis includes the other eligible files when it selects a package member.
    [Issue #334](https://github.com/dariuszpanas/pyrn/issues/334)

!!! note "Explicitly disabling inline-snapshot in 0.6.0"
    Verify on CPython 3.12 can reuse results with inline-snapshot 0.37.0 and an explicit
    `--inline-snapshot=disable`. It checks the live reporting hook, inactive state,
    pytest input capture, and pending session cleanup. The check covers stock assertion rewriting
    and the verified idle waits in Trio and CPython's thread pool. When an AnyIO worker
    is notifying the event loop or waiting on its queue, PyRN gives it one chance to finish
    shutdown before checking the session. A live AnyIO worker blocks reuse. Started worker sessions
    run the completion and cleanup hooks before returning, including in daemon mode.

    Active reporting, implicit CI diagnostics, changed hooks, and unchecked cleanup can require
    the full selection to execute. [Issue #271](https://github.com/dariuszpanas/pyrn/issues/271)

!!! note "Restoring the pytest logging plugin in 0.6.0"
    A test can temporarily unregister and restore pytest's stock logging
    plugin without blocking reuse for other tests. The runner checks the original plugin and hook
    order and requires stock registration callbacks. The test that changes the registration runs
    every time. A custom registration observer or an unverified restoration triggers the run-wide
    fallback. [0.6.0 release notes](changelog.md#060-2026-12-12)

!!! note "Interpreter paths in 0.6.0"
    Direct interpreter installation path reads can force a rerun, including when they occur
    during a shared import. A CPython 3.12 run that launches fresh workers can reuse a verified
    `os.path.abspath(sys.prefix)` assignment with the stock path functions and the same
    absolute prefix. The cache key includes that prefix. Changing it forces dependent results
    to rerun. Runtime fingerprints let equivalent environments share location-independent
    results. [Interpreter path issue](https://github.com/dariuszpanas/pyrn/issues/263)
    · [Verified prefix normalization](https://github.com/dariuszpanas/pyrn/issues/269)

!!! note "Fixture providers in 0.7.0"
    [Individual fixture consumers](tia.md#selecting-individual-fixture-consumers)
    can retain separate cache keys when they share a test file. The worker
    checks each eligible case even with file tracing. The optional
    `verified_fixture_imports` field records import-only paths. An ordinary
    read, a shared fixture or missing evidence keeps the corresponding input
    in the cache key. Partial runs retain traces for the skipped siblings.

!!! note "Shared fixture lifetimes in 0.6.0"
    Tests that share a discovered package fixture or package initializer lifecycle reuse
    results together. Selected consumers of a module fixture that may defer teardown also
    reuse results as a group.
    An edited dependency, missing result, or incomplete collection evidence makes the selected
    group run so pytest can execute its setup and teardown with the complete selection.
    [Package fixture cache fix](https://github.com/dariuszpanas/pyrn/issues/340)
    · [Module fixture cache fix](https://github.com/dariuszpanas/pyrn/issues/348)

Explicit `--tier full --cache` can reuse results. An automatic TIA fallback with a recorded reason
bypasses cache reads. With `--cache` omitted, pytest and TIA selection rules still apply and the
selected tests execute without result reuse.

!!! note "Directory listings in 0.6.0"
    Verify cache keys include the live names and file types of traced repository directory listings.
    The inventory follows filesystem order and includes Git-ignored entries. A test can seed
    a passing result after pyrn verifies the same inventory before and after execution.
    A newly discovered directory may require a subsequent run to establish this proof.
    The affected tests execute if pyrn cannot verify the directory, for example when the path
    traverses a symlink or the runner cannot read the directory. With a warm daemon, tests with
    directory listing dependencies execute on each run.

    On CPython with symbol tracing, stock `importlib.metadata` lookups retain their
    repository directory dependencies when a worker reuses a lookup across tests.
    By default, adding or removing a directory entry invalidates each recorded consumer.
    [Metadata lookup dependencies](https://github.com/dariuszpanas/pyrn/issues/403)

    In one-shot strict Verify runs with symbol tracing on CPython 3.12.15, an empty
    distribution lookup in a subdirectory can depend on just its inventory. Editing an
    existing file can preserve that hit. Changing membership, including adding an ignored
    file, invalidates it. This applies to the stock lookup through an absolute path when
    the runner verifies the directory contents before and after the run. Ordinary listings,
    possible distribution metadata and incomplete traces retain broader dependencies.
    Direct file reads and static dependencies still count.
    [Directory inventory and file contents](https://github.com/dariuszpanas/pyrn/issues/401)

    On Linux with CPython 3.12.15 and pytest 9.1.1, the importer and pytest can also
    scan that directory during collection. Verify checks that the standard Python
    file finder and pytest directory collector completed their scans of the same path.
    For example, editing a JSON file under `tests/static/` can preserve a result that
    depends only on an empty distribution lookup in `tests/`. A test that reads the
    JSON file still runs. Project listings, replacement collectors, unverified hooks
    and interrupted scans keep the broader dependency. A scan alone never establishes
    an empty distribution lookup.

    On Linux with CPython 3.12.15 and pytest 9.1.1 or 9.2.0, a plugin can import a
    package during `pytest_configure`. When symbol tracing verifies that only the standard
    Python file finder listed a directory, Verify still tracks its entries and the indexed
    files under it. A network call in an unused function no longer blocks reuse solely
    because the finder listed its module. Code executed during collection still counts.
    A separate plugin scan, an interrupted lookup or incomplete evidence keeps the broader
    checks. [Collection during Django setup](https://github.com/dariuszpanas/pyrn/issues/406)

    The same Linux versions support a standalone call such as
    `runpy.run_module("examples.hello", run_name="__main__")`. The final name
    can also come from a direct pytest parameter, as in `f"examples.{name}"`.
    With symbol tracing, Verify checks which source ran for every variant.
    It also tracks paths where a new package would take precedence over that
    source. Changing the script or adding such a package makes the test run again.
    Scripts that check `__name__` at module level still run because they can
    take a different path when executed as a program.

    Suppose the Python importer also saw `examples/other.py` while looking up
    `hello`. Verify still tracks the listing and file contents. Editing a library
    imported only by `other.py` can preserve the hit. An explicit directory scan,
    a replacement loader or an incomplete trace keeps the broader checks.

    In the [FastAPI comparison](https://github.com/dariuszpanas/pyrn/issues/314),
    changing the decimal encoder reran the failing conversion test. Independent
    tutorials and all 16 release CLI cases stayed cached. Changing the release
    helper itself reran all 16 CLI cases and exposed both expected failures.

    Suppose two tests in a module both look for a distribution under the same
    directory. One test also evaluates a forward reference. If the worker records
    a reflection warning at that evaluation, the test always runs. The other test
    can still hit after a content edit. Verify requires a matching inventory on
    each warned case, the executed symbol and its evaluation site in the current
    source. A parameter variant cannot supply missing evidence for another variant.
    Ordinary listings, file reads, static dependencies and unresolved fixture
    cleanup still affect the shared cache key.

    A worker can reuse an empty distribution lookup while another test replaces a declared
    root-level output such as `log.txt`. This applies to one-shot Verify runs with symbol
    tracing on CPython 3.12.15. The worker must observe the standard library build and reuse
    the same empty lookup. The runner checks for distribution metadata before and after
    execution and watches for transient changes on supported local Linux filesystems or
    Windows NTFS volumes with readable change journals. Adding a `.dist-info` or `.egg-info`
    entry invalidates the proof, even for Git-ignored paths. A directory listing still
    requires the full inventory, and reading the output itself retains its content dependency.
    A missing or interrupted watch prevents reuse based on metadata absence.
    [Root metadata dependencies](https://github.com/dariuszpanas/pyrn/issues/407)

    A direct pytest parameter can share a name with a function in a helper
    module. For example, a CLI test may import `bump_version` and pass
    `current_version` as a parameter. The helper can also define a command
    called `current_version` that the test never imports.

    For the root metadata check, Verify can distinguish those names when
    every variant passes and its symbol trace confirms that pytest supplied
    a direct, function-scoped value. The optional `verified_direct_params`
    field records names only. Indirect parameters, wider scopes and missing
    evidence keep the conservative checks. The worker must recognize pytest's
    own direct parameter implementation. The live metadata check, fixture
    grouping and dependencies on the helper still apply.
    [Direct parameter example](https://github.com/dariuszpanas/pyrn/issues/452)

    With strict symbol tracing, two tests in one module can reuse results independently
    when each reads a different data file. The cache checks the literal's owning function,
    the observed reader and the execution of the other test. It keeps shared collection
    and fixture reads, directory listings, other reachable paths and all Python sources
    in the dependency check. Incomplete evidence keeps the file-wide dependency.
    This affects result reuse only. Test impact analysis still selects the test file.
    [Case-level asset dependencies](https://github.com/dariuszpanas/pyrn/issues/399)

    FastAPI's stock endpoint context helper can reuse a file and line number within a worker.
    Verify can cache a result after observing the source lookup for that test. A test that
    receives a memoized context runs again until Verify observes its own lookup. Moving the
    endpoint to another line invalidates the existing source-dependent result.
    [Endpoint source dependencies](https://github.com/dariuszpanas/pyrn/issues/405)

    If a trace includes `dynamic:endpoint_context_memo_mismatch`, FastAPI returned a
    cached file, line number or function name that disagrees with the current endpoint.
    This can happen when Python reuses a function's object ID. PyRN leaves the returned
    context unchanged and keeps the test result out of the cache.

    To check whether a previous test left stale state, run the affected test alone in
    a fresh process, for example `pyrn run --role verify tests/test_api.py::test_route`.
    Compare it with `python -m pytest tests/test_api.py::test_route`. Use a separate
    command per test because even a cold run with `-w 1` shares a worker across tests.
    [FastAPI memo diagnostics](https://github.com/dariuszpanas/pyrn/issues/434)

    Verify confirms audit event delivery before persisting a worker's passing results.
    If a startup hook prevents registration, the worker still runs the tests and
    reports the missing audit evidence. [Audit hook registration](https://github.com/dariuszpanas/pyrn/issues/385)

    Python can run audit callbacks with tracing suspended. If a worker observes an unverified
    registration, Verify runs any tests it initially skipped and keeps the run's results
    uncached. The daemon checks live workers before accepting cached results.
    [Audit callback dependencies](https://github.com/dariuszpanas/pyrn/issues/387)

    With symbol tracing on CPython 3.12, the worker can verify one `filelock` fork
    callback at its registration site. It checks the actual callback code, fork events
    and bound defaults. Ordinary events bypass the callback's lock-state reads. A test
    that forks still runs every time. Additional callbacks, changes to the registered
    function or an unverified fork state disable reuse for the run.
    [Fork callback handling](https://github.com/dariuszpanas/pyrn/issues/406)

    Python startup customization, such as a reachable `sitecustomize.py`, can
    register a callback before tracing starts. The daemon runs without result
    reuse when it detects opaque startup code because the retained worker can
    carry callback state across requests. Run without `--daemon` to use
    result caching in these environments.
    [Startup callback state](https://github.com/dariuszpanas/pyrn/issues/389)

Use [tainted markers or fixtures](configuration.md) for tests that depend on live external services
or other untracked state. The [benchmark guide](benchmarks.md)
reports cold and warm timings and cache hits on public suites.

## Canonical AST and cache encoding migration

The v3 AST encoding (`ruff_python_parser`, Python 3.14 grammar) covers f-string and PEP 750
t-string conversions, debug text (`f"{x=}"` vs `f"{x = }"`), PEP 750 `Interpolation.expression`
source text (`t"{x + 1}"` vs `t"{x+1}"`), PEP 695/696 generic type parameters, bounds, and defaults,
PEP 758 unparenthesized exception tuples, annotation-target semantics, limb-canonicalized
arbitrary-precision integers, coalesced implicit literal concatenations, and all other supported
executable AST fields. Node tags, list/string lengths and optional-value tags preserve nested
structure. Source positions, comments and equivalent literal spelling remain excluded. The encoder
explicitly accounts for every parser field and variant, so dependency schema changes require an audit.

The `pyrn.test-key.v3` and `pyrn.collection-key.v3` domains invalidate v1/v2 passing results and
empty-collection certificates at **every tier**, including tiers that hash source bytes.
The first run after upgrading rebuilds those cache entries. Existing SQLite files remain
readable; old entries can be pruned normally and are never reused as v3 evidence.

## Cache key construction (`pyrn.test-key.v3`)

`DependencyGraph::compute_all_cache_keys` computes a 64-hex BLAKE3 digest for each static test node by hashing these domain-separated components in deterministic order:

| Component | Domain / Format | What invalidates it |
| --- | --- | --- |
| 1. Key domain | `pyrn.test-key.v3\0` | Cache key schema version bump. |
| 2. Environment fingerprint | `pyrn.env-fp.v1` (64-hex BLAKE3 of `platform_tag`, `python_version`, `django_settings_module`, and raw hashes of `uv.lock`, `pyproject.toml`, `.python-version`, `pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `tox.ini`, `setup.cfg`, `.pyrn.toml`, `pyrn.toml`, `tests/conftest.py`) | OS/arch change, Python version change, `DJANGO_SETTINGS_MODULE` change, lockfile/config/root conftest change. |
| 3. Confidence tier | `strict_impacted` \| `transitive_impacted` \| `full_verified` | Switching `--tier`. |
| 4. Test base nodeid | Repo-relative POSIX nodeid (without `[param]` suffix) | Renaming/moving test file, class, or function. |
| 5. Test AST hash | `pyrn.symbol.ast.v3` of the test `def`/`async def` | Editing the test body, signature, or decorators. |
| 6. Transitive closure digest | `pyrn.closure.v1\0` + mode (`raw` \| `sym` \| `ast`) + sorted `<dep_rel_path>=<digest>\n` | Editing any transitive Python module, `conftest.py`, fixture, Django schema/template, or static/dynamic asset in the test's closure. |
| 7. Allowlisted env vars | `ALLOW:<KEY>=<VALUE>\n` for every env var matching `env_allowlist_prefixes` (default `DJANGO_*`, matched and uppercased case-insensitively on Windows targets) | Adding, removing, or changing any allowlisted environment variable. |
| 8. Test-read env vars | `READ:<KEY>=SET:<VALUE>\n` or `READ:<KEY>=UNSET\n` for every key in `CacheSafety::EnvDependentCacheable` (including POSIX `os.environb` / `os.getenvb` UTF-8 keys, canonicalized to uppercase on Windows targets) | Changing or unsetting an environment variable statically or dynamically read by the test. |

### What is and isn't in the cache key (`pyrn-core` vs `pyrn-runner`)

- **Embedded `pyrn-core` (`TestPlan.env_fingerprint` -> `pyrn.env-fp.v1`)**: pure in-memory digest embedded inside component 2 of `cache_key` (`pyrn.test-key.v3`), covering `platform_tag`, `python_version`, `django_settings_module`, and raw repository config/lockfile blobs (`uv.lock`, `pyproject.toml`, `.python-version`, `pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `tox.ini`, `setup.cfg`, `.pyrn.toml`, `pyrn.toml`, `tests/conftest.py`). Because `pyrn-core` is filesystem- and subprocess-free by default, `pyrn.env-fp.v1` does not walk installed `site-packages` or CLI `-m`/`-k` filters.
- **CLI / runner storage partition (`test_cache.env_fingerprint` -> `pyrn.cas-env.v5`)**: computed by `pyrn-runner` when querying or seeding `CasTestCache`, combining `pyrn.env-fp.v1` with `pyrn.runtime-env.v2` (resolved Python binary, stdlib, `site-packages` modules/extensions/metadata/package data, `[pytest11]` entry points, `.pth`/editable targets, `PYTHONPATH`, runtime Python/pytest/coverage env vars, explicit or authoritative `--base` pytest config files, sanitized `PYTEST_ADDOPTS`, and `--` extra pytest args), authoritative `--base` configuration digests (`pyrn.auth-root-cfg.v1`), plus `-m <markers>` and `-k <keyword>`.
- **Outside the cache key (rely on taint rules or explicit configuration)**: live external databases or network services (unless caught by static `network:*` calls, PEP 578 `socket.connect` / `subprocess.Popen` taints, or `[tia].tainted_markers` / `tainted_fixtures`), wall-clock time and unseeded randomness, OS shared libraries outside Python `site-packages` (unless tracked via `uv.lock`/container image), and native C-extension `getenv()` calls that bypass Python's `os.environ` mapping (declare custom prefixes in `[tia].env_allowlist_prefixes`).

### Workspace dependency keys

[New in 0.7.0](changelog.md#070-2026-12-14). For a verified
[isolated uv workspace](configuration.md#isolated-uv-workspaces), PyRN hashes the
root configuration separately from dependency groups. The environment key
covers the shared groups, shared package records and lock settings. Each test
result and empty collection key adds its member manifest, private groups and
complete private package records, including artifacts. This preserves unrelated
entries after a private constraint or transitive package change. Raw reads of
the manifests remain file dependencies. The worker distinguishes pytest's own
configuration read from reads by tests and plugins.

The runner still fingerprints the installed interpreter, site packages and
active pytest settings. Updating a shared installation can invalidate all
entries even when the [source change](tia.md#workspace-dependency-changes)
selects a single member. Unsupported inputs use the ordinary global file hashes.

### Mathematical duality with symbol-level TIA

Under `StrictImpacted` with `symbol_level_tia = true`, dependency hashing and impact analysis use
the same symbolic dependency filters. Verify CAS can refine a package initializer's closure
with verified symbol traces. [Initializer trace requirements](#reflective-namespaces-and-generic-declarations)

The closure digests use these filters.

- `SymbolFilter::All` -> hashes full `parsed.ast_hash`.
- `SymbolFilter::Named(names)` -> hashes `parsed.symbol_scoped_digest(names)` (`pyrn.sym-slice.v2`: `module_preamble_hash` + intra-file symbol closure of `names`). Fails closed to full `ast_hash` if any requested name is unknown or `parse_fallback` is set.
- `SymbolFilter::PreambleOnly` -> hashes `init:<ast_hash>` for `__init__.py` or `pre:<module_preamble_hash>` for other modules.

The module preamble includes import-time statements and their transitive local symbol dependencies
in source statement order. Moving a required import, constant, or type definition below its eager
use (such as `X = Y; Y = 1` or an eager annotation without `from __future__ import annotations`)
changes the digest, even when each individual statement is unchanged, and import-time attribute,
operator, unpacking, unhashable-key, shadowed-constructor, and PEP 487 `__set_name__` expressions
remain coupled through `module_preamble_hash` and `preamble_referenced_names`. Eager class-body
statements, class/method decorators, and function/method headers record `is_local = false` and
`enclosing_symbol = None` so `walk_dependency_closure` never prunes import-time dependencies as
function-local. Decorator purity additionally requires its verified import binding to occur before
the decorated definition. Comments, whitespace, and unrelated pure definitions do not enter this
ordering proof or change its digest.

The closure automatically upgrades to **raw file hashing** (`raw_hash`, mode `raw`) whenever:

- `--tier transitive` or `--tier full` is active,
- the test file or an execution-reachable dependency has `uses_source_introspection = true`
  (`inspect.getsource`, `__doc__`, `ast.parse`, etc.), or
- the test file has `parse_fallback = true` (a dependency with parse fallback always uses its own raw hash).

Source-introspecting helpers can inspect objects supplied by their callers. Their presence therefore
disables symbol pruning and uses raw bytes throughout the executable closure, including sibling
dependencies. The same closure proof selects affected tests for comment, whitespace, and semantic
edits, even when an AST or imported-symbol comparison alone would prune the change.
This includes aliased imports of `inspect.getsource`, `getsourcelines`, `findsource`, and
`getcomments`, source-reader attributes passed as values, and literal `getattr` access to those
attributes. Importing a source
reader conservatively activates this mode even when its alias is re-exported or called indirectly.

### Repository data and root-level files in cache closures

Python files read as data also use raw bytes: `open("module.py").read()`, `Path.read_text()`, and
recorded asset reads invalidate results after comment-only edits. This applies through imported
helpers, fixtures, directory asset references, and edges that both import and read a file. Reading
a Python file as data does not execute its imports or source-introspection calls; its dependencies
enter the closure only when another executable path reaches it. Tests that only execute ordinary
Python code retain semantic comment/format pruning under the strict tier.

### Reflective namespaces and generic declarations

Strict cache keys can keep a result when an unrelated method changes in a module
of plain classes. A literal read such as `Generator.__dict__["enabled"]` must resolve
to a scalar field on the imported class. The same check can isolate a no-argument
function returning a literal when its module also stores other functions in a plain
dictionary with literal keys.

Both cases require a chain of unambiguous named imports and complete symbol traces
for every test in the file. A source reader, an eager call during initialization,
decorated classes or incomplete observations keep the broader dependencies. Test
impact analysis still selects the affected files for verification.
[Class field reads](https://github.com/dariuszpanas/pyrn/issues/308)
· [Encoder dependencies](https://github.com/dariuszpanas/pyrn/issues/314)

Python checks `global` and `nonlocal` declarations when it compiles the entire module.
Removing the enclosing binding of a nested `nonlocal` can therefore break an import
even when the test never calls the function. In 0.6.0, the module preamble
includes the top-level function or class containing the declaration. Editing that
definition makes Verify check the import again. Other plain definitions can still
be tracked separately. [Issue #444](https://github.com/dariuszpanas/pyrn/issues/444)

A constant lookup of a known binding, such as `globals()["helper"]()` or
`globals().get("helper")()`, contributes an ordinary symbol reference. This tracks local and
imported helpers while preserving precision for unrelated symbols. Constant `locals()` and
zero-argument `vars()` lookups use the same rule when their binding is known. Unshadowed literal
`getattr(obj, "ATTR"[, default])` (and `builtins.getattr(...)` with 2–3 non-starred positional
arguments and no keyword arguments) is treated identically to `obj.ATTR`: benign attributes preserve
normal precision, while reflective/namespace names (`__dict__`, `__globals__`, `__builtins__`,
`__subclasses__`, `__code__`, `__closure__`, `__import__`, `modules`, `get_type_hints`, etc.),
source readers (`inspect.getsource`, `__doc__`), checkout-location attributes (`__file__`, etc.),
and dynamic-import loader modules remain flagged identically to attribute access.

Computed or escaped namespaces, dynamic `getattr`, foreign `__dict__`/`__globals__`/`__builtins__`
access, and other unproven reflection fail closed without a verified runtime trace. This includes
non-literal or shadowed `getattr`, `eval`, and `exec`, indirect attribute access through
`__getattribute__`, `operator.attrgetter` or `operator.methodcaller`, frame namespace access, and
annotation inspectors such as `typing.get_type_hints`. Tests with such an execution-reachable
dependency use full `SymbolFilter::All` AST dependency closures (`key.rs`) and disable symbol-level
TIA pruning for any change inside their unpruned file-level executable closure (including imported
and dynamically traced modules, and constant-key `sys.modules["pkg.mod"]` / `.get("pkg.mod")`
lookups resolved directly to that module), without triggering global fan-out on unrelated `.py` or
documentation edits outside their closure. Computed or escaped `sys.modules` lookups (such as
`sys.modules[name]`, `sys.modules.get(name)`, `sys.modules.values()`, `from sys import modules`, or
`sys.__dict__`) and annotation evaluators (`get_type_hints`, `get_annotations`, etc.) additionally
retain conservative off-closure `uses_unresolvable_dynamic_import` TIA fan-out by default, while
reflected file/asset readers extract literal path arguments (e.g. `getattr(io, "open")("VERSION")`)
and retain conservative off-closure asset invalidation (`uses_unresolvable_asset_io`) whenever the
reader or path cannot be resolved statically (opt-out via `--exempt-dynamic-import` /
`[tia].exempt_dynamic_imports`). Without an exact
per-test (`by_base_nodeid`) verified PEP 669 (`sys.monitoring`) + PEP 578 (`sys.addaudithook`) +
`os.environ` proxy trace—or an explicit `--exempt-dynamic-import` / `[tia].exempt_dynamic_imports`
exemption on the reflective module—those tests receive `unresolved_namespace:<path>` safety reasons
and are neither served from nor seeded into the passing-result cache. Once `pyrn --cache` executes
a test under verified PEP 669 + PEP 578 tracing with zero runtime taints (and no
`dynamic:sys_monitoring_unavailable` / `dynamic:daemon_untraced_imports` gap), `unresolved_namespace:<path>`
and PEP-578-audited static `call:*` taints (`subprocess.*`, `Popen`, `os.popen`,
`create_subprocess_*`) are cleared before seeding so cold run #1 populates CAS and run #2 hits
immediately. Under strict caching, a package reached only through its initializer can retain a
scoped dependency closure when every unresolved namespace access belongs to a deferred body.
Every test family in the file must have a verified symbol trace with observed fixtures, and the
trace must record the initializer's module entry without entering any of its other code objects.
The scoped initializer closure retains eager header dependencies and hashes the whole initializer.
For undecorated, non-generic functions, calls inside the body stay associated with that function.
Callable entries in the initializer, reachable namespace access, source inspection, and incomplete
traces retain conservative hashing.

Verify hashes raw source dependencies for readers of source line information. A comment-only edit
can shift the observed lines or columns. Source readers include code objects' `co_linetable` and
`co_lnotab` attributes and the standard-library APIs `dis.findlinestarts`, `dis.get_instructions`,
and `dis.Bytecode`. The same check covers formatted output from `dis.dis`, `dis.disassemble`,
`dis.disco`, and `dis.distb`. Imports of these readers under aliases retain source dependencies.

Unaudited process-spawning calls
(`os.system`, `os.exec*`, `os.spawn*`, `os.posix_spawn*`, `os.fork*`, `os.startfile`, `pty.spawn`,
`_winapi.CreateProcess`, `_posixsubprocess.fork_exec`, `webbrowser.open`), computed/namespace
reflection and first-class value escapes of process/FFI/network/meta (`builtins`, `importlib`,
`sys`) modules or callables (`call:reflect.*`, `network:reflect.*`, including parameter defaults
and class/module attribute aliases; benign `os`/`requests`/`importlib.import_module` DI relies on
PEP 578 audit events while computed reflection and direct callable escapes remain tainted
statically),
static `network:*` calls (including DNS/resolver and protocol clients),
configured `marker:*` / `fixture:*` taints, `parse_fallback`, `unindexed_*`, and unverified runtime
`dynamic:*` taints (including PEP 578 `subprocess.Popen`, `os.system`, `os.exec`, `os.spawn`,
`os.posix_spawn`, `os.fork`, `os.forkpty`, `os.kill`, `os.killpg`, `os.startfile`, `pty.spawn`,
`_winapi.CreateProcess`, `_posixsubprocess.fork_exec`, `webbrowser.open`, `socket.connect`,
`socket.bind`, `socket.sendto`, `socket.sendmsg`, `socket.getaddrinfo`, `socket.getnameinfo`,
`socket.gethostbyname`, `socket.gethostbyaddr`, `socket.getservbyname`, `socket.getservbyport`,
`socket.sethostname`, `urllib.Request`, `http.client.connect`, `http.client.send`,
`ftplib.*`/`smtplib.*`/`imaplib.*`/`poplib.*`/`nntplib.*`/`telnetlib.open`, `syslog.*`,
`fcntl.ioctl`, `ctypes.dlopen`/`dlsym`/`dlsym/handle`/`call_function` outside stdlib
`ctypes/__init__.py` initialization, and `winreg.*` key/value events) always remain
`tainted_always_run`.

The [0.7.0](changelog.md#070-2026-12-14) `[runner].follow_python_children`
option allows one [isolated Python child](tia.md#isolated-python-children)
to supply a complete input receipt. Only the matching launch events can be
cleared. The command source and all its observed files participate in the
cache key. A new launch is required if their contents change.

With verified symbol tracing, a direct `inspect.signature(function, eval_str=True)` call can
reuse a passing result when a reviewed CPython 3.12 implementation reads already resolved
annotations from a plain Python function in the checkout. The trace records the inspected
function's source as a raw dependency, including edits that only change annotations.
String annotations, wrapped callables, and other unverified calls use ordinary reflective
tracing.

!!! note "Resolved annotations in 0.6.0"
    The resolved annotation check covers classes with native metaclass lookup and the
    standard `__class__` descriptor, plus exact `types.GenericAlias` and `types.UnionType`
    objects. Overridden attribute lookups retain the reflection taint.
    [Issue #301](https://github.com/dariuszpanas/pyrn/issues/301)

!!! note "pytest-timeout timers in 0.6.0"
    The stock pytest-timeout 2.4.0 timer can stay active during a checked signature read.
    The worker verifies that the timer is the only background Python thread and that it
    stays in the same native lock wait from before the call through its return.
    Custom timer callbacks and unobserved returns retain the reflection taint.
    [Issue #297](https://github.com/dariuszpanas/pyrn/issues/297)

!!! note "Trio workers in 0.6.0"
    Collection can reuse the same resolved signature read with verified Trio 0.32.0 workers
    parked on native locks. The worker observes each lock invocation before it blocks and
    requires the same invocations through signature return. A worker that wakes and parks
    again, an unobserved thread, or a changed monitoring callback retains the reflection
    taint. [Issue #317](https://github.com/dariuszpanas/pyrn/issues/317)

    On the reviewed CPython 3.12 build, a dependency such as `method = service.read`
    can also qualify when a framework calls `inspect.signature(method, eval_str=True)`.
    Verify checks the underlying Python function without looking up the method a second
    time on the instance. It also handles bound class methods and an exact
    `functools.partial` that supplies one immutable positional argument to a function
    or bound method. Annotations must already be resolved, even on the receiver and
    any argument omitted from the returned signature.

    The trace retains the underlying function's source. Verify checks a method's binding
    through signature return in a single-threaded worker or during collection with
    observed Trio waits. A changed helper, garbage collection during the method check,
    or a custom signal handler keeps the call reflective.

    Signatures with a custom tuple subclass for positional defaults or a `dict` subclass
    for the function's `__dict__` retain the reflection taint. The worker avoids calling
    a custom `items()` method while checking for signature overrides.

    Checked signatures, type evaluation calls, and boot-time dataclass field reads retain the
    reflection taint when the garbage collection callback list captured at worker startup
    contains a callback. [Signature and typing callbacks](https://github.com/dariuszpanas/pyrn/issues/375)
    · [Dataclass callbacks](https://github.com/dariuszpanas/pyrn/issues/383)

!!! note "Type evaluation in 0.6.0"
    Verify symbol tracing can accept a direct call to CPython 3.12's `typing._eval_type`
    or a verified forwarding call when the evaluator returns the original, already resolved
    class. The worker checks the call instructions and live bindings, including each traced
    line of a multiline call. Imported code and any other observed inputs remain cache
    dependencies. Forward references, aliases that require evaluation, and calls with
    missing evidence keep the ordinary reflection taint.
    [Issue #292](https://github.com/dariuszpanas/pyrn/issues/292)

    This includes the three-argument form used by Pydantic v1 after
    `from typing import _eval_type`. For `value = _eval_type(value, base_globals, None)`,
    both the imported name and `typing._eval_type` must still refer to the reviewed
    evaluator with its original defaults. A forward reference in the same loop still
    requires execution. [Issue #312](https://github.com/dariuszpanas/pyrn/issues/312)

    Some compatibility modules assign `get_type_hints` to another name on older
    Python versions and define a wrapper under that name on newer versions. A
    single-threaded CPython 3.12 worker can verify a simple `sys.version_info`
    branch by observing the definition and checking the bound function when the
    module finishes importing. All cases must have matching evidence for the
    current source. Executing the assignment, calling the wrapper, reloading
    the module or losing coverage keeps the affected test out of the cache.

    The resolved class can use a metaclass with native lookup and the standard
    `__class__` descriptor. Custom lookup keeps the reflection taint.
    [Issue #302](https://github.com/dariuszpanas/pyrn/issues/302)

!!! note "Type membership checks in 0.6.0"
    Verify with symbol tracing can reuse passing results when CPython 3.12 confirms that a
    module-level set containing `types.CodeType` or `types.FunctionType` is read only for
    type membership, or that a tuple containing either constructor type is passed to native
    `isinstance`. The worker checks the live initializer, type identities, and consumer
    instructions. Imports used to build the registry remain ordinary cache dependencies.

    Registry exports, namespace escapes, detected repository exit hooks, and incomplete
    verification retain conservative cache behavior. Once a worker verifies a registry,
    observed direct code and function construction adds a runtime taint. Each reflective
    expression uses its own verification rules.
    [Issue #276](https://github.com/dariuszpanas/pyrn/issues/276)

Tests carrying the collected pytest `hypothesis` marker or the callable attribute
`is_hypothesis_test = True` emit `dynamic:hypothesis` and always run. The tracers inspect the
already collected callable without resolving properties or evaluating marker truthiness.
Non-boolean marker values and unrecognized collected callables also stay uncached, with
`dynamic:hypothesis_marker_unverified`. An unset marker or explicit `False` leaves ordinary
test functions eligible for caching.

On POSIX CPython 3.12, a module assignment of `os.path.abspath(os.getcwd())` can become
cacheable after the worker verifies the frozen standard-library functions, their live
bindings, and the working directory at the assignment. These results are keyed to the
checkout location.

!!! note "Flask root paths in 0.6.0"
    Verify can reuse results from the loaded-module branch in Flask's `get_root_path` in
    single-threaded workers on the reviewed CPython 3.12 path. The module's absolute
    `__file__` must match a live caller's indexed source. The worker verifies the stock path
    functions through return, records the source dependency, and scopes the result to the
    checkout location. Loader
    discovery and changed module paths retain the reflection taint.
    [Issue #398](https://github.com/dariuszpanas/pyrn/issues/398)

!!! note "Local path aliases in 0.6.0"
    The parser tracks inferred path-object aliases within the assigning function. A local name
    reused in a sibling function can qualify for Verify cache reuse. Assignments through
    `global` and `nonlocal` declarations retain conservative filesystem escape tracking.

    On native Windows CPython 3.12, the same module assignment can qualify when the
    working directory matches the checkout's drive-qualified path. The worker verifies the
    frozen standard-library code, live native function bindings, and that both Windows
    path operations preserve the checkout path. Other path shapes and rebound functions
    carry a reflective taint.
    [Windows path normalization](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfullpathnamew)

!!! note "Imported function aliases in 0.6.0"
    On CPython 3.12, Verify tracing can distinguish a module assignment such as
    `alias = imported_module.helper` from a call to a reflective helper. Reuse requires a
    verified binding to the original Python function and a complete symbol trace with no call
    to that function. Missing evidence or a replacement callable keeps the conservative
    reflection checks. [Issue #282](https://github.com/dariuszpanas/pyrn/issues/282)

!!! note "Dataclass field lookups in 0.6.0"
    CPython 3.12 workers can verify boot-time `getattr(receiver, field.name)` assignments
    inside a dataclass's `__post_init__`. The guard checks the built-in lookup, an ordinary
    instance dictionary, and an existing integer field on a class defined in the same module.
    Custom lookup, missing evidence, and cases that call the method during the test retain
    the conservative reflection checks. [Issue #279](https://github.com/dariuszpanas/pyrn/issues/279)

Namespace access inside a Python file read solely as data—or inside a verified unexecuted
`if ... and __name__ == "__main__":` body (while any preceding guard operand is still analyzed at
import time)—does not activate this policy.
Importing a namespace container or inspector under an alias has the same effect as reading its
attribute, including relative imports and re-exports. Module lookup through `sys.modules` (with
module or member aliases) and `inspect.getmodule` also uses this conservative policy. Ordinary
module attributes, such as `sys.version`, keep normal symbol-level precision.
The `modules` attribute and imported member name are conservatively treated as possible namespace
registries without relying on receiver spelling. This also disables passing-result caching for
application APIs such as a model's `.modules()` method; proving those receivers safe is outside the
current analysis. This tradeoff keeps renamed or re-exported module registries from escaping detection.

Generic function, class, and type-alias bounds, constraints, and PEP 696 defaults (`default`)—as
well as PEP 750 template string (`t"..."`) interpolations and format specs—participate in symbol
references. Environment and repository asset reads inside those expressions also enter dependency
analysis, including when a bound or default is evaluated later through `__bound__` or `__default__`.
The input visitors also traverse class keyword values (including `metaclass`), function headers,
match-pattern expressions, exception types, and assignment targets in loops and context managers.
Namespace, environment, and asset observations in these positions receive the same treatment as
ordinary expression statements. Bindings that can shadow a namespace builtin disable the constant
lookup proof, including wildcard imports, type parameters, and pattern or exception bindings.

Non-Python repository files read by tests or imported modules—including root-level files such as `VERSION`, `config.ini`, `schema.sql`, `README.md`, templates (including compiled Jinja2/Mako `.html` templates recorded in `executed_py_files`), non-ignored `.tmp` fixtures, `git add -f` force-tracked files, and oversized (`> 4 MiB`) or native/binary/archive assets (`.so`, `.so.*`, `.dll`, `.dylib`, `.pyd`, `.exe`, `.wasm`, `.whl`, `.jar`, etc., fingerprinted via 64 KiB streaming BLAKE3 without holding raw bytes in RAM)—enter component 6 (`pyrn.closure.v1`) via their raw BLAKE3 blob digests (`pyrn.blob.raw.v1`) whenever they are linked either statically (`RepoAssetLiteral` / `RepoAssetDirPrefix`) or dynamically through PEP 578 `sys.addaudithook` (`DynamicTraceAsset` in `read_assets` / `listed_dirs`). Editing any such file immediately invalidates the cache key of every test that reads it. When a test executes an unindexed Python file (`unindexed_executed_py_file:<path>`, such as gitignored generated code), executes or reads through a repo-interior or out-of-repo symlink (preserving lexical paths and emitting `dynamic:symlink_code` / `dynamic:symlink_read`, including `__editable__.*` symlinks, while pure repo-root aliases where `raw_lex_rel == real_rel` stay untainted), references an unindexed repository asset (`unindexed_closure_dep:<path>`), or reads a non-benign external file outside the repository (including `<venv>/src/` editable VCS checkouts, `dynamic:external_file_read`), `pyrn` taints the test and fails closed rather than serving a stale passing cache entry.

### Workspace edits during execution

!!! note "Edits during a cached run in 0.6.0"
    Cached runs recheck the indexed worktree after execution. A detected edit suppresses
    cache entries and reusable trace writes from that run. Hypothesis's default and
    configured runtime storage can change during a run, as can SQLite's shared-memory read
    bookkeeping for a connection that already prevents caching. Files read as inputs remain
    subject to the recheck. If the run reused a passing or empty-collection entry, or used
    impact selection, it reports an error so a retry can select tests from the current inputs.
    File version changes also invalidate mirrored Python
    bytecode and resident daemon imports, including edits followed by a restore. The first run
    after upgrading seeds fresh entries under a new cache partition. Restart any daemon that
    predates this change to use the updated file version checks. [0.6.0 release notes](changelog.md#060-2026-12-12)
    · [Concurrent dependency edit](https://github.com/dariuszpanas/pyrn/issues/315)

### Runtime environment, marker, and keyword isolation (`cas_env_fp`)

For `--daemon --cache`, the client resolves the daemon's attested startup contract (`-m`, `-c`,
`-- <extra_pytest_args>`, and `daemon_runtime_env_fp` from `DaemonResponse::Status`) before
lookup and hashes that effective configuration into `cas_env_fp`. An omitted `-m` or `-c`
inherits the daemon's startup default (`-m ""` clears `-m`, and nonempty `-m` or `-c` overrides
it), while client `--` passthrough arguments append after daemon startup `--` arguments instead
of overwriting them. Pre-daemon zero-RPC CAS short-circuits require `daemon_runtime_env_fp`
parity, and the daemon attests its executed contract and `daemon_runtime_env_fp` on every
`RunReport` (falling back to a full uncached pass on runtime-fingerprint mismatch and aborting
if the startup contract changed mid-flight). Daemons from older versions still execute tests,
but CAS is disabled until they are restarted. The `pyrn.cas-env.v4` version invalidates
historical entries that could contain only a passing filtered subset of a test family or omit authoritative `--base` configuration snapshots.
The Hypothesis tracing policy also changes the runtime fingerprint, so cached passes from before
the policy are skipped when first running the updated version.

The worker grouping rules in 0.6.0 also change the runtime fingerprint. The first run
after upgrading computes fresh results for the new schedule.

When `pyrn run --cache` runs, `pyrn-runner` computes a portable interpreter and runtime fingerprint (`pyrn.runtime-env.v2` covering the resolved interpreter binary, stdlib, `site-packages` code/extensions/metadata and non-`.py` package data files up to `4 MiB`, `[pytest11]` entry points, user-site, `.pth`/editable targets and their non-`.py` package data files up to `4 MiB` including `<venv>/src/`, `PYTHONPATH`, unregistered `pythonpath`/`PYTHONPATH`/`.pth` subdirectories, active or authoritative `--base` pytest config files including `-c` / `-o pythonpath=...` from sanitized `PYTEST_ADDOPTS`, sanitized `PYTEST_ADDOPTS` tokens, and extra pytest arguments) and folds it with `env_fingerprint`, authoritative `--base` configuration digests (`pyrn.auth-root-cfg.v1`), `-m <markers>`, and `-k <keyword>` into `cas_env_fp` (`pyrn.cas-env.v5`):

- **Python startup imports** can read project inputs before tracing starts. When the
  interpreter can load `sitecustomize` or `usercustomize`, pyrn includes all indexed project
  files in the runtime fingerprint. Changing one of those files invalidates cached results
  even if the tests never read it directly. Search-path archives and executable editable
  finders are treated conservatively because they can also expose a startup customization.
  The same fingerprint includes indexed files when an explicit Python search path
  can provide pytest before tracing.
  An audit hook records checkout data files opened during the initial pytest imports.
  When a dependency opens an existing project file, a warm daemon retires that worker
  before the next request so it can load the current value.
  Checkout files opened by external plugins during pytest startup are dependencies of every
  test on the worker, since they can affect the state shared by those tests.
  If startup tried to read an absent optional file, pyrn checks that the file is still absent
  before reusing those results. A daemon reloads its workers when such a file appears.
- **External pytest hooks** can retain data in plugin state across work units.
  When pyrn observes a startup or collection hook open a checkout file or scan a
  checkout directory, it keeps the dependency for later tests on the same worker.
  For example, a plugin can use `os.scandir("data")` to save a file's size in
  `pytestconfig`. Editing that file can invalidate the result even if the directory
  still contains the same names. An ambiguous scan such as `tests/../data` prevents
  reuse. A warm daemon retires workers that retain these scans before the next request.
  On CPython 3.12.15, pyrn distinguishes Pluggy's standard entry point discovery from
  a hook's own scan of the checkout root. The environment fingerprint includes root
  distribution names and their `entry_points.txt` files, including Git-ignored metadata.
  The first run after upgrading rebuilds cache entries that could lack this evidence.
  [Plugin directory reads](https://github.com/dariuszpanas/pyrn/issues/442)
- **Zero-subprocess fast path + WindowsApps / `uv venv` fallback**: Normal interpreters are fingerprinted purely via filesystem inspection (and Python version metadata is resolved without spawning a subprocess via `pyvenv.cfg` + cached probes). When the interpreter or `pyvenv.cfg` `home` is a Windows Store `WindowsApps` `AppExecAlias` stub or lacks a static stdlib directory (such as `uv venv`), `pyrn` falls back to a cached isolated UTF-8 probe (`-I -S -X utf8`) to resolve real `base_prefix`, stdlib, binaries/DLLs, and user-site while remaining fail-closed if no valid stdlib or real base binary can be fingerprinted.
- **Stat-cached parallel directory walks**: On Unix, `env_fp` uses an atomic, BLAKE3-verified binary stat cache (`PYRNFP02`, overridable via `PYRN_ENV_FP_CACHE_DIR`, with an in-process mirror, 2-second `mtime`/`ctime` recency guards, and `size`, `mtime_ns`, `ctime_ns`, `dev`, `ino` verification). On Windows, `env_fp` uses parallel reusable-buffer BLAKE3 content hashing. The metadata available to Rust exposes file creation time, so the fingerprint reads file contents to detect in-place edits.
- **Fail-closed diagnostics**: Unresolvable environments fail closed by emitting a diagnostic warning on `stderr` and disabling CAS reads and seeding.

### Monotonic cross-tier dual-seeding

A verified passing cold run at a stronger confidence tier (`full` > `transitive` > `strict`) automatically seeds cache entries for strictly weaker tiers as well (`FullVerified` seeds `TransitiveImpacted` and `StrictImpacted`; `TransitiveImpacted` seeds `StrictImpacted`). PR runs using `--tier strict --tia --cache` can therefore serve hits from a `main`-seeded `--tier full --cache` database, while weaker tiers never satisfy stronger-tier lookups.

### Fail-closed empty-collection caching (`collection_empty_cache`)

Under selector-filtered runs (for example `-m "not slow and not postgresql"`), pure-static test files that cleanly collect zero items are cached in `collection_empty_cache` (`pyrn.collection-key.v3`, hashed over the file's static collection/import closure and `collection_env_fp`, which incorporates `cas_env_fp` and sanitized `PYTEST_ADDOPTS`) so repeat runs skip importing those modules while preserving exact `deselected` counts and `--fail-on-empty` exit-code parity. Empty-collection caching fails closed whenever a module or ancestor `conftest.py` has non-static import-time behavior, unallowlisted pytest startup or collection hooks are active (opt in verified repo hooks via `[runner].pure_collection_hooks`), dynamic non-conftest plugins are registered, `PYTHONHASHSEED` is non-numeric, or inherited/nested/explicit pytest config or collection-altering `addopts` / `PYTEST_ADDOPTS` overrides are present. Warm `--daemon` runs never seed `collection_empty_cache`.

## SQLite WAL storage and concurrency

`CasTestCache` stores rows in SQLite with multi-process ACID settings:

- **Cross-worktree and shared `--cache-dir` CAS layout**:
  - When `--cache-dir` / `PYRN_CACHE_DIR` is specified explicitly, `cas_cache.sqlite3` is stored at `<cache_dir>/<role>/cas_cache.sqlite3` so separate `git clone` checkouts, CI runner workspaces, and linked worktrees sharing `--cache-dir` hit the same content-addressed SQLite database (partitioned inside SQLite by `(role, pyrn.project-fp.v1, env_fingerprint, cache_key)`).
  - Under the default OS-temp cache root (`<OS temp>/pyrn-<uid>` on POSIX, `<OS temp>/pyrn-cache` on Windows), Git repositories and linked `git worktree`s share `<cache_dir>/<role>/shared-cas/<16-hex-blake3(git_common_dir, repo_subdir_prefix)>/cas_cache.sqlite3` automatically (falling back to `<cache_dir>/<role>/<project_fp>/cas_cache.sqlite3` outside Git).
  - Per-worktree mutable state (`daemon.json`, `last_failed.json`, `timings.json` exposed via `DoctorReport.timings_path`, `sqlite_template_v3_*.sqlite3`, and local `dynamic_traces.json`) always stays isolated under `<cache_dir>/<role>/<project_fp>/`, while a non-destructive merged `dynamic_traces_<fp>.json` snapshot alongside `cas_cache.sqlite3` seeds dynamic trace closures into fresh worktrees and CI restores (and is cleaned alongside SQLite files by `pyrn cache clear`).
  - Tests whose AST, active/autouse fixtures (`request`, `pytestconfig`, `recwarn`, `caplog`, `doctest_namespace`), or transitive module/symbol closure observe checkout-location state (`__file__`, `__path__`, `os.getcwd()`, `Path.resolve()`, `sys.path`, `traceback`, `inspect`, or bare module `__repr__`) automatically mix the canonical checkout directory into their CAS `cache_key` (`pyrn.checkout-scoped-key.v1`), preserving 100% single-checkout CAS hits without serving stale passes across differently located worktrees.
- **SQLite pragmas, lock-free reads, and corrupt-DB auto-recovery**: `journal_mode = WAL`, `synchronous = NORMAL`, `busy_timeout = 5000` (5 seconds). `lookup_passing_hits` executes lock-free read-only chunked `IN (...)` queries without taking synchronous write locks (intentionally skipping `UPDATE test_cache SET hit_count = ...` to avoid serializing warm readers, so `pyrn cache status` prints `Cache hits: not tracked (read-only lock-free CAS lookups)` while JSON `stats` sets `"hits_tracked": false` and keeps `stats.total_hits` as `0` unless rows hold pre-existing counts; `Empty-collect` still increments `collection_empty_cache.hit_count`), and `CasTestCache::open` automatically detects `SQLITE_NOTADB` / `SQLITE_CORRUPT`, quarantines the corrupt DB + `-wal`/`-shm` sidecars with a `stderr` warning, and recreates a clean cache database.
- **Schema**:

```sql
CREATE TABLE IF NOT EXISTS test_cache (
    role TEXT NOT NULL,
    project_fp TEXT NOT NULL,
    env_fingerprint TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    nodeid TEXT NOT NULL,
    outcome TEXT NOT NULL,
    duration_ms REAL NOT NULL,
    commit_sha TEXT NOT NULL,
    witness_128b TEXT NOT NULL,
    confidence_tier TEXT NOT NULL,
    created_at_epoch_s INTEGER NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (role, project_fp, env_fingerprint, cache_key)
);
```

Additional indexes (`idx_test_cache_nodeid` on `(role, project_fp, nodeid)` and `idx_test_cache_created` on `(created_at_epoch_s)`) keep lookups and age-based pruning fast. Inside each SQLite row, `project_fp` is the 64-hex `pyrn.project-fp.v1` digest of `(source_roots, raw hashes of pyproject.toml / pytest.toml / .pytest.toml / pytest.ini / .pytest.ini / tox.ini / setup.cfg)`—also free of absolute paths.

## `SlotRole` isolation (`agent` vs `verify`)

`SlotRole` segregates interactive development runs (`agent`, default) from clean CI/verification runs (`verify`):

1. **Filesystem segregation**: `CacheLayout::prepare` places `agent` and `verify` under separate subdirectories (`<cache_dir>/agent/...` vs `<cache_dir>/verify/...`), giving each role its own `cas_cache.sqlite3`, `daemon.json`, `timings.json`, and `dynamic_traces.json`.
2. **Primary-key segregation**: `role` is the leading column of `test_cache`'s `PRIMARY KEY (role, project_fp, env_fingerprint, cache_key)`, so even if an embedder shares one SQLite database across roles, `agent` entries can never be returned to a `verify` lookup.

## `CacheSafety` classification

Every discovered test node is classified into one of three `CacheSafety` states:

| Classification | Condition | Caching behavior |
| --- | --- | --- |
| `deterministic_cacheable` | No static or dynamic taint; no test-specific `os.environ` reads beyond allowlisted prefixes. | Eligible for CAS lookup and seeding. |
| `env_dependent_cacheable` | No static or dynamic taint; reads specific `env_keys` observed statically (`os.getenv`, `os.environ[...]`) or dynamically (`os.environ` proxy). | Eligible for CAS lookup and seeding; all `env_keys` (`SET:<val>` or `UNSET`) are hashed into `cache_key`. |
| `tainted_always_run` | One or more static or dynamic taint reasons present. | **Never cached and never served from cache.** Always executes when selected. |

### Exact taint triggers

A test is marked `tainted_always_run` if **any** of the following apply:

- **Configured markers (`marker:<name>`)**: any marker listed in `tainted_markers` in `.pyrn.toml` or `[tool.pyrn]` (default `[]`), whether applied directly, via aliased `from pytest import mark`, inherited from a base `TestCase` class, attached to a transitive fixture, or observed in dynamic traces.
- **Configured fixtures (`fixture:<name>`)**: any fixture listed in `tainted_fixtures` in `.pyrn.toml` or `[tool.pyrn]` (default `["live_server"]`), whether requested directly, transitively through intermediate fixtures, via `autouse=True`, or via dynamic `request.getfixturevalue(...)` traces.
- **Static calls (`call:<callee>`)**: `subprocess.run`, `subprocess.Popen`, `subprocess.call`, `subprocess.check_output`, `subprocess.check_call`, `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `pty.spawn`, `create_subprocess_exec`, `create_subprocess_shell` (propagated across module-level preambles, fixture bodies, `TestCase` methods, and symbol-scoped helper closures; bodies guarded by unshadowed `if ... and __name__ == "__main__":` are excluded while preceding guard expressions remain checked). Calls audited via PEP 578 `subprocess.Popen` (`subprocess.*`, `Popen`, `os.popen`, `create_subprocess_*`) may be cleared by an exact per-test verified PEP 669 + PEP 578 trace with zero runtime taints; `os.system`, `os.exec*`, `os.spawn*`, and `pty.spawn` always stay tainted.
- **Static network calls (`network:<callee>`)**: `socket.create_connection`, `urllib.request.urlopen`, `requests.get`, `requests.post`, `requests.put`, `requests.delete`, `requests.patch`, `requests.request`, `httpx.get`, `httpx.post` (propagated across module-level preambles, fixture bodies, and symbol-scoped helper closures; always stay tainted because offline DNS failures emit `socket.getaddrinfo` before `socket.connect`).
- **Parse fallback (`parse_fallback`)**: AST parsing failed for the test file or a reachable dependency (never exempted by `--exempt-dynamic-import` or verified traces).
- **Unresolved namespace (`unresolved_namespace:<path>`)**: an execution-reachable dependency performs non-constant reflective access (when not exempted via `--exempt-dynamic-import` and without an exact per-test verified PEP 669 + PEP 578 trace). A narrower initializer closure requires the verified preamble trace described above.
- **Dynamic audit hooks**: `dynamic:subprocess.Popen`, `dynamic:socket.connect` (exempting CPython stdlib `socketpair` / `_fallback_socketpair` / `_make_self_pipe` loopback setup used by Windows `asyncio` while keeping user sockets tainted), and `dynamic:external_file_read` (reading a non-benign file outside the repository, including `<venv>/src/` editable VCS checkouts) captured by PEP 578 `sys.addaudithook` across test execution, boot/collection, and imported non-test modules cached in `sys.modules` across persistent worker units.
- **Bulk or non-UTF-8 `os.environ` access (`dynamic:environ_iter`, `dynamic:environ_bytes`)**: iterating or snapshotting `os.environ` / `os.environb` (`for k in os.environ`, `os.environ.keys()`, `os.environ.items()`, `dict(os.environ)`, `os.environ.copy()`, while exempting `unittest.mock.patch.dict` save/restore bookkeeping) or looking up non-UTF-8 byte keys on `os.environb`.
- **Repo-interior and out-of-repo symlinks (`dynamic:symlink_code`, `dynamic:symlink_read`)**: executing code or reading files through any repo-interior or out-of-repo symlink (including `__editable__.*` symlinks) preserves lexical paths and taints the test fail-closed so symlink retargeting never serves stale CAS hits; only pure repo-root aliases (`raw_lex_rel == real_rel`) stay untainted.
- **Unindexed closure or executed files (`unindexed_closure_dep:<path>`, `unindexed_executed_py_file:<path>`)**: a test's closure or runtime execution touches a path absent from both `py_files` and `raw_hashes` (such as gitignored generated Python code).
- **Untraced daemon history or missing `sys.monitoring` (`dynamic:daemon_untraced_imports`, `dynamic:sys_monitoring_unavailable`)**: a warm `--daemon` worker previously executed an untraced (`trace=False`) unit before a `--cache` run, or PEP 669 `sys.monitoring` was unavailable in the Python runtime (Python `< 3.12` or no free monitoring tool ID), blocking CAS seeding fail-closed with a warning.

## Sound seeding rules

`pyrn` enforces strict fail-safe guarantees when querying and seeding the cache:

1. **Passing-only lookups**: `CasTestCache::lookup_passing_hits` filters strictly on `outcome = 'passed'`.
2. **Passing-only family seeding**: `execute_unified_run` aggregates executed results by `base_nodeid` (stripping pytest `[param]` suffixes). A test family is seeded **only** when:
   - at least one variant executed and passed (`passed_n > 0`),
   - **zero** variants had any non-`passed` outcome (`failed`, `skipped`, `xfailed`, `xpassed`, `error`, `timed_out`, `crashed`, `flaky`),
   - the run did **not** abort early via `-x`/`--maxfail` or worker crash on that family and recorded zero session-teardown errors, and
   - neither static `CacheSafety` nor dynamic runtime traces recorded any taint for that `base_nodeid`.
   `CasTestCache::put_passing_batch` enforces `outcome == "passed"` as a second guard at the database layer. Because entries are keyed by static AST `base_nodeid`, both `test_cache` row counts and per-run `tests_cached` metrics count a `@pytest.mark.parametrize` test function as `1` entry / `1` cached hit rather than `N` expanded pytest items (keep this unit difference in mind when comparing `tests_cached` against expanded executed pytest item counts).
3. **Automatic dynamic trace verification** uses PEP 669, PEP 578 and `os.environ` tracing when `--cache` executes tests. Pyrn merges the observations into `<project_dir>/dynamic_traces.json` and updates cache keys before writing passing results to SQLite. A change to the recorded fixtures, markers, outcomes or monitoring guarantees can require a new dependency graph. Timing changes alone do not.

### When a parameter disappears

Suppose `test_value[a]` reads `a.txt` and `test_value[b]` reads `b.txt`.
You remove `b` and rerun the whole file. The local trace now contains only
`a`. In 0.6.0, Verify uses the merged observations to store the result,
so the next unchanged run can reuse it. Changing `a.txt` still runs the test.
When only part of a file runs, Pyrn keeps observations for cached siblings.

The source of the traces matters. By default, Verify also considers cases
known only to the shared cache. While that cache retains `b`, changing
`b.txt` can still cause a rerun. With `--trace-in` pointing at the updated
local trace, the dependency on `b.txt` is gone. If you supply a separate
trace file, refresh it before using it again.

### Reuse after pytest setup

In 0.6.0, a change to a dataclass method's final return expression can leave
an independent assertion eligible for reuse. This applies to one-shot
`pyrn run --role verify --tier strict --cache --trace-granularity symbol` on
CPython 3.12 with pytest 9.1.1. It requires an earlier passing run with complete
symbol and reflection traces in the same checkout. The optimization is disabled
for coverage, daemon runs, `--tia`, reruns and NDJSON streaming.

For example, a test that checks whether a module's version is a string can stay
cached when an unrelated lookup method starts uppercasing its return value.
The worker still runs collection and fixture setup. Immediately before pytest
would call the test, it checks the rewritten assertion, its bindings and the
current values against the saved pass. Only two forms qualify, both in plain
zero-argument tests. One checks that a module attribute is a string. The other
calls a helper that compares two string globals for equality.

A method call, a read of its source, a change elsewhere in the provider, or
missing evidence prevents this reuse. A fixture that changes the assertion's
inputs makes the body run. Pytest still runs teardown and reports any failure.
A reused assertion counts once as `cached` and may have nonzero setup, hook
and teardown times. Its partial trace cannot replace the earlier full trace.

On a parallel run, Verify can start one eligible group of tests early, before
imports from other groups affect what the worker can verify. If setup,
collection or an earlier import makes the evidence incomplete, pytest runs
the assertion. A problem discovered after a skip can still force a full rerun.

When Verify discards cached results and reruns the selection, the second
collection determines which passing cases appear in the report. A parameter
whose display name includes a memory address can change names between
processes. It counts once. Earlier failures and flaky results remain visible.
Worker statistics describe the final schedule. Elapsed time and restart counts
include both attempts.

## Negative skip-list guarantee and zero-worker cache hits

Rather than passing a positive allowlist of static AST nodeids to pytest (which would silently skip inherited `unittest.TestCase` methods or dynamically parametrized items), `pyrn` passes a **negative skip-list** (`exclude_nodeids_by_file`) containing only verified CAS hits.

Workers match exclusions by exact nodeid or base nodeid prefix before `[`. Other
tests proceed to execution, including any [checks after pytest setup](#reuse-after-pytest-setup).

A test file can bypass worker execution completely—allowing a **0-worker, sub-second run** (`mode = "cold+cas"` or `"warm-daemon+cas"`, `worker_limit_reason = "all_cached"`) when all selected files qualify—only if **all four** conditions hold:

1. `--cache` is enabled.
2. The file has at least one static AST test node and **100%** of its static AST test nodes hit CAS.
3. Static source inspection (`file_may_have_non_static_tests`) confirms the file contains no `pytest_generate_tests`, `pytest_pycollect_makeitem`, `def load_tests`, `TestSuite`, and no `class Test*(...)` inheriting from anything outside known pure base classes (`object`, `TestCase`, `SimpleTestCase`, `TransactionTestCase`, `LiveServerTestCase`, `unittest.TestCase`, `django.test.TestCase`, `django.test.SimpleTestCase`, `django.test.TransactionTestCase`).
4. Every dynamically observed base nodeid previously recorded for that file in `dynamic_traces.json` is present in the CAS hit set, and `--doctest-modules` is not active for doctest-bearing files.

If a file contains inherited mixins or dynamic test generators, `pyrn` still collects the file, skips only verified static hits via the negative skip-list, and executes all inherited or generated tests.

## When cache reads are skipped

`pyrn --cache` favors soundness over hit rate and intentionally skips reading from `CasTestCache` (or produces low hit counts) in several well-defined situations:

1. **Fail-closed `full_verified` TIA fallback (`bypass_cas_reads`)**: Whenever `pyrn run --tia --cache` escalates `effective_tier` to `full_verified` with one or more `full_fallback_reasons`—for example, an edit to an unmapped non-Python file under `unknown_path_policy = "full"`, a global trigger (`pyproject.toml`, `uv.lock`, `tests/conftest.py`, or `extra_full_triggers`), or a `git diff` failure on a shallow clone—`pyrn` sets `bypass_cas_reads = true`. Every selected test runs fresh so stale hits from before an untracked external change cannot mask regressions; verified passing results from the fresh run are still seeded back into CAS afterward.
2. **First run on changed files under `--tia --cache`**: By design, `--tia` narrows execution to only the tests whose dependency closure was touched by the current diff. Because those impacted tests now have new AST or closure digests, the **first** run on that revision is expected to show `0` (or very low) cache hits—even when the cache database is warm from `main`. Cache hits appear on repeat runs of unchanged impacted tests, subsequent commits touching disjoint modules, or worktree/branch switches whose closure digests already exist in CAS.
3. **Unfingerprinted or pre-3.12 runtime environment (fail-closed)**: If `compute_runtime_env_fingerprint` returns `None` (for example, `PYTHONHOME` is set, an executable `.pth` file is present, or the interpreter's stdlib/`site-packages` cannot be resolved) or the target interpreter is Python `< 3.12` (lacking PEP 669 `sys.monitoring`), `pyrn` prints a warning to `stderr` and disables both CAS reads and seeding for that run.
4. **Tainted tests or mismatched `SlotRole` / `--tier`**: Tests marked `tainted_always_run` never query or write CAS; `agent` entries never satisfy `--role verify` lookups; and weaker-tier entries (`strict`) never satisfy stronger-tier lookups (`transitive` or `full`).

### Inspecting why a fallback skipped cache reads

To see why a `--tia --cache` run escalated to `full_verified` and bypassed CAS reads:

- **Human `plan` output**: run `pyrn plan --repo . --base origin/main` and inspect the **`Fallback`** row in the summary panel, which prints every trigger in `full_fallback_reasons`.
- **JSON output**: run `pyrn plan --repo . --base origin/main --json` or `pyrn run --repo . --tia --base origin/main --cache --json` and inspect `impact.effective_tier` and `impact.full_fallback_reasons`.

## Managing the cache

```sh
# Inspect entry counts (including Empty-collect), distinct projects, and DB size (`stats` alias works too)
pyrn cache status --repo . --role agent
pyrn cache stats --repo . --role agent

# Remove entries older than 14 days across the cache DB
pyrn cache prune --repo . --role agent --max-age-days 14

# Clear every entry for the verify role
pyrn cache prune --repo . --role verify --max-age-days 0 --only-role

# Remove the SQLite CAS DB + WAL/SHM sidecars completely (recovers corrupt DBs too)
pyrn cache clear --repo . --role agent
```

See [`pyrn cache`](commands.md#pyrn-cache) for exact flags and JSON output schemas, and [CI adoption](ci-adoption.md) for cross-job cache sharing patterns.
