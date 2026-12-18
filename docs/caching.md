# Content-addressed caching

`pyrn run --cache` provides **experimental, best-effort** reuse of passing test results through
a multi-process SQLite WAL cache (`CasTestCache`). Entries use domain-separated BLAKE3 closure
digests (`pyrn.test-key.v3`). Tests that observe checkout location include a digest of the
checkout path in their keys.

!!! warning "Experimental, best-effort result reuse"
    Strict result caching (`--cache`) is **experimental and best-effort** and favors soundness
    over hit rate. PyRN intentionally declines reuse and executes affected tests whenever a suite
    mutates pytest plugins dynamically, reads `os.getcwd()` or `os.environ` at startup, or relies
    on hooks/plugins that require session finalization across the complete selection. Keep
    `--cache` opt-in for repeated runs in controlled suites, and run `pyrn run` without `--cache`
    whenever you want a guaranteed fresh execution.

## When to enable caching

!!! note "New in 0.8.0"
    The call-based observer and `no_cache` marker ship in PyRN 0.8.0.

!!! note "Improved in 0.8.1"
    PyRN 0.8.1 disarms or skips `sys.monitoring.events.CALL` overhead during
    Django `create_without_template()` migrations, statically tainted tests,
    and cache-blocked `--tia --cache` runs (preserving SQLite migration
    templates), skips redundant warm trace rebuilds and rewrites when all
    traces are unchanged `call_monitoring_skipped` entries, and activates the
    file-backed `skip-monitoring` boot fast path in workers.

A normal `pyrn run` executes the selected tests. Enable result reuse with
`pyrn run --cache` for repeated runs in a controlled environment. PyRN combines
a static dependency graph with observations of Python calls, imports, file and
directory reads, and environment keys. The worker uses `sys.monitoring`. If all usable
monitoring slots are occupied, PyRN runs the tests without reuse. Previously
stored results are isolated from the new observer by a runtime fingerprint change.

When tests share a memoized helper, later callers can depend on a file or
environment variable that only the first caller read. PyRN carries those
observations forward for tracked calls. When a dependency checks file
metadata indirectly and PyRN cannot identify a precise input, it can
rerun the affected tests even on an unchanged checkout.

Use this marker for live databases, external services, time-dependent behavior,
native code with hidden inputs, or other tests whose inputs cannot be recorded.

```python
import pytest


@pytest.mark.no_cache
def test_remote_status(client):
    assert client.status() == "ready"
```

PyRN registers the marker even with strict marker checking. If you also run
pytest directly with strict markers, declare `no_cache` in your pytest
configuration. The marker controls result reuse for selected tests. It does
not force impact selection. For an independent check of the whole suite,
run without `--cache` or `--tia` in a clean process.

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

A finish hook that only prints the collected IDs can run on each batch.
PyRN keeps impact selection and result caching available for verified
local effects. A test that reads a reporter’s suite counter, or a hook
that asserts the total number of items, needs the complete selection.

When a collection hook needs the complete inventory, PyRN bypasses
cached results and runs the full selection even with `--tia`. A partial hit could change the items pytest passes to the
hook. Each worker collects the full selection before running its share of
the files. Explicit test IDs limit what the hook sees. A retry preserves
that selection while running only the failures. PyRN checks that workers
agree on the selected tests and their owners. A disagreement fails the run.

Files sharing package fixtures or a named worker group stay together.
A cache miss can require other members to run again. When a hook assigns
groups during full collection, workers agree on group membership before
sharing work. Stepwise runs still need one worker.

When PyRN traces only to populate the cache, it stops tracing as soon as
a plugin change rules out storing results. A change on one worker also
stops tracing on its peers as they reach test boundaries. If startup code
iterates the entire environment, only that worker skips detailed tracing.
It records `dynamic:environ_iter` and `dynamic:seed_trace_omitted` for
each executed item, so impact selection rechecks it even on a clean diff.

PyRN can also skip tracing on
a fresh run if every selected test depends directly on a module-level
working-directory lookup that prevents reuse. Mixed selections still
capture inputs for eligible tests. Explicit trace requests and impact
selection keep their usual input checks.

If you see `dynamic:opaque_native_import_callback`, a native callback during
an import could have read an input PyRN cannot verify. The affected tests
run again. An unchanged working tree alone cannot establish a cache hit.

For a project with a `[project]` table outside a configured workspace,
the runner can ignore standalone formatting and type-checker tables such
as `[tool.ruff]` in the default cache key. A test that reads
`pyproject.toml` still depends on its contents. Pytest options, their order,
and changes to editable import mappings can invalidate cached results.
An editable installer that runs unrecognized startup code may require a
broader check of the checkout.

!!! note "Package initializer hooks in 0.6.0"
    Passing results for a package with initializer hooks are reused together. The keys
    include the selected files and the dependency keys of all their tests. A miss in
    one file reruns the selected tests in the package. An explicit node ID runs the
    package selection without result reuse, and independent files keep their own cache hits.
    Impact analysis includes the other eligible files when it selects a package member.
    [Issue #334](https://github.com/dariuszpanas/pyrn/issues/334)

!!! note "Session completion hooks"
    An installed plugin can require all selected tests to run even when its
    reporting is disabled. For example, PyRN 0.8.0 runs the tests
    with inline-snapshot 0.37.0 even with `--inline-snapshot=disable`. The
    interpreter-specific shortcut from 0.6.0 has been removed.

An imported dependency can choose a default based on whether a file exists,
without opening it. PyRN checks common Python metadata calls such as
`Path.is_file()` and `os.stat()` in dependencies. If it cannot validate the
observed metadata on a later request, the affected tests run again.

!!! note "Restoring a pytest plugin"
    A fixture that unregisters pytest's logging plugin and registers it again
    during teardown still triggers the dynamic registration safeguard.
    PyRN reruns any provisional hits and skips storing results for the run.

!!! note "Interpreter paths"
    Tests that read `sys.prefix` directly or through `os.path.abspath(sys.prefix)`
    run again even when the interpreter has not moved. A shared import that reads
    the prefix can affect several tests. Tests independent of the installation
    path can still reuse passing results across equivalent environments.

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

Import machinery and libraries can memoize directory lookups and other
    state across test functions. The observer cannot reconstruct a read that
    took place outside the captured lifetime. Mark affected consumers
    `no_cache` or verify them in a fresh process.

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
- **CLI / runner storage partition (`test_cache.env_fingerprint` -> `pyrn.cas-env.v6`)**: computed by `pyrn-runner` when querying or seeding `CasTestCache`, combining `pyrn.env-fp.v1` with `pyrn.runtime-env.v2` (resolved Python binary, stdlib, `site-packages` modules/extensions/metadata/package data, `[pytest11]` entry points, `.pth`/editable targets, `PYTHONPATH`, runtime Python/pytest/coverage env vars, explicit or authoritative `--base` pytest config files, sanitized `PYTEST_ADDOPTS`, and `--` extra pytest args), authoritative `--base` configuration digests (`pyrn.auth-root-cfg.v1`), plus `-m <markers>` and `-k <keyword>`.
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

Dynamic imports, computed attribute names and annotation evaluators can
depend on code that never appears as a function call. The static graph retains
broad dependencies for unresolved namespaces. The worker records function
entries and observed inputs. It no longer compares interpreter bytecode
against a table of known instruction sequences. As a result, a reflective
helper can cause additional tests to run even on an unchanged checkout.

Check the affected tests and cache counts after editing a dependency. When
behavior depends on unobservable state, use `no_cache` or run without caching.

### Plugin inputs and bytecode

An installed plugin can read a setting before collection. When a plugin can
load and no matching local runtime baseline exists, `pyrn run --tia` runs the
suite even with an empty Git diff. A complete successful `--cache` run can
establish that baseline. A static `pyrn plan --base HEAD` has no runtime
baseline. It selects the full suite when Django settings, explicit plugins
or an inspected environment indicate possible hooks. Use `--python` to
identify the environment for a plan. PyRN inspects it without starting it.
An explicit `--changed` list describes source changes only.

An ignored file can appear or change size without a Git diff. When
PyRN cannot verify the input to an existence or metadata check, impact
selection keeps the affected tests. For example, a helper calling
`Path(name).exists()` may require a rerun even after a successful cache
seed.

The new cache partition discards passes recorded before these checks.
PyRN checks source hashes before reusing its mirrored installed-package
bytecode. This protects against replacing a module with one of the same
size and timestamp. The interpreter's own bytecode caches follow Python's
normal rules. Set `PYTHONDONTWRITEBYTECODE=1` to disable bytecode writes.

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

When `pyrn run --cache` runs, `pyrn-runner` computes a portable interpreter and runtime fingerprint (`pyrn.runtime-env.v2` covering the resolved interpreter binary, stdlib, `site-packages` code/extensions/metadata and non-`.py` package data files up to `4 MiB`, `[pytest11]` entry points, user-site, `.pth`/editable targets and their non-`.py` package data files up to `4 MiB` including `<venv>/src/`, `PYTHONPATH`, unregistered `pythonpath`/`PYTHONPATH`/`.pth` subdirectories, active or authoritative `--base` pytest config files including `-c` / `-o pythonpath=...` from sanitized `PYTEST_ADDOPTS`, sanitized `PYTEST_ADDOPTS` tokens, and extra pytest arguments) and folds it with `env_fingerprint`, authoritative `--base` configuration digests (`pyrn.auth-root-cfg.v1`), `-m <markers>`, and `-k <keyword>` into `cas_env_fp` (`pyrn.cas-env.v6`):

- **Python startup imports** can read project inputs before tracing starts. When the
  interpreter can load `sitecustomize` or `usercustomize`, pyrn includes all indexed project
  files in the runtime fingerprint. Changing one of those files invalidates cached results
  even if the tests never read it directly. Search-path archives and unknown editable
  finders can also expose a startup customization. For a setuptools editable install
  with a verified mapping to regular packages in the checkout, changing unrelated
  documentation can preserve cache hits. Changes to an imported package, distribution
  metadata or the finder itself still invalidate dependent entries. Namespace packages
  and unrecognized hooks retain broader invalidation.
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
Custom startup code and import hooks can require broader invalidation.

- **Zero-subprocess fast path + WindowsApps / `uv venv` fallback**: Normal interpreters are fingerprinted purely via filesystem inspection (and Python version metadata is resolved without spawning a subprocess via `pyvenv.cfg` + cached probes). When the interpreter or `pyvenv.cfg` `home` is a Windows Store `WindowsApps` `AppExecAlias` stub or lacks a static stdlib directory (such as `uv venv`), `pyrn` falls back to a cached isolated UTF-8 probe (`-I -S -X utf8`) to resolve real `base_prefix`, stdlib, binaries/DLLs, and user-site while remaining fail-closed if no valid stdlib or real base binary can be fingerprinted.
- **Environment file hashes** use an atomic, BLAKE3-verified table (`PYRNFP02`, overridable via `PYRN_ENV_FP_CACHE_DIR`). Reuse requires matching size, modification time, change time and file identity. Both timestamps must be at least two seconds old. Unix uses the device and inode. On a fixed local NTFS volume, PyRN checks the volume and file ID and reads the change time from the open file. On Windows, files of at least 64 KiB can qualify individually. Smaller files and files with unverifiable metadata use content hashing.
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
  - Tests whose AST, active/autouse fixtures (`request`, `pytestconfig`, `recwarn`, `caplog`, `doctest_namespace`), or transitive module/symbol closure observe checkout-location state (`__file__`, `__path__`, `os.getcwd()`, `Path.resolve()`, `sys.path`, `traceback`, `inspect`, or bare module `__repr__`) automatically mix the canonical checkout directory into their CAS `cache_key` (`pyrn.checkout-scoped-key.v1`), so the same result cannot serve as a hit in another worktree.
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
- **Unavailable call tracking** (`dynamic:daemon_untraced_imports`, `dynamic:sys_monitoring_unavailable`). The worker cannot reconstruct prior imports or reserve a call observer. These results cannot seed the cache.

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

## Negative skip-list guarantee and zero-worker cache hits

Rather than passing a positive allowlist of static AST nodeids to pytest (which would silently skip inherited `unittest.TestCase` methods or dynamically parametrized items), `pyrn` passes a **negative skip-list** (`exclude_nodeids_by_file`) containing only verified CAS hits.

Workers match exclusions by exact nodeid or base nodeid prefix before `[`.
On a cache miss, pytest runs the item through its usual protocol. PyRN does
not skip the test body based on assertion inputs observed during setup.

A test file can bypass worker execution completely—allowing a **0-worker, sub-second run** (`mode = "cold+cas"` or `"warm-daemon+cas"`, `worker_limit_reason = "all_cached"`) when all selected files qualify—only if **all four** conditions hold:

1. `--cache` is enabled.
2. The file has at least one static AST test node and **100%** of its static AST test nodes hit CAS.
3. Static source inspection (`file_may_have_non_static_tests`) confirms the file contains no `pytest_generate_tests`, `pytest_pycollect_makeitem`, `def load_tests`, `TestSuite`, and no `class Test*(...)` inheriting from anything outside known pure base classes (`object`, `TestCase`, `SimpleTestCase`, `TransactionTestCase`, `LiveServerTestCase`, `unittest.TestCase`, `django.test.TestCase`, `django.test.SimpleTestCase`, `django.test.TransactionTestCase`).
4. Every dynamically observed base nodeid previously recorded for that file in `dynamic_traces.json` is present in the CAS hit set, and `--doctest-modules` is not active for doctest-bearing files.

If a file contains inherited mixins or dynamic test generators, `pyrn` still collects the file, skips only verified static hits via the negative skip-list, and executes all inherited or generated tests.

## When cache reads are skipped

`pyrn --cache` is experimental and best-effort: it favors soundness over hit rate and intentionally skips reading from or seeding `CasTestCache` (or produces low hit counts) in several well-defined situations:

1. **Dynamic plugin mutation, startup `os.getcwd()`/`os.environ` reads, or session finalization hooks**: Suites that dynamically register or mutate pytest plugins, inspect `os.getcwd()` or iterate `os.environ` at startup, or install plugins/hooks requiring session finalization across the full selection decline reuse and execute tests fresh so hidden side effects cannot serve stale passes.
2. **Fail-closed `full_verified` TIA fallback (`bypass_cas_reads`)**: Whenever `pyrn run --tia --cache` escalates `effective_tier` to `full_verified` with one or more `full_fallback_reasons`—for example, an edit to an unmapped non-Python file under `unknown_path_policy = "full"`, a global trigger (`pyproject.toml`, `uv.lock`, `tests/conftest.py`, or `extra_full_triggers`), or a `git diff` failure on a shallow clone—`pyrn` sets `bypass_cas_reads = true`. Every selected test runs fresh so stale hits from before an untracked external change cannot mask regressions; verified passing results from the fresh run are still seeded back into CAS afterward.
3. **First run on changed files under `--tia --cache`**: By design, `--tia` narrows execution to only the tests whose dependency closure was touched by the current diff. Because those impacted tests now have new AST or closure digests, the **first** run on that revision is expected to show `0` (or very low) cache hits—even when the cache database is warm from `main`. Cache hits appear on repeat runs of unchanged impacted tests, subsequent commits touching disjoint modules, or worktree/branch switches whose closure digests already exist in CAS.
4. **Unknown runtime environment**. Without a runtime fingerprint or usable call tracking, PyRN executes the test instead of publishing an unverified pass.
5. **Tainted tests or mismatched `SlotRole` / `--tier`**: Tests marked `tainted_always_run` never query or write CAS; `agent` entries never satisfy `--role verify` lookups; and weaker-tier entries (`strict`) never satisfy stronger-tier lookups (`transitive` or `full`).
6. **Backend and hybrid-lane interactions**: `--cache` cannot be combined with `--backend=pytest` (which exits `2` with an incompatibility error). Under `--backend=auto`, `--cache` routes to PyRN workers even for `<= 2`-file runs, and when `[runner].pytest_files` / `--pytest-files` is configured alongside `--cache`, hybrid splitting is skipped fail-closed (`HybridLaneSummary.skipped_reason`) so all selected tests run through the single PyRN CAS-aware worker path.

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
