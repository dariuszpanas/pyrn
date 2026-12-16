# Test Impact Analysis (TIA)

`pyrn`'s Test Impact Analysis engine (`crates/pyrn-core`) analyzes a Python repository purely in memory in Rust—with zero Python subprocesses, zero filesystem walking in the default crate build, and zero repository mutations—to determine which test files can be affected by a change.

## Analysis pipeline

`DependencyGraph::build` executes four deterministic phases over any [`TreeSource`](embedding.md#implementing-treesource):

1. **Parallel parsing and dual BLAKE3 hashing (`rayon` + `ruff_python_parser`)**:
   - Every indexed file receives a domain-separated raw BLAKE3 digest (`pyrn.blob.raw.v1`).
   - Every `.py` file is parsed with Python 3.14 grammar (`PEP 695` generics, `PEP 696` type-parameter defaults, `PEP 701` nested-quote/multiline/comment f-strings, `PEP 750` `t"..."` template strings, and `PEP 758` unparenthesized `except ValueError, TypeError:`) into a canonical AST digest (`pyrn.blob.ast.v3`, invariant to comments, blank lines, and formatting while preserving PEP 750 `Interpolation.expression` source text and `f"{x=}"` debug formatting), a `module_preamble_hash` (`pyrn.preamble.ast.v3`), and a top-level symbol table (`pyrn.symbol.ast.v3`).
   - Files that fail UTF-8 decoding inspect PEP 263 coding cookies (supporting Latin-1 and a dedicated Windows-1252 decoder, failing closed on undefined bytes or unsupported encodings); files that still fail decoding or AST parsing degrade cleanly via `fallback_parsed`: `parse_fallback = true`, `ast_hash = raw_hash`, `uses_source_introspection = true`, logical-statement scraping (supporting multi-line parenthesized and backslash-continued `import` / `from ... import (...)` statements, `async def`, class-qualified test nodeids, and PEP 695/696 `[...]` type parameters while skipping docstrings and `#` comments), and transitive `parse_fallback` taint (never served from cache and never exemptible via `exempt_dynamic_imports`).
2. **Source root and module indexing**:
   - Combines `PyrnConfig.source_roots` (from `.pyrn.toml` / `[tool.pyrn]`, pytest `pythonpath`, `[tool.hatch.build.targets.wheel].packages`, `[tool.setuptools.packages.find].where`, `[tool.setuptools.package-dir]` root and named `package_dir_aliases`, and `[tool.poetry].packages`), auto-detected `src/` (including PEP 420 namespace packages without `__init__.py` whenever `src/` contains Python files and no `src/__init__.py`), and the repository root `""` to build bidirectional `module_to_path` / `path_to_module` tables.
3. **Typed forward dependency graph and multi-source index precomputation**:
   - Extracts static and local imports, package `__init__.py` ancestors, `pytest_plugins` (including annotated assignments), strict full-path bare dotted string literals (`module` or `module.symbol` / runtime-bound `module_bound_names`, failing closed through star re-exports `from .impl import *` and `parse_fallback` modules) plus explicit module loader call sites (`importlib.import_module`, `pkgutil.resolve_name`, `runpy`, `import_string`, `from_object`, `:attr` colon syntax, `patch`, `monkeypatch`, `setattr`, config dicts/kwargs, and monotonic top-level aliases of those loaders), `conftest.py` hierarchy and cross-directory fixture bindings, Django (`O(T + M)` virtual category hubs) and Flask/Jinja2 semantic groups, `Path / "literal"`, `importlib.resources` / `pkgutil.get_data`, `ctypes`/`cffi` native library loaders, string asset references (indexed via `BTreeSet` range lookups and basename buckets), and optional dynamic trace edges.
   - Compiles dense integer adjacency tables and precomputes multi-source reverse BFS reachability (`test_reachable`), transitive `env_vars_read` propagation, `unresolved_namespace` / `parse_fallback` taint candidates, source-introspection reachability, and unresolved dynamic importer summaries once during `DependencyGraph::build`.
4. **Symbol-aware reverse BFS (`compute_impact_with_symbols`)**:
   - Walks `reverse_deps` from each semantically changed file (diffed against Git refs via a single batched `git cat-file --batch` pipe + Rayon parallel AST diff, filtering untracked `__pycache__`/`.pyc`/cache noise, verifying exact path casing per segment on Windows/macOS for case-only `git mv`, and expanding dirty Git submodules against recorded `base_ref` gitlinks) while tracking both the narrowed set of affected exported symbols and synthetic-edge restrictions, pruning edges provably unaffected by the change.

### Dependency edge kinds

Every edge in `forward_deps` carries one or more typed `EdgeKind` tags and a `SymbolFilter`:

| `EdgeKind` | Source | Default `SymbolFilter` |
| --- | --- | --- |
| `static_import` | Module-level and eager class-body `import` / `from ... import ...` | `Named(syms)` or `All` |
| `lazy_import` | Function/method-body `import` / `from ... import ...` (tracks `enclosing_symbol`) | `Named(syms)` or `All` |
| `package_init` | Ancestor `pkg/__init__.py` executed when importing a submodule | `PreambleOnly` |
| `string_module_ref` | Strict full-path bare dotted string literals (`module` / `module.symbol` / runtime-bound `module_bound_names`) plus explicit loaders (`import_module`, `pkgutil.resolve_name`, `runpy`, `import_string`, `from_object`, `:attr` syntax, `patch`, `monkeypatch`, `setattr`, config dicts/kwargs, and aliased loaders) | `All` |
| `conftest_file` | Test file's ancestor `conftest.py` files | `All` |
| `conftest_top_import` | Top-level imports inside `conftest.py` | `Named(syms)` or `All` |
| `conftest_plugin` | Module strings declared in `pytest_plugins` | `All` |
| `fixture_dep` | Test/fixture parameter matched to a `conftest.py` `@pytest.fixture` and its local imports | `All` |
| `django_db_models` | DB test -> `*/models.py`, `*/models/*.py`, `*/apps.py` | `All` |
| `django_db_migrations` | DB test -> `*/migrations/*.py` | `All` |
| `django_settings` | DB / URL / `settings`-fixture / `override_settings` / `django.conf` consumer -> resolved `DJANGO_SETTINGS_MODULE` (plus package `__init__.py` ancestors and settings-package submodules) and standard Django settings layouts (`settings.py`, `*/settings.py`, `*_settings.py`, `settings/*.py`, `*/settings/*.py`, `conf/*.py`, `*/conf/*.py`) | `All` |
| `django_admin` | Admin test (`admin_client`, `admin_user`, `django.contrib.admin`) -> `*/admin.py`, `*/admin/*.py` | `All` |
| `django_urls_templates` | URL/template/client test (`client`, `rf`, `reverse`, `django.urls`, `django.template`, `django.test`) -> views/URLs/templates/static assets | `All` |
| `django_management_command` | `call_command("<cmd>")` -> `*/management/commands/<cmd>.py` | `All` |
| `repo_asset_literal` | Literal repo-relative file path or `Path / "a" / "b"` chain | `All` |
| `repo_asset_dir_prefix` | Watched non-code-root directory literal (also registers `dir_watchers` for newly added files) | `All` |
| `dynamic_trace_py` | Python file observed during execution. Symbol traces can narrow calls to named functions. Constants, classes and re-exports remain dependencies because reading a binding need not call a function. | `Named(syms)` or `All` |
| `dynamic_trace_asset` | Runtime-opened asset (`open`) or listed directory (`os.listdir`/`os.scandir`) from PEP 578 audit hook | `All` |

## Symbol-level diffs and preamble fail-closed guards

Hub modules (shared helpers, settings utilities, re-export barrels) cause massive false-positive fanout under file-level TIA. Under `StrictImpacted` with `symbol_level_tia = true` (the default), `pyrn-core` partitions every parsed module into:

- **Top-level symbols (`symbols`)**, classified by `SymbolKind`:
  - `Function` (`def`, `async def`)
  - `Class` (`class`)
  - `Constant` (PEP 695 `type Alias[...] = ...` definitions, plus single-target `Assign` / `AnnAssign` whose value is a provenance- and order-verified non-raising expression: literals, unshadowed builtin types and `frozenset`/`set`/`tuple`/`dict`/`list` constructors over verified hashable/iterable elements, type-checked bounded unary/binary ops with non-zero divisors, and unique unmutated preceding bindings in scope; attribute lookups such as `Limits.MAX_RETRIES`, `*`/`**` unpacking, f-strings, `re.compile`, shadowed calls, and forward or duplicate bindings stay in the preamble)
  - `StdlibImport` (top-level `import` / `from` strictly within a curated allowlist of side-effect-free stdlib roots such as `os`, `pathlib`, `re`, `json`, `typing`, `secrets`, `datetime`)
  - `ImportedName` (non-stdlib `from mod import sym`: hashed inside `module_preamble_hash` AND recorded as a symbol so symbol-only edits to `sym` propagate strictly to functions or re-exporters that reference `sym`)
- **Executable module preamble (`module_preamble_hash` + `preamble_referenced_names`)**:
  - Every other top-level statement (module-level side-effect calls, import-time decorators, metaclasses, `__init_subclass__`, class-body side effects, eager annotations and non-constant parameter defaults when `from __future__ import annotations` is not active, dynamic assignments, wildcard imports, non-stdlib imports).
  - Non-import-time `if` guards (`if __name__ == "__main__":`, plus `if TYPE_CHECKING:` and `if <alias>.TYPE_CHECKING:` with empty `else` only when provenance confirms an unmodified module-scope import from `typing` or `typing_extensions`), module docstrings at statement index `0`, and `__all__ = [...]` are still hashed into `module_preamble_hash` (direct edits fail closed to `All`), but their identifiers are excluded from `preamble_referenced_names` so editing a function referenced only inside `if __name__ == "__main__":` does not falsely trigger import-time fanout. Rebound, shadowed, conditional, or custom-object `TYPE_CHECKING` guards traverse conservatively as runtime dependencies.

Function decorators are exempted from import-time effects only when a unique, unshadowed
import or builtin binding and its supported application are established. Aliases are supported;
conditional rebindings, wildcard imports, mutated module attributes, arbitrary property-like
receivers, and stacked decorators remain conservative. Supported `functools.lru_cache` factories
require portable bounded literal `maxsize` and boolean `typed` options; calls, unpacking, and unknown options stay
in the preamble. Class decorators and bases beyond unshadowed builtins also stay there.
If an indexed repository module or package can shadow a trusted decorator library, its
importers use a full-module preamble. This includes same-name modules under test directories
that pytest can prepend to its import path; ambiguous locations conservatively increase selection.

The preamble digest includes the transitive local symbol dependencies of its executable
statements. A changed helper invoked during decorator evaluation therefore changes both
selection and cache identity, even when the importing test uses a different export. Preceding
binding order is enforced across top-level and class-body constants as well as eager annotations
(when `from __future__ import annotations` is absent), class attributes reject dunder bindings
(`__slots__`, `__qualname__`, `__classcell__`, `__annotations__`, etc.) and opaque values that
could fail `type.__new__` validation or invoke PEP 487 `__set_name__`, and eager class-body
statements, class/method decorators, and function/method headers record `is_local = false` with
`enclosing_symbol = None` so only lazy function and method bodies narrow `caller_symbols`.

### `diff_python_symbols(before, after)` rules

| Condition | Result (`ChangedSymbols`) |
| --- | --- |
| Both parsed cleanly and `before.ast_hash == after.ast_hash` | `None` (comment, whitespace, or formatting-only edit) |
| Either side has `parse_fallback` and `raw_hash` differs | `All` |
| `before.module_preamble_hash != after.module_preamble_hash` | `All` |
| Any top-level symbol in `before.symbols` was deleted or renamed | `All` (guards against `ImportError` in re-exporters) |
| Only a subset of top-level symbol hashes changed or were added | `Some { names }` |
| File was added, deleted, or non-Python | `All` |

### Intra-file and multi-hop symbol propagation

When a file changes with `ChangedSymbols::Some { names }`:

1. **Intra-file reverse closure (`affected_exports`)**: computes all top-level symbols in that file that directly or transitively reference any symbol in `names`. If any affected symbol appears in `preamble_referenced_names`, `affected_exports` returns `None` (fails closed to whole-module `All` because import-time behavior may have changed for every importer).
2. **Edge pruning during reverse BFS**:
   - `SymbolFilter::Named(imported)` where every imported name exists in the target's symbol table and `imported` is disjoint from `affected_exports`: **pruned** (increments `symbol_pruned_edges`).
   - `SymbolFilter::PreambleOnly` (ancestor `__init__.py` edges) at `depth > 0`: **pruned**, because the `__init__.py` itself was not edited and its preamble does not reference any affected symbol.
   - When an overlap exists across a `lazy_import` inside `caller_symbols`, propagation narrows to `dep.affected_exports(caller_symbols)`. Across a top-level `from curr import x` (`SymbolKind::ImportedName`), propagation narrows to `dep.affected_exports(&overlap)`—automatically failing closed to `All` if `dep`'s preamble executes the imported symbol.

### Comment-only edits and source introspection

Under `StrictImpacted`, files with `ChangedSymbols::None` are classified as `comment_or_format_only_files` and skipped for ordinary tests—**except** for tests where `uses_source_introspection` is true (directly or transitively) or tests reaching `uses_unresolved_namespace` on Python `.py`/`.pyi` edits (since computed reflection such as `getattr(inspect, dyn_name)` or reflected `.__doc__` can observe Python comments/docstrings without static `uses_source_introspection`, whereas unreferenced non-Python safe-doc, ignored, and `ChangedSymbols::NonGlobalAssetOnly` linter-config edits suppress `unresolved_namespace` selection). The parser sets `uses_source_introspection = true` whenever a file calls `inspect.getsource`, `inspect.getsourcelines`, `ast.parse`, `tokenize.generate_tokens`, accesses `.__doc__`, or hits `parse_fallback`. Those tests still re-run on comment/docstring/formatting edits and automatically upgrade to `raw_hash` cache keys.

## `conftest.py` scoping policies

Directly modifying any `conftest.py` selects every test in its directory subtree; additionally, root `conftest.py` and `tests/conftest.py` are built-in global triggers (`FullVerified`).

For indirect dependencies *through* `conftest.py`, `conftest_policy` controls how function-local imports inside fixtures propagate:

| Policy | Behavior |
| --- | --- |
| `smart_fixture_scoped` (default under `strict`) | Top-level imports (`conftest_top_import`) and `pytest_plugins` (`conftest_plugin`, including annotated assignments and sibling helpers) apply to all subtree tests. Fixture providers (proven `@pytest.fixture`, `@pytest_asyncio.fixture`, and `@pytest_trio.fixture` decorators, including module/member import aliases) are indexed across all parsed Python files and scoped per test file by walking ancestor `conftest.py` files plus transitive `pytest_plugins` and static/`conftest.py` re-export imports (honoring `@pytest.mark.usefixtures` and aliased `from pytest import mark; @mark.*`, renamed fixtures, submodule re-exports, dynamically traced `fixtures`/`markers`, and fixed-point transitive fixture expansion alongside DB-conditional `autouse=True` seeding). Non-literal `autouse=...` expressions, `*args`, and `**kwargs` in `@pytest.fixture(...)` fail closed (`autouse = true`). Local imports inside non-autouse fixtures apply only to tests requesting that fixture (`fixture_dep`). Local imports inside DB-conditional autouse fixtures (detected by a proven negative/absence `django_db`/`transactional_db` guard on `request` with a pure early `return` and zero preceding imports or side effects, or listed in `pure_autouse_guards`) and pure attribute-reset cache clearers (`try: import mod; mod._x = None except ...: pass`) do not fan out globally. |
| `strict_all_imports` (forced under `transitive` and `full`) | Every import anywhere in `conftest.py`—including local imports inside fixtures—fans out to every test in its subtree. |

### Selecting individual fixture consumers

!!! note "New in 0.7.0"
    [Strict selection](changelog.md#070-2026-12-14) can now run just the tests that
    request a changed fixture provider, even when they share a file with other tests.
    Keep your suite's usual plugins enabled. PyRN checks the interpreter used by
    `run` for installed plugins. Pass that interpreter to `plan` to check the
    same environment without executing Python.

For example, a fixture in `tests/conftest.py` can import a function that returns
a scalar value.

```python
import pytest

@pytest.fixture
def limit():
    from settings_values import default_limit
    return default_limit()
```

If `settings_values.py` only defines `def default_limit(): return 10`, changing
`10` to `20` can select `test_limit` alone in this file.

```python
def test_limit(limit):
    assert limit == 10

def test_plain():
    assert True
```

Run the suite once on the baseline, then edit the provider before planning.
Use the same interpreter for all three commands.

```sh
pyrn run --python .venv/bin/python --cache --trace-out ../baseline.json
pyrn plan --python .venv/bin/python --base HEAD --trace-in ../baseline.json --json
pyrn run --python .venv/bin/python --cache --base HEAD
```

Look for `impact.selected_nodeids_by_file` in the plan. Only partially selected
files appear in this map. PyRN follows fixture requests through other fixtures
and includes autouse fixtures for every applicable test. The runner keeps
the cache entries and traces of unaffected siblings.

!!! note "New in 0.7.0"
    Both file and symbol traces can distinguish the Python loader reading an
    eagerly imported module from a test reading its source. The trace keeps
    the raw observations. A real source read or function call keeps that
    dependency. Older traces without this evidence can select more tests.

This applies to simple, function-scoped fixtures and plain tests. A named
import can pass through re-exports and functions that combine arguments and
scalar values. For eager imports, PyRN checks both revisions for the same
exports, unchanged imports and no other startup work. Use `--base` for that
comparison. A list of `--changed` paths alone cannot establish it. Startup
effects, dynamic requests, overrides, parametrization, shared lifetimes and
incomplete traces keep the affected files together.

The CLI permits individual selection when plugin autoload is disabled with
`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` or when it verifies an isolated CPython
environment has no `pytest11` entry points. Without `--python`, a plan has
no interpreter inventory. Extra plugins, ambiguous search paths, executable
path configuration, hooks and options such as `usefixtures` can introduce
implicit requests. In those cases, PyRN also keeps fixture-local imports
for files with no explicit fixture parameters. A running daemon can have
plugins loaded before the inventory changed, so it keeps the broader scope.

### When a shared import selects most of the suite

A package `conftest.py` may import an application that registers routes or CLI commands.
If a handler reads a path supplied at runtime, the static plan may include every test that
can reach the handler. Check `impact.dynamic_import_sources` in `pyrn plan --json` and the
`dynamic_asset_exec_suspect` reasons to see which modules account for the selection.

Run all tests on the baseline with the project's interpreter. Keep the trace outside the
checkout. After editing a file, supply that trace to the plan.

```sh
pyrn run --trace-granularity symbol --trace-out ../baseline.json
pyrn plan --base HEAD --tier strict --trace-in ../baseline.json
```

A passing, fully traced test file can use observed reads to narrow the selection. An edit
to a file the application reads during startup can still affect the whole suite. Incomplete
coverage, unobserved child processes and other runtime side effects can also keep the
plan broad. Refresh the baseline when inputs such as environment variables or the set of
installed plugins change.

`pyrn plan` needs an explicit trace. For repeated runs, `pyrn run --cache` loads saved
traces automatically. Exempting a whole package skips speculative checks for future
modules under that package too. Prefer tracing when the package contains real readers.

## Django semantic rules

!!! note "Django fixture names in 0.6.0"
    The fixture names `admin_user`, `db` and `live_server` alone do not identify a Django project.
    Once Pyrn detects Django, those fixtures still connect tests to models and migrations, and
    `admin_user` also connects them to admin registrations.

Django wires models, migrations, admin registrations, URLconfs, templates, settings, and management commands through app registries rather than direct Python imports. When Django usage is detected in the repository (via `django`/`pytest_django`/`rest_framework` imports, `@pytest.mark.django_db` or `pytest-django` fixtures, `manage.py`, or `DJANGO_SETTINGS_MODULE`, accelerated by a parallel ASCII byte pre-filter on `base_tree`), `pyrn-core` wires category consumers through `O(T + M)` internal virtual hub nodes (`__pyrn_django_hub__:*`) rather than materializing `O(T * M)` pairwise edges—preserving exact zero-hop `direct_dep:` / `transitive_dep:` reasons and hub-free `transitive_deps` / `pyrn.test-key.v3` closures without repository-specific configuration (while skipping Helm chart templates such as `Chart.yaml` siblings or `charts/.../templates/*.yaml`/`*.tpl`):

- **Models & apps (`django_db_models`)**: DB tests (`@pytest.mark.django_db` or aliased `@mark.django_db`, direct or indirect Django `TestCase`/`TransactionTestCase` subclasses across repository base classes, `MigrationExecutor`, or direct/transitive/dynamically traced `db`/`transactional_db`/`django_db_reset_sequences`/`django_db_serialized_rollback`/`admin_client`/`admin_user`/`live_server` fixtures) depend on all `*/models.py`, `*/models/*.py`, and `*/apps.py`.
- **Migrations (`django_db_migrations`)**: DB tests depend on all `*/migrations/*.py`, and modifying any `*/migrations/*.py` file selects all DB tests directly.
- **Settings (`django_settings`)**: DB tests, URL/client tests, `settings`-fixture tests, and modules/tests importing `django.conf` or calling Django `override_settings`/`modify_settings` depend on the resolved `DJANGO_SETTINGS_MODULE` target (from `GraphConfig` / `PlanOptions`, `DJANGO_SETTINGS_MODULE` environment values, or pytest configuration files `pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `pyproject.toml`, `tox.ini`, and `setup.cfg`, including package `__init__.py` ancestors and settings-package submodules) as well as standard settings layouts (`settings.py`, `*/settings.py`, `*_settings.py`, `settings/*.py`, `*/settings/*.py`, `conf/*.py`, and `*/conf/*.py`). **Symmetric traversal rule**: once a synthetic `django_settings` edge is crossed, traversal continues strictly along `static_import` and `package_init` chains, preventing unrelated `lazy_import` fanout through helper functions.
- **Admin (`django_admin`)**: Tests importing `django.contrib.admin` or using `admin_client`/`admin_user` depend on `*/admin.py`, `*/admin/*.py`, and admin templates.
- **URLs, views, and templates (`django_urls_templates`)**: Tests using `client`, `admin_client`, `rf`, `live_server`, Django `reverse`/`reverse_lazy`, `django.urls`, `django.template`, or `django.test` depend on `*/urls.py`, `*/views.py`, `*/api.py`, `*/templates/*` (excluding Helm charts), and `*/static/*`.
- **Management commands (`django_management_command`)**: `call_command("<cmd>")` creates an edge to `*/management/commands/<cmd>.py`.
- **Task backends**: Files importing `django.tasks` (or referencing `task_backends` on parse fallback) depend on `*/backends.py`.

## Zero-static inherited `unittest.TestCase` and dynamic collectors

Test modules that inherit test methods from a base class (`class TestSub(SharedMixin, unittest.TestCase): pass`) or generate tests dynamically (`pytest_generate_tests`, `load_tests`) contain zero static `def test_*` functions in their own AST.

`pyrn` handles them soundly at two layers:

1. **`pyrn-core` registration**: Any `.py` file whose basename matches `python_files` under a configured `testpaths` directory is registered in `DependencyGraph.tests_by_file` even when `parsed.tests` is empty, so `compute_impact_with_symbols` and `plan_python_tests` include it whenever its dependencies change or `FullVerified` triggers.
2. **`pyrn-runner` safety net**: During `pyrn run --tia`, any file returned by `discover_test_files` that is absent from `graph.tests_by_file` is still included whenever `effective_tier == FullVerified` or the file is reverse-reachable in `graph.reverse_deps` from any changed path.

## Repository data and root-level files

Many Python repositories read non-Python files at the repository root or in package directories (`VERSION`, `config.ini`, `schema.sql`, `.env.example`, `README.md`, templates, fixtures). `pyrn` links these files into both TIA impact selection and [content-addressed cache closures](caching.md#repository-data-and-root-level-files-in-cache-closures) at two layers:

1. **Static asset and path references (`repo_asset_literal` / `repo_asset_dir_prefix`)**: `InMemoryTree` hashes all non-ignored and Git-tracked (`git add -f`) repository files (`pyrn.blob.raw.v1`), including root-level data files, flat package assets, non-ignored `.tmp` fixtures, and oversized (`> 4 MiB`) or native/binary/archive assets (`.so`, `.so.*`, `.dll`, `.dylib`, `.pyd`, `.exe`, `.wasm`, `.whl`, `.jar`, etc., via 64 KiB streaming BLAKE3 without holding raw bytes in RAM), while excluding `.git` directories as well as Git worktree and submodule `.git` gitlink files (`should_index_file`). `pyrn-core` links files referenced in `open(...)`, `Path(...)`, `Path / "file"`, extensionless `importlib.resources.files(...) / "TAG"` and `pkgutil.get_data(...)`, `ctypes`/`cffi` loaders (`CDLL`, `LoadLibrary`, `dlopen`), Flask/Jinja2 `template_folder` + top-level `templates/`/`static/` + `{% extends %}`/`{% include %}`/`{% import %}`/`{% from %}` template chains, config/template loaders (normalizing `..` segments, preserving filename punctuation in explicit IO calls, and retaining all plausible root/ancestor/suffix matches), and watched directory literals directly to the modules and tests that read them.
2. **Dynamic PEP 578 runtime reads (`dynamic_trace_asset`)**. With `--trace`, `--trace-out` or `--cache`, the worker records observed repository files opened for reading (`read_assets`), compiled templates in `executed_py_files` and directory listings (`listed_dirs`, including `.` for the repository root). Supplying these traces via `--trace-in` or the cache lets Pyrn select readers of changed or deleted data files. Shared imports, collection reads and incomplete evidence can expand the selection to entire test files or the full suite.

### When a clean Git diff still selects tests

Git can report a clean checkout after you change an environment variable or
edit an ignored file. To record which tests depend on these inputs, run the
suite once before making the change.

```sh
pyrn run --cache --trace-out ../baseline.json
pyrn plan --base HEAD --trace-in ../baseline.json --json
pyrn run --tia --base HEAD --cache
```

Look for `dynamic:unversioned_input` in `impact.impacted[].reasons`. PyRN
selects the whole test file when its trace records an input that Git cannot
verify. Other test files can still have zero impact.

- **Environment variables.** Traces store names such as `DJANGO_SETTINGS_MODULE`
  without the previous values. Even an unchanged reader can be selected.
  With `--cache`, a matching key for the current values can still save a test
  execution. A redacted environment read prevents reuse.
- **Interpreter startup.** A local trace also stores a digest of settings
  such as the timezone and locale. Changing these settings triggers a full
  run without cache hits until a complete passing run refreshes the baseline.
  Shared and exported traces omit this digest. Without a local baseline
  PyRN cannot compare startup settings across runs.
- **Files and directories.** Examples include a read of a Git-ignored `.env`,
  an external file read and an ordinary directory listing that could contain
  ignored entries. A literal check such as `Path("flag.txt").exists()` can
  bypass file-open tracing. When the path is absent from the index, PyRN
  follows the check through imported helpers and reruns its consumers
  without reusing cached passes.

`pyrn plan` needs `--trace-in` for recorded reads. `pyrn run --tia` can also
use a saved cache trace. An initial run can miss a dependency that requires
runtime observations, and a trace covers only paths exercised in that run.
For inputs PyRN cannot observe, use a full `pyrn run` without TIA or caching.
Comparing two in-memory source snapshots still measures only their differences.

### Importing a sibling package

If you run from `apps/service` with `PYTHONPATH=../../libs`, Git's
project-relative diff omits edits in `libs`. When computing changes against
a Git base, PyRN also checks sibling import roots in the same checkout,
including roots configured through pytest's `pythonpath`. A tracked edit,
deletion or new untracked source file there can affect the whole subproject.
PyRN falls back to `full_verified` and bypasses cache reads when a root changes
or the check fails. An edit in an unrelated sibling alone leaves the selection
unchanged.

This check depends on Git-visible changes and the configured search path.
It cannot establish what changed in a separate checkout or in directories
added to `sys.path` by application code. Explicit `--changed` paths replace
the Git comparison.

### Text doctests

PyRN includes pytest's default `test*.txt` files and configured doctest globs
such as `--doctest-glob=*.rst`. A file containing examples appears in a plan
as one item, for example `test_doc.txt::test_doc.txt`. Pytest collects and
executes the file. PyRN does not reuse a cached pass for that item.

Examples can import helpers, request fixtures or read data. Changing a helper
can break the examples even if the text itself is unchanged. PyRN therefore
keeps discovered text doctests for any change that survives `tia_exclude`,
including comment-only changes. A trace of one execution cannot establish
every dependency of an example.

### Reading one file with a local path helper

!!! note "Local path helpers in 0.6.0"
    In this example, editing `docs/guide.md` selects the test and changes its cache key.
    Editing `docs/other.md` alone leaves both unchanged.

```python
from pathlib import Path

def test_guide():
    def docs():
        return Path("docs")
    assert (docs() / "guide.md").read_text()
```

Pyrn recognizes this pattern when a plain, zero-argument function begins with a nested
helper that returns a literal directory. Each remaining statement must directly read a
literal child with `read_text()` or `read_bytes()`. Listing the directory, passing the
helper to another function or building a filename dynamically keeps the directory
dependency. Other reads of the same directory also keep their own dependencies.

!!! note "New in 0.7.0"
    [Literal file reads](changelog.md#070-2026-12-14) can also share a module-level
    helper in an isolated test file. The example below tracks two named files.
    Editing another file in `resources/` leaves the plan and cache keys unchanged.

```python
from pathlib import Path

def resources() -> Path:
    return Path("resources")

def test_title():
    assert (resources() / "title.txt").read_text(encoding="utf-8")

def test_icon():
    assert (resources() / "icons" / "small.png").read_bytes()
```

This narrower rule requires plain tests without arguments and only fixed reads.
The CLI also needs [evidence that no external plugins are active](#selecting-individual-fixture-consumers).
External hooks can call the helper through `item.module`. PyRN keeps the directory
dependency when plugins, imports of the test module, dynamic execution or other
possible callers prevent it from proving isolation. For a helper shared across modules, put the
complete read inside it, for example `return (Path("docs") / "guide.md").read_text()`.

## Dynamic tracing (PEP 669 + PEP 578 + `os.environ` proxy)

`--trace-out <PATH>` enables tracing, records the Python version and merges newly executed
traces with entries loaded from `--trace-in` or the cache. Pyrn prunes deleted and renamed
tests. An incremental run can retain prior entries for unchanged tests. If project inputs
change during execution, the runner can skip the write or stop the run. Generate the
baseline again with stable inputs before relying on the exported file.

The embedded worker enables input tracking for tracing and result caching.
An ordinary run with neither option leaves it off.

1. **Python calls.** The worker observes entries into project code through
   `sys.monitoring` (`PY_START`) on Python 3.12 and later. It uses one available
   tool ID from 5 through 2, leaving ID 1 available for coverage. When those
   slots are occupied, affected tests run without result reuse. PyRN leaves
   existing application profilers in place.
   - The default `--trace-granularity file` accumulates executed files across
     tests in a file. Use `test` for per-item observations or `symbol` to also
     record qualified names in `executed_symbols`.
   - The worker and standalone plugin use local call events in project and
     dependency code to recognize filesystem metadata checks, including
     checks passed as callbacks. When a helper can return a cached value,
     later calls inherit its observed environment, file, and directory inputs.
     This can rerun callers with different arguments to the same helper.
   - PyRN defers local call events in simple project functions and some
     dependency loops over scalar values. In those loops, it checks arguments
     and callable bindings on every entry. A callback argument or a rebound
     helper can turn monitoring back on before the first iteration. Loops
     using closures, custom objects, or opaque wrappers still pay the cost of
     observing individual calls. PyRN records ordinary Python dependencies
     from the stack when an input is read.
     A cached property can return a value without another call. PyRN shares
     its observed inputs across the capture when it cannot identify individual
     readers. This may rerun other tests after an input changes.
     A daemon can restart the worker to clear retained state between requests.
   - The worker does not inspect interpreter bytecode or verify individual
     source lines. A call alone cannot establish which branch ran or which
     attributes it read. PyRN can retain broader dependencies in those cases.
2. **PEP 578 `sys.addaudithook`** (captured across test execution, boot/collection, and imported non-test modules cached in `sys.modules` in both `pyrn_worker.py` and `pytest_pyrn_trace.py`):
   - Observes `open` (read modes only, ignoring `.pyc`) -> `read_assets` (emitting `dynamic:symlink_read` for repo-interior and out-of-repo symlinks and `dynamic:external_file_read` for non-benign external paths including `<venv>/src/`).
   - Observes `os.listdir` and `os.scandir` -> `listed_dirs` (also subscribes `dir_watchers`, including `"."`, for newly created files).
     Older traces can contain `finder_dirs` and `verified_run_module` for
     import-only lookups. The current worker records ordinary directory
     listings conservatively.
   - Records `dynamic:subprocess.Popen` when a test or its collection code launches a child.
     Since 0.6.0, the tracer omits command arguments, including inline scripts. Files opened by the
     traced Python process still appear in `read_assets`. By default child reads are unknown, so
     the test stays out of the result cache and TIA selects its file for any change
     that survives `tia_exclude`. Earlier trace snapshots can contain command arguments.
     Use a fresh cache and omit `--trace-in` when regenerating those snapshots.
   - Observes `socket.connect` -> records `dynamic:socket.connect` taint (exempting CPython stdlib `socketpair` / `_fallback_socketpair` / `_make_self_pipe` loopback setup used by Windows `asyncio`).
- **In-place `os.environ` / `os.environb` read proxy (`DynamicTraceFile` schema v2)**:
   - Wraps `type(os.environ).__getitem__`, `__iter__`, and `copy` in place without replacing `os.environ` or `os.environb`, preserving `id(os.environ)`, `isinstance`, `monkeypatch.setenv`, and `mock.patch.dict`.
   - Captures `os.environ[k]`, `os.environ.get(k)`, `os.getenv(k)`, `k in os.environ`, and POSIX `os.environb` / `os.getenvb` as a sorted set of variable **names** only (`env_vars_read: ["FOO", "BAR"]`, including missing `KeyError` lookups, canonicalizing Windows keys and `env_allowlist_prefixes` case-insensitively, factoring per-file shared reads into `DynamicTraceFile::file_shared`, and **never** writing raw environment secret values to `--trace-out` or `dynamic_traces.json`; current `SET:<val>` vs `UNSET` state is hashed in memory during cache-key construction). Emits fail-closed `dynamic:environ_iter` / `dynamic:environ_bytes` taints on bulk iteration/copy or non-UTF-8 byte keys while ignoring ephemeral worker sandbox variables (`TMP`, `TEMP`, `TMPDIR`, `PYTEST_CURRENT_TEST`, `PYTHONPYCACHEPREFIX`, `PYRN_WORKER_ID`, `PYRN_PORT_START`, `PYRN_PORT_END`, `DJANGO_LIVE_TEST_SERVER_ADDRESS`, `COVERAGE_*`, `COV_CORE_*`).

### Isolated Python children

[New in 0.7.0](changelog.md#070-2026-12-14). A test that runs a small Python command can
reuse a passing result when PyRN can verify everything the child read. Install
the PyRN wheel alongside pytest in a clean CPython 3.12+ environment. Enable
the option in `.pyrn.toml` and run from the project root.

```toml
[runner]
follow_python_children = true
```

For example, put `Ada` in `name.txt` and save this command as `greet.py`.

```python
from pathlib import Path
import sys

print(Path(sys.argv[1]).read_text(encoding="utf-8").strip())
```

Save the test in its own `test_greet.py`.

```python
from pyrn.child import run_module

def test_greet():
    result = run_module("greet", "name.txt")
    assert result.stdout.strip() == "Ada"
```

```sh
python -m pytest -q
pyrn run --cache --trace-granularity symbol --trace-out ../trace.json
pyrn plan --trace-in ../trace.json --changed name.txt
pyrn run --cache
```

Both runners execute the same child. A change to the command or its input selects
the test. An edit covered only by a different test can skip it. The usual
[unknown-path policy](#unknown-path-policy-and-deletions) still applies.

- `run_module("tools.greet", "name.txt")` executes exactly `tools/greet.py`.
  `run_script("tools/greet.py", "name.txt")` takes the path directly. Each
  returns a `subprocess.CompletedProcess` with captured UTF-8 text and raises
  `CalledProcessError` on failure unless you set `check=False`.
- The interpreter starts in isolated mode with site processing disabled.
  The launcher compiles the named source directly, bypassing package initializers,
  import search and cached bytecode for that file. The project and installed
  packages are unavailable for imports. Use a normal subprocess when the test
  needs normal Python package startup.
- For verification, use a single plain test with a direct import, one assignment
  calling the launcher with at most 16 literal string arguments after the entry
  point, then simple assertions on `stdout`, `stderr` or `returncode`. Both test
  and command must fit in 64 KiB each. Supported commands use straight-line
  assignments, `sys.argv` indexing, `Path(...).read_text()` or `open(...).read()`,
  simple string operations, JSON conversion and printing. A parameterless
  `main()` and an `if __name__ == "__main__"` guard are supported.
- The launcher records up to eight distinct data files of at most 1 MiB each.
  Use regular project files with relative ASCII paths of up to 240 characters,
  using letters, digits, underscores, hyphens, periods and forward slashes.
  Symlinks, directory enumeration, environment reads, external data and
  grandchildren prevent reuse.

The embedded worker pairs a PEP 578 process event with the successful
`subprocess.run` return observed through PEP 669. The child installs its own
audit hook before executing the command. Traces retain the process event,
the actual input paths in `read_assets` and SHA-256 digests in
`verified_python_child`. The receipt omits arguments, environment values
and captured output. Treat file names and digests as potentially sensitive.

PyRN checks the complete receipt against the current tree when planning and
when reading or seeding the cache. Missing or stale evidence, failed launches,
partial startup, other process events, and unsupported code keep the conservative
rerun. An executable `.pth` overlay in a temporary environment can also prevent
verification. Ordinary subprocesses and traces from the standalone pytest
plugin retain their existing behavior.

### Sharing traces

By default, trace records include the names of environment variables a test reads, even
when the variable is unset. In 0.6.0, use `--redact-trace-env` to omit those names from
both exported files.

```sh
pyrn run --trace-out trace.json --json-out report.json --redact-trace-env
```

The option also covers records merged from previous traces. Each affected record carries
`dynamic:redacted_env_v1` so a later `--trace-in` run executes that test when selected.
The local and shared cache snapshots still retain the names needed for invalidation.
Review filenames, test IDs, failure messages, and captured output separately before sharing.

### Standalone pytest plugin

| Option | Default | Effect |
| --- | --- | --- |
| `--pyrn-trace-out <PATH>` | unset | Enable tracing and write `DynamicTraceFile` JSON to `PATH`. |
| `--pyrn-redact-trace-env` | `false` | **Added in 0.6.0.** Omit environment variable names from the standalone trace and mark affected tests for execution on replay. |
| `--pyrn-granularity <file\|test>` | `file` | Restart `sys.monitoring` once per test file or once per test item. |
| `--pyrn-trace-symbols` | `false` | Record `rel_path::qualname` entries in `executed_symbols`. |
| `--pyrn-no-audit` | `false` | Disable PEP 578 `sys.addaudithook`. |

## Confidence tiers and fail-closed fallback

| Tier (`--tier`) | Serialized name | Hashing | Symbol pruning | `conftest.py` policy | Comment-only edits |
| --- | --- | --- | --- | --- | --- |
| `strict` (default) | `strict_impacted` | AST (auto-raw for source-introspecting / parse-fallback tests) | Enabled (if `symbol_level_tia = true`) | Configured (`smart_fixture_scoped` default) | Skipped (except source-introspecting tests) |
| `transitive` | `transitive_impacted` | Raw BLAKE3 everywhere | Disabled (file-level closure) | Forced `strict_all_imports` | Treated as semantic change |
| `full` | `full_verified` | Raw BLAKE3 everywhere | Disabled | Forced `strict_all_imports` | Selects entire test suite |

### Global triggers (automatic `full_verified`)

Modifying, adding, or deleting any of these paths unconditionally escalates `effective_tier` to `full_verified` (even under `unknown_path_policy = "mapped_only"`):

- `pyproject.toml`, `uv.lock`, `pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `tox.ini`, `setup.cfg`, `setup.py`, `.python-version`
- `.pyrn.toml`, `pyrn.toml`
- `conftest.py`, `tests/conftest.py`
- Any path listed in `extra_full_triggers`

Exception for linter-only edits: when a modification to `pyproject.toml` touches only pure linter/formatter `[tool.*]` tables (`ruff`, `black`, `isort`, `mypy`, `pyright`, `flake8`, `pylint`, `bandit`, `typos`, `codespell`, `pre-commit`, `pydocstyle`, `yapf`, `interrogate`) or an edit to an inactive `setup.cfg` touches only exact-case linter sections (comparing all other lines verbatim), `pyrn` classifies the diff as `ChangedSymbols::NonGlobalAssetOnly`—suppressing global `full_verified` fallback while still selecting any tests with explicit static or dynamic asset edges reading that config file.

### Workspace dependency changes

[New in 0.7.0](changelog.md#070-2026-12-14). With [isolated uv workspaces](configuration.md#isolated-uv-workspaces)
enabled, strict `pyrn plan --base`, `pyrn run --tia --base` and embedded plans
with both trees resolve the root manifest and lock separately on each revision.
PyRN follows group includes, runtime, development and optional dependency edges,
including transitive dependencies. It compares the [same fingerprints](caching.md#workspace-dependency-keys)
used for cache lookup. A private dependency change selects the owning member,
tests outside declared members, and tests with evidence of cross-member imports,
manifest reads or unresolved file access. A selected file reports
`workspace:uv.lock` or `workspace:pyproject.toml`.

Installing a member by its bare name from a default development group does
not make the member's private dependency tree global when the manifest and
lock both confirm the [workspace source](configuration.md#isolated-uv-workspaces).
Tests can still observe a shared input without importing a package. For example,
a test that reads lockfiles through `Path.cwd().glob("*.lock")` must run even
when the changed dependency belongs to another member.

Shared dependencies, root project dependencies, changes to default or unassigned groups,
pytest and plugin packages, and changes to build, source or test settings retain
global invalidation. Marker-bearing requirements and their reachable packages
are shared across environments. PyRN never drops a branch based on the host OS.
The supported lock format is uv version 1, revisions 1 through 5, with a single
locked record per normalized distribution name. Missing references, split
resolutions, unsupported lock or workspace layouts, incomplete inputs,
`extra_full_triggers`, and a path list without a base keep the full fallback.

### Unknown-path policy and deletions

!!! note "New in 0.7.0"
    [Strict impact analysis](changelog.md#070-2026-12-14) can skip a deleted Python
    module when all its consumers were removed in the same change. With
    `pyrn plan --base HEAD` or `pyrn run --base HEAD`, PyRN checks the earlier
    import graph and the remaining files. This requires deletion of regular
    Python files, including their tests, with no unaccounted collection
    effects. The CLI checks for [external plugins](#selecting-individual-fixture-consumers)
    because hooks can import removed helpers. Other regular files can change
    in the same commit. PyRN reconstructs the earlier tree and selects tests
    for those edits separately. A surviving consumer in either tree, a change
    to import resolution, dynamic lookups or incomplete history keeps the full run.
    Checking a module with `importlib.util.find_spec()` or `pytest.importorskip()`
    also counts as consuming it, even if the test never imports the module.
    Listing removed paths with `--changed` alone gives
    PyRN no evidence about their former consumers.

If a semantically changed file reaches zero tests through dependency edges, directory watchers, or migration rules:

- It is treated as non-impacting only if:
  - it matches a configured `[tia].tia_exclude` path/glob (or CLI `--tia-exclude`), in which case it is recorded under `excluded_changed_files` and skipped before impact propagation,
  - it is an unreferenced file matching `ignore` / `ignore_globs` or a known unreferenced documentation/metadata/Helm chart file (`.md`, `.txt`, `.rst`, `.png`, `.jpg`, `.svg`, `.pdf`, `LICENSE`, `CODEOWNERS`, `mkdocs.yml`, `.github/dependabot.yml`, `.gitignore`, Helm `Chart.yaml`/`values*.yaml`/`templates/*`, etc.),
  - it is a `ChangedSymbols::NonGlobalAssetOnly` linter-only config edit,
  - it is a known Python module whose reverse edges were all legitimately pruned by symbol-level TIA (`file_symbol_pruned > 0`),
  - it is a `TYPE_CHECKING`-only module with zero runtime dependents and no test-reachable unresolved dynamic importers, or
  - it is an unreferenced **deleted test file** (when all remaining Python files parse cleanly, `python_files` is not a catch-all, and no unexempted test-reachable unresolved dynamic importers exist—so deleting an unused test or renaming via `git mv` does not trigger a full fallback or wipe CAS; explicit `--changed` entries normalize duplicate `/` and `.` segments, repository-root or CWD prefixes, and case-insensitive on-disk casing, and check `symlink_metadata` on disk before classifying an unindexed path as `Deleted`).
- When an unresolved dynamic importer (such as `importlib.import_module(var)`) or dynamic code/subprocess executor (`uses_dynamic_file_exec`: `subprocess.*`, `os.system`, `runpy`, `eval`, `exec`, `compile`) triggers `dynamic_import_suspect` fan-out on Python edits/deletions—or when a module with `uses_dynamic_file_exec` or `parse_fallback` triggers `dynamic_asset_exec_suspect` / `deleted_dynamic_asset_exec_suspect` fan-out on non-Python repository asset edits/deletions—`pyrn plan` names each offending module, its trigger reason(s), and its affected test count under `Dynamic imports` (and in JSON `impact.dynamic_import_sources`) so you can inspect or selectively exempt dynamic importers/executors via `--exempt-dynamic-import <module>` or `[tia].exempt_dynamic_imports` (`parse_fallback` modules are never exemptible). Likewise, modules with unproven reflective namespace access (`uses_unresolved_namespace`: `getattr`, `typing.get_type_hints`, `sys.modules`, `.modules`, foreign `__dict__`/`__globals__`) disable symbol-level pruning across their dependents and re-run on Python or referenced asset edits while suppressing selection on unreferenced non-Python safe-doc, ignored, and `NonGlobalAssetOnly` edits.
- Deleted non-test Python source modules remain fail-closed under `unknown_path_policy = "full"` (and retain wildcard `*`, Django synthetic, and unexempted unresolved dynamic importer dependents).
- Otherwise, under `unknown_path_policy = "full"` (the default), `pyrn` fails closed and escalates to `full_verified`. Under `unknown_path_policy = "mapped_only"`, unmapped paths do not trigger full fallback (while still selecting test-reachable unexempted unresolved dynamic importers for affected Python files).

## Soundness limits and caveats

Static TIA is fast and fail-closed on unmapped files, but has inherent static-analysis boundaries you should account for when designing CI gates:

- **Computed dynamic imports**: `importlib.import_module(f"plugins.{name}")` or reflection built from non-literal strings cannot be resolved statically; collect dynamic traces (`--trace` / `--trace-in`) to record those runtime edges.
- **Unindexed third-party or binary changes**: edits to site-packages outside the repository without changing `uv.lock` or `pyproject.toml`, or changes to external services/databases, are invisible to repository tree diffing.
- **Custom import hooks or metaclass registries**: module registration executed only via side effects outside standard imports, `pytest_plugins`, or Django semantic conventions may require dynamic traces or `extra_full_triggers`.
- **Non-standard source-reading tests**: comment-only skipping auto-protects `inspect.getsource`, `inspect.getsourcelines`, `ast.parse`, `tokenize.generate_tokens`, and `.__doc__`; tests that read their own `.py` source via `Path(__file__).read_text()` should use `--tier transitive` or dynamic traces (which add a `dynamic_trace_asset` edge).
- **Recommended tiering**: use `--tier strict` for inner-loop development and PR iteration, and `--tier transitive` or `--tier full` for merge-queue and release verification. See [CI adoption](ci-adoption.md) and [Benchmarks](benchmarks.md).
