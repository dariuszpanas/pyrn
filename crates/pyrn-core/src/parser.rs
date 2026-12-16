//! Parallel Python 3.12+ AST analyzer, dual BLAKE3 hasher (`raw_hash` + `ast_hash`),
//! and per-symbol AST dependency table for sound symbol-level TIA refinement.
//!
//! Pure over raw `&[u8]` slices (zero filesystem I/O, `#![forbid(unsafe_code)]`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ruff_python_ast::{
    self as ast, Comprehension, Decorator, ExceptHandler, Expr, Operator, Parameters, Stmt,
};
use ruff_text_size::Ranged;
use serde::{Deserialize, Serialize};

mod canonical;
pub(crate) mod fixture_scope;
mod method_return;

impl ParsedPyFile {
    /// Fast prefilter only. A projection cannot authorize reuse on its own.
    #[must_use]
    pub fn has_method_projection(&self) -> bool {
        !self.method_returns.is_empty()
    }
}
pub(crate) mod passive_provider;
mod type_registry;
use canonical::{hash_length, hash_stmt, hash_stmts, hash_text};
use type_registry::TypeRegistryExposures;
pub(crate) use type_registry::can_contain_registry;
pub use type_registry::{TypeRegistryCandidate, TypeRegistryKind};

pub(crate) const TYPE_REGISTRY_TAINT_PREFIX: &str = "call:reflect.type_registry.";
pub(crate) const TYPE_EXPORT_TAINT_PREFIX: &str = "call:reflect.type_export.";

use crate::config::PyrnConfig;
use crate::tree::{DOMAIN_AST_BLOB, DOMAIN_AST_PREAMBLE, DOMAIN_AST_SYMBOL};

/// Parsed import statement (top-level or local).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportRef {
    pub module: Option<String>,
    pub names: Vec<String>,
    pub level: usize,
    pub is_local: bool,
    /// True for `import a.b` (whole-module import) vs `from a.b import sym`.
    pub is_whole_module: bool,
    /// True for `from a.b import *`.
    pub is_wildcard: bool,
    /// True for `try: import mod; mod._attr = None except ImportError: pass` cache clearers.
    pub is_cache_reset_only: bool,
    /// True if inside a conftest fixture that is either non-autouse or DB-conditional.
    pub in_fixture_scope_filtered: bool,
    /// Enclosing top-level symbol name if this import is inside a `def`/`class` body.
    pub enclosing_symbol: Option<String>,
    /// Mapping from original imported symbol name -> local bound alias name(s) when `asname` is used
    /// (e.g. `from .a import foo as bar` records `"foo" -> ["bar"]`).
    #[serde(default)]
    pub aliases: BTreeMap<String, Vec<String>>,
}

/// Top-level symbol kind inside a Python module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function,
    Class,
    Constant,
    StdlibImport,
    /// Non-stdlib `from mod import sym` binding (hashed in preamble too, so adding/changing
    /// the import itself stays conservative, while downstream edits to `sym` propagate cleanly).
    ImportedName,
}

/// Top-level symbol definition with its canonical AST BLAKE3 hash and intra-module identifier refs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolDef {
    pub name: String,
    pub kind: SymbolKind,
    pub ast_hash: String,
    /// All unqualified identifier (`Expr::Name`) references inside this symbol's definition.
    pub referenced_names: BTreeSet<String>,
    /// Intra-module identifier references excluding class-owned `@pytest.fixture` method bodies
    /// (whose taint closures are tracked per `FixtureDef` rather than class-wide).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub taint_referenced_names: BTreeSet<String>,
    /// Static impurity / taint reasons observed inside this symbol's lazy body (`call:...`, `network:...`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taint_reasons: Vec<String>,
    /// True when this symbol's body references checkout-location-dependent state (`__file__`,
    /// `os.getcwd()`, `Path.resolve()`, `sys.path`, frame/traceback filenames, etc.).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uses_checkout_location: bool,
}

/// Result of comparing two versions of a Python module at the symbol level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ChangedSymbols {
    /// Comment/whitespace/formatting-only edit: zero semantic AST change.
    None,
    /// Only these specific top-level symbols changed (module preamble unchanged, zero side effects).
    Some { names: BTreeSet<String> },
    /// Module preamble changed, file added, parse fallback, or non-symbol edit -> full file.
    All,
    /// Non-test configuration edit (e.g. `[tool.ruff]` in `pyproject.toml` or `[flake8]` in
    /// inactive `setup.cfg`): suppresses global invalidation while still propagating to explicit
    /// file/asset dependents that read the config file.
    NonGlobalAssetOnly,
    /// File was deleted (or renamed away) between base and candidate.
    Deleted,
}

/// Discovered pytest fixture definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureDef {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub def_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    pub scope: String,
    pub autouse: bool,
    pub params: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taint_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uses_checkout_location: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub referenced_names: BTreeSet<String>,
    pub is_db_conditional: bool,
    pub is_cache_reset_only: bool,
    /// True when this fixture may execute deferred teardown logic after setup returns
    /// (`yield` / `yield from`, `addfinalizer` / `add_cleanup`, non-readonly `request` usage,
    /// `atexit` / `weakref.finalize`, or a non-fixture wrapper decorator).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_deferred_teardown: bool,
    pub local_import_targets: Vec<String>,
}

impl FixtureDef {
    #[must_use]
    pub fn def_symbol_name(&self) -> &str {
        if self.def_name.is_empty() {
            &self.name
        } else {
            &self.def_name
        }
    }
}

/// Top-level class inheritance, marker, and candidate-method metadata for cross-file
/// `TestCase` / Django trait propagation in `DependencyGraph::build`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClassHierarchyInfo {
    pub name: String,
    pub bases: Vec<String>,
    pub direct_is_unittest: bool,
    pub direct_is_django_testcase: bool,
    pub enables_django_databases: bool,
    pub is_bare_simple_testcase: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usefixtures: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_tests: Vec<TestNode>,
    /// True when the class directly or conditionally defines/binds an xunit/`unittest`
    /// shared class lifecycle hook (`setup_class`/`teardown_class`/`setUpClass`/`tearDownClass`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_shared_class_hook: bool,
}

/// Discovered pytest test item (function or class method).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestNode {
    pub nodeid: String,
    pub file_path: String,
    pub symbol_name: String,
    pub class_name: Option<String>,
    pub markers: Vec<String>,
    pub fixture_params: Vec<String>,
    pub is_unittest_subclass: bool,
    pub uses_django_db: bool,
    pub uses_django_client_or_url: bool,
    pub uses_django_admin: bool,
    pub ast_hash: String,
    pub taint_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uses_checkout_location: bool,
}

/// A single top-level assignment of the form `binding = module.member`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleAttributeBinding {
    pub binding: String,
    pub module: String,
    pub member: String,
}

/// A module attribute binding to a directly defined, reflective-returning function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardedReflectiveReexport {
    pub assignment: ModuleAttributeBinding,
    pub owner_module: String,
    pub provider_file: String,
    pub provider_module: String,
}

impl GuardedReflectiveReexport {
    pub(crate) fn witness(&self, file: &str, line: u32) -> String {
        format!(
            "{file}\0{line}\0{}\0{}\0{}\0{}\0{}\0{}",
            self.assignment.binding,
            self.assignment.module,
            self.assignment.member,
            self.owner_module,
            self.provider_file,
            self.provider_module,
        )
    }
}

/// A version-dependent alias needs a live witness of the alternative definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct GuardedTypeExport {
    pub alias_line: u32,
    pub definition_line: u32,
}

/// Complete extracted AST metadata for one Python file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedPyFile {
    pub rel_path: String,
    pub raw_hash: String,
    pub ast_hash: String,
    /// Canonical AST hash of top-level executable statements outside pure `def`/`class`/pure-assign/stdlib-import.
    pub module_preamble_hash: String,
    /// Top-level symbols defined in this module (for sound symbol-level TIA & closure hashing).
    pub symbols: BTreeMap<String, SymbolDef>,
    /// Names referenced directly in module-level executable preamble statements.
    pub preamble_referenced_names: BTreeSet<String>,
    /// Preamble dependencies used with a verified module-only initializer trace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) initializer_preamble_referenced_names: Option<BTreeSet<String>>,
    /// Names referenced eagerly at module import time for taint reachability (excludes bodies of
    /// functions decorated strictly with proven lazy wrappers such as `@pytest.fixture`,
    /// `@pytest_asyncio.fixture`, `@pytest.mark.*`, or pure stdlib decorators, while retaining
    /// their decorator/default/annotation header references).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub eager_taint_referenced_names: BTreeSet<String>,
    /// An import may inspect a callback, evaluate model fields or call a reflective function.
    /// Optional placement hint. Older parse records can omit it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub collection_reflection_hint: bool,
    /// Candidate base modules to resolve against the checkout during graph construction.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) collection_field_modules: BTreeSet<String>,
    pub parse_fallback: bool,
    pub imports: Vec<ImportRef>,
    pub pytest_plugins: Vec<String>,
    pub fixtures: Vec<FixtureDef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hook_symbols: Vec<String>,
    /// True when the module directly or conditionally defines/binds/imports an xunit/`unittest`
    /// shared module lifecycle hook (`setup_module`/`teardown_module`/`setUpModule`/`tearDownModule`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_shared_module_hook: bool,
    pub tests: Vec<TestNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<ClassHierarchyInfo>,
    pub string_module_refs: Vec<String>,
    /// Module/symbol references extracted from explicit dynamic import, patch, or config call sites
    /// (`importlib.import_module`, `unittest.mock.patch`, `monkeypatch.setattr`,
    /// `werkzeug.utils.import_string`, Flask `app.config.from_object`, `__import__`, etc.),
    /// paired with the optional enclosing top-level symbol name.
    #[serde(default)]
    pub explicit_module_refs: Vec<(String, Option<String>)>,
    /// Older cache entries could miss module probes or reads through a directory listing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) has_lookup_probe: bool,
    /// Package module names iterated via `pkgutil.iter_modules` / `pkgutil.walk_packages`.
    #[serde(default)]
    pub pkgutil_package_refs: Vec<String>,
    pub django_call_commands: Vec<String>,
    pub asset_path_refs: Vec<String>,
    /// Literal presence, file-kind and size probes do not emit a Python open event.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) existence_probes: BTreeSet<String>,
    /// Only an explicit directory scan can turn a broad source root into a watcher.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) scanned_code_roots: BTreeSet<String>,
    /// Pending proof only. The graph can narrow these reads after checking for outside callers.
    #[serde(skip)]
    pub(crate) module_path_reads: Option<Box<ModulePathReads>>,
    /// Literal paths occurring exclusively inside a single lazy test or fixture body.
    /// Older parse records have no proof and keep the file-wide dependency.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) asset_body_owners: BTreeMap<String, String>,
    pub env_vars_read: Vec<String>,
    /// True when the file imports `django`, `pytest_django`, or `rest_framework`.
    #[serde(default)]
    pub imports_django: bool,
    pub uses_django_db_module: bool,
    pub uses_migration_executor: bool,
    pub uses_django_admin: bool,
    pub uses_django_client_or_url: bool,
    pub uses_django_settings: bool,
    pub uses_django_tasks: bool,
    pub uses_source_introspection: bool,
    /// Namespace access whose runtime targets cannot be proved from a constant lookup.
    /// Retained for module-wide impact analysis and conservative cache eligibility.
    #[serde(default)]
    pub uses_unresolved_namespace: bool,
    /// Owners of unresolved namespace accesses when every site is in a deferred body.
    /// An empty set provides no scope proof for a reflective module.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) namespace_scoped_symbols: BTreeSet<String>,
    /// True when the file may execute other files dynamically (subprocess, runpy, exec, etc.),
    /// keeping `RepoAssetLiteral`/`RepoAssetDirPrefix` edges transitively expanded.
    #[serde(default)]
    pub uses_dynamic_file_exec: bool,
    /// True when the file accesses a file/asset reader reflectively without statically resolved
    /// literal path arguments (e.g. `f = getattr(io, "open")`, `getattr(io, k)("VERSION")`,
    /// `getattr(io, "open")(path_var)`, `vars(io)["open"]`, `io.__dict__`), preserving off-closure
    /// asset invalidation without treating `.py` asset literals as executed Python imports.
    #[serde(default)]
    pub uses_unresolvable_asset_io: bool,
    /// Subset of `uses_unresolvable_asset_io`: unaudited content/stat/reflective asset I/O
    /// (default fail-closed bucket for every site not proven audited, existence-only, or lexical).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uses_unresolvable_content_asset_io: bool,
    /// Subset of `uses_unresolvable_asset_io`: sites unconditionally observed by PEP 578 audit
    /// hooks (builtin and pathlib reads, `glob.glob`/`glob.iglob`, `ctypes` loader escapes).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uses_unresolvable_audited_asset_io: bool,
    /// All audited sites are direct file reads. Missing evidence (including older
    /// parse records) keeps the checkout-local treatment of other dynamic I/O.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) only_direct_audited_reads: bool,
    /// Subset of `uses_unresolvable_asset_io`: direct existence/file-kind/symlink-target probes
    /// (`exists`, `isfile`, `isdir`, `islink`, `realpath`, `resolve`, `readlink`, etc.) whose
    /// return value is invariant under in-place content edits to existing regular files with
    /// unchanged git mode (`100644`/`100755`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uses_unresolvable_existence_asset_io: bool,
    /// Subset of `uses_unresolvable_asset_io`: purely lexical path normalization against CWD
    /// (`os.path.abspath`, `posixpath.abspath`, `ntpath.abspath`), which never touches repo files.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uses_unresolvable_lexical_asset_io: bool,
    /// True when the file invokes a dynamic module loader (`import_module`, `__import__`,
    /// `import_string`, `from_object`, `spec_from_file_location`, etc.) with a non-literal or
    /// unresolvable target expression.
    #[serde(default)]
    pub uses_unresolvable_dynamic_import: bool,
    /// Module-level (eager/import-time) vs lazy symbol-scoped (`fn` or `Class.method`) dynamic
    /// import, dynamic file-exec, and asset-IO attribution for sound symbol-level TIA & trace
    /// discharge.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub module_dynamic_import: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub symbol_dynamic_import: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub module_dynamic_file_exec: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub symbol_dynamic_file_exec: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub module_content_asset_io: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub symbol_content_asset_io: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub module_audited_asset_io: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub symbol_audited_asset_io: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub module_existence_asset_io: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub symbol_existence_asset_io: BTreeSet<String>,
    /// Dynamic-site bitmask (`DYN_MASK_*`) occurring strictly outside any top-level or
    /// single-level-class `def`/`async def` body (module statements, decorators, default
    /// arguments, annotations, class bases, class-body statements, or nested classes).
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub top_level_dynamic_mask: u8,
    /// Dynamic-site bitmask (`DYN_MASK_*`) per `def`/`async def` qualname (`fn` or `Cls.method`),
    /// including decorated functions and subclass methods whose execution is unconditionally
    /// observed by PEP 669 `+symbols` (`PY_START` + collection `_import_syms_by_file`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fn_dynamic_sites: BTreeMap<String, u8>,
    /// Human-readable static trigger reason(s) behind `uses_unresolvable_dynamic_import`,
    /// `uses_dynamic_file_exec`, or `parse_fallback` (e.g. `"importlib.import_module(<dynamic>)"`,
    /// `"subprocess.run"`, `"runpy.run_path"`, `"parse_fallback"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_import_reasons: Vec<String>,
    pub module_taint_reasons: Vec<String>,
    /// Taint reasons for conditional top-level `def`/`class` symbols (e.g. inside `if`/`try`)
    /// that have no standalone `symbols` table entry because their enclosing statement is hashed
    /// into `module_preamble_hash`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub conditional_symbol_taint_reasons: BTreeMap<String, Vec<String>>,
    /// Merged, sorted 1-based inclusive `(start_line, end_line)` spans containing static
    /// `:reflect.` taint sites for each top-level symbol (used by PEP 669 targeted local `LINE`
    /// tracing). Omitted symbols fail closed on `PY_START`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub symbol_reflect_lines: BTreeMap<String, Vec<(u32, u32)>>,
    /// Plain classes whose reflection sites are all inside known method bodies.
    /// Keep the original class spans for consumers that trace executed lines.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub class_reflect_methods: BTreeMap<String, BTreeSet<String>>,
    /// Top-level symbols whose static `:reflect.` sites lacked a reliable statement line span
    /// (must fail closed on `PY_START` even if cross-module propagation adds other spans).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub symbol_reflect_lines_incomplete: BTreeSet<String>,
    /// Narrow `def m(self): return {..., 'request': getattr(self, 'request', <lit>)}` method spans
    /// keyed by `top_sym`, monitored at runtime via unconditional PEP 669 `PY_START` fail-closed
    /// tracking under `+getattr_ctx` (static taint stays `network:getattr.request.ctx`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub symbol_getattr_ctx_lines: BTreeMap<String, Vec<(u32, u32)>>,
    /// Module assignments guarded by the worker's POSIX cwd check.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub cwd_abspath_lines: BTreeSet<u32>,
    /// Function assignments whose interpreter-prefix normalization can be checked by the worker.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interpreter_prefix_lines: BTreeMap<String, BTreeSet<u32>>,
    /// True when any function/method in this file has a lazy default-parameter escape (e.g.
    /// `def h(fn=os.path.realpath):`) routed out of `module_taint_reasons` into `body_taints`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_lazy_default_escape: bool,
    /// True when module-level code calls or escapes `inspect.{signature,getfullargspec,getargspec,getcallargs}`
    /// or `inspect.Signature.from_callable` (which can extract lazy default escapes without calling `h`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub module_calls_signature_introspection: bool,
    /// Top-level symbols that call or escape `inspect` signature/default-introspection helpers.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub symbol_signature_introspection: BTreeSet<String>,
    /// True when any expression in this file escapes bare `os` or a non-`__file__` `Path(...)` instance.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_bare_os_escape: bool,
    /// True when module-level code escapes bare `os` or a non-`__file__` `Path(...)` instance.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub module_bare_os_escape: bool,
    /// Top-level symbols that escape bare `os` or a non-`__file__` `Path(...)` instance.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub symbol_bare_os_escape: BTreeSet<String>,
    /// True when such a value escapes outside a tracked function body.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub top_level_bare_os_escape: bool,
    /// Function and method qualnames that escape bare `os` or a non-`__file__` path instance.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub fn_bare_os_escape: BTreeSet<String>,
    /// True when module-level code escapes an uninvoked dynamic reflective lookup on an unknown
    /// (parameter/arbitrary) receiver (gated on `has_bare_os_escape` in `DependencyGraph::build`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub module_escaped_dyn_reflect: bool,
    /// Top-level symbols that escape an uninvoked dynamic reflective lookup on an unknown receiver.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub symbol_escaped_dyn_reflect: BTreeSet<String>,
    /// True when an uninvoked unknown-receiver dynamic reflective lookup escapes outside any
    /// top-level or single-level-class `def`/`async def` body (for `+symbols` trace discharge).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub top_level_escaped_dyn_reflect: bool,
    /// Exact `def`/`async def` qualnames (`fn` or `Cls.method`) escaping an uninvoked dynamic
    /// reflective lookup on an unknown receiver (for `+symbols` trace discharge).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub fn_escaped_dyn_reflect: BTreeSet<String>,
    /// Methods whose unknown-receiver escapes are confined to candidate dataclass field reads.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dataclass_field_read_lines: BTreeMap<String, BTreeSet<u32>>,
    /// Exported top-level symbol names (or `Class.method` pairs) that return an uninvoked dynamic
    /// reflective lookup (e.g. `def get_reader(m, k): return getattr(m, k)`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub reflective_returning_symbols: BTreeSet<String>,
    /// Top-level symbols whose `return` forwards the result of another call (`sym -> {raw_callee}`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub forwarded_return_callees: BTreeMap<String, BTreeSet<String>>,
    /// Cross-module candidate callees whose return value is called or escaped, or that escape as a
    /// callable value: `(raw_callee, enclosing_top_sym, start_line, end_line, requires_bare_os)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invoked_return_callees: Vec<(String, Option<String>, u32, u32, bool)>,
    /// Direct top-level attribute assignments that can be checked against live bindings.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub module_attribute_bindings: BTreeMap<u32, ModuleAttributeBinding>,
    /// Conditional reflective escapes whose original taint remains until verified at runtime.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub guarded_reflective_reexports: BTreeMap<u32, GuardedReflectiveReexport>,
    /// Missing evidence leaves the conditional evaluator escape tainted.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) guarded_type_exports: BTreeMap<String, GuardedTypeExport>,
    /// Module-level constructor registries whose local reads are confined to type checks.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub passive_type_registries: BTreeMap<String, TypeRegistryCandidate>,
    #[serde(skip)]
    pub(crate) type_registry_exposures: TypeRegistryExposures,
    /// In-memory proof only. A missing proof always keeps normal cache dependencies.
    #[serde(skip)]
    pub(crate) passive_surface: Option<Box<passive_provider::Surface>>,
    #[serde(skip)]
    pub(crate) fixture_surface: Option<fixture_scope::Surface>,
    /// Raw source projections for individual terminal returns. Never sufficient for cache admission.
    #[serde(skip)]
    pub(crate) method_returns: BTreeMap<String, String>,
    /// Bare, zero-argument assertions for which a worker can check live inputs.
    /// This syntactic prefilter is never evidence of a passing result.
    #[serde(skip)]
    pub item_input_candidates: BTreeSet<String>,
    /// True when module-level code, module-scoped hooks (`pytest_*`, `setup_module`, etc.), or
    /// source introspection may observe the checkout's filesystem path.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub module_uses_checkout_location: bool,
    /// Unqualified `Expr::Name` identifiers evaluated in non-attribute/non-callee value position
    /// (e.g. `repr(submod)` or `str(submod)`), used to detect module-object `__repr__` path leaks
    /// across `from pkg import submod` imports.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub bare_value_names: BTreeSet<String>,
    /// True when this module's top-level collection surface (as a pytest test module) is provably
    /// static and side-effect-free (fail-closed for empty-collection caching).
    #[serde(default)]
    pub has_pure_static_collection_surface: bool,
    /// True when importing this module as a dependency executes only provably pure top-level
    /// statements (allowing PEP 562 `def __getattr__` only when checked by importers).
    #[serde(default)]
    pub has_pure_static_import_surface: bool,
    /// True when the module defines or binds `__getattr__` or `__dir__` at top level.
    #[serde(default)]
    pub defines_module_getattr: bool,
    /// Top-level runtime imports executed during module import (excluding `if TYPE_CHECKING:`,
    /// `if __name__ == "__main__":`, and function/class-local imports).
    #[serde(default)]
    pub top_level_runtime_imports: Vec<ImportRef>,
    /// Names bound at runtime at module top level (excluding bare uninitialized `AnnAssign`,
    /// `if TYPE_CHECKING:`, and `if __name__ == "__main__":` bodies).
    #[serde(default)]
    pub top_level_runtime_bound_names: BTreeSet<String>,
    /// All module-scope names bound by assignments (including runtime-initialized objects like
    /// `app = Flask(__name__)`, annotated assignments, tuple unpacking, conditional blocks,
    /// defs/classes, and imports/re-exports). Used to resolve dotted references such as
    /// `"webapp.app"` when the attribute lives in the module preamble rather than `symbols`.
    #[serde(default)]
    pub module_bound_names: BTreeSet<String>,
    /// Imports appearing exclusively inside `if TYPE_CHECKING:` blocks (not executed at runtime,
    /// tracked only so editing a type-checking-only module does not trigger false `FullVerified`).
    #[serde(default)]
    pub type_checking_imports: Vec<ImportRef>,
}

impl ParsedPyFile {
    /// A computed read has to participate in static impact selection, but the
    /// operation itself does not reveal the checkout location. Callers still
    /// check how the path was obtained, including __file__ and cwd access.
    pub fn has_checkout_sensitive_asset_io(&self) -> bool {
        self.uses_unresolvable_asset_io
            && (!self.only_direct_audited_reads
                || self.uses_unresolvable_content_asset_io
                || self.uses_unresolvable_existence_asset_io
                || self.uses_unresolvable_lexical_asset_io)
    }

    pub(crate) fn has_module_reflective_escape(&self) -> bool {
        self.module_escaped_dyn_reflect || !self.guarded_reflective_reexports.is_empty()
    }

    pub(crate) fn has_top_level_reflective_escape(&self) -> bool {
        self.top_level_escaped_dyn_reflect || !self.guarded_reflective_reexports.is_empty()
    }

    /// Compute the intra-file forward symbol closure needed to evaluate `seed_names`:
    /// all top-level symbols reachable by following `referenced_names` from `seed_names`.
    #[must_use]
    pub fn intra_symbol_deps(&self, seed_names: &BTreeSet<String>) -> BTreeSet<String> {
        if self.uses_unresolved_namespace {
            return self.symbols.keys().cloned().collect();
        }
        self.lexical_symbol_deps(seed_names)
    }

    pub(crate) fn lexical_symbol_deps(&self, seed_names: &BTreeSet<String>) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        for name in seed_names {
            if self.symbols.contains_key(name) && visited.insert(name.clone()) {
                queue.push_back(name.clone());
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(def) = self.symbols.get(&curr) {
                for r in &def.referenced_names {
                    if self.symbols.contains_key(r) && visited.insert(r.clone()) {
                        queue.push_back(r.clone());
                    }
                }
            }
        }
        visited
    }

    /// Compute the intra-file forward symbol closure of `seed_names` for static taint BFS,
    /// returning borrowed `&str` keys into `self.symbols` with zero `String` allocations.
    #[must_use]
    pub fn intra_taint_symbol_deps_borrowed<'a>(
        &'a self,
        seed_names: impl IntoIterator<Item = &'a str>,
    ) -> std::collections::HashSet<&'a str> {
        let mut visited: std::collections::HashSet<&'a str> = std::collections::HashSet::new();
        if self.uses_unresolved_namespace {
            visited.reserve(self.symbols.len());
            for k in self.symbols.keys() {
                visited.insert(k.as_str());
            }
            return visited;
        }
        let mut stack: Vec<&'a str> = Vec::new();
        for name in seed_names {
            if let Some((k, _)) = self.symbols.get_key_value(name)
                && visited.insert(k.as_str())
            {
                stack.push(k.as_str());
            }
        }
        while let Some(curr) = stack.pop() {
            if let Some(def) = self.symbols.get(curr) {
                for r in &def.taint_referenced_names {
                    if let Some((k, _)) = self.symbols.get_key_value(r.as_str())
                        && visited.insert(k.as_str())
                    {
                        stack.push(k.as_str());
                    }
                }
            }
        }
        visited
    }

    #[must_use]
    pub fn intra_taint_symbol_deps(&self, seed_names: &BTreeSet<String>) -> BTreeSet<String> {
        if self.uses_unresolved_namespace {
            return self.symbols.keys().cloned().collect();
        }
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        for name in seed_names {
            if self.symbols.contains_key(name) && visited.insert(name.clone()) {
                queue.push_back(name.clone());
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(def) = self.symbols.get(&curr) {
                for r in &def.taint_referenced_names {
                    if self.symbols.contains_key(r) && visited.insert(r.clone()) {
                        queue.push_back(r.clone());
                    }
                }
            }
        }
        visited
    }

    /// Compute the intra-file reverse symbol closure of `changed_syms`:
    /// all top-level symbols in this file that directly or transitively reference any symbol in `changed_syms`.
    /// Returns `None` if any changed symbol is referenced by top-level preamble code (meaning the
    /// whole module's import-time behavior may have changed -> degrade conservatively to `All`).
    #[must_use]
    pub fn affected_exports(&self, changed_syms: &BTreeSet<String>) -> Option<BTreeSet<String>> {
        if self.parse_fallback || self.uses_unresolved_namespace {
            return None;
        }
        // Build reverse intra-file reference map: target_sym -> referencing_syms
        let mut rev: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (sym_name, def) in &self.symbols {
            for r in &def.referenced_names {
                rev.entry(r.as_str()).or_default().push(sym_name.as_str());
            }
        }

        let mut affected = BTreeSet::new();
        let mut queue = VecDeque::new();
        for s in changed_syms {
            if affected.insert(s.clone()) {
                queue.push_back(s.clone());
            }
        }
        while let Some(curr) = queue.pop_front() {
            // If module-level executable preamble directly references an affected symbol,
            // import-time behavior of the module could change for ALL importers -> fail closed.
            if self.preamble_referenced_names.contains(&curr) {
                return None;
            }
            if let Some(callers) = rev.get(curr.as_str()) {
                for &caller in callers {
                    if affected.insert(caller.to_string()) {
                        queue.push_back(caller.to_string());
                    }
                }
            }
        }
        Some(affected)
    }

    /// Compute a symbol-scoped BLAKE3 digest for a caller that imports ONLY `requested_names`.
    /// Falls back to full `self.ast_hash` if any requested name is unknown (e.g. re-export / `__getattr__`)
    /// or if this file had a parse fallback.
    #[must_use]
    pub fn symbol_scoped_digest(&self, requested_names: &BTreeSet<String>) -> String {
        if self.parse_fallback || self.uses_unresolved_namespace || requested_names.is_empty() {
            return self.ast_hash.clone();
        }
        // Fail closed to full AST hash if any requested symbol isn't a known top-level symbol
        // (e.g., dynamically constructed or re-exported via non-stdlib `from x import y`).
        if requested_names
            .iter()
            .any(|n| !self.symbols.contains_key(n))
        {
            return self.ast_hash.clone();
        }
        let closure = self.intra_symbol_deps(requested_names);
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"pyrn.sym-slice.v2\0");
        hash_text(&mut hasher, &self.module_preamble_hash);
        hash_length(&mut hasher, closure.len());
        for sym in closure {
            hash_text(&mut hasher, &sym);
            // The closure contains only names present in this symbol table.
            hash_text(&mut hasher, &self.symbols[&sym].ast_hash);
        }
        hasher.finalize().to_hex().to_string()
    }
}

/// Compare two parsed snapshots of the same Python file and return the exact changed symbols.
#[must_use]
pub fn diff_python_symbols(before: &ParsedPyFile, after: &ParsedPyFile) -> ChangedSymbols {
    if before.parse_fallback || after.parse_fallback {
        return if before.raw_hash == after.raw_hash {
            ChangedSymbols::None
        } else {
            ChangedSymbols::All
        };
    }
    if before.ast_hash == after.ast_hash {
        return ChangedSymbols::None;
    }
    if before.module_preamble_hash != after.module_preamble_hash {
        return ChangedSymbols::All;
    }

    let mut changed = BTreeSet::new();
    for (name, after_def) in &after.symbols {
        match before.symbols.get(name) {
            Some(before_def) if before_def.ast_hash == after_def.ast_hash => {}
            _ => {
                changed.insert(name.clone());
            }
        }
    }
    for name in before.symbols.keys() {
        if !after.symbols.contains_key(name) {
            // Deleting or renaming a top-level symbol can break `from mod import name` at import
            // time even in modules that only re-export it (e.g. `__init__.py`) -> fail closed.
            return ChangedSymbols::All;
        }
    }

    if changed.is_empty() {
        // AST changed in a way not captured by symbol hashes (conservative fail-closed)
        ChangedSymbols::All
    } else {
        ChangedSymbols::Some { names: changed }
    }
}

pub(crate) const DB_FIXTURES: &[&str] = &[
    "db",
    "transactional_db",
    "django_db_reset_sequences",
    "django_db_serialized_rollback",
    "admin_client",
    "admin_user",
    "live_server",
];

fn is_django_ecosystem_module(module: &str) -> bool {
    module == "django"
        || module.starts_with("django.")
        || module == "pytest_django"
        || module.starts_with("pytest_django.")
        || module == "rest_framework"
        || module.starts_with("rest_framework.")
}

/// Standard-library top-level modules guaranteed free of first-party import-time side effects.
/// Adding `import secrets` or `from pathlib import Path` binds a symbol without changing
/// the module preamble for unrelated functions in the same file.
const PURE_STDLIB_ROOTS: &[&str] = &[
    "__future__",
    "abc",
    "argparse",
    "array",
    "asyncio",
    "base64",
    "bisect",
    "collections",
    "concurrent",
    "contextlib",
    "copy",
    "csv",
    "dataclasses",
    "datetime",
    "decimal",
    "enum",
    "errno",
    "fnmatch",
    "fractions",
    "functools",
    "glob",
    "gzip",
    "hashlib",
    "heapq",
    "hmac",
    "html",
    "http",
    "importlib",
    "inspect",
    "io",
    "ipaddress",
    "itertools",
    "json",
    "logging",
    "math",
    "mimetypes",
    "numbers",
    "operator",
    "os",
    "pathlib",
    "platform",
    "pprint",
    "queue",
    "random",
    "re",
    "secrets",
    "shlex",
    "shutil",
    "signal",
    "socket",
    "sqlite3",
    "stat",
    "statistics",
    "string",
    "struct",
    "subprocess",
    "sys",
    "tarfile",
    "tempfile",
    "textwrap",
    "threading",
    "time",
    "tomllib",
    "traceback",
    "types",
    "typing",
    "unittest",
    "urllib",
    "uuid",
    "warnings",
    "weakref",
    "zipfile",
    "zlib",
];

/// Parse a Python file's bytes into structured TIA metadata, symbol table, and dual BLAKE3 hashes.
#[must_use]
pub fn parse_python_file(
    rel_path: &str,
    bytes: &[u8],
    raw_hash: &str,
    config: &PyrnConfig,
) -> ParsedPyFile {
    parse_python_file_with_registry_scan(rel_path, bytes, raw_hash, config, false)
}

pub(crate) fn parse_python_file_with_registry_scan(
    rel_path: &str,
    bytes: &[u8],
    raw_hash: &str,
    config: &PyrnConfig,
    scan_registry_exposures: bool,
) -> ParsedPyFile {
    let owned_decoded: String;
    let source: &str = if bytes.is_ascii() {
        // Fast path: pure ASCII is valid UTF-8, Latin-1, and Windows-1252 identically.
        match std::str::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => {
                let lossy = String::from_utf8_lossy(bytes);
                return fallback_parsed(rel_path, raw_hash, &lossy, config);
            }
        }
    } else {
        match detect_pep263_encoding(bytes) {
            Pep263Encoding::Utf8 | Pep263Encoding::DefaultUtf8 => {
                match std::str::from_utf8(bytes) {
                    Ok(s) => s,
                    Err(_) => {
                        let lossy = String::from_utf8_lossy(bytes);
                        return fallback_parsed(rel_path, raw_hash, &lossy, config);
                    }
                }
            }
            Pep263Encoding::Latin1 => {
                owned_decoded = bytes.iter().map(|&b| b as char).collect();
                owned_decoded.as_str()
            }
            Pep263Encoding::Cp1252 => match decode_cp1252(bytes) {
                Some(s) => {
                    owned_decoded = s;
                    owned_decoded.as_str()
                }
                None => {
                    let lossy = String::from_utf8_lossy(bytes);
                    return fallback_parsed(rel_path, raw_hash, &lossy, config);
                }
            },
            Pep263Encoding::Unsupported => {
                let lossy = String::from_utf8_lossy(bytes);
                return fallback_parsed(rel_path, raw_hash, &lossy, config);
            }
        }
    };

    let parsed = ruff_python_parser::parse_unchecked(
        source,
        ruff_python_parser::ParseOptions::from(ruff_python_parser::Mode::Module)
            .with_target_version(ast::PythonVersion::PY314),
    );
    if !parsed.has_no_syntax_errors() {
        return fallback_parsed(rel_path, raw_hash, source, config);
    }
    let ast::Mod::Module(module) = parsed.into_syntax() else {
        return fallback_parsed(rel_path, raw_hash, source, config);
    };
    let suite = module.body;

    let ast_hash = compute_suite_ast_hash(&suite, source);
    let provenance = TopLevelProvenance::from_suite(&suite);
    let nested_rebindings = collect_nested_module_rebindings(&suite);
    let mut module_bound_names = nested_rebindings.clone();
    for stmt in &suite {
        collect_stmt_bound_names_shallow(stmt, &mut module_bound_names);
    }
    let SymbolTable {
        module_preamble_hash,
        mut symbols,
        preamble_referenced_names,
        eager_taint_referenced_names,
        decorated_parameter_call,
        initializer_preamble_referenced_names,
    } = extract_symbol_table(
        &suite,
        source,
        &provenance,
        &nested_rebindings,
        rel_path.rsplit('/').next() == Some("__init__.py"),
    );
    let pure_surface = compute_pure_static_surface(&suite, config);

    let verified_builtins_aliases = collect_verified_whole_module_aliases(
        &suite,
        &provenance,
        &nested_rebindings,
        &module_bound_names,
        "builtins",
    );
    let dunder_file_shadowed = source.contains("__file__")
        && (nested_rebindings.contains("__file__")
            || module_bound_names.contains("__file__")
            || suite_binds_ident_anywhere(&suite, "__file__"));
    let passive_type_registries =
        type_registry::collect_candidates(&suite, source, &provenance, &nested_rebindings);
    let mut ctx = ExtractCtx {
        rel_path: rel_path.to_string(),
        source,
        config,
        provenance: &provenance,
        nested_rebindings: &nested_rebindings,
        namespace_bindings: &module_bound_names,
        passive_type_registries,
        current_type_registry: None,
        current_type_export: None,
        verified_builtins_aliases,
        dunder_file_shadowed,
        is_conftest: rel_path == "conftest.py" || rel_path.ends_with("/conftest.py"),
        imports: Vec::new(),
        type_checking_imports: Vec::new(),
        pytest_plugins: Vec::new(),
        fixtures: Vec::new(),
        hook_symbols: BTreeSet::new(),
        tests: Vec::new(),
        classes: Vec::new(),
        string_module_refs: BTreeSet::new(),
        explicit_module_refs: BTreeSet::new(),
        has_lookup_probe: false,
        pkgutil_package_refs: BTreeSet::new(),
        current_enclosing_symbol: None,
        current_fn_qualname: None,
        in_class_body: false,
        django_call_commands: BTreeSet::new(),
        asset_path_refs: BTreeSet::new(),
        existence_probes: BTreeSet::new(),
        scanned_code_roots: BTreeSet::new(),
        local_path_reads: None,
        body_asset_refs: BTreeMap::new(),
        env_vars_read: BTreeSet::new(),
        module_markers: BTreeSet::new(),
        module_usefixtures: Vec::new(),
        module_taint_reasons: BTreeSet::new(),
        symbol_taint_reasons: BTreeMap::new(),
        current_reflect_range: None,
        symbol_reflect_lines: BTreeMap::new(),
        symbol_reflect_lines_incomplete: BTreeSet::new(),
        symbol_getattr_ctx_lines: BTreeMap::new(),
        active_getattr_ctx_range: None,
        cwd_abspath_lines: BTreeSet::new(),
        interpreter_prefix_lines: BTreeMap::new(),
        line_starts: Vec::new(),
        imports_django: false,
        unittest_testcase_aliases: BTreeSet::new(),
        django_call_command_aliases: BTreeSet::new(),
        django_reverse_aliases: BTreeSet::new(),
        uses_django_db_module: false,
        uses_migration_executor: false,
        uses_django_admin: false,
        uses_django_client_or_url: false,
        uses_django_settings: false,
        uses_django_tasks: false,
        uses_source_introspection: false,
        uses_unresolved_namespace: false,
        uses_dynamic_file_exec: false,
        uses_unresolvable_asset_io: false,
        uses_unresolvable_audited_asset_io: false,
        has_other_audited_io: false,
        uses_unresolvable_existence_asset_io: false,
        uses_unresolvable_lexical_asset_io: false,
        any_dynamic_flags: DynamicSiteFlags::default(),
        non_lazy_fn_dynamic_flags: DynamicSiteFlags::default(),
        fn_dynamic_sites: BTreeMap::new(),
        class_nesting_depth: 0,
        symbol_dynamic_import: BTreeSet::new(),
        symbol_dynamic_file_exec: BTreeSet::new(),
        symbol_content_asset_io: BTreeSet::new(),
        symbol_audited_asset_io: BTreeSet::new(),
        symbol_existence_asset_io: BTreeSet::new(),
        symbol_unresolved_namespace: BTreeSet::new(),
        current_class_is_eager: true,
        plain_top_classes: BTreeSet::new(),
        top_level_bound_names: BTreeSet::new(),
        redefined_top_names: BTreeSet::new(),
        in_resolved_reflected_io_callee: false,
        in_resolved_gfv_func: false,
        in_safe_sig_call: false,
        current_fixture_params_out: None,
        has_shared_module_hook: false,
        current_class_has_shared_hook: false,
        in_type_annotation_or_check: false,
        uses_unresolvable_dynamic_import: false,
        dynamic_import_reasons: BTreeSet::new(),
        has_lazy_default_escape: false,
        module_calls_signature_introspection: false,
        symbol_signature_introspection: BTreeSet::new(),
        has_bare_os_escape: false,
        module_bare_os_escape: false,
        symbol_bare_os_escape: BTreeSet::new(),
        top_level_bare_os_escape: false,
        fn_bare_os_escape: BTreeSet::new(),
        module_escaped_dyn_reflect: false,
        symbol_escaped_dyn_reflect: BTreeSet::new(),
        top_level_escaped_dyn_reflect: false,
        fn_escaped_dyn_reflect: BTreeSet::new(),
        dataclass_field_read_lines: BTreeMap::new(),
        reflective_returning_fns: BTreeSet::new(),
        top_level_reflective_returning: BTreeSet::new(),
        forwarded_return_callees: BTreeMap::new(),
        invoked_return_callees: Vec::new(),
        imported_symbol_bindings: BTreeSet::new(),
        local_callable_aliases: BTreeMap::new(),
        local_call_result_origins: BTreeMap::new(),
        local_io_call_result_origins: BTreeMap::new(),
        local_bound_names: BTreeSet::new(),
        current_local_fn_name: None,
        loader_module_aliases: BTreeMap::new(),
        loader_fn_aliases: BTreeMap::new(),
        scoped_module_registry_attrs: BTreeMap::new(),
        module_import_aliases: BTreeMap::new(),
        imported_module_bindings: BTreeSet::new(),
        bare_value_names: BTreeSet::new(),
    };

    for stmt in &suite {
        let mut names = BTreeSet::new();
        collect_stmt_bound_names_shallow(stmt, &mut names);
        for n in names {
            if !ctx.top_level_bound_names.insert(n.clone()) {
                ctx.redefined_top_names.insert(n);
            }
        }
        ctx.scan_top_level_metadata(stmt);
    }
    ctx.prescan_reflective_returning_fns(&suite);
    let mut guarded_type_exports = BTreeMap::new();
    for (idx, stmt) in suite.iter().enumerate() {
        if let Stmt::If(branch) = stmt
            && let Some((binding, site)) = ctx.guarded_type_export(&suite, idx, branch)
        {
            ctx.current_type_export = Some(branch.body[0].range());
            guarded_type_exports.insert(binding, site);
        }
        ctx.visit_top_stmt(stmt);
        ctx.current_type_export = None;
    }

    let mut conditional_symbol_taint_reasons: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut conditional_checkout_loc_syms: BTreeSet<String> = BTreeSet::new();
    for (sym_name, tset) in &ctx.symbol_taint_reasons {
        if let Some(sym_def) = symbols.get_mut(sym_name) {
            for r in tset {
                if r == INTERNAL_CHECKOUT_LOC_TAG {
                    sym_def.uses_checkout_location = true;
                } else if !sym_def.taint_reasons.contains(r) {
                    sym_def.taint_reasons.push(r.clone());
                }
            }
            sym_def.taint_reasons.sort();
        } else {
            let entry = conditional_symbol_taint_reasons
                .entry(sym_name.clone())
                .or_default();
            for r in tset {
                if r == INTERNAL_CHECKOUT_LOC_TAG {
                    conditional_checkout_loc_syms.insert(sym_name.clone());
                } else if !entry.contains(r) {
                    entry.push(r.clone());
                }
            }
            if entry.is_empty() {
                conditional_symbol_taint_reasons.remove(sym_name);
            } else {
                entry.sort();
            }
        }
    }

    let mod_uses_db = ctx.module_markers.contains("django_db") || ctx.uses_migration_executor;
    let mut mod_uses_checkout_location = ctx.uses_source_introspection
        || ctx.module_taint_reasons.contains(INTERNAL_CHECKOUT_LOC_TAG);
    for hook in &ctx.hook_symbols {
        if symbols.get(hook).is_some_and(|s| s.uses_checkout_location)
            || conditional_checkout_loc_syms.contains(hook)
        {
            mod_uses_checkout_location = true;
        }
    }
    let mod_taints: Vec<String> = ctx
        .module_taint_reasons
        .iter()
        .filter(|r| r.as_str() != INTERNAL_CHECKOUT_LOC_TAG)
        .cloned()
        .collect();
    let finalize_test_node = |t: &mut TestNode| {
        if strip_checkout_loc_tag(&mut t.taint_reasons) || mod_uses_checkout_location {
            t.uses_checkout_location = true;
        }
        for m in &ctx.module_markers {
            if !t.markers.contains(m) {
                t.markers.push(m.clone());
            }
        }
        for fx in &ctx.module_usefixtures {
            if !t.fixture_params.contains(fx) {
                t.fixture_params.push(fx.clone());
            }
            if DB_FIXTURES.contains(&fx.as_str()) {
                t.uses_django_db = true;
            }
        }
        if mod_uses_db {
            t.uses_django_db = true;
        }
        for m in &t.markers {
            if config.tainted_markers.iter().any(|tm| tm == m) {
                let tag = format!("marker:{m}");
                if !t.taint_reasons.contains(&tag) {
                    t.taint_reasons.push(tag);
                }
            }
        }
        for fx in &t.fixture_params {
            if is_checkout_location_fixture(fx) {
                t.uses_checkout_location = true;
            }
            if config.tainted_fixtures.iter().any(|tf| tf == fx) {
                let tag = format!("fixture:{fx}");
                if !t.taint_reasons.contains(&tag) {
                    t.taint_reasons.push(tag);
                }
            }
        }
        for r in &mod_taints {
            if !t.taint_reasons.contains(r) {
                t.taint_reasons.push(r.clone());
            }
        }
        // Propagate intra-file helper/class (`setUp`/helper function) taints reachable from this test.
        let root_sym = t.class_name.as_deref().unwrap_or(&t.symbol_name);
        let mut seen_syms = BTreeSet::from([root_sym.to_owned()]);
        let mut sym_queue = VecDeque::from([root_sym.to_owned()]);
        while let Some(curr) = sym_queue.pop_front() {
            if conditional_checkout_loc_syms.contains(&curr) {
                t.uses_checkout_location = true;
            }
            if let Some(cond_taints) = conditional_symbol_taint_reasons.get(&curr) {
                for r in cond_taints {
                    if !t.taint_reasons.contains(r) {
                        t.taint_reasons.push(r.clone());
                    }
                }
            }
            if let Some(sdef) = symbols.get(&curr) {
                if sdef.uses_checkout_location {
                    t.uses_checkout_location = true;
                }
                for r in &sdef.taint_reasons {
                    if !t.taint_reasons.contains(r) {
                        t.taint_reasons.push(r.clone());
                    }
                }
                for next in &sdef.taint_referenced_names {
                    if (symbols.contains_key(next)
                        || conditional_symbol_taint_reasons.contains_key(next)
                        || conditional_checkout_loc_syms.contains(next))
                        && seen_syms.insert(next.clone())
                    {
                        sym_queue.push_back(next.clone());
                    }
                }
            }
        }
        t.markers.sort();
        t.taint_reasons.sort();
    };
    for t in &mut ctx.tests {
        finalize_test_node(t);
    }
    for cls in &mut ctx.classes {
        for t in &mut cls.candidate_tests {
            finalize_test_node(t);
        }
    }
    for fx in &mut ctx.fixtures {
        if strip_checkout_loc_tag(&mut fx.taint_reasons)
            || mod_uses_checkout_location
            || fx.params.iter().any(|p| is_checkout_location_fixture(p))
        {
            fx.uses_checkout_location = true;
        }
        let mut seen_syms = BTreeSet::new();
        let mut sym_queue = VecDeque::new();
        if fx.class_name.is_none() {
            let root_sym = fx.def_symbol_name().to_owned();
            if symbols.contains_key(&root_sym) && seen_syms.insert(root_sym.clone()) {
                sym_queue.push_back(root_sym);
            }
        }
        for rname in &fx.referenced_names {
            if (symbols.contains_key(rname)
                || conditional_symbol_taint_reasons.contains_key(rname)
                || conditional_checkout_loc_syms.contains(rname))
                && seen_syms.insert(rname.clone())
            {
                sym_queue.push_back(rname.clone());
            }
        }
        while let Some(curr) = sym_queue.pop_front() {
            if conditional_checkout_loc_syms.contains(&curr) {
                fx.uses_checkout_location = true;
            }
            if let Some(cond_taints) = conditional_symbol_taint_reasons.get(&curr) {
                for r in cond_taints {
                    if !fx.taint_reasons.contains(r) {
                        fx.taint_reasons.push(r.clone());
                    }
                }
            }
            if let Some(sdef) = symbols.get(&curr) {
                if sdef.uses_checkout_location {
                    fx.uses_checkout_location = true;
                }
                for r in &sdef.taint_reasons {
                    if !fx.taint_reasons.contains(r) {
                        fx.taint_reasons.push(r.clone());
                    }
                }
                for next in &sdef.taint_referenced_names {
                    if (symbols.contains_key(next)
                        || conditional_symbol_taint_reasons.contains_key(next)
                        || conditional_checkout_loc_syms.contains(next))
                        && seen_syms.insert(next.clone())
                    {
                        sym_queue.push_back(next.clone());
                    }
                }
            }
        }
        fx.taint_reasons.sort();
        fx.taint_reasons.dedup();
    }

    let module_attribute_bindings = suite
        .iter()
        .filter_map(|stmt| {
            let Stmt::Assign(assign) = stmt else {
                return None;
            };
            let [Expr::Name(binding)] = assign.targets.as_slice() else {
                return None;
            };
            let Expr::Attribute(attr) = assign.value.as_ref() else {
                return None;
            };
            let Expr::Name(module) = attr.value.as_ref() else {
                return None;
            };
            if !ctx.is_candidate_imported_callee(module.id.as_str()) {
                return None;
            }
            let line = ctx.byte_offset_to_line_1based(assign.range.start().into());
            (line == ctx.byte_offset_to_line_1based(u32::from(assign.range.end()) - 1)).then(|| {
                (
                    line,
                    ModuleAttributeBinding {
                        binding: binding.id.to_string(),
                        module: module.id.to_string(),
                        member: attr.attr.to_string(),
                    },
                )
            })
        })
        .collect();

    // Entering a class body defines its methods. Only attribute a reflection
    // site to a method if *every* site in this class has a proven lazy owner.
    let mut class_reflect_methods = BTreeMap::new();
    let mut symbol_reflect_lines: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
    for (sym, sites) in ctx.symbol_reflect_lines {
        if ctx.symbol_reflect_lines_incomplete.contains(&sym) {
            continue;
        }
        if sites.lazy_class
            && !sites.unattributed
            && !sites.methods.is_empty()
            && !conditional_symbol_taint_reasons.contains_key(&sym)
        {
            class_reflect_methods.insert(sym.clone(), sites.methods);
        }
        let merged = merge_line_spans(sites.spans);
        if !merged.is_empty() {
            symbol_reflect_lines.insert(sym, merged);
        }
    }

    // Merely referring to a reflective function (for example, putting it in
    // a dispatch table) doesn't run it. Keep placement separate from taints.
    let collection_reflection_hint = decorated_parameter_call
        || (!symbol_reflect_lines.is_empty() && suite.iter().any(|stmt| {
            let value = match stmt {
                Stmt::Assign(a) => Some(a.value.as_ref()),
                Stmt::AnnAssign(a) => a.value.as_deref(),
                Stmt::Expr(e) => Some(e.value.as_ref()),
                _ => None,
            };
            let Some(Expr::Call(call)) = value else {
                return false;
            };
            matches!(call.func.as_ref(), Expr::Name(n) if symbol_reflect_lines.contains_key(n.id.as_str()))
        }));

    // Promote lazy symbol-level dynamic flags to module-level whenever the enclosing top-level
    // symbol is absent from `symbols` (e.g. conditional definition) or transitively reachable from
    // module import-time preamble / eager taint references.
    let mut eager_reachable_syms: BTreeSet<String> = BTreeSet::new();
    let mut eager_q: VecDeque<String> = VecDeque::new();
    for name in preamble_referenced_names
        .iter()
        .chain(eager_taint_referenced_names.iter())
    {
        if symbols.contains_key(name) && eager_reachable_syms.insert(name.clone()) {
            eager_q.push_back(name.clone());
        }
    }
    while let Some(curr) = eager_q.pop_front() {
        if let Some(sdef) = symbols.get(&curr) {
            for next in &sdef.referenced_names {
                if symbols.contains_key(next) && eager_reachable_syms.insert(next.clone()) {
                    eager_q.push_back(next.clone());
                }
            }
        }
    }
    let promote_eager_dynamic = |mod_flag: &mut bool, sym_set: &mut BTreeSet<String>| {
        let should_promote = sym_set.iter().any(|qual| {
            let top = qual.split('.').next().unwrap_or("");
            top.is_empty() || !symbols.contains_key(top) || eager_reachable_syms.contains(top)
        });
        if should_promote {
            *mod_flag = true;
            sym_set.retain(|qual| {
                let top = qual.split('.').next().unwrap_or("");
                !top.is_empty() && symbols.contains_key(top) && !eager_reachable_syms.contains(top)
            });
        }
    };
    let top_level_dynamic_mask = DynamicSiteFlags {
        dyn_import: ctx.uses_unresolvable_dynamic_import,
        dyn_exec: ctx.uses_dynamic_file_exec,
        content_io: ctx.uses_unresolvable_asset_io,
        audited_io: ctx.uses_unresolvable_audited_asset_io,
        existence_io: ctx.uses_unresolvable_existence_asset_io,
        unresolved_namespace: ctx.uses_unresolved_namespace,
    }
    .to_mask();
    let mut module_dynamic_import =
        ctx.uses_unresolvable_dynamic_import || ctx.non_lazy_fn_dynamic_flags.dyn_import;
    let mut module_dynamic_file_exec =
        ctx.uses_dynamic_file_exec || ctx.non_lazy_fn_dynamic_flags.dyn_exec;
    let mut module_content_asset_io =
        ctx.uses_unresolvable_asset_io || ctx.non_lazy_fn_dynamic_flags.content_io;
    let mut module_audited_asset_io =
        ctx.uses_unresolvable_audited_asset_io || ctx.non_lazy_fn_dynamic_flags.audited_io;
    let mut module_existence_asset_io =
        ctx.uses_unresolvable_existence_asset_io || ctx.non_lazy_fn_dynamic_flags.existence_io;
    promote_eager_dynamic(&mut module_dynamic_import, &mut ctx.symbol_dynamic_import);
    promote_eager_dynamic(
        &mut module_dynamic_file_exec,
        &mut ctx.symbol_dynamic_file_exec,
    );
    promote_eager_dynamic(
        &mut module_content_asset_io,
        &mut ctx.symbol_content_asset_io,
    );
    promote_eager_dynamic(
        &mut module_audited_asset_io,
        &mut ctx.symbol_audited_asset_io,
    );
    promote_eager_dynamic(
        &mut module_existence_asset_io,
        &mut ctx.symbol_existence_asset_io,
    );
    let mut module_unresolved_namespace =
        ctx.uses_unresolved_namespace || ctx.non_lazy_fn_dynamic_flags.unresolved_namespace;
    promote_eager_dynamic(
        &mut module_unresolved_namespace,
        &mut ctx.symbol_unresolved_namespace,
    );
    let uses_unresolved_namespace =
        module_unresolved_namespace || ctx.any_dynamic_flags.unresolved_namespace;
    let namespace_scoped_symbols = if module_unresolved_namespace {
        BTreeSet::new()
    } else {
        ctx.symbol_unresolved_namespace
            .iter()
            .filter_map(|qual| qual.split('.').next())
            .map(ToOwned::to_owned)
            .collect()
    };
    let uses_dynamic_file_exec = module_dynamic_file_exec || ctx.any_dynamic_flags.dyn_exec;
    let uses_unresolvable_dynamic_import =
        module_dynamic_import || ctx.any_dynamic_flags.dyn_import;
    let uses_unresolvable_content_asset_io =
        module_content_asset_io || ctx.any_dynamic_flags.content_io;
    let uses_unresolvable_audited_asset_io =
        module_audited_asset_io || ctx.any_dynamic_flags.audited_io;
    let uses_unresolvable_existence_asset_io =
        module_existence_asset_io || ctx.any_dynamic_flags.existence_io;
    let uses_unresolvable_lexical_asset_io = ctx.uses_unresolvable_lexical_asset_io;
    let uses_unresolvable_asset_io = uses_unresolvable_content_asset_io
        || uses_unresolvable_audited_asset_io
        || uses_unresolvable_existence_asset_io
        || uses_unresolvable_lexical_asset_io;
    let mut symbol_getattr_ctx_lines: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
    for (key, spans) in ctx.symbol_getattr_ctx_lines {
        let merged = merge_line_spans(spans);
        if !merged.is_empty() {
            symbol_getattr_ctx_lines.insert(key, merged);
        }
    }

    // Keep eager references separate until the entire module has been visited.
    // A header, helper or second owner of the very same literal vetoes narrowing.
    let mut asset_body_owners = BTreeMap::new();
    for (path, owners) in ctx.body_asset_refs {
        if ctx.asset_path_refs.insert(path.clone())
            && owners.len() == 1
            && let Some(owner) = owners.into_iter().next()
            && !eager_reachable_syms.contains(&owner)
            && symbols
                .get(&owner)
                .is_some_and(|s| s.kind == SymbolKind::Function)
        {
            asset_body_owners.insert(path, owner);
        }
    }

    ParsedPyFile {
        rel_path: rel_path.to_string(),
        raw_hash: raw_hash.to_string(),
        ast_hash,
        module_preamble_hash,
        symbols,
        preamble_referenced_names,
        initializer_preamble_referenced_names,
        eager_taint_referenced_names,
        collection_reflection_hint,
        collection_field_modules: collection_field_modules(&suite, &provenance),
        parse_fallback: false,
        imports: ctx.imports,
        pytest_plugins: ctx.pytest_plugins,
        fixture_surface: fixture_scope::analyze(&suite, &ctx.tests, &ctx.fixtures),
        fixtures: ctx.fixtures,
        hook_symbols: ctx.hook_symbols.into_iter().collect(),
        has_shared_module_hook: ctx.has_shared_module_hook,
        tests: ctx.tests,
        classes: ctx.classes,
        string_module_refs: ctx.string_module_refs.into_iter().collect(),
        explicit_module_refs: ctx.explicit_module_refs.into_iter().collect(),
        has_lookup_probe: ctx.has_lookup_probe,
        pkgutil_package_refs: ctx.pkgutil_package_refs.into_iter().collect(),
        django_call_commands: ctx.django_call_commands.into_iter().collect(),
        asset_path_refs: ctx.asset_path_refs.into_iter().collect(),
        existence_probes: ctx.existence_probes,
        scanned_code_roots: ctx.scanned_code_roots,
        module_path_reads: if config.matches_test_filename(rel_path) {
            module_path_reads(&suite, config, &provenance, &nested_rebindings).map(Box::new)
        } else {
            None
        },
        asset_body_owners,
        env_vars_read: ctx.env_vars_read.into_iter().collect(),
        imports_django: ctx.imports_django,
        uses_django_db_module: ctx.uses_django_db_module || mod_uses_db,
        uses_migration_executor: ctx.uses_migration_executor,
        uses_django_admin: ctx.uses_django_admin,
        uses_django_client_or_url: ctx.uses_django_client_or_url,
        uses_django_settings: ctx.uses_django_settings,
        uses_django_tasks: ctx.uses_django_tasks,
        uses_source_introspection: ctx.uses_source_introspection,
        uses_unresolved_namespace,
        namespace_scoped_symbols,
        uses_dynamic_file_exec,
        uses_unresolvable_asset_io,
        uses_unresolvable_content_asset_io,
        uses_unresolvable_audited_asset_io,
        only_direct_audited_reads: uses_unresolvable_audited_asset_io && !ctx.has_other_audited_io,
        uses_unresolvable_existence_asset_io,
        uses_unresolvable_lexical_asset_io,
        uses_unresolvable_dynamic_import,
        module_dynamic_import,
        symbol_dynamic_import: ctx.symbol_dynamic_import,
        module_dynamic_file_exec,
        symbol_dynamic_file_exec: ctx.symbol_dynamic_file_exec,
        module_content_asset_io,
        symbol_content_asset_io: ctx.symbol_content_asset_io,
        module_audited_asset_io,
        symbol_audited_asset_io: ctx.symbol_audited_asset_io,
        module_existence_asset_io,
        symbol_existence_asset_io: ctx.symbol_existence_asset_io,
        top_level_dynamic_mask,
        fn_dynamic_sites: ctx.fn_dynamic_sites,
        dynamic_import_reasons: ctx.dynamic_import_reasons.into_iter().collect(),
        module_taint_reasons: mod_taints,
        conditional_symbol_taint_reasons,
        symbol_reflect_lines,
        class_reflect_methods,
        symbol_reflect_lines_incomplete: ctx.symbol_reflect_lines_incomplete,
        symbol_getattr_ctx_lines,
        cwd_abspath_lines: ctx.cwd_abspath_lines,
        interpreter_prefix_lines: ctx.interpreter_prefix_lines,
        has_lazy_default_escape: ctx.has_lazy_default_escape,
        module_calls_signature_introspection: ctx.module_calls_signature_introspection,
        symbol_signature_introspection: ctx.symbol_signature_introspection,
        has_bare_os_escape: ctx.has_bare_os_escape,
        module_bare_os_escape: ctx.module_bare_os_escape,
        symbol_bare_os_escape: ctx.symbol_bare_os_escape,
        top_level_bare_os_escape: ctx.top_level_bare_os_escape,
        fn_bare_os_escape: ctx.fn_bare_os_escape,
        module_escaped_dyn_reflect: ctx.module_escaped_dyn_reflect,
        symbol_escaped_dyn_reflect: ctx.symbol_escaped_dyn_reflect,
        top_level_escaped_dyn_reflect: ctx.top_level_escaped_dyn_reflect,
        fn_escaped_dyn_reflect: ctx.fn_escaped_dyn_reflect,
        dataclass_field_read_lines: ctx
            .dataclass_field_read_lines
            .into_iter()
            .filter_map(|(qual, lines)| Some((qual, lines?)))
            .collect(),
        reflective_returning_symbols: ctx.top_level_reflective_returning,
        forwarded_return_callees: ctx.forwarded_return_callees,
        invoked_return_callees: ctx.invoked_return_callees,
        module_attribute_bindings,
        guarded_reflective_reexports: BTreeMap::new(),
        guarded_type_exports,
        passive_type_registries: ctx.passive_type_registries,
        passive_surface: passive_provider::analyze(&suite).map(Box::new),
        item_input_candidates: suite
            .iter()
            .filter_map(|s| {
                let Stmt::FunctionDef(f) = s else {
                    return None;
                };
                if f.is_async
                    || !f.decorator_list.is_empty()
                    || !f.parameters.is_empty()
                    || f.type_params.is_some()
                    || !f.name.starts_with("test")
                {
                    return None;
                }
                let [Stmt::Assert(a)] = f.body.as_slice() else {
                    return None;
                };
                let Expr::Call(c) = a.test.as_ref() else {
                    return None;
                };
                let Expr::Name(target) = c.func.as_ref() else {
                    return None;
                };
                (a.msg.is_none()
                    && c.arguments.keywords.is_empty()
                    && (c.arguments.args.is_empty()
                        || (target.id.as_str() == "isinstance" && c.arguments.args.len() == 2)))
                    .then(|| f.name.to_string())
            })
            .collect(),
        method_returns: method_return::collect(
            rel_path,
            bytes,
            source,
            &suite,
            &provenance,
            &nested_rebindings,
        ),
        type_registry_exposures: if scan_registry_exposures {
            type_registry::collect_exposures(&suite, source)
        } else {
            TypeRegistryExposures::default()
        },
        module_uses_checkout_location: mod_uses_checkout_location,
        bare_value_names: ctx.bare_value_names,
        has_pure_static_collection_surface: pure_surface.has_pure_static_collection_surface,
        has_pure_static_import_surface: pure_surface.has_pure_static_import_surface,
        defines_module_getattr: pure_surface.defines_module_getattr,
        top_level_runtime_imports: pure_surface.top_level_runtime_imports,
        top_level_runtime_bound_names: pure_surface.top_level_runtime_bound_names,
        type_checking_imports: ctx.type_checking_imports,
        module_bound_names,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pep263Encoding {
    DefaultUtf8,
    Utf8,
    Latin1,
    Cp1252,
    Unsupported,
}

/// Detect PEP 263 coding cookie on the first two comment lines of a Python source file.
fn detect_pep263_encoding(bytes: &[u8]) -> Pep263Encoding {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Pep263Encoding::Utf8;
    }
    for line_bytes in bytes.split(|&b| b == b'\n').take(2) {
        let line: String = line_bytes.iter().map(|&b| b as char).collect();
        let trimmed = line.trim_start_matches([' ', '\t', '\x0c']);
        if !trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let Some(pos) = lower.find("coding") else {
            continue;
        };
        let after = lower[pos + "coding".len()..].trim_start();
        let Some(rest) = after
            .strip_prefix(':')
            .or_else(|| after.strip_prefix('='))
            .map(str::trim_start)
        else {
            continue;
        };
        let enc: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
            .collect();
        if enc.is_empty() {
            continue;
        }
        let norm: String = enc.replace('_', "-");
        return match norm.as_str() {
            "utf-8" | "utf8" | "utf-8-sig" => Pep263Encoding::Utf8,
            "latin-1" | "latin1" | "iso-8859-1" | "iso8859-1" | "l1" => Pep263Encoding::Latin1,
            "cp1252" | "windows-1252" | "windows1252" | "win1252" => Pep263Encoding::Cp1252,
            _ => Pep263Encoding::Unsupported,
        };
    }
    Pep263Encoding::DefaultUtf8
}

/// Official Windows-1252 mapping for bytes `0x80..=0x9F`.
/// Undefined code points (`0x81`, `0x8D`, `0x8F`, `0x90`, `0x9D`) are `None` so decoding fails
/// closed to conservative raw-hash fallback.
const CP1252_80_9F: [Option<char>; 32] = [
    Some('\u{20AC}'), // 0x80 EURO SIGN
    None,             // 0x81 UNDEFINED
    Some('\u{201A}'), // 0x82 SINGLE LOW-9 QUOTATION MARK
    Some('\u{0192}'), // 0x83 LATIN SMALL LETTER F WITH HOOK
    Some('\u{201E}'), // 0x84 DOUBLE LOW-9 QUOTATION MARK
    Some('\u{2026}'), // 0x85 HORIZONTAL ELLIPSIS
    Some('\u{2020}'), // 0x86 DAGGER
    Some('\u{2021}'), // 0x87 DOUBLE DAGGER
    Some('\u{02C6}'), // 0x88 MODIFIER LETTER CIRCUMFLEX ACCENT
    Some('\u{2030}'), // 0x89 PER MILLE SIGN
    Some('\u{0160}'), // 0x8A LATIN CAPITAL LETTER S WITH CARON
    Some('\u{2039}'), // 0x8B SINGLE LEFT-POINTING ANGLE QUOTATION MARK
    Some('\u{0152}'), // 0x8C LATIN CAPITAL LIGATURE OE
    None,             // 0x8D UNDEFINED
    Some('\u{017D}'), // 0x8E LATIN CAPITAL LETTER Z WITH CARON
    None,             // 0x8F UNDEFINED
    None,             // 0x90 UNDEFINED
    Some('\u{2018}'), // 0x91 LEFT SINGLE QUOTATION MARK
    Some('\u{2019}'), // 0x92 RIGHT SINGLE QUOTATION MARK
    Some('\u{201C}'), // 0x93 LEFT DOUBLE QUOTATION MARK
    Some('\u{201D}'), // 0x94 RIGHT DOUBLE QUOTATION MARK
    Some('\u{2022}'), // 0x95 BULLET
    Some('\u{2013}'), // 0x96 EN DASH
    Some('\u{2014}'), // 0x97 EM DASH
    Some('\u{02DC}'), // 0x98 SMALL TILDE
    Some('\u{2122}'), // 0x99 TRADE MARK SIGN
    Some('\u{0161}'), // 0x9A LATIN SMALL LETTER S WITH CARON
    Some('\u{203A}'), // 0x9B SINGLE RIGHT-POINTING ANGLE QUOTATION MARK
    Some('\u{0153}'), // 0x9C LATIN SMALL LIGATURE OE
    None,             // 0x9D UNDEFINED
    Some('\u{017E}'), // 0x9E LATIN SMALL LETTER Z WITH CARON
    Some('\u{0178}'), // 0x9F LATIN CAPITAL LETTER Y WITH DIAERESIS
];

fn decode_cp1252(bytes: &[u8]) -> Option<String> {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x80..=0x9F).contains(&b) {
            out.push(CP1252_80_9F[(b - 0x80) as usize]?);
        } else {
            out.push(b as char);
        }
    }
    Some(out)
}

fn is_proven_pytest_fixture_module(mod_name: &str) -> bool {
    matches!(
        mod_name,
        "pytest" | "_pytest.fixtures" | "pytest_asyncio" | "pytest_trio"
    )
}

/// Extract module-level symbol table (`def`, `async def`, `class`, pure top-level constant
/// assignments, and pure stdlib imports) vs executable module preamble hash.
fn is_verified_lazy_wrapper_decorator(
    expr: &Expr,
    provenance: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> bool {
    if is_pure_func_decorator(expr, provenance, rebindings) {
        return true;
    }
    if rebindings.contains("*") {
        return false;
    }
    let target = match expr {
        Expr::Call(c) => c.func.as_ref(),
        other => other,
    };
    if !provenance.is_import_available_at(target) {
        return false;
    }
    let Some((module, name)) = provenance.resolve_verified_qualname(target, Some(rebindings))
    else {
        return false;
    };
    (name == "fixture" && is_proven_pytest_fixture_module(&module))
        || module == "pytest.mark"
        || module.starts_with("pytest.mark.")
        || (module == "pytest" && (name == "mark" || name.starts_with("mark.")))
}

fn expr_as_str(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::StringLiteral(s) => Some(s.value.to_str()),
        _ => None,
    }
}

fn expr_is_str_literal(expr: &Expr) -> bool {
    matches!(expr, Expr::StringLiteral(_))
}

fn expr_is_none_literal(expr: &Expr) -> bool {
    matches!(expr, Expr::NoneLiteral(_))
}

fn expr_is_any_literal(expr: &Expr) -> bool {
    expr.is_literal_expr()
}

fn type_params_slice(tp: Option<&ast::TypeParams>) -> &[ast::TypeParam] {
    tp.map(|t| t.type_params.as_slice()).unwrap_or(&[])
}

fn for_each_interpolated_element_expr<F: FnMut(&Expr)>(
    elements: &[ast::InterpolatedStringElement],
    f: &mut F,
) {
    for elem in elements {
        if let ast::InterpolatedStringElement::Interpolation(interp) = elem {
            f(&interp.expression);
            if let Some(ref spec) = interp.format_spec {
                for_each_interpolated_element_expr(&spec.elements, f);
            }
        }
    }
}

fn collect_func_header_eager_refs(
    decorators: &[Decorator],
    args: &Parameters,
    returns: Option<&Expr>,
    type_params: Option<&ast::TypeParams>,
    has_future_annotations: bool,
    out: &mut BTreeSet<String>,
) {
    for d in decorators {
        collect_expr_name_refs(&d.expression, out);
    }
    for arg in args
        .posonlyargs
        .iter()
        .chain(&args.args)
        .chain(&args.kwonlyargs)
    {
        if let Some(ref def_expr) = arg.default {
            collect_expr_name_refs(def_expr, out);
        }
        if !has_future_annotations && let Some(ref ann) = arg.parameter.annotation {
            collect_expr_name_refs(ann, out);
        }
    }
    if !has_future_annotations {
        if let Some(ref va) = args.vararg
            && let Some(ref ann) = va.annotation
        {
            collect_expr_name_refs(ann, out);
        }
        if let Some(ref kw) = args.kwarg
            && let Some(ref ann) = kw.annotation
        {
            collect_expr_name_refs(ann, out);
        }
        if let Some(ret) = returns {
            collect_expr_name_refs(ret, out);
        }
    }
    for tp in type_params_slice(type_params) {
        if let ast::TypeParam::TypeVar(tv) = tp
            && let Some(ref b) = tv.bound
        {
            collect_expr_name_refs(b, out);
        }
        if let Some(def) = tp.default() {
            collect_expr_name_refs(def, out);
        }
    }
}

fn is_verified_fixture_only_decorator(
    expr: &Expr,
    provenance: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> bool {
    if rebindings.contains("*") {
        return false;
    }
    let target = match expr {
        Expr::Call(c) => c.func.as_ref(),
        other => other,
    };
    provenance.is_import_available_at(target)
        && matches!(
            provenance.resolve_verified_qualname(target, Some(rebindings)),
            Some((ref m, ref n)) if n == "fixture" && is_proven_pytest_fixture_module(m)
        )
}

fn collect_class_taint_and_eager_refs(
    c: &ast::StmtClassDef,
    provenance: &TopLevelProvenance,
    nested_rebindings: &BTreeSet<String>,
    has_future_annotations: bool,
    same_file_plain_classes: &mut BTreeSet<String>,
    cls_taint_refs: &mut BTreeSet<String>,
    eager_taint_refs: &mut BTreeSet<String>,
) {
    let decs_lazy = c
        .decorator_list
        .iter()
        .all(|d| is_verified_lazy_wrapper_decorator(&d.expression, provenance, nested_rebindings));
    for d in &c.decorator_list {
        collect_expr_name_refs(&d.expression, cls_taint_refs);
        collect_expr_name_refs(&d.expression, eager_taint_refs);
    }
    for tp in type_params_slice(c.type_params.as_deref()) {
        if let ast::TypeParam::TypeVar(tv) = tp
            && let Some(ref b) = tv.bound
        {
            collect_expr_name_refs(b, cls_taint_refs);
            collect_expr_name_refs(b, eager_taint_refs);
        }
        if let Some(def) = tp.default() {
            collect_expr_name_refs(def, cls_taint_refs);
            collect_expr_name_refs(def, eager_taint_refs);
        }
    }
    for base in c.bases() {
        collect_expr_name_refs(base, cls_taint_refs);
        if !matches!(base, Expr::Name(n) if same_file_plain_classes.contains(n.id.as_str())) {
            collect_expr_name_refs(base, eager_taint_refs);
        }
    }
    for kw in c.keywords() {
        collect_expr_name_refs(&kw.value, cls_taint_refs);
        collect_expr_name_refs(&kw.value, eager_taint_refs);
    }

    let can_narrow_methods = decs_lazy && c.keywords().is_empty();
    let mut defines_hook = false;
    for bs in &c.body {
        match bs {
            Stmt::FunctionDef(m) => {
                if matches!(
                    m.name.as_str(),
                    "__init_subclass__" | "__mro_entries__" | "__new__" | "__set_name__"
                ) {
                    defines_hook = true;
                }
                let is_fixture_method = m.decorator_list.iter().any(|d| {
                    is_verified_fixture_only_decorator(&d.expression, provenance, nested_rebindings)
                }) && m.decorator_list.iter().all(|d| {
                    is_verified_lazy_wrapper_decorator(&d.expression, provenance, nested_rebindings)
                });
                if is_fixture_method {
                    collect_func_header_eager_refs(
                        &m.decorator_list,
                        &m.parameters,
                        m.returns.as_deref(),
                        m.type_params.as_deref(),
                        has_future_annotations,
                        cls_taint_refs,
                    );
                } else {
                    collect_stmt_name_refs(bs, cls_taint_refs);
                }
                if can_narrow_methods
                    && !matches!(m.name.as_str(), "__init_subclass__" | "__set_name__")
                    && m.decorator_list.iter().all(|d| {
                        is_verified_lazy_wrapper_decorator(
                            &d.expression,
                            provenance,
                            nested_rebindings,
                        )
                    })
                {
                    collect_func_header_eager_refs(
                        &m.decorator_list,
                        &m.parameters,
                        m.returns.as_deref(),
                        m.type_params.as_deref(),
                        has_future_annotations,
                        eager_taint_refs,
                    );
                } else {
                    collect_stmt_name_refs(bs, eager_taint_refs);
                }
            }
            _ => {
                collect_stmt_name_refs(bs, cls_taint_refs);
                collect_stmt_name_refs(bs, eager_taint_refs);
            }
        }
    }
    cls_taint_refs.remove(c.name.as_str());
    eager_taint_refs.remove(c.name.as_str());

    if can_narrow_methods
        && !defines_hook
        && !nested_rebindings.contains(c.name.as_str())
        && provenance.binding_counts.get(c.name.as_str()) == Some(&1)
        && c.bases().iter().all(|b| {
            is_pure_class_base(b, provenance, nested_rebindings)
                || matches!(b, Expr::Name(n) if same_file_plain_classes.contains(n.id.as_str()))
        })
    {
        same_file_plain_classes.insert(c.name.to_string());
    } else {
        same_file_plain_classes.remove(c.name.as_str());
    }
}

/// An imported base can evaluate a subclass's fields during construction.
/// A union or subscript may require resolving inner types. An annotation in
/// a method or a class nested in a test cannot predict collection this way.
fn collection_field_modules(suite: &[Stmt], provenance: &TopLevelProvenance) -> BTreeSet<String> {
    let mut modules = BTreeSet::new();
    for stmt in suite {
        let Stmt::ClassDef(class) = stmt else {
            continue;
        };
        let has_field = class.body.iter().any(|stmt| {
            let Stmt::AnnAssign(field) = stmt else {
                return false;
            };
            matches!(field.target.as_ref(), Expr::Name(_))
                && match field.annotation.as_ref() {
                    Expr::Subscript(_) => true,
                    Expr::BinOp(op) => op.op == Operator::BitOr,
                    _ => false,
                }
        });
        if has_field {
            for base in class.bases() {
                if provenance.is_import_available_at(base)
                    && let Some((module, _)) = provenance.resolve_verified_qualname(base, None)
                {
                    modules.insert(module);
                }
            }
        }
    }
    modules
}

/// A decorator can inspect another callable supplied to a dependency factory
/// in a parameter default or annotation. This is a collection scheduling hint,
/// never a statement about whether the decorator or its argument actually runs.
fn has_named_parameter_call(parameters: &Parameters) -> bool {
    use ruff_python_ast::visitor::{self, Visitor};

    #[derive(Default)]
    struct NamedArgument(bool);
    impl<'a> Visitor<'a> for NamedArgument {
        fn visit_expr(&mut self, expr: &'a Expr) {
            if self.0 {
                return;
            }
            if let Expr::Call(call) = expr
                && (call
                    .arguments
                    .args
                    .iter()
                    .any(|arg| matches!(arg, Expr::Name(_)))
                    || call
                        .arguments
                        .keywords
                        .iter()
                        .any(|kw| matches!(kw.value, Expr::Name(_))))
            {
                self.0 = true;
                return;
            }
            visitor::walk_expr(self, expr);
        }
    }
    let mut found = NamedArgument::default();
    found.visit_parameters(parameters);
    found.0
}

/// Visit declarations in every nested scope, including unreachable branches.
fn visit_scope_declarations(stmts: &[Stmt], visit: impl FnMut(&[ast::Identifier])) {
    use ruff_python_ast::visitor::{self, Visitor};

    struct ScopeDeclarations<F>(F);

    impl<'a, F: FnMut(&[ast::Identifier])> Visitor<'a> for ScopeDeclarations<F> {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            match stmt {
                Stmt::Global(decl) => (self.0)(&decl.names),
                Stmt::Nonlocal(decl) => (self.0)(&decl.names),
                _ => visitor::walk_stmt(self, stmt),
            }
        }

        fn visit_expr(&mut self, _expr: &'a Expr) {}
    }

    ScopeDeclarations(visit).visit_body(stmts);
}

struct SymbolTable {
    module_preamble_hash: String,
    symbols: BTreeMap<String, SymbolDef>,
    preamble_referenced_names: BTreeSet<String>,
    eager_taint_referenced_names: BTreeSet<String>,
    decorated_parameter_call: bool,
    initializer_preamble_referenced_names: Option<BTreeSet<String>>,
}

fn extract_symbol_table(
    suite: &[Stmt],
    source: &str,
    provenance: &TopLevelProvenance,
    nested_rebindings: &BTreeSet<String>,
    is_initializer: bool,
) -> SymbolTable {
    let mut symbols: BTreeMap<String, SymbolDef> = BTreeMap::new();
    let mut preamble_indices = BTreeSet::new();
    let mut preamble_refs = BTreeSet::new();
    let mut initializer_body_refs = BTreeSet::new();
    let mut eager_taint_refs = BTreeSet::new();
    let mut decorated_parameter_call = false;
    let mut same_file_plain_classes = BTreeSet::new();
    let mut preceding_bindings: BTreeMap<String, BoundSymbolValue> = BTreeMap::new();
    let record_preceding = |preceding: &mut BTreeMap<String, BoundSymbolValue>,
                            name: &str,
                            val: BoundSymbolValue| {
        if !nested_rebindings.contains("*")
            && !nested_rebindings.contains(name)
            && provenance.binding_counts.get(name) == Some(&1)
        {
            // Demote mutable containers (`list`, `set`, `dict`, or tuples containing
            // mutable/opaque items) to `Opaque` so subsequent `dict(Y)` / `tuple(Y)` / `Y | ...`
            // snapshots stay in the preamble if `Y` is mutated in place (`Y[k] = v`, `Y.append`).
            let stored = match val {
                BoundSymbolValue::Pure(pv) if pv.is_hashable() => BoundSymbolValue::Pure(pv),
                BoundSymbolValue::Pure(_) | BoundSymbolValue::Opaque => BoundSymbolValue::Opaque,
            };
            preceding.insert(name.to_owned(), stored);
        }
    };
    let annotations_rebound = provenance.binding_counts.contains_key("__annotations__")
        || nested_rebindings.contains("__annotations__")
        || nested_rebindings.contains("*");
    let has_future_annotations = suite.iter().any(|s| {
        matches!(
            s,
            Stmt::ImportFrom(imp)
                if imp.level == 0
                    && imp.module.as_deref() == Some("__future__")
                    && imp.names.iter().any(|a| a.name.as_str() == "annotations")
        )
    });

    let may_declare_scope = source.contains("global") || source.contains("nonlocal");
    for (idx, stmt) in suite.iter().enumerate() {
        // CPython checks global/nonlocal bindings when compiling the module.
        // Hash the whole enclosing definition: renaming an outer parameter can
        // invalidate an unchanged nested nonlocal. Its references remain lazy.
        if may_declare_scope && matches!(stmt, Stmt::FunctionDef(_) | Stmt::ClassDef(_)) {
            visit_scope_declarations(std::slice::from_ref(stmt), |_| {
                preamble_indices.insert(idx);
            });
        }
        // Module docstring (`"""..."""`) is a pure expression constant at stmt 0 — keep in preamble
        match stmt {
            Stmt::FunctionDef(f) => {
                let mut refs = BTreeSet::new();
                collect_stmt_name_refs(stmt, &mut refs);
                refs.remove(f.name.as_str());
                // Decorated functions (`@register`, `@app.route`), non-constant default args, and
                // eager non-trivial annotations (without `from __future__ import annotations`)
                // execute at import time -> include in the module preamble!
                if f.decorator_list.iter().all(|d| {
                    is_verified_lazy_wrapper_decorator(&d.expression, provenance, nested_rebindings)
                }) {
                    collect_func_header_eager_refs(
                        &f.decorator_list,
                        &f.parameters,
                        f.returns.as_deref(),
                        f.type_params.as_deref(),
                        has_future_annotations,
                        &mut eager_taint_refs,
                    );
                } else {
                    eager_taint_refs.extend(refs.iter().cloned());
                    eager_taint_refs.insert(f.name.to_string());
                    decorated_parameter_call =
                        decorated_parameter_call || has_named_parameter_call(&f.parameters);
                }
                if has_func_import_side_effects(
                    f,
                    has_future_annotations,
                    provenance,
                    &preceding_bindings,
                    nested_rebindings,
                ) {
                    // A verified initializer trace can distinguish an ordinary function's
                    // eager header from its deferred body. Keep the broad references for
                    // static selection and the regular module preamble hash.
                    if is_initializer && f.decorator_list.is_empty() && f.type_params.is_none() {
                        collect_func_header_eager_refs(
                            &[],
                            &f.parameters,
                            f.returns.as_deref(),
                            None,
                            has_future_annotations,
                            &mut preamble_refs,
                        );
                        initializer_body_refs.extend(refs.iter().cloned());
                    } else {
                        preamble_refs.extend(refs.iter().cloned());
                    }
                    preamble_indices.insert(idx);
                } else {
                    record_preceding(
                        &mut preceding_bindings,
                        f.name.as_str(),
                        BoundSymbolValue::Opaque,
                    );
                }
                insert_or_merge_symbol(
                    &mut symbols,
                    f.name.to_string(),
                    SymbolKind::Function,
                    compute_stmt_ast_hash(stmt, source),
                    refs,
                );
            }
            Stmt::ClassDef(c) => {
                let mut refs = BTreeSet::new();
                collect_stmt_name_refs(stmt, &mut refs);
                refs.remove(c.name.as_str());
                let mut cls_taint_refs = BTreeSet::new();
                collect_class_taint_and_eager_refs(
                    c,
                    provenance,
                    nested_rebindings,
                    has_future_annotations,
                    &mut same_file_plain_classes,
                    &mut cls_taint_refs,
                    &mut eager_taint_refs,
                );
                // Decorated classes, subclasses of non-builtin bases (potential `__init_subclass__`
                // or custom metaclass), classes with keywords (`metaclass=...`, `name=...`), and
                // classes with executable body statements execute at import time -> hash in preamble!
                if has_class_import_side_effects(
                    c,
                    provenance,
                    &preceding_bindings,
                    nested_rebindings,
                    nested_rebindings,
                    has_future_annotations,
                ) {
                    preamble_refs.extend(refs.iter().cloned());
                    preamble_indices.insert(idx);
                } else {
                    record_preceding(
                        &mut preceding_bindings,
                        c.name.as_str(),
                        BoundSymbolValue::Opaque,
                    );
                }
                insert_or_merge_symbol_with_taint_refs(
                    &mut symbols,
                    c.name.to_string(),
                    SymbolKind::Class,
                    compute_stmt_ast_hash(stmt, source),
                    refs,
                    cls_taint_refs,
                );
            }
            Stmt::Assign(a)
                if a.targets.len() == 1 && matches!(a.targets.first(), Some(Expr::Name(_))) =>
            {
                if let Some(Expr::Name(n)) = a.targets.first()
                    && n.id.as_str() != "__annotations__"
                    && let Some(bound_val) = eval_pure_constant_expr(
                        &a.value,
                        provenance,
                        &preceding_bindings,
                        nested_rebindings,
                    )
                {
                    let mut refs = BTreeSet::new();
                    collect_expr_name_refs(&a.value, &mut refs);
                    refs.remove(n.id.as_str());
                    insert_or_merge_symbol(
                        &mut symbols,
                        n.id.to_string(),
                        SymbolKind::Constant,
                        compute_stmt_ast_hash(stmt, source),
                        refs,
                    );
                    record_preceding(&mut preceding_bindings, n.id.as_str(), bound_val);
                } else {
                    let is_dunder_all = matches!(
                        a.targets.first(),
                        Some(Expr::Name(n)) if n.id.as_str() == "__all__"
                    );
                    if !is_dunder_all {
                        collect_stmt_name_refs(stmt, &mut preamble_refs);
                        collect_stmt_name_refs(stmt, &mut eager_taint_refs);
                    }
                    preamble_indices.insert(idx);
                }
            }
            Stmt::AnnAssign(a) if matches!(a.target.as_ref(), Expr::Name(_)) => {
                let value_eval = match a.value.as_deref() {
                    Some(val) => eval_pure_constant_expr(
                        val,
                        provenance,
                        &preceding_bindings,
                        nested_rebindings,
                    )
                    .map(Some),
                    None => Some(None),
                };
                if let (Expr::Name(n), Some(opt_bound_val)) = (a.target.as_ref(), value_eval) {
                    let mut refs = BTreeSet::new();
                    collect_expr_name_refs(&a.annotation, &mut refs);
                    if let Some(val) = &a.value {
                        collect_expr_name_refs(val, &mut refs);
                    }
                    refs.remove(n.id.as_str());
                    // Without `from __future__ import annotations`, Python <=3.13 evaluates module-level
                    // annotations eagerly at import time (e.g. `flag: register("old") = 1`).
                    // Parenthesized names do not populate __annotations__; retain that
                    // distinction in the preamble even for users of other module exports.
                    if !a.simple
                        || annotations_rebound
                        || n.id.as_str() == "__annotations__"
                        || (!has_future_annotations
                            && !is_pure_eager_annotation(
                                &a.annotation,
                                provenance,
                                &preceding_bindings,
                                nested_rebindings,
                            ))
                    {
                        preamble_refs.extend(refs.iter().cloned());
                        eager_taint_refs.extend(refs.iter().cloned());
                        preamble_indices.insert(idx);
                    } else if let Some(bound_val) = opt_bound_val {
                        record_preceding(&mut preceding_bindings, n.id.as_str(), bound_val);
                    }
                    insert_or_merge_symbol(
                        &mut symbols,
                        n.id.to_string(),
                        SymbolKind::Constant,
                        compute_stmt_ast_hash(stmt, source),
                        refs,
                    );
                } else {
                    collect_stmt_name_refs(stmt, &mut preamble_refs);
                    collect_stmt_name_refs(stmt, &mut eager_taint_refs);
                    preamble_indices.insert(idx);
                }
            }
            Stmt::TypeAlias(ta)
                if matches!(
                    ta.name.as_ref(),
                    Expr::Name(n)
                        if !matches!(
                            n.id.as_str(),
                            "__annotations__" | "__getattr__" | "__dir__" | "__path__"
                        )
                ) =>
            {
                if let Expr::Name(n) = ta.name.as_ref() {
                    let mut refs = BTreeSet::new();
                    collect_stmt_name_refs(stmt, &mut refs);
                    refs.remove(n.id.as_str());
                    record_preceding(
                        &mut preceding_bindings,
                        n.id.as_str(),
                        BoundSymbolValue::Opaque,
                    );
                    insert_or_merge_symbol(
                        &mut symbols,
                        n.id.to_string(),
                        SymbolKind::Constant,
                        compute_stmt_ast_hash(stmt, source),
                        refs,
                    );
                }
            }
            Stmt::Import(imp)
                if !imp.is_lazy
                    && imp
                        .names
                        .iter()
                        .all(|alias| is_pure_stdlib_module(alias.name.as_str())) =>
            {
                let h = compute_stmt_ast_hash(stmt, source);
                for alias in &imp.names {
                    let bound = alias
                        .asname
                        .as_ref()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| {
                            alias
                                .name
                                .as_str()
                                .split('.')
                                .next()
                                .unwrap_or(alias.name.as_str())
                                .to_string()
                        });
                    record_preceding(&mut preceding_bindings, &bound, BoundSymbolValue::Opaque);
                    insert_or_merge_symbol(
                        &mut symbols,
                        bound,
                        SymbolKind::StdlibImport,
                        h.clone(),
                        BTreeSet::new(),
                    );
                }
            }
            Stmt::ImportFrom(imp)
                if !imp.is_lazy
                    && imp.level == 0
                    && imp
                        .module
                        .as_deref()
                        .map(is_pure_stdlib_module)
                        .unwrap_or(false)
                    && imp.names.iter().all(|a| a.name.as_str() != "*") =>
            {
                let h = compute_stmt_ast_hash(stmt, source);
                for alias in &imp.names {
                    let bound = alias
                        .asname
                        .as_ref()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| alias.name.to_string());
                    record_preceding(&mut preceding_bindings, &bound, BoundSymbolValue::Opaque);
                    insert_or_merge_symbol(
                        &mut symbols,
                        bound,
                        SymbolKind::StdlibImport,
                        h.clone(),
                        BTreeSet::new(),
                    );
                }
            }
            Stmt::ImportFrom(imp)
                if !imp.is_lazy && imp.names.iter().all(|a| a.name.as_str() != "*") =>
            {
                // Non-stdlib `from x import y`: hash in preamble (adding/changing the import itself
                // is conservative `All`), AND register each bound name in `symbols` (NOT `preamble_refs`)
                // so symbol-only edits to `y` propagate strictly to functions/re-exporters that use `y`!
                let h = compute_stmt_ast_hash(stmt, source);
                for alias in &imp.names {
                    let bound = alias
                        .asname
                        .as_ref()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| alias.name.to_string());
                    record_preceding(&mut preceding_bindings, &bound, BoundSymbolValue::Opaque);
                    insert_or_merge_symbol(
                        &mut symbols,
                        bound,
                        SymbolKind::ImportedName,
                        h.clone(),
                        BTreeSet::new(),
                    );
                }
                preamble_indices.insert(idx);
            }
            _ => {
                // Skip statements whose bodies never execute on module import from `preamble_refs`
                // (still hashed in `module_preamble_hash` so direct edits to them stay `All`!):
                // - module docstring at index 0
                // - `__all__ = [...]` string re-export lists
                // - `if __name__ == "__main__": ...` (never runs on `import`)
                // - `if TYPE_CHECKING:` / `if typing.TYPE_CHECKING:` (never runs at runtime)
                let is_docstring =
                    idx == 0 && matches!(stmt, Stmt::Expr(e) if expr_is_str_literal(&e.value));
                let is_dunder_all = matches!(
                    stmt,
                    Stmt::Assign(a) if a.targets.len() == 1
                        && matches!(a.targets.first(), Some(Expr::Name(n)) if n.id.as_str() == "__all__")
                );
                if !is_docstring
                    && !is_dunder_all
                    && !is_non_import_time_if_guard(stmt, provenance, nested_rebindings)
                {
                    collect_stmt_name_refs(stmt, &mut preamble_refs);
                    collect_stmt_name_refs(stmt, &mut eager_taint_refs);
                }
                preamble_indices.insert(idx);
            }
        }
    }

    let initializer_preamble_refs =
        (!initializer_body_refs.is_subset(&preamble_refs)).then(|| preamble_refs.clone());
    preamble_refs.extend(initializer_body_refs);

    // Import-time statements may invoke a helper whose body is otherwise a separate
    // symbol. Hash that closure as well: merely recording its name selects tests on
    // edits, but would still let the selected test reuse the old passing cache entry.
    let mut preamble_closure = BTreeSet::new();
    let mut pending: Vec<_> = preamble_refs.iter().cloned().collect();
    while let Some(name) = pending.pop() {
        if let Some(symbol) = symbols.get(&name)
            && preamble_closure.insert(name)
        {
            pending.extend(symbol.referenced_names.iter().cloned());
        }
    }
    for (index, stmt) in suite.iter().enumerate() {
        let mut bindings = BTreeSet::new();
        collect_stmt_bound_names_shallow(stmt, &mut bindings);
        if !bindings.is_disjoint(&preamble_closure) {
            preamble_indices.insert(index);
        }
    }
    // Preserve the order of executed statements and the symbols they need. A sorted
    // list of symbol digests cannot distinguish defining/importing a helper before
    // an eager call from moving that binding below it (which can raise NameError).
    // Hash statement order only, never byte offsets, so formatting stays irrelevant.
    let mut pre_hasher = blake3::Hasher::new();
    pre_hasher.update(DOMAIN_AST_PREAMBLE.as_bytes());
    pre_hasher.update(b"\0");
    hash_length(&mut pre_hasher, preamble_indices.len());
    for index in preamble_indices {
        hash_stmt(&mut pre_hasher, &suite[index], source);
    }
    let preamble_hash = pre_hasher.finalize().to_hex().to_string();

    SymbolTable {
        module_preamble_hash: preamble_hash,
        symbols,
        preamble_referenced_names: preamble_refs,
        eager_taint_referenced_names: eager_taint_refs,
        decorated_parameter_call,
        initializer_preamble_referenced_names: initializer_preamble_refs,
    }
}

fn insert_or_merge_symbol(
    symbols: &mut BTreeMap<String, SymbolDef>,
    name: String,
    kind: SymbolKind,
    ast_hash: String,
    refs: BTreeSet<String>,
) {
    let taint_refs = refs.clone();
    insert_or_merge_symbol_with_taint_refs(symbols, name, kind, ast_hash, refs, taint_refs);
}

fn insert_or_merge_symbol_with_taint_refs(
    symbols: &mut BTreeMap<String, SymbolDef>,
    name: String,
    kind: SymbolKind,
    ast_hash: String,
    refs: BTreeSet<String>,
    taint_refs: BTreeSet<String>,
) {
    if let Some(existing) = symbols.get_mut(&name) {
        // Combine hashes deterministically when a symbol is redefined/overloaded
        let mut h = blake3::Hasher::new();
        h.update(existing.ast_hash.as_bytes());
        h.update(b"+");
        h.update(ast_hash.as_bytes());
        existing.ast_hash = h.finalize().to_hex().to_string();
        existing.referenced_names.extend(refs);
        existing.taint_referenced_names.extend(taint_refs);
    } else {
        symbols.insert(
            name.clone(),
            SymbolDef {
                name,
                kind,
                ast_hash,
                referenced_names: refs,
                taint_referenced_names: taint_refs,
                taint_reasons: Vec::new(),
                uses_checkout_location: false,
            },
        );
    }
}

fn is_pure_stdlib_module(mod_name: &str) -> bool {
    let root = mod_name.split('.').next().unwrap_or(mod_name);
    PURE_STDLIB_ROOTS.contains(&root)
}

const MAX_PURE_SEQ_LEN: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq)]
enum PureValue {
    /// Exact integer value when representable in `i64` (`None` for oversized bigint literals or
    /// computed integers outside `i64`).
    Int {
        exact: Option<i64>,
        is_bool: bool,
    },
    /// Exact finite float when known from a literal/unary sign (`None` for computed floats).
    Float(Option<f64>),
    /// Exact complex literal/unary sign (`None` for computed complex values).
    Complex(Option<(f64, f64)>),
    Str(Option<usize>),
    Bytes(Option<usize>),
    /// `None`, `Ellipsis` (`...`), or an unshadowed builtin type object.
    UnitHashable,
    /// Tuple with hashability flag and optional bounded element count.
    Tuple {
        hashable: bool,
        len: Option<usize>,
    },
    List(Option<usize>),
    Set,
    Frozenset,
    Dict,
}

impl PureValue {
    const fn int(exact: Option<i64>) -> Self {
        Self::Int {
            exact,
            is_bool: false,
        }
    }

    fn is_hashable(self) -> bool {
        match self {
            Self::Int { .. }
            | Self::Float(_)
            | Self::Complex(_)
            | Self::Str(_)
            | Self::Bytes(_)
            | Self::UnitHashable
            | Self::Frozenset => true,
            Self::Tuple { hashable, .. } => hashable,
            Self::List(_) | Self::Set | Self::Dict => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum BoundSymbolValue {
    Pure(PureValue),
    /// Preceding unique, unmutated top-level `def`, `class`, `StdlibImport`, or `ImportedName`
    /// binding whose direct name lookup (`LOAD_NAME` / `LOAD_GLOBAL`) cannot raise `NameError` or
    /// execute user code, while its runtime type, hashability, descriptors, and attributes remain
    /// opaque.
    Opaque,
}

fn is_unshadowed_pure_builtin_type(
    name: &str,
    provenance: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> bool {
    !rebindings.contains("*")
        && !rebindings.contains(name)
        && provenance.is_unshadowed_builtin(name, Some(rebindings))
        && matches!(
            name,
            "int"
                | "str"
                | "bool"
                | "float"
                | "complex"
                | "bytes"
                | "bytearray"
                | "memoryview"
                | "object"
                | "list"
                | "dict"
                | "set"
                | "frozenset"
                | "tuple"
                | "type"
                | "slice"
                | "range"
                | "Exception"
                | "BaseException"
                | "RuntimeError"
                | "ValueError"
                | "TypeError"
                | "KeyError"
                | "LookupError"
                | "OSError"
                | "AttributeError"
                | "AssertionError"
                | "NotImplementedError"
                | "ImportError"
                | "IndexError"
                | "StopIteration"
                | "Warning"
                | "UserWarning"
                | "DeprecationWarning"
        )
}

fn eval_pure_literal_expr(expr: &Expr) -> Option<PureValue> {
    match expr {
        Expr::NoneLiteral(_) | Expr::EllipsisLiteral(_) => Some(PureValue::UnitHashable),
        Expr::BooleanLiteral(b) => Some(PureValue::Int {
            exact: Some(i64::from(b.value)),
            is_bool: true,
        }),
        Expr::NumberLiteral(n) => match &n.value {
            ast::Number::Int(v) => Some(PureValue::int(v.as_i64())),
            ast::Number::Float(f) => Some(PureValue::Float(f.is_finite().then_some(*f))),
            ast::Number::Complex { real, imag } => Some(PureValue::Complex(
                (real.is_finite() && imag.is_finite()).then_some((*real, *imag)),
            )),
        },
        Expr::StringLiteral(s) => {
            let len = s.value.len();
            Some(PureValue::Str((len <= MAX_PURE_SEQ_LEN).then_some(len)))
        }
        Expr::BytesLiteral(b) => {
            let len = b.value.len();
            Some(PureValue::Bytes((len <= MAX_PURE_SEQ_LEN).then_some(len)))
        }
        _ => None,
    }
}

fn eval_bounded_repeat_len(seq_len: Option<usize>, count: i64) -> Option<usize> {
    let base = seq_len?;
    if count <= 0 {
        return Some(0);
    }
    let factor = usize::try_from(count).ok()?;
    base.checked_mul(factor).filter(|&n| n <= MAX_PURE_SEQ_LEN)
}

fn eval_bounded_concat_len(lhs: Option<usize>, rhs: Option<usize>) -> Option<usize> {
    lhs.zip(rhs)
        .and_then(|(a, b)| a.checked_add(b))
        .filter(|&n| n <= MAX_PURE_SEQ_LEN)
}

fn eval_pure_binop(op: Operator, left: PureValue, right: PureValue) -> Option<PureValue> {
    // Mixing `int` with `float` or `complex` converts the integer via `PyLong_AsDouble`, raising
    // `OverflowError` when `Int { exact: None, .. }` exceeds `f64::MAX` (~1.8e308). Require
    // `exact: Some(_)` whenever coercing to `float` or `complex`, while keeping `int`-only
    // arithmetic allowed.
    let is_float_coercible_numeric = |v: PureValue| {
        matches!(
            v,
            PureValue::Int { exact: Some(_), .. } | PureValue::Float(_) | PureValue::Complex(_)
        )
    };
    let is_float_coercible_real = |v: PureValue| {
        matches!(
            v,
            PureValue::Int { exact: Some(_), .. } | PureValue::Float(_)
        )
    };
    let is_nonzero_divisor = |v: PureValue| match v {
        PureValue::Int { exact: Some(n), .. } => n != 0,
        PureValue::Float(Some(f)) => f != 0.0,
        PureValue::Complex(Some((r, i))) => r != 0.0 || i != 0.0,
        _ => false,
    };

    match op {
        Operator::Add => match (left, right) {
            (PureValue::Int { exact: a, .. }, PureValue::Int { exact: b, .. }) => {
                Some(PureValue::int(a.zip(b).and_then(|(x, y)| x.checked_add(y))))
            }
            (l, r) if is_float_coercible_real(l) && is_float_coercible_real(r) => {
                Some(PureValue::Float(None))
            }
            (l, r) if is_float_coercible_numeric(l) && is_float_coercible_numeric(r) => {
                Some(PureValue::Complex(None))
            }
            (PureValue::Str(l1), PureValue::Str(l2)) => {
                Some(PureValue::Str(Some(eval_bounded_concat_len(l1, l2)?)))
            }
            (PureValue::Bytes(l1), PureValue::Bytes(l2)) => {
                Some(PureValue::Bytes(Some(eval_bounded_concat_len(l1, l2)?)))
            }
            (
                PureValue::Tuple {
                    hashable: h1,
                    len: l1,
                },
                PureValue::Tuple {
                    hashable: h2,
                    len: l2,
                },
            ) => Some(PureValue::Tuple {
                hashable: h1 && h2,
                len: Some(eval_bounded_concat_len(l1, l2)?),
            }),
            (PureValue::List(l1), PureValue::List(l2)) => {
                Some(PureValue::List(Some(eval_bounded_concat_len(l1, l2)?)))
            }
            _ => None,
        },
        Operator::Sub => match (left, right) {
            (PureValue::Int { exact: a, .. }, PureValue::Int { exact: b, .. }) => {
                Some(PureValue::int(a.zip(b).and_then(|(x, y)| x.checked_sub(y))))
            }
            (l, r) if is_float_coercible_real(l) && is_float_coercible_real(r) => {
                Some(PureValue::Float(None))
            }
            (l, r) if is_float_coercible_numeric(l) && is_float_coercible_numeric(r) => {
                Some(PureValue::Complex(None))
            }
            (PureValue::Set, PureValue::Set) => Some(PureValue::Set),
            (PureValue::Frozenset, PureValue::Frozenset | PureValue::Set) => {
                Some(PureValue::Frozenset)
            }
            (PureValue::Set, PureValue::Frozenset) => Some(PureValue::Set),
            _ => None,
        },
        Operator::Mult => match (left, right) {
            (PureValue::Int { exact: a, .. }, PureValue::Int { exact: b, .. }) => {
                Some(PureValue::int(a.zip(b).and_then(|(x, y)| x.checked_mul(y))))
            }
            (l, r) if is_float_coercible_real(l) && is_float_coercible_real(r) => {
                Some(PureValue::Float(None))
            }
            (l, r) if is_float_coercible_numeric(l) && is_float_coercible_numeric(r) => {
                Some(PureValue::Complex(None))
            }
            (PureValue::Str(len), PureValue::Int { exact: Some(n), .. })
            | (PureValue::Int { exact: Some(n), .. }, PureValue::Str(len)) => {
                Some(PureValue::Str(Some(eval_bounded_repeat_len(len, n)?)))
            }
            (PureValue::Bytes(len), PureValue::Int { exact: Some(n), .. })
            | (PureValue::Int { exact: Some(n), .. }, PureValue::Bytes(len)) => {
                Some(PureValue::Bytes(Some(eval_bounded_repeat_len(len, n)?)))
            }
            (PureValue::Tuple { hashable, len }, PureValue::Int { exact: Some(n), .. })
            | (PureValue::Int { exact: Some(n), .. }, PureValue::Tuple { hashable, len }) => {
                Some(PureValue::Tuple {
                    hashable,
                    len: Some(eval_bounded_repeat_len(len, n)?),
                })
            }
            (PureValue::List(len), PureValue::Int { exact: Some(n), .. })
            | (PureValue::Int { exact: Some(n), .. }, PureValue::List(len)) => {
                Some(PureValue::List(Some(eval_bounded_repeat_len(len, n)?)))
            }
            _ => None,
        },
        Operator::Div => {
            if !is_float_coercible_numeric(left) || !is_nonzero_divisor(right) {
                return None;
            }
            if matches!(left, PureValue::Complex(_)) || matches!(right, PureValue::Complex(_)) {
                Some(PureValue::Complex(None))
            } else {
                Some(PureValue::Float(None))
            }
        }
        Operator::FloorDiv | Operator::Mod => {
            if !is_nonzero_divisor(right) {
                return None;
            }
            match (left, right) {
                (PureValue::Int { .. }, PureValue::Int { .. }) => Some(PureValue::int(None)),
                (l, r) if is_float_coercible_real(l) && is_float_coercible_real(r) => {
                    Some(PureValue::Float(None))
                }
                _ => None,
            }
        }
        Operator::Pow => match (left, right) {
            (
                PureValue::Int {
                    exact: Some(base), ..
                },
                PureValue::Int {
                    exact: Some(exp), ..
                },
            ) if (0..=62).contains(&exp) && (-1_000_000..=1_000_000).contains(&base) => {
                let exact = u32::try_from(exp).ok().and_then(|e| base.checked_pow(e));
                Some(PureValue::int(exact))
            }
            _ => None,
        },
        Operator::BitOr => match (left, right) {
            (
                PureValue::Int {
                    exact: a,
                    is_bool: lhs_bool,
                },
                PureValue::Int {
                    exact: b,
                    is_bool: rhs_bool,
                },
            ) => Some(PureValue::Int {
                exact: a.zip(b).map(|(x, y)| x | y),
                is_bool: lhs_bool && rhs_bool,
            }),
            (PureValue::Set, PureValue::Set | PureValue::Frozenset) => Some(PureValue::Set),
            (PureValue::Frozenset, PureValue::Frozenset | PureValue::Set) => {
                Some(PureValue::Frozenset)
            }
            (PureValue::Dict, PureValue::Dict) => Some(PureValue::Dict),
            _ => None,
        },
        Operator::BitAnd => match (left, right) {
            (
                PureValue::Int {
                    exact: a,
                    is_bool: lhs_bool,
                },
                PureValue::Int {
                    exact: b,
                    is_bool: rhs_bool,
                },
            ) => Some(PureValue::Int {
                exact: a.zip(b).map(|(x, y)| x & y),
                is_bool: lhs_bool && rhs_bool,
            }),
            (PureValue::Set, PureValue::Set | PureValue::Frozenset) => Some(PureValue::Set),
            (PureValue::Frozenset, PureValue::Frozenset | PureValue::Set) => {
                Some(PureValue::Frozenset)
            }
            _ => None,
        },
        Operator::BitXor => match (left, right) {
            (
                PureValue::Int {
                    exact: a,
                    is_bool: lhs_bool,
                },
                PureValue::Int {
                    exact: b,
                    is_bool: rhs_bool,
                },
            ) => Some(PureValue::Int {
                exact: a.zip(b).map(|(x, y)| x ^ y),
                is_bool: lhs_bool && rhs_bool,
            }),
            (PureValue::Set, PureValue::Set | PureValue::Frozenset) => Some(PureValue::Set),
            (PureValue::Frozenset, PureValue::Frozenset | PureValue::Set) => {
                Some(PureValue::Frozenset)
            }
            _ => None,
        },
        Operator::LShift => match (left, right) {
            (
                PureValue::Int { exact: a, .. },
                PureValue::Int {
                    exact: Some(shift), ..
                },
            ) if (0..=62).contains(&shift) => {
                // `i64::checked_shl` only bounds the shift count and truncates high bits
                // (`4_i64.checked_shl(62) == Some(0)` vs Python's `2**64`). Shift in `i128`
                // (`|x| * 2^62 <= 2^125 < i128::MAX`) and convert via `i64::try_from` so value
                // overflows become `exact: None`.
                let exact = a
                    .zip(u32::try_from(shift).ok())
                    .and_then(|(x, s)| i64::try_from(i128::from(x) << s).ok());
                Some(PureValue::int(exact))
            }
            _ => None,
        },
        Operator::RShift => match (left, right) {
            (
                PureValue::Int { exact: a, .. },
                PureValue::Int {
                    exact: Some(shift), ..
                },
            ) if (0..=62).contains(&shift) => {
                let exact = a
                    .zip(u32::try_from(shift).ok())
                    .and_then(|(x, s)| x.checked_shr(s));
                Some(PureValue::int(exact))
            }
            _ => None,
        },
        Operator::MatMult => None,
    }
}

/// Provenance- and order-verified check for pure, non-raising import-time constant expressions.
/// Rejects arbitrary `Attribute` lookups (`Limits.MAX_RETRIES`), forward/rebound/conditional names
/// (`X = Y; Y = 1`), `{**d}` / `*xs` unpacking, unverified or shadowed constructor calls,
/// unhashable `set`/`dict` keys, division by zero, and type-mismatched unary/binary operations.
fn eval_pure_constant_expr(
    expr: &Expr,
    provenance: &TopLevelProvenance,
    preceding: &BTreeMap<String, BoundSymbolValue>,
    rebindings: &BTreeSet<String>,
) -> Option<BoundSymbolValue> {
    if let Some(pv) = eval_pure_literal_expr(expr) {
        return Some(BoundSymbolValue::Pure(pv));
    }
    match expr {
        Expr::Name(n) => {
            if rebindings.contains("*") {
                return None;
            }
            if let Some(&val) = preceding.get(n.id.as_str()) {
                return Some(val);
            }
            if is_unshadowed_pure_builtin_type(n.id.as_str(), provenance, rebindings) {
                return Some(BoundSymbolValue::Pure(PureValue::UnitHashable));
            }
            None
        }
        Expr::UnaryOp(u) => {
            if matches!(u.op, ast::UnaryOp::USub)
                && let Expr::NumberLiteral(num) = u.operand.as_ref()
                && let ast::Number::Int(ref v) = num.value
                && v.as_u64() == Some(9_223_372_036_854_775_808)
            {
                return Some(BoundSymbolValue::Pure(PureValue::int(Some(i64::MIN))));
            }
            let BoundSymbolValue::Pure(pv) =
                eval_pure_constant_expr(&u.operand, provenance, preceding, rebindings)?
            else {
                return None;
            };
            let out = match u.op {
                ast::UnaryOp::UAdd => match pv {
                    PureValue::Int { exact, .. } => PureValue::int(exact),
                    PureValue::Float(ex) => PureValue::Float(ex),
                    PureValue::Complex(ex) => PureValue::Complex(ex),
                    _ => return None,
                },
                ast::UnaryOp::USub => match pv {
                    PureValue::Int { exact, .. } => {
                        PureValue::int(exact.and_then(i64::checked_neg))
                    }
                    PureValue::Float(ex) => PureValue::Float(ex.map(|x| -x)),
                    PureValue::Complex(ex) => PureValue::Complex(ex.map(|(r, i)| (-r, -i))),
                    _ => return None,
                },
                ast::UnaryOp::Invert => match pv {
                    // Reject `~bool` because Python 3.12+ emits `DeprecationWarning` (raising
                    // under `-W error`).
                    PureValue::Int {
                        exact,
                        is_bool: false,
                    } => PureValue::int(exact.map(|x| !x)),
                    _ => return None,
                },
                ast::UnaryOp::Not => PureValue::Int {
                    exact: None,
                    is_bool: true,
                },
            };
            Some(BoundSymbolValue::Pure(out))
        }
        Expr::BinOp(b) => {
            let BoundSymbolValue::Pure(lpv) =
                eval_pure_constant_expr(&b.left, provenance, preceding, rebindings)?
            else {
                return None;
            };
            let BoundSymbolValue::Pure(rpv) =
                eval_pure_constant_expr(&b.right, provenance, preceding, rebindings)?
            else {
                return None;
            };
            eval_pure_binop(b.op, lpv, rpv).map(BoundSymbolValue::Pure)
        }
        Expr::Tuple(t) => {
            let mut all_hashable = true;
            for elt in &t.elts {
                if matches!(elt, Expr::Starred(_)) {
                    return None;
                }
                match eval_pure_constant_expr(elt, provenance, preceding, rebindings)? {
                    BoundSymbolValue::Pure(pv) => all_hashable &= pv.is_hashable(),
                    BoundSymbolValue::Opaque => all_hashable = false,
                }
            }
            Some(BoundSymbolValue::Pure(PureValue::Tuple {
                hashable: all_hashable,
                len: (t.elts.len() <= MAX_PURE_SEQ_LEN).then_some(t.elts.len()),
            }))
        }
        Expr::List(l) => {
            for elt in &l.elts {
                if matches!(elt, Expr::Starred(_))
                    || eval_pure_constant_expr(elt, provenance, preceding, rebindings).is_none()
                {
                    return None;
                }
            }
            Some(BoundSymbolValue::Pure(PureValue::List(
                (l.elts.len() <= MAX_PURE_SEQ_LEN).then_some(l.elts.len()),
            )))
        }
        Expr::Set(s) => {
            for elt in &s.elts {
                if matches!(elt, Expr::Starred(_)) {
                    return None;
                }
                let BoundSymbolValue::Pure(pv) =
                    eval_pure_constant_expr(elt, provenance, preceding, rebindings)?
                else {
                    return None;
                };
                if !pv.is_hashable() {
                    return None;
                }
            }
            Some(BoundSymbolValue::Pure(PureValue::Set))
        }
        Expr::Dict(d) => {
            for item in &d.items {
                let ke = item.key.as_ref()?;
                let BoundSymbolValue::Pure(kpv) =
                    eval_pure_constant_expr(ke, provenance, preceding, rebindings)?
                else {
                    return None;
                };
                if !kpv.is_hashable()
                    || eval_pure_constant_expr(&item.value, provenance, preceding, rebindings)
                        .is_none()
                {
                    return None;
                }
            }
            Some(BoundSymbolValue::Pure(PureValue::Dict))
        }
        Expr::Call(call) => {
            if rebindings.contains("*") {
                return None;
            }
            let Expr::Name(n) = call.func.as_ref() else {
                return None;
            };
            let id = n.id.as_str();
            if rebindings.contains(id) || !provenance.is_unshadowed_builtin(id, Some(rebindings)) {
                return None;
            }
            let args = &call.arguments.args;
            let keywords = &call.arguments.keywords;
            if args.iter().any(|a| matches!(a, Expr::Starred(_)))
                || keywords.iter().any(|k| k.arg.is_none())
            {
                return None;
            }
            match id {
                "tuple" | "list" => {
                    if !keywords.is_empty() || args.len() > 1 {
                        return None;
                    }
                    let (elem_hashable, seq_len) = if let Some(arg) = args.first() {
                        let BoundSymbolValue::Pure(pv) =
                            eval_pure_constant_expr(arg, provenance, preceding, rebindings)?
                        else {
                            return None;
                        };
                        match pv {
                            PureValue::Tuple { hashable, len } => (hashable, len),
                            PureValue::Str(len) | PureValue::Bytes(len) => (true, len),
                            PureValue::Set | PureValue::Frozenset | PureValue::Dict => (true, None),
                            PureValue::List(len) => (false, len),
                            _ => return None,
                        }
                    } else {
                        (true, Some(0))
                    };
                    if id == "tuple" {
                        Some(BoundSymbolValue::Pure(PureValue::Tuple {
                            hashable: elem_hashable,
                            len: seq_len,
                        }))
                    } else {
                        Some(BoundSymbolValue::Pure(PureValue::List(seq_len)))
                    }
                }
                "set" | "frozenset" => {
                    if !keywords.is_empty() || args.len() > 1 {
                        return None;
                    }
                    if let Some(arg) = args.first() {
                        let iterable_of_hashables = match arg {
                            Expr::List(l) => l.elts.iter().all(|e| {
                                !matches!(e, Expr::Starred(_))
                                    && matches!(
                                        eval_pure_constant_expr(
                                            e, provenance, preceding, rebindings
                                        ),
                                        Some(BoundSymbolValue::Pure(pv)) if pv.is_hashable()
                                    )
                            }),
                            other => matches!(
                                eval_pure_constant_expr(other, provenance, preceding, rebindings),
                                Some(BoundSymbolValue::Pure(
                                    PureValue::Tuple { hashable: true, .. }
                                        | PureValue::Set
                                        | PureValue::Frozenset
                                        | PureValue::Str(_)
                                        | PureValue::Bytes(_)
                                        | PureValue::Dict
                                ))
                            ),
                        };
                        if !iterable_of_hashables {
                            return None;
                        }
                    }
                    if id == "frozenset" {
                        Some(BoundSymbolValue::Pure(PureValue::Frozenset))
                    } else {
                        Some(BoundSymbolValue::Pure(PureValue::Set))
                    }
                }
                "dict" => {
                    for kw in keywords {
                        eval_pure_constant_expr(&kw.value, provenance, preceding, rebindings)?;
                    }
                    if args.len() > 1 {
                        return None;
                    }
                    if let Some(arg) = args.first() {
                        let valid_mapping_or_pairs = match arg {
                            Expr::List(l) => {
                                is_pure_kv_pair_slice(&l.elts, provenance, preceding, rebindings)
                            }
                            Expr::Tuple(t) => {
                                is_pure_kv_pair_slice(&t.elts, provenance, preceding, rebindings)
                            }
                            other => matches!(
                                eval_pure_constant_expr(other, provenance, preceding, rebindings),
                                Some(BoundSymbolValue::Pure(PureValue::Dict))
                            ),
                        };
                        if !valid_mapping_or_pairs {
                            return None;
                        }
                    }
                    Some(BoundSymbolValue::Pure(PureValue::Dict))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn is_pure_kv_pair_slice(
    elts: &[Expr],
    provenance: &TopLevelProvenance,
    preceding: &BTreeMap<String, BoundSymbolValue>,
    rebindings: &BTreeSet<String>,
) -> bool {
    elts.iter().all(|pair| {
        let items: &[Expr] = match pair {
            Expr::Tuple(t) => &t.elts,
            Expr::List(l) => &l.elts,
            _ => return false,
        };
        items.len() == 2
            && !matches!(items[0], Expr::Starred(_))
            && !matches!(items[1], Expr::Starred(_))
            && matches!(
                eval_pure_constant_expr(&items[0], provenance, preceding, rebindings),
                Some(BoundSymbolValue::Pure(kpv)) if kpv.is_hashable()
            )
            && eval_pure_constant_expr(&items[1], provenance, preceding, rebindings).is_some()
    })
}

/// Only decorators with verified bindings and known non-executing application can be
/// omitted from the preamble. A spelling alone says nothing about its runtime value.
fn is_pure_func_decorator(
    dec: &Expr,
    provenance: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> bool {
    if rebindings.contains("*") {
        return false;
    }
    let (target, call) = match dec {
        Expr::Call(c) => (c.func.as_ref(), Some(c)),
        other => (other, None),
    };
    if let Expr::Name(n) = target
        && call.is_none()
        && matches!(n.id.as_str(), "staticmethod" | "classmethod" | "property")
        && provenance.is_unshadowed_builtin(n.id.as_str(), Some(rebindings))
    {
        return true;
    }
    if !provenance.is_import_available_at(target) {
        return false;
    }
    let Some((module, name)) = provenance.resolve_verified_qualname(target, Some(rebindings))
    else {
        return false;
    };
    match (module.as_str(), name.as_str()) {
        ("functools", "lru_cache") => call.is_none_or(is_pure_lru_cache_factory),
        ("functools", "cache" | "cached_property")
        | ("contextlib", "contextmanager" | "asynccontextmanager")
        | ("typing" | "typing_extensions", "final" | "override")
        | ("abc", "abstractmethod") => call.is_none(),
        // overload mutates typing's public registry. Arbitrary .setter/.getter/.deleter
        // receivers can execute user code, so they are deliberately not exempted.
        _ => false,
    }
}

fn is_pure_lru_cache_factory(call: &ast::ExprCall) -> bool {
    let args = &call.arguments.args;
    let keywords = &call.arguments.keywords;
    if args.len() > 2 {
        return false;
    }
    let mut seen = BTreeSet::new();
    for (index, arg) in args.iter().enumerate() {
        let name = if index == 0 { "maxsize" } else { "typed" };
        seen.insert(name);
        if !is_valid_lru_cache_option(name, arg) {
            return false;
        }
    }
    for kw in keywords {
        let Some(name) = kw.arg.as_deref() else {
            return false;
        };
        if !seen.insert(name) || !is_valid_lru_cache_option(name, &kw.value) {
            return false;
        }
    }
    true
}

fn is_valid_lru_cache_option(name: &str, value: &Expr) -> bool {
    match (name, value) {
        ("maxsize", Expr::NoneLiteral(_)) => true,
        // CPython converts positive maxsize values to Py_ssize_t when applying
        // the decorator. Use a portable bound to exclude import-time overflow.
        ("maxsize", Expr::NumberLiteral(n)) => {
            matches!(&n.value, ast::Number::Int(v) if v.as_i32().is_some())
        }
        ("maxsize", Expr::UnaryOp(u))
            if matches!(u.op, ast::UnaryOp::USub | ast::UnaryOp::UAdd) =>
        {
            matches!(
                u.operand.as_ref(),
                Expr::NumberLiteral(n)
                    if matches!(
                        &n.value,
                        ast::Number::Int(v)
                            if v.as_i32().is_some()
                                || (matches!(u.op, ast::UnaryOp::USub) && v.as_u64() == Some(2_147_483_648))
                    )
            )
        }
        ("typed", Expr::BooleanLiteral(_)) => true,
        _ => false,
    }
}

fn is_pure_class_base(
    base: &Expr,
    provenance: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> bool {
    // Subscription, custom metaclasses and __init_subclass__ can all execute code.
    // Only an unshadowed builtin base is established safe here.
    let Expr::Name(n) = base else {
        return false;
    };
    !rebindings.contains("*")
        && provenance.is_unshadowed_builtin(n.id.as_str(), Some(rebindings))
        && matches!(
            n.id.as_str(),
            "object"
                | "Exception"
                | "BaseException"
                | "RuntimeError"
                | "ValueError"
                | "TypeError"
                | "KeyError"
                | "LookupError"
                | "OSError"
                | "AttributeError"
                | "AssertionError"
                | "NotImplementedError"
                | "ImportError"
                | "IndexError"
                | "StopIteration"
                | "Warning"
                | "UserWarning"
                | "DeprecationWarning"
        )
}

/// True only for annotation expressions that cannot execute user code or raise `NameError`
/// even when evaluated eagerly (without `from __future__ import annotations`): constants/literals,
/// unshadowed builtin types, and preceding unique bindings in scope.
fn is_pure_eager_annotation(
    expr: &Expr,
    provenance: &TopLevelProvenance,
    preceding: &BTreeMap<String, BoundSymbolValue>,
    rebindings: &BTreeSet<String>,
) -> bool {
    if expr_is_any_literal(expr) {
        return true;
    }
    match expr {
        Expr::Name(n) => {
            !rebindings.contains("*")
                && (preceding.contains_key(n.id.as_str())
                    || is_unshadowed_pure_builtin_type(n.id.as_str(), provenance, rebindings))
        }
        _ => false,
    }
}

fn has_func_import_side_effects(
    f: &ast::StmtFunctionDef,
    has_future_annotations: bool,
    provenance: &TopLevelProvenance,
    preceding: &BTreeMap<String, BoundSymbolValue>,
    rebindings: &BTreeSet<String>,
) -> bool {
    let decorators = &f.decorator_list;
    let args = &f.parameters;
    let returns = f.returns.as_deref();
    let type_params = f.type_params.as_deref();
    // Stacked descriptors/wrappers can change what a later decorator receives.
    if decorators.len() > 1
        || decorators
            .iter()
            .any(|d| !is_pure_func_decorator(&d.expression, provenance, rebindings))
    {
        return true;
    }
    let mut tp_preceding: Option<BTreeMap<String, BoundSymbolValue>> = None;
    let tp_slice = type_params_slice(type_params);
    if !tp_slice.is_empty() {
        let mut seen_tp = BTreeSet::new();
        let mut augmented = preceding.clone();
        for param in tp_slice {
            let tp_name = match param {
                ast::TypeParam::TypeVar(v) => {
                    if matches!(v.bound.as_deref(), Some(Expr::Tuple(tup)) if tup.elts.len() < 2) {
                        return true;
                    }
                    v.name.as_str()
                }
                ast::TypeParam::ParamSpec(v) => v.name.as_str(),
                ast::TypeParam::TypeVarTuple(v) => v.name.as_str(),
            };
            if !seen_tp.insert(tp_name) {
                return true;
            }
            augmented.insert(
                tp_name.to_owned(),
                BoundSymbolValue::Pure(PureValue::UnitHashable),
            );
        }
        tp_preceding = Some(augmented);
    }
    let ann_preceding = tp_preceding.as_ref().unwrap_or(preceding);
    for arg in args
        .posonlyargs
        .iter()
        .chain(args.args.iter())
        .chain(args.kwonlyargs.iter())
    {
        if let Some(ref def_expr) = arg.default
            && eval_pure_constant_expr(def_expr, provenance, preceding, rebindings).is_none()
        {
            return true;
        }
        if !has_future_annotations
            && let Some(ref ann) = arg.parameter.annotation
            && !is_pure_eager_annotation(ann, provenance, ann_preceding, rebindings)
        {
            return true;
        }
    }
    if !has_future_annotations {
        if let Some(ref va) = args.vararg
            && let Some(ref ann) = va.annotation
            && !is_pure_eager_annotation(ann, provenance, ann_preceding, rebindings)
        {
            return true;
        }
        if let Some(ref kw) = args.kwarg
            && let Some(ref ann) = kw.annotation
            && !is_pure_eager_annotation(ann, provenance, ann_preceding, rebindings)
        {
            return true;
        }
        if let Some(ret) = returns
            && !is_pure_eager_annotation(ret, provenance, ann_preceding, rebindings)
        {
            return true;
        }
    }
    false
}

fn has_class_import_side_effects(
    c: &ast::StmtClassDef,
    provenance: &TopLevelProvenance,
    module_preceding: &BTreeMap<String, BoundSymbolValue>,
    module_rebindings: &BTreeSet<String>,
    header_rebindings: &BTreeSet<String>,
    has_future_annotations: bool,
) -> bool {
    // Class decorators, PEP 695 generic type parameters (which implicitly import `typing.Generic`
    // and run `_generic_init_subclass` / MRO checks), and class keywords can execute code or raise
    // at import time. Keep them in the preamble until proven pure.
    if !c.decorator_list.is_empty() || c.type_params.is_some() || !c.keywords().is_empty() {
        return true;
    }
    if c.bases()
        .iter()
        .any(|b| !is_pure_class_base(b, provenance, header_rebindings))
    {
        return true;
    }
    // Python class scopes do NOT lexically enclose nested class bodies (`Outer.A` is invisible
    // inside `class Inner:`), so every class body seeds its `class_rebindings` and
    // `class_preceding` strictly from module scope while checking `c.bases` against the enclosing
    // scope (`header_rebindings`).
    let mut class_rebindings = module_rebindings.clone();
    collect_class_scope_rebindings(&c.body, &mut class_rebindings);
    let mut class_binding_counts: BTreeMap<String, usize> = BTreeMap::new();
    for s in &c.body {
        collect_stmt_bound_counts_shallow(s, &mut class_binding_counts);
    }
    let mut class_preceding: BTreeMap<String, BoundSymbolValue> = module_preceding
        .iter()
        .filter(|(k, _)| !class_binding_counts.contains_key(*k) && !class_rebindings.contains(*k))
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    let record_class_preceding = |cp: &mut BTreeMap<String, BoundSymbolValue>,
                                  name: &str,
                                  val: BoundSymbolValue| {
        if !module_rebindings.contains("*")
            && !module_rebindings.contains(name)
            && class_binding_counts.get(name) == Some(&1)
        {
            let stored = match val {
                BoundSymbolValue::Pure(pv) if pv.is_hashable() => BoundSymbolValue::Pure(pv),
                BoundSymbolValue::Pure(_) | BoundSymbolValue::Opaque => BoundSymbolValue::Opaque,
            };
            cp.insert(name.to_owned(), stored);
        }
    };

    for (idx, body_stmt) in c.body.iter().enumerate() {
        let is_pure_stmt = match body_stmt {
            Stmt::Pass(_) => true,
            Stmt::Expr(e) if idx == 0 && expr_is_str_literal(&e.value) => true,
            Stmt::FunctionDef(f) => {
                let pure = !is_reserved_class_dunder_method(f.name.as_str())
                    && !has_func_import_side_effects(
                        f,
                        has_future_annotations,
                        provenance,
                        &class_preceding,
                        &class_rebindings,
                    );
                if pure {
                    record_class_preceding(
                        &mut class_preceding,
                        f.name.as_str(),
                        BoundSymbolValue::Opaque,
                    );
                }
                pure
            }
            Stmt::Assign(a) => {
                // Require `BoundSymbolValue::Pure` (never `Opaque`) on non-dunder class attributes
                // because `type.__new__` invokes PEP 487 `__set_name__(cls, attr)` on arbitrary
                // objects and validates special dunder entries (`__slots__`, `__qualname__`,
                // `__classcell__`, `__annotations__`, etc.) at class creation time.
                if a.targets
                    .iter()
                    .all(|t| matches!(t, Expr::Name(n) if !is_dunder_name(n.id.as_str())))
                    && let Some(BoundSymbolValue::Pure(pv)) = eval_pure_constant_expr(
                        &a.value,
                        provenance,
                        &class_preceding,
                        &class_rebindings,
                    )
                {
                    for t in &a.targets {
                        if let Expr::Name(n) = t {
                            record_class_preceding(
                                &mut class_preceding,
                                n.id.as_str(),
                                BoundSymbolValue::Pure(pv),
                            );
                        }
                    }
                    true
                } else {
                    false
                }
            }
            Stmt::AnnAssign(a) => match a.target.as_ref() {
                Expr::Name(n)
                    if a.simple
                        && !is_dunder_name(n.id.as_str())
                        && (has_future_annotations
                            || is_pure_eager_annotation(
                                &a.annotation,
                                provenance,
                                &class_preceding,
                                &class_rebindings,
                            )) =>
                {
                    match a.value.as_deref() {
                        Some(val) => {
                            if let Some(BoundSymbolValue::Pure(pv)) = eval_pure_constant_expr(
                                val,
                                provenance,
                                &class_preceding,
                                &class_rebindings,
                            ) {
                                record_class_preceding(
                                    &mut class_preceding,
                                    n.id.as_str(),
                                    BoundSymbolValue::Pure(pv),
                                );
                                true
                            } else {
                                false
                            }
                        }
                        None => true,
                    }
                }
                _ => false,
            },
            Stmt::ClassDef(nested) => {
                let pure = !is_dunder_name(nested.name.as_str())
                    && !has_class_import_side_effects(
                        nested,
                        provenance,
                        module_preceding,
                        module_rebindings,
                        &class_rebindings,
                        has_future_annotations,
                    );
                if pure {
                    record_class_preceding(
                        &mut class_preceding,
                        nested.name.as_str(),
                        BoundSymbolValue::Opaque,
                    );
                }
                pure
            }
            Stmt::If(_) => is_non_import_time_if_guard(body_stmt, provenance, &class_rebindings),
            _ => false,
        };
        if !is_pure_stmt {
            return true;
        }
    }
    false
}

fn is_dunder_name(name: &str) -> bool {
    name.starts_with("__") && name.ends_with("__")
}

/// Dunder names validated by `type.__new__` or class-body annotation setup even when bound via
/// `def` / `async def` (`TypeError` on `__slots__`, `__qualname__`, `__classcell__`,
/// `__annotations__`, or PEP 649/695/3.13+ class metadata).
fn is_reserved_class_dunder_method(name: &str) -> bool {
    matches!(
        name,
        "__slots__"
            | "__qualname__"
            | "__classcell__"
            | "__annotations__"
            | "__annotate__"
            | "__type_params__"
            | "__firstlineno__"
            | "__static_attributes__"
    )
}

/// True for top-level `if` guards whose body NEVER executes when a module is imported:
/// - `if __name__ == "__main__": ...` (with empty `else` and unshadowed `__name__`)
/// - `if TYPE_CHECKING:` / `if typing.TYPE_CHECKING:` (with empty `else` and verified `typing`
///   / `typing_extensions` provenance with no local rebinding)
fn is_non_import_time_if_guard(
    stmt: &Stmt,
    provenance: &TopLevelProvenance,
    nested_rebindings: &BTreeSet<String>,
) -> bool {
    let Stmt::If(if_stmt) = stmt else {
        return false;
    };
    if !if_stmt.elif_else_clauses.is_empty() {
        return false;
    }
    if is_strictly_verified_type_checking(&if_stmt.test, provenance, nested_rebindings) {
        return true;
    }
    is_verified_dunder_main_guard(&if_stmt.test, provenance)
        && !nested_rebindings.contains("__name__")
}

fn is_strictly_verified_type_checking(
    test: &Expr,
    provenance: &TopLevelProvenance,
    nested_rebindings: &BTreeSet<String>,
) -> bool {
    if !is_verified_type_checking_guard(test, provenance) {
        return false;
    }
    match test {
        Expr::Name(n) => !nested_rebindings.contains(n.id.as_str()),
        Expr::Attribute(a) => match a.value.as_ref() {
            Expr::Name(n) => !nested_rebindings.contains(n.id.as_str()),
            _ => false,
        },
        _ => false,
    }
}

fn collect_stmt_bound_names_shallow(stmt: &Stmt, out: &mut BTreeSet<String>) {
    for_each_stmt_bound_name_shallow(stmt, &mut |name| {
        out.insert(name.to_owned());
    });
}

fn collect_stmt_bound_counts_shallow(stmt: &Stmt, out: &mut BTreeMap<String, usize>) {
    for_each_stmt_bound_name_shallow(stmt, &mut |name| {
        *out.entry(name.to_owned()).or_insert(0) += 1;
    });
}

fn collect_class_scope_rebindings(stmts: &[Stmt], out: &mut BTreeSet<String>) {
    for stmt in stmts {
        if matches!(stmt, Stmt::ImportFrom(i) if i.names.iter().any(|a| a.name.as_str() == "*")) {
            out.insert("*".to_owned());
        }
        collect_stmt_bound_names_shallow(stmt, out);
        match stmt {
            Stmt::If(i) => {
                collect_class_scope_rebindings(&i.body, out);
                for clause in &i.elif_else_clauses {
                    if let Some(ref test) = clause.test {
                        collect_expr_named_expr_targets(test, &mut |name| {
                            out.insert(name.to_owned());
                        });
                    }
                    collect_class_scope_rebindings(&clause.body, out);
                }
            }
            Stmt::For(f) => {
                collect_class_scope_rebindings(&f.body, out);
                collect_class_scope_rebindings(&f.orelse, out);
            }
            Stmt::While(w) => {
                collect_class_scope_rebindings(&w.body, out);
                collect_class_scope_rebindings(&w.orelse, out);
            }
            Stmt::With(w) => collect_class_scope_rebindings(&w.body, out),
            Stmt::Try(t) => {
                collect_class_scope_rebindings(&t.body, out);
                for h in &t.handlers {
                    let ExceptHandler::ExceptHandler(eh) = h;
                    if let Some(ref name) = eh.name {
                        out.insert(name.to_string());
                    }
                    collect_class_scope_rebindings(&eh.body, out);
                }
                collect_class_scope_rebindings(&t.orelse, out);
                collect_class_scope_rebindings(&t.finalbody, out);
            }
            Stmt::Match(m) => {
                for case in &m.cases {
                    collect_class_scope_rebindings(&case.body, out);
                }
            }
            _ => {}
        }
    }
}

fn for_each_stmt_bound_name_shallow<F: FnMut(&str)>(stmt: &Stmt, record: &mut F) {
    collect_stmt_named_expr_targets_shallow(stmt, record);
    match stmt {
        Stmt::Import(imp) => {
            for alias in &imp.names {
                let bound = alias
                    .asname
                    .as_ref()
                    .map(|s| s.as_str())
                    .unwrap_or_else(|| alias.name.as_str().split('.').next().unwrap_or(""));
                if !bound.is_empty() {
                    record(bound);
                }
            }
        }
        Stmt::ImportFrom(imp) => {
            for alias in &imp.names {
                if alias.name.as_str() == "*" {
                    continue;
                }
                let bound = alias
                    .asname
                    .as_ref()
                    .map(|s| s.as_str())
                    .unwrap_or(alias.name.as_str());
                record(bound);
            }
        }
        Stmt::FunctionDef(f) => record(f.name.as_str()),
        Stmt::ClassDef(c) => record(c.name.as_str()),
        Stmt::Assign(a) => {
            for tgt in &a.targets {
                collect_target_bound_names(tgt, record);
            }
        }
        Stmt::AnnAssign(a) => collect_target_bound_names(&a.target, record),
        Stmt::AugAssign(a) => collect_target_bound_names(&a.target, record),
        Stmt::Delete(d) => {
            for tgt in &d.targets {
                collect_target_bound_names(tgt, record);
            }
        }
        Stmt::TypeAlias(ta) => collect_target_bound_names(&ta.name, record),
        Stmt::For(f) => collect_target_bound_names(&f.target, record),
        Stmt::With(w) => {
            for item in &w.items {
                if let Some(ref ov) = item.optional_vars {
                    collect_target_bound_names(ov, record);
                }
            }
        }
        Stmt::Match(m) => {
            for case in &m.cases {
                walk_pattern_parts(&case.pattern, &mut |_| {}, record);
            }
        }
        _ => {}
    }
}

/// Collect PEP 572 `:=` (`Expr::Named`) target bindings evaluated in the current scope
/// (including comprehensions, whose `:=` binds in the enclosing non-comprehension scope, while
/// stopping before inner `def`/`class`/`lambda` bodies).
fn collect_stmt_named_expr_targets_shallow<F: FnMut(&str)>(stmt: &Stmt, out: &mut F) {
    match stmt {
        Stmt::FunctionDef(f) => {
            for d in &f.decorator_list {
                collect_expr_named_expr_targets(&d.expression, out);
            }
            for tp in type_params_slice(f.type_params.as_deref()) {
                if let ast::TypeParam::TypeVar(tv) = tp
                    && let Some(ref b) = tv.bound
                {
                    collect_expr_named_expr_targets(b, out);
                }
                if let Some(def) = tp.default() {
                    collect_expr_named_expr_targets(def, out);
                }
            }
            for arg in f
                .parameters
                .posonlyargs
                .iter()
                .chain(&f.parameters.args)
                .chain(&f.parameters.kwonlyargs)
            {
                if let Some(ref ann) = arg.parameter.annotation {
                    collect_expr_named_expr_targets(ann, out);
                }
                if let Some(ref def) = arg.default {
                    collect_expr_named_expr_targets(def, out);
                }
            }
            if let Some(ref va) = f.parameters.vararg
                && let Some(ref ann) = va.annotation
            {
                collect_expr_named_expr_targets(ann, out);
            }
            if let Some(ref kw) = f.parameters.kwarg
                && let Some(ref ann) = kw.annotation
            {
                collect_expr_named_expr_targets(ann, out);
            }
            if let Some(ref ret) = f.returns {
                collect_expr_named_expr_targets(ret, out);
            }
        }
        Stmt::ClassDef(c) => {
            for d in &c.decorator_list {
                collect_expr_named_expr_targets(&d.expression, out);
            }
            for tp in type_params_slice(c.type_params.as_deref()) {
                if let ast::TypeParam::TypeVar(tv) = tp
                    && let Some(ref b) = tv.bound
                {
                    collect_expr_named_expr_targets(b, out);
                }
                if let Some(def) = tp.default() {
                    collect_expr_named_expr_targets(def, out);
                }
            }
            for b in c.bases() {
                collect_expr_named_expr_targets(b, out);
            }
            for kw in c.keywords() {
                collect_expr_named_expr_targets(&kw.value, out);
            }
        }
        Stmt::TypeAlias(ta) => {
            for tp in type_params_slice(ta.type_params.as_deref()) {
                if let ast::TypeParam::TypeVar(tv) = tp
                    && let Some(ref b) = tv.bound
                {
                    collect_expr_named_expr_targets(b, out);
                }
                if let Some(def) = tp.default() {
                    collect_expr_named_expr_targets(def, out);
                }
            }
            collect_expr_named_expr_targets(&ta.value, out);
        }
        Stmt::Assign(a) => {
            for t in &a.targets {
                collect_expr_named_expr_targets(t, out);
            }
            collect_expr_named_expr_targets(&a.value, out);
        }
        Stmt::AnnAssign(a) => {
            collect_expr_named_expr_targets(&a.target, out);
            collect_expr_named_expr_targets(&a.annotation, out);
            if let Some(ref v) = a.value {
                collect_expr_named_expr_targets(v, out);
            }
        }
        Stmt::AugAssign(a) => {
            collect_expr_named_expr_targets(&a.target, out);
            collect_expr_named_expr_targets(&a.value, out);
        }
        Stmt::Return(r) => {
            if let Some(ref v) = r.value {
                collect_expr_named_expr_targets(v, out);
            }
        }
        Stmt::Delete(d) => {
            for t in &d.targets {
                collect_expr_named_expr_targets(t, out);
            }
        }
        Stmt::For(f) => {
            collect_expr_named_expr_targets(&f.target, out);
            collect_expr_named_expr_targets(&f.iter, out);
        }
        Stmt::While(w) => collect_expr_named_expr_targets(&w.test, out),
        Stmt::If(i) => collect_expr_named_expr_targets(&i.test, out),
        Stmt::With(w) => {
            for it in &w.items {
                collect_expr_named_expr_targets(&it.context_expr, out);
                if let Some(ref ov) = it.optional_vars {
                    collect_expr_named_expr_targets(ov, out);
                }
            }
        }
        Stmt::Match(m) => {
            collect_expr_named_expr_targets(&m.subject, out);
            for case in &m.cases {
                walk_pattern_parts(
                    &case.pattern,
                    &mut |e| collect_expr_named_expr_targets(e, out),
                    &mut |_| {},
                );
                if let Some(ref g) = case.guard {
                    collect_expr_named_expr_targets(g, out);
                }
            }
        }
        Stmt::Raise(r) => {
            if let Some(ref e) = r.exc {
                collect_expr_named_expr_targets(e, out);
            }
            if let Some(ref c) = r.cause {
                collect_expr_named_expr_targets(c, out);
            }
        }
        Stmt::Assert(a) => {
            collect_expr_named_expr_targets(&a.test, out);
            if let Some(ref m) = a.msg {
                collect_expr_named_expr_targets(m, out);
            }
        }
        Stmt::Expr(e) => collect_expr_named_expr_targets(&e.value, out),
        _ => {}
    }
}

fn collect_expr_named_expr_targets<F: FnMut(&str)>(expr: &Expr, out: &mut F) {
    match expr {
        Expr::Named(n) => {
            collect_target_bound_names(&n.target, out);
            collect_expr_named_expr_targets(&n.value, out);
        }
        Expr::BoolOp(b) => {
            for v in &b.values {
                collect_expr_named_expr_targets(v, out);
            }
        }
        Expr::BinOp(b) => {
            collect_expr_named_expr_targets(&b.left, out);
            collect_expr_named_expr_targets(&b.right, out);
        }
        Expr::UnaryOp(u) => collect_expr_named_expr_targets(&u.operand, out),
        Expr::Lambda(l) => {
            // Default arguments of a lambda execute in the enclosing scope; body does not.
            if let Some(ref params) = l.parameters {
                for arg in params
                    .posonlyargs
                    .iter()
                    .chain(&params.args)
                    .chain(&params.kwonlyargs)
                {
                    if let Some(ref def) = arg.default {
                        collect_expr_named_expr_targets(def, out);
                    }
                }
            }
        }
        Expr::If(i) => {
            collect_expr_named_expr_targets(&i.test, out);
            collect_expr_named_expr_targets(&i.body, out);
            collect_expr_named_expr_targets(&i.orelse, out);
        }
        Expr::Dict(d) => {
            for item in &d.items {
                if let Some(ref k) = item.key {
                    collect_expr_named_expr_targets(k, out);
                }
                collect_expr_named_expr_targets(&item.value, out);
            }
        }
        Expr::Set(s) => {
            for e in &s.elts {
                collect_expr_named_expr_targets(e, out);
            }
        }
        Expr::List(l) => {
            for e in &l.elts {
                collect_expr_named_expr_targets(e, out);
            }
        }
        Expr::Tuple(t) => {
            for e in &t.elts {
                collect_expr_named_expr_targets(e, out);
            }
        }
        Expr::ListComp(c) => {
            collect_expr_named_expr_targets(&c.elt, out);
            for g in &c.generators {
                collect_expr_named_expr_targets(&g.iter, out);
                for cond in &g.ifs {
                    collect_expr_named_expr_targets(cond, out);
                }
            }
        }
        Expr::SetComp(c) => {
            collect_expr_named_expr_targets(&c.elt, out);
            for g in &c.generators {
                collect_expr_named_expr_targets(&g.iter, out);
                for cond in &g.ifs {
                    collect_expr_named_expr_targets(cond, out);
                }
            }
        }
        Expr::DictComp(c) => {
            if let Some(ref k) = c.key {
                collect_expr_named_expr_targets(k, out);
            }
            collect_expr_named_expr_targets(&c.value, out);
            for g in &c.generators {
                collect_expr_named_expr_targets(&g.iter, out);
                for cond in &g.ifs {
                    collect_expr_named_expr_targets(cond, out);
                }
            }
        }
        Expr::Generator(c) => {
            collect_expr_named_expr_targets(&c.elt, out);
            for g in &c.generators {
                collect_expr_named_expr_targets(&g.iter, out);
                for cond in &g.ifs {
                    collect_expr_named_expr_targets(cond, out);
                }
            }
        }
        Expr::Await(a) => collect_expr_named_expr_targets(&a.value, out),
        Expr::Yield(y) => {
            if let Some(ref v) = y.value {
                collect_expr_named_expr_targets(v, out);
            }
        }
        Expr::YieldFrom(y) => collect_expr_named_expr_targets(&y.value, out),
        Expr::Compare(c) => {
            for opnd in &c.operands {
                collect_expr_named_expr_targets(opnd, out);
            }
        }
        Expr::Call(c) => {
            collect_expr_named_expr_targets(&c.func, out);
            for a in &c.arguments.args {
                collect_expr_named_expr_targets(a, out);
            }
            for kw in &c.arguments.keywords {
                collect_expr_named_expr_targets(&kw.value, out);
            }
        }
        Expr::FString(fs) => {
            for fpart in fs.value.f_strings() {
                for_each_interpolated_element_expr(&fpart.elements, &mut |e| {
                    collect_expr_named_expr_targets(e, out);
                });
            }
        }
        Expr::TString(ts) => {
            for tpart in &ts.value {
                for_each_interpolated_element_expr(&tpart.elements, &mut |e| {
                    collect_expr_named_expr_targets(e, out);
                });
            }
        }
        Expr::Attribute(a) => collect_expr_named_expr_targets(&a.value, out),
        Expr::Subscript(s) => {
            collect_expr_named_expr_targets(&s.value, out);
            collect_expr_named_expr_targets(&s.slice, out);
        }
        Expr::Starred(s) => collect_expr_named_expr_targets(&s.value, out),
        Expr::Slice(s) => {
            if let Some(ref l) = s.lower {
                collect_expr_named_expr_targets(l, out);
            }
            if let Some(ref u) = s.upper {
                collect_expr_named_expr_targets(u, out);
            }
            if let Some(ref st) = s.step {
                collect_expr_named_expr_targets(st, out);
            }
        }
        Expr::StringLiteral(_)
        | Expr::BytesLiteral(_)
        | Expr::NumberLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::NoneLiteral(_)
        | Expr::EllipsisLiteral(_)
        | Expr::Name(_)
        | Expr::IpyEscapeCommand(_) => {}
    }
}

/// Collect names rebound, deleted, or declared `global` inside nested module-level control flow
/// (`if`/`try`/`with`/`for`/`while`/`match`) or `global` statements inside functions/classes so
/// conditional rebindings like `if cond: TYPE_CHECKING = True` cannot bypass provenance checks.
fn collect_nested_module_rebindings(suite: &[Stmt]) -> BTreeSet<String> {
    fn collect_mutated_roots(stmt: &Stmt, out: &mut BTreeSet<String>) {
        fn target(expr: &Expr, out: &mut BTreeSet<String>) {
            match expr {
                Expr::Attribute(a) => {
                    let mut root = a.value.as_ref();
                    while let Expr::Attribute(parent) = root {
                        root = parent.value.as_ref();
                    }
                    if let Expr::Name(n) = root {
                        out.insert(n.id.to_string());
                    }
                }
                Expr::Tuple(t) => t.elts.iter().for_each(|e| target(e, out)),
                Expr::List(l) => l.elts.iter().for_each(|e| target(e, out)),
                Expr::Starred(s) => target(&s.value, out),
                _ => {}
            }
        }
        match stmt {
            Stmt::ImportFrom(i) if i.names.iter().any(|a| a.name.as_str() == "*") => {
                // A wildcard can shadow any previously imported decorator or builtin.
                out.insert("*".to_owned());
            }
            Stmt::Assign(a) => a.targets.iter().for_each(|t| target(t, out)),
            Stmt::AnnAssign(a) => target(&a.target, out),
            Stmt::AugAssign(a) => target(&a.target, out),
            Stmt::Delete(d) => d.targets.iter().for_each(|t| target(t, out)),
            _ => {}
        }
    }

    fn walk_module_block(stmts: &[Stmt], in_nested_block: bool, out: &mut BTreeSet<String>) {
        for stmt in stmts {
            collect_mutated_roots(stmt, out);
            if in_nested_block {
                collect_stmt_bound_names_shallow(stmt, out);
            }
            match stmt {
                Stmt::If(i) => {
                    walk_module_block(&i.body, true, out);
                    for clause in &i.elif_else_clauses {
                        if let Some(ref test) = clause.test {
                            collect_expr_named_expr_targets(test, &mut |name| {
                                out.insert(name.to_owned());
                            });
                        }
                        walk_module_block(&clause.body, true, out);
                    }
                }
                Stmt::Try(t) => {
                    walk_module_block(&t.body, true, out);
                    for h in &t.handlers {
                        let ExceptHandler::ExceptHandler(eh) = h;
                        if let Some(ref name) = eh.name {
                            out.insert(name.to_string());
                        }
                        walk_module_block(&eh.body, true, out);
                    }
                    walk_module_block(&t.orelse, true, out);
                    walk_module_block(&t.finalbody, true, out);
                }
                Stmt::With(w) => walk_module_block(&w.body, true, out),
                Stmt::For(f) => {
                    walk_module_block(&f.body, true, out);
                    walk_module_block(&f.orelse, true, out);
                }
                Stmt::While(w) => {
                    walk_module_block(&w.body, true, out);
                    walk_module_block(&w.orelse, true, out);
                }
                Stmt::Match(m) => {
                    for case in &m.cases {
                        walk_module_block(&case.body, true, out);
                    }
                }
                Stmt::FunctionDef(f) => collect_globals_in_scope(&f.body, out),
                Stmt::ClassDef(c) => collect_globals_in_scope(&c.body, out),
                _ => {}
            }
        }
    }

    fn collect_globals_in_scope(stmts: &[Stmt], out: &mut BTreeSet<String>) {
        for stmt in stmts {
            collect_mutated_roots(stmt, out);
            match stmt {
                Stmt::Global(g) => {
                    for n in &g.names {
                        out.insert(n.to_string());
                    }
                }
                Stmt::If(i) => {
                    collect_globals_in_scope(&i.body, out);
                    for clause in &i.elif_else_clauses {
                        collect_globals_in_scope(&clause.body, out);
                    }
                }
                Stmt::Try(t) => {
                    collect_globals_in_scope(&t.body, out);
                    for h in &t.handlers {
                        let ExceptHandler::ExceptHandler(eh) = h;
                        collect_globals_in_scope(&eh.body, out);
                    }
                    collect_globals_in_scope(&t.orelse, out);
                    collect_globals_in_scope(&t.finalbody, out);
                }
                Stmt::With(w) => collect_globals_in_scope(&w.body, out),
                Stmt::For(f) => {
                    collect_globals_in_scope(&f.body, out);
                    collect_globals_in_scope(&f.orelse, out);
                }
                Stmt::While(w) => {
                    collect_globals_in_scope(&w.body, out);
                    collect_globals_in_scope(&w.orelse, out);
                }
                Stmt::Match(m) => {
                    for case in &m.cases {
                        collect_globals_in_scope(&case.body, out);
                    }
                }
                Stmt::FunctionDef(f) => collect_globals_in_scope(&f.body, out),
                Stmt::ClassDef(c) => collect_globals_in_scope(&c.body, out),
                _ => {}
            }
        }
    }

    let mut out = BTreeSet::new();
    walk_module_block(suite, false, &mut out);
    out
}

fn collect_stmt_name_refs(stmt: &Stmt, out: &mut BTreeSet<String>) {
    match stmt {
        Stmt::FunctionDef(f) => {
            collect_type_param_name_refs(f.type_params.as_deref(), out);
            for d in &f.decorator_list {
                collect_expr_name_refs(&d.expression, out);
            }
            collect_args_name_refs(&f.parameters, out);
            if let Some(r) = &f.returns {
                collect_expr_name_refs(r, out);
            }
            for s in &f.body {
                collect_stmt_name_refs(s, out);
            }
        }
        Stmt::ClassDef(c) => {
            collect_type_param_name_refs(c.type_params.as_deref(), out);
            for d in &c.decorator_list {
                collect_expr_name_refs(&d.expression, out);
            }
            for b in c.bases() {
                collect_expr_name_refs(b, out);
            }
            for kw in c.keywords() {
                collect_expr_name_refs(&kw.value, out);
            }
            for s in &c.body {
                collect_stmt_name_refs(s, out);
            }
        }
        Stmt::Return(r) => {
            if let Some(v) = &r.value {
                collect_expr_name_refs(v, out);
            }
        }
        Stmt::Delete(d) => {
            for t in &d.targets {
                collect_expr_name_refs(t, out);
            }
        }
        Stmt::Assign(a) => {
            for t in &a.targets {
                collect_expr_name_refs(t, out);
            }
            collect_expr_name_refs(&a.value, out);
        }
        Stmt::AugAssign(a) => {
            collect_expr_name_refs(&a.target, out);
            collect_expr_name_refs(&a.value, out);
        }
        Stmt::AnnAssign(a) => {
            collect_expr_name_refs(&a.target, out);
            collect_expr_name_refs(&a.annotation, out);
            if let Some(v) = &a.value {
                collect_expr_name_refs(v, out);
            }
        }
        Stmt::TypeAlias(ta) => {
            collect_type_param_name_refs(ta.type_params.as_deref(), out);
            collect_expr_name_refs(&ta.value, out);
        }
        Stmt::For(f) => {
            collect_expr_name_refs(&f.target, out);
            collect_expr_name_refs(&f.iter, out);
            for s in &f.body {
                collect_stmt_name_refs(s, out);
            }
            for s in &f.orelse {
                collect_stmt_name_refs(s, out);
            }
        }
        Stmt::While(w) => {
            collect_expr_name_refs(&w.test, out);
            for s in &w.body {
                collect_stmt_name_refs(s, out);
            }
            for s in &w.orelse {
                collect_stmt_name_refs(s, out);
            }
        }
        Stmt::If(i) => {
            collect_expr_name_refs(&i.test, out);
            for s in &i.body {
                collect_stmt_name_refs(s, out);
            }
            for clause in &i.elif_else_clauses {
                if let Some(t) = &clause.test {
                    collect_expr_name_refs(t, out);
                }
                for s in &clause.body {
                    collect_stmt_name_refs(s, out);
                }
            }
        }
        Stmt::With(w) => {
            for it in &w.items {
                collect_expr_name_refs(&it.context_expr, out);
                if let Some(target) = &it.optional_vars {
                    collect_expr_name_refs(target, out);
                }
            }
            for s in &w.body {
                collect_stmt_name_refs(s, out);
            }
        }
        Stmt::Match(m) => {
            collect_expr_name_refs(&m.subject, out);
            for c in &m.cases {
                walk_pattern_parts(
                    &c.pattern,
                    &mut |expr| collect_expr_name_refs(expr, out),
                    &mut |_| {},
                );
                if let Some(g) = &c.guard {
                    collect_expr_name_refs(g, out);
                }
                for s in &c.body {
                    collect_stmt_name_refs(s, out);
                }
            }
        }
        Stmt::Raise(r) => {
            if let Some(e) = &r.exc {
                collect_expr_name_refs(e, out);
            }
            if let Some(c) = &r.cause {
                collect_expr_name_refs(c, out);
            }
        }
        Stmt::Try(t) => {
            for s in &t.body {
                collect_stmt_name_refs(s, out);
            }
            for h in &t.handlers {
                let ExceptHandler::ExceptHandler(eh) = h;
                if let Some(tp) = &eh.type_ {
                    collect_expr_name_refs(tp, out);
                }
                for s in &eh.body {
                    collect_stmt_name_refs(s, out);
                }
            }
            for s in &t.orelse {
                collect_stmt_name_refs(s, out);
            }
            for s in &t.finalbody {
                collect_stmt_name_refs(s, out);
            }
        }
        Stmt::Assert(a) => {
            collect_expr_name_refs(&a.test, out);
            if let Some(m) = &a.msg {
                collect_expr_name_refs(m, out);
            }
        }
        Stmt::Expr(e) => collect_expr_name_refs(&e.value, out),
        Stmt::Import(_)
        | Stmt::ImportFrom(_)
        | Stmt::Global(_)
        | Stmt::Nonlocal(_)
        | Stmt::Pass(_)
        | Stmt::Break(_)
        | Stmt::Continue(_)
        | Stmt::IpyEscapeCommand(_) => {}
    }
}

fn collect_args_name_refs(args: &Parameters, out: &mut BTreeSet<String>) {
    for a in args
        .posonlyargs
        .iter()
        .chain(args.args.iter())
        .chain(args.kwonlyargs.iter())
    {
        if let Some(ann) = &a.parameter.annotation {
            collect_expr_name_refs(ann, out);
        }
        if let Some(def) = &a.default {
            collect_expr_name_refs(def, out);
        }
    }
    if let Some(va) = &args.vararg
        && let Some(ann) = &va.annotation
    {
        collect_expr_name_refs(ann, out);
    }
    if let Some(ka) = &args.kwarg
        && let Some(ann) = &ka.annotation
    {
        collect_expr_name_refs(ann, out);
    }
}

fn collect_type_param_name_refs(type_params: Option<&ast::TypeParams>, out: &mut BTreeSet<String>) {
    for param in type_params_slice(type_params) {
        if let ast::TypeParam::TypeVar(var) = param
            && let Some(bound) = &var.bound
        {
            collect_expr_name_refs(bound, out);
        }
        if let Some(default) = param.default() {
            collect_expr_name_refs(default, out);
        }
    }
}

fn is_namespace_builtin(name: &str) -> bool {
    matches!(name, "globals" | "locals" | "vars")
}

fn is_shadowable_constant_reflection_builtin(name: &str) -> bool {
    is_namespace_builtin(name) || name == "getattr"
}

/// Collect top-level identifiers uniquely imported via `import <expected_mod> [as alias]` that
/// are never rebound, mutated, deleted, wildcard-shadowed, escaped outside direct read-only
/// attribute access (`alias.<attr>` in `Load` context with non-dunder `<attr>`), or locally
/// shadowed in any nested scope (function/lambda parameters, class bodies, comprehensions,
/// `except`, `match`, type parameters, or walrus targets).
///
/// Because Python modules are process-wide singletons, any escape, attribute mutation, call-based
/// mutation (`setattr(alias, ...)`, `delattr(alias, ...)`, `vars(alias)`, `patch.object(alias, ...)`),
/// `sys.modules` / `__builtins__` / `globals()` access, nested re-import of `expected_mod`, or
/// dotted string reference to `expected_mod` (`patch("builtins.getattr", ...)`) disqualifies all
/// aliases in the file.
fn collect_verified_whole_module_aliases(
    suite: &[Stmt],
    provenance: &TopLevelProvenance,
    nested_rebindings: &BTreeSet<String>,
    module_bound_names: &BTreeSet<String>,
    expected_mod: &str,
) -> BTreeSet<String> {
    if module_bound_names.contains("*") || nested_rebindings.contains("*") {
        return BTreeSet::new();
    }
    let all_mod_aliases: BTreeSet<String> = provenance
        .imports
        .keys()
        .filter(|ident| provenance.is_module_origin(ident.as_str(), expected_mod, None))
        .cloned()
        .collect();
    let mut aliases: BTreeSet<String> = all_mod_aliases
        .iter()
        .filter(|ident| !nested_rebindings.contains(ident.as_str()))
        .cloned()
        .collect();
    if aliases.is_empty() {
        return aliases;
    }
    let mod_prefix = format!("{expected_mod}.");

    struct AliasPruneCtx<'a> {
        all_mod_aliases: &'a BTreeSet<String>,
        expected_mod: &'a str,
        mod_prefix: &'a str,
    }

    fn disqualifies_singleton_name(name: &str) -> bool {
        matches!(
            name,
            "__builtins__"
                | "f_builtins"
                | "globals"
                | "locals"
                | "vars"
                | "eval"
                | "exec"
                | "__import__"
                | "import_module"
        )
    }

    fn disqualifies_singleton_attr(attr: &str) -> bool {
        matches!(
            attr,
            "modules"
                | "__builtins__"
                | "f_builtins"
                | "__globals__"
                | "f_globals"
                | "f_locals"
                | "globals"
                | "locals"
                | "vars"
                | "eval"
                | "exec"
                | "setattr"
                | "delattr"
                | "__import__"
                | "import_module"
        )
    }

    fn prune_attr_mutation_roots(
        expr: &Expr,
        ctx: &AliasPruneCtx<'_>,
        aliases: &mut BTreeSet<String>,
    ) {
        match expr {
            Expr::Attribute(a) => {
                let mut root = a.value.as_ref();
                loop {
                    match root {
                        Expr::Attribute(parent) => root = parent.value.as_ref(),
                        Expr::Subscript(parent) => root = parent.value.as_ref(),
                        _ => break,
                    }
                }
                if let Expr::Name(n) = root
                    && ctx.all_mod_aliases.contains(n.id.as_str())
                {
                    aliases.clear();
                }
            }
            Expr::Subscript(s) => prune_attr_mutation_roots(&s.value, ctx, aliases),
            Expr::Tuple(t) => t
                .elts
                .iter()
                .for_each(|e| prune_attr_mutation_roots(e, ctx, aliases)),
            Expr::List(l) => l
                .elts
                .iter()
                .for_each(|e| prune_attr_mutation_roots(e, ctx, aliases)),
            Expr::Starred(s) => prune_attr_mutation_roots(&s.value, ctx, aliases),
            _ => {}
        }
    }

    fn prune_interpolated(
        elements: &[ast::InterpolatedStringElement],
        ctx: &AliasPruneCtx<'_>,
        aliases: &mut BTreeSet<String>,
    ) {
        for el in elements {
            if aliases.is_empty() {
                return;
            }
            match el {
                ast::InterpolatedStringElement::Literal(lit) => {
                    if lit.value.contains(ctx.expected_mod) {
                        aliases.clear();
                        return;
                    }
                }
                ast::InterpolatedStringElement::Interpolation(interp) => {
                    prune_expr(&interp.expression, ctx, aliases);
                    if let Some(ref spec) = interp.format_spec {
                        prune_interpolated(&spec.elements, ctx, aliases);
                    }
                }
            }
        }
    }

    fn prune_params(params: &Parameters, ctx: &AliasPruneCtx<'_>, aliases: &mut BTreeSet<String>) {
        for p in params
            .posonlyargs
            .iter()
            .chain(&params.args)
            .chain(&params.kwonlyargs)
        {
            aliases.remove(p.parameter.name.as_str());
            if let Some(ref ann) = p.parameter.annotation {
                prune_expr(ann, ctx, aliases);
            }
            if let Some(ref def) = p.default {
                prune_expr(def, ctx, aliases);
            }
        }
        if let Some(ref va) = params.vararg {
            aliases.remove(va.name.as_str());
            if let Some(ref ann) = va.annotation {
                prune_expr(ann, ctx, aliases);
            }
        }
        if let Some(ref kw) = params.kwarg {
            aliases.remove(kw.name.as_str());
            if let Some(ref ann) = kw.annotation {
                prune_expr(ann, ctx, aliases);
            }
        }
    }

    fn prune_type_params(
        tp: Option<&ast::TypeParams>,
        ctx: &AliasPruneCtx<'_>,
        aliases: &mut BTreeSet<String>,
    ) {
        let Some(tp) = tp else {
            return;
        };
        for param in &tp.type_params {
            match param {
                ast::TypeParam::TypeVar(v) => {
                    aliases.remove(v.name.as_str());
                    if let Some(ref b) = v.bound {
                        prune_expr(b, ctx, aliases);
                    }
                    if let Some(ref d) = v.default {
                        prune_expr(d, ctx, aliases);
                    }
                }
                ast::TypeParam::ParamSpec(v) => {
                    aliases.remove(v.name.as_str());
                    if let Some(ref d) = v.default {
                        prune_expr(d, ctx, aliases);
                    }
                }
                ast::TypeParam::TypeVarTuple(v) => {
                    aliases.remove(v.name.as_str());
                    if let Some(ref d) = v.default {
                        prune_expr(d, ctx, aliases);
                    }
                }
            }
        }
    }

    fn prune_expr(expr: &Expr, ctx: &AliasPruneCtx<'_>, aliases: &mut BTreeSet<String>) {
        if aliases.is_empty() {
            return;
        }
        match expr {
            Expr::Name(n) => {
                if ctx.all_mod_aliases.contains(n.id.as_str())
                    || disqualifies_singleton_name(n.id.as_str())
                {
                    aliases.clear();
                }
            }
            Expr::StringLiteral(s) => {
                let raw = s.value.to_str();
                if raw == ctx.expected_mod || raw.starts_with(ctx.mod_prefix) {
                    aliases.clear();
                }
            }
            Expr::Named(n) => {
                collect_target_bound_names(&n.target, &mut |name| {
                    aliases.remove(name);
                });
                prune_expr(&n.value, ctx, aliases);
            }
            Expr::Lambda(l) => {
                if let Some(ref params) = l.parameters {
                    prune_params(params, ctx, aliases);
                }
                prune_expr(&l.body, ctx, aliases);
            }
            Expr::ListComp(c) => {
                for g in &c.generators {
                    collect_target_bound_names(&g.target, &mut |name| {
                        aliases.remove(name);
                    });
                    prune_attr_mutation_roots(&g.target, ctx, aliases);
                    prune_expr(&g.iter, ctx, aliases);
                    for cond in &g.ifs {
                        prune_expr(cond, ctx, aliases);
                    }
                }
                prune_expr(&c.elt, ctx, aliases);
            }
            Expr::SetComp(c) => {
                for g in &c.generators {
                    collect_target_bound_names(&g.target, &mut |name| {
                        aliases.remove(name);
                    });
                    prune_attr_mutation_roots(&g.target, ctx, aliases);
                    prune_expr(&g.iter, ctx, aliases);
                    for cond in &g.ifs {
                        prune_expr(cond, ctx, aliases);
                    }
                }
                prune_expr(&c.elt, ctx, aliases);
            }
            Expr::Generator(c) => {
                for g in &c.generators {
                    collect_target_bound_names(&g.target, &mut |name| {
                        aliases.remove(name);
                    });
                    prune_attr_mutation_roots(&g.target, ctx, aliases);
                    prune_expr(&g.iter, ctx, aliases);
                    for cond in &g.ifs {
                        prune_expr(cond, ctx, aliases);
                    }
                }
                prune_expr(&c.elt, ctx, aliases);
            }
            Expr::DictComp(c) => {
                for g in &c.generators {
                    collect_target_bound_names(&g.target, &mut |name| {
                        aliases.remove(name);
                    });
                    prune_attr_mutation_roots(&g.target, ctx, aliases);
                    prune_expr(&g.iter, ctx, aliases);
                    for cond in &g.ifs {
                        prune_expr(cond, ctx, aliases);
                    }
                }
                if let Some(ref k) = c.key {
                    prune_expr(k, ctx, aliases);
                }
                prune_expr(&c.value, ctx, aliases);
            }
            Expr::Call(c) => {
                prune_expr(&c.func, ctx, aliases);
                for a in &c.arguments.args {
                    prune_expr(a, ctx, aliases);
                }
                for kw in &c.arguments.keywords {
                    prune_expr(&kw.value, ctx, aliases);
                }
            }
            Expr::BoolOp(b) => b.values.iter().for_each(|v| prune_expr(v, ctx, aliases)),
            Expr::BinOp(b) => {
                prune_expr(&b.left, ctx, aliases);
                prune_expr(&b.right, ctx, aliases);
            }
            Expr::UnaryOp(u) => prune_expr(&u.operand, ctx, aliases),
            Expr::If(i) => {
                prune_expr(&i.test, ctx, aliases);
                prune_expr(&i.body, ctx, aliases);
                prune_expr(&i.orelse, ctx, aliases);
            }
            Expr::Dict(d) => {
                for item in &d.items {
                    if let Some(ref k) = item.key {
                        prune_expr(k, ctx, aliases);
                    }
                    prune_expr(&item.value, ctx, aliases);
                }
            }
            Expr::Set(s) => s.elts.iter().for_each(|e| prune_expr(e, ctx, aliases)),
            Expr::List(l) => l.elts.iter().for_each(|e| prune_expr(e, ctx, aliases)),
            Expr::Tuple(t) => t.elts.iter().for_each(|e| prune_expr(e, ctx, aliases)),
            Expr::Await(a) => prune_expr(&a.value, ctx, aliases),
            Expr::Yield(y) => {
                if let Some(ref v) = y.value {
                    prune_expr(v, ctx, aliases);
                }
            }
            Expr::YieldFrom(y) => prune_expr(&y.value, ctx, aliases),
            Expr::Compare(c) => {
                c.operands.iter().for_each(|e| prune_expr(e, ctx, aliases));
            }
            Expr::Subscript(s) => {
                prune_expr(&s.value, ctx, aliases);
                prune_expr(&s.slice, ctx, aliases);
            }
            Expr::Attribute(a) => {
                if disqualifies_singleton_attr(a.attr.as_str()) {
                    aliases.clear();
                    return;
                }
                if matches!(a.ctx, ast::ExprContext::Load)
                    && !a.attr.as_str().starts_with("__")
                    && matches!(
                        a.value.as_ref(),
                        Expr::Name(n) if ctx.all_mod_aliases.contains(n.id.as_str())
                    )
                {
                    return;
                }
                prune_expr(&a.value, ctx, aliases);
            }
            Expr::Starred(s) => prune_expr(&s.value, ctx, aliases),
            Expr::Slice(s) => {
                if let Some(ref l) = s.lower {
                    prune_expr(l, ctx, aliases);
                }
                if let Some(ref u) = s.upper {
                    prune_expr(u, ctx, aliases);
                }
                if let Some(ref st) = s.step {
                    prune_expr(st, ctx, aliases);
                }
            }
            Expr::FString(fs) => {
                for part in &fs.value {
                    match part {
                        ast::FStringPartRef::Literal(lit) => {
                            if lit.value.contains(ctx.expected_mod) {
                                aliases.clear();
                                return;
                            }
                        }
                        ast::FStringPartRef::FString(fp) => {
                            prune_interpolated(&fp.elements, ctx, aliases);
                        }
                    }
                }
            }
            Expr::TString(ts) => {
                for tp in &ts.value {
                    prune_interpolated(&tp.elements, ctx, aliases);
                }
            }
            _ => {}
        }
    }

    fn prune_stmts(
        stmts: &[Stmt],
        in_nested: bool,
        ctx: &AliasPruneCtx<'_>,
        aliases: &mut BTreeSet<String>,
    ) {
        for stmt in stmts {
            if aliases.is_empty() {
                return;
            }
            if in_nested {
                for_each_stmt_bound_name_shallow(stmt, &mut |name| {
                    aliases.remove(name);
                });
            }
            match stmt {
                Stmt::Import(i) if in_nested => {
                    if i.names.iter().any(|a| a.name.as_str() == ctx.expected_mod) {
                        aliases.clear();
                        return;
                    }
                }
                Stmt::Delete(d) => {
                    for t in &d.targets {
                        collect_target_bound_names(t, &mut |name| {
                            aliases.remove(name);
                        });
                        prune_attr_mutation_roots(t, ctx, aliases);
                        prune_expr(t, ctx, aliases);
                    }
                }
                Stmt::ImportFrom(i)
                    if i.names.iter().any(|a| {
                        let name = a.name.as_str();
                        name == "*"
                            || name == ctx.expected_mod
                            || name == "__dict__"
                            || disqualifies_singleton_attr(name)
                            || disqualifies_singleton_name(name)
                    }) =>
                {
                    aliases.clear();
                    return;
                }
                Stmt::FunctionDef(f) => {
                    for d in &f.decorator_list {
                        prune_expr(&d.expression, ctx, aliases);
                    }
                    prune_type_params(f.type_params.as_deref(), ctx, aliases);
                    prune_params(&f.parameters, ctx, aliases);
                    if let Some(ref ret) = f.returns {
                        prune_expr(ret, ctx, aliases);
                    }
                    prune_stmts(&f.body, true, ctx, aliases);
                }
                Stmt::ClassDef(c) => {
                    for d in &c.decorator_list {
                        prune_expr(&d.expression, ctx, aliases);
                    }
                    prune_type_params(c.type_params.as_deref(), ctx, aliases);
                    if let Some(ref args) = c.arguments {
                        args.args.iter().for_each(|a| prune_expr(a, ctx, aliases));
                        args.keywords
                            .iter()
                            .for_each(|kw| prune_expr(&kw.value, ctx, aliases));
                    }
                    prune_stmts(&c.body, true, ctx, aliases);
                }
                Stmt::If(i) => {
                    prune_expr(&i.test, ctx, aliases);
                    prune_stmts(&i.body, true, ctx, aliases);
                    for cl in &i.elif_else_clauses {
                        if let Some(ref test) = cl.test {
                            prune_expr(test, ctx, aliases);
                        }
                        prune_stmts(&cl.body, true, ctx, aliases);
                    }
                }
                Stmt::Try(t) => {
                    prune_stmts(&t.body, true, ctx, aliases);
                    for h in &t.handlers {
                        let ExceptHandler::ExceptHandler(eh) = h;
                        if let Some(ref ty) = eh.type_ {
                            prune_expr(ty, ctx, aliases);
                        }
                        if let Some(ref name) = eh.name {
                            aliases.remove(name.as_str());
                        }
                        prune_stmts(&eh.body, true, ctx, aliases);
                    }
                    prune_stmts(&t.orelse, true, ctx, aliases);
                    prune_stmts(&t.finalbody, true, ctx, aliases);
                }
                Stmt::With(w) => {
                    for item in &w.items {
                        prune_expr(&item.context_expr, ctx, aliases);
                        if let Some(ref var) = item.optional_vars {
                            collect_target_bound_names(var, &mut |name| {
                                aliases.remove(name);
                            });
                            prune_attr_mutation_roots(var, ctx, aliases);
                        }
                    }
                    prune_stmts(&w.body, true, ctx, aliases);
                }
                Stmt::For(f) => {
                    collect_target_bound_names(&f.target, &mut |name| {
                        aliases.remove(name);
                    });
                    prune_attr_mutation_roots(&f.target, ctx, aliases);
                    prune_expr(&f.iter, ctx, aliases);
                    prune_stmts(&f.body, true, ctx, aliases);
                    prune_stmts(&f.orelse, true, ctx, aliases);
                }
                Stmt::While(w) => {
                    prune_expr(&w.test, ctx, aliases);
                    prune_stmts(&w.body, true, ctx, aliases);
                    prune_stmts(&w.orelse, true, ctx, aliases);
                }
                Stmt::Match(m) => {
                    prune_expr(&m.subject, ctx, aliases);
                    for case in &m.cases {
                        let mut pat_names: Vec<String> = Vec::new();
                        walk_pattern_parts(
                            &case.pattern,
                            &mut |e| prune_expr(e, ctx, aliases),
                            &mut |name| {
                                pat_names.push(name.to_owned());
                            },
                        );
                        for name in pat_names {
                            aliases.remove(name.as_str());
                        }
                        if let Some(ref g) = case.guard {
                            prune_expr(g, ctx, aliases);
                        }
                        prune_stmts(&case.body, true, ctx, aliases);
                    }
                }
                Stmt::Assign(a) => {
                    for t in &a.targets {
                        prune_attr_mutation_roots(t, ctx, aliases);
                        prune_expr(t, ctx, aliases);
                    }
                    prune_expr(&a.value, ctx, aliases);
                }
                Stmt::AnnAssign(a) => {
                    prune_attr_mutation_roots(&a.target, ctx, aliases);
                    prune_expr(&a.target, ctx, aliases);
                    prune_expr(&a.annotation, ctx, aliases);
                    if let Some(ref v) = a.value {
                        prune_expr(v, ctx, aliases);
                    }
                }
                Stmt::AugAssign(a) => {
                    prune_attr_mutation_roots(&a.target, ctx, aliases);
                    prune_expr(&a.target, ctx, aliases);
                    prune_expr(&a.value, ctx, aliases);
                }
                Stmt::Return(r) => {
                    if let Some(ref v) = r.value {
                        prune_expr(v, ctx, aliases);
                    }
                }
                Stmt::Raise(r) => {
                    if let Some(ref e) = r.exc {
                        prune_expr(e, ctx, aliases);
                    }
                    if let Some(ref c) = r.cause {
                        prune_expr(c, ctx, aliases);
                    }
                }
                Stmt::Assert(a) => {
                    prune_expr(&a.test, ctx, aliases);
                    if let Some(ref m) = a.msg {
                        prune_expr(m, ctx, aliases);
                    }
                }
                Stmt::Expr(e) => prune_expr(&e.value, ctx, aliases),
                Stmt::TypeAlias(ta) => {
                    prune_type_params(ta.type_params.as_deref(), ctx, aliases);
                    prune_expr(&ta.value, ctx, aliases);
                }
                _ => {}
            }
        }
    }

    let ctx = AliasPruneCtx {
        all_mod_aliases: &all_mod_aliases,
        expected_mod,
        mod_prefix: &mod_prefix,
    };
    prune_stmts(suite, false, &ctx, &mut aliases);
    aliases
}

fn is_reflective_dunder_attr(name: &str) -> bool {
    matches!(
        name,
        "__subclasses__"
            | "__code__"
            | "__closure__"
            | "__import__"
            | "__defaults__"
            | "__kwdefaults__"
    )
}

/// Static taint reason emitted for unshadowed 3-arg `getattr(self, "request", <lit>)` inside
/// a pure single-parameter `return {..., "request": getattr(self, "request", <lit>)}` class
/// method whose span is registered in `ParsedPyFile::symbol_getattr_ctx_lines`.
///
/// Stays fail-closed tainted statically and under legacy traces (including `+reflect_lines`),
/// and is cleared only when a verified `+getattr_ctx` trace proves the method was never entered
/// via PEP 669 local `PY_START` tracking (paired with PEP 578 DNS/socket/HTTP audit hooks).
pub(crate) const GETATTR_REQUEST_CTX_TAINT: &str = "network:getattr.request.ctx";

/// Cleared only by a trace that verifies the POSIX cwd normalization at runtime.
pub(crate) const CWD_ABSPATH_TAINT: &str = "call:cwd_abspath";

const PATH_INSTANCE_ALIAS: &str = "__pyrn_path__.instance";
const DYNAMIC_PATH_INSTANCE_ALIAS: &str = "__pyrn_path__.dynamic_instance";

fn is_benign_getattr_ctx_default(expr: &Expr, for_request: bool) -> bool {
    match expr {
        Expr::NoneLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::StringLiteral(_)
        | Expr::BytesLiteral(_) => true,
        Expr::NumberLiteral(n) => matches!(n.value, ast::Number::Int(_) | ast::Number::Float(_)),
        Expr::Tuple(t) => t.elts.is_empty(),
        Expr::List(l) => !for_request && l.elts.is_empty(),
        Expr::Dict(d) => !for_request && d.items.is_empty(),
        _ => false,
    }
}

fn is_safe_getattr_ctx_aux_attr(attr: &str) -> bool {
    !attr.is_empty()
        && !attr.starts_with("__")
        && attr.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !matches!(
            attr,
            "request"
                | "get"
                | "post"
                | "put"
                | "delete"
                | "patch"
                | "urlopen"
                | "create_connection"
                | "getaddrinfo"
                | "getnameinfo"
                | "gethostbyname"
                | "gethostbyname_ex"
                | "gethostbyaddr"
                | "getfqdn"
                | "getservbyname"
                | "getservbyport"
                | "getprotobyname"
                | "sethostname"
                | "create_server"
                | "system"
                | "popen"
                | "Popen"
                | "eval"
                | "exec"
                | "compile"
                | "getattr"
                | "setattr"
                | "delattr"
                | "modules"
                | "signature"
                | "from_callable"
                | "getfixturevalue"
                | "getfullargspec"
                | "getargspec"
                | "getcallargs"
        )
        && !is_unaudited_exec_attr(attr)
        && opaque_exec_taint_for_attr(attr).is_none()
        && !is_annotation_evaluator(attr)
        && !is_namespace_builtin(attr)
        && !is_namespace_inspector(attr)
        && !is_namespace_container(attr)
}

/// True for static reflective / metadata CAS taint tags that can be refined under a verified
/// PEP 669 `+symbols` (and optional `+reflect_lines`) execution trace.
#[must_use]
pub(crate) fn is_reflect_taint_reason(reason: &str) -> bool {
    reason.starts_with("call:reflect.") || reason.starts_with("network:reflect.")
}

/// An unobserved metadata probe can change without a Git edit or a Python open event.
/// A reflected callee may retain its module prefix, e.g. call:reflect.fs.os.stat.
pub(crate) fn is_fs_probe_taint(reason: &str) -> bool {
    let Some(callee) = reason.strip_prefix("call:reflect.fs.") else {
        return false;
    };
    let attr = callee.rsplit('.').next().unwrap_or(callee);
    attr == "getsize"
        || is_existence_or_kind_only_fs_attr(attr)
        || is_non_content_fs_metadata_attr(attr)
}

pub(crate) fn merge_line_spans(mut spans: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    spans.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(spans.len());
    for (s, e) in spans {
        let (s, e) = if s <= e { (s, e) } else { (e, s) };
        if let Some(last) = out.last_mut()
            && s <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(e);
        } else {
            out.push((s, e));
        }
    }
    out
}

fn is_reflection_builtin(name: &str) -> bool {
    is_namespace_builtin(name)
        || matches!(
            name,
            "getattr" | "setattr" | "delattr" | "dir" | "eval" | "exec"
        )
}

/// Syntactic constant lookup; the extraction visitor additionally verifies that the
/// builtin and named binding are known. Aliases and escaped mappings fail closed.
fn constant_namespace_lookup(expr: &Expr) -> Option<(&str, &str)> {
    let (namespace, key) = match expr {
        Expr::Subscript(sub) if matches!(sub.ctx, ast::ExprContext::Load) => {
            (sub.value.as_ref(), sub.slice.as_ref())
        }
        Expr::Call(call)
            if call.arguments.keywords.is_empty()
                && (1..=2).contains(&call.arguments.args.len()) =>
        {
            let Expr::Attribute(attr) = call.func.as_ref() else {
                return None;
            };
            if attr.attr.as_str() != "get" {
                return None;
            }
            (attr.value.as_ref(), &call.arguments.args[0])
        }
        _ => return None,
    };
    let Expr::Call(call) = namespace else {
        return None;
    };
    let Expr::Name(name) = call.func.as_ref() else {
        return None;
    };
    if !is_namespace_builtin(name.id.as_str())
        || !call.arguments.args.is_empty()
        || !call.arguments.keywords.is_empty()
    {
        return None;
    }
    let key = expr_as_str(key)?;
    Some((name.id.as_str(), key))
}

fn is_annotation_evaluator(name: &str) -> bool {
    name == "get_annotations" || is_unconditional_annotation_evaluator_attr(name)
}

fn is_unconditional_annotation_evaluator_attr(name: &str) -> bool {
    matches!(
        name,
        "get_type_hints"
            | "evaluate_forward_ref"
            | "call_evaluate_function"
            | "call_annotate_function"
            | "_eval_type"
            | "_evaluate"
    )
}

fn is_unconditional_annotation_evaluator_callee(cand: &str) -> bool {
    matches!(
        cand,
        "typing.get_type_hints"
            | "typing_extensions.get_type_hints"
            | "typing.evaluate_forward_ref"
            | "typing_extensions.evaluate_forward_ref"
            | "annotationlib.call_evaluate_function"
            | "annotationlib.call_annotate_function"
            | "typing._eval_type"
            | "typing_extensions._eval_type"
            | "typing.ForwardRef._evaluate"
            | "typing_extensions.ForwardRef._evaluate"
    )
}

fn is_conditional_annotation_evaluator_callee(cand: &str) -> bool {
    matches!(
        cand,
        "inspect.signature"
            | "inspect.Signature.from_callable"
            | "inspect.get_annotations"
            | "annotationlib.get_annotations"
    )
}

fn is_escapable_opaque_code_exec_module(mod_name: &str) -> bool {
    matches!(
        mod_name,
        "timeit"
            | "cProfile"
            | "profile"
            | "code"
            | "codeop"
            | "pdb"
            | "doctest"
            | "runpy"
            | "annotationlib"
    )
}

fn is_opaque_profile_or_pdb_ctor(cand: &str) -> bool {
    matches!(cand, "cProfile.Profile" | "profile.Profile" | "pdb.Pdb")
}

fn is_opaque_runner_method_attr(attr: &str) -> bool {
    matches!(
        attr,
        "runctx" | "runeval" | "runcall" | "runsource" | "runcode" | "run_docstring_examples"
    )
}

fn is_opaque_code_exec_callee(cand: &str) -> bool {
    matches!(
        cand,
        "builtins.compile"
            | "types.FunctionType"
            | "types.CodeType"
            | "runpy.run_module"
            | "runpy.run_path"
            | "timeit.timeit"
            | "timeit.repeat"
            | "timeit.Timer"
            | "cProfile.run"
            | "cProfile.runctx"
            | "cProfile.Profile.run"
            | "cProfile.Profile.runctx"
            | "profile.run"
            | "profile.runctx"
            | "profile.Profile.run"
            | "profile.Profile.runctx"
            | "code.compile_command"
            | "code.interact"
            | "code.InteractiveInterpreter"
            | "code.InteractiveInterpreter.runsource"
            | "code.InteractiveInterpreter.runcode"
            | "code.InteractiveConsole"
            | "code.InteractiveConsole.push"
            | "code.InteractiveConsole.runsource"
            | "code.InteractiveConsole.interact"
            | "codeop.compile_command"
            | "codeop.Compile"
            | "codeop.CommandCompiler"
            | "pdb.run"
            | "pdb.runeval"
            | "pdb.runcall"
            | "pdb.Pdb.run"
            | "pdb.Pdb.runeval"
            | "pdb.Pdb.runcall"
            | "doctest.run_docstring_examples"
            | "doctest.testmod"
            | "doctest.testfile"
            | "__pyrn_opaque_runner__.profile_or_pdb.run"
    )
}

fn opaque_exec_taint_for_attr(attr: &str) -> Option<&'static str> {
    match attr {
        "eval" => Some("call:reflect.eval"),
        "exec" => Some("call:reflect.exec"),
        "run_path"
        | "run_module"
        | "runctx"
        | "compile_command"
        | "CommandCompiler"
        | "runeval"
        | "runcall"
        | "run_docstring_examples"
        | "testmod"
        | "testfile"
        | "runsource"
        | "runcode" => Some("call:reflect.exec"),
        _ => None,
    }
}

fn sig_call_may_eval_annotations(keywords: &[ast::Keyword]) -> bool {
    keywords.iter().any(|kw| match kw.arg.as_deref() {
        None => true,
        Some("eval_str") => !matches!(
            kw.value,
            Expr::BooleanLiteral(ast::ExprBooleanLiteral { value: false, .. })
                | Expr::NoneLiteral(_)
        ),
        Some("annotation_format" | "format") => true,
        _ => false,
    })
}

fn is_namespace_inspector(name: &str) -> bool {
    is_annotation_evaluator(name)
        || matches!(
            name,
            "__getattribute__"
                | "__getattr__"
                | "attrgetter"
                | "methodcaller"
                | "getmembers"
                | "getmembers_static"
                | "getmodule"
                | "getattr_static"
                | "getclosurevars"
        )
}

fn is_namespace_container(name: &str) -> bool {
    matches!(
        name,
        "__dict__"
            | "__globals__"
            | "__builtins__"
            | "f_globals"
            | "f_locals"
            | "f_builtins"
            | "modules"
    )
}

fn module_registry_attr_base(expr: &Expr) -> Option<&Expr> {
    match expr {
        Expr::Attribute(a) if a.attr.as_str() == "modules" => Some(a.value.as_ref()),
        _ => None,
    }
}

fn is_valid_module_registry_key(key: &str) -> bool {
    !key.is_empty() && key.split('.').all(is_valid_py_ident)
}

fn is_exact_module_registry_value_key(key: &str) -> bool {
    is_valid_module_registry_key(key) && key != "sys" && !is_dynamic_import_loader_module(key)
}

fn extract_literal_module_registry_lookup(expr: &Expr) -> Option<(&Expr, &str)> {
    match expr {
        Expr::Subscript(sub) => {
            let base = module_registry_attr_base(&sub.value)?;
            let key = expr_as_str(&sub.slice)?;
            is_exact_module_registry_value_key(key).then_some((base, key))
        }
        Expr::Call(call) => {
            let Expr::Attribute(meth) = call.func.as_ref() else {
                return None;
            };
            if meth.attr.as_str() != "get" || !call.arguments.keywords.is_empty() {
                return None;
            }
            let args = &call.arguments.args;
            if !(1..=2).contains(&args.len())
                || args.iter().any(|a| matches!(a, Expr::Starred(_)))
                || args
                    .get(1)
                    .is_some_and(|d| !matches!(d, Expr::NoneLiteral(_)))
            {
                return None;
            }
            let base = module_registry_attr_base(&meth.value)?;
            let key = expr_as_str(&args[0])?;
            is_exact_module_registry_value_key(key).then_some((base, key))
        }
        _ => None,
    }
}

/// For a function body, identify local variables assigned once at top level of `body` via
/// `m = sys.modules["pkg.mod"]` or `m = sys.modules.get("pkg.mod"[, None])` whose every subsequent
/// reference in the function is either an identity check against `None` (`m is [not] None`) or a
/// direct non-dunder attribute load/store (`m.attr` / `m.attr = ...`), with no escapes, nested
/// captures, rebindings, or frame/locals inspection. Returns `var -> (mod_key, accessed_attrs)` so
/// callers can emit precise `pkg.mod:attr` explicit refs instead of widening to `SymbolFilter::All`.
fn collect_scoped_module_registry_attrs(
    params: &Parameters,
    body: &[Stmt],
    allow_unshadowed_getattr: bool,
    stack_may_be_inspect: bool,
) -> BTreeMap<String, (String, BTreeSet<String>, bool)> {
    struct Cand {
        bind_idx: usize,
        mod_key: String,
        attrs: BTreeSet<String>,
        used_getattr: bool,
        has_store: bool,
    }

    struct ScanState {
        cands: BTreeMap<String, Cand>,
        allow_getattr: bool,
        stack_may_be_inspect: bool,
    }

    impl ScanState {
        fn bind_name(&mut self, name: &str) {
            if name == "getattr" {
                self.allow_getattr = false;
            }
            self.cands.remove(name);
        }
    }

    let mut cands: BTreeMap<String, Cand> = BTreeMap::new();
    let mut dup_names: BTreeSet<String> = BTreeSet::new();
    for (idx, stmt) in body.iter().enumerate() {
        if let Stmt::Assign(a) = stmt
            && a.targets.len() == 1
            && let Expr::Name(n) = &a.targets[0]
            && let Some((_, mod_key)) = extract_literal_module_registry_lookup(&a.value)
        {
            let name = n.id.as_str();
            if is_checkout_location_name(name)
                || is_reflection_builtin(name)
                || is_namespace_inspector(name)
                || dup_names.contains(name)
            {
                continue;
            }
            if cands.contains_key(name) {
                cands.remove(name);
                dup_names.insert(name.to_owned());
            } else {
                cands.insert(
                    name.to_owned(),
                    Cand {
                        bind_idx: idx,
                        mod_key: mod_key.to_owned(),
                        attrs: BTreeSet::new(),
                        used_getattr: false,
                        has_store: false,
                    },
                );
            }
        }
    }
    if cands.is_empty() {
        return BTreeMap::new();
    }

    let mut state = ScanState {
        cands,
        allow_getattr: allow_unshadowed_getattr,
        stack_may_be_inspect,
    };

    for p in params
        .posonlyargs
        .iter()
        .chain(&params.args)
        .chain(&params.kwonlyargs)
    {
        if p.parameter.name.as_str() == "stack" {
            state.stack_may_be_inspect = true;
        }
        state.bind_name(p.parameter.name.as_str());
    }
    if let Some(ref va) = params.vararg {
        state.bind_name(va.name.as_str());
    }
    if let Some(ref kw) = params.kwarg {
        state.bind_name(kw.name.as_str());
    }
    if state.cands.is_empty() {
        return BTreeMap::new();
    }

    fn is_frame_or_locals_name(name: &str) -> bool {
        matches!(
            name,
            "locals" | "vars" | "eval" | "exec" | "_getframe" | "currentframe"
        )
    }

    fn is_frame_attr(attr: &str) -> bool {
        matches!(attr, "f_locals" | "_getframe" | "currentframe" | "stack")
    }

    fn scan_expr(expr: &Expr, cur_idx: usize, state: &mut ScanState) {
        if state.cands.is_empty() {
            return;
        }
        match expr {
            Expr::Name(n) => {
                let id = n.id.as_str();
                if matches!(
                    id,
                    "setattr" | "delattr" | "globals" | "builtins" | "__builtins__"
                ) {
                    state.allow_getattr = false;
                }
                if is_frame_or_locals_name(id) || (id == "stack" && state.stack_may_be_inspect) {
                    state.cands.clear();
                } else {
                    state.cands.remove(id);
                }
            }
            Expr::Attribute(a) => {
                if is_frame_attr(a.attr.as_str()) {
                    state.cands.clear();
                    return;
                }
                let mut segs: Vec<&str> = Vec::new();
                let mut has_dunder = false;
                let mut cur: &Expr = expr;
                while let Expr::Attribute(inner_a) = cur {
                    let seg = inner_a.attr.as_str();
                    if is_frame_attr(seg) {
                        state.cands.clear();
                        return;
                    }
                    if seg.starts_with("__") {
                        has_dunder = true;
                    }
                    segs.push(seg);
                    cur = inner_a.value.as_ref();
                }
                if let Expr::Name(n) = cur
                    && let Some(cand) = state.cands.get_mut(n.id.as_str())
                {
                    if cur_idx > cand.bind_idx
                        && matches!(a.ctx, ast::ExprContext::Load | ast::ExprContext::Store)
                        && !has_dunder
                    {
                        if matches!(a.ctx, ast::ExprContext::Store) {
                            cand.has_store = true;
                        }
                        segs.reverse();
                        cand.attrs.insert(segs.join("."));
                    } else {
                        state.cands.remove(n.id.as_str());
                    }
                    return;
                }
                scan_expr(&a.value, cur_idx, state);
            }
            Expr::Compare(c) => {
                if c.ops.len() == 1
                    && c.operands.len() == 2
                    && matches!(c.ops[0], ast::CmpOp::Is | ast::CmpOp::IsNot)
                {
                    let check_pair = |a: &Expr, b: &Expr, cands: &mut BTreeMap<String, Cand>| {
                        if matches!(b, Expr::NoneLiteral(_))
                            && let Expr::Name(n) = a
                            && let Some(cand) = cands.get(n.id.as_str())
                        {
                            if cur_idx <= cand.bind_idx {
                                cands.remove(n.id.as_str());
                            }
                            return true;
                        }
                        false
                    };
                    if check_pair(&c.operands[0], &c.operands[1], &mut state.cands)
                        || check_pair(&c.operands[1], &c.operands[0], &mut state.cands)
                    {
                        return;
                    }
                }
                for opnd in &c.operands {
                    scan_expr(opnd, cur_idx, state);
                }
            }
            Expr::Lambda(_)
            | Expr::ListComp(_)
            | Expr::SetComp(_)
            | Expr::DictComp(_)
            | Expr::Generator(_) => {
                state.cands.clear();
            }
            Expr::Call(c) => {
                if matches!(c.func.as_ref(), Expr::Name(f) if f.id.as_str() == "stack") {
                    state.cands.clear();
                    return;
                }
                if state.allow_getattr
                    && matches!(c.func.as_ref(), Expr::Name(f) if f.id.as_str() == "getattr")
                    && c.arguments.keywords.is_empty()
                    && (2..=3).contains(&c.arguments.args.len())
                    && !c
                        .arguments
                        .args
                        .iter()
                        .any(|a| matches!(a, Expr::Starred(_)))
                    && let Expr::Name(n) = &c.arguments.args[0]
                    && let Some(cand) = state.cands.get_mut(n.id.as_str())
                    && let Some(attr) = expr_as_str(&c.arguments.args[1])
                {
                    if cur_idx > cand.bind_idx && !attr.starts_with("__") && is_valid_py_ident(attr)
                    {
                        cand.used_getattr = true;
                        cand.attrs.insert(attr.to_owned());
                        if let Some(default_arg) = c.arguments.args.get(2) {
                            scan_expr(default_arg, cur_idx, state);
                        }
                    } else {
                        state.cands.remove(n.id.as_str());
                    }
                    return;
                }
                scan_expr(&c.func, cur_idx, state);
                for a in &c.arguments.args {
                    scan_expr(a, cur_idx, state);
                }
                for kw in &c.arguments.keywords {
                    scan_expr(&kw.value, cur_idx, state);
                }
            }
            Expr::BoolOp(b) => b.values.iter().for_each(|v| scan_expr(v, cur_idx, state)),
            Expr::BinOp(b) => {
                scan_expr(&b.left, cur_idx, state);
                scan_expr(&b.right, cur_idx, state);
            }
            Expr::UnaryOp(u) => scan_expr(&u.operand, cur_idx, state),
            Expr::Named(n) => {
                collect_target_bound_names(&n.target, &mut |name| {
                    state.bind_name(name);
                });
                scan_expr(&n.value, cur_idx, state);
            }
            Expr::If(i) => {
                scan_expr(&i.test, cur_idx, state);
                scan_expr(&i.body, cur_idx, state);
                scan_expr(&i.orelse, cur_idx, state);
            }
            Expr::Dict(d) => {
                for item in &d.items {
                    if let Some(ref k) = item.key {
                        scan_expr(k, cur_idx, state);
                    }
                    scan_expr(&item.value, cur_idx, state);
                }
            }
            Expr::Set(s) => s.elts.iter().for_each(|e| scan_expr(e, cur_idx, state)),
            Expr::List(l) => l.elts.iter().for_each(|e| scan_expr(e, cur_idx, state)),
            Expr::Tuple(t) => t.elts.iter().for_each(|e| scan_expr(e, cur_idx, state)),
            Expr::Await(a) => scan_expr(&a.value, cur_idx, state),
            Expr::Yield(y) => {
                if let Some(ref v) = y.value {
                    scan_expr(v, cur_idx, state);
                }
            }
            Expr::YieldFrom(y) => scan_expr(&y.value, cur_idx, state),
            Expr::Subscript(s) => {
                scan_expr(&s.value, cur_idx, state);
                scan_expr(&s.slice, cur_idx, state);
            }
            Expr::Starred(s) => scan_expr(&s.value, cur_idx, state),
            Expr::Slice(s) => {
                if let Some(ref l) = s.lower {
                    scan_expr(l, cur_idx, state);
                }
                if let Some(ref u) = s.upper {
                    scan_expr(u, cur_idx, state);
                }
                if let Some(ref st) = s.step {
                    scan_expr(st, cur_idx, state);
                }
            }
            Expr::FString(fs) => {
                for part in &fs.value {
                    if let ast::FStringPartRef::FString(fp) = part {
                        for el in &fp.elements {
                            if let ast::InterpolatedStringElement::Interpolation(interp) = el {
                                scan_expr(&interp.expression, cur_idx, state);
                                if interp.format_spec.is_some() {
                                    state.cands.clear();
                                    return;
                                }
                            }
                        }
                    }
                }
            }
            Expr::TString(ts) => {
                for tp in &ts.value {
                    for el in &tp.elements {
                        if let ast::InterpolatedStringElement::Interpolation(interp) = el {
                            scan_expr(&interp.expression, cur_idx, state);
                            if interp.format_spec.is_some() {
                                state.cands.clear();
                                return;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn scan_stmt(stmt: &Stmt, cur_idx: usize, is_direct_binding: bool, state: &mut ScanState) {
        if state.cands.is_empty() {
            return;
        }
        match stmt {
            Stmt::Global(g) => {
                for n in &g.names {
                    state.bind_name(n.as_str());
                }
            }
            Stmt::Nonlocal(nl) => {
                for n in &nl.names {
                    state.bind_name(n.as_str());
                }
            }
            Stmt::Import(i) => {
                for a in &i.names {
                    let bound = a
                        .asname
                        .as_ref()
                        .map(|id| id.as_str())
                        .unwrap_or_else(|| a.name.split('.').next().unwrap_or(a.name.as_str()));
                    state.bind_name(bound);
                }
            }
            Stmt::ImportFrom(i) => {
                if i.module.as_deref() == Some("inspect") {
                    state.cands.clear();
                    return;
                }
                for a in &i.names {
                    if a.name.as_str() == "*" {
                        state.cands.clear();
                        return;
                    }
                    let bound = a.asname.as_deref().unwrap_or(a.name.as_str());
                    state.bind_name(bound);
                }
            }
            Stmt::FunctionDef(_) | Stmt::ClassDef(_) | Stmt::TypeAlias(_) => {
                state.cands.clear();
            }
            Stmt::Assign(a) => {
                if is_direct_binding
                    && let Some((reg_base, _)) = extract_literal_module_registry_lookup(&a.value)
                {
                    scan_expr(reg_base, cur_idx, state);
                    return;
                }
                for t in &a.targets {
                    collect_target_bound_names(t, &mut |name| {
                        state.bind_name(name);
                    });
                    scan_expr(t, cur_idx, state);
                }
                scan_expr(&a.value, cur_idx, state);
            }
            Stmt::AnnAssign(a) => {
                collect_target_bound_names(&a.target, &mut |name| {
                    state.bind_name(name);
                });
                scan_expr(&a.target, cur_idx, state);
                scan_expr(&a.annotation, cur_idx, state);
                if let Some(ref v) = a.value {
                    scan_expr(v, cur_idx, state);
                }
            }
            Stmt::AugAssign(a) => {
                collect_target_bound_names(&a.target, &mut |name| {
                    state.bind_name(name);
                });
                scan_expr(&a.target, cur_idx, state);
                scan_expr(&a.value, cur_idx, state);
            }
            Stmt::Delete(d) => {
                for t in &d.targets {
                    collect_target_bound_names(t, &mut |name| {
                        state.bind_name(name);
                    });
                    scan_expr(t, cur_idx, state);
                }
            }
            Stmt::If(i) => {
                scan_expr(&i.test, cur_idx, state);
                for s in &i.body {
                    scan_stmt(s, cur_idx, false, state);
                }
                for cl in &i.elif_else_clauses {
                    if let Some(ref t) = cl.test {
                        scan_expr(t, cur_idx, state);
                    }
                    for s in &cl.body {
                        scan_stmt(s, cur_idx, false, state);
                    }
                }
            }
            Stmt::For(f) => {
                collect_target_bound_names(&f.target, &mut |name| {
                    state.bind_name(name);
                });
                scan_expr(&f.target, cur_idx, state);
                scan_expr(&f.iter, cur_idx, state);
                for s in &f.body {
                    scan_stmt(s, cur_idx, false, state);
                }
                for s in &f.orelse {
                    scan_stmt(s, cur_idx, false, state);
                }
            }
            Stmt::While(w) => {
                scan_expr(&w.test, cur_idx, state);
                for s in &w.body {
                    scan_stmt(s, cur_idx, false, state);
                }
                for s in &w.orelse {
                    scan_stmt(s, cur_idx, false, state);
                }
            }
            Stmt::With(w) => {
                for item in &w.items {
                    scan_expr(&item.context_expr, cur_idx, state);
                    if let Some(ref var) = item.optional_vars {
                        collect_target_bound_names(var, &mut |name| {
                            state.bind_name(name);
                        });
                        scan_expr(var, cur_idx, state);
                    }
                }
                for s in &w.body {
                    scan_stmt(s, cur_idx, false, state);
                }
            }
            Stmt::Try(t) => {
                for s in &t.body {
                    scan_stmt(s, cur_idx, false, state);
                }
                for h in &t.handlers {
                    let ExceptHandler::ExceptHandler(eh) = h;
                    if let Some(ref ty) = eh.type_ {
                        scan_expr(ty, cur_idx, state);
                    }
                    if let Some(ref name) = eh.name {
                        state.bind_name(name.as_str());
                    }
                    for s in &eh.body {
                        scan_stmt(s, cur_idx, false, state);
                    }
                }
                for s in &t.orelse {
                    scan_stmt(s, cur_idx, false, state);
                }
                for s in &t.finalbody {
                    scan_stmt(s, cur_idx, false, state);
                }
            }
            Stmt::Match(m) => {
                scan_expr(&m.subject, cur_idx, state);
                for case in &m.cases {
                    let mut pat_names = Vec::new();
                    walk_pattern_parts(
                        &case.pattern,
                        &mut |e| scan_expr(e, cur_idx, state),
                        &mut |name| pat_names.push(name.to_owned()),
                    );
                    for name in pat_names {
                        state.bind_name(name.as_str());
                    }
                    if let Some(ref g) = case.guard {
                        scan_expr(g, cur_idx, state);
                    }
                    for s in &case.body {
                        scan_stmt(s, cur_idx, false, state);
                    }
                }
            }
            Stmt::Return(r) => {
                if let Some(ref v) = r.value {
                    scan_expr(v, cur_idx, state);
                }
            }
            Stmt::Raise(r) => {
                if let Some(ref e) = r.exc {
                    scan_expr(e, cur_idx, state);
                }
                if let Some(ref c) = r.cause {
                    scan_expr(c, cur_idx, state);
                }
            }
            Stmt::Assert(a) => {
                scan_expr(&a.test, cur_idx, state);
                if let Some(ref m) = a.msg {
                    scan_expr(m, cur_idx, state);
                }
            }
            Stmt::Expr(e) => scan_expr(&e.value, cur_idx, state),
            _ => {}
        }
    }

    for (idx, stmt) in body.iter().enumerate() {
        let is_direct = matches!(
            stmt,
            Stmt::Assign(a)
                if a.targets.len() == 1
                    && matches!(&a.targets[0], Expr::Name(n) if state.cands.get(n.id.as_str()).is_some_and(|c| c.bind_idx == idx))
        );
        scan_stmt(stmt, idx, is_direct, &mut state);
        if state.cands.is_empty() {
            return BTreeMap::new();
        }
    }

    let allow_getattr_final = state.allow_getattr;
    state
        .cands
        .into_iter()
        .filter(|(_, c)| !c.attrs.is_empty() && (!c.used_getattr || allow_getattr_final))
        .map(|(k, c)| (k, (c.mod_key, c.attrs, !c.has_store)))
        .collect()
}

fn collect_expr_name_refs(expr: &Expr, out: &mut BTreeSet<String>) {
    if let Some((_, key)) = constant_namespace_lookup(expr) {
        out.insert(key.to_owned());
    }
    match expr {
        Expr::Name(n) => {
            out.insert(n.id.to_string());
        }
        Expr::BoolOp(b) => {
            for v in &b.values {
                collect_expr_name_refs(v, out);
            }
        }
        Expr::Named(n) => {
            collect_expr_name_refs(&n.target, out);
            collect_expr_name_refs(&n.value, out);
        }
        Expr::BinOp(b) => {
            collect_expr_name_refs(&b.left, out);
            collect_expr_name_refs(&b.right, out);
        }
        Expr::UnaryOp(u) => collect_expr_name_refs(&u.operand, out),
        Expr::Lambda(l) => {
            if let Some(ref params) = l.parameters {
                collect_args_name_refs(params, out);
            }
            collect_expr_name_refs(&l.body, out);
        }
        Expr::If(i) => {
            collect_expr_name_refs(&i.test, out);
            collect_expr_name_refs(&i.body, out);
            collect_expr_name_refs(&i.orelse, out);
        }
        Expr::Dict(d) => {
            for item in &d.items {
                if let Some(ref k) = item.key {
                    collect_expr_name_refs(k, out);
                }
                collect_expr_name_refs(&item.value, out);
            }
        }
        Expr::Set(s) => {
            for e in &s.elts {
                collect_expr_name_refs(e, out);
            }
        }
        Expr::List(l) => {
            for e in &l.elts {
                collect_expr_name_refs(e, out);
            }
        }
        Expr::Tuple(t) => {
            for e in &t.elts {
                collect_expr_name_refs(e, out);
            }
        }
        Expr::ListComp(c) => {
            collect_expr_name_refs(&c.elt, out);
            for g in &c.generators {
                collect_comp_name_refs(g, out);
            }
        }
        Expr::SetComp(c) => {
            collect_expr_name_refs(&c.elt, out);
            for g in &c.generators {
                collect_comp_name_refs(g, out);
            }
        }
        Expr::DictComp(c) => {
            if let Some(ref k) = c.key {
                collect_expr_name_refs(k, out);
            }
            collect_expr_name_refs(&c.value, out);
            for g in &c.generators {
                collect_comp_name_refs(g, out);
            }
        }
        Expr::Generator(c) => {
            collect_expr_name_refs(&c.elt, out);
            for g in &c.generators {
                collect_comp_name_refs(g, out);
            }
        }
        Expr::Await(a) => collect_expr_name_refs(&a.value, out),
        Expr::Yield(y) => {
            if let Some(v) = &y.value {
                collect_expr_name_refs(v, out);
            }
        }
        Expr::YieldFrom(y) => collect_expr_name_refs(&y.value, out),
        Expr::Compare(c) => {
            for opnd in &c.operands {
                collect_expr_name_refs(opnd, out);
            }
        }
        Expr::Call(c) => {
            collect_expr_name_refs(&c.func, out);
            for a in &c.arguments.args {
                collect_expr_name_refs(a, out);
            }
            for kw in &c.arguments.keywords {
                collect_expr_name_refs(&kw.value, out);
            }
        }
        Expr::FString(fs) => {
            for fpart in fs.value.f_strings() {
                for_each_interpolated_element_expr(&fpart.elements, &mut |e| {
                    collect_expr_name_refs(e, out);
                });
            }
        }
        Expr::TString(ts) => {
            for tpart in &ts.value {
                for_each_interpolated_element_expr(&tpart.elements, &mut |e| {
                    collect_expr_name_refs(e, out);
                });
            }
        }
        Expr::Attribute(a) => collect_expr_name_refs(&a.value, out),
        Expr::Subscript(s) => {
            collect_expr_name_refs(&s.value, out);
            collect_expr_name_refs(&s.slice, out);
        }
        Expr::Starred(s) => collect_expr_name_refs(&s.value, out),
        Expr::Slice(s) => {
            if let Some(l) = &s.lower {
                collect_expr_name_refs(l, out);
            }
            if let Some(u) = &s.upper {
                collect_expr_name_refs(u, out);
            }
            if let Some(st) = &s.step {
                collect_expr_name_refs(st, out);
            }
        }
        Expr::StringLiteral(_)
        | Expr::BytesLiteral(_)
        | Expr::NumberLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::NoneLiteral(_)
        | Expr::EllipsisLiteral(_)
        | Expr::IpyEscapeCommand(_) => {}
    }
}

fn collect_comp_name_refs(g: &Comprehension, out: &mut BTreeSet<String>) {
    collect_expr_name_refs(&g.target, out);
    collect_expr_name_refs(&g.iter, out);
    for cond in &g.ifs {
        collect_expr_name_refs(cond, out);
    }
}

/// Traverse every expression and binding inside a pattern. Matching classes and mapping
/// keys can resolve module attributes even though the case body never mentions them.
fn walk_pattern_parts(
    pattern: &ast::Pattern,
    expr: &mut dyn FnMut(&Expr),
    bound: &mut dyn FnMut(&str),
) {
    match pattern {
        ast::Pattern::MatchValue(p) => expr(&p.value),
        ast::Pattern::MatchSingleton(_) => {}
        ast::Pattern::MatchSequence(p) => {
            for child in &p.patterns {
                walk_pattern_parts(child, expr, bound);
            }
        }
        ast::Pattern::MatchMapping(p) => {
            for key in &p.keys {
                expr(key);
            }
            for child in &p.patterns {
                walk_pattern_parts(child, expr, bound);
            }
            if let Some(name) = &p.rest {
                bound(name.as_str());
            }
        }
        ast::Pattern::MatchClass(p) => {
            expr(&p.cls);
            for child in &p.arguments.patterns {
                walk_pattern_parts(child, expr, bound);
            }
            for kw in &p.arguments.keywords {
                walk_pattern_parts(&kw.pattern, expr, bound);
            }
        }
        ast::Pattern::MatchStar(p) => {
            if let Some(name) = &p.name {
                bound(name.as_str());
            }
        }
        ast::Pattern::MatchAs(p) => {
            if let Some(child) = &p.pattern {
                walk_pattern_parts(child, expr, bound);
            }
            if let Some(name) = &p.name {
                bound(name.as_str());
            }
        }
        ast::Pattern::MatchOr(p) => {
            for child in &p.patterns {
                walk_pattern_parts(child, expr, bound);
            }
        }
    }
}

fn fallback_starts_statement_keyword(trimmed: &str) -> bool {
    trimmed.starts_with("import ")
        || trimmed.starts_with("from ")
        || trimmed.starts_with("def ")
        || trimmed.starts_with("async def ")
        || trimmed.starts_with("class ")
}

fn fallback_split_from_import(rest: &str) -> Option<(&str, &str)> {
    if let Some((mod_part, imp_part)) = rest.split_once(" import ") {
        return Some((mod_part, imp_part));
    }
    if let Some(idx) = rest.find(" import(") {
        return Some((&rest[..idx], &rest[idx + " import".len()..]));
    }
    None
}

fn fallback_split_top_level_semicolons(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quote: Option<char> = None;
    let mut paren_depth: usize = 0;
    let mut chars = s.char_indices();

    while let Some((idx, ch)) = chars.next() {
        if let Some(q) = in_quote {
            if ch == '\\' {
                let _ = chars.next();
                continue;
            }
            if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            '(' | '[' | '{' => paren_depth += 1,
            ')' | ']' | '}' => paren_depth = paren_depth.saturating_sub(1),
            ';' if paren_depth == 0 => {
                parts.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FallbackLexFrame {
    PlainString {
        delim: &'static str,
    },
    TemplateString {
        delim: &'static str,
        raw: bool,
    },
    ReplacementExpr {
        brace_depth: usize,
        paren_depth: usize,
    },
    FormatSpec {
        raw: bool,
    },
}

fn fallback_try_string_open(
    rest: &str,
    prev_ident: bool,
) -> Option<(usize, &'static str, bool, bool)> {
    let bytes = rest.as_bytes();
    let mut p_len = 0usize;
    if !prev_ident {
        let is_p1 = |b: u8| matches!(b.to_ascii_lowercase(), b'r' | b'u' | b'b' | b'f' | b't');
        let is_p2 = |a: u8, b: u8| {
            matches!(
                (a.to_ascii_lowercase(), b.to_ascii_lowercase()),
                (b'r', b'b' | b'f' | b't') | (b'b' | b'f' | b't', b'r')
            )
        };
        if bytes.len() >= 3 && is_p2(bytes[0], bytes[1]) && matches!(bytes[2], b'"' | b'\'') {
            p_len = 2;
        } else if bytes.len() >= 2 && is_p1(bytes[0]) && matches!(bytes[1], b'"' | b'\'') {
            p_len = 1;
        }
    }
    let after_prefix = &rest[p_len..];
    let delim = if after_prefix.starts_with("\"\"\"") {
        "\"\"\""
    } else if after_prefix.starts_with("'''") {
        "'''"
    } else if after_prefix.starts_with('"') {
        "\""
    } else if after_prefix.starts_with('\'') {
        "'"
    } else {
        return None;
    };
    let prefix = &rest[..p_len];
    let is_template = prefix
        .bytes()
        .any(|b| matches!(b.to_ascii_lowercase(), b'f' | b't'));
    let is_raw = prefix.bytes().any(|b| b.eq_ignore_ascii_case(&b'r'));
    Some((p_len + delim.len(), delim, is_template, is_raw))
}

fn fallback_enclosing_template_raw(stack: &[FallbackLexFrame]) -> bool {
    stack
        .iter()
        .rev()
        .find_map(|frame| match *frame {
            FallbackLexFrame::TemplateString { raw, .. } => Some(raw),
            _ => None,
        })
        .unwrap_or(false)
}

/// Group physical lines into `(indent_cols, logical_statement)` pairs for `fallback_parsed`,
/// stripping `#` comments, skipping plain and PEP 701/750 nested-quote f-strings/t-strings,
/// joining multi-line parenthesized or backslash-continued statements, and recovering cleanly if
/// an earlier syntax error left an unclosed delimiter before a subsequent statement keyword.
fn fallback_logical_statements(source: &str) -> Vec<(usize, String)> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut cur = String::new();
    let mut cur_indent: Option<usize> = None;
    let mut paren_depth: usize = 0;
    let mut stack: Vec<FallbackLexFrame> = Vec::new();

    let flush =
        |out: &mut Vec<(usize, String)>, cur: &mut String, cur_indent: &mut Option<usize>| {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                let indent = cur_indent.unwrap_or(0);
                for part in fallback_split_top_level_semicolons(trimmed) {
                    let p = part.trim();
                    if !p.is_empty() {
                        out.push((indent, p.to_owned()));
                    }
                }
            }
            cur.clear();
            *cur_indent = None;
        };

    for raw_line in source.lines() {
        let trimmed_start = raw_line.trim_start_matches([' ', '\t']);
        let line_indent: usize = raw_line[..raw_line.len() - trimmed_start.len()]
            .chars()
            .map(|c| if c == '\t' { 4 } else { 1 })
            .sum();

        let in_multiline_string = matches!(
            stack.last(),
            Some(
                FallbackLexFrame::PlainString { .. }
                    | FallbackLexFrame::TemplateString { .. }
                    | FallbackLexFrame::FormatSpec { .. }
            )
        );
        let is_from_continuation = trimmed_start.starts_with("from ")
            && (cur.trim_end().ends_with("yield") || cur.trim_end().ends_with("raise"));
        if !in_multiline_string
            && (!stack.is_empty() || paren_depth > 0)
            && !cur.trim().is_empty()
            && fallback_starts_statement_keyword(trimmed_start)
            && !is_from_continuation
        {
            stack.clear();
            paren_depth = 0;
            flush(&mut out, &mut cur, &mut cur_indent);
        }

        let mut string_backslash_continued = false;
        let mut prev_ident = false;
        let mut line_buf = String::new();
        let mut i = 0usize;

        while i < raw_line.len() {
            let Some(ch) = raw_line[i..].chars().next() else {
                break;
            };
            let ch_len = ch.len_utf8();

            match stack.last_mut() {
                None => {
                    if let Some((adv, delim, is_template, raw)) =
                        fallback_try_string_open(&raw_line[i..], prev_ident)
                    {
                        line_buf.push_str("\"\"");
                        stack.push(if is_template {
                            FallbackLexFrame::TemplateString { delim, raw }
                        } else {
                            FallbackLexFrame::PlainString { delim }
                        });
                        prev_ident = false;
                        i += adv;
                        continue;
                    }
                    if ch == '#' {
                        break;
                    }
                    match ch {
                        '(' | '[' | '{' => paren_depth += 1,
                        ')' | ']' | '}' => paren_depth = paren_depth.saturating_sub(1),
                        _ => {}
                    }
                    prev_ident = ch.is_alphanumeric() || ch == '_' || ch == '.';
                    line_buf.push(ch);
                    i += ch_len;
                }
                Some(&mut FallbackLexFrame::PlainString { delim }) => {
                    if ch == '\\' {
                        i += 1;
                        if let Some(escaped) = raw_line[i..].chars().next() {
                            i += escaped.len_utf8();
                        } else if delim.len() == 1 {
                            string_backslash_continued = true;
                        }
                        continue;
                    }
                    if raw_line[i..].starts_with(delim) {
                        i += delim.len();
                        stack.pop();
                        prev_ident = false;
                        continue;
                    }
                    i += ch_len;
                }
                Some(&mut FallbackLexFrame::TemplateString { delim, raw }) => {
                    if ch == '\\' {
                        if !raw && raw_line[i..].starts_with("\\N{") {
                            i += "\\N{".len();
                            while let Some(nc) = raw_line[i..].chars().next() {
                                i += nc.len_utf8();
                                if nc == '}' {
                                    break;
                                }
                            }
                            continue;
                        }
                        i += 1;
                        match raw_line[i..].chars().next() {
                            None => {
                                if delim.len() == 1 {
                                    string_backslash_continued = true;
                                }
                            }
                            Some(escaped) if matches!(escaped, '\\' | '"' | '\'') => {
                                i += escaped.len_utf8();
                            }
                            Some(_) => {}
                        }
                        continue;
                    }
                    if raw_line[i..].starts_with(delim) {
                        i += delim.len();
                        stack.pop();
                        prev_ident = false;
                        continue;
                    }
                    if raw_line[i..].starts_with("{{") || raw_line[i..].starts_with("}}") {
                        i += 2;
                        continue;
                    }
                    if ch == '{' {
                        stack.push(FallbackLexFrame::ReplacementExpr {
                            brace_depth: 1,
                            paren_depth: 0,
                        });
                        prev_ident = false;
                        i += 1;
                        continue;
                    }
                    i += ch_len;
                }
                Some(FallbackLexFrame::ReplacementExpr {
                    brace_depth,
                    paren_depth: expr_parens,
                }) => {
                    if let Some((adv, delim, is_template, raw)) =
                        fallback_try_string_open(&raw_line[i..], prev_ident)
                    {
                        stack.push(if is_template {
                            FallbackLexFrame::TemplateString { delim, raw }
                        } else {
                            FallbackLexFrame::PlainString { delim }
                        });
                        prev_ident = false;
                        i += adv;
                        continue;
                    }
                    if ch == '#' {
                        break;
                    }
                    match ch {
                        '(' | '[' => {
                            *expr_parens += 1;
                            prev_ident = false;
                            i += 1;
                        }
                        ')' | ']' => {
                            *expr_parens = expr_parens.saturating_sub(1);
                            prev_ident = false;
                            i += 1;
                        }
                        '{' => {
                            *brace_depth += 1;
                            prev_ident = false;
                            i += 1;
                        }
                        '}' => {
                            if *brace_depth <= 1 {
                                stack.pop();
                            } else {
                                *brace_depth -= 1;
                            }
                            prev_ident = false;
                            i += 1;
                        }
                        ':' if *brace_depth == 1
                            && *expr_parens == 0
                            && !raw_line[i..].starts_with(":=") =>
                        {
                            let raw = fallback_enclosing_template_raw(&stack);
                            if let Some(top) = stack.last_mut() {
                                *top = FallbackLexFrame::FormatSpec { raw };
                            }
                            prev_ident = false;
                            i += 1;
                        }
                        _ => {
                            prev_ident = ch.is_alphanumeric() || ch == '_' || ch == '.';
                            i += ch_len;
                        }
                    }
                }
                Some(&mut FallbackLexFrame::FormatSpec { raw }) => {
                    if ch == '\\' {
                        if !raw && raw_line[i..].starts_with("\\N{") {
                            i += "\\N{".len();
                            while let Some(nc) = raw_line[i..].chars().next() {
                                i += nc.len_utf8();
                                if nc == '}' {
                                    break;
                                }
                            }
                            continue;
                        }
                        i += 1;
                        if let Some(escaped) = raw_line[i..].chars().next()
                            && matches!(escaped, '\\' | '"' | '\'')
                        {
                            i += escaped.len_utf8();
                        }
                        continue;
                    }
                    if ch == '{' {
                        stack.push(FallbackLexFrame::ReplacementExpr {
                            brace_depth: 1,
                            paren_depth: 0,
                        });
                        prev_ident = false;
                        i += 1;
                        continue;
                    }
                    if ch == '}' {
                        stack.pop();
                        prev_ident = false;
                        i += 1;
                        continue;
                    }
                    i += ch_len;
                }
            }
        }

        // Unescaped newline ends an unclosed single-line string literal (syntax error recovery),
        // while keeping multi-line `"""`/`'''` strings and PEP 701 `{ ... }` replacement fields open.
        if !string_backslash_continued
            && matches!(
                stack.last(),
                Some(
                    FallbackLexFrame::PlainString { delim }
                        | FallbackLexFrame::TemplateString { delim, .. }
                ) if delim.len() == 1
            )
        {
            stack.pop();
        }

        let code_trimmed_end = line_buf.trim_end();
        if code_trimmed_end.trim().is_empty() {
            if stack.is_empty() && paren_depth == 0 && !cur.trim().is_empty() {
                flush(&mut out, &mut cur, &mut cur_indent);
            }
            continue;
        }

        if cur_indent.is_none() {
            cur_indent = Some(line_indent);
        }

        let backslash_cont = stack.is_empty() && code_trimmed_end.ends_with('\\');
        let continued = !stack.is_empty() || backslash_cont;
        let piece = if backslash_cont {
            code_trimmed_end[..code_trimmed_end.len() - 1].trim()
        } else {
            code_trimmed_end.trim()
        };
        if !piece.is_empty() {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(piece);
        }

        if !continued && paren_depth == 0 {
            flush(&mut out, &mut cur, &mut cur_indent);
        }
    }

    flush(&mut out, &mut cur, &mut cur_indent);
    out
}

/// Fallback extractor when a file fails to parse: fail-closed with raw hash and logical-line scraping.
fn fallback_parsed(
    rel_path: &str,
    raw_hash: &str,
    source: &str,
    config: &PyrnConfig,
) -> ParsedPyFile {
    let mut imports = Vec::new();
    let mut tests = Vec::new();
    let mut class_stack: Vec<(usize, String, bool)> = Vec::new();
    let mut func_stack: Vec<usize> = Vec::new();

    for (indent, trimmed) in fallback_logical_statements(source) {
        while func_stack.last().is_some_and(|&d| d >= indent) {
            func_stack.pop();
        }
        while class_stack.last().is_some_and(|(d, _, _)| *d >= indent) {
            class_stack.pop();
        }

        if let Some(rest) = trimmed.strip_prefix("import ") {
            let mut names = Vec::new();
            let mut aliases: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for part in rest.trim().trim_matches(['(', ')']).split(',') {
                let mut toks = part.trim().trim_matches(['(', ')']).split_whitespace();
                let Some(mod_path) = toks.next() else {
                    continue;
                };
                if !mod_path
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
                {
                    continue;
                }
                if toks.next() == Some("as")
                    && let Some(alias) = toks.next()
                    && alias.chars().all(|c| c.is_alphanumeric() || c == '_')
                {
                    aliases
                        .entry(mod_path.to_string())
                        .or_default()
                        .push(alias.to_string());
                }
                names.push(mod_path.to_string());
            }
            if !names.is_empty() {
                imports.push(ImportRef {
                    module: None,
                    names,
                    level: 0,
                    is_local: indent > 0,
                    is_whole_module: true,
                    is_wildcard: false,
                    is_cache_reset_only: false,
                    in_fixture_scope_filtered: false,
                    enclosing_symbol: None,
                    aliases,
                });
            }
        } else if let Some(rest) = trimmed.strip_prefix("from ") {
            if let Some((mod_part, imp_part)) = fallback_split_from_import(rest) {
                let m = mod_part.trim();
                let level = m.chars().take_while(|&c| c == '.').count();
                let mod_name = m[level..].trim();
                if (level > 0 || !mod_name.is_empty())
                    && mod_name
                        .chars()
                        .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
                {
                    let mut names = Vec::new();
                    let mut aliases: BTreeMap<String, Vec<String>> = BTreeMap::new();
                    for part in imp_part.trim().trim_matches(['(', ')']).split(',') {
                        let mut toks = part.trim().trim_matches(['(', ')']).split_whitespace();
                        let Some(orig) = toks.next() else {
                            continue;
                        };
                        if orig != "*" && !orig.chars().all(|c| c.is_alphanumeric() || c == '_') {
                            continue;
                        }
                        if toks.next() == Some("as")
                            && let Some(alias) = toks.next()
                            && alias.chars().all(|c| c.is_alphanumeric() || c == '_')
                        {
                            aliases
                                .entry(orig.to_string())
                                .or_default()
                                .push(alias.to_string());
                        }
                        names.push(orig.to_string());
                    }
                    if !names.is_empty() {
                        let is_wildcard = names.iter().any(|n| n == "*");
                        imports.push(ImportRef {
                            module: if mod_name.is_empty() {
                                None
                            } else {
                                Some(mod_name.to_string())
                            },
                            names,
                            level,
                            is_local: indent > 0,
                            is_whole_module: false,
                            is_wildcard,
                            is_cache_reset_only: false,
                            in_fixture_scope_filtered: false,
                            enclosing_symbol: None,
                            aliases,
                        });
                    }
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("class ") {
            let cls_name = rest
                .split(['(', '[', ':', ' ', '\t'])
                .next()
                .map(str::trim)
                .unwrap_or("");
            let header = rest.split(':').next().unwrap_or(rest);
            let is_unittest_cls = header.contains("TestCase")
                || header.contains("SimpleTestCase")
                || header.contains("TransactionTestCase")
                || header.contains("LiveServerTestCase");
            if !cls_name.is_empty()
                && cls_name.chars().all(|c| c.is_alphanumeric() || c == '_')
                && func_stack.is_empty()
            {
                class_stack.push((indent, cls_name.to_string(), is_unittest_cls));
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("async def ")
            .or_else(|| trimmed.strip_prefix("def "))
        {
            let fn_name = rest
                .split('(')
                .next()
                .and_then(|head| head.split('[').next())
                .map(str::trim)
                .unwrap_or("");
            if !fn_name.is_empty()
                && fn_name.chars().all(|c| c.is_alphanumeric() || c == '_')
                && func_stack.is_empty()
            {
                if class_stack.is_empty() {
                    if config.matches_test_function(fn_name) {
                        tests.push(TestNode {
                            nodeid: format!("{rel_path}::{fn_name}"),
                            file_path: rel_path.to_string(),
                            symbol_name: fn_name.to_string(),
                            class_name: None,
                            markers: Vec::new(),
                            fixture_params: Vec::new(),
                            is_unittest_subclass: false,
                            uses_django_db: false,
                            uses_django_client_or_url: false,
                            uses_django_admin: false,
                            ast_hash: raw_hash.to_string(),
                            taint_reasons: vec!["parse_fallback".to_string()],
                            uses_checkout_location: true,
                        });
                    }
                } else if class_stack.len() == 1 {
                    let (_, ref cls_name, is_unittest_cls) = class_stack[0];
                    let cls_ok = config.matches_test_class(cls_name) || is_unittest_cls;
                    let fn_ok = config.matches_test_function(fn_name)
                        || (is_unittest_cls && fn_name.starts_with("test"));
                    if cls_ok && fn_ok {
                        tests.push(TestNode {
                            nodeid: format!("{rel_path}::{cls_name}::{fn_name}"),
                            file_path: rel_path.to_string(),
                            symbol_name: fn_name.to_string(),
                            class_name: Some(cls_name.clone()),
                            markers: Vec::new(),
                            fixture_params: Vec::new(),
                            is_unittest_subclass: is_unittest_cls,
                            uses_django_db: false,
                            uses_django_client_or_url: false,
                            uses_django_admin: false,
                            ast_hash: raw_hash.to_string(),
                            taint_reasons: vec!["parse_fallback".to_string()],
                            uses_checkout_location: true,
                        });
                    }
                }
            }
            func_stack.push(indent);
        }
    }

    ParsedPyFile {
        rel_path: rel_path.to_string(),
        raw_hash: raw_hash.to_string(),
        ast_hash: raw_hash.to_string(),
        module_preamble_hash: raw_hash.to_string(),
        symbols: BTreeMap::new(),
        preamble_referenced_names: BTreeSet::new(),
        initializer_preamble_referenced_names: None,
        eager_taint_referenced_names: BTreeSet::new(),
        collection_reflection_hint: false,
        collection_field_modules: BTreeSet::new(),
        parse_fallback: true,
        imports,
        pytest_plugins: Vec::new(),
        fixtures: Vec::new(),
        hook_symbols: Vec::new(),
        has_shared_module_hook: false,
        tests,
        classes: Vec::new(),
        string_module_refs: Vec::new(),
        explicit_module_refs: Vec::new(),
        has_lookup_probe: false,
        pkgutil_package_refs: Vec::new(),
        django_call_commands: Vec::new(),
        asset_path_refs: Vec::new(),
        existence_probes: BTreeSet::new(),
        scanned_code_roots: BTreeSet::new(),
        module_path_reads: None,
        asset_body_owners: BTreeMap::new(),
        env_vars_read: Vec::new(),
        imports_django: source.contains("from django")
            || source.contains("import django")
            || source.contains("from rest_framework")
            || source.contains("import rest_framework")
            || source.contains("pytest_django"),
        uses_django_db_module: source.contains("django_db") || source.contains("MigrationExecutor"),
        uses_migration_executor: source.contains("MigrationExecutor"),
        uses_django_admin: source.contains("django.contrib.admin"),
        uses_django_client_or_url: source.contains("django.urls")
            || source.contains("TemplateResponse"),
        uses_django_settings: source.contains("override_settings")
            || source.contains("django.conf"),
        uses_django_tasks: source.contains("django.tasks") || source.contains("task_backends"),
        uses_source_introspection: true,
        uses_unresolved_namespace: false,
        namespace_scoped_symbols: BTreeSet::new(),
        uses_dynamic_file_exec: true,
        uses_unresolvable_asset_io: false,
        uses_unresolvable_content_asset_io: false,
        uses_unresolvable_audited_asset_io: false,
        only_direct_audited_reads: false,
        uses_unresolvable_existence_asset_io: false,
        uses_unresolvable_lexical_asset_io: false,
        uses_unresolvable_dynamic_import: true,
        module_dynamic_import: true,
        symbol_dynamic_import: BTreeSet::new(),
        module_dynamic_file_exec: true,
        symbol_dynamic_file_exec: BTreeSet::new(),
        module_content_asset_io: false,
        symbol_content_asset_io: BTreeSet::new(),
        module_audited_asset_io: false,
        symbol_audited_asset_io: BTreeSet::new(),
        module_existence_asset_io: false,
        symbol_existence_asset_io: BTreeSet::new(),
        top_level_dynamic_mask: DYN_MASK_PARSE_FALLBACK | DYN_MASK_IMPORT | DYN_MASK_EXEC,
        fn_dynamic_sites: BTreeMap::new(),
        dynamic_import_reasons: vec!["parse_fallback".to_string()],
        module_taint_reasons: vec!["parse_fallback".to_string()],
        conditional_symbol_taint_reasons: BTreeMap::new(),
        symbol_reflect_lines: BTreeMap::new(),
        class_reflect_methods: BTreeMap::new(),
        symbol_reflect_lines_incomplete: BTreeSet::new(),
        symbol_getattr_ctx_lines: BTreeMap::new(),
        cwd_abspath_lines: BTreeSet::new(),
        interpreter_prefix_lines: BTreeMap::new(),
        has_lazy_default_escape: false,
        module_calls_signature_introspection: false,
        symbol_signature_introspection: BTreeSet::new(),
        has_bare_os_escape: false,
        module_bare_os_escape: false,
        symbol_bare_os_escape: BTreeSet::new(),
        top_level_bare_os_escape: false,
        fn_bare_os_escape: BTreeSet::new(),
        module_escaped_dyn_reflect: false,
        symbol_escaped_dyn_reflect: BTreeSet::new(),
        top_level_escaped_dyn_reflect: false,
        fn_escaped_dyn_reflect: BTreeSet::new(),
        dataclass_field_read_lines: BTreeMap::new(),
        reflective_returning_symbols: BTreeSet::new(),
        forwarded_return_callees: BTreeMap::new(),
        invoked_return_callees: Vec::new(),
        module_attribute_bindings: BTreeMap::new(),
        guarded_reflective_reexports: BTreeMap::new(),
        guarded_type_exports: BTreeMap::new(),
        passive_type_registries: BTreeMap::new(),
        type_registry_exposures: TypeRegistryExposures::default(),
        passive_surface: None,
        fixture_surface: None,
        method_returns: BTreeMap::new(),
        item_input_candidates: BTreeSet::new(),
        module_uses_checkout_location: true,
        bare_value_names: BTreeSet::new(),
        has_pure_static_collection_surface: false,
        has_pure_static_import_surface: false,
        defines_module_getattr: true,
        top_level_runtime_imports: Vec::new(),
        top_level_runtime_bound_names: BTreeSet::new(),
        module_bound_names: BTreeSet::new(),
        type_checking_imports: Vec::new(),
    }
}

fn is_shared_module_hook_name(name: &str) -> bool {
    matches!(
        name,
        "setup_module" | "teardown_module" | "setUpModule" | "tearDownModule"
    )
}

fn is_shared_class_hook_name(name: &str) -> bool {
    matches!(
        name,
        "setup_class" | "teardown_class" | "setUpClass" | "tearDownClass"
    )
}

fn import_from_bound_names<'a>(
    names: &'a [String],
    aliases: &'a BTreeMap<String, Vec<String>>,
) -> Vec<&'a str> {
    let mut out = Vec::new();
    for orig in names {
        if let Some(bound) = aliases.get(orig)
            && !bound.is_empty()
        {
            out.extend(bound.iter().map(String::as_str));
        } else {
            out.push(orig.as_str());
        }
    }
    out
}

fn import_from_binds_any(
    names: &[String],
    aliases: &BTreeMap<String, Vec<String>>,
    pred: fn(&str) -> bool,
) -> bool {
    import_from_bound_names(names, aliases)
        .into_iter()
        .any(pred)
}

fn collect_assign_target_names_rec<'a>(target: &'a Expr, out: &mut Vec<&'a str>) {
    match target {
        Expr::Name(n) => out.push(n.id.as_str()),
        Expr::Tuple(t) => {
            for elt in &t.elts {
                collect_assign_target_names_rec(elt, out);
            }
        }
        Expr::List(l) => {
            for elt in &l.elts {
                collect_assign_target_names_rec(elt, out);
            }
        }
        Expr::Starred(s) => collect_assign_target_names_rec(&s.value, out),
        _ => {}
    }
}

pub(crate) const DYN_MASK_IMPORT: u8 = 1 << 0;
pub(crate) const DYN_MASK_EXEC: u8 = 1 << 1;
pub(crate) const DYN_MASK_CONTENT_IO: u8 = 1 << 2;
pub(crate) const DYN_MASK_AUDITED_IO: u8 = 1 << 3;
pub(crate) const DYN_MASK_EXISTENCE_IO: u8 = 1 << 4;
pub(crate) const DYN_MASK_PARSE_FALLBACK: u8 = 1 << 5;

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

#[derive(Clone, Copy, Default)]
struct DynamicSiteFlags {
    dyn_import: bool,
    dyn_exec: bool,
    content_io: bool,
    audited_io: bool,
    existence_io: bool,
    unresolved_namespace: bool,
}

impl DynamicSiteFlags {
    fn or_assign(&mut self, other: Self) {
        self.dyn_import |= other.dyn_import;
        self.dyn_exec |= other.dyn_exec;
        self.content_io |= other.content_io;
        self.audited_io |= other.audited_io;
        self.existence_io |= other.existence_io;
        self.unresolved_namespace |= other.unresolved_namespace;
    }

    fn to_mask(self) -> u8 {
        let mut m = 0u8;
        if self.dyn_import {
            m |= DYN_MASK_IMPORT;
        }
        if self.dyn_exec {
            m |= DYN_MASK_EXEC;
        }
        if self.content_io {
            m |= DYN_MASK_CONTENT_IO;
        }
        if self.audited_io {
            m |= DYN_MASK_AUDITED_IO;
        }
        if self.existence_io {
            m |= DYN_MASK_EXISTENCE_IO;
        }
        m
    }
}

fn is_lexical_only_fs_callee(cand: &str) -> bool {
    matches!(
        cand,
        "os.path.abspath" | "posixpath.abspath" | "ntpath.abspath"
    )
}

fn is_existence_or_kind_only_fs_attr(attr: &str) -> bool {
    matches!(
        attr,
        "exists"
            | "lexists"
            | "isfile"
            | "isdir"
            | "islink"
            | "ismount"
            | "isjunction"
            | "is_file"
            | "is_dir"
            | "is_symlink"
            | "is_junction"
            | "is_mount"
            | "is_fifo"
            | "is_socket"
            | "is_block_device"
            | "is_char_device"
            | "realpath"
            | "resolve"
            | "readlink"
    )
}

fn is_audited_ctypes_loader_callee(cand: &str) -> bool {
    matches!(
        cand,
        "ctypes.CDLL" | "ctypes.WinDLL" | "ctypes.OleDLL" | "ctypes.PyDLL" | "ctypes.LibraryLoader"
    )
}

fn assign_target_is_plain_names(expr: &Expr) -> bool {
    match expr {
        Expr::Name(_) => true,
        Expr::Tuple(t) => t.elts.iter().all(assign_target_is_plain_names),
        Expr::List(l) => l.elts.iter().all(assign_target_is_plain_names),
        Expr::Starred(s) => assign_target_is_plain_names(&s.value),
        _ => false,
    }
}

fn expr_is_pure_lazy_for_class(expr: &Expr, method_names: &BTreeSet<&str>) -> bool {
    if expr_contains_call_shallow(expr) {
        return false;
    }
    let mut refs = BTreeSet::new();
    collect_expr_name_refs(expr, &mut refs);
    refs.iter().all(|r| !method_names.contains(r.as_str()))
}

fn class_non_def_stmt_is_pure_lazy(stmt: &Stmt, method_names: &BTreeSet<&str>) -> bool {
    match stmt {
        Stmt::Pass(_) => true,
        Stmt::FunctionDef(f) => {
            if !f
                .decorator_list
                .iter()
                .all(|d| expr_is_pure_lazy_for_class(&d.expression, method_names))
            {
                return false;
            }
            if f.returns
                .as_deref()
                .is_some_and(|e| !expr_is_pure_lazy_for_class(e, method_names))
            {
                return false;
            }
            for arg in f
                .parameters
                .posonlyargs
                .iter()
                .chain(&f.parameters.args)
                .chain(&f.parameters.kwonlyargs)
            {
                if arg
                    .default
                    .as_deref()
                    .is_some_and(|e| !expr_is_pure_lazy_for_class(e, method_names))
                    || arg
                        .parameter
                        .annotation
                        .as_deref()
                        .is_some_and(|e| !expr_is_pure_lazy_for_class(e, method_names))
                {
                    return false;
                }
            }
            for extra in f.parameters.vararg.iter().chain(&f.parameters.kwarg) {
                if extra
                    .annotation
                    .as_deref()
                    .is_some_and(|e| !expr_is_pure_lazy_for_class(e, method_names))
                {
                    return false;
                }
            }
            if let Some(ref tp) = f.type_params {
                for param in &tp.type_params {
                    let ok = match param {
                        ast::TypeParam::TypeVar(tv) => {
                            tv.bound
                                .as_deref()
                                .is_none_or(|e| expr_is_pure_lazy_for_class(e, method_names))
                                && tv
                                    .default
                                    .as_deref()
                                    .is_none_or(|e| expr_is_pure_lazy_for_class(e, method_names))
                        }
                        ast::TypeParam::ParamSpec(ps) => ps
                            .default
                            .as_deref()
                            .is_none_or(|e| expr_is_pure_lazy_for_class(e, method_names)),
                        ast::TypeParam::TypeVarTuple(tvt) => tvt
                            .default
                            .as_deref()
                            .is_none_or(|e| expr_is_pure_lazy_for_class(e, method_names)),
                    };
                    if !ok {
                        return false;
                    }
                }
            }
            true
        }
        Stmt::Expr(e) => matches!(
            e.value.as_ref(),
            Expr::StringLiteral(_) | Expr::EllipsisLiteral(_)
        ),
        Stmt::Assign(a) => {
            a.targets.iter().all(assign_target_is_plain_names)
                && expr_is_pure_lazy_for_class(&a.value, method_names)
        }
        Stmt::AnnAssign(a) => {
            assign_target_is_plain_names(&a.target)
                && expr_is_pure_lazy_for_class(&a.annotation, method_names)
                && a.value
                    .as_deref()
                    .is_none_or(|v| expr_is_pure_lazy_for_class(v, method_names))
        }
        _ => false,
    }
}

fn expr_contains_call_shallow(expr: &Expr) -> bool {
    match expr {
        Expr::Call(_) | Expr::Await(_) | Expr::Yield(_) | Expr::YieldFrom(_) => true,
        Expr::BinOp(b) => {
            expr_contains_call_shallow(&b.left) || expr_contains_call_shallow(&b.right)
        }
        Expr::UnaryOp(u) => expr_contains_call_shallow(&u.operand),
        Expr::BoolOp(b) => b.values.iter().any(expr_contains_call_shallow),
        Expr::Tuple(t) => t.elts.iter().any(expr_contains_call_shallow),
        Expr::List(l) => l.elts.iter().any(expr_contains_call_shallow),
        Expr::Set(s) => s.elts.iter().any(expr_contains_call_shallow),
        Expr::Dict(d) => d.items.iter().any(|it| {
            it.key.as_ref().is_some_and(expr_contains_call_shallow)
                || expr_contains_call_shallow(&it.value)
        }),
        Expr::Attribute(a) => expr_contains_call_shallow(&a.value),
        Expr::Subscript(s) => {
            expr_contains_call_shallow(&s.value) || expr_contains_call_shallow(&s.slice)
        }
        Expr::If(i) => {
            expr_contains_call_shallow(&i.test)
                || expr_contains_call_shallow(&i.body)
                || expr_contains_call_shallow(&i.orelse)
        }
        Expr::FString(_)
        | Expr::TString(_)
        | Expr::ListComp(_)
        | Expr::SetComp(_)
        | Expr::DictComp(_)
        | Expr::Generator(_)
        | Expr::Lambda(_)
        | Expr::Named(_)
        | Expr::Starred(_)
        | Expr::Compare(_)
        | Expr::Slice(_) => true,
        Expr::Name(_)
        | Expr::NumberLiteral(_)
        | Expr::StringLiteral(_)
        | Expr::BytesLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::NoneLiteral(_)
        | Expr::EllipsisLiteral(_)
        | Expr::IpyEscapeCommand(_) => false,
    }
}

#[derive(Clone, Default)]
struct ReflectSites {
    spans: Vec<(u32, u32)>,
    methods: BTreeSet<String>,
    unattributed: bool,
    lazy_class: bool,
}

struct ExtractCtx<'a> {
    rel_path: String,
    source: &'a str,
    config: &'a PyrnConfig,
    provenance: &'a TopLevelProvenance,
    nested_rebindings: &'a BTreeSet<String>,
    namespace_bindings: &'a BTreeSet<String>,
    passive_type_registries: BTreeMap<String, TypeRegistryCandidate>,
    current_type_registry: Option<String>,
    current_type_export: Option<ruff_text_size::TextRange>,
    /// Top-level `import builtins [as alias]` bindings proved never shadowed, mutated, deleted,
    /// escaped outside direct read-only attribute access (`alias.<attr>` in `Load` ctx with
    /// non-dunder `<attr>`), or rebound anywhere in the file.
    verified_builtins_aliases: BTreeSet<String>,
    /// True when `__file__` is bound, rebound, deleted, or declared as a parameter anywhere in the file.
    dunder_file_shadowed: bool,
    is_conftest: bool,
    imports: Vec<ImportRef>,
    type_checking_imports: Vec<ImportRef>,
    pytest_plugins: Vec<String>,
    fixtures: Vec<FixtureDef>,
    hook_symbols: BTreeSet<String>,
    tests: Vec<TestNode>,
    classes: Vec<ClassHierarchyInfo>,
    string_module_refs: BTreeSet<String>,
    explicit_module_refs: BTreeSet<(String, Option<String>)>,
    has_lookup_probe: bool,
    pkgutil_package_refs: BTreeSet<String>,
    current_enclosing_symbol: Option<String>,
    current_fn_qualname: Option<String>,
    in_class_body: bool,
    django_call_commands: BTreeSet<String>,
    asset_path_refs: BTreeSet<String>,
    existence_probes: BTreeSet<String>,
    scanned_code_roots: BTreeSet<String>,
    local_path_reads: Option<LocalPathReads>,
    body_asset_refs: BTreeMap<String, BTreeSet<String>>,
    env_vars_read: BTreeSet<String>,
    module_markers: BTreeSet<String>,
    module_usefixtures: Vec<String>,
    module_taint_reasons: BTreeSet<String>,
    symbol_taint_reasons: BTreeMap<String, BTreeSet<String>>,
    current_reflect_range: Option<ruff_text_size::TextRange>,
    symbol_reflect_lines: BTreeMap<String, ReflectSites>,
    symbol_reflect_lines_incomplete: BTreeSet<String>,
    symbol_getattr_ctx_lines: BTreeMap<String, Vec<(u32, u32)>>,
    active_getattr_ctx_range: Option<ruff_text_size::TextRange>,
    cwd_abspath_lines: BTreeSet<u32>,
    interpreter_prefix_lines: BTreeMap<String, BTreeSet<u32>>,
    line_starts: Vec<u32>,
    imports_django: bool,
    unittest_testcase_aliases: BTreeSet<String>,
    django_call_command_aliases: BTreeSet<String>,
    django_reverse_aliases: BTreeSet<String>,
    uses_django_db_module: bool,
    uses_migration_executor: bool,
    uses_django_admin: bool,
    uses_django_client_or_url: bool,
    uses_django_settings: bool,
    uses_django_tasks: bool,
    uses_source_introspection: bool,
    uses_unresolved_namespace: bool,
    uses_dynamic_file_exec: bool,
    uses_unresolvable_asset_io: bool,
    uses_unresolvable_audited_asset_io: bool,
    has_other_audited_io: bool,
    uses_unresolvable_existence_asset_io: bool,
    uses_unresolvable_lexical_asset_io: bool,
    any_dynamic_flags: DynamicSiteFlags,
    non_lazy_fn_dynamic_flags: DynamicSiteFlags,
    fn_dynamic_sites: BTreeMap<String, u8>,
    class_nesting_depth: usize,
    symbol_dynamic_import: BTreeSet<String>,
    symbol_dynamic_file_exec: BTreeSet<String>,
    symbol_content_asset_io: BTreeSet<String>,
    symbol_audited_asset_io: BTreeSet<String>,
    symbol_existence_asset_io: BTreeSet<String>,
    symbol_unresolved_namespace: BTreeSet<String>,
    current_class_is_eager: bool,
    plain_top_classes: BTreeSet<String>,
    top_level_bound_names: BTreeSet<String>,
    redefined_top_names: BTreeSet<String>,
    in_resolved_reflected_io_callee: bool,
    in_resolved_gfv_func: bool,
    in_safe_sig_call: bool,
    current_fixture_params_out: Option<Vec<String>>,
    has_shared_module_hook: bool,
    current_class_has_shared_hook: bool,
    in_type_annotation_or_check: bool,
    uses_unresolvable_dynamic_import: bool,
    dynamic_import_reasons: BTreeSet<String>,
    has_lazy_default_escape: bool,
    module_calls_signature_introspection: bool,
    symbol_signature_introspection: BTreeSet<String>,
    has_bare_os_escape: bool,
    module_bare_os_escape: bool,
    symbol_bare_os_escape: BTreeSet<String>,
    top_level_bare_os_escape: bool,
    fn_bare_os_escape: BTreeSet<String>,
    module_escaped_dyn_reflect: bool,
    symbol_escaped_dyn_reflect: BTreeSet<String>,
    top_level_escaped_dyn_reflect: bool,
    fn_escaped_dyn_reflect: BTreeSet<String>,
    // An unrelated escape invalidates the entire method's field-read plan.
    dataclass_field_read_lines: BTreeMap<String, Option<BTreeSet<u32>>>,
    /// Function/symbol names visible in the current scope that return a dynamic reflective lookup.
    reflective_returning_fns: BTreeSet<String>,
    /// Top-level/class-method symbol names exported as returning a dynamic reflective lookup.
    top_level_reflective_returning: BTreeSet<String>,
    /// Top-level symbol names forwarding `return callee(...)` to an imported/unresolved callee.
    forwarded_return_callees: BTreeMap<String, BTreeSet<String>>,
    /// Imported candidate callees whose return value is called/escaped, or that escape as values.
    invoked_return_callees: Vec<(String, Option<String>, u32, u32, bool)>,
    /// Local names bound directly to imported symbols via `from mod import name [as alias]`.
    imported_symbol_bindings: BTreeSet<String>,
    /// Local variable -> imported callable alias (`gr = get_reader`).
    local_callable_aliases: BTreeMap<String, BTreeSet<String>>,
    /// Local variable -> imported callee names whose return value was assigned to it.
    local_call_result_origins: BTreeMap<String, BTreeSet<String>>,
    /// Subset of `local_call_result_origins` where the call received an I/O-module or `Path`-like arg.
    local_io_call_result_origins: BTreeMap<String, BTreeSet<String>>,
    /// Names bound inside the currently visited function scope (params + shallow assignments).
    local_bound_names: BTreeSet<String>,
    /// Simple name of the innermost nested `def` currently visited (if `is_local`).
    current_local_fn_name: Option<String>,
    /// Local alias -> canonical dynamic loader module (e.g. `"il" -> "importlib"`).
    loader_module_aliases: BTreeMap<String, String>,
    /// Local alias -> canonical dynamic loader callable (e.g. `"load" -> "importlib.import_module"`).
    loader_fn_aliases: BTreeMap<String, String>,
    /// Non-escaping local `m = sys.modules["pkg.mod"]` / `.get("pkg.mod"[, None])` bindings in the
    /// active function body whose uses are limited to `m is [not] None` and direct non-dunder
    /// `m.<attr>` accesses -> `(mod_key, attrs)`.
    scoped_module_registry_attrs: BTreeMap<String, (String, BTreeSet<String>, bool)>,
    /// Conservative union of all non-relative module/submodule aliases observed anywhere in the
    /// file (top-level or local, e.g. `"_os" -> {"os"}`, `"ur" -> {"urllib.request"}`).
    module_import_aliases: BTreeMap<String, BTreeSet<String>>,
    /// Local names bound directly to module objects via `import pkg` / `import pkg.sub as s`.
    imported_module_bindings: BTreeSet<String>,
    /// Unqualified `Expr::Name` identifiers read in value position (excluding `call.func` and `attr.value`).
    bare_value_names: BTreeSet<String>,
}

const INTERNAL_CHECKOUT_LOC_TAG: &str = "\0checkout_loc";

fn push_checkout_loc_tag(taints: &mut Vec<String>) {
    if !taints.iter().any(|t| t == INTERNAL_CHECKOUT_LOC_TAG) {
        taints.push(INTERNAL_CHECKOUT_LOC_TAG.to_owned());
    }
}

fn strip_checkout_loc_tag(taints: &mut Vec<String>) -> bool {
    let before = taints.len();
    taints.retain(|t| t != INTERNAL_CHECKOUT_LOC_TAG);
    taints.len() != before
}

/// Builtin pytest fixtures whose values expose checkout-specific filesystem paths (`rootpath`,
/// `fspath`, `path`, warning/log record `filename`/`pathname`, etc.).
#[must_use]
pub fn is_checkout_location_fixture(name: &str) -> bool {
    matches!(
        name,
        "request" | "pytestconfig" | "recwarn" | "caplog" | "doctest_namespace"
    )
}

fn is_checkout_location_name(name: &str) -> bool {
    matches!(
        name,
        "__file__"
            | "__path__"
            | "__cached__"
            | "__spec__"
            | "__loader__"
            | "getcwd"
            | "getcwdb"
            | "abspath"
            | "realpath"
            | "readlink"
            | "_getframe"
            | "_current_frames"
            | "exc_info"
            | "catch_warnings"
            | "getfile"
            | "getsourcefile"
            | "getabsfile"
            | "currentframe"
            | "stack"
            | "trace"
            | "getframeinfo"
            | "getouterframes"
            | "getinnerframes"
            | "format_exc"
            | "extract_tb"
            | "format_tb"
            | "extract_stack"
            | "format_stack"
    )
}

// Interpreter fingerprints deliberately normalize installation paths.
const INTERPRETER_LOCATION_TAINT: &str = "call:reflect.interpreter_location";

fn is_interpreter_location_attr(attr: &str) -> bool {
    matches!(
        attr,
        "prefix"
            | "exec_prefix"
            | "base_prefix"
            | "base_exec_prefix"
            | "executable"
            | "_base_executable"
    )
}

fn is_checkout_location_attr(attr: &str) -> bool {
    is_checkout_location_name(attr)
        || matches!(
            attr,
            "origin"
                | "submodule_search_locations"
                | "__code__"
                | "co_filename"
                | "f_code"
                | "f_back"
                | "__traceback__"
                | "tb_frame"
                | "pathname"
                | "filename"
                | "path"
                | "fspath"
                | "rootpath"
                | "rootdir"
                | "inipath"
                | "invocation_params"
                | "cwd"
                | "resolve"
                | "absolute"
        )
}

fn is_checkout_location_module(mod_name: &str) -> bool {
    matches!(mod_name, "traceback" | "inspect" | "linecache")
        || mod_name.starts_with("traceback.")
        || mod_name.starts_with("inspect.")
        || mod_name.starts_with("linecache.")
}

fn is_source_reader_name(name: &str) -> bool {
    matches!(
        name,
        "getsource"
            | "getsourcelines"
            | "findsource"
            | "getcomments"
            | "co_firstlineno"
            | "co_lines"
            | "co_positions"
            | "co_linetable"
            | "co_lnotab"
            | "getline"
            | "getlines"
    )
}

fn is_dis_line_reader(name: &str) -> bool {
    matches!(
        name,
        "findlinestarts"
            | "get_instructions"
            | "Bytecode"
            | "dis"
            | "disassemble"
            | "disco"
            | "distb"
    )
}

impl ExtractCtx<'_> {
    fn resolve_loader_module(&self, dotted: &str) -> Option<String> {
        let rewritten = if let Some((head, tail)) = dotted.split_once('.') {
            if let Some(canon) = self.loader_module_aliases.get(head) {
                format!("{canon}.{tail}")
            } else {
                dotted.to_owned()
            }
        } else if let Some(canon) = self.loader_module_aliases.get(dotted) {
            canon.clone()
        } else {
            dotted.to_owned()
        };
        is_tracked_loader_module(&rewritten).then_some(rewritten)
    }

    fn resolve_loader_callee(&self, dotted: &str) -> Option<String> {
        if let Some(canon) = self.loader_fn_aliases.get(dotted) {
            return Some(canon.clone());
        }
        if dotted == "__import__" {
            return Some("builtins.__import__".to_owned());
        }
        let rewritten = if let Some((head, tail)) = dotted.split_once('.') {
            if let Some(canon) = self.loader_module_aliases.get(head) {
                format!("{canon}.{tail}")
            } else {
                dotted.to_owned()
            }
        } else {
            dotted.to_owned()
        };
        let (mod_part, attr_part) = rewritten.rsplit_once('.')?;
        canonical_loader_callable(mod_part, attr_part).map(str::to_owned)
    }

    fn resolve_dynamic_import_callee(&self, dotted: &str) -> Option<String> {
        self.resolve_loader_callee(dotted)
            .filter(|c| c != "unittest.mock.patch")
    }

    fn record_loader_import(&mut self, imp: &ast::StmtImport) {
        for alias in &imp.names {
            let full = alias.name.as_str();
            let bound = alias
                .asname
                .as_ref()
                .map(|a| a.as_str())
                .unwrap_or_else(|| full.split('.').next().unwrap_or(full));
            if bound.is_empty() {
                continue;
            }
            let target_mod = if alias.asname.is_some() { full } else { bound };
            self.module_import_aliases
                .entry(bound.to_owned())
                .or_default()
                .insert(target_mod.to_owned());
            self.loader_fn_aliases.remove(bound);
            if alias.asname.is_some() {
                if is_tracked_loader_module(full) {
                    self.loader_module_aliases
                        .insert(bound.to_owned(), full.to_owned());
                } else {
                    self.loader_module_aliases.remove(bound);
                }
            } else if is_tracked_loader_module(bound) {
                self.loader_module_aliases
                    .insert(bound.to_owned(), bound.to_owned());
            } else {
                self.loader_module_aliases.remove(bound);
            }
        }
    }

    fn record_loader_import_from(&mut self, imp: &ast::StmtImportFrom) {
        // A from-import reads an attribute just like `module.__dict__`. Inspect the
        // original name before aliasing or returning for a relative import: an escaped
        // namespace/inspector can dispatch through strings invisible to name references.
        for alias in &imp.names {
            let orig = alias.name.as_str();
            if is_namespace_container(orig) || is_namespace_inspector(orig) {
                self.uses_unresolved_namespace = true;
            }
            if is_annotation_evaluator(orig) {
                self.uses_unresolvable_dynamic_import = true;
                self.dynamic_import_reasons
                    .insert(format!("eval_annotations:{orig}"));
            }
            if orig == "modules" {
                self.uses_unresolvable_dynamic_import = true;
                self.dynamic_import_reasons
                    .insert("module_registry:sys.modules".to_owned());
            }
        }
        if imp.level > 0 {
            return;
        }
        let Some(mod_name) = imp.module.as_ref().map(|m| m.as_str()) else {
            return;
        };
        // Imported source readers can escape under any alias or be re-exported without
        // a direct call here. Conservatively retain raw source without treating them as
        // dynamic import loaders.
        if matches!(mod_name, "inspect" | "linecache" | "dis")
            && imp.names.iter().any(|alias| {
                let name = alias.name.as_str();
                name == "*"
                    || if mod_name == "dis" {
                        is_dis_line_reader(name)
                    } else {
                        is_source_reader_name(name)
                    }
            })
        {
            self.uses_source_introspection = true;
        }
        if mod_name == "builtins" {
            for alias in &imp.names {
                let orig = alias.name.as_str();
                if is_reflection_builtin(orig) || orig == "*" {
                    // Aliased or escaped builtins cannot be proved by a local constant lookup.
                    self.uses_unresolved_namespace = true;
                }
                if matches!(orig, "eval" | "exec" | "*") {
                    self.uses_dynamic_file_exec = true;
                    self.dynamic_import_reasons
                        .insert(format!("builtins.{orig}"));
                }
            }
        }
        if matches!(
            mod_name,
            "operator"
                | "_operator"
                | "inspect"
                | "typing"
                | "typing_extensions"
                | "annotationlib"
                | "sys"
        ) && imp
            .names
            .iter()
            .any(|alias| is_namespace_inspector(alias.name.as_str()) || alias.name.as_str() == "*")
        {
            self.uses_unresolved_namespace = true;
        }
        if matches!(
            mod_name,
            "inspect" | "typing" | "typing_extensions" | "annotationlib"
        ) && imp.names.iter().any(|alias| alias.name.as_str() == "*")
        {
            self.uses_unresolvable_dynamic_import = true;
            self.dynamic_import_reasons
                .insert(format!("eval_annotations:{mod_name}.*"));
        }
        if mod_name == "sys" && imp.names.iter().any(|alias| alias.name.as_str() == "*") {
            self.uses_unresolvable_dynamic_import = true;
            self.dynamic_import_reasons
                .insert("module_registry:sys.*".to_owned());
        }
        for alias in &imp.names {
            let orig = alias.name.as_str();
            if orig == "*" {
                if is_dynamic_import_loader_module(mod_name) {
                    self.uses_unresolvable_dynamic_import = true;
                    self.dynamic_import_reasons
                        .insert(format!("wildcard_import:{mod_name}"));
                }
                continue;
            }
            let bound = alias.asname.as_ref().map(|a| a.as_str()).unwrap_or(orig);
            self.module_import_aliases
                .entry(bound.to_owned())
                .or_default()
                .insert(format!("{mod_name}.{orig}"));
            self.loader_fn_aliases.remove(bound);
            self.loader_module_aliases.remove(bound);
            if let Some(canon_fn) = canonical_loader_callable(mod_name, orig) {
                self.loader_fn_aliases
                    .insert(bound.to_owned(), canon_fn.to_owned());
            } else if let Some(canon_sub) = canonical_loader_submodule(mod_name, orig) {
                self.loader_module_aliases
                    .insert(bound.to_owned(), canon_sub.to_owned());
            }
        }
    }

    /// Track simple alias assignments (`load = importlib.import_module`, `il = importlib`).
    /// Returns `true` iff all targets were simple `Expr::Name`s and the RHS was a direct
    /// canonical loader module or callable (so the RHS does not need escaping-value flagging).
    ///
    /// When `allow_erase` is `false` (module-wide metadata pre-scan and top-level non-local
    /// statements), non-loader reassignments never erase earlier loader aliases so dead/conditional
    /// or post-definition reassignments (e.g. `if False: load_mod = None`) cannot hide dynamic
    /// imports inside functions that capture the alias.
    fn record_loader_assign(&mut self, targets: &[Expr], value: &Expr, allow_erase: bool) -> bool {
        let simple_names: Vec<&str> = targets
            .iter()
            .filter_map(|t| match t {
                Expr::Name(n) => Some(n.id.as_str()),
                _ => None,
            })
            .collect();
        let all_simple = simple_names.len() == targets.len() && !simple_names.is_empty();
        if let Some(rhs_dotted) = dotted_expr_name(value) {
            if let Some(canon_fn) = self.resolve_loader_callee(&rhs_dotted) {
                if all_simple {
                    for name in simple_names {
                        self.loader_module_aliases.remove(name);
                        self.loader_fn_aliases
                            .insert(name.to_owned(), canon_fn.clone());
                    }
                    return true;
                }
            } else if let Some(canon_mod) = self.resolve_loader_module(&rhs_dotted)
                && all_simple
            {
                for name in simple_names {
                    self.loader_fn_aliases.remove(name);
                    self.loader_module_aliases
                        .insert(name.to_owned(), canon_mod.clone());
                }
                return true;
            } else if all_simple {
                self.record_monotone_expr_aliases(&simple_names, value);
            }
        } else if all_simple {
            self.record_monotone_expr_aliases(&simple_names, value);
        }
        if allow_erase {
            for name in simple_names {
                self.loader_fn_aliases.remove(name);
                self.loader_module_aliases.remove(name);
            }
        }
        false
    }

    fn scan_top_level_metadata(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Import(imp) => {
                self.record_loader_import(imp);
                for alias in &imp.names {
                    let full = alias.name.as_str();
                    if is_django_ecosystem_module(full) {
                        self.imports_django = true;
                    }
                }
            }
            Stmt::ImportFrom(imp) => {
                self.record_loader_import_from(imp);
                for alias in &imp.names {
                    let orig = alias.name.as_str();
                    if orig == "reverse" || orig == "reverse_lazy" {
                        let bound = alias.asname.as_ref().map(|a| a.as_str()).unwrap_or(orig);
                        if !bound.is_empty() {
                            self.django_reverse_aliases.insert(bound.to_owned());
                        }
                    }
                }
                if let Some(mod_name) = imp.module.as_ref().map(|m| m.as_str()) {
                    if is_django_ecosystem_module(mod_name) {
                        self.imports_django = true;
                    }
                    if mod_name == "django.core.management" {
                        for alias in &imp.names {
                            if alias.name.as_str() == "call_command" {
                                let bound = alias
                                    .asname
                                    .as_ref()
                                    .map(|a| a.as_str())
                                    .unwrap_or("call_command");
                                self.django_call_command_aliases.insert(bound.to_owned());
                            }
                        }
                    }
                    if mod_name == "unittest" || mod_name.starts_with("unittest.") {
                        for alias in &imp.names {
                            if alias.name.as_str() == "TestCase" {
                                let bound = alias
                                    .asname
                                    .as_ref()
                                    .map(|a| a.as_str())
                                    .unwrap_or("TestCase");
                                self.unittest_testcase_aliases.insert(bound.to_owned());
                            }
                        }
                    }
                }
            }
            Stmt::Assign(a) => {
                self.record_loader_assign(&a.targets, &a.value, false);
                for target in &a.targets {
                    if let Expr::Name(n) = target {
                        match n.id.as_str() {
                            "pytest_plugins" => {
                                collect_string_literals(&a.value, &mut self.pytest_plugins);
                            }
                            "pytestmark" => {
                                let mut marks = Vec::new();
                                extract_markers_from_expr(&a.value, self.provenance, &mut marks);
                                self.module_markers.extend(marks);
                                extract_usefixtures_from_expr(
                                    &a.value,
                                    self.provenance,
                                    &mut self.module_usefixtures,
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
            Stmt::AnnAssign(a) => {
                if let Some(val) = &a.value {
                    self.record_loader_assign(std::slice::from_ref(a.target.as_ref()), val, false);
                }
                if let Expr::Name(n) = a.target.as_ref()
                    && let Some(val) = &a.value
                {
                    match n.id.as_str() {
                        "pytest_plugins" => {
                            collect_string_literals(val, &mut self.pytest_plugins);
                        }
                        "pytestmark" => {
                            let mut marks = Vec::new();
                            extract_markers_from_expr(val, self.provenance, &mut marks);
                            self.module_markers.extend(marks);
                            extract_usefixtures_from_expr(
                                val,
                                self.provenance,
                                &mut self.module_usefixtures,
                            );
                        }
                        _ => {}
                    }
                }
            }
            Stmt::If(i) => {
                if !is_strictly_verified_type_checking(
                    &i.test,
                    self.provenance,
                    self.nested_rebindings,
                ) {
                    for s in &i.body {
                        self.scan_top_level_metadata(s);
                    }
                }
                for clause in &i.elif_else_clauses {
                    let skip_clause = clause.test.as_ref().is_some_and(|t| {
                        is_strictly_verified_type_checking(
                            t,
                            self.provenance,
                            self.nested_rebindings,
                        )
                    });
                    if !skip_clause {
                        for s in &clause.body {
                            self.scan_top_level_metadata(s);
                        }
                    }
                }
            }
            Stmt::Try(t) => {
                for s in &t.body {
                    self.scan_top_level_metadata(s);
                }
                for h in &t.handlers {
                    let ExceptHandler::ExceptHandler(eh) = h;
                    for s in &eh.body {
                        self.scan_top_level_metadata(s);
                    }
                }
                for s in &t.orelse {
                    self.scan_top_level_metadata(s);
                }
                for s in &t.finalbody {
                    self.scan_top_level_metadata(s);
                }
            }
            Stmt::With(w) => {
                for s in &w.body {
                    self.scan_top_level_metadata(s);
                }
            }
            _ => {}
        }
    }

    /// A conditional re-export of typing.get_type_hints is an evaluator escape
    /// until the runner witnesses the other branch on this exact source.
    fn guarded_type_export(
        &mut self,
        suite: &[Stmt],
        idx: usize,
        branch: &ast::StmtIf,
    ) -> Option<(String, GuardedTypeExport)> {
        let ([Stmt::Assign(alias)], [fallback]) = (&branch.body[..], &branch.elif_else_clauses[..])
        else {
            return None;
        };
        let ([Expr::Name(target)], Expr::Name(rhs), [Stmt::FunctionDef(def)]) =
            (&alias.targets[..], alias.value.as_ref(), &fallback.body[..])
        else {
            return None;
        };
        let binding = target.id.as_str();
        let prov = self.provenance;
        if fallback.test.is_some()
            || rhs.id.as_str() != "get_type_hints"
            || def.name.as_str() != binding
            || def.is_async
            || !def.decorator_list.is_empty()
            || def.type_params.is_some()
            || !is_valid_py_ident(binding)
            || binding.starts_with("__")
            || is_shared_module_hook_name(binding)
            || is_forbidden_collection_binding(binding, self.config, None)
            || !prov.is_from_origin("get_type_hints", &["typing"], "get_type_hints", None)
            || !prov.is_import_available_at(&alias.value)
            || !prov.is_module_origin("sys", "sys", None)
            || ["sys", "get_type_hints", "*"]
                .iter()
                .any(|name| self.nested_rebindings.contains(*name))
        {
            return None;
        }

        let Expr::Compare(test) = branch.test.as_ref() else {
            return None;
        };
        let [Expr::Attribute(attr), Expr::Tuple(version)] = &test.operands[..] else {
            return None;
        };
        let [Expr::NumberLiteral(major), Expr::NumberLiteral(minor)] = &version.elts[..] else {
            return None;
        };
        if !matches!(&test.ops[..], [ast::CmpOp::Lt])
            || attr.attr.as_str() != "version_info"
            || !matches!(attr.value.as_ref(), Expr::Name(n) if n.id.as_str() == "sys")
            || !prov.is_import_available_at(&attr.value)
            || !matches!(&major.value, ast::Number::Int(n) if n.as_i32() == Some(3))
            || !matches!(&minor.value, ast::Number::Int(n) if n.as_i32().is_some())
            || suite[..idx].iter().any(|stmt| match stmt {
                Stmt::Import(imp) => imp.is_lazy,
                Stmt::ImportFrom(imp) => imp.is_lazy,
                _ => false,
            })
        {
            return None;
        }
        // Only these two statements may bind the export. The header can also
        // assign to module names from a default or an annotation.
        let mut rebound = false;
        collect_stmt_named_expr_targets_shallow(&fallback.body[0], &mut |name| {
            rebound |= name == binding;
        });
        if rebound
            || suite_binds_ident_anywhere(&suite[..idx], binding)
            || suite_binds_ident_anywhere(&suite[idx + 1..], binding)
            || suite_binds_ident_anywhere(&def.body, binding)
        {
            return None;
        }
        // A line event must identify exactly the assignment, including for
        // multiline conditions and statements separated by semicolons.
        let before = self.source[..alias.range.start().to_usize()]
            .rsplit('\n')
            .next()?;
        let after = self.source[alias.range.end().to_usize()..]
            .split('\n')
            .next()?
            .trim_start();
        if !before.trim().is_empty() || !(after.is_empty() || after.starts_with('#')) {
            return None;
        }
        let alias_line = self.byte_offset_to_line_1based(alias.range.start().into());
        let definition_line = self.byte_offset_to_line_1based(def.range.start().into());
        if alias_line != self.byte_offset_to_line_1based(u32::from(alias.range.end()) - 1)
            || definition_line <= alias_line
            || definition_line
                >= self.byte_offset_to_line_1based(def.body.first()?.range().start().into())
        {
            return None;
        }
        Some((
            binding.to_owned(),
            GuardedTypeExport {
                alias_line,
                definition_line,
            },
        ))
    }

    fn visit_top_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Import(imp) => {
                let names: Vec<String> = imp.names.iter().map(|a| a.name.to_string()).collect();
                let aliases = extract_import_from_aliases(&imp.names);
                self.check_import_signals(None, &names);
                self.imports.push(ImportRef {
                    module: None,
                    names,
                    level: 0,
                    is_local: false,
                    is_whole_module: true,
                    is_wildcard: false,
                    is_cache_reset_only: false,
                    in_fixture_scope_filtered: false,
                    enclosing_symbol: None,
                    aliases,
                });
            }
            Stmt::ImportFrom(imp) => {
                let module = imp.module.as_ref().map(|m| m.to_string());
                let names: Vec<String> = imp.names.iter().map(|a| a.name.to_string()).collect();
                let aliases = extract_import_from_aliases(&imp.names);
                if import_from_binds_any(&names, &aliases, is_shared_module_hook_name) {
                    self.has_shared_module_hook = true;
                    for bound in import_from_bound_names(&names, &aliases) {
                        if is_shared_module_hook_name(bound) {
                            self.hook_symbols.insert(bound.to_owned());
                        }
                    }
                }
                let is_wildcard = names.iter().any(|n| n == "*");
                let level = imp.level as usize;
                self.check_import_signals(module.as_deref(), &names);
                self.imports.push(ImportRef {
                    module,
                    names,
                    level,
                    is_local: false,
                    is_whole_module: false,
                    is_wildcard,
                    is_cache_reset_only: false,
                    in_fixture_scope_filtered: false,
                    enclosing_symbol: None,
                    aliases,
                });
            }
            Stmt::FunctionDef(f) => {
                self.visit_function(
                    &f.name,
                    &f.parameters,
                    &f.decorator_list,
                    &f.body,
                    stmt,
                    None,
                    false,
                    false,
                    &[],
                    &[],
                    None,
                );
            }
            Stmt::ClassDef(c) => {
                self.visit_class(c);
            }
            _ => {
                let mut top_taints = Vec::new();
                self.current_type_registry =
                    type_registry::assignment(stmt).and_then(|(name, _)| {
                        self.passive_type_registries
                            .contains_key(name.id.as_str())
                            .then(|| name.id.to_string())
                    });
                self.visit_stmt_deep(stmt, false, false, false, None, None, &mut top_taints);
                self.current_type_registry = None;
                self.module_taint_reasons.extend(top_taints);
            }
        }
    }

    fn visit_class(&mut self, c: &ast::StmtClassDef) {
        let mut class_eager_taints = Vec::new();
        self.visit_type_params(c.type_params.as_deref(), &mut class_eager_taints);
        for keyword in c.keywords() {
            self.visit_expr(&keyword.value, &mut class_eager_taints);
        }
        let mut class_markers = Vec::new();
        let mut class_usefixtures = Vec::new();
        for dec in &c.decorator_list {
            extract_markers_from_expr(&dec.expression, self.provenance, &mut class_markers);
            extract_usefixtures_from_expr(&dec.expression, self.provenance, &mut class_usefixtures);
            self.visit_expr(&dec.expression, &mut class_eager_taints);
        }

        let mut is_unittest_subclass = false;
        let mut is_django_testcase = false;
        let mut has_bare_simple_testcase = false;
        let enables_django_databases = class_enables_django_databases(&c.body);
        let mut base_names = Vec::new();
        for base in c.bases() {
            self.visit_expr(base, &mut class_eager_taints);
            let raw_base = dotted_expr_name(base).unwrap_or_default();
            let resolved_base = self
                .provenance
                .resolve_verified_qualname(base, None)
                .map(|(m, a)| format!("{m}.{a}"));
            let effective_base = resolved_base.as_deref().unwrap_or(raw_base.as_str());
            if !raw_base.is_empty() && !base_names.contains(&raw_base) {
                base_names.push(raw_base.clone());
            }
            if let Some(ref rb) = resolved_base
                && !rb.is_empty()
                && !base_names.contains(rb)
            {
                base_names.push(rb.clone());
            }
            if effective_base.ends_with("TestCase")
                || effective_base.ends_with("TransactionTestCase")
                || effective_base.ends_with("SimpleTestCase")
                || effective_base.ends_with("LiveServerTestCase")
            {
                is_unittest_subclass = true;
                let is_explicit_unittest = effective_base.starts_with("unittest.")
                    || (!self.imports_django && self.unittest_testcase_aliases.contains(&raw_base));
                let is_simple_testcase = effective_base == "SimpleTestCase"
                    || effective_base.ends_with(".SimpleTestCase");
                if is_simple_testcase {
                    has_bare_simple_testcase = true;
                }
                let is_explicit_django = !is_simple_testcase
                    && (effective_base.ends_with("TransactionTestCase")
                        || effective_base.ends_with("LiveServerTestCase")
                        || effective_base.ends_with("StaticLiveServerTestCase")
                        || effective_base.ends_with("APITestCase")
                        || effective_base.ends_with("APITransactionTestCase")
                        || effective_base.starts_with("django.")
                        || effective_base.starts_with("rest_framework."));
                if is_explicit_django
                    || (!is_simple_testcase && !is_explicit_unittest)
                    || (is_simple_testcase && enables_django_databases)
                {
                    is_django_testcase = true;
                }
            } else if let Some(local_base) =
                self.classes.iter().rev().find(|cls| cls.name == raw_base)
            {
                is_unittest_subclass |= local_base.direct_is_unittest;
                has_bare_simple_testcase |= local_base.is_bare_simple_testcase;
                is_django_testcase |= local_base.direct_is_django_testcase
                    || (local_base.is_bare_simple_testcase && enables_django_databases);
                for m in &local_base.markers {
                    if !class_markers.contains(m) {
                        class_markers.push(m.clone());
                    }
                }
                for uf in &local_base.usefixtures {
                    if !class_usefixtures.contains(uf) {
                        class_usefixtures.push(uf.clone());
                    }
                }
            }
        }
        if is_django_testcase {
            self.uses_django_db_module = true;
        }

        let is_test_class = self.config.matches_test_class(c.name.as_str()) || is_unittest_subclass;
        let collect_candidates = !is_test_class
            && !base_names.is_empty()
            && self.config.matches_test_filename(&self.rel_path);
        let mut candidate_tests = Vec::new();

        // Class-level statements, method decorators, and method headers execute eagerly when the
        // module is imported (`is_local = false`, `current_enclosing_symbol = None`). Only method
        // bodies execute lazily under `Some(c.name)`.
        let method_names: BTreeSet<&str> = c
            .body
            .iter()
            .filter_map(|s| match s {
                Stmt::FunctionDef(m) => Some(m.name.as_str()),
                _ => None,
            })
            .collect();
        let has_special_class_hook = method_names.iter().any(|m| {
            matches!(
                *m,
                "__init_subclass__" | "__mro_entries__" | "__new__" | "__set_name__"
            )
        });
        let bases_are_plain = c.bases().iter().all(|base| {
            let Expr::Name(n) = base else {
                return false;
            };
            let id = n.id.as_str();
            if self.nested_rebindings.contains(id) || self.namespace_bindings.contains("*") {
                return false;
            }
            if self.plain_top_classes.contains(id) {
                return true;
            }
            matches!(
                id,
                "object"
                    | "Exception"
                    | "BaseException"
                    | "dict"
                    | "list"
                    | "set"
                    | "tuple"
                    | "str"
                    | "int"
                    | "float"
                    | "bytes"
                    | "bool"
            ) && !self.top_level_bound_names.contains(id)
                && !self.namespace_bindings.contains(id)
        });
        let class_is_eager = !c.decorator_list.is_empty()
            || !c.keywords().is_empty()
            || !bases_are_plain
            || !c
                .body
                .iter()
                .all(|s| class_non_def_stmt_is_pure_lazy(s, &method_names));
        let prev_in_class_body = std::mem::replace(&mut self.in_class_body, true);
        let prev_class_depth = self.class_nesting_depth;
        self.class_nesting_depth += 1;
        let prev_class_is_eager =
            std::mem::replace(&mut self.current_class_is_eager, class_is_eager);
        let prev_class_shared_hook =
            std::mem::replace(&mut self.current_class_has_shared_hook, false);
        let prev_mod_aliases = self.loader_module_aliases.clone();
        let prev_fn_aliases = self.loader_fn_aliases.clone();
        for body_stmt in &c.body {
            match body_stmt {
                Stmt::FunctionDef(m) if is_test_class || collect_candidates => {
                    self.visit_function(
                        &m.name,
                        &m.parameters,
                        &m.decorator_list,
                        &m.body,
                        body_stmt,
                        Some(c.name.as_str()),
                        is_unittest_subclass,
                        is_django_testcase,
                        &class_markers,
                        &class_usefixtures,
                        collect_candidates.then_some(&mut candidate_tests),
                    );
                }
                _ => {
                    self.visit_stmt_deep(
                        body_stmt,
                        false,
                        false,
                        false,
                        None,
                        Some(c.name.as_str()),
                        &mut class_eager_taints,
                    );
                }
            }
        }
        self.loader_module_aliases = prev_mod_aliases;
        self.loader_fn_aliases = prev_fn_aliases;
        let has_shared_class_hook = std::mem::replace(
            &mut self.current_class_has_shared_hook,
            prev_class_shared_hook,
        );
        self.current_class_is_eager = prev_class_is_eager;
        self.class_nesting_depth = prev_class_depth;
        self.in_class_body = prev_in_class_body;
        if !class_is_eager
            && !has_special_class_hook
            && !self.redefined_top_names.contains(c.name.as_str())
            && !self.nested_rebindings.contains(c.name.as_str())
            && !self.namespace_bindings.contains("*")
        {
            self.plain_top_classes.insert(c.name.to_string());
            if !has_shared_class_hook
                && let Some(sites) = self.symbol_reflect_lines.get_mut(c.name.as_str())
            {
                sites.lazy_class = !c
                    .body
                    .iter()
                    .any(|s| matches!(s, Stmt::FunctionDef(f) if !f.decorator_list.is_empty()));
            }
        }
        self.module_taint_reasons.extend(class_eager_taints);
        self.classes.push(ClassHierarchyInfo {
            name: c.name.to_string(),
            bases: base_names,
            direct_is_unittest: is_unittest_subclass,
            direct_is_django_testcase: is_django_testcase,
            enables_django_databases,
            is_bare_simple_testcase: has_bare_simple_testcase,
            markers: class_markers,
            usefixtures: class_usefixtures,
            candidate_tests,
            has_shared_class_hook,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_function(
        &mut self,
        name: &ast::Identifier,
        args: &Parameters,
        decorators: &[Decorator],
        body: &[Stmt],
        full_stmt: &Stmt,
        class_name: Option<&str>,
        is_unittest_subclass: bool,
        is_django_testcase: bool,
        inherited_markers: &[String],
        inherited_usefixtures: &[String],
        candidate_out: Option<&mut Vec<TestNode>>,
    ) {
        let mut markers: Vec<String> = inherited_markers.to_vec();
        let mut usefixtures: Vec<String> = inherited_usefixtures.to_vec();
        let mut fixture_meta: Option<(String, bool, Option<String>)> = None;
        let mut has_hookimpl = false;
        let mut header_taints = Vec::new();

        for dec in decorators {
            let dec_expr = &dec.expression;
            extract_markers_from_expr(dec_expr, self.provenance, &mut markers);
            extract_usefixtures_from_expr(dec_expr, self.provenance, &mut usefixtures);
            if let Some(meta) =
                extract_fixture_decorator(dec_expr, self.provenance, self.nested_rebindings)
            {
                fixture_meta = Some(meta);
            }
            let dec_target = match dec_expr {
                Expr::Call(c) => c.func.as_ref(),
                other => other,
            };
            if dotted_expr_name(dec_target)
                .is_some_and(|n| n == "hookimpl" || n.ends_with(".hookimpl"))
            {
                has_hookimpl = true;
            }
            self.visit_expr(dec_expr, &mut header_taints);
        }

        let mut params = extract_param_names(args);
        for uf in usefixtures {
            if !params.contains(&uf) {
                params.push(uf);
            }
        }
        let fixture_registered_name = fixture_meta
            .as_ref()
            .and_then(|(_, _, explicit)| explicit.as_deref())
            .unwrap_or(name.as_str());
        let is_cache_reset_only = self.is_conftest && is_cache_reset_fixture_body(body);
        let is_explicit_pure_guard = self.is_conftest
            && self
                .config
                .pure_autouse_guards
                .iter()
                .any(|g| g == name.as_str() || g == fixture_registered_name);
        let is_db_conditional = self.is_conftest
            && fixture_meta.as_ref().map(|(_, a, _)| *a).unwrap_or(false)
            && (is_db_conditional_fixture_body(body, args, self.provenance)
                || is_explicit_pure_guard);

        let filter_conftest_local_imports = self.is_conftest
            && decorators.iter().all(|d| {
                is_verified_lazy_wrapper_decorator(
                    &d.expression,
                    self.provenance,
                    self.nested_rebindings,
                )
            })
            && fixture_meta
                .as_ref()
                .map(|(_, autouse, _)| !autouse || is_db_conditional || is_cache_reset_only)
                .unwrap_or(false);

        let enclosing_sym = class_name.unwrap_or(name.as_str());
        // Function/method headers (annotations, type_params, and eager expressions inside defaults)
        // execute eagerly at definition/import time with `current_enclosing_symbol = None`
        // (`module_taint_reasons`). Lazy default-parameter escapes (`def f(fn=os.path.realpath):`)
        // bind `fn` for `f`'s body rather than invoking it at import time, so they route into
        // `body_taints` with `full_stmt.range()` covering all body lines (`E.LINE` fires on body
        // lines when `f` is called, never on the `def` header line).
        let mut default_escape_taints = Vec::new();
        if let Stmt::FunctionDef(f) = full_stmt {
            self.visit_function_header_split(
                &f.parameters,
                f.returns.as_deref(),
                f.type_params.as_deref(),
                &mut header_taints,
                Some((enclosing_sym, full_stmt.range(), &mut default_escape_taints)),
            );
        }
        self.module_taint_reasons
            .extend(header_taints.iter().cloned());

        let mut fn_taints = header_taints;
        let mut body_taints = default_escape_taints;
        let body_taint_sym = match (class_name, fixture_meta.is_some()) {
            (Some(cls), true) => format!("{cls}::__fixture__::{name}"),
            _ => enclosing_sym.to_owned(),
        };
        let prev_enclosing = self
            .current_enclosing_symbol
            .replace(enclosing_sym.to_owned());
        let prev_local_fn = self.current_local_fn_name.take();
        let prev_local_bounds = self.local_bound_names.clone();
        for p in extract_param_names(args) {
            self.local_bound_names.insert(p);
        }
        for s in body {
            collect_stmt_bound_names_shallow(s, &mut self.local_bound_names);
        }
        let prev_call_origins = self.local_call_result_origins.clone();
        let prev_io_call_origins = self.local_io_call_result_origins.clone();
        let prev_call_aliases = self.local_callable_aliases.clone();
        let prev_refl_fns = self.reflective_returning_fns.clone();
        self.prescan_local_reflective_returning_fns(body);
        let prev_import_len = self.imports.len();
        let prev_explicit_refs: BTreeSet<String> = self
            .explicit_module_refs
            .iter()
            .map(|(s, _)| s.clone())
            .collect();
        let outer_path_aliases = self.path_instance_aliases();
        let prev_mod_aliases = self.loader_module_aliases.clone();
        let prev_fn_aliases = self.loader_fn_aliases.clone();
        let allow_getattr = self.can_use_unshadowed_scoped_getattr();
        let stack_may_be_inspect = self.stack_may_be_inspect_in_scope();
        let prev_scoped_reg = std::mem::replace(
            &mut self.scoped_module_registry_attrs,
            collect_scoped_module_registry_attrs(args, body, allow_getattr, stack_may_be_inspect),
        );
        let is_test_or_fixture = fixture_meta.is_some()
            || (self.config.matches_test_function(name.as_str())
                && self.config.matches_test_filename(&self.rel_path));
        let prev_gfv_out = std::mem::replace(
            &mut self.current_fixture_params_out,
            is_test_or_fixture.then(Vec::new),
        );
        let snapshot_fn_body = prev_enclosing.is_none() && self.class_nesting_depth <= 1;
        let lazy_fn_body = snapshot_fn_body
            && (class_name.is_none() || !self.current_class_is_eager)
            && decorators.iter().all(|d| {
                is_verified_lazy_wrapper_decorator(
                    &d.expression,
                    self.provenance,
                    self.nested_rebindings,
                )
            })
            && match class_name {
                None => {
                    !name.as_str().starts_with("pytest_")
                        && !is_shared_module_hook_name(name.as_str())
                }
                Some(_) => !matches!(
                    name.as_str(),
                    "__init_subclass__" | "__set_name__" | "__new__" | "__mro_entries__"
                ),
            };
        let saved_fn_qual = if snapshot_fn_body {
            let qual = match class_name {
                Some(cls) => format!("{cls}.{}", name.as_str()),
                None => name.to_string(),
            };
            Some((self.current_fn_qualname.replace(qual.clone()), qual))
        } else {
            None
        };
        let saved_dyn_flags = snapshot_fn_body.then(|| self.take_dynamic_site_flags());
        let prev_gctx_range = self.active_getattr_ctx_range.take();
        if class_name.is_some()
            && let Stmt::FunctionDef(f) = full_stmt
        {
            self.active_getattr_ctx_range = self.try_record_getattr_ctx_method(f, enclosing_sym);
        }
        let local_reads = match full_stmt {
            Stmt::FunctionDef(f) if class_name.is_none() => {
                local_path_reads(f, self.provenance, self.nested_rebindings)
            }
            _ => None,
        };
        let prev_reads = std::mem::replace(&mut self.local_path_reads, local_reads);
        let outer_assets = (lazy_fn_body
            && class_name.is_none()
            && is_test_or_fixture
            && self.provenance.binding_counts.get(name.as_str()) == Some(&1))
        .then(|| std::mem::take(&mut self.asset_path_refs));
        for s in body {
            self.visit_stmt_deep(
                s,
                true,
                is_cache_reset_only,
                filter_conftest_local_imports,
                Some(enclosing_sym),
                Some(body_taint_sym.as_str()),
                &mut body_taints,
            );
        }
        self.local_path_reads = prev_reads;
        if let Some(outer) = outer_assets {
            for path in std::mem::replace(&mut self.asset_path_refs, outer) {
                self.body_asset_refs
                    .entry(path)
                    .or_default()
                    .insert(name.to_string());
            }
        }
        if let (Some(saved), Some((prev_q, qual))) = (saved_dyn_flags, saved_fn_qual) {
            self.current_fn_qualname = prev_q;
            let body_flags = self.take_dynamic_site_flags();
            self.restore_dynamic_site_flags(saved);
            self.record_fn_dynamic_site_flags(&qual, body_flags, lazy_fn_body);
        }
        self.active_getattr_ctx_range = prev_gctx_range;
        if let Some(gfv_params) =
            std::mem::replace(&mut self.current_fixture_params_out, prev_gfv_out)
        {
            for gfv in gfv_params {
                if !params.contains(&gfv) {
                    params.push(gfv);
                }
            }
        }
        self.scoped_module_registry_attrs = prev_scoped_reg;
        self.loader_module_aliases = prev_mod_aliases;
        self.loader_fn_aliases = prev_fn_aliases;
        self.restore_local_path_instance_aliases(body, &outer_path_aliases);
        self.reflective_returning_fns = prev_refl_fns;
        self.local_callable_aliases = prev_call_aliases;
        self.local_io_call_result_origins = prev_io_call_origins;
        self.local_call_result_origins = prev_call_origins;
        self.local_bound_names = prev_local_bounds;
        self.current_local_fn_name = prev_local_fn;
        self.current_enclosing_symbol = prev_enclosing;
        for r in &body_taints {
            if !fn_taints.contains(r) {
                fn_taints.push(r.clone());
            }
        }

        let mut local_import_targets = Vec::new();
        for imp in &self.imports[prev_import_len..] {
            let dots = ".".repeat(imp.level);
            if let Some(ref m) = imp.module {
                let base = format!("{dots}{m}");
                local_import_targets.push(base.clone());
                for n in &imp.names {
                    if n != "*" && !n.is_empty() {
                        local_import_targets.push(format!("{base}.{n}"));
                    }
                }
            } else {
                for n in &imp.names {
                    if n != "*" && !n.is_empty() {
                        local_import_targets.push(format!("{dots}{n}"));
                    }
                }
            }
        }
        for (sref, _) in &self.explicit_module_refs {
            if !prev_explicit_refs.contains(sref) && !local_import_targets.contains(sref) {
                local_import_targets.push(sref.clone());
            }
        }

        if let Some((scope, autouse, explicit_name)) = fixture_meta {
            markers.sort();
            markers.dedup();
            fn_taints.sort();
            fn_taints.dedup();
            let mut fx_refs = BTreeSet::new();
            collect_stmt_name_refs(full_stmt, &mut fx_refs);
            fx_refs.remove(name.as_str());
            let has_deferred_teardown = fixture_stmt_has_deferred_teardown(
                full_stmt,
                &params,
                self.provenance,
                self.nested_rebindings,
            );
            self.fixtures.push(FixtureDef {
                name: explicit_name.unwrap_or_else(|| name.to_string()),
                def_name: enclosing_sym.to_owned(),
                method_name: name.to_string(),
                class_name: class_name.map(ToOwned::to_owned),
                scope,
                autouse,
                params,
                markers,
                taint_reasons: fn_taints,
                uses_checkout_location: false,
                referenced_names: fx_refs,
                is_db_conditional,
                is_cache_reset_only,
                has_deferred_teardown,
                local_import_targets,
            });
            return;
        }

        if class_name.is_some() && is_shared_class_hook_name(name.as_str()) {
            self.current_class_has_shared_hook = true;
        }
        if class_name.is_none() && is_shared_module_hook_name(name.as_str()) {
            self.has_shared_module_hook = true;
        }
        if class_name.is_none()
            && (name.starts_with("pytest_")
                || has_hookimpl
                || is_shared_module_hook_name(name.as_str())
                || matches!(name.as_str(), "setup_function" | "teardown_function"))
        {
            self.hook_symbols.insert(name.to_string());
        }

        let is_test_name = self.config.matches_test_function(name.as_str());
        let is_in_test_file = self.config.matches_test_filename(&self.rel_path);

        if is_test_name && is_in_test_file {
            let nodeid = match class_name {
                Some(cls) => format!("{}::{}::{}", self.rel_path, cls, name),
                None => format!("{}::{}", self.rel_path, name),
            };

            let uses_django_db = is_django_testcase
                || markers.iter().any(|m| m == "django_db")
                || params.iter().any(|p| DB_FIXTURES.contains(&p.as_str()));
            let uses_django_client_or_url = params
                .iter()
                .any(|p| matches!(p.as_str(), "client" | "admin_client" | "rf" | "live_server"))
                || self.uses_django_client_or_url;
            let uses_django_admin = params
                .iter()
                .any(|p| matches!(p.as_str(), "admin_client" | "admin_user"))
                || self.uses_django_admin;

            if uses_django_db && candidate_out.is_none() {
                self.uses_django_db_module = true;
            }

            if let Some(cls) = class_name
                && fn_taints.iter().any(|t| t == INTERNAL_CHECKOUT_LOC_TAG)
            {
                self.symbol_taint_reasons
                    .entry(cls.to_owned())
                    .or_default()
                    .insert(INTERNAL_CHECKOUT_LOC_TAG.to_owned());
            }
            let sym_hash = compute_stmt_ast_hash(full_stmt, self.source);
            let test_node = TestNode {
                nodeid,
                file_path: self.rel_path.clone(),
                symbol_name: name.to_string(),
                class_name: class_name.map(ToOwned::to_owned),
                markers,
                fixture_params: params,
                is_unittest_subclass,
                uses_django_db,
                uses_django_client_or_url,
                uses_django_admin,
                ast_hash: sym_hash,
                taint_reasons: fn_taints,
                uses_checkout_location: false,
            };
            if let Some(cands) = candidate_out {
                cands.push(test_node);
            } else {
                self.tests.push(test_node);
            }
        } else if !body_taints.is_empty() {
            self.symbol_taint_reasons
                .entry(enclosing_sym.to_owned())
                .or_default()
                .extend(body_taints);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_stmt_deep(
        &mut self,
        stmt: &Stmt,
        is_local: bool,
        is_cache_reset_only: bool,
        in_fixture_scope_filtered: bool,
        enclosing_symbol: Option<&str>,
        body_target_symbol: Option<&str>,
        taints: &mut Vec<String>,
    ) {
        let prev_range = self.current_reflect_range;
        self.current_reflect_range = if matches!(
            stmt,
            Stmt::FunctionDef(_)
                | Stmt::ClassDef(_)
                | Stmt::For(_)
                | Stmt::While(_)
                | Stmt::If(_)
                | Stmt::With(_)
                | Stmt::Try(_)
                | Stmt::Match(_)
        ) {
            None
        } else {
            Some(stmt.range())
        };
        self.visit_stmt_deep_inner(
            stmt,
            is_local,
            is_cache_reset_only,
            in_fixture_scope_filtered,
            enclosing_symbol,
            body_target_symbol,
            taints,
        );
        self.current_reflect_range = prev_range;
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_stmt_deep_inner(
        &mut self,
        stmt: &Stmt,
        is_local: bool,
        is_cache_reset_only: bool,
        in_fixture_scope_filtered: bool,
        enclosing_symbol: Option<&str>,
        body_target_symbol: Option<&str>,
        taints: &mut Vec<String>,
    ) {
        let mut bound_names = BTreeSet::new();
        collect_stmt_bound_names_shallow(stmt, &mut bound_names);
        if bound_names
            .iter()
            .any(|name| is_shadowable_constant_reflection_builtin(name))
        {
            self.uses_unresolved_namespace = true;
        }
        match stmt {
            Stmt::Import(imp) => {
                self.record_loader_import(imp);
                for alias in &imp.names {
                    let full = alias.name.as_str();
                    let bound = alias
                        .asname
                        .as_ref()
                        .map(|a| a.as_str())
                        .unwrap_or_else(|| full.split('.').next().unwrap_or(full));
                    if !bound.is_empty() {
                        self.imported_module_bindings.insert(bound.to_owned());
                    }
                    if is_checkout_location_module(full) {
                        push_checkout_loc_tag(taints);
                    }
                }
                let names: Vec<String> = imp.names.iter().map(|a| a.name.to_string()).collect();
                let aliases = extract_import_from_aliases(&imp.names);
                self.check_import_signals(None, &names);
                self.imports.push(ImportRef {
                    module: None,
                    names,
                    level: 0,
                    is_local,
                    is_whole_module: true,
                    is_wildcard: false,
                    is_cache_reset_only,
                    in_fixture_scope_filtered,
                    enclosing_symbol: enclosing_symbol.map(ToOwned::to_owned),
                    aliases,
                });
            }
            Stmt::ImportFrom(imp) => {
                self.record_loader_import_from(imp);
                if let Some(mod_name) = imp.module.as_ref().map(|m| m.as_str())
                    && is_checkout_location_module(mod_name)
                {
                    push_checkout_loc_tag(taints);
                }
                for alias in &imp.names {
                    let orig = alias.name.as_str();
                    if orig != "*" {
                        let bound = alias.asname.as_ref().map(|a| a.as_str()).unwrap_or(orig);
                        if !bound.is_empty() {
                            self.imported_symbol_bindings.insert(bound.to_owned());
                        }
                    }
                    if is_checkout_location_name(orig)
                        || (imp.module.as_deref() == Some("sys") && (orig == "path" || orig == "*"))
                        || (matches!(
                            imp.module.as_deref(),
                            Some("os" | "posix" | "nt" | "os.path" | "posixpath" | "ntpath")
                        ) && orig == "*")
                    {
                        push_checkout_loc_tag(taints);
                    }
                    if imp.level == 0
                        && imp.module.as_deref() == Some("sys")
                        && (orig == "*" || is_interpreter_location_attr(orig))
                    {
                        self.push_taint_unique(taints, INTERPRETER_LOCATION_TAINT.to_owned());
                    }
                    if orig == "reverse" || orig == "reverse_lazy" {
                        let bound = alias.asname.as_ref().map(|a| a.as_str()).unwrap_or(orig);
                        if !bound.is_empty() {
                            self.django_reverse_aliases.insert(bound.to_owned());
                        }
                    }
                }
                let module = imp.module.as_ref().map(|m| m.to_string());
                if module.as_deref() == Some("django.core.management") {
                    for alias in &imp.names {
                        if alias.name.as_str() == "call_command" {
                            let bound = alias
                                .asname
                                .as_ref()
                                .map(|a| a.as_str())
                                .unwrap_or("call_command");
                            self.django_call_command_aliases.insert(bound.to_owned());
                        }
                    }
                }
                let names: Vec<String> = imp.names.iter().map(|a| a.name.to_string()).collect();
                let aliases = extract_import_from_aliases(&imp.names);
                if !is_local {
                    if self.in_class_body {
                        if import_from_binds_any(&names, &aliases, is_shared_class_hook_name) {
                            self.current_class_has_shared_hook = true;
                        }
                    } else if import_from_binds_any(&names, &aliases, is_shared_module_hook_name) {
                        self.has_shared_module_hook = true;
                        for bound in import_from_bound_names(&names, &aliases) {
                            if is_shared_module_hook_name(bound) {
                                self.hook_symbols.insert(bound.to_owned());
                            }
                        }
                    }
                }
                let is_wildcard = names.iter().any(|n| n == "*");
                let level = imp.level as usize;
                self.check_import_signals(module.as_deref(), &names);
                self.imports.push(ImportRef {
                    module,
                    names,
                    level,
                    is_local,
                    is_whole_module: false,
                    is_wildcard,
                    is_cache_reset_only,
                    in_fixture_scope_filtered,
                    enclosing_symbol: enclosing_symbol.map(ToOwned::to_owned),
                    aliases,
                });
            }
            Stmt::FunctionDef(f) => {
                let mut cond_fixture_meta: Option<(String, bool, Option<String>)> = None;
                let mut cond_markers = Vec::new();
                let mut cond_usefixtures = Vec::new();
                let mut cond_header_taints = Vec::new();
                for d in &f.decorator_list {
                    if !is_local {
                        extract_markers_from_expr(
                            &d.expression,
                            self.provenance,
                            &mut cond_markers,
                        );
                        extract_usefixtures_from_expr(
                            &d.expression,
                            self.provenance,
                            &mut cond_usefixtures,
                        );
                        if let Some(meta) = extract_fixture_decorator(
                            &d.expression,
                            self.provenance,
                            self.nested_rebindings,
                        ) {
                            cond_fixture_meta = Some(meta);
                        }
                    }
                    self.current_reflect_range = Some(d.expression.range());
                    if cond_fixture_meta.is_some() || !is_local {
                        let start_len = cond_header_taints.len();
                        self.visit_expr(&d.expression, &mut cond_header_taints);
                        for r in &cond_header_taints[start_len..] {
                            if !taints.contains(r) {
                                taints.push(r.clone());
                            }
                        }
                    } else {
                        self.visit_expr(&d.expression, taints);
                    }
                }
                if !is_local && cond_fixture_meta.is_none() {
                    if self.in_class_body && is_shared_class_hook_name(f.name.as_str()) {
                        self.current_class_has_shared_hook = true;
                    } else if !self.in_class_body && is_shared_module_hook_name(f.name.as_str()) {
                        self.has_shared_module_hook = true;
                        self.hook_symbols.insert(f.name.to_string());
                    }
                }
                let body_enclosing = if is_local {
                    enclosing_symbol
                } else {
                    body_target_symbol
                };
                let mut default_escape_taints = Vec::new();
                let split_sym = body_enclosing.unwrap_or(f.name.as_str());
                self.current_reflect_range = Some(f.range());
                if is_local {
                    self.visit_function_header_split(
                        &f.parameters,
                        f.returns.as_deref(),
                        f.type_params.as_deref(),
                        taints,
                        body_enclosing.map(|s| (s, f.range(), &mut default_escape_taints)),
                    );
                    for r in default_escape_taints.drain(..) {
                        if !taints.contains(&r) {
                            taints.push(r);
                        }
                    }
                } else {
                    let start_len = cond_header_taints.len();
                    self.visit_function_header_split(
                        &f.parameters,
                        f.returns.as_deref(),
                        f.type_params.as_deref(),
                        &mut cond_header_taints,
                        Some((split_sym, f.range(), &mut default_escape_taints)),
                    );
                    for r in &cond_header_taints[start_len..] {
                        if !taints.contains(r) {
                            taints.push(r.clone());
                        }
                    }
                }
                self.current_reflect_range = None;
                let fn_enclosing = if is_local {
                    body_enclosing
                } else {
                    Some(split_sym)
                };
                let prev_enclosing = self.current_enclosing_symbol.clone();
                self.current_enclosing_symbol = fn_enclosing.map(ToOwned::to_owned);
                let prev_local_fn = if is_local {
                    self.current_local_fn_name.replace(f.name.to_string())
                } else {
                    self.current_local_fn_name.take()
                };
                let prev_local_bounds = self.local_bound_names.clone();
                for p in extract_param_names(&f.parameters) {
                    self.local_bound_names.insert(p);
                }
                for s in &f.body {
                    collect_stmt_bound_names_shallow(s, &mut self.local_bound_names);
                }
                let prev_call_origins = self.local_call_result_origins.clone();
                let prev_io_call_origins = self.local_io_call_result_origins.clone();
                let prev_call_aliases = self.local_callable_aliases.clone();
                let prev_refl_fns = self.reflective_returning_fns.clone();
                self.prescan_local_reflective_returning_fns(&f.body);
                let prev_import_len = self.imports.len();
                let prev_explicit_refs: BTreeSet<String> = if cond_fixture_meta.is_some() {
                    self.explicit_module_refs
                        .iter()
                        .map(|(s, _)| s.clone())
                        .collect()
                } else {
                    BTreeSet::new()
                };
                let outer_path_aliases = self.path_instance_aliases();
                let prev_mod_aliases = self.loader_module_aliases.clone();
                let prev_fn_aliases = self.loader_fn_aliases.clone();
                let allow_getattr = !is_local && self.can_use_unshadowed_scoped_getattr();
                let stack_may_be_inspect = is_local || self.stack_may_be_inspect_in_scope();
                let prev_scoped_reg = std::mem::replace(
                    &mut self.scoped_module_registry_attrs,
                    collect_scoped_module_registry_attrs(
                        &f.parameters,
                        &f.body,
                        allow_getattr,
                        stack_may_be_inspect,
                    ),
                );
                let mut local_fn_became_reflective = false;
                if is_local {
                    for s in &f.body {
                        self.visit_stmt_deep(
                            s,
                            true,
                            is_cache_reset_only,
                            in_fixture_scope_filtered,
                            fn_enclosing,
                            fn_enclosing,
                            taints,
                        );
                    }
                    local_fn_became_reflective =
                        self.reflective_returning_fns.contains(f.name.as_str());
                } else {
                    let prev_gfv_out = std::mem::replace(
                        &mut self.current_fixture_params_out,
                        cond_fixture_meta.is_some().then(Vec::new),
                    );
                    let mut lazy_taints = default_escape_taints;
                    let fn_body_qual = if prev_enclosing.is_none() && self.class_nesting_depth <= 1
                    {
                        if self.in_class_body {
                            body_target_symbol.map(|cls| format!("{cls}.{}", f.name.as_str()))
                        } else {
                            Some(f.name.to_string())
                        }
                    } else {
                        None
                    };
                    let is_static_lazy_method = fn_body_qual.is_some()
                        && self.in_class_body
                        && !self.current_class_is_eager
                        && !matches!(
                            f.name.as_str(),
                            "__init_subclass__" | "__set_name__" | "__new__" | "__mro_entries__"
                        )
                        && f.decorator_list.iter().all(|d| {
                            is_verified_lazy_wrapper_decorator(
                                &d.expression,
                                self.provenance,
                                self.nested_rebindings,
                            )
                        });
                    let prev_fn_qual = fn_body_qual
                        .as_ref()
                        .map(|q| self.current_fn_qualname.replace(q.clone()));
                    let saved_dyn_flags = fn_body_qual
                        .as_ref()
                        .map(|_| self.take_dynamic_site_flags());
                    let prev_gctx_range = self.active_getattr_ctx_range.take();
                    if self.in_class_body
                        && let Some(top_sym) = fn_enclosing
                    {
                        self.active_getattr_ctx_range =
                            self.try_record_getattr_ctx_method(f, top_sym);
                    }
                    for s in &f.body {
                        self.visit_stmt_deep(
                            s,
                            true,
                            is_cache_reset_only,
                            in_fixture_scope_filtered,
                            fn_enclosing,
                            fn_enclosing,
                            &mut lazy_taints,
                        );
                    }
                    if let Some(prev_q) = prev_fn_qual {
                        self.current_fn_qualname = prev_q;
                    }
                    if let (Some(saved), Some(qual)) = (saved_dyn_flags, fn_body_qual) {
                        let body_flags = self.take_dynamic_site_flags();
                        self.restore_dynamic_site_flags(saved);
                        self.record_fn_dynamic_site_flags(&qual, body_flags, is_static_lazy_method);
                    }
                    self.active_getattr_ctx_range = prev_gctx_range;
                    let cond_gfv_params =
                        std::mem::replace(&mut self.current_fixture_params_out, prev_gfv_out);
                    if let Some((scope, autouse, explicit_name)) = cond_fixture_meta {
                        let mut params = extract_param_names(&f.parameters);
                        for uf in cond_usefixtures {
                            if !params.contains(&uf) {
                                params.push(uf);
                            }
                        }
                        if let Some(gfv_params) = cond_gfv_params {
                            for gfv in gfv_params {
                                if !params.contains(&gfv) {
                                    params.push(gfv);
                                }
                            }
                        }
                        let mut fn_taints = cond_header_taints;
                        for r in &lazy_taints {
                            if !fn_taints.contains(r) {
                                fn_taints.push(r.clone());
                            }
                        }
                        fn_taints.sort();
                        fn_taints.dedup();
                        cond_markers.sort();
                        cond_markers.dedup();
                        let mut local_import_targets = Vec::new();
                        for imp in &self.imports[prev_import_len..] {
                            let dots = ".".repeat(imp.level);
                            if let Some(ref m) = imp.module {
                                let base = format!("{dots}{m}");
                                local_import_targets.push(base.clone());
                                for n in &imp.names {
                                    if n != "*" && !n.is_empty() {
                                        local_import_targets.push(format!("{base}.{n}"));
                                    }
                                }
                            } else {
                                for n in &imp.names {
                                    if n != "*" && !n.is_empty() {
                                        local_import_targets.push(format!("{dots}{n}"));
                                    }
                                }
                            }
                        }
                        for (sref, _) in &self.explicit_module_refs {
                            if !prev_explicit_refs.contains(sref)
                                && !local_import_targets.contains(sref)
                            {
                                local_import_targets.push(sref.clone());
                            }
                        }
                        let mut fx_refs = BTreeSet::new();
                        collect_stmt_name_refs(stmt, &mut fx_refs);
                        fx_refs.remove(f.name.as_str());
                        let fx_reg_name = explicit_name.as_deref().unwrap_or(f.name.as_str());
                        let fx_cache_reset =
                            self.is_conftest && is_cache_reset_fixture_body(&f.body);
                        let fx_pure_guard = self.is_conftest
                            && self
                                .config
                                .pure_autouse_guards
                                .iter()
                                .any(|g| g == f.name.as_str() || g == fx_reg_name);
                        let fx_db_cond = self.is_conftest
                            && autouse
                            && (is_db_conditional_fixture_body(
                                &f.body,
                                &f.parameters,
                                self.provenance,
                            ) || fx_pure_guard);
                        let has_deferred_teardown = fixture_stmt_has_deferred_teardown(
                            stmt,
                            &params,
                            self.provenance,
                            self.nested_rebindings,
                        );
                        self.fixtures.push(FixtureDef {
                            name: explicit_name.unwrap_or_else(|| f.name.to_string()),
                            def_name: split_sym.to_owned(),
                            method_name: f.name.to_string(),
                            class_name: self
                                .in_class_body
                                .then(|| body_target_symbol.map(ToOwned::to_owned))
                                .flatten(),
                            scope,
                            autouse,
                            params,
                            markers: cond_markers,
                            taint_reasons: fn_taints,
                            uses_checkout_location: false,
                            referenced_names: fx_refs,
                            is_db_conditional: fx_db_cond,
                            is_cache_reset_only: fx_cache_reset,
                            has_deferred_teardown,
                            local_import_targets,
                        });
                    }
                    if !lazy_taints.is_empty() {
                        self.symbol_taint_reasons
                            .entry(split_sym.to_owned())
                            .or_default()
                            .extend(lazy_taints);
                    }
                }
                self.scoped_module_registry_attrs = prev_scoped_reg;
                self.loader_module_aliases = prev_mod_aliases;
                self.loader_fn_aliases = prev_fn_aliases;
                self.restore_local_path_instance_aliases(&f.body, &outer_path_aliases);
                self.reflective_returning_fns = prev_refl_fns;
                if local_fn_became_reflective
                    || (!is_local
                        && self
                            .top_level_reflective_returning
                            .contains(f.name.as_str()))
                {
                    self.reflective_returning_fns.insert(f.name.to_string());
                }
                self.local_callable_aliases = prev_call_aliases;
                self.local_io_call_result_origins = prev_io_call_origins;
                self.local_call_result_origins = prev_call_origins;
                self.local_bound_names = prev_local_bounds;
                self.current_local_fn_name = prev_local_fn;
                self.current_enclosing_symbol = prev_enclosing;
            }
            Stmt::ClassDef(c) => {
                self.current_reflect_range = Some(c.range());
                self.visit_type_params(c.type_params.as_deref(), taints);
                for keyword in c.keywords() {
                    self.current_reflect_range = Some(keyword.value.range());
                    self.visit_expr(&keyword.value, taints);
                }
                for d in &c.decorator_list {
                    self.current_reflect_range = Some(d.expression.range());
                    self.visit_expr(&d.expression, taints);
                }
                for b in c.bases() {
                    self.current_reflect_range = Some(b.range());
                    self.visit_expr(b, taints);
                }
                self.current_reflect_range = None;
                let cls_target = if is_local {
                    body_target_symbol
                } else {
                    Some(body_target_symbol.unwrap_or(c.name.as_str()))
                };
                let prev_in_class_body = std::mem::replace(&mut self.in_class_body, true);
                let prev_class_depth = self.class_nesting_depth;
                self.class_nesting_depth += 1;
                let prev_class_is_eager = std::mem::replace(&mut self.current_class_is_eager, true);
                let prev_class_shared_hook =
                    std::mem::replace(&mut self.current_class_has_shared_hook, false);
                let prev_mod_aliases = self.loader_module_aliases.clone();
                let prev_fn_aliases = self.loader_fn_aliases.clone();
                let prev_scoped_reg = std::mem::take(&mut self.scoped_module_registry_attrs);
                for s in &c.body {
                    self.visit_stmt_deep(
                        s,
                        is_local,
                        is_cache_reset_only,
                        in_fixture_scope_filtered,
                        enclosing_symbol,
                        cls_target,
                        taints,
                    );
                }
                self.scoped_module_registry_attrs = prev_scoped_reg;
                self.loader_module_aliases = prev_mod_aliases;
                self.loader_fn_aliases = prev_fn_aliases;
                self.current_class_has_shared_hook = prev_class_shared_hook;
                self.current_class_is_eager = prev_class_is_eager;
                self.class_nesting_depth = prev_class_depth;
                self.in_class_body = prev_in_class_body;
            }
            Stmt::Return(r) => {
                if let Some(v) = &r.value {
                    if self.is_dynamic_reflective_expr_or_alias(v) {
                        if let Some(local_fn) = self.current_local_fn_name.clone() {
                            self.reflective_returning_fns.insert(local_fn);
                        } else if !self.in_class_body
                            && let Some(sym) = self.current_enclosing_symbol.clone()
                        {
                            self.reflective_returning_fns.insert(sym.clone());
                            self.top_level_reflective_returning.insert(sym);
                        }
                    } else if self.current_local_fn_name.is_none()
                        && !self.in_class_body
                        && let Some(sym) = self.current_enclosing_symbol.clone()
                    {
                        let origins = self.resolve_call_result_origins(v);
                        if !origins.is_empty() {
                            self.forwarded_return_callees
                                .entry(sym)
                                .or_default()
                                .extend(origins);
                        }
                    }
                    self.push_escaped_module_expr_taint_inner(v, taints, false);
                    self.visit_expr(v, taints);
                }
            }
            Stmt::Delete(d) => {
                for t in &d.targets {
                    if let Expr::Name(n) = t {
                        if is_local {
                            self.loader_fn_aliases.remove(n.id.as_str());
                            self.loader_module_aliases.remove(n.id.as_str());
                        }
                    } else {
                        self.visit_expr(t, taints);
                    }
                }
            }
            Stmt::Assign(a) => {
                let taint_start = taints.len();
                let tracked_loader_alias =
                    self.record_loader_assign(&a.targets, &a.value, is_local);
                if !tracked_loader_alias
                    && is_local
                    && a.targets.len() == 1
                    && let Expr::Name(n) = &a.targets[0]
                    && let Some((mod_key, attrs, read_only)) = self
                        .scoped_module_registry_attrs
                        .get(n.id.as_str())
                        .cloned()
                    && let Some((reg_base, rhs_key)) =
                        extract_literal_module_registry_lookup(&a.value)
                    && rhs_key == mod_key
                {
                    let is_http_client_module = matches!(
                        rhs_key,
                        "requests" | "httpx" | "aiohttp" | "urllib.request" | "http.client"
                    );
                    let safe_readonly_net_exc = read_only
                        && is_http_client_module
                        && !attrs.is_empty()
                        && attrs.iter().all(|attr| {
                            let top = attr.split('.').next().unwrap_or(attr.as_str());
                            matches!(
                                top,
                                "exceptions"
                                    | "HTTPError"
                                    | "RequestException"
                                    | "ConnectionError"
                                    | "Timeout"
                                    | "URLError"
                                    | "HTTPException"
                            )
                        });
                    self.record_literal_module_registry_value_side_effects_inner(
                        rhs_key,
                        !safe_readonly_net_exc,
                        taints,
                    );
                    self.uses_unresolved_namespace = true;
                    for attr in attrs {
                        self.explicit_module_refs.insert((
                            format!("{mod_key}:{attr}"),
                            self.current_enclosing_symbol.clone(),
                        ));
                    }
                    self.visit_callee_or_attr_base(reg_base, taints);
                    return;
                }
                for t in &a.targets {
                    if !is_local {
                        self.record_shared_hook_target_binding(t);
                    }
                    let is_name = matches!(t, Expr::Name(_));
                    if self.in_class_body || !is_local || !is_name {
                        self.push_escaped_module_expr_taint(&a.value, taints);
                    }
                    if !is_name {
                        self.record_non_name_reflective_target(t, &a.value);
                        self.visit_expr(t, taints);
                    }
                }
                if !tracked_loader_alias {
                    self.visit_expr(&a.value, taints);
                }
                // Escape tracking and the ordinary name visit can both flag the
                // same load. Tag only this assignment's deduplicated reason.
                if self.current_type_export == Some(a.range)
                    && let [Expr::Name(target)] = a.targets.as_slice()
                    && let Some(reason) = taints[taint_start..]
                        .iter_mut()
                        .find(|reason| reason.as_str() == "call:reflect.eval")
                {
                    *reason = format!("{TYPE_EXPORT_TAINT_PREFIX}{}", target.id);
                }
            }
            Stmt::AugAssign(a) => {
                if !matches!(a.target.as_ref(), Expr::Name(_)) {
                    self.visit_expr(&a.target, taints);
                }
                self.push_escaped_module_expr_taint(&a.value, taints);
                self.visit_expr(&a.value, taints);
            }
            Stmt::AnnAssign(a) => {
                let prev_type_ctx = self.in_type_annotation_or_check;
                self.in_type_annotation_or_check = true;
                self.visit_expr(&a.annotation, taints);
                self.in_type_annotation_or_check = prev_type_ctx;
                let tracked_loader_alias = a.value.as_ref().is_some_and(|v| {
                    self.record_loader_assign(std::slice::from_ref(a.target.as_ref()), v, is_local)
                });
                if !is_local {
                    self.record_shared_hook_target_binding(&a.target);
                }
                let is_name = matches!(a.target.as_ref(), Expr::Name(_));
                if (self.in_class_body || !is_local || !is_name)
                    && let Some(v) = &a.value
                {
                    self.push_escaped_module_expr_taint(v, taints);
                }
                if !is_name {
                    if let Some(v) = &a.value {
                        self.record_non_name_reflective_target(&a.target, v);
                    }
                    self.visit_expr(&a.target, taints);
                }
                if !tracked_loader_alias && let Some(v) = &a.value {
                    self.visit_expr(v, taints);
                }
            }
            Stmt::For(f) => {
                if self.is_dynamic_reflective_expr_or_alias(&f.iter) {
                    self.tag_target_names_reflective(&f.target);
                }
                self.current_reflect_range = Some(f.target.range());
                self.visit_expr(&f.target, taints);
                self.current_reflect_range = Some(f.iter.range());
                self.visit_expr(&f.iter, taints);
                self.current_reflect_range = None;
                for s in &f.body {
                    self.visit_stmt_deep(
                        s,
                        is_local,
                        is_cache_reset_only,
                        in_fixture_scope_filtered,
                        enclosing_symbol,
                        body_target_symbol,
                        taints,
                    );
                }
                for s in &f.orelse {
                    self.visit_stmt_deep(
                        s,
                        is_local,
                        is_cache_reset_only,
                        in_fixture_scope_filtered,
                        enclosing_symbol,
                        body_target_symbol,
                        taints,
                    );
                }
            }
            Stmt::While(w) => {
                self.current_reflect_range = Some(w.test.range());
                self.visit_expr(&w.test, taints);
                self.current_reflect_range = None;
                for s in &w.body {
                    self.visit_stmt_deep(
                        s,
                        is_local,
                        is_cache_reset_only,
                        in_fixture_scope_filtered,
                        enclosing_symbol,
                        body_target_symbol,
                        taints,
                    );
                }
                for s in &w.orelse {
                    self.visit_stmt_deep(
                        s,
                        is_local,
                        is_cache_reset_only,
                        in_fixture_scope_filtered,
                        enclosing_symbol,
                        body_target_symbol,
                        taints,
                    );
                }
            }
            Stmt::If(i) => {
                let mut visit_if_branch = |test: Option<&Expr>, body: &[Stmt]| {
                    if let Some(t) = test {
                        self.current_reflect_range = Some(t.range());
                        self.visit_expr(t, taints);
                        self.current_reflect_range = None;
                    }
                    // Only treat `if TYPE_CHECKING:` / `if <typing_alias>.TYPE_CHECKING:` as
                    // non-executing when provenance proves it comes from unmodified `typing` or
                    // `typing_extensions` strictly at module scope (never inside a function or class
                    // body, where locals or metaclass `__prepare__` mappings can inject bindings).
                    let is_type_checking = !is_local
                        && !self.in_class_body
                        && test.is_some_and(|t| {
                            is_strictly_verified_type_checking(
                                t,
                                self.provenance,
                                self.nested_rebindings,
                            )
                        });
                    let is_dunder_main = !is_local
                        && !self.in_class_body
                        && test.is_some_and(|t| {
                            is_verified_dunder_main_body_guard(t, self.provenance)
                        })
                        && !self.nested_rebindings.contains("__name__")
                        && !self.namespace_bindings.contains("*");
                    if is_type_checking {
                        collect_type_checking_imports(body, &mut self.type_checking_imports);
                    } else if is_dunder_main {
                        // Condition `test` was already visited above with real `taints`; the body
                        // never runs on module import, so suppress import-time taints, dynamic
                        // exec/import flags, and reflective namespace flags inside it while still
                        // recording static imports for script-graph completeness.
                        let mut ignored_main_taints = Vec::new();
                        let saved_dyn_exec = self.uses_dynamic_file_exec;
                        let saved_asset_io = self.uses_unresolvable_asset_io;
                        let saved_audited_io = self.uses_unresolvable_audited_asset_io;
                        let saved_existence_io = self.uses_unresolvable_existence_asset_io;
                        let saved_lexical_io = self.uses_unresolvable_lexical_asset_io;
                        let saved_any_dyn = self.any_dynamic_flags;
                        let saved_non_lazy_dyn = self.non_lazy_fn_dynamic_flags;
                        let saved_fn_dyn_sites = self.fn_dynamic_sites.clone();
                        let saved_sym_dyn_imp = self.symbol_dynamic_import.clone();
                        let saved_sym_dyn_exec = self.symbol_dynamic_file_exec.clone();
                        let saved_sym_content_io = self.symbol_content_asset_io.clone();
                        let saved_sym_audited_io = self.symbol_audited_asset_io.clone();
                        let saved_sym_existence_io = self.symbol_existence_asset_io.clone();
                        let saved_dyn_import = self.uses_unresolvable_dynamic_import;
                        let saved_dyn_reasons = self.dynamic_import_reasons.clone();
                        let saved_unresolved_ns = self.uses_unresolved_namespace;
                        let saved_sym_unresolved_ns = self.symbol_unresolved_namespace.clone();
                        let saved_reflect_lines = self.symbol_reflect_lines.clone();
                        let saved_reflect_inc = self.symbol_reflect_lines_incomplete.clone();
                        let saved_gctx_lines = self.symbol_getattr_ctx_lines.clone();
                        let saved_prefix_lines = self.interpreter_prefix_lines.clone();
                        let saved_sym_taints = self.symbol_taint_reasons.clone();
                        let saved_lazy_def = self.has_lazy_default_escape;
                        let saved_mod_sig = self.module_calls_signature_introspection;
                        let saved_sym_sig = self.symbol_signature_introspection.clone();
                        let saved_bare_os = self.has_bare_os_escape;
                        let saved_mod_bare_os = self.module_bare_os_escape;
                        let saved_sym_bare_os = self.symbol_bare_os_escape.clone();
                        let saved_top_bare_os = self.top_level_bare_os_escape;
                        let saved_fn_bare_os = self.fn_bare_os_escape.clone();
                        let saved_mod_esc_dyn = self.module_escaped_dyn_reflect;
                        let saved_sym_esc_dyn = self.symbol_escaped_dyn_reflect.clone();
                        let saved_top_esc_dyn = self.top_level_escaped_dyn_reflect;
                        let saved_fn_esc_dyn = self.fn_escaped_dyn_reflect.clone();
                        let saved_field_reads = self.dataclass_field_read_lines.clone();
                        let saved_invoked_ret_len = self.invoked_return_callees.len();
                        let saved_fixtures_len = self.fixtures.len();
                        let saved_hook_symbols = self.hook_symbols.clone();
                        let saved_shared_mod_hook = self.has_shared_module_hook;
                        let saved_class_shared_hook = self.current_class_has_shared_hook;
                        for s in body {
                            self.visit_stmt_deep(
                                s,
                                is_local,
                                is_cache_reset_only,
                                in_fixture_scope_filtered,
                                enclosing_symbol,
                                body_target_symbol,
                                &mut ignored_main_taints,
                            );
                        }
                        self.uses_dynamic_file_exec = saved_dyn_exec;
                        self.uses_unresolvable_asset_io = saved_asset_io;
                        self.uses_unresolvable_audited_asset_io = saved_audited_io;
                        self.uses_unresolvable_existence_asset_io = saved_existence_io;
                        self.uses_unresolvable_lexical_asset_io = saved_lexical_io;
                        self.any_dynamic_flags = saved_any_dyn;
                        self.non_lazy_fn_dynamic_flags = saved_non_lazy_dyn;
                        self.fn_dynamic_sites = saved_fn_dyn_sites;
                        self.symbol_dynamic_import = saved_sym_dyn_imp;
                        self.symbol_dynamic_file_exec = saved_sym_dyn_exec;
                        self.symbol_content_asset_io = saved_sym_content_io;
                        self.symbol_audited_asset_io = saved_sym_audited_io;
                        self.symbol_existence_asset_io = saved_sym_existence_io;
                        self.uses_unresolvable_dynamic_import = saved_dyn_import;
                        self.dynamic_import_reasons = saved_dyn_reasons;
                        self.uses_unresolved_namespace = saved_unresolved_ns;
                        self.symbol_unresolved_namespace = saved_sym_unresolved_ns;
                        self.symbol_reflect_lines = saved_reflect_lines;
                        self.symbol_reflect_lines_incomplete = saved_reflect_inc;
                        self.symbol_getattr_ctx_lines = saved_gctx_lines;
                        self.interpreter_prefix_lines = saved_prefix_lines;
                        self.symbol_taint_reasons = saved_sym_taints;
                        self.has_lazy_default_escape = saved_lazy_def;
                        self.module_calls_signature_introspection = saved_mod_sig;
                        self.symbol_signature_introspection = saved_sym_sig;
                        self.has_bare_os_escape = saved_bare_os;
                        self.module_bare_os_escape = saved_mod_bare_os;
                        self.symbol_bare_os_escape = saved_sym_bare_os;
                        self.top_level_bare_os_escape = saved_top_bare_os;
                        self.fn_bare_os_escape = saved_fn_bare_os;
                        self.module_escaped_dyn_reflect = saved_mod_esc_dyn;
                        self.symbol_escaped_dyn_reflect = saved_sym_esc_dyn;
                        self.top_level_escaped_dyn_reflect = saved_top_esc_dyn;
                        self.fn_escaped_dyn_reflect = saved_fn_esc_dyn;
                        self.dataclass_field_read_lines = saved_field_reads;
                        self.invoked_return_callees.truncate(saved_invoked_ret_len);
                        self.fixtures.truncate(saved_fixtures_len);
                        self.hook_symbols = saved_hook_symbols;
                        self.has_shared_module_hook = saved_shared_mod_hook;
                        self.current_class_has_shared_hook = saved_class_shared_hook;
                    } else {
                        for s in body {
                            self.visit_stmt_deep(
                                s,
                                is_local,
                                is_cache_reset_only,
                                in_fixture_scope_filtered,
                                enclosing_symbol,
                                body_target_symbol,
                                taints,
                            );
                        }
                    }
                };
                visit_if_branch(Some(&i.test), &i.body);
                for clause in &i.elif_else_clauses {
                    visit_if_branch(clause.test.as_ref(), &clause.body);
                }
            }
            Stmt::With(w) => {
                for item in &w.items {
                    self.current_reflect_range = Some(item.context_expr.range());
                    self.visit_expr(&item.context_expr, taints);
                    if let Some(target) = &item.optional_vars {
                        self.current_reflect_range = Some(target.range());
                        self.visit_expr(target, taints);
                    }
                }
                self.current_reflect_range = None;
                for s in &w.body {
                    self.visit_stmt_deep(
                        s,
                        is_local,
                        is_cache_reset_only,
                        in_fixture_scope_filtered,
                        enclosing_symbol,
                        body_target_symbol,
                        taints,
                    );
                }
            }
            Stmt::Try(t) => {
                for s in &t.body {
                    self.visit_stmt_deep(
                        s,
                        is_local,
                        is_cache_reset_only,
                        in_fixture_scope_filtered,
                        enclosing_symbol,
                        body_target_symbol,
                        taints,
                    );
                }
                for h in &t.handlers {
                    let ExceptHandler::ExceptHandler(eh) = h;
                    if let Some(exception) = &eh.type_ {
                        self.current_reflect_range = Some(exception.range());
                        self.visit_expr(exception, taints);
                        self.current_reflect_range = None;
                    }
                    if eh.name.as_ref().is_some_and(|name| {
                        is_shadowable_constant_reflection_builtin(name.as_str())
                    }) {
                        self.uses_unresolved_namespace = true;
                    }
                    for s in &eh.body {
                        self.visit_stmt_deep(
                            s,
                            is_local,
                            is_cache_reset_only,
                            in_fixture_scope_filtered,
                            enclosing_symbol,
                            body_target_symbol,
                            taints,
                        );
                    }
                }
                for s in &t.orelse {
                    self.visit_stmt_deep(
                        s,
                        is_local,
                        is_cache_reset_only,
                        in_fixture_scope_filtered,
                        enclosing_symbol,
                        body_target_symbol,
                        taints,
                    );
                }
                for s in &t.finalbody {
                    self.visit_stmt_deep(
                        s,
                        is_local,
                        is_cache_reset_only,
                        in_fixture_scope_filtered,
                        enclosing_symbol,
                        body_target_symbol,
                        taints,
                    );
                }
            }
            Stmt::Match(m) => {
                self.current_reflect_range = Some(m.subject.range());
                self.visit_expr(&m.subject, taints);
                for case in &m.cases {
                    let mut namespace_binding = false;
                    self.current_reflect_range = Some(case.pattern.range());
                    walk_pattern_parts(
                        &case.pattern,
                        &mut |expr| self.visit_expr(expr, taints),
                        &mut |name| {
                            namespace_binding |= is_shadowable_constant_reflection_builtin(name)
                        },
                    );
                    self.uses_unresolved_namespace |= namespace_binding;
                    if let Some(g) = &case.guard {
                        self.current_reflect_range = Some(g.range());
                        self.visit_expr(g, taints);
                    }
                    self.current_reflect_range = None;
                    for s in &case.body {
                        self.visit_stmt_deep(
                            s,
                            is_local,
                            is_cache_reset_only,
                            in_fixture_scope_filtered,
                            enclosing_symbol,
                            body_target_symbol,
                            taints,
                        );
                    }
                }
            }
            Stmt::Raise(r) => {
                if let Some(e) = &r.exc {
                    self.visit_expr(e, taints);
                }
                if let Some(c) = &r.cause {
                    self.visit_expr(c, taints);
                }
            }
            Stmt::Assert(a) => {
                self.visit_expr(&a.test, taints);
                if let Some(m) = &a.msg {
                    self.visit_expr(m, taints);
                }
            }
            Stmt::Expr(e) => self.visit_expr(&e.value, taints),
            Stmt::TypeAlias(ta) => {
                self.visit_expr(&ta.name, taints);
                self.visit_type_params(ta.type_params.as_deref(), taints);
                self.visit_expr(&ta.value, taints);
            }
            Stmt::Global(_)
            | Stmt::Nonlocal(_)
            | Stmt::Pass(_)
            | Stmt::Break(_)
            | Stmt::Continue(_)
            | Stmt::IpyEscapeCommand(_) => {}
        }
    }

    fn visit_type_params(&mut self, params: Option<&ast::TypeParams>, taints: &mut Vec<String>) {
        for param in type_params_slice(params) {
            match param {
                ast::TypeParam::TypeVar(var) => {
                    self.uses_unresolved_namespace |=
                        is_shadowable_constant_reflection_builtin(var.name.as_str());
                    if let Some(bound) = &var.bound {
                        self.visit_expr(bound, taints);
                    }
                    if let Some(default) = &var.default {
                        self.visit_expr(default, taints);
                    }
                }
                ast::TypeParam::ParamSpec(var) => {
                    self.uses_unresolved_namespace |=
                        is_shadowable_constant_reflection_builtin(var.name.as_str());
                    if let Some(default) = &var.default {
                        self.visit_expr(default, taints);
                    }
                }
                ast::TypeParam::TypeVarTuple(var) => {
                    self.uses_unresolved_namespace |=
                        is_shadowable_constant_reflection_builtin(var.name.as_str());
                    if let Some(default) = &var.default {
                        self.visit_expr(default, taints);
                    }
                }
            }
        }
    }

    fn visit_function_header(
        &mut self,
        args: &Parameters,
        returns: Option<&Expr>,
        params: Option<&ast::TypeParams>,
        taints: &mut Vec<String>,
    ) {
        self.visit_function_header_split(args, returns, params, taints, None);
    }

    fn visit_function_header_split(
        &mut self,
        args: &Parameters,
        returns: Option<&Expr>,
        params: Option<&ast::TypeParams>,
        header_taints: &mut Vec<String>,
        mut default_escape_target: Option<(&str, ruff_text_size::TextRange, &mut Vec<String>)>,
    ) {
        if extract_param_names(args)
            .iter()
            .any(|name| is_shadowable_constant_reflection_builtin(name))
        {
            self.uses_unresolved_namespace = true;
        }
        for arg in args
            .posonlyargs
            .iter()
            .chain(&args.args)
            .chain(&args.kwonlyargs)
        {
            if let Some(annotation) = &arg.parameter.annotation {
                let prev_type_ctx = self.in_type_annotation_or_check;
                self.in_type_annotation_or_check = true;
                self.visit_expr(annotation, header_taints);
                self.in_type_annotation_or_check = prev_type_ctx;
            }
            if let Some(default) = &arg.default {
                if let Some((sym, fn_range, ref mut default_taints)) = default_escape_target {
                    let prev_sym = self.current_enclosing_symbol.replace(sym.to_owned());
                    let prev_range = self.current_reflect_range.replace(fn_range);
                    let prev_in_cls = std::mem::replace(&mut self.in_class_body, false);
                    let before_len = default_taints.len();
                    self.push_escaped_module_expr_taint(default, default_taints);
                    if default_taints.len() > before_len {
                        self.has_lazy_default_escape = true;
                    }
                    self.in_class_body = prev_in_cls;
                    self.current_reflect_range = prev_range;
                    self.current_enclosing_symbol = prev_sym;
                } else {
                    self.push_escaped_module_expr_taint(default, header_taints);
                }
                let prev_range = self.current_reflect_range.replace(default.range());
                self.visit_expr(default, header_taints);
                self.current_reflect_range = prev_range;
            }
        }
        for arg in args.vararg.iter().chain(args.kwarg.iter()) {
            self.uses_unresolved_namespace |=
                is_shadowable_constant_reflection_builtin(arg.name.as_str());
            if let Some(annotation) = &arg.annotation {
                let prev_type_ctx = self.in_type_annotation_or_check;
                self.in_type_annotation_or_check = true;
                self.visit_expr(annotation, header_taints);
                self.in_type_annotation_or_check = prev_type_ctx;
            }
        }
        if let Some(returns) = returns {
            let prev_type_ctx = self.in_type_annotation_or_check;
            self.in_type_annotation_or_check = true;
            self.visit_expr(returns, header_taints);
            self.in_type_annotation_or_check = prev_type_ctx;
        }
        self.visit_type_params(params, header_taints);
    }

    fn visit_interpolated_elements(
        &mut self,
        elements: &[ast::InterpolatedStringElement],
        taints: &mut Vec<String>,
    ) {
        for elem in elements {
            match elem {
                ast::InterpolatedStringElement::Literal(lit) => {
                    self.inspect_string_literal(&lit.value);
                }
                ast::InterpolatedStringElement::Interpolation(interp) => {
                    self.visit_expr(&interp.expression, taints);
                    if let Some(ref spec) = interp.format_spec {
                        self.visit_interpolated_elements(&spec.elements, taints);
                    }
                }
            }
        }
    }

    fn visit_expr(&mut self, expr: &Expr, taints: &mut Vec<String>) {
        let is_resolved_direct_io = std::mem::take(&mut self.in_resolved_reflected_io_callee);
        let is_safe_sig_call = std::mem::take(&mut self.in_safe_sig_call);
        if let Some(key) = self.extract_any_constant_namespace_key(expr) {
            if let Some(tag) = opaque_exec_taint_for_attr(key) {
                self.uses_dynamic_file_exec = true;
                self.uses_unresolved_namespace = true;
                self.dynamic_import_reasons
                    .insert(format!("namespace.{key}"));
                self.push_taint_unique(taints, tag.to_owned());
            } else if key == "compile"
                && self
                    .expand_literal_getattr_bases(key)
                    .iter()
                    .any(|b| b == "builtins.compile")
            {
                self.uses_dynamic_file_exec = true;
                self.uses_unresolved_namespace = true;
                self.dynamic_import_reasons
                    .insert("namespace.compile".to_owned());
                self.push_taint_unique(taints, "call:reflect.compile".to_owned());
            } else {
                for b in self.expand_literal_getattr_bases(key) {
                    match b.as_str() {
                        "builtins.eval" => {
                            self.uses_dynamic_file_exec = true;
                            self.dynamic_import_reasons
                                .insert("namespace.builtins.eval".to_owned());
                            self.push_taint_unique(taints, "call:reflect.eval".to_owned());
                        }
                        "builtins.exec" => {
                            self.uses_dynamic_file_exec = true;
                            self.dynamic_import_reasons
                                .insert("namespace.builtins.exec".to_owned());
                            self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                        }
                        "builtins.compile" => {
                            self.uses_dynamic_file_exec = true;
                            self.dynamic_import_reasons
                                .insert("namespace.builtins.compile".to_owned());
                            self.push_taint_unique(taints, "call:reflect.compile".to_owned());
                        }
                        _ => {}
                    }
                }
            }
            let key_bases = self.expand_literal_getattr_bases(key);
            if is_annotation_evaluator(key)
                || key_bases
                    .iter()
                    .any(|b| is_unconditional_annotation_evaluator_callee(b))
                || (!is_safe_sig_call
                    && key_bases
                        .iter()
                        .any(|b| is_conditional_annotation_evaluator_callee(b)))
            {
                self.uses_unresolvable_dynamic_import = true;
                self.uses_unresolved_namespace = true;
                self.dynamic_import_reasons
                    .insert(format!("eval_annotations:namespace.{key}"));
                if is_unconditional_annotation_evaluator_attr(key)
                    || key_bases
                        .iter()
                        .any(|b| is_unconditional_annotation_evaluator_callee(b))
                    || (!is_safe_sig_call
                        && (key == "get_annotations"
                            || key_bases
                                .iter()
                                .any(|b| is_conditional_annotation_evaluator_callee(b))))
                {
                    self.push_taint_unique(taints, "call:reflect.eval".to_owned());
                }
            }
            if !is_resolved_direct_io && self.namespace_key_is_io_reader(key) {
                self.uses_unresolvable_asset_io = true;
                self.uses_unresolved_namespace = true;
                self.dynamic_import_reasons
                    .insert(format!("reflected_io:namespace.{key}"));
                self.push_namespace_key_metadata_taints(key, taints);
            }
            if !is_resolved_direct_io
                && self.expr_bases_push_reflective_taints(key, true, true, taints)
            {
                self.uses_unresolved_namespace = true;
            }
            if self.expr_bases_include_sys(key) {
                self.uses_unresolvable_dynamic_import = true;
                self.uses_unresolved_namespace = true;
                self.dynamic_import_reasons
                    .insert(format!("module_registry:namespace.{key}"));
            }
        }
        if let Some((builtin, key)) = constant_namespace_lookup(expr)
            && !self.namespace_bindings.contains(builtin)
            && !self.namespace_bindings.contains("*")
            && self.namespace_bindings.contains(key)
        {
            // The name-reference visitor records `key`. Do not visit the namespace
            // producer as an escaped value; a .get() default still executes normally.
            if let Expr::Call(call) = expr {
                for default in call.arguments.args.iter().skip(1) {
                    self.visit_expr(default, taints);
                }
            }
            return;
        }
        match expr {
            Expr::Call(call) => {
                let call_args = &call.arguments.args;
                let call_keywords = &call.arguments.keywords;
                // Direct constant-key lookups on `sys.modules` (and aliased `<sys>.modules`):
                // `.get("pkg.mod"[, default])`, `.pop("pkg.mod"[, default])`, and
                // `.setdefault("pkg.mod"[, default])`. Resolve to that exact module ref without
                // firing global `module_registry:sys.modules` fanout; computed keys, `sys` /
                // loader modules, keywords, starred args, and escaping references fall through.
                if let Expr::Attribute(meth) = call.func.as_ref()
                    && matches!(meth.attr.as_str(), "get" | "pop" | "setdefault")
                    && let Some(reg_base) = module_registry_attr_base(&meth.value)
                    && call_keywords.is_empty()
                    && (1..=2).contains(&call_args.len())
                    && !call_args.iter().any(|a| matches!(a, Expr::Starred(_)))
                    && let Some(key) = expr_as_str(&call_args[0])
                {
                    self.record_literal_module_registry_value_side_effects(key, taints);
                    if is_exact_module_registry_value_key(key) {
                        self.uses_unresolved_namespace = true;
                        self.explicit_module_refs
                            .insert((key.to_owned(), self.current_enclosing_symbol.clone()));
                        self.visit_callee_or_attr_base(reg_base, taints);
                        if let Some(default_arg) = call_args.get(1) {
                            self.visit_expr(default_arg, taints);
                        }
                        return;
                    }
                }
                let raw_callee = dotted_expr_name(&call.func).unwrap_or_default();
                let canonical_loader_callee = self.resolve_loader_callee(&raw_callee);
                let callee = canonical_loader_callee
                    .as_deref()
                    .unwrap_or(raw_callee.as_str());

                // Unshadowed `getattr(obj, "CONST"[, default])` (and strictly verified
                // `builtins.getattr(...)` / aliased `import builtins as b; b.getattr(...)`)
                // performs the exact same attribute lookup as `obj.CONST`; handle all namespace,
                // reflective-dunder, source-introspection, checkout-location, dynamic-loader,
                // static call/network/exec, env, pytest, and Django checks without setting
                // `uses_unresolved_namespace` for benign literal attributes.
                let literal_getattr_attr: Option<&str> =
                    self.extract_unshadowed_literal_getattr(call);
                if let Some(attr_name) = literal_getattr_attr {
                    let is_audited_request_ctx = attr_name == "request"
                        && self.active_getattr_ctx_range == Some(call.range());
                    if is_audited_request_ctx {
                        self.active_getattr_ctx_range = None;
                    }
                    self.apply_literal_getattr_effects(
                        &call_args[0],
                        attr_name,
                        call_args.len() == 3,
                        is_resolved_direct_io,
                        is_safe_sig_call,
                        is_audited_request_ctx,
                        taints,
                    );
                } else if self.is_builtin_getattr_callee(&call.func) {
                    if (2..=3).contains(&call_args.len())
                        && call_keywords.is_empty()
                        && !call_args.iter().any(|a| matches!(a, Expr::Starred(_)))
                        && let Some(attr_name) = expr_as_str(&call_args[1])
                    {
                        // Preserve static `call:*` / `network:*` / loader / source-reader /
                        // reflected-I/O signals even when `getattr` is shadowed or a `builtins`
                        // alias was disqualified.
                        self.apply_literal_getattr_effects(
                            &call_args[0],
                            attr_name,
                            call_args.len() == 3,
                            is_resolved_direct_io,
                            is_safe_sig_call,
                            false,
                            taints,
                        );
                    } else if let Some(first_raw) = call_args.first().and_then(dotted_expr_name) {
                        if self.expr_bases_include_sys(&first_raw) {
                            self.uses_unresolvable_dynamic_import = true;
                            self.dynamic_import_reasons
                                .insert("module_registry:getattr(sys)".to_owned());
                        }
                        if let Some(io_mod) = self.expr_bases_first_io_module(&first_raw) {
                            self.uses_unresolvable_asset_io = true;
                            self.dynamic_import_reasons
                                .insert(format!("reflected_io:getattr({io_mod})"));
                        }
                        self.expr_bases_push_reflective_taints(&first_raw, false, false, taints);
                    }
                }
                let all_arg_exprs = || {
                    call_args
                        .iter()
                        .chain(call_keywords.iter().map(|kw| &kw.value))
                };
                let call_has_sys_arg = all_arg_exprs()
                    .filter_map(dotted_expr_name)
                    .any(|raw| self.expr_bases_include_sys(&raw));
                let call_io_mod_arg = all_arg_exprs()
                    .filter_map(dotted_expr_name)
                    .find_map(|raw| self.expr_bases_first_io_module(&raw));
                let is_literal_getattr_args = (2..=3).contains(&call_args.len())
                    && call_keywords.is_empty()
                    && !call_args.iter().any(|a| matches!(a, Expr::Starred(_)))
                    && expr_as_str(&call_args[1]).is_some();
                if let Some(refl_kind) = self.resolve_sys_reflective_callee(&call.func) {
                    if refl_kind == "operator.attrgetter" {
                        for arg in call_args {
                            if let Some(s) = expr_as_str(arg) {
                                if s.split('.').any(|seg| {
                                    matches!(seg, "modules" | "__dict__" | "__getattribute__")
                                }) {
                                    self.uses_unresolvable_dynamic_import = true;
                                    self.dynamic_import_reasons
                                        .insert("module_registry:attrgetter".to_owned());
                                }
                                if s.split('.').any(|seg| {
                                    is_unambiguous_reflected_io_attr(seg)
                                        || matches!(
                                            seg,
                                            "exists"
                                                | "read_text"
                                                | "read_binary"
                                                | "__dict__"
                                                | "__getattribute__"
                                        )
                                }) {
                                    self.uses_unresolvable_asset_io = true;
                                    self.dynamic_import_reasons
                                        .insert("reflected_io:attrgetter".to_owned());
                                }
                                for seg in s.split('.') {
                                    if matches!(seg, "__builtins__" | "f_builtins") {
                                        self.push_taint_unique(
                                            taints,
                                            "call:reflect.builtins".to_owned(),
                                        );
                                    }
                                    if matches!(seg, "__defaults__" | "__kwdefaults__") {
                                        self.uses_unresolved_namespace = true;
                                        self.uses_unresolvable_asset_io = true;
                                        self.dynamic_import_reasons
                                            .insert(format!("reflected_io:attrgetter.{seg}"));
                                        self.push_taint_unique(
                                            taints,
                                            "call:reflect.defaults".to_owned(),
                                        );
                                    }
                                    if matches!(
                                        seg,
                                        "signature"
                                            | "getfullargspec"
                                            | "getargspec"
                                            | "getcallargs"
                                            | "from_callable"
                                    ) {
                                        self.record_signature_introspection();
                                    }
                                    if is_annotation_evaluator(seg)
                                        || matches!(seg, "signature" | "from_callable")
                                    {
                                        self.uses_unresolvable_dynamic_import = true;
                                        self.uses_unresolved_namespace = true;
                                        self.dynamic_import_reasons
                                            .insert(format!("eval_annotations:attrgetter.{seg}"));
                                        self.push_taint_unique(
                                            taints,
                                            "call:reflect.eval".to_owned(),
                                        );
                                    }
                                    if let Some(tag) = opaque_exec_taint_for_attr(seg) {
                                        self.uses_dynamic_file_exec = true;
                                        self.uses_unresolved_namespace = true;
                                        self.dynamic_import_reasons
                                            .insert(format!("attrgetter.{seg}"));
                                        self.push_taint_unique(taints, tag.to_owned());
                                    }
                                    if is_unaudited_fs_metadata_attr(seg) || seg == "exists" {
                                        self.push_taint_unique(
                                            taints,
                                            format!("call:reflect.fs.{seg}"),
                                        );
                                    }
                                    if is_unaudited_exec_attr(seg) {
                                        self.push_taint_unique(
                                            taints,
                                            format!("call:getattr.{seg}"),
                                        );
                                        self.uses_dynamic_file_exec = true;
                                        self.uses_unresolved_namespace = true;
                                        self.dynamic_import_reasons
                                            .insert(format!("attrgetter.{seg}"));
                                    }
                                }
                            }
                        }
                    } else if refl_kind == "operator.methodcaller" {
                        if let Some(s) = call_args.first().and_then(expr_as_str) {
                            if matches!(s, "modules" | "__dict__" | "__getattribute__") {
                                self.uses_unresolvable_dynamic_import = true;
                                self.dynamic_import_reasons
                                    .insert("module_registry:methodcaller".to_owned());
                            }
                            if is_unambiguous_reflected_io_attr(s)
                                || matches!(
                                    s,
                                    "exists"
                                        | "read_text"
                                        | "read_binary"
                                        | "__dict__"
                                        | "__getattribute__"
                                )
                                || (s == "walk"
                                    && (call_args.len() > 1 || !call_keywords.is_empty()))
                            {
                                self.uses_unresolvable_asset_io = true;
                                self.dynamic_import_reasons
                                    .insert("reflected_io:methodcaller".to_owned());
                            }
                            if is_unaudited_fs_metadata_attr(s) || s == "exists" {
                                self.push_taint_unique(taints, format!("call:reflect.fs.{s}"));
                            }
                            if matches!(s, "__builtins__" | "f_builtins") {
                                self.push_taint_unique(taints, "call:reflect.builtins".to_owned());
                            }
                            if matches!(s, "__defaults__" | "__kwdefaults__") {
                                self.uses_unresolved_namespace = true;
                                self.uses_unresolvable_asset_io = true;
                                self.dynamic_import_reasons
                                    .insert(format!("reflected_io:methodcaller.{s}"));
                                self.push_taint_unique(taints, "call:reflect.defaults".to_owned());
                            }
                            if matches!(
                                s,
                                "signature"
                                    | "getfullargspec"
                                    | "getargspec"
                                    | "getcallargs"
                                    | "from_callable"
                            ) {
                                self.record_signature_introspection();
                            }
                            let mc_may_eval = sig_call_may_eval_annotations(call_keywords)
                                || call_args
                                    .iter()
                                    .skip(1)
                                    .any(|a| matches!(a, Expr::Starred(_)));
                            if is_annotation_evaluator(s)
                                || (matches!(s, "signature" | "from_callable") && mc_may_eval)
                            {
                                self.uses_unresolvable_dynamic_import = true;
                                self.uses_unresolved_namespace = true;
                                self.dynamic_import_reasons
                                    .insert(format!("eval_annotations:methodcaller.{s}"));
                                if is_unconditional_annotation_evaluator_attr(s) || mc_may_eval {
                                    self.push_taint_unique(taints, "call:reflect.eval".to_owned());
                                }
                            }
                            if matches!(s, "__setattr__" | "__delattr__")
                                && call_args.get(1).and_then(expr_as_str) == Some("__code__")
                            {
                                self.uses_dynamic_file_exec = true;
                                self.uses_unresolved_namespace = true;
                                self.dynamic_import_reasons
                                    .insert(format!("mutate:methodcaller.{s}.__code__"));
                                self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                            }
                            if let Some(tag) = opaque_exec_taint_for_attr(s) {
                                self.uses_dynamic_file_exec = true;
                                self.uses_unresolved_namespace = true;
                                self.dynamic_import_reasons
                                    .insert(format!("methodcaller.{s}"));
                                self.push_taint_unique(taints, tag.to_owned());
                            }
                            if is_unaudited_exec_attr(s) {
                                self.push_taint_unique(taints, format!("call:getattr.{s}"));
                                self.uses_dynamic_file_exec = true;
                                self.uses_unresolved_namespace = true;
                                self.dynamic_import_reasons
                                    .insert(format!("methodcaller.{s}"));
                            }
                        }
                    } else if refl_kind != "builtins.getattr" || literal_getattr_attr.is_none() {
                        let short = refl_kind.rsplit('.').next().unwrap_or(refl_kind);
                        if call_has_sys_arg {
                            self.uses_unresolvable_dynamic_import = true;
                            self.dynamic_import_reasons
                                .insert(format!("module_registry:{short}(sys)"));
                        }
                        if !(refl_kind == "builtins.getattr" && is_literal_getattr_args) {
                            if let Some(io_mod) = call_io_mod_arg.as_deref() {
                                self.uses_unresolvable_asset_io = true;
                                self.dynamic_import_reasons
                                    .insert(format!("reflected_io:{short}({io_mod})"));
                            }
                            let include_builtins = refl_kind != "builtins.getattr";
                            for raw in all_arg_exprs().filter_map(dotted_expr_name) {
                                self.expr_bases_push_reflective_taints(
                                    &raw,
                                    false,
                                    include_builtins,
                                    taints,
                                );
                            }
                            let lit_refl_attr = match refl_kind {
                                "inspect.getattr_static" => call_args
                                    .get(1)
                                    .or_else(|| {
                                        call_keywords
                                            .iter()
                                            .find(|kw| kw.arg.as_deref() == Some("attr"))
                                            .map(|kw| &kw.value)
                                    })
                                    .and_then(expr_as_str),
                                "object.__getattribute__" => if call_args.len() >= 2 {
                                    call_args.get(1)
                                } else {
                                    call_args.first()
                                }
                                .and_then(expr_as_str),
                                _ => None,
                            };
                            if let Some(attr) = lit_refl_attr {
                                self.record_reflected_literal_io_or_metadata_attr(
                                    short,
                                    attr,
                                    call_io_mod_arg.is_some(),
                                    taints,
                                );
                            }
                        }
                    }
                } else if let Expr::Call(inner) = unwrap_named_expr(call.func.as_ref())
                    && let Some(inner_kind) = self.resolve_sys_reflective_callee(&inner.func)
                    && matches!(inner_kind, "operator.attrgetter" | "operator.methodcaller")
                {
                    let short = inner_kind.rsplit('.').next().unwrap_or(inner_kind);
                    if call_has_sys_arg {
                        self.uses_unresolvable_dynamic_import = true;
                        self.dynamic_import_reasons
                            .insert(format!("module_registry:{short}(sys)"));
                    }
                    if let Some(io_mod) = call_io_mod_arg.as_deref() {
                        self.uses_unresolvable_asset_io = true;
                        self.dynamic_import_reasons
                            .insert(format!("reflected_io:{short}({io_mod})"));
                    }
                    for raw in all_arg_exprs().filter_map(dotted_expr_name) {
                        self.expr_bases_push_reflective_taints(&raw, false, true, taints);
                    }
                }

                // Synthesize and extract asset arguments passed through immediate reflective
                // calls such as `getattr(io, "open")("VERSION")`, `getattr(pathlib, "Path")("VERSION")`,
                // `getattr(os, "listdir")("data")`, or `globals()["open"]("VERSION")`. Retain
                // conservative off-closure asset invalidation when path arguments are dynamic,
                // starred, missing, or when a dynamic `getattr(expr, var)(arg, ...)` is invoked.
                let mut resolved_reflected_io_callee = false;
                if let Expr::Call(inner) = unwrap_named_expr(call.func.as_ref())
                    && self.is_builtin_getattr_callee(&inner.func)
                {
                    if let Some((inner_base, attr_name)) = self.extract_literal_getattr_any(inner) {
                        resolved_reflected_io_callee = self
                            .extract_reflected_getattr_io_call(inner_base, attr_name, call, taints);
                    } else {
                        self.uses_unresolvable_asset_io = true;
                        self.dynamic_import_reasons
                            .insert("reflected_io:getattr(<dynamic>)(...)".to_owned());
                        self.push_taint_unique(taints, "call:reflect.dynamic_call".to_owned());
                    }
                } else if let Some((_, ns_key)) = constant_namespace_lookup(&call.func)
                    && self.namespace_key_is_io_reader(ns_key)
                {
                    let is_open_family = matches!(ns_key, "open" | "open_code" | "FileIO");
                    let is_pkg_resource_attr = matches!(
                        ns_key,
                        "open_text" | "open_binary" | "read_text" | "read_binary" | "get_data"
                    );
                    let mut all_literal = true;
                    let mut matched = false;
                    for cand in self.expand_literal_getattr_bases(ns_key) {
                        if is_open_family
                            && !cand
                                .rsplit_once('.')
                                .is_some_and(|(m, _)| is_path_taking_open_module(m))
                        {
                            continue;
                        }
                        if is_pkg_resource_attr && !cand.contains('.') {
                            continue;
                        }
                        let (m, lit) = extract_io_call_asset_paths_status(
                            &cand,
                            call,
                            None,
                            &mut self.asset_path_refs,
                        );
                        if m {
                            matched = true;
                            all_literal &= lit;
                        }
                    }
                    if !is_open_family && !is_pkg_resource_attr {
                        let synthetic = format!("_.{ns_key}");
                        let (m, lit) = extract_io_call_asset_paths_status(
                            &synthetic,
                            call,
                            None,
                            &mut self.asset_path_refs,
                        );
                        if m {
                            matched = true;
                            all_literal &= lit;
                        }
                    }
                    if matched && all_literal {
                        self.push_namespace_key_metadata_taints(ns_key, taints);
                        resolved_reflected_io_callee = true;
                    } else {
                        self.uses_unresolvable_asset_io = true;
                        self.dynamic_import_reasons
                            .insert(format!("reflected_io:namespace.{ns_key}(<dynamic>)"));
                        self.push_namespace_key_metadata_taints(ns_key, taints);
                    }
                } else if let Some(kind) = self.dynamic_reflective_lookup_kind(call.func.as_ref()) {
                    // Immediate call of a dynamic lookup such as `vars(m)[k](path)`,
                    // `m.__dict__[k](path)`, `m.__getattribute__(k)(path)`,
                    // `inspect.getattr_static(m, k)(path)`, `attrgetter(k)(m)(path)`,
                    // `methodcaller(k, ...)(m)`, `box[0](path)`, or `get_reader(m, k)(path)`.
                    // Skip uninvoked `attrgetter(k)(m)` (it only returns the attribute; chaining
                    // `attrgetter(k)(m)(...)` or assigning `r = attrgetter(k)(m); r(...)` IS caught).
                    let is_uninvoked_attrgetter = kind == "attrgetter"
                        && matches!(
                            unwrap_named_expr(call.func.as_ref()),
                            Expr::Call(inner)
                                if self.resolve_sys_reflective_callee(&inner.func)
                                    == Some("operator.attrgetter")
                        );
                    if !is_uninvoked_attrgetter {
                        self.uses_unresolvable_asset_io = true;
                        self.dynamic_import_reasons
                            .insert(format!("reflected_io:{kind}(<dynamic>)(...)"));
                        self.push_taint_unique(taints, "call:reflect.dynamic_call".to_owned());
                    }
                } else if self.is_three_arg_exists_expr_or_alias(call.func.as_ref()) {
                    self.uses_unresolvable_asset_io = true;
                    self.uses_unresolved_namespace = true;
                    self.dynamic_import_reasons
                        .insert("reflected_io:getattr.exists_3arg(<call>)".to_owned());
                    self.push_taint_unique(taints, "call:reflect.fs.exists".to_owned());
                } else if self.is_zero_arg_dynamic_namespace_lookup(call.func.as_ref()) {
                    self.push_taint_unique(taints, "call:reflect.dynamic_call".to_owned());
                } else {
                    let invoked_origins = self.resolve_call_result_origins(call.func.as_ref());
                    for origin in invoked_origins {
                        self.record_invoked_return_callee(origin, call.range(), false);
                    }
                }

                if (raw_callee == "getattr" || raw_callee == "builtins.getattr")
                    && let Some(attr) = call_args.get(1).and_then(expr_as_str)
                    && (attr == "__doc__" || is_source_reader_name(attr))
                {
                    self.uses_source_introspection = true;
                }
                if (raw_callee == "getattr" || raw_callee == "builtins.getattr")
                    && let Some(first_dotted) = call_args.first().and_then(dotted_expr_name)
                    && let Some(canon_mod) = self.resolve_loader_module(&first_dotted)
                    && is_dynamic_import_loader_module(&canon_mod)
                {
                    self.uses_unresolvable_dynamic_import = true;
                    self.dynamic_import_reasons
                        .insert(format!("getattr:{canon_mod}"));
                }

                let handled_explicit_module_arg = extract_explicit_module_call(
                    callee,
                    call,
                    &self.current_enclosing_symbol,
                    &mut self.explicit_module_refs,
                    &mut self.pkgutil_package_refs,
                    &mut self.uses_unresolvable_dynamic_import,
                    &mut self.dynamic_import_reasons,
                );
                if is_module_probe(callee) {
                    self.has_lookup_probe = true;
                    if !handled_explicit_module_arg {
                        // A finder can answer from its own cache without importing
                        // the module or issuing a filesystem audit event.
                        self.push_taint_unique(taints, "call:reflect.module_presence".to_owned());
                    }
                }

                let io_callee = if raw_callee.is_empty() {
                    dotted_expr_name(unwrap_named_expr(call.func.as_ref())).unwrap_or_default()
                } else {
                    raw_callee.clone()
                };
                // Suppress only this constructor's directory edge. Keep all other
                // observations, including any independent reads of the same directory.
                if self
                    .local_path_reads
                    .as_ref()
                    .is_none_or(|r| r.constructor != call.range())
                {
                    extract_io_call_asset_paths(callee, call, &mut self.asset_path_refs);
                    if !io_callee.is_empty() {
                        for expanded in self.expand_literal_getattr_bases(&io_callee) {
                            if expanded != callee {
                                extract_io_call_asset_paths(
                                    &expanded,
                                    call,
                                    &mut self.asset_path_refs,
                                );
                            }
                        }
                    }
                }
                self.check_direct_dynamic_fs_metadata_call(callee, &io_callee, call, taints);

                if (callee == "call_command"
                    || callee.ends_with(".call_command")
                    || self.django_call_command_aliases.contains(callee))
                    && let Some(s) = call_args.first().and_then(expr_as_str)
                {
                    self.django_call_commands.insert(s.to_owned());
                }

                if callee == "MigrationExecutor" || callee.ends_with(".MigrationExecutor") {
                    self.uses_migration_executor = true;
                    self.uses_django_db_module = true;
                }
                if callee == "override_settings"
                    || callee.ends_with(".override_settings")
                    || callee == "modify_settings"
                    || callee.ends_with(".modify_settings")
                {
                    self.uses_django_settings = true;
                }
                // Never treat zero-arg `list.reverse()` / `xs.reverse()` as Django URL
                // resolution, while preserving bare `reverse(...)` / `reverse_lazy(...)`,
                // aliased `from ... import reverse as rev`, and any argument-bearing
                // `<obj>.reverse(...)` helper call (imported module, fixture-provided namespace,
                // or helper object), all gated on project-level `is_django_project` in `graph.rs`.
                let has_args = !call_args.is_empty() || !call_keywords.is_empty();
                if matches!(
                    callee,
                    "reverse"
                        | "reverse_lazy"
                        | "django.urls.reverse"
                        | "django.urls.reverse_lazy"
                        | "urls.reverse"
                        | "urls.reverse_lazy"
                ) || callee.ends_with(".reverse_lazy")
                    || (has_args
                        && (callee.ends_with(".reverse")
                            || self.django_reverse_aliases.contains(callee)
                            || matches!(
                                call.func.as_ref(),
                                Expr::Call(inner)
                                    if self.extract_unshadowed_literal_getattr(inner)
                                        == Some("reverse")
                            )))
                {
                    self.uses_django_client_or_url = true;
                }

                if (callee == "os.getenv"
                    || callee == "getenv"
                    || callee == "os.environ.get"
                    || callee == "environ.get")
                    && let Some(k) = call_args.first().and_then(expr_as_str)
                    && !is_sandbox_managed_env_key(k)
                {
                    self.env_vars_read.insert(k.to_owned());
                }

                if callee == "inspect.getsource"
                    || callee == "inspect.getsourcelines"
                    || is_source_reader_name(callee)
                    || callee == "ast.parse"
                    || callee == "tokenize.generate_tokens"
                {
                    self.uses_source_introspection = true;
                }

                if callee == "subprocess.run"
                    || callee == "subprocess.Popen"
                    || callee == "subprocess.check_output"
                    || callee == "subprocess.check_call"
                {
                    self.uses_dynamic_file_exec = true;
                    self.dynamic_import_reasons.insert(callee.to_owned());
                    let tag = format!("call:{callee}");
                    if !taints.contains(&tag) {
                        taints.push(tag);
                    }
                }
                // Immediate (or walrus-wrapped) dynamic calls on `builtins`
                // (`getattr(builtins, k)(...)`, `(fn := getattr(builtins, k))(...)`) can invoke
                // `eval`/`exec`/`__import__`, while non-called exception-class lookups
                // (`getattr(builtins, name, None)`) stay unpenalized.
                if let Expr::Call(inner) = unwrap_named_expr(call.func.as_ref())
                    && self.is_builtin_getattr_callee(&inner.func)
                    && self.extract_literal_getattr_any(inner).is_none()
                    && inner
                        .arguments
                        .args
                        .iter()
                        .chain(inner.arguments.keywords.iter().map(|kw| &kw.value))
                        .filter_map(dotted_expr_name)
                        .any(|r| self.expand_literal_getattr_bases(&r).contains("builtins"))
                {
                    self.push_taint_unique(taints, "call:reflect.builtins".to_owned());
                }
                if !io_callee.is_empty() {
                    if self
                        .module_import_aliases
                        .get(&io_callee)
                        .is_some_and(|s| s.contains("__pyrn_reflect__.dyn_attr"))
                    {
                        self.uses_unresolvable_asset_io = true;
                        self.dynamic_import_reasons
                            .insert("reflected_io:dyn_attr_call".to_owned());
                        self.push_taint_unique(taints, "call:reflect.dynamic_call".to_owned());
                    }
                    if self
                        .module_import_aliases
                        .get(&io_callee)
                        .is_some_and(|s| s.contains("__pyrn_reflect__.exists_3arg"))
                    {
                        self.uses_unresolvable_asset_io = true;
                        self.uses_unresolved_namespace = true;
                        self.dynamic_import_reasons
                            .insert("reflected_io:getattr.exists_3arg(<call>)".to_owned());
                        self.push_taint_unique(taints, "call:reflect.fs.exists".to_owned());
                    }
                    let expanded_bases = self.expand_literal_getattr_bases(&io_callee);
                    let sig_may_eval = sig_call_may_eval_annotations(call_keywords)
                        || call_args.iter().any(|a| matches!(a, Expr::Starred(_)));
                    for expanded in &expanded_bases {
                        if is_signature_introspection_callee(expanded) {
                            self.record_signature_introspection();
                            if sig_may_eval
                                && matches!(
                                    expanded.as_str(),
                                    "inspect.signature" | "inspect.Signature.from_callable"
                                )
                            {
                                self.uses_unresolvable_dynamic_import = true;
                                self.uses_unresolved_namespace = true;
                                self.dynamic_import_reasons
                                    .insert(format!("eval_annotations:{expanded}"));
                                self.push_taint_unique(taints, "call:reflect.eval".to_owned());
                            }
                        }
                        if matches!(expanded.as_str(), "builtins.eval" | "builtins.exec")
                            || is_unconditional_annotation_evaluator_callee(expanded)
                            || (sig_may_eval
                                && is_conditional_annotation_evaluator_callee(expanded))
                        {
                            if expanded != "builtins.eval" && expanded != "builtins.exec" {
                                self.uses_unresolvable_dynamic_import = true;
                                self.uses_unresolved_namespace = true;
                                self.dynamic_import_reasons
                                    .insert(format!("eval_annotations:{expanded}"));
                            }
                            let tag = if expanded == "builtins.exec" {
                                "call:reflect.exec"
                            } else {
                                "call:reflect.eval"
                            };
                            self.push_taint_unique(taints, tag.to_owned());
                        } else if is_opaque_code_exec_callee(expanded) {
                            self.uses_dynamic_file_exec = true;
                            self.dynamic_import_reasons.insert(expanded.clone());
                            let tag = if expanded == "builtins.compile" {
                                "call:reflect.compile"
                            } else {
                                "call:reflect.exec"
                            };
                            self.push_taint_unique(taints, tag.to_owned());
                        } else if matches!(
                            expanded.as_str(),
                            "builtins.setattr" | "builtins.delattr"
                        ) && call_args.get(1).and_then(expr_as_str) == Some("__code__")
                        {
                            self.uses_dynamic_file_exec = true;
                            self.uses_unresolved_namespace = true;
                            self.dynamic_import_reasons
                                .insert(format!("mutate:{expanded}.__code__"));
                            self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                        }
                        if expanded == "__pyrn_builtins__.dyn_attr" {
                            self.push_taint_unique(taints, "call:reflect.builtins".to_owned());
                        } else if expanded == "__pyrn_reflect__.dyn_attr" {
                            self.uses_unresolvable_asset_io = true;
                            self.dynamic_import_reasons
                                .insert("reflected_io:dyn_attr_call".to_owned());
                            self.push_taint_unique(taints, "call:reflect.dynamic_call".to_owned());
                        } else if expanded == "__pyrn_reflect__.exists_3arg" {
                            self.uses_unresolvable_asset_io = true;
                            self.uses_unresolved_namespace = true;
                            self.dynamic_import_reasons
                                .insert("reflected_io:getattr.exists_3arg(<call>)".to_owned());
                            self.push_taint_unique(taints, "call:reflect.fs.exists".to_owned());
                        } else if is_direct_unaudited_process_callee(expanded) {
                            self.push_taint_unique(taints, format!("call:{expanded}"));
                            self.uses_dynamic_file_exec = true;
                            self.dynamic_import_reasons.insert(expanded.clone());
                        } else if is_direct_network_callee(expanded) {
                            self.push_taint_unique(taints, format!("network:{expanded}"));
                        }
                    }
                }
                if matches!(callee, "setattr" | "delattr")
                    && !self.namespace_bindings.contains(callee)
                    && call_args.get(1).and_then(expr_as_str) == Some("__code__")
                {
                    self.uses_dynamic_file_exec = true;
                    self.uses_unresolved_namespace = true;
                    self.dynamic_import_reasons
                        .insert(format!("mutate:builtins.{callee}.__code__"));
                    self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                }
                if let Expr::Attribute(attr_fn) = unwrap_named_expr(call.func.as_ref()) {
                    let m_attr = attr_fn.attr.as_str();
                    if matches!(m_attr, "getfullargspec" | "getargspec" | "getcallargs") {
                        self.record_signature_introspection();
                    }
                    if is_opaque_runner_method_attr(m_attr) {
                        self.uses_dynamic_file_exec = true;
                        self.dynamic_import_reasons
                            .insert(format!("method.{m_attr}"));
                        self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                    } else if m_attr == "run"
                        && self.is_opaque_profile_or_pdb_instance(&attr_fn.value)
                    {
                        self.uses_dynamic_file_exec = true;
                        self.dynamic_import_reasons
                            .insert("profile_or_pdb.run".to_owned());
                        self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                    } else if matches!(m_attr, "__setattr__" | "__delattr__")
                        && call_args.first().and_then(expr_as_str) == Some("__code__")
                    {
                        self.uses_dynamic_file_exec = true;
                        self.uses_unresolved_namespace = true;
                        self.dynamic_import_reasons
                            .insert(format!("mutate:{m_attr}.__code__"));
                        self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                    }
                }
                if let Expr::Attribute(attr_fn) = unwrap_named_expr(call.func.as_ref())
                    && matches!(attr_fn.attr.as_str(), "get" | "pop" | "setdefault")
                    && self.is_reflective_namespace_dict_expr(&attr_fn.value)
                    && let Some(key) = call_args.first().and_then(expr_as_str)
                {
                    let known_io_recv = self.reflective_dict_has_io_module_receiver(&attr_fn.value);
                    self.record_reflected_literal_io_or_metadata_attr(
                        attr_fn.attr.as_str(),
                        key,
                        known_io_recv,
                        taints,
                    );
                }
                if let Expr::Attribute(attr_fn) = unwrap_named_expr(call.func.as_ref())
                    && matches!(attr_fn.attr.as_str(), "append" | "insert" | "setdefault")
                    && let Some(recv_dotted) = dotted_expr_name(&attr_fn.value)
                    && call_args
                        .iter()
                        .chain(call_keywords.iter().map(|kw| &kw.value))
                        .any(|arg| self.is_dynamic_reflective_expr_or_alias(arg))
                {
                    self.module_import_aliases
                        .entry(recv_dotted)
                        .or_default()
                        .insert("__pyrn_reflect__.dyn_attr".to_owned());
                }
                if callee == "subprocess.call"
                    || callee == "Popen"
                    || callee.ends_with(".Popen")
                    || callee == "os.system"
                    || callee == "os.popen"
                    || callee.starts_with("os.exec")
                    || callee.starts_with("os.spawn")
                    || callee == "pty.spawn"
                    || callee == "create_subprocess_exec"
                    || callee.ends_with(".create_subprocess_exec")
                    || callee == "create_subprocess_shell"
                    || callee.ends_with(".create_subprocess_shell")
                {
                    let tag = format!("call:{callee}");
                    if !taints.contains(&tag) {
                        taints.push(tag);
                    }
                }
                if callee == "subprocess.call"
                    || callee == "Popen"
                    || callee.ends_with(".Popen")
                    || callee == "os.system"
                    || callee == "os.popen"
                    || callee.starts_with("os.exec")
                    || callee.starts_with("os.spawn")
                    || callee == "pty.spawn"
                    || callee == "run_path"
                    || callee.ends_with(".run_path")
                    || callee == "run_module"
                    || callee.ends_with(".run_module")
                    || callee == "spec_from_file_location"
                    || callee.ends_with(".spec_from_file_location")
                    || callee == "SourceFileLoader"
                    || callee.ends_with(".SourceFileLoader")
                    || callee == "pytest.main"
                    || callee.ends_with(".runpytest")
                    || callee.ends_with(".runpytest_subprocess")
                    || callee.ends_with(".runpytest_inprocess")
                    || callee.ends_with(".runpython")
                    || callee == "exec"
                    || callee == "eval"
                    || callee == "compile"
                    || callee == "create_subprocess_exec"
                    || callee.ends_with(".create_subprocess_exec")
                    || callee == "create_subprocess_shell"
                    || callee.ends_with(".create_subprocess_shell")
                {
                    self.uses_dynamic_file_exec = true;
                    self.dynamic_import_reasons.insert(callee.to_owned());
                }
                if is_direct_network_callee(callee) {
                    self.push_taint_unique(taints, format!("network:{callee}"));
                }
                let is_safe_arg0_mod_callee = !raw_callee.is_empty()
                    && self
                        .expand_literal_getattr_bases(&raw_callee)
                        .iter()
                        .any(|c| is_non_escaping_module_arg0_callee(c));
                let is_type_check_callee = !raw_callee.is_empty()
                    && self
                        .expand_literal_getattr_bases(&raw_callee)
                        .iter()
                        .any(|c| {
                            matches!(
                                c.as_str(),
                                "isinstance"
                                    | "builtins.isinstance"
                                    | "issubclass"
                                    | "builtins.issubclass"
                            )
                        });
                let is_patch_target_kw_callee = !raw_callee.is_empty()
                    && self
                        .expand_literal_getattr_bases(&raw_callee)
                        .iter()
                        .any(|c| is_patch_target_kwarg_callee(c));
                for (idx, arg) in call_args.iter().enumerate() {
                    if idx == 0 && is_safe_arg0_mod_callee {
                        continue;
                    }
                    if idx == 1 && is_type_check_callee {
                        let prev_type_ctx = self.in_type_annotation_or_check;
                        self.in_type_annotation_or_check = true;
                        self.push_escaped_module_expr_taint(arg, taints);
                        self.in_type_annotation_or_check = prev_type_ctx;
                        continue;
                    }
                    self.push_escaped_module_expr_taint(arg, taints);
                }
                for kw in call_keywords {
                    if !(is_patch_target_kw_callee && kw.arg.as_deref() == Some("target")) {
                        self.push_escaped_module_expr_taint(&kw.value, taints);
                    }
                }

                let is_settings_or_conftest = self.is_conftest
                    || self.rel_path.ends_with("/settings.py")
                    || self.rel_path.ends_with("_settings.py")
                    || self.rel_path.ends_with("/__init__.py");
                for kw in call_keywords {
                    if let Some(ref arg_name) = kw.arg {
                        let is_lazy_cfg = matches!(arg_name.as_str(), "ROOT_URLCONF" | "BACKEND");
                        if ((!is_settings_or_conftest && is_lazy_cfg)
                            || matches!(
                                arg_name.as_str(),
                                "callable_path" | "DJANGO_SETTINGS_MODULE"
                            ))
                            && let Some(s) = expr_as_str(&kw.value)
                            && looks_like_explicit_module_ref(s)
                        {
                            self.explicit_module_refs.insert((s.to_owned(), None));
                        }
                    }
                }

                let is_logger_name_call = callee == "getLogger"
                    || callee.ends_with(".getLogger")
                    || callee == "get_logger"
                    || callee.ends_with(".get_logger");
                let is_logger_kwarg_call = callee == "at_level"
                    || callee.ends_with(".at_level")
                    || callee == "set_level"
                    || callee.ends_with(".set_level")
                    || callee == "assertLogs"
                    || callee.ends_with(".assertLogs")
                    || callee == "assertNoLogs"
                    || callee.ends_with(".assertNoLogs");
                let call_sig_may_eval = sig_call_may_eval_annotations(call_keywords)
                    || call_args.iter().any(|a| matches!(a, Expr::Starred(_)));
                if call_sig_may_eval {
                    let dyn_sig_target = match unwrap_named_expr(call.func.as_ref()) {
                        Expr::Attribute(a)
                            if matches!(
                                a.attr.as_str(),
                                "signature" | "from_callable" | "get_annotations"
                            ) =>
                        {
                            Some(a.attr.as_str())
                        }
                        Expr::Call(inner) => self
                            .extract_unshadowed_literal_getattr(inner)
                            .or_else(|| {
                                (self.is_builtin_getattr_callee(&inner.func)
                                    && (2..=3).contains(&inner.arguments.args.len())
                                    && inner.arguments.keywords.is_empty())
                                .then(|| expr_as_str(&inner.arguments.args[1]))
                                .flatten()
                            })
                            .filter(|a| {
                                matches!(*a, "signature" | "from_callable" | "get_annotations")
                            }),
                        other => self.extract_any_constant_namespace_key(other).filter(|k| {
                            matches!(*k, "signature" | "from_callable" | "get_annotations")
                        }),
                    };
                    if let Some(sig_name) = dyn_sig_target {
                        self.uses_unresolvable_dynamic_import = true;
                        self.uses_unresolved_namespace = true;
                        self.dynamic_import_reasons
                            .insert(format!("eval_annotations:{sig_name}"));
                        self.push_taint_unique(taints, "call:reflect.eval".to_owned());
                    }
                }
                if (callee == "getattr_static" || callee.ends_with(".getattr_static"))
                    && let Some(attr_name) = call_args.get(1).and_then(expr_as_str)
                {
                    if is_annotation_evaluator(attr_name)
                        || matches!(attr_name, "signature" | "from_callable")
                    {
                        self.uses_unresolvable_dynamic_import = true;
                        self.uses_unresolved_namespace = true;
                        self.dynamic_import_reasons
                            .insert(format!("eval_annotations:getattr_static.{attr_name}"));
                        self.push_taint_unique(taints, "call:reflect.eval".to_owned());
                    }
                    if let Some(tag) = opaque_exec_taint_for_attr(attr_name) {
                        self.uses_dynamic_file_exec = true;
                        self.uses_unresolved_namespace = true;
                        self.dynamic_import_reasons
                            .insert(format!("getattr_static.{attr_name}"));
                        self.push_taint_unique(taints, tag.to_owned());
                    }
                }
                let mut resolved_lit_gfv = false;
                if let Expr::Attribute(a) = call.func.as_ref()
                    && a.attr.as_str() == "getfixturevalue"
                {
                    if call_args.len() == 1
                        && call_keywords.is_empty()
                        && let Some(fx_lit) = expr_as_str(&call_args[0])
                        && !fx_lit.is_empty()
                        && let Some(ref mut out) = self.current_fixture_params_out
                    {
                        if !out.iter().any(|existing| existing == fx_lit) {
                            out.push(fx_lit.to_owned());
                        }
                    } else {
                        self.push_taint_unique(taints, "call:reflect.getfixturevalue".to_owned());
                    }
                    resolved_lit_gfv = true;
                }
                if canonical_loader_callee.is_none() && literal_getattr_attr.is_none() {
                    let prev_resolved = self.in_resolved_reflected_io_callee;
                    let prev_resolved_gfv = self.in_resolved_gfv_func;
                    let prev_safe_sig = self.in_safe_sig_call;
                    self.in_resolved_reflected_io_callee = resolved_reflected_io_callee;
                    self.in_resolved_gfv_func = resolved_lit_gfv;
                    self.in_safe_sig_call = !call_sig_may_eval;
                    self.visit_callee_or_attr_base(&call.func, taints);
                    self.in_safe_sig_call = prev_safe_sig;
                    self.in_resolved_gfv_func = prev_resolved_gfv;
                    self.in_resolved_reflected_io_callee = prev_resolved;
                }
                for (idx, arg) in call_args.iter().enumerate() {
                    if literal_getattr_attr.is_some() {
                        if idx == 0 {
                            self.visit_callee_or_attr_base(arg, taints);
                            continue;
                        }
                        if idx == 1 {
                            continue;
                        }
                    }
                    if ((is_logger_name_call && idx == 0)
                        || (handled_explicit_module_arg && idx == 0))
                        && expr_is_str_literal(arg)
                    {
                        continue;
                    }
                    if idx == 1 && is_type_check_callee {
                        let prev_type_ctx = self.in_type_annotation_or_check;
                        self.in_type_annotation_or_check = true;
                        self.visit_expr(arg, taints);
                        self.in_type_annotation_or_check = prev_type_ctx;
                        continue;
                    }
                    self.visit_expr(arg, taints);
                }
                for kw in call_keywords {
                    if ((is_logger_name_call && kw.arg.as_deref() == Some("name"))
                        || (is_logger_kwarg_call && kw.arg.as_deref() == Some("logger"))
                        || (handled_explicit_module_arg
                            && matches!(
                                kw.arg.as_deref(),
                                Some("target" | "name" | "import_name" | "obj")
                            )))
                        && expr_is_str_literal(&kw.value)
                    {
                        continue;
                    }
                    self.visit_expr(&kw.value, taints);
                }
            }
            Expr::BinOp(binop) => {
                if matches!(binop.op, Operator::Div)
                    && let Some((joined, base_expr)) = extract_path_div_chain(expr)
                {
                    let path = self
                        .local_path_reads
                        .as_ref()
                        .and_then(|r| r.leaves.get(&expr.range().start()))
                        .unwrap_or(&joined);
                    record_io_asset_path(path, &mut self.asset_path_refs);
                    // Visit only the base expression before the literal `/` chain so intermediate
                    // directory prefixes (e.g. `ROOT / "templates"` inside `ROOT / "templates" / "index.html"`)
                    // do not spuriously register whole-directory watches, while any calls or names in
                    // the base expression are still inspected.
                    self.visit_expr(base_expr, taints);
                } else {
                    self.visit_expr(&binop.left, taints);
                    self.visit_expr(&binop.right, taints);
                }
            }
            Expr::Subscript(sub) => {
                if let Some(reg_base) = module_registry_attr_base(&sub.value)
                    && let Some(key) = expr_as_str(&sub.slice)
                {
                    self.record_literal_module_registry_value_side_effects(key, taints);
                    if is_exact_module_registry_value_key(key) {
                        self.uses_unresolved_namespace = true;
                        self.explicit_module_refs
                            .insert((key.to_owned(), self.current_enclosing_symbol.clone()));
                        self.visit_callee_or_attr_base(reg_base, taints);
                        return;
                    }
                }
                let base = dotted_expr_name(&sub.value).unwrap_or_default();
                if (base == "os.environ" || base == "environ")
                    && let Some(k) = expr_as_str(&sub.slice)
                    && !is_sandbox_managed_env_key(k)
                {
                    self.env_vars_read.insert(k.to_owned());
                }
                if let Some(mod_prefix) = base.strip_suffix(".__dict__")
                    && let Some(canon_mod) = self.resolve_loader_module(mod_prefix)
                    && is_dynamic_import_loader_module(&canon_mod)
                {
                    self.uses_unresolvable_dynamic_import = true;
                    self.dynamic_import_reasons
                        .insert(format!("{canon_mod}.__dict__"));
                }
                if self.is_reflective_namespace_dict_expr(&sub.value)
                    && let Some(key) = expr_as_str(&sub.slice)
                {
                    let known_io_recv = self.reflective_dict_has_io_module_receiver(&sub.value);
                    self.record_reflected_literal_io_or_metadata_attr(
                        "dict_subscript",
                        key,
                        known_io_recv,
                        taints,
                    );
                }
                self.visit_expr(&sub.value, taints);
                self.visit_expr(&sub.slice, taints);
            }
            Expr::StringLiteral(s) => {
                self.inspect_string_literal(s.value.to_str());
            }
            Expr::BytesLiteral(_)
            | Expr::NumberLiteral(_)
            | Expr::BooleanLiteral(_)
            | Expr::NoneLiteral(_)
            | Expr::EllipsisLiteral(_)
            | Expr::IpyEscapeCommand(_) => {}
            Expr::Attribute(a) => {
                let suppress_gfv = std::mem::replace(&mut self.in_resolved_gfv_func, false);
                if a.attr.as_str() == "getfixturevalue" && !suppress_gfv {
                    self.push_taint_unique(taints, "call:reflect.getfixturevalue".to_owned());
                }
                let builtin_reflection = is_reflection_builtin(a.attr.as_str())
                    && dotted_expr_name(&a.value)
                        .and_then(|name| self.resolve_loader_module(&name))
                        .as_deref()
                        == Some("builtins");
                if is_namespace_builtin(a.attr.as_str())
                    || is_namespace_inspector(a.attr.as_str())
                    || builtin_reflection
                    || is_namespace_container(a.attr.as_str())
                {
                    self.uses_unresolved_namespace = true;
                }
                if is_annotation_evaluator(a.attr.as_str()) {
                    self.uses_unresolvable_dynamic_import = true;
                    self.dynamic_import_reasons
                        .insert(format!("eval_annotations:{}", a.attr.as_str()));
                    if is_unconditional_annotation_evaluator_attr(a.attr.as_str()) {
                        self.push_taint_unique(taints, "call:reflect.eval".to_owned());
                    }
                }
                if a.attr.as_str() == "modules" {
                    self.uses_unresolvable_dynamic_import = true;
                    self.dynamic_import_reasons
                        .insert("module_registry:sys.modules".to_owned());
                }
                if matches!(a.attr.as_str(), "__dict__" | "__getattribute__")
                    && let Some(raw_base) = dotted_expr_name(&a.value)
                {
                    if self.expr_bases_include_sys(&raw_base) {
                        self.uses_unresolvable_dynamic_import = true;
                        self.dynamic_import_reasons
                            .insert(format!("module_registry:sys.{}", a.attr.as_str()));
                    }
                    if let Some(io_mod) = self.expr_bases_first_io_module(&raw_base) {
                        self.uses_unresolvable_asset_io = true;
                        self.dynamic_import_reasons
                            .insert(format!("reflected_io:{io_mod}.{}", a.attr.as_str()));
                    }
                    self.expr_bases_push_reflective_taints(&raw_base, false, true, taints);
                }
                if matches!(a.attr.as_str(), "__builtins__" | "f_builtins") {
                    self.uses_unresolvable_asset_io = true;
                    self.dynamic_import_reasons
                        .insert(format!("reflected_io:{}", a.attr.as_str()));
                    self.push_taint_unique(taints, "call:reflect.builtins".to_owned());
                }
                if matches!(a.attr.as_str(), "__defaults__" | "__kwdefaults__") {
                    self.uses_unresolved_namespace = true;
                    self.uses_unresolvable_asset_io = true;
                    self.dynamic_import_reasons
                        .insert(format!("reflected_io:{}", a.attr.as_str()));
                    self.push_taint_unique(taints, "call:reflect.defaults".to_owned());
                }
                if a.attr.as_str() == "__code__"
                    && matches!(a.ctx, ast::ExprContext::Store | ast::ExprContext::Del)
                {
                    self.uses_dynamic_file_exec = true;
                    self.uses_unresolved_namespace = true;
                    self.dynamic_import_reasons
                        .insert("mutate:__code__".to_owned());
                    self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                }
                if builtin_reflection && matches!(a.attr.as_str(), "eval" | "exec") {
                    self.uses_dynamic_file_exec = true;
                    self.dynamic_import_reasons
                        .insert(format!("builtins.{}", a.attr.as_str()));
                    self.push_taint_unique(taints, format!("call:reflect.{}", a.attr.as_str()));
                } else if a.attr.as_str() == "compile"
                    && dotted_expr_name(&a.value)
                        .and_then(|name| self.resolve_loader_module(&name))
                        .as_deref()
                        == Some("builtins")
                {
                    self.uses_dynamic_file_exec = true;
                    self.dynamic_import_reasons
                        .insert("builtins.compile".to_owned());
                    self.push_taint_unique(taints, "call:reflect.compile".to_owned());
                }
                // Attribute reads include aliased modules and readers passed as values,
                // such as `reader = i.getsource`; a call-name check cannot see those.
                if is_checkout_location_attr(a.attr.as_str()) {
                    push_checkout_loc_tag(taints);
                }
                if is_interpreter_location_attr(a.attr.as_str())
                    && dotted_expr_name(&a.value)
                        .is_some_and(|base| self.expr_bases_include_sys(&base))
                {
                    self.push_taint_unique(taints, INTERPRETER_LOCATION_TAINT.to_owned());
                }
                let attr = a.attr.as_str();
                if attr == "__doc__"
                    || is_source_reader_name(attr)
                    || (is_dis_line_reader(attr)
                        && dotted_expr_name(&a.value).is_some_and(|base| {
                            self.expand_literal_getattr_bases(&base).contains("dis")
                        }))
                {
                    self.uses_source_introspection = true;
                }
                if let Some(dotted) = dotted_expr_name(expr)
                    && let Some(canon) = self.resolve_dynamic_import_callee(&dotted)
                {
                    self.uses_unresolvable_dynamic_import = true;
                    self.dynamic_import_reasons
                        .insert(format!("loader_ref:{canon}"));
                }
                {
                    let mut segs: Vec<&str> = Vec::new();
                    let mut cur: &Expr = expr;
                    while let Expr::Attribute(inner_a) = cur {
                        segs.push(inner_a.attr.as_str());
                        cur = inner_a.value.as_ref();
                    }
                    if let Some((_, mod_key)) = extract_literal_module_registry_lookup(cur)
                        && is_exact_module_registry_value_key(mod_key)
                        && !segs.is_empty()
                    {
                        segs.reverse();
                        self.explicit_module_refs.insert((
                            format!("{mod_key}:{}", segs.join(".")),
                            self.current_enclosing_symbol.clone(),
                        ));
                    }
                }
                self.visit_callee_or_attr_base(&a.value, taints);
            }
            Expr::BoolOp(b) => {
                for v in &b.values {
                    self.visit_expr(v, taints);
                }
            }
            Expr::Named(n) => {
                if let Expr::Name(target_name) = n.target.as_ref() {
                    self.record_monotone_expr_aliases(&[target_name.id.as_str()], &n.value);
                }
                self.visit_expr(&n.target, taints);
                self.visit_expr(&n.value, taints);
            }
            Expr::UnaryOp(u) => self.visit_expr(&u.operand, taints),
            Expr::Lambda(l) => {
                if let Some(ref params) = l.parameters {
                    self.visit_function_header(params, None, None, taints);
                }
                self.push_escaped_module_expr_taint_inner(&l.body, taints, false);
                self.visit_expr(&l.body, taints);
            }
            Expr::If(i) => {
                self.visit_expr(&i.test, taints);
                self.visit_expr(&i.body, taints);
                self.visit_expr(&i.orelse, taints);
            }
            Expr::Dict(d) => {
                let is_settings_or_conftest = self.is_conftest
                    || self.rel_path.ends_with("/settings.py")
                    || self.rel_path.ends_with("_settings.py")
                    || self.rel_path.ends_with("/__init__.py");
                for item in &d.items {
                    if let Some(ref ke) = item.key
                        && !is_settings_or_conftest
                        && let Some(key_str) = expr_as_str(ke)
                        && matches!(
                            key_str,
                            "BACKEND" | "ROOT_URLCONF" | "DJANGO_SETTINGS_MODULE"
                        )
                        && let Some(vs) = expr_as_str(&item.value)
                        && looks_like_explicit_module_ref(vs)
                    {
                        self.explicit_module_refs.insert((vs.to_owned(), None));
                    }
                }
                for item in &d.items {
                    if let Some(ref key) = item.key {
                        self.push_escaped_module_expr_taint(key, taints);
                        self.visit_expr(key, taints);
                    }
                    self.push_escaped_module_expr_taint(&item.value, taints);
                    self.visit_expr(&item.value, taints);
                }
            }
            Expr::Set(s) => {
                for e in &s.elts {
                    self.push_escaped_module_expr_taint(e, taints);
                    self.visit_expr(e, taints);
                }
            }
            Expr::List(l) => {
                for e in &l.elts {
                    self.push_escaped_module_expr_taint(e, taints);
                    self.visit_expr(e, taints);
                }
            }
            Expr::Tuple(t) => {
                for e in &t.elts {
                    self.push_escaped_module_expr_taint(e, taints);
                    self.visit_expr(e, taints);
                }
            }
            Expr::ListComp(c) => {
                self.push_escaped_module_expr_taint(&c.elt, taints);
                self.visit_expr(&c.elt, taints);
                for g in &c.generators {
                    self.visit_comprehension(g, taints);
                }
            }
            Expr::SetComp(c) => {
                self.push_escaped_module_expr_taint(&c.elt, taints);
                self.visit_expr(&c.elt, taints);
                for g in &c.generators {
                    self.visit_comprehension(g, taints);
                }
            }
            Expr::DictComp(c) => {
                if let Some(ref k) = c.key {
                    self.push_escaped_module_expr_taint(k, taints);
                    self.visit_expr(k, taints);
                }
                self.push_escaped_module_expr_taint(&c.value, taints);
                self.visit_expr(&c.value, taints);
                for g in &c.generators {
                    self.visit_comprehension(g, taints);
                }
            }
            Expr::Generator(c) => {
                self.push_escaped_module_expr_taint(&c.elt, taints);
                self.visit_expr(&c.elt, taints);
                for g in &c.generators {
                    self.visit_comprehension(g, taints);
                }
            }
            Expr::Await(a) => self.visit_expr(&a.value, taints),
            Expr::Yield(y) => {
                if let Some(v) = &y.value {
                    self.push_escaped_module_expr_taint(v, taints);
                    self.visit_expr(v, taints);
                }
            }
            Expr::YieldFrom(y) => {
                self.push_escaped_module_expr_taint(&y.value, taints);
                self.visit_expr(&y.value, taints);
            }
            Expr::Compare(c) => {
                if c.ops.len() == 1
                    && c.operands.len() == 2
                    && matches!(c.ops[0], ast::CmpOp::In | ast::CmpOp::NotIn)
                    && let Some(key) = expr_as_str(&c.operands[0])
                    && is_valid_module_registry_key(key)
                    && let Some(reg_base) = module_registry_attr_base(&c.operands[1])
                {
                    self.uses_unresolved_namespace = true;
                    self.explicit_module_refs
                        .insert((key.to_owned(), self.current_enclosing_symbol.clone()));
                    self.visit_callee_or_attr_base(reg_base, taints);
                    return;
                }
                for opnd in &c.operands {
                    self.visit_expr(opnd, taints);
                }
            }
            Expr::FString(fs) => {
                for part in &fs.value {
                    match part {
                        ast::FStringPartRef::Literal(lit) => {
                            self.inspect_string_literal(&lit.value);
                        }
                        ast::FStringPartRef::FString(fpart) => {
                            self.visit_interpolated_elements(&fpart.elements, taints);
                        }
                    }
                }
            }
            Expr::TString(ts) => {
                for tpart in &ts.value {
                    self.visit_interpolated_elements(&tpart.elements, taints);
                }
            }
            Expr::Starred(s) => self.visit_expr(&s.value, taints),
            Expr::Slice(s) => {
                if let Some(l) = &s.lower {
                    self.visit_expr(l, taints);
                }
                if let Some(u) = &s.upper {
                    self.visit_expr(u, taints);
                }
                if let Some(st) = &s.step {
                    self.visit_expr(st, taints);
                }
            }
            Expr::Name(n) => {
                self.inspect_name_common(n, taints);
                if matches!(n.ctx, ast::ExprContext::Load) {
                    if self.imported_module_bindings.contains(n.id.as_str()) {
                        push_checkout_loc_tag(taints);
                    }
                    self.bare_value_names.insert(n.id.to_string());
                }
            }
        }
    }

    fn stack_may_be_inspect_in_scope(&self) -> bool {
        self.namespace_bindings.contains("stack")
            || self.namespace_bindings.contains("*")
            || self.provenance.imports.values().any(|o| match o {
                ImportOrigin::WholeModule(m) => m == "inspect",
                ImportOrigin::From { module, .. } => module == "inspect",
            })
    }

    fn can_use_unshadowed_scoped_getattr(&self) -> bool {
        !self.namespace_bindings.contains("getattr")
            && !self.namespace_bindings.contains("*")
            && !self.namespace_bindings.contains("builtins")
            && !self.provenance.imports.values().any(|o| match o {
                ImportOrigin::WholeModule(m) => m == "builtins",
                ImportOrigin::From { module, .. } => module == "builtins",
            })
            && !self.module_import_aliases.values().any(|s| {
                s.iter()
                    .any(|t| t == "builtins" || t.starts_with("builtins."))
            })
    }

    fn record_literal_module_registry_value_side_effects(
        &mut self,
        key: &str,
        taints: &mut Vec<String>,
    ) {
        self.record_literal_module_registry_value_side_effects_inner(key, true, taints);
    }

    fn record_literal_module_registry_value_side_effects_inner(
        &mut self,
        key: &str,
        emit_network_taint: bool,
        taints: &mut Vec<String>,
    ) {
        if is_io_asset_module(key) {
            self.uses_unresolvable_asset_io = true;
            self.dynamic_import_reasons
                .insert(format!("reflected_io:sys.modules[{key}]"));
        }
        if key == "subprocess"
            || key.starts_with("subprocess.")
            || key == "runpy"
            || key.starts_with("runpy.")
            || key == "pty"
            || key == "_winapi"
            || key == "_posixsubprocess"
        {
            self.uses_dynamic_file_exec = true;
            self.dynamic_import_reasons
                .insert(format!("sys.modules[{key}]"));
        }
        if is_unaudited_process_or_ffi_module(key) || key == "builtins" {
            self.push_taint_unique(taints, format!("call:reflect.{key}"));
        } else if is_unaudited_fs_io_module(key) {
            self.push_taint_unique(taints, format!("call:reflect.fs.{key}"));
        } else if emit_network_taint && is_unaudited_network_module(key) {
            self.push_taint_unique(taints, format!("network:reflect.{key}"));
        }
    }

    fn is_opaque_profile_or_pdb_instance(&self, expr: &Expr) -> bool {
        let inner = unwrap_named_expr(expr);
        if let Expr::Call(c) = inner
            && let Some(raw_fn) = dotted_expr_name(&c.func)
            && self
                .expand_literal_getattr_bases(&raw_fn)
                .iter()
                .any(|b| is_opaque_profile_or_pdb_ctor(b))
        {
            return true;
        }
        dotted_expr_name(inner).is_some_and(|raw| {
            self.expand_literal_getattr_bases(&raw)
                .iter()
                .any(|b| b == "__pyrn_opaque_runner__.profile_or_pdb")
        })
    }

    fn push_reflective_module_taint(
        &mut self,
        mod_name: &str,
        include_builtins: bool,
        taints: &mut Vec<String>,
    ) -> bool {
        if mod_name == "sys" || mod_name.ends_with(".sys") {
            self.push_taint_unique(taints, INTERPRETER_LOCATION_TAINT.to_owned());
            return true;
        }
        if is_unaudited_process_or_ffi_module(mod_name)
            || (include_builtins && mod_name == "builtins")
        {
            self.push_taint_unique(taints, format!("call:reflect.{mod_name}"));
            return true;
        }
        if is_escapable_opaque_code_exec_module(mod_name) {
            let tag = if mod_name == "annotationlib" {
                "call:reflect.eval"
            } else {
                "call:reflect.exec"
            };
            self.push_taint_unique(taints, tag.to_owned());
            return true;
        }
        if is_unaudited_fs_io_module(mod_name) {
            self.push_taint_unique(taints, format!("call:reflect.fs.{mod_name}"));
            return true;
        }
        if is_unaudited_network_module(mod_name) {
            self.push_taint_unique(taints, format!("network:reflect.{mod_name}"));
            return true;
        }
        false
    }

    fn is_imported_or_aliased_module_head(&self, raw: &str) -> bool {
        let head = raw.split('.').next().unwrap_or(raw);
        self.imported_module_bindings.contains(head)
            || self.provenance.imports.contains_key(head)
            || self.module_import_aliases.contains_key(head)
            || self.resolve_loader_module(head).is_some()
    }

    fn push_escaped_module_expr_taint(&mut self, expr: &Expr, taints: &mut Vec<String>) {
        self.push_escaped_module_expr_taint_inner(expr, taints, true);
    }

    fn push_escaped_module_expr_taint_inner(
        &mut self,
        expr: &Expr,
        taints: &mut Vec<String>,
        check_dyn_reflect: bool,
    ) {
        match unwrap_named_expr(expr) {
            Expr::If(if_expr) => {
                self.push_escaped_module_expr_taint_inner(&if_expr.body, taints, check_dyn_reflect);
                self.push_escaped_module_expr_taint_inner(
                    &if_expr.orelse,
                    taints,
                    check_dyn_reflect,
                );
            }
            Expr::BoolOp(bool_op) => {
                for value in &bool_op.values {
                    self.push_escaped_module_expr_taint_inner(value, taints, check_dyn_reflect);
                }
            }
            Expr::Starred(s) => {
                self.push_escaped_module_expr_taint_inner(&s.value, taints, check_dyn_reflect);
            }
            inner => {
                if self.is_three_arg_exists_expr_or_alias(inner) {
                    self.uses_unresolvable_asset_io = true;
                    self.uses_unresolved_namespace = true;
                    self.dynamic_import_reasons
                        .insert("reflected_io:escape(getattr.exists_3arg)".to_owned());
                    self.push_taint_unique(taints, "call:reflect.fs.exists".to_owned());
                    return;
                }
                if !check_dyn_reflect && self.dynamic_reflective_has_fs_or_path_receiver(inner) {
                    self.uses_unresolvable_asset_io = true;
                    self.dynamic_import_reasons
                        .insert("reflected_io:return(fs_dyn_attr)".to_owned());
                    self.push_taint_unique(taints, "call:reflect.dynamic_call".to_owned());
                    return;
                }
                if !self.in_type_annotation_or_check
                    && self.is_path_like_expr(inner)
                    && !self.is_dunder_file_anchor_expr(inner)
                {
                    self.record_bare_os_or_path_escape();
                }
                if check_dyn_reflect {
                    if self.dynamic_reflective_has_io_or_path_receiver(inner) {
                        self.uses_unresolvable_asset_io = true;
                        self.dynamic_import_reasons
                            .insert("reflected_io:escape(dyn_attr)".to_owned());
                        self.push_taint_unique(taints, "call:reflect.dynamic_call".to_owned());
                        return;
                    }
                    if self.is_dynamic_reflective_expr_or_alias(inner) {
                        self.record_unknown_receiver_dyn_reflect_escape(inner);
                    }
                    if let Expr::Lambda(l) = inner
                        && self.is_dynamic_reflective_expr_or_alias(&l.body)
                    {
                        self.uses_unresolvable_asset_io = true;
                        self.dynamic_import_reasons
                            .insert("reflected_io:escape(lambda_dyn_attr)".to_owned());
                        self.push_taint_unique(taints, "call:reflect.dynamic_call".to_owned());
                        return;
                    }
                    if let Some(raw) = dotted_expr_name(inner)
                        && (self.reflective_returning_fns.contains(&raw)
                            || self
                                .expand_literal_getattr_bases(&raw)
                                .iter()
                                .any(|b| b == "__pyrn_reflect__.returning_fn"))
                    {
                        self.uses_unresolvable_asset_io = true;
                        self.dynamic_import_reasons
                            .insert(format!("reflected_io:escape(helper.{raw})"));
                        self.push_taint_unique(taints, "call:reflect.dynamic_call".to_owned());
                        return;
                    }
                    self.record_escaped_call_result_origin(inner);
                }
                if let Some(raw) = dotted_expr_name(inner) {
                    if raw == "__builtins__"
                        || raw.ends_with(".__builtins__")
                        || raw.ends_with(".f_builtins")
                    {
                        self.push_taint_unique(taints, "call:reflect.builtins".to_owned());
                        self.uses_unresolvable_asset_io = true;
                        self.dynamic_import_reasons
                            .insert("reflected_io:escape(__builtins__)".to_owned());
                        return;
                    }
                    if matches!(raw.as_str(), "eval" | "exec" | "compile" | "__import__")
                        && !self.namespace_bindings.contains(raw.as_str())
                    {
                        self.push_taint_unique(taints, format!("call:reflect.builtins.{raw}"));
                        self.uses_unresolvable_asset_io = true;
                        self.dynamic_import_reasons
                            .insert(format!("reflected_io:escape(builtins.{raw})"));
                        return;
                    }
                    if matches!(raw.as_str(), "open" | "open_code")
                        && !self.namespace_bindings.contains(raw.as_str())
                    {
                        self.uses_unresolvable_asset_io = true;
                        self.dynamic_import_reasons
                            .insert(format!("reflected_io:escape(builtins.{raw})"));
                        return;
                    }
                    if self.is_imported_or_aliased_module_head(&raw) {
                        for cand in self.expand_literal_getattr_bases(&raw) {
                            let mod_eff = if is_io_asset_module(&cand)
                                || matches!(cand.as_str(), "sys" | "importlib")
                            {
                                cand.as_str()
                            } else if let Some(tail) = trailing_io_asset_module(&cand) {
                                tail
                            } else if cand.ends_with(".sys") {
                                "sys"
                            } else if cand.ends_with(".importlib") {
                                "importlib"
                            } else {
                                cand.as_str()
                            };
                            if is_signature_introspection_callee(&cand)
                                || matches!(cand.as_str(), "inspect" | "inspect.Signature")
                            {
                                self.record_signature_introspection();
                            }
                            if is_conditional_annotation_evaluator_callee(&cand)
                                || is_unconditional_annotation_evaluator_callee(&cand)
                            {
                                self.uses_unresolvable_dynamic_import = true;
                                self.uses_unresolved_namespace = true;
                                self.dynamic_import_reasons
                                    .insert(format!("eval_annotations:escape({cand})"));
                                self.push_taint_unique(taints, "call:reflect.eval".to_owned());
                            }
                            if mod_eff == "os" {
                                self.record_bare_os_or_path_escape();
                            } else if mod_eff == "sys" {
                                self.push_taint_unique(
                                    taints,
                                    INTERPRETER_LOCATION_TAINT.to_owned(),
                                );
                            }
                            if is_escapable_process_or_ffi_module(&cand)
                                || is_direct_unaudited_process_callee(&cand)
                                || is_escapable_dynamic_exec_callee(&cand)
                            {
                                self.push_taint_unique(taints, format!("call:reflect.{cand}"));
                            } else if is_escapable_opaque_code_exec_module(&cand) {
                                self.uses_dynamic_file_exec = true;
                                if cand == "annotationlib" {
                                    self.uses_unresolvable_dynamic_import = true;
                                    self.uses_unresolved_namespace = true;
                                    self.dynamic_import_reasons.insert(
                                        "eval_annotations:escape(annotationlib)".to_owned(),
                                    );
                                    self.push_taint_unique(taints, "call:reflect.eval".to_owned());
                                } else {
                                    self.dynamic_import_reasons
                                        .insert(format!("escape({cand})"));
                                    self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                                }
                            } else if is_opaque_code_exec_callee(&cand)
                                && !(self.in_type_annotation_or_check
                                    && matches!(
                                        cand.as_str(),
                                        "types.FunctionType" | "types.CodeType"
                                    ))
                            {
                                self.uses_dynamic_file_exec = true;
                                self.dynamic_import_reasons
                                    .insert(format!("escape({cand})"));
                                if matches!(cand.as_str(), "types.FunctionType" | "types.CodeType")
                                    && let Some(binding) = &self.current_type_registry
                                {
                                    // A separate binding receipt gates this reason. Other
                                    // reflective effects at the statement keep their line taints.
                                    taints.push(format!("{TYPE_REGISTRY_TAINT_PREFIX}{binding}"));
                                } else if cand == "builtins.compile" {
                                    self.push_taint_unique(
                                        taints,
                                        "call:reflect.compile".to_owned(),
                                    );
                                } else {
                                    self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                                }
                            } else if is_escapable_network_module(&cand)
                                || is_direct_network_callee(&cand)
                            {
                                self.push_taint_unique(taints, format!("network:reflect.{cand}"));
                            }
                            let is_io_esc_mod = is_escapable_io_asset_module(mod_eff);
                            let is_io_esc_attr = cand.rsplit_once('.').is_some_and(|(m, a)| {
                                is_known_io_module_attr(m, a)
                                    || trailing_io_asset_module(m)
                                        .is_some_and(|tm| is_known_io_module_attr(tm, a))
                            }) && !(self.in_type_annotation_or_check
                                && is_io_asset_type_class(&cand));
                            if is_io_esc_mod
                                || is_io_esc_attr
                                || is_escapable_dynamic_exec_callee(&cand)
                            {
                                if !is_io_esc_mod && is_audited_ctypes_loader_callee(&cand) {
                                    self.uses_unresolvable_audited_asset_io = true;
                                    self.has_other_audited_io = true;
                                } else {
                                    self.uses_unresolvable_asset_io = true;
                                }
                                self.dynamic_import_reasons
                                    .insert(format!("reflected_io:escape({cand})"));
                            }
                            if is_io_esc_mod && is_unaudited_fs_io_module(mod_eff) {
                                self.push_taint_unique(taints, format!("call:reflect.fs.{cand}"));
                            } else if is_io_esc_attr && let Some((m, a)) = cand.rsplit_once('.') {
                                let eff_m = trailing_io_asset_module(m).unwrap_or(m);
                                if is_unaudited_fs_metadata_attr(a)
                                    || a == "exists"
                                    || (matches!(eff_m, "os" | "posix" | "nt") && a == "path")
                                    || (eff_m == "sqlite3" && a == "connect")
                                {
                                    self.push_taint_unique(
                                        taints,
                                        format!("call:reflect.fs.{cand}"),
                                    );
                                }
                            }
                        }
                    } else if let Expr::Attribute(a) = inner {
                        let attr = a.attr.as_str();
                        if matches!(attr, "getfullargspec" | "getargspec" | "getcallargs") {
                            self.record_signature_introspection();
                        }
                        if is_opaque_runner_method_attr(attr)
                            || (attr == "run" && self.is_opaque_profile_or_pdb_instance(&a.value))
                        {
                            self.uses_dynamic_file_exec = true;
                            self.dynamic_import_reasons
                                .insert(format!("escape(attr.{attr})"));
                            self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                        }
                        if is_unambiguous_fs_meta_escape_attr(attr)
                            || ((is_unaudited_fs_metadata_attr(attr) || attr == "exists")
                                && self.is_os_path_like_expr(&a.value))
                        {
                            self.uses_unresolvable_asset_io = true;
                            self.dynamic_import_reasons
                                .insert(format!("reflected_io:escape(attr.{attr})"));
                            self.push_taint_unique(taints, format!("call:reflect.fs.{attr}"));
                        }
                    }
                } else if let Expr::Attribute(a) = inner {
                    let attr = a.attr.as_str();
                    if is_opaque_runner_method_attr(attr)
                        || (attr == "run" && self.is_opaque_profile_or_pdb_instance(&a.value))
                    {
                        self.uses_dynamic_file_exec = true;
                        self.dynamic_import_reasons
                            .insert(format!("escape(attr.{attr})"));
                        self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                    }
                }
            }
        }
    }

    fn reflective_dict_has_io_module_receiver(&self, dict_expr: &Expr) -> bool {
        match unwrap_named_expr(dict_expr) {
            Expr::Attribute(a) if a.attr.as_str() == "__dict__" => dotted_expr_name(&a.value)
                .and_then(|raw| self.expr_bases_first_io_module(&raw))
                .is_some(),
            Expr::Call(c)
                if self.resolve_sys_reflective_callee(&c.func) == Some("builtins.vars") =>
            {
                c.arguments
                    .args
                    .first()
                    .and_then(dotted_expr_name)
                    .and_then(|raw| self.expr_bases_first_io_module(&raw))
                    .is_some()
            }
            _ => false,
        }
    }

    fn record_reflected_literal_io_or_metadata_attr(
        &mut self,
        source_label: &str,
        attr: &str,
        known_io_receiver: bool,
        taints: &mut Vec<String>,
    ) {
        if is_annotation_evaluator(attr) || matches!(attr, "signature" | "from_callable") {
            self.uses_unresolvable_dynamic_import = true;
            self.uses_unresolved_namespace = true;
            self.dynamic_import_reasons
                .insert(format!("eval_annotations:{source_label}.{attr}"));
            self.push_taint_unique(taints, "call:reflect.eval".to_owned());
        }
        if let Some(tag) = opaque_exec_taint_for_attr(attr) {
            self.uses_dynamic_file_exec = true;
            self.uses_unresolved_namespace = true;
            self.dynamic_import_reasons
                .insert(format!("{source_label}.{attr}"));
            self.push_taint_unique(taints, tag.to_owned());
        }
        if is_unambiguous_reflected_io_attr(attr)
            || matches!(attr, "exists" | "read_text" | "read_binary")
            || (known_io_receiver && attr == "walk")
        {
            self.uses_unresolvable_asset_io = true;
            self.uses_unresolved_namespace = true;
            self.dynamic_import_reasons
                .insert(format!("reflected_io:{source_label}.{attr}"));
        }
        if is_unaudited_fs_metadata_attr(attr) || attr == "exists" {
            self.push_taint_unique(taints, format!("call:reflect.fs.{attr}"));
        }
        if matches!(attr, "__defaults__" | "__kwdefaults__") {
            self.uses_unresolved_namespace = true;
            self.uses_unresolvable_asset_io = true;
            self.dynamic_import_reasons
                .insert(format!("reflected_io:{source_label}.{attr}"));
            self.push_taint_unique(taints, "call:reflect.defaults".to_owned());
        }
    }

    fn is_reflective_namespace_dict_expr(&self, expr: &Expr) -> bool {
        match unwrap_named_expr(expr) {
            Expr::Attribute(a) => a.attr.as_str() == "__dict__",
            Expr::Call(c) => {
                // External/parameter object attribute dict (`vars(obj)`). Zero-arg `vars()` /
                // `globals()` / `locals()` inspect the current module's own namespace and are
                // already tracked by the literal/aliased namespace-binding checks.
                self.resolve_sys_reflective_callee(&c.func) == Some("builtins.vars")
                    && (!c.arguments.args.is_empty() || !c.arguments.keywords.is_empty())
            }
            _ => false,
        }
    }

    fn is_reflective_io_key_or_dynamic(key_expr: &Expr) -> bool {
        match expr_as_str(key_expr) {
            None => true,
            Some(key) => {
                is_unambiguous_reflected_io_attr(key)
                    || matches!(
                        key,
                        "read_text"
                            | "read_binary"
                            | "stat"
                            | "walk"
                            | "exists"
                            | "join"
                            | "input"
                            | "copy"
                            | "glob"
                            | "connect"
                            | "Config"
                            | "__dict__"
                            | "__getattribute__"
                            | "__defaults__"
                            | "__kwdefaults__"
                    )
            }
        }
    }

    fn is_zero_arg_namespace_dict_expr(&self, expr: &Expr) -> bool {
        let Expr::Call(ns_call) = unwrap_named_expr(expr) else {
            return false;
        };
        if !ns_call.arguments.args.is_empty() || !ns_call.arguments.keywords.is_empty() {
            return false;
        }
        match ns_call.func.as_ref() {
            Expr::Name(n) => {
                (is_namespace_builtin(n.id.as_str())
                    && !self.namespace_bindings.contains(n.id.as_str()))
                    || self
                        .expand_literal_getattr_bases(n.id.as_str())
                        .iter()
                        .any(|c| {
                            matches!(
                                c.as_str(),
                                "builtins.globals" | "builtins.locals" | "builtins.vars"
                            )
                        })
            }
            Expr::Attribute(a) if is_namespace_builtin(a.attr.as_str()) => {
                dotted_expr_name(&a.value)
                    .and_then(|raw| self.resolve_loader_module(&raw))
                    .as_deref()
                    == Some("builtins")
            }
            _ => false,
        }
    }

    fn is_three_arg_exists_expr_or_alias(&self, expr: &Expr) -> bool {
        match unwrap_named_expr(expr) {
            Expr::If(i) => {
                self.is_three_arg_exists_expr_or_alias(&i.body)
                    || self.is_three_arg_exists_expr_or_alias(&i.orelse)
            }
            Expr::BoolOp(b) => b
                .values
                .iter()
                .any(|v| self.is_three_arg_exists_expr_or_alias(v)),
            Expr::Call(c) => {
                c.arguments.args.len() == 3
                    && self
                        .extract_literal_getattr_any(c)
                        .is_some_and(|(_, attr)| attr == "exists")
            }
            Expr::List(l) => l
                .elts
                .iter()
                .any(|e| self.is_three_arg_exists_expr_or_alias(e)),
            Expr::Tuple(t) => t
                .elts
                .iter()
                .any(|e| self.is_three_arg_exists_expr_or_alias(e)),
            Expr::Set(s) => s
                .elts
                .iter()
                .any(|e| self.is_three_arg_exists_expr_or_alias(e)),
            Expr::Dict(d) => d
                .items
                .iter()
                .any(|item| self.is_three_arg_exists_expr_or_alias(&item.value)),
            inner => dotted_expr_name(inner).is_some_and(|raw| {
                self.module_import_aliases
                    .get(&raw)
                    .is_some_and(|s| s.contains("__pyrn_reflect__.exists_3arg"))
                    || self
                        .expand_literal_getattr_bases(&raw)
                        .contains("__pyrn_reflect__.exists_3arg")
            }),
        }
    }

    fn is_zero_arg_dynamic_namespace_lookup(&self, expr: &Expr) -> bool {
        match unwrap_named_expr(expr) {
            Expr::If(i) => {
                self.is_zero_arg_dynamic_namespace_lookup(&i.body)
                    || self.is_zero_arg_dynamic_namespace_lookup(&i.orelse)
            }
            Expr::BoolOp(b) => b
                .values
                .iter()
                .any(|v| self.is_zero_arg_dynamic_namespace_lookup(v)),
            Expr::Subscript(s) => {
                self.is_zero_arg_namespace_dict_expr(&s.value) && expr_as_str(&s.slice).is_none()
            }
            Expr::Call(c) => {
                if let Expr::Attribute(a) = unwrap_named_expr(&c.func)
                    && matches!(a.attr.as_str(), "get" | "pop" | "setdefault")
                    && self.is_zero_arg_namespace_dict_expr(&a.value)
                {
                    c.arguments
                        .args
                        .first()
                        .is_none_or(|k| expr_as_str(k).is_none())
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn extract_reflected_literal_attr_name<'b>(&self, expr: &'b Expr) -> Option<&'b str> {
        match unwrap_named_expr(expr) {
            Expr::Call(c) => {
                if let Some((_, attr)) = self.extract_literal_getattr_any(c) {
                    return Some(attr);
                }
                if let Some(kind) = self.resolve_sys_reflective_callee(&c.func) {
                    let args = &c.arguments.args;
                    return match kind {
                        "inspect.getattr_static" => args.get(1).and_then(expr_as_str),
                        "object.__getattribute__" => {
                            if args.len() >= 2 {
                                expr_as_str(&args[1])
                            } else if args.len() == 1
                                && matches!(unwrap_named_expr(&c.func), Expr::Attribute(_))
                            {
                                expr_as_str(&args[0])
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                }
                if let Expr::Call(inner) = unwrap_named_expr(&c.func)
                    && self.resolve_sys_reflective_callee(&inner.func)
                        == Some("operator.attrgetter")
                    && inner.arguments.args.len() == 1
                    && inner.arguments.keywords.is_empty()
                {
                    return expr_as_str(&inner.arguments.args[0]);
                }
                None
            }
            Expr::Subscript(s) => match unwrap_named_expr(&s.value) {
                Expr::Attribute(a) if a.attr.as_str() == "__dict__" => expr_as_str(&s.slice),
                Expr::Call(c)
                    if self.resolve_sys_reflective_callee(&c.func) == Some("builtins.vars")
                        && c.arguments.args.len() == 1 =>
                {
                    expr_as_str(&s.slice)
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn path_instance_aliases(&self) -> BTreeMap<String, bool> {
        self.module_import_aliases
            .iter()
            .filter(|(_, targets)| targets.contains(PATH_INSTANCE_ALIAS))
            .map(|(name, targets)| (name.clone(), targets.contains(DYNAMIC_PATH_INSTANCE_ALIAS)))
            .collect()
    }

    fn restore_local_path_instance_aliases(
        &mut self,
        body: &[Stmt],
        outer: &BTreeMap<String, bool>,
    ) {
        let mut locals: BTreeSet<_> = self
            .path_instance_aliases()
            .into_iter()
            .filter_map(|(name, dynamic)| (outer.get(&name) != Some(&dynamic)).then_some(name))
            .collect();
        if locals.is_empty() {
            return;
        }

        // A bare assignment has function scope. Keep potential shared writes
        // from global/nonlocal declarations, including those in nested code.
        visit_scope_declarations(body, |names| {
            for name in names {
                locals.remove(name.as_str());
            }
        });
        self.module_import_aliases.retain(|name, targets| {
            if !locals.contains(name) {
                return true;
            }
            // A local computed path may have shadowed an outer literal path.
            if !outer.contains_key(name) {
                targets.remove(PATH_INSTANCE_ALIAS);
            }
            targets.remove(DYNAMIC_PATH_INSTANCE_ALIAS);
            !targets.is_empty()
        });
    }

    // The normal expression visitor already retains literal constructor
    // arguments, joins and slash chains as edges. A bare name passed to open
    // is unresolved unless it names a path constructed from known literals.
    fn path_target_is_dynamic(&self, expr: &Expr) -> bool {
        let receiver = unwrap_named_expr(expr);
        match receiver {
            Expr::StringLiteral(_) | Expr::BytesLiteral(_) | Expr::NumberLiteral(_) => false,
            Expr::Name(name) => {
                self.module_import_aliases
                    .get(name.id.as_str())
                    .is_none_or(|targets| {
                        !targets.contains(PATH_INSTANCE_ALIAS)
                            || targets.contains(DYNAMIC_PATH_INSTANCE_ALIAS)
                    })
            }
            Expr::Call(call) if call.arguments.args.last().and_then(expr_as_str).is_none() => true,
            Expr::Call(call)
                if call.arguments.keywords.is_empty()
                    && call.arguments.args.iter().all(expr_is_str_literal)
                    && matches!(
                        dotted_expr_name(&call.func).as_deref(),
                        Some("os.path.join" | "path.join" | "posixpath.join" | "ntpath.join")
                    ) =>
            {
                false
            }
            _ => !self.extract_literal_path_receiver(receiver, &mut BTreeSet::new()),
        }
    }

    fn is_path_like_expr(&self, expr: &Expr) -> bool {
        match unwrap_named_expr(expr) {
            Expr::Call(c) => {
                dotted_expr_name(&c.func).is_some_and(|raw| {
                    self.expand_literal_getattr_bases(&raw).iter().any(|cand| {
                        let tail = cand.rsplit('.').next().unwrap_or(cand.as_str());
                        is_path_ctor_name(tail) && (cand == tail || cand.starts_with("pathlib."))
                    })
                }) || self
                    .extract_reflected_literal_attr_name(&c.func)
                    .is_some_and(|a| is_path_ctor_name(a.rsplit('.').next().unwrap_or(a)))
            }
            Expr::BinOp(b) if matches!(b.op, Operator::Div) => self.is_path_like_expr(&b.left),
            inner => dotted_expr_name(inner).is_some_and(|raw| {
                self.module_import_aliases
                    .get(&raw)
                    .is_some_and(|s| s.contains(PATH_INSTANCE_ALIAS))
                    || self
                        .expand_literal_getattr_bases(&raw)
                        .contains(PATH_INSTANCE_ALIAS)
            }),
        }
    }

    fn is_os_path_like_expr(&self, expr: &Expr) -> bool {
        match unwrap_named_expr(expr) {
            Expr::Attribute(a) if a.attr.as_str() == "path" => true,
            other => {
                self.extract_reflected_literal_attr_name(other)
                    .is_some_and(|a| a == "path" || a.ends_with(".path"))
                    || dotted_expr_name(other).is_some_and(|raw| {
                        self.module_import_aliases
                            .get(&raw)
                            .is_some_and(|s| s.contains("__pyrn_os_path__.alias"))
                            || self.expand_literal_getattr_bases(&raw).iter().any(|c| {
                                matches!(
                                    c.as_str(),
                                    "__pyrn_os_path__.alias" | "os.path" | "posixpath" | "ntpath"
                                )
                            })
                    })
            }
        }
    }

    fn is_dunder_file_anchor_expr(&self, expr: &Expr) -> bool {
        if self.dunder_file_shadowed {
            return false;
        }
        match unwrap_named_expr(expr) {
            Expr::Name(n) => n.id.as_str() == "__file__",
            Expr::Attribute(a) if a.attr.as_str() == "parent" => {
                self.is_dunder_file_anchor_expr(&a.value)
            }
            Expr::Subscript(s) => {
                matches!(
                    unwrap_named_expr(&s.value),
                    Expr::Attribute(a) if a.attr.as_str() == "parents"
                        && self.is_dunder_file_anchor_expr(&a.value)
                ) && matches!(
                    unwrap_named_expr(&s.slice),
                    Expr::NumberLiteral(n) if matches!(n.value, ast::Number::Int(_))
                )
            }
            Expr::Call(c) => {
                let has_unpack = c
                    .arguments
                    .args
                    .iter()
                    .any(|a| matches!(a, Expr::Starred(_)))
                    || c.arguments.keywords.iter().any(|kw| kw.arg.is_none());
                if has_unpack {
                    return false;
                }
                if let Expr::Attribute(a) = unwrap_named_expr(&c.func)
                    && a.attr.as_str() == "resolve"
                    && c.arguments.args.is_empty()
                    && Self::is_optional_bool_strict_kwargs(c)
                {
                    return self.is_dunder_file_anchor_expr(&a.value);
                }
                if c.arguments.args.len() != 1 || !c.arguments.keywords.is_empty() {
                    return false;
                }
                let Some(raw) = dotted_expr_name(&c.func) else {
                    return false;
                };
                let (head, tail) = match raw.split_once('.') {
                    Some((h, t)) => (h, Some(t)),
                    None => (raw.as_str(), None),
                };
                if self.nested_rebindings.contains(head)
                    || self.nested_rebindings.contains("*")
                    || self.namespace_bindings.contains("*")
                    || self.local_bound_names.contains(head)
                    || self.provenance.binding_counts.get(head) != Some(&1)
                    || !self.provenance.is_import_available_at(&c.func)
                {
                    return false;
                }
                let Some(origin) = self.provenance.imports.get(head) else {
                    return false;
                };
                let canon = match origin {
                    ImportOrigin::WholeModule(m) => match tail {
                        Some(t) => format!("{m}.{t}"),
                        None => m.clone(),
                    },
                    ImportOrigin::From { module, orig_name } => match tail {
                        Some(t) => format!("{module}.{orig_name}.{t}"),
                        None => format!("{module}.{orig_name}"),
                    },
                };
                matches!(
                    canon.as_str(),
                    "pathlib.Path"
                        | "pathlib.PurePath"
                        | "pathlib.PurePosixPath"
                        | "pathlib.PureWindowsPath"
                        | "pathlib.PosixPath"
                        | "pathlib.WindowsPath"
                        | "os.path.dirname"
                        | "posixpath.dirname"
                        | "ntpath.dirname"
                        | "os.path.abspath"
                        | "posixpath.abspath"
                        | "ntpath.abspath"
                        | "os.path.realpath"
                        | "posixpath.realpath"
                        | "ntpath.realpath"
                ) && self.is_dunder_file_anchor_expr(&c.arguments.args[0])
            }
            _ => false,
        }
    }

    fn is_optional_bool_strict_kwargs(call: &ast::ExprCall) -> bool {
        call.arguments.keywords.is_empty()
            || (call.arguments.keywords.len() == 1
                && call.arguments.keywords[0].arg.as_deref() == Some("strict")
                && matches!(
                    unwrap_named_expr(&call.arguments.keywords[0].value),
                    Expr::BooleanLiteral(_)
                ))
    }

    fn simple_assignment_call_line(&mut self, call: &ast::ExprCall, expected: &str) -> Option<u32> {
        let statement = self.current_reflect_range?;
        let expression = call.range();
        if statement.end() != expression.end() || &self.source[expression] != expected {
            return None;
        }

        // The line event must run before either attribute chain. Only accept one
        // simple assignment on its own physical line.
        let start = statement.start().to_usize();
        let expression_start = expression.start().to_usize();
        let end = statement.end().to_usize();
        let before = self.source[..start].rsplit('\n').next()?;
        let after = self.source[end..].split('\n').next()?.trim_start();
        if !before.trim().is_empty() || !(after.is_empty() || after.starts_with('#')) {
            return None;
        }
        let target = self.source[start..expression_start]
            .trim_end()
            .strip_suffix('=')?
            .trim_end();
        let mut bytes = target.bytes();
        let first = bytes.next()?;
        if !(first.is_ascii_alphabetic() || first == b'_')
            || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return None;
        }
        Some(self.byte_offset_to_line_1based(expression.start().into()))
    }

    fn record_listing(&mut self, attr: &str, dir: Option<&str>) {
        if let Some(path) = dir.filter(|path| is_valid_io_asset_path(path))
            && let Some((dir, None)) = collapse_relative_path_segments(path)
        {
            // Ordinary literal directories already have prefix edges. Source
            // roots need evidence of a scan, because a bare "tests" or "src"
            // string is common and does not imply reading every file.
            if crate::graph::is_broad_code_root(&dir) {
                self.has_lookup_probe = true;
                self.asset_path_refs.insert(dir.clone());
                self.scanned_code_roots.insert(dir);
            }
            return;
        }
        // The yielded filenames can be used as read targets without a literal
        // asset edge. A verified audit observes the scan and any file opens.
        self.has_lookup_probe = true;
        self.uses_unresolvable_audited_asset_io = true;
        self.has_other_audited_io = true;
        self.dynamic_import_reasons
            .insert(format!("reflected_io:direct.{attr}(<dynamic>)"));
    }

    fn check_direct_dynamic_fs_metadata_call(
        &mut self,
        callee: &str,
        io_callee: &str,
        call: &ast::ExprCall,
        taints: &mut Vec<String>,
    ) {
        let mut cands: BTreeSet<String> = BTreeSet::new();
        if !callee.is_empty() {
            cands.insert(callee.to_owned());
        }
        if !io_callee.is_empty() {
            cands.extend(self.expand_literal_getattr_bases(io_callee));
        }
        let mut handled_mod_meta = false;
        for cand in &cands {
            if matches!(
                cand.as_str(),
                "os.listdir"
                    | "os.scandir"
                    | "os.walk"
                    | "posix.listdir"
                    | "posix.scandir"
                    | "nt.listdir"
                    | "nt.scandir"
            ) {
                self.record_listing(cand, find_call_str_arg(call, 0, &["path", "top"]));
                return;
            }
            if let Some((m, attr)) = cand.rsplit_once('.')
                && is_unaudited_fs_io_module(m)
                && (is_unaudited_fs_metadata_attr(attr) || attr == "exists")
            {
                handled_mod_meta = true;
                if matches!(attr, "realpath" | "abspath")
                    && call.arguments.args.len() == 1
                    && call.arguments.keywords.is_empty()
                    && self.is_dunder_file_anchor_expr(&call.arguments.args[0])
                {
                    continue;
                }
                let mut paths = BTreeSet::new();
                let (matched, all_lit) =
                    extract_io_call_asset_paths_status(cand, call, None, &mut paths);
                if matches!(
                    attr,
                    "exists" | "lexists" | "isfile" | "isdir" | "islink" | "getsize"
                ) {
                    self.existence_probes.extend(paths.iter().cloned());
                }
                self.asset_path_refs.extend(paths);
                if !matched || !all_lit {
                    if is_lexical_only_fs_callee(cand) {
                        self.uses_unresolvable_lexical_asset_io = true;
                    } else if matches!(attr, "glob" | "iglob") {
                        self.uses_unresolvable_audited_asset_io = true;
                        self.has_other_audited_io = true;
                    } else if is_existence_or_kind_only_fs_attr(attr) {
                        self.uses_unresolvable_existence_asset_io = true;
                    } else {
                        self.uses_unresolvable_asset_io = true;
                    }
                    self.dynamic_import_reasons
                        .insert(format!("reflected_io:direct.{cand}(<dynamic>)"));
                    // Direct `glob.glob`/`glob.iglob` are subscribed in both PEP 578 tracers
                    // (`glob.glob/2`), so retain static TIA (`uses_unresolvable_asset_io`) while
                    // letting verified traces record exact `read_assets`/`listed_dirs`.
                    if cand == "os.path.abspath"
                        && self.current_fn_qualname.is_none()
                        && !self.in_class_body
                        && let Some(line) =
                            self.simple_assignment_call_line(call, "os.path.abspath(os.getcwd())")
                    {
                        self.cwd_abspath_lines.insert(line);
                        self.push_taint_unique(taints, CWD_ABSPATH_TAINT.to_owned());
                    } else if !matches!(attr, "glob" | "iglob") {
                        if cand == "os.path.abspath"
                            && self.current_fn_qualname.is_some()
                            && let Some(line) = self
                                .simple_assignment_call_line(call, "os.path.abspath(sys.prefix)")
                            && let Some(sym) = self.current_fn_qualname.as_ref()
                        {
                            self.interpreter_prefix_lines
                                .entry(sym.clone())
                                .or_default()
                                .insert(line);
                        }
                        self.push_taint_unique(taints, format!("call:reflect.fs.{attr}"));
                    }
                } else if is_non_content_fs_metadata_attr(attr) {
                    self.push_taint_unique(taints, format!("call:reflect.fs.{attr}"));
                }
            }
        }
        if handled_mod_meta {
            return;
        }
        if io_callee == "open"
            && !self.namespace_bindings.contains("open")
            && !self.namespace_bindings.contains("*")
            && !self.local_bound_names.contains("open")
            && open_may_read(call, 1)
            && let Some(file) = call.arguments.args.first().or_else(|| {
                call.arguments
                    .keywords
                    .iter()
                    .find(|kw| kw.arg.as_deref() == Some("file"))
                    .map(|kw| &kw.value)
            })
            && self.path_target_is_dynamic(file)
        {
            self.uses_unresolvable_audited_asset_io = true;
            self.dynamic_import_reasons
                .insert("reflected_io:direct.builtins.open(<dynamic>)".to_owned());
        }
        let Expr::Attribute(attr_expr) = unwrap_named_expr(call.func.as_ref()) else {
            return;
        };
        let attr = attr_expr.attr.as_str();
        if matches!(attr, "glob" | "rglob" | "iterdir")
            || (attr == "walk"
                && (call.arguments.args.is_empty() || self.is_path_like_expr(&attr_expr.value)))
        {
            // Parent traversal or an unknown pattern can escape a literal directory.
            let mut dirs = BTreeSet::new();
            let escapes = matches!(attr, "glob" | "rglob")
                && find_call_str_arg(call, 0, &["pattern"])
                    .is_none_or(|pattern| pattern.split(['/', '\\']).any(|p| p == ".."));
            let dir = if !escapes
                && self.extract_literal_path_receiver(&attr_expr.value, &mut dirs)
                && dirs.len() == 1
            {
                dirs.first().map(String::as_str)
            } else {
                None
            };
            self.record_listing(attr, dir);
            return;
        }
        if matches!(attr, "read_text" | "read_bytes" | "open") {
            // Path construction alone does no I/O. The receiver carries the
            // path, while method arguments describe the encoding or mode.
            if (attr != "open" || open_may_read(call, 0))
                && self.is_path_like_expr(&attr_expr.value)
                && self.path_target_is_dynamic(&attr_expr.value)
            {
                // PEP 578 observes the underlying open. Only a complete, clean
                // audit can replace this site's broad mask with exact reads.
                self.uses_unresolvable_audited_asset_io = true;
                self.dynamic_import_reasons.insert(format!(
                    "reflected_io:direct.pathlib.Path.{attr}(<dynamic>)"
                ));
            }
            return;
        }
        let is_unambiguous_method = matches!(
            attr,
            "stat"
                | "lstat"
                | "access"
                | "is_file"
                | "is_dir"
                | "is_symlink"
                | "is_junction"
                | "is_mount"
                | "is_fifo"
                | "is_socket"
                | "is_block_device"
                | "is_char_device"
                | "readlink"
                | "statvfs"
                | "samefile"
                | "sameopenfile"
                | "lexists"
                | "isfile"
                | "isdir"
                | "islink"
                | "ismount"
                | "isjunction"
                | "getsize"
                | "getmtime"
                | "getatime"
                | "getctime"
                | "realpath"
                | "disk_usage"
                | "cmpfiles"
                | "pathconf"
                | "listxattr"
                | "getxattr"
                | "fwalk"
        );
        let is_os_path_attr_chain = self.is_os_path_like_expr(&attr_expr.value)
            && (is_unaudited_fs_metadata_attr(attr) || attr == "exists");
        let is_path_soft_method = matches!(attr, "exists" | "resolve" | "owner" | "group")
            && self.is_path_like_expr(&attr_expr.value);
        if !is_unambiguous_method && !is_os_path_attr_chain && !is_path_soft_method {
            return;
        }
        let has_dir_fd = call
            .arguments
            .keywords
            .iter()
            .any(|kw| kw.arg.as_deref() == Some("dir_fd"));
        let has_unpack = call
            .arguments
            .args
            .iter()
            .any(|a| matches!(a, Expr::Starred(_)))
            || call.arguments.keywords.iter().any(|kw| kw.arg.is_none());
        let mut resolved = false;
        if !has_dir_fd && !has_unpack {
            let is_dunder_file_resolve = attr == "resolve"
                && call.arguments.args.is_empty()
                && Self::is_optional_bool_strict_kwargs(call)
                && self.is_dunder_file_anchor_expr(&attr_expr.value);
            let is_dunder_file_os_norm = matches!(attr, "realpath" | "abspath")
                && call.arguments.args.len() == 1
                && call.arguments.keywords.is_empty()
                && self.is_dunder_file_anchor_expr(&call.arguments.args[0]);
            if is_dunder_file_resolve || is_dunder_file_os_norm {
                resolved = true;
            } else if attr == "samefile"
                && call.arguments.args.len() == 1
                && call.arguments.keywords.is_empty()
            {
                let mut probe = BTreeSet::new();
                if self.extract_literal_path_receiver(&attr_expr.value, &mut probe)
                    && collect_io_path_arg(&call.arguments.args[0], &mut probe)
                {
                    self.asset_path_refs.extend(probe);
                    resolved = true;
                }
            } else if call.arguments.args.is_empty()
                && !call
                    .arguments
                    .keywords
                    .iter()
                    .any(|kw| matches!(kw.arg.as_deref(), Some("path" | "f1" | "f2")))
            {
                let mut probe = BTreeSet::new();
                if self.extract_literal_path_receiver(&attr_expr.value, &mut probe) {
                    if matches!(attr, "exists" | "is_file" | "is_dir" | "is_symlink") {
                        self.existence_probes.extend(probe.iter().cloned());
                    }
                    self.asset_path_refs.extend(probe);
                    resolved = true;
                }
            } else if !is_path_soft_method || is_os_path_attr_chain {
                // Parameterized module-like receiver call (e.g. `def size(fs): fs.stat('VERSION')`
                // or `fs.path.exists('VERSION')`).
                let synth_callee = if is_os_path_attr_chain
                    || matches!(
                        attr,
                        "lexists"
                            | "isfile"
                            | "isdir"
                            | "islink"
                            | "ismount"
                            | "isjunction"
                            | "getsize"
                            | "getmtime"
                            | "getatime"
                            | "getctime"
                            | "realpath"
                            | "abspath"
                            | "samefile"
                    ) {
                    format!("os.path.{attr}")
                } else if attr == "disk_usage" {
                    "shutil.disk_usage".to_owned()
                } else if attr == "cmpfiles" {
                    "filecmp.cmpfiles".to_owned()
                } else {
                    format!("os.{attr}")
                };
                let (m, lit) = extract_io_call_asset_paths_status(
                    &synth_callee,
                    call,
                    Some(&attr_expr.value),
                    &mut self.asset_path_refs,
                );
                if m && lit {
                    resolved = true;
                }
            }
        }
        if !resolved {
            if is_existence_or_kind_only_fs_attr(attr) {
                self.uses_unresolvable_existence_asset_io = true;
            } else {
                self.uses_unresolvable_asset_io = true;
            }
            self.dynamic_import_reasons
                .insert(format!("reflected_io:direct_attr.{attr}(<dynamic>)"));
            self.push_taint_unique(taints, format!("call:reflect.fs.{attr}"));
        } else if is_non_content_fs_metadata_attr(attr) {
            self.push_taint_unique(taints, format!("call:reflect.fs.{attr}"));
        }
    }

    fn dynamic_reflective_lookup_kind(&self, expr: &Expr) -> Option<&'static str> {
        match unwrap_named_expr(expr) {
            Expr::If(i) => self
                .dynamic_reflective_lookup_kind(&i.body)
                .or_else(|| self.dynamic_reflective_lookup_kind(&i.orelse)),
            Expr::BoolOp(b) => b
                .values
                .iter()
                .find_map(|v| self.dynamic_reflective_lookup_kind(v)),
            Expr::Attribute(a) if a.attr.as_str() == "__dict__" => Some("__dict__"),
            Expr::Subscript(s) => {
                if self.is_reflective_namespace_dict_expr(&s.value) {
                    Self::is_reflective_io_key_or_dynamic(&s.slice).then_some("subscript")
                } else if self.is_dynamic_reflective_expr_or_alias(&s.value) {
                    Some("subscript")
                } else {
                    None
                }
            }
            Expr::Call(c) => {
                if let Some(kind) = self.resolve_sys_reflective_callee(&c.func) {
                    let args = &c.arguments.args;
                    let kws = &c.arguments.keywords;
                    let has_starred = args.iter().any(|a| matches!(a, Expr::Starred(_)));
                    match kind {
                        "builtins.getattr" => {
                            return self
                                .extract_literal_getattr_any(c)
                                .is_none()
                                .then_some("getattr");
                        }
                        "builtins.vars" => {
                            return (!args.is_empty() || !kws.is_empty()).then_some("vars");
                        }
                        "object.__getattribute__" => {
                            let is_obj_two_arg = dotted_expr_name(&c.func).is_some_and(|d| {
                                d == "object.__getattribute__"
                                    || d == "builtins.object.__getattribute__"
                            });
                            let lit_ok = kws.is_empty()
                                && !has_starred
                                && ((is_obj_two_arg
                                    && args.len() == 2
                                    && !Self::is_reflective_io_key_or_dynamic(&args[1]))
                                    || (!is_obj_two_arg
                                        && args.len() == 1
                                        && !Self::is_reflective_io_key_or_dynamic(&args[0])));
                            return (!lit_ok).then_some("__getattribute__");
                        }
                        "inspect.getattr_static" => {
                            let lit_ok = kws.is_empty()
                                && !has_starred
                                && (2..=3).contains(&args.len())
                                && !Self::is_reflective_io_key_or_dynamic(&args[1]);
                            return (!lit_ok).then_some("getattr_static");
                        }
                        "inspect.getmembers" | "inspect.getmembers_static" => {
                            return Some("getmembers");
                        }
                        "operator.attrgetter" => {
                            let is_dyn = args.is_empty()
                                || !kws.is_empty()
                                || has_starred
                                || args.iter().any(|a| expr_as_str(a).is_none());
                            return is_dyn.then_some("attrgetter");
                        }
                        "operator.methodcaller" => {
                            let is_dyn =
                                has_starred || args.first().and_then(expr_as_str).is_none();
                            return is_dyn.then_some("methodcaller");
                        }
                        "__pyrn_operator__.attrgetter_bound" => {
                            if let Some(d) = dotted_expr_name(&c.func)
                                && self
                                    .expand_literal_getattr_bases(&d)
                                    .contains("__pyrn_operator__.attrgetter_dyn")
                            {
                                return Some("attrgetter");
                            }
                            return None;
                        }
                        "__pyrn_operator__.methodcaller_bound" => return None,
                        _ => {}
                    }
                }
                if let Expr::Call(inner) = unwrap_named_expr(&c.func)
                    && let Some(inner_kind) = self.resolve_sys_reflective_callee(&inner.func)
                    && matches!(inner_kind, "operator.attrgetter" | "operator.methodcaller")
                    && let Some(k) = self.dynamic_reflective_lookup_kind(&c.func)
                {
                    return Some(k);
                }
                if let Expr::Lambda(l) = unwrap_named_expr(&c.func)
                    && self.is_dynamic_reflective_expr_or_alias(&l.body)
                {
                    return Some("lambda_return");
                }
                if let Some(dotted) = dotted_expr_name(&c.func) {
                    let expanded = self.expand_literal_getattr_bases(&dotted);
                    if expanded.iter().any(|b| {
                        matches!(
                            b.as_str(),
                            "dict" | "builtins.dict" | "partial" | "functools.partial"
                        )
                    }) && c
                        .arguments
                        .args
                        .first()
                        .is_some_and(|a| self.is_dynamic_reflective_expr_or_alias(a))
                    {
                        return Some("wrapper");
                    }
                    if self.reflective_returning_fns.contains(&dotted)
                        || expanded
                            .iter()
                            .any(|b| b == "__pyrn_reflect__.returning_fn")
                    {
                        return Some("helper_return");
                    }
                }
                if let Expr::Attribute(a) = unwrap_named_expr(&c.func) {
                    match a.attr.as_str() {
                        "get" | "pop" | "setdefault" => {
                            if self.is_reflective_namespace_dict_expr(&a.value) {
                                let is_dyn = c
                                    .arguments
                                    .args
                                    .first()
                                    .is_none_or(Self::is_reflective_io_key_or_dynamic);
                                return is_dyn.then_some("mapping_lookup");
                            }
                            if self.is_dynamic_reflective_expr_or_alias(&a.value) {
                                return Some("mapping_lookup");
                            }
                        }
                        "values" | "items"
                            if self.is_reflective_namespace_dict_expr(&a.value)
                                || self.is_dynamic_reflective_expr_or_alias(&a.value) =>
                        {
                            return Some("mapping_iter");
                        }
                        _ => {}
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn is_dynamic_reflective_expr_or_alias(&self, expr: &Expr) -> bool {
        if self.dynamic_reflective_lookup_kind(expr).is_some() {
            return true;
        }
        match unwrap_named_expr(expr) {
            Expr::List(l) => l
                .elts
                .iter()
                .any(|e| self.is_dynamic_reflective_expr_or_alias(e)),
            Expr::Tuple(t) => t
                .elts
                .iter()
                .any(|e| self.is_dynamic_reflective_expr_or_alias(e)),
            Expr::Set(s) => s
                .elts
                .iter()
                .any(|e| self.is_dynamic_reflective_expr_or_alias(e)),
            Expr::Dict(d) => d
                .items
                .iter()
                .any(|item| self.is_dynamic_reflective_expr_or_alias(&item.value)),
            inner => dotted_expr_name(inner).is_some_and(|raw| {
                self.module_import_aliases
                    .get(&raw)
                    .is_some_and(|s| s.contains("__pyrn_reflect__.dyn_attr"))
                    || self
                        .expand_literal_getattr_bases(&raw)
                        .contains("__pyrn_reflect__.dyn_attr")
            }),
        }
    }

    fn tag_target_names_reflective(&mut self, target: &Expr) {
        match target {
            Expr::Name(n) => {
                self.module_import_aliases
                    .entry(n.id.as_str().to_owned())
                    .or_default()
                    .insert("__pyrn_reflect__.dyn_attr".to_owned());
            }
            Expr::Tuple(t) => {
                for e in &t.elts {
                    self.tag_target_names_reflective(e);
                }
            }
            Expr::List(l) => {
                for e in &l.elts {
                    self.tag_target_names_reflective(e);
                }
            }
            Expr::Starred(s) => self.tag_target_names_reflective(&s.value),
            _ => {}
        }
    }

    fn tag_target_names_with_sentinel(&mut self, target: &Expr, sentinel: &str) {
        match target {
            Expr::Name(n) => {
                self.module_import_aliases
                    .entry(n.id.as_str().to_owned())
                    .or_default()
                    .insert(sentinel.to_owned());
            }
            Expr::Tuple(t) => {
                for e in &t.elts {
                    self.tag_target_names_with_sentinel(e, sentinel);
                }
            }
            Expr::List(l) => {
                for e in &l.elts {
                    self.tag_target_names_with_sentinel(e, sentinel);
                }
            }
            Expr::Starred(s) => self.tag_target_names_with_sentinel(&s.value, sentinel),
            _ => {}
        }
    }

    fn record_non_name_reflective_target(&mut self, target: &Expr, value: &Expr) {
        let is_dyn = self.is_dynamic_reflective_expr_or_alias(value);
        let is_exists3 = self.is_three_arg_exists_expr_or_alias(value);
        if !is_dyn && !is_exists3 {
            return;
        }
        for (cond, sentinel) in [
            (is_dyn, "__pyrn_reflect__.dyn_attr"),
            (is_exists3, "__pyrn_reflect__.exists_3arg"),
        ] {
            if !cond {
                continue;
            }
            match target {
                Expr::Attribute(_) => {
                    if let Some(dotted) = dotted_expr_name(target) {
                        self.module_import_aliases
                            .entry(dotted)
                            .or_default()
                            .insert(sentinel.to_owned());
                    }
                }
                Expr::Subscript(s) => {
                    if let Some(dotted) = dotted_expr_name(&s.value) {
                        self.module_import_aliases
                            .entry(dotted)
                            .or_default()
                            .insert(sentinel.to_owned());
                    }
                }
                Expr::Tuple(_) | Expr::List(_) | Expr::Starred(_) => {
                    self.tag_target_names_with_sentinel(target, sentinel);
                }
                _ => {}
            }
        }
    }

    fn expr_bases_push_reflective_taints(
        &mut self,
        raw: &str,
        include_callable_aliases: bool,
        include_builtins: bool,
        taints: &mut Vec<String>,
    ) -> bool {
        let mut pushed = false;
        for cand in self.expand_literal_getattr_bases(raw) {
            if self.push_reflective_module_taint(&cand, include_builtins, taints) {
                pushed = true;
            } else if include_callable_aliases && cand == "__pyrn_builtins__.dyn_attr" {
                self.push_taint_unique(taints, "call:reflect.builtins".to_owned());
                pushed = true;
            } else if include_callable_aliases && is_direct_unaudited_process_callee(&cand) {
                self.push_taint_unique(taints, format!("call:reflect.{cand}"));
                pushed = true;
            } else if include_callable_aliases && is_opaque_code_exec_callee(&cand) {
                let tag = if cand == "builtins.compile" {
                    "call:reflect.compile"
                } else {
                    "call:reflect.exec"
                };
                self.push_taint_unique(taints, tag.to_owned());
                pushed = true;
            } else if include_callable_aliases
                && is_unconditional_annotation_evaluator_callee(&cand)
            {
                self.push_taint_unique(taints, "call:reflect.eval".to_owned());
                pushed = true;
            } else if include_callable_aliases && is_direct_network_callee(&cand) {
                self.push_taint_unique(taints, format!("network:reflect.{cand}"));
                pushed = true;
            }
        }
        pushed
    }

    fn record_monotone_expr_aliases(&mut self, names: &[&str], value: &Expr) {
        if names.is_empty() {
            return;
        }
        let inner_val = unwrap_named_expr(value);
        if let Expr::Call(inner_call) = inner_val
            && let Some(bound_sentinel) = match self.resolve_sys_reflective_callee(&inner_call.func)
            {
                Some("operator.attrgetter") => Some("__pyrn_operator__.attrgetter_bound"),
                Some("operator.methodcaller") => Some("__pyrn_operator__.methodcaller_bound"),
                Some("builtins.getattr")
                    if self.extract_literal_getattr_any(inner_call).is_none()
                        && inner_call
                            .arguments
                            .args
                            .iter()
                            .chain(inner_call.arguments.keywords.iter().map(|kw| &kw.value))
                            .filter_map(dotted_expr_name)
                            .any(|r| {
                                self.expand_literal_getattr_bases(&r).contains("builtins")
                            }) =>
                {
                    Some("__pyrn_builtins__.dyn_attr")
                }
                _ => None,
            }
        {
            let dyn_kind = self.dynamic_reflective_lookup_kind(inner_val);
            for name in names {
                let entry = self
                    .module_import_aliases
                    .entry((*name).to_owned())
                    .or_default();
                entry.insert(bound_sentinel.to_owned());
                if bound_sentinel == "__pyrn_operator__.attrgetter_bound" {
                    if dyn_kind.is_some() {
                        entry.insert("__pyrn_operator__.attrgetter_dyn".to_owned());
                    }
                } else if dyn_kind.is_some() {
                    entry.insert("__pyrn_reflect__.dyn_attr".to_owned());
                }
            }
            return;
        }
        if self.is_dynamic_reflective_expr_or_alias(inner_val) {
            let is_io_recv = self.dynamic_reflective_has_io_or_path_receiver(inner_val);
            let is_fs_recv = self.dynamic_reflective_has_fs_or_path_receiver(inner_val);
            for name in names {
                let ent = self
                    .module_import_aliases
                    .entry((*name).to_owned())
                    .or_default();
                ent.insert("__pyrn_reflect__.dyn_attr".to_owned());
                if is_io_recv {
                    ent.insert("__pyrn_reflect__.io_dyn_attr".to_owned());
                }
                if is_fs_recv {
                    ent.insert("__pyrn_reflect__.fs_dyn_attr".to_owned());
                }
            }
        }
        if let Expr::Lambda(l) = inner_val
            && self.is_dynamic_reflective_expr_or_alias(&l.body)
        {
            for name in names {
                self.module_import_aliases
                    .entry((*name).to_owned())
                    .or_default()
                    .insert("__pyrn_reflect__.returning_fn".to_owned());
            }
        } else if let Some(rhs_d) = dotted_expr_name(inner_val)
            && self.reflective_returning_fns.contains(&rhs_d)
        {
            for name in names {
                self.module_import_aliases
                    .entry((*name).to_owned())
                    .or_default()
                    .insert("__pyrn_reflect__.returning_fn".to_owned());
            }
        }
        if let Some(rhs_d) = dotted_expr_name(inner_val) {
            if let Some(existing) = self.local_callable_aliases.get(&rhs_d).cloned() {
                for name in names {
                    self.local_callable_aliases
                        .entry((*name).to_owned())
                        .or_default()
                        .extend(existing.iter().cloned());
                }
            } else if self.is_candidate_imported_callee(&rhs_d) {
                for name in names {
                    self.local_callable_aliases
                        .entry((*name).to_owned())
                        .or_default()
                        .insert(rhs_d.clone());
                }
            }
        }
        let call_origins = self.resolve_call_result_origins(inner_val);
        if !call_origins.is_empty() {
            let io_call_origins = self.resolve_io_call_result_origins(inner_val);
            for name in names {
                self.local_call_result_origins
                    .entry((*name).to_owned())
                    .or_default()
                    .extend(call_origins.iter().cloned());
                if !io_call_origins.is_empty() {
                    self.local_io_call_result_origins
                        .entry((*name).to_owned())
                        .or_default()
                        .extend(io_call_origins.iter().cloned());
                }
            }
        }
        if self.is_three_arg_exists_expr_or_alias(inner_val) {
            for name in names {
                self.module_import_aliases
                    .entry((*name).to_owned())
                    .or_default()
                    .insert("__pyrn_reflect__.exists_3arg".to_owned());
            }
        }
        if self.is_opaque_profile_or_pdb_instance(inner_val) {
            for name in names {
                self.module_import_aliases
                    .entry((*name).to_owned())
                    .or_default()
                    .insert("__pyrn_opaque_runner__.profile_or_pdb".to_owned());
            }
        }
        if self.is_path_like_expr(inner_val) {
            let dynamic = self.path_target_is_dynamic(inner_val);
            for name in names {
                let targets = self
                    .module_import_aliases
                    .entry((*name).to_owned())
                    .or_default();
                targets.insert(PATH_INSTANCE_ALIAS.to_owned());
                if dynamic {
                    targets.insert(DYNAMIC_PATH_INSTANCE_ALIAS.to_owned());
                }
            }
        }
        if self.is_os_path_like_expr(inner_val) {
            for name in names {
                self.module_import_aliases
                    .entry((*name).to_owned())
                    .or_default()
                    .insert("__pyrn_os_path__.alias".to_owned());
            }
        }
        if let Some(refl_attr) = self.extract_reflected_literal_attr_name(inner_val) {
            let tail = refl_attr.rsplit('.').next().unwrap_or(refl_attr);
            if is_path_ctor_name(tail) {
                for name in names {
                    self.module_import_aliases
                        .entry((*name).to_owned())
                        .or_default()
                        .insert(format!("pathlib.{tail}"));
                }
            } else if tail == "Signature" {
                for name in names {
                    self.module_import_aliases
                        .entry((*name).to_owned())
                        .or_default()
                        .insert("inspect.Signature".to_owned());
                }
            }
        }
        if let Expr::Attribute(a) = inner_val {
            let attr = a.attr.as_str();
            let is_os_path = self.is_os_path_like_expr(&a.value);
            let alias_tag = if attr == "path" {
                Some("__pyrn_os_path__.alias".to_owned())
            } else if attr == "run" && self.is_opaque_profile_or_pdb_instance(&a.value) {
                Some("__pyrn_opaque_runner__.profile_or_pdb.run".to_owned())
            } else if is_unambiguous_fs_meta_escape_attr(attr)
                || ((is_unaudited_fs_metadata_attr(attr) || attr == "exists") && is_os_path)
            {
                Some(synth_fs_metadata_callee(attr, is_os_path))
            } else {
                None
            };
            if let Some(tag) = alias_tag {
                for name in names {
                    self.module_import_aliases
                        .entry((*name).to_owned())
                        .or_default()
                        .insert(tag.clone());
                }
            }
        }
        let Some(rhs_dotted) = dotted_expr_name(inner_val) else {
            return;
        };
        if self.expr_bases_include_sys(&rhs_dotted) {
            for name in names {
                self.module_import_aliases
                    .entry((*name).to_owned())
                    .or_default()
                    .insert("sys".to_owned());
            }
        }
        if let Some(canon_refl) = self.resolve_sys_reflective_callee(inner_val) {
            for name in names {
                self.module_import_aliases
                    .entry((*name).to_owned())
                    .or_default()
                    .insert(canon_refl.to_owned());
            }
        }
        if matches!(
            rhs_dotted.as_str(),
            "eval"
                | "exec"
                | "compile"
                | "setattr"
                | "delattr"
                | "__import__"
                | "open"
                | "open_code"
        ) && !self.namespace_bindings.contains(rhs_dotted.as_str())
        {
            for name in names {
                self.module_import_aliases
                    .entry((*name).to_owned())
                    .or_default()
                    .insert(format!("builtins.{rhs_dotted}"));
            }
        }
        let rhs_is_mod_head = self.is_imported_or_aliased_module_head(&rhs_dotted);
        for cand in self.expand_literal_getattr_bases(&rhs_dotted) {
            let trailing_io = if rhs_is_mod_head && !is_io_asset_module(&cand) {
                trailing_io_asset_module(&cand)
            } else {
                None
            };
            let is_tracked_alias = is_io_asset_module(&cand)
                || is_unaudited_process_or_ffi_module(&cand)
                || is_escapable_process_or_ffi_module(&cand)
                || is_unaudited_network_module(&cand)
                || is_direct_unaudited_process_callee(&cand)
                || is_escapable_dynamic_exec_callee(&cand)
                || is_direct_network_callee(&cand)
                || is_signature_introspection_callee(&cand)
                || is_opaque_code_exec_callee(&cand)
                || is_unconditional_annotation_evaluator_callee(&cand)
                || is_conditional_annotation_evaluator_callee(&cand)
                || is_opaque_profile_or_pdb_ctor(&cand)
                || matches!(
                    cand.as_str(),
                    "inspect"
                        | "inspect.Signature"
                        | "annotationlib"
                        | "typing"
                        | "typing_extensions"
                        | "typing.ForwardRef"
                        | "typing_extensions.ForwardRef"
                        | "types"
                        | "runpy"
                        | "timeit"
                        | "cProfile"
                        | "profile"
                        | "code"
                        | "codeop"
                        | "pdb"
                        | "doctest"
                        | "builtins.setattr"
                        | "builtins.delattr"
                        | "__pyrn_opaque_runner__.profile_or_pdb"
                )
                || cand == "__pyrn_builtins__.dyn_attr"
                || cand == "__pyrn_reflect__.dyn_attr"
                || cand == "__pyrn_reflect__.io_dyn_attr"
                || cand == "__pyrn_reflect__.fs_dyn_attr"
                || cand == "__pyrn_reflect__.exists_3arg"
                || cand == PATH_INSTANCE_ALIAS
                || cand == "__pyrn_os_path__.alias"
                || cand == "__pyrn_operator__.attrgetter_dyn"
                || cand
                    .rsplit_once('.')
                    .is_some_and(|(m, a)| is_known_io_module_attr(m, a));
            if is_tracked_alias {
                for name in names {
                    self.module_import_aliases
                        .entry((*name).to_owned())
                        .or_default()
                        .insert(cand.clone());
                }
            } else if let Some(tail_mod) = trailing_io {
                for name in names {
                    self.module_import_aliases
                        .entry((*name).to_owned())
                        .or_default()
                        .insert(tail_mod.to_owned());
                }
            }
        }
    }

    fn expr_bases_include_sys(&self, raw: &str) -> bool {
        self.expand_literal_getattr_bases(raw)
            .iter()
            .any(|b| b == "sys" || b.ends_with(".sys"))
    }

    fn expr_bases_first_io_module(&self, raw: &str) -> Option<String> {
        let is_mod_head = self.is_imported_or_aliased_module_head(raw);
        let bases = self.expand_literal_getattr_bases(raw);
        if let Some(exact) = bases.iter().find(|b| is_io_asset_module(b)) {
            return Some(exact.clone());
        }
        if is_mod_head {
            for b in &bases {
                if let Some(tail) = trailing_io_asset_module(b) {
                    return Some(tail.to_owned());
                }
            }
        }
        None
    }

    fn extract_any_constant_namespace_key<'b>(&self, expr: &'b Expr) -> Option<&'b str> {
        let (namespace, key_expr) = match expr {
            Expr::Subscript(sub) if matches!(sub.ctx, ast::ExprContext::Load) => {
                (sub.value.as_ref(), sub.slice.as_ref())
            }
            Expr::Call(call)
                if call.arguments.keywords.is_empty()
                    && (1..=2).contains(&call.arguments.args.len()) =>
            {
                let Expr::Attribute(attr) = call.func.as_ref() else {
                    return None;
                };
                if !matches!(attr.attr.as_str(), "get" | "pop" | "setdefault") {
                    return None;
                }
                (attr.value.as_ref(), &call.arguments.args[0])
            }
            _ => return None,
        };
        let Expr::Call(ns_call) = namespace else {
            return None;
        };
        if !ns_call.arguments.args.is_empty() || !ns_call.arguments.keywords.is_empty() {
            return None;
        }
        let is_ns_producer = match ns_call.func.as_ref() {
            Expr::Name(n) => {
                (is_namespace_builtin(n.id.as_str())
                    && !self.namespace_bindings.contains(n.id.as_str()))
                    || self
                        .expand_literal_getattr_bases(n.id.as_str())
                        .iter()
                        .any(|c| {
                            matches!(
                                c.as_str(),
                                "builtins.globals" | "builtins.locals" | "builtins.vars"
                            )
                        })
            }
            Expr::Attribute(a) if is_namespace_builtin(a.attr.as_str()) => {
                dotted_expr_name(&a.value)
                    .and_then(|raw| self.resolve_loader_module(&raw))
                    .as_deref()
                    == Some("builtins")
            }
            _ => false,
        };
        is_ns_producer.then(|| expr_as_str(key_expr)).flatten()
    }

    fn namespace_key_is_io_reader(&self, key: &str) -> bool {
        is_unambiguous_reflected_io_attr(key)
            || matches!(key, "exists" | "read_text" | "read_binary")
            || self.expand_literal_getattr_bases(key).iter().any(|cand| {
                is_io_asset_module(cand)
                    || cand
                        .rsplit_once('.')
                        .is_some_and(|(m, a)| is_known_io_module_attr(m, a))
            })
    }

    fn push_namespace_key_metadata_taints(&mut self, key: &str, taints: &mut Vec<String>) {
        if is_unaudited_fs_metadata_attr(key) || key == "exists" {
            self.push_taint_unique(taints, format!("call:reflect.fs.{key}"));
        }
        for cand in self.expand_literal_getattr_bases(key) {
            if let Some((m, attr)) = cand.rsplit_once('.')
                && is_io_asset_module(m)
                && (is_unaudited_fs_metadata_attr(attr) || attr == "exists")
            {
                self.push_taint_unique(taints, format!("call:reflect.fs.{attr}"));
            }
        }
    }

    fn extract_literal_path_receiver(
        &self,
        inner_base: &Expr,
        probe: &mut BTreeSet<String>,
    ) -> bool {
        match inner_base {
            Expr::Call(recv_call) => {
                let Some(recv_raw) = dotted_expr_name(&recv_call.func) else {
                    if let Some(refl_attr) =
                        self.extract_reflected_literal_attr_name(&recv_call.func)
                    {
                        let tail = refl_attr.rsplit('.').next().unwrap_or(refl_attr);
                        if is_path_ctor_name(tail) {
                            let (m, lit) = extract_io_call_asset_paths_status(
                                &format!("pathlib.{tail}"),
                                recv_call,
                                None,
                                probe,
                            );
                            return m && lit;
                        }
                    }
                    return false;
                };
                let mut recv_matched = false;
                let mut recv_all_literal = true;
                for cand in self.expand_literal_getattr_bases(&recv_raw) {
                    if matches!(
                        cand.as_str(),
                        "Path"
                            | "pathlib.Path"
                            | "PurePath"
                            | "pathlib.PurePath"
                            | "PurePosixPath"
                            | "pathlib.PurePosixPath"
                            | "PureWindowsPath"
                            | "pathlib.PureWindowsPath"
                            | "PosixPath"
                            | "pathlib.PosixPath"
                            | "WindowsPath"
                            | "pathlib.WindowsPath"
                    ) || cand.ends_with(".joinpath")
                    {
                        let (m, lit) =
                            extract_io_call_asset_paths_status(&cand, recv_call, None, probe);
                        if m {
                            recv_matched = true;
                            recv_all_literal &= lit;
                        }
                    }
                }
                recv_matched && recv_all_literal
            }
            Expr::BinOp(binop) if matches!(binop.op, Operator::Div) => {
                extract_path_div_chain(inner_base)
                    .is_some_and(|(joined, _)| record_io_asset_path_valid(&joined, probe))
            }
            _ => false,
        }
    }

    fn extract_literal_getattr_any<'b>(
        &self,
        call: &'b ast::ExprCall,
    ) -> Option<(&'b Expr, &'b str)> {
        let args = &call.arguments.args;
        if !call.arguments.keywords.is_empty()
            || !(2..=3).contains(&args.len())
            || args.iter().any(|a| matches!(a, Expr::Starred(_)))
            || !self.is_builtin_getattr_callee(&call.func)
        {
            return None;
        }
        let attr = expr_as_str(&args[1])?;
        Some((&args[0], attr))
    }

    fn extract_reflected_getattr_io_call(
        &mut self,
        inner_base: &Expr,
        attr_name: &str,
        outer_call: &ast::ExprCall,
        taints: &mut Vec<String>,
    ) -> bool {
        let cand_bases = dotted_expr_name(inner_base)
            .map(|raw| self.expand_literal_getattr_bases(&raw))
            .unwrap_or_default();
        let known_mod_io = cand_bases
            .iter()
            .any(|b| is_known_io_module_attr(b, attr_name));
        let is_unambiguous = is_unambiguous_reflected_io_attr(attr_name);
        let is_read_resource_attr = matches!(attr_name, "read_text" | "read_binary");
        let is_open_family = matches!(attr_name, "open" | "open_code" | "FileIO");
        let is_pkg_resource_attr = matches!(
            attr_name,
            "open_text" | "open_binary" | "read_text" | "read_binary" | "get_data"
        );
        let is_soft_fs_attr = attr_name == "walk";
        let is_soft_io_method = matches!(attr_name, "read" | "connect" | "Config");
        if !known_mod_io
            && !is_unambiguous
            && !is_read_resource_attr
            && attr_name != "exists"
            && !is_soft_fs_attr
            && !is_soft_io_method
        {
            return false;
        }

        let mut matched = false;
        let mut all_literal = true;
        for base in &cand_bases {
            if is_open_family && !is_path_taking_open_module(base) {
                continue;
            }
            let synthetic = format!("{base}.{attr_name}");
            let (m, lit) = extract_io_call_asset_paths_status(
                &synthetic,
                outer_call,
                Some(inner_base),
                &mut self.asset_path_refs,
            );
            if m {
                matched = true;
                all_literal &= lit;
            }
        }
        if !is_open_family && !is_pkg_resource_attr {
            for fallback in [attr_name.to_owned(), format!("_.{attr_name}")] {
                let (m, lit) = extract_io_call_asset_paths_status(
                    &fallback,
                    outer_call,
                    Some(inner_base),
                    &mut self.asset_path_refs,
                );
                if m {
                    matched = true;
                    all_literal &= lit;
                }
            }
        }

        // `getattr(Path("VERSION"), "open")("r")` / `getattr(ROOT / "VERSION", "stat")()` /
        // `getattr(Path("VERSION"), "read_bytes")()` / `getattr(Path("A"), "samefile")("B")`:
        // `Path` instance methods carry their path on the receiver expression rather than as
        // `outer_call`'s first argument.
        let has_path_or_resource_kwarg = outer_call.arguments.keywords.iter().any(|kw| {
            matches!(
                kw.arg.as_deref(),
                Some(
                    "file"
                        | "filename"
                        | "files"
                        | "path"
                        | "pathname"
                        | "top"
                        | "f1"
                        | "f2"
                        | "package"
                        | "resource"
                )
            )
        });
        let has_dir_fd = outer_call
            .arguments
            .keywords
            .iter()
            .any(|kw| kw.arg.as_deref() == Some("dir_fd"));
        let has_unpack = outer_call
            .arguments
            .args
            .iter()
            .any(|a| matches!(a, Expr::Starred(_)))
            || outer_call
                .arguments
                .keywords
                .iter()
                .any(|kw| kw.arg.is_none());
        let is_known_io_mod_recv = cand_bases.iter().any(|b| is_io_asset_module(b));
        if (!matched || !all_literal)
            && !has_dir_fd
            && !has_unpack
            && !is_known_io_mod_recv
            && !has_path_or_resource_kwarg
        {
            if is_receiver_path_io_attr(attr_name)
                && (outer_call.arguments.args.is_empty() || attr_name == "open")
            {
                let mut probe = BTreeSet::new();
                if self.extract_literal_path_receiver(inner_base, &mut probe) {
                    self.asset_path_refs.extend(probe);
                    matched = true;
                    all_literal = true;
                }
            } else if attr_name == "samefile"
                && outer_call.arguments.args.len() == 1
                && outer_call.arguments.keywords.is_empty()
            {
                let mut probe = BTreeSet::new();
                if self.extract_literal_path_receiver(inner_base, &mut probe)
                    && collect_io_path_arg(&outer_call.arguments.args[0], &mut probe)
                {
                    self.asset_path_refs.extend(probe);
                    matched = true;
                    all_literal = true;
                }
            }
        }

        if matches!(attr_name, "glob" | "iglob" | "rglob") && !known_mod_io {
            all_literal = false;
        }

        if matched && all_literal {
            // Byte-content hashes do not cover filesystem metadata (timestamps, permissions,
            // inode/link identity, or special-file mode), so reflected metadata/probe readers
            // retain their `call:reflect.fs.<attr>` CAS taint even when the path is a literal
            // (while still keeping exact `asset_path_refs` and `!uses_unresolvable_asset_io`).
            if is_unaudited_fs_metadata_attr(attr_name) || attr_name == "exists" {
                self.push_taint_unique(taints, format!("call:reflect.fs.{attr_name}"));
            }
            true
        } else {
            let has_explicit_path_arg =
                !outer_call.arguments.args.is_empty() || has_path_or_resource_kwarg || has_unpack;
            let must_fail_closed = known_mod_io
                || is_unambiguous
                || is_read_resource_attr
                || attr_name == "exists"
                || (is_soft_fs_attr && has_explicit_path_arg);
            if must_fail_closed {
                self.uses_unresolvable_asset_io = true;
                self.uses_unresolved_namespace = true;
                self.dynamic_import_reasons
                    .insert(format!("reflected_io:getattr.{attr_name}(<dynamic>)"));
                if is_unaudited_fs_metadata_attr(attr_name) || attr_name == "exists" {
                    self.push_taint_unique(taints, format!("call:reflect.fs.{attr_name}"));
                }
            }
            false
        }
    }

    fn resolve_sys_reflective_callee(&self, func: &Expr) -> Option<&'static str> {
        let dotted = dotted_expr_name(func)?;
        for cand in self.expand_literal_getattr_bases(&dotted) {
            match cand.as_str() {
                "getattr" | "builtins.getattr" => return Some("builtins.getattr"),
                "vars" | "builtins.vars" => return Some("builtins.vars"),
                "attrgetter" | "operator.attrgetter" | "_operator.attrgetter" => {
                    return Some("operator.attrgetter");
                }
                "methodcaller" | "operator.methodcaller" | "_operator.methodcaller" => {
                    return Some("operator.methodcaller");
                }
                "__pyrn_operator__.attrgetter_bound" => {
                    return Some("__pyrn_operator__.attrgetter_bound");
                }
                "__pyrn_operator__.methodcaller_bound" => {
                    return Some("__pyrn_operator__.methodcaller_bound");
                }
                "getattr_static" | "inspect.getattr_static" => {
                    return Some("inspect.getattr_static");
                }
                "getmembers" | "inspect.getmembers" => return Some("inspect.getmembers"),
                "getmembers_static" | "inspect.getmembers_static" => {
                    return Some("inspect.getmembers_static");
                }
                _ if cand == "__getattribute__" || cand.ends_with(".__getattribute__") => {
                    return Some("object.__getattribute__");
                }
                _ => {}
            }
        }
        None
    }

    fn is_builtin_getattr_callee(&self, func: &Expr) -> bool {
        self.resolve_sys_reflective_callee(func) == Some("builtins.getattr")
    }

    fn extract_unshadowed_literal_getattr<'b>(&self, call: &'b ast::ExprCall) -> Option<&'b str> {
        let call_args = &call.arguments.args;
        if !call.arguments.keywords.is_empty()
            || !(2..=3).contains(&call_args.len())
            || call_args.iter().any(|a| matches!(a, Expr::Starred(_)))
        {
            return None;
        }
        let attr_name = expr_as_str(&call_args[1])?;
        let is_unshadowed = match call.func.as_ref() {
            Expr::Name(n) => {
                n.id.as_str() == "getattr"
                    && !self.namespace_bindings.contains("getattr")
                    && !self.namespace_bindings.contains("*")
            }
            Expr::Attribute(a) if a.attr.as_str() == "getattr" => {
                matches!(
                    a.value.as_ref(),
                    Expr::Name(n) if self.verified_builtins_aliases.contains(n.id.as_str())
                )
            }
            _ => false,
        };
        is_unshadowed.then_some(attr_name)
    }

    fn expand_literal_getattr_bases(&self, raw_base: &str) -> BTreeSet<String> {
        let mut bases = BTreeSet::new();
        bases.insert(raw_base.to_owned());
        if let Some(canon) = self.resolve_loader_module(raw_base) {
            bases.insert(canon);
        }
        let (head, tail) = match raw_base.split_once('.') {
            Some((h, t)) => (h, Some(t)),
            None => (raw_base, None),
        };
        let push_expanded = |target: &str, out: &mut BTreeSet<String>| {
            if let Some(t) = tail {
                out.insert(format!("{target}.{t}"));
            } else {
                out.insert(target.to_owned());
            }
        };
        if let Some(origin) = self.provenance.imports.get(head) {
            match origin {
                ImportOrigin::WholeModule(m) => push_expanded(m, &mut bases),
                ImportOrigin::From { module, orig_name } => {
                    push_expanded(&format!("{module}.{orig_name}"), &mut bases);
                }
            }
        }
        if let Some(targets) = self.module_import_aliases.get(head) {
            for target in targets {
                push_expanded(target, &mut bases);
            }
        }
        bases
    }

    fn byte_offset_to_line_1based(&mut self, offset: u32) -> u32 {
        if self.line_starts.is_empty() {
            self.line_starts.push(0);
            for (idx, &b) in self.source.as_bytes().iter().enumerate() {
                if b == b'\n' {
                    self.line_starts.push((idx + 1) as u32);
                }
            }
        }
        match self.line_starts.binary_search(&offset) {
            Ok(i) => (i + 1) as u32,
            Err(i) => i.max(1) as u32,
        }
    }

    fn record_bare_os_or_path_escape(&mut self) {
        self.has_bare_os_escape = true;
        if let Some(ref sym) = self.current_enclosing_symbol {
            self.symbol_bare_os_escape.insert(sym.clone());
        } else {
            self.module_bare_os_escape = true;
        }
        if let Some(ref qual) = self.current_fn_qualname {
            self.fn_bare_os_escape.insert(qual.clone());
        } else {
            self.top_level_bare_os_escape = true;
        }
    }

    fn is_fs_or_path_receiver_expr(&self, expr: &Expr) -> bool {
        let inner = unwrap_named_expr(expr);
        self.is_path_like_expr(inner)
            || self.is_os_path_like_expr(inner)
            || dotted_expr_name(inner)
                .and_then(|raw| self.expr_bases_first_io_module(&raw))
                .is_some_and(|m| is_unaudited_fs_io_module(&m))
    }

    fn dynamic_reflective_has_fs_or_path_receiver(&self, expr: &Expr) -> bool {
        let inner = unwrap_named_expr(expr);
        match inner {
            Expr::If(i) => {
                self.dynamic_reflective_has_fs_or_path_receiver(&i.body)
                    || self.dynamic_reflective_has_fs_or_path_receiver(&i.orelse)
            }
            Expr::BoolOp(b) => b
                .values
                .iter()
                .any(|v| self.dynamic_reflective_has_fs_or_path_receiver(v)),
            Expr::List(l) => l
                .elts
                .iter()
                .any(|e| self.dynamic_reflective_has_fs_or_path_receiver(e)),
            Expr::Tuple(t) => t
                .elts
                .iter()
                .any(|e| self.dynamic_reflective_has_fs_or_path_receiver(e)),
            Expr::Set(s) => s
                .elts
                .iter()
                .any(|e| self.dynamic_reflective_has_fs_or_path_receiver(e)),
            Expr::Dict(d) => d
                .items
                .iter()
                .any(|item| self.dynamic_reflective_has_fs_or_path_receiver(&item.value)),
            Expr::Subscript(s) => match unwrap_named_expr(&s.value) {
                Expr::Attribute(a) if a.attr.as_str() == "__dict__" => {
                    self.is_fs_or_path_receiver_expr(&a.value)
                        && Self::is_reflective_io_key_or_dynamic(&s.slice)
                }
                Expr::Call(c)
                    if self.resolve_sys_reflective_callee(&c.func) == Some("builtins.vars") =>
                {
                    c.arguments
                        .args
                        .first()
                        .is_some_and(|a| self.is_fs_or_path_receiver_expr(a))
                        && Self::is_reflective_io_key_or_dynamic(&s.slice)
                }
                _ => self.dynamic_reflective_has_fs_or_path_receiver(&s.value),
            },
            Expr::Call(c) => {
                if let Some(kind) = self.resolve_sys_reflective_callee(&c.func) {
                    let args = &c.arguments.args;
                    match kind {
                        "builtins.getattr" => {
                            self.extract_literal_getattr_any(c).is_none()
                                && args
                                    .first()
                                    .is_some_and(|a| self.is_fs_or_path_receiver_expr(a))
                        }
                        "object.__getattribute__" => {
                            self.dynamic_reflective_lookup_kind(inner).is_some()
                                && (args
                                    .first()
                                    .is_some_and(|a| self.is_fs_or_path_receiver_expr(a))
                                    || matches!(
                                        unwrap_named_expr(&c.func),
                                        Expr::Attribute(a)
                                            if self.is_fs_or_path_receiver_expr(&a.value)
                                    ))
                        }
                        "inspect.getattr_static"
                        | "inspect.getmembers"
                        | "inspect.getmembers_static" => {
                            self.dynamic_reflective_lookup_kind(inner).is_some()
                                && args
                                    .first()
                                    .is_some_and(|a| self.is_fs_or_path_receiver_expr(a))
                        }
                        _ => false,
                    }
                } else {
                    false
                }
            }
            other => dotted_expr_name(other).is_some_and(|raw| {
                self.module_import_aliases
                    .get(&raw)
                    .is_some_and(|s| s.contains("__pyrn_reflect__.fs_dyn_attr"))
                    || self
                        .expand_literal_getattr_bases(&raw)
                        .contains("__pyrn_reflect__.fs_dyn_attr")
            }),
        }
    }

    fn record_unknown_receiver_dyn_reflect_escape(&mut self, expr: &Expr) {
        if let Some(ref sym) = self.current_enclosing_symbol {
            self.symbol_escaped_dyn_reflect.insert(sym.clone());
        } else {
            self.module_escaped_dyn_reflect = true;
        }
        let in_post_init = self
            .current_fn_qualname
            .as_deref()
            .is_some_and(|qual| qual.ends_with(".__post_init__"));
        let field_line = in_post_init
            .then(|| self.dataclass_field_read_line(expr))
            .flatten();
        if let Some(ref qual) = self.current_fn_qualname {
            self.fn_escaped_dyn_reflect.insert(qual.clone());
            if in_post_init {
                let sites = self
                    .dataclass_field_read_lines
                    .entry(qual.clone())
                    .or_insert_with(|| Some(BTreeSet::new()));
                if let Some(line) = field_line {
                    if let Some(sites) = sites {
                        sites.insert(line);
                    }
                } else {
                    *sites = None;
                }
            }
        } else {
            self.top_level_escaped_dyn_reflect = true;
        }
    }

    fn dataclass_field_read_line(&mut self, expr: &Expr) -> Option<u32> {
        let Expr::Call(call) = expr else {
            return None;
        };
        let [Expr::Name(_), Expr::Attribute(field_name)] = call.arguments.args.as_slice() else {
            return None;
        };
        if !matches!(call.func.as_ref(), Expr::Name(name) if name.id.as_str() == "getattr")
            || !call.arguments.keywords.is_empty()
            || field_name.attr.as_str() != "name"
            || !matches!(field_name.value.as_ref(), Expr::Name(_))
        {
            return None;
        }
        let range = call.range();
        let start = self.byte_offset_to_line_1based(range.start().into());
        let end = self.byte_offset_to_line_1based(u32::from(range.end()) - 1);
        (start == end).then_some(start)
    }

    fn is_io_or_path_receiver_expr(&self, expr: &Expr) -> bool {
        let inner = unwrap_named_expr(expr);
        self.is_path_like_expr(inner)
            || self.is_os_path_like_expr(inner)
            || dotted_expr_name(inner)
                .and_then(|raw| self.expr_bases_first_io_module(&raw))
                .is_some()
            || self.reflective_dict_has_io_module_receiver(inner)
    }

    fn dynamic_reflective_has_io_or_path_receiver(&self, expr: &Expr) -> bool {
        let inner = unwrap_named_expr(expr);
        match inner {
            Expr::If(i) => {
                self.dynamic_reflective_has_io_or_path_receiver(&i.body)
                    || self.dynamic_reflective_has_io_or_path_receiver(&i.orelse)
            }
            Expr::BoolOp(b) => b
                .values
                .iter()
                .any(|v| self.dynamic_reflective_has_io_or_path_receiver(v)),
            Expr::List(l) => l
                .elts
                .iter()
                .any(|e| self.dynamic_reflective_has_io_or_path_receiver(e)),
            Expr::Tuple(t) => t
                .elts
                .iter()
                .any(|e| self.dynamic_reflective_has_io_or_path_receiver(e)),
            Expr::Set(s) => s
                .elts
                .iter()
                .any(|e| self.dynamic_reflective_has_io_or_path_receiver(e)),
            Expr::Dict(d) => d
                .items
                .iter()
                .any(|item| self.dynamic_reflective_has_io_or_path_receiver(&item.value)),
            Expr::Subscript(s) => {
                self.reflective_dict_has_io_module_receiver(&s.value)
                    && Self::is_reflective_io_key_or_dynamic(&s.slice)
                    || self.dynamic_reflective_has_io_or_path_receiver(&s.value)
            }
            Expr::Attribute(a) if a.attr.as_str() == "__dict__" => {
                self.is_io_or_path_receiver_expr(&a.value)
            }
            Expr::Call(c) => {
                if let Some(kind) = self.resolve_sys_reflective_callee(&c.func) {
                    let args = &c.arguments.args;
                    match kind {
                        "builtins.getattr" => {
                            self.extract_literal_getattr_any(c).is_none()
                                && args
                                    .first()
                                    .is_some_and(|a| self.is_io_or_path_receiver_expr(a))
                        }
                        "builtins.vars" => args
                            .first()
                            .is_some_and(|a| self.is_io_or_path_receiver_expr(a)),
                        "object.__getattribute__" => {
                            self.dynamic_reflective_lookup_kind(inner).is_some()
                                && (args
                                    .first()
                                    .is_some_and(|a| self.is_io_or_path_receiver_expr(a))
                                    || matches!(
                                        unwrap_named_expr(&c.func),
                                        Expr::Attribute(a)
                                            if self.is_io_or_path_receiver_expr(&a.value)
                                    ))
                        }
                        "inspect.getattr_static"
                        | "inspect.getmembers"
                        | "inspect.getmembers_static" => {
                            self.dynamic_reflective_lookup_kind(inner).is_some()
                                && args
                                    .first()
                                    .is_some_and(|a| self.is_io_or_path_receiver_expr(a))
                        }
                        "operator.attrgetter" | "operator.methodcaller" => {
                            self.dynamic_reflective_lookup_kind(inner).is_some()
                        }
                        _ => false,
                    }
                } else if let Expr::Attribute(a) = unwrap_named_expr(&c.func)
                    && matches!(
                        a.attr.as_str(),
                        "get" | "pop" | "setdefault" | "values" | "items"
                    )
                {
                    self.reflective_dict_has_io_module_receiver(&a.value)
                        || self.dynamic_reflective_has_io_or_path_receiver(&a.value)
                } else if let Some(dotted) = dotted_expr_name(&c.func) {
                    let expanded = self.expand_literal_getattr_bases(&dotted);
                    if expanded.iter().any(|b| {
                        matches!(
                            b.as_str(),
                            "dict" | "builtins.dict" | "partial" | "functools.partial"
                        )
                    }) {
                        c.arguments
                            .args
                            .first()
                            .is_some_and(|a| self.dynamic_reflective_has_io_or_path_receiver(a))
                    } else if self.reflective_returning_fns.contains(&dotted)
                        || expanded
                            .iter()
                            .any(|b| b == "__pyrn_reflect__.returning_fn")
                    {
                        c.arguments
                            .args
                            .iter()
                            .chain(c.arguments.keywords.iter().map(|kw| &kw.value))
                            .any(|a| self.is_io_or_path_receiver_expr(a))
                    } else {
                        false
                    }
                } else if let Expr::Lambda(l) = unwrap_named_expr(&c.func) {
                    self.is_dynamic_reflective_expr_or_alias(&l.body)
                        && c.arguments
                            .args
                            .iter()
                            .chain(c.arguments.keywords.iter().map(|kw| &kw.value))
                            .any(|a| self.is_io_or_path_receiver_expr(a))
                } else {
                    false
                }
            }
            other => dotted_expr_name(other).is_some_and(|raw| {
                self.module_import_aliases
                    .get(&raw)
                    .is_some_and(|s| s.contains("__pyrn_reflect__.io_dyn_attr"))
                    || self
                        .expand_literal_getattr_bases(&raw)
                        .contains("__pyrn_reflect__.io_dyn_attr")
            }),
        }
    }

    fn record_signature_introspection(&mut self) {
        if let Some(ref sym) = self.current_enclosing_symbol {
            self.symbol_signature_introspection.insert(sym.clone());
        } else {
            self.module_calls_signature_introspection = true;
        }
    }

    fn is_candidate_imported_callee(&self, raw: &str) -> bool {
        let head = raw.split('.').next().unwrap_or("");
        if head.is_empty() {
            return false;
        }
        if self.imported_symbol_bindings.contains(head)
            || self.imported_module_bindings.contains(head)
        {
            return true;
        }
        !self.local_bound_names.contains(head)
            && (self.provenance.imports.contains_key(head)
                || self.module_import_aliases.contains_key(head)
                || self.namespace_bindings.contains("*"))
    }

    fn resolve_call_result_origins(&self, expr: &Expr) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        match unwrap_named_expr(expr) {
            Expr::If(i) => {
                out.extend(self.resolve_call_result_origins(&i.body));
                out.extend(self.resolve_call_result_origins(&i.orelse));
            }
            Expr::BoolOp(b) => {
                for v in &b.values {
                    out.extend(self.resolve_call_result_origins(v));
                }
            }
            Expr::List(l) => {
                for e in &l.elts {
                    out.extend(self.resolve_call_result_origins(e));
                }
            }
            Expr::Tuple(t) => {
                for e in &t.elts {
                    out.extend(self.resolve_call_result_origins(e));
                }
            }
            Expr::Set(s) => {
                for e in &s.elts {
                    out.extend(self.resolve_call_result_origins(e));
                }
            }
            Expr::Dict(d) => {
                for item in &d.items {
                    out.extend(self.resolve_call_result_origins(&item.value));
                }
            }
            Expr::Call(c) => {
                if let Some(raw) = dotted_expr_name(&c.func) {
                    if let Some((head, tail)) = raw.split_once('.')
                        && let Some(head_origins) = self.local_call_result_origins.get(head)
                    {
                        for ho in head_origins {
                            out.insert(format!("{ho}.{tail}"));
                        }
                    }
                    if let Some(aliased) = self.local_callable_aliases.get(&raw) {
                        out.extend(aliased.iter().cloned());
                    }
                    if self.is_candidate_imported_callee(&raw) {
                        out.insert(raw);
                    }
                } else if let Expr::Attribute(a) = unwrap_named_expr(&c.func) {
                    for base_origin in self.resolve_call_result_origins(&a.value) {
                        out.insert(format!("{base_origin}.{}", a.attr.as_str()));
                    }
                }
            }
            other => {
                if let Some(raw) = dotted_expr_name(other)
                    && let Some(origins) = self.local_call_result_origins.get(&raw)
                {
                    out.extend(origins.iter().cloned());
                }
            }
        }
        out
    }

    fn record_invoked_return_callee(
        &mut self,
        callee: String,
        range: ruff_text_size::TextRange,
        requires_bare_os: bool,
    ) {
        let effective = self.current_reflect_range.unwrap_or(range);
        let start_off: u32 = effective.start().into();
        let raw_end: u32 = effective.end().into();
        let end_off = if raw_end > start_off {
            raw_end - 1
        } else {
            start_off
        };
        let start_line = self.byte_offset_to_line_1based(start_off);
        let end_line = self.byte_offset_to_line_1based(end_off);
        let mut cands = self.expand_literal_getattr_bases(&callee);
        cands.insert(callee);
        for cand in cands {
            if cand.starts_with("__pyrn_") {
                continue;
            }
            let entry = (
                cand,
                self.current_enclosing_symbol.clone(),
                start_line,
                end_line,
                requires_bare_os,
            );
            if !self.invoked_return_callees.contains(&entry) {
                self.invoked_return_callees.push(entry);
            }
        }
    }

    fn call_has_io_or_path_arg(&self, expr: &Expr) -> bool {
        match unwrap_named_expr(expr) {
            Expr::Call(c) => c
                .arguments
                .args
                .iter()
                .chain(c.arguments.keywords.iter().map(|kw| &kw.value))
                .any(|a| self.is_io_or_path_receiver_expr(a)),
            _ => false,
        }
    }

    fn resolve_io_call_result_origins(&self, expr: &Expr) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        match unwrap_named_expr(expr) {
            Expr::If(i) => {
                out.extend(self.resolve_io_call_result_origins(&i.body));
                out.extend(self.resolve_io_call_result_origins(&i.orelse));
            }
            Expr::BoolOp(b) => {
                for v in &b.values {
                    out.extend(self.resolve_io_call_result_origins(v));
                }
            }
            Expr::List(l) => {
                for e in &l.elts {
                    out.extend(self.resolve_io_call_result_origins(e));
                }
            }
            Expr::Tuple(t) => {
                for e in &t.elts {
                    out.extend(self.resolve_io_call_result_origins(e));
                }
            }
            Expr::Set(s) => {
                for e in &s.elts {
                    out.extend(self.resolve_io_call_result_origins(e));
                }
            }
            Expr::Dict(d) => {
                for item in &d.items {
                    out.extend(self.resolve_io_call_result_origins(&item.value));
                }
            }
            call_expr @ Expr::Call(_) => {
                if self.call_has_io_or_path_arg(call_expr) {
                    out.extend(self.resolve_call_result_origins(call_expr));
                }
            }
            other => {
                if let Some(raw) = dotted_expr_name(other)
                    && let Some(origins) = self.local_io_call_result_origins.get(&raw)
                {
                    out.extend(origins.iter().cloned());
                }
            }
        }
        out
    }

    fn record_escaped_call_result_origin(&mut self, expr: &Expr) {
        let io_origins = self.resolve_io_call_result_origins(expr);
        let origins = self.resolve_call_result_origins(expr);
        for origin in origins {
            let requires_bare_os = !io_origins.contains(&origin);
            self.record_invoked_return_callee(origin, expr.range(), requires_bare_os);
        }
        match unwrap_named_expr(expr) {
            Expr::List(l) => {
                for e in &l.elts {
                    self.record_escaped_call_result_origin(e);
                }
            }
            Expr::Tuple(t) => {
                for e in &t.elts {
                    self.record_escaped_call_result_origin(e);
                }
            }
            Expr::Set(s) => {
                for e in &s.elts {
                    self.record_escaped_call_result_origin(e);
                }
            }
            Expr::Dict(d) => {
                for item in &d.items {
                    self.record_escaped_call_result_origin(&item.value);
                }
            }
            Expr::Lambda(l) => {
                self.record_escaped_call_result_origin(&l.body);
            }
            inner => {
                if let Some(raw) = dotted_expr_name(inner) {
                    if let Some(aliased) = self.local_callable_aliases.get(&raw).cloned() {
                        for a in aliased {
                            self.record_invoked_return_callee(a, inner.range(), true);
                        }
                    }
                    if self.is_candidate_imported_callee(&raw) {
                        self.record_invoked_return_callee(raw, inner.range(), true);
                    }
                }
            }
        }
    }

    fn expr_returns_dynamic_reflective(&self, expr: &Expr, local_refl: &BTreeSet<String>) -> bool {
        if self.is_dynamic_reflective_expr_or_alias(expr) {
            return true;
        }
        match unwrap_named_expr(expr) {
            Expr::If(i) => {
                self.expr_returns_dynamic_reflective(&i.body, local_refl)
                    || self.expr_returns_dynamic_reflective(&i.orelse, local_refl)
            }
            Expr::BoolOp(b) => b
                .values
                .iter()
                .any(|v| self.expr_returns_dynamic_reflective(v, local_refl)),
            Expr::Lambda(l) => self.expr_returns_dynamic_reflective(&l.body, local_refl),
            Expr::Name(n) => local_refl.contains(n.id.as_str()),
            _ => false,
        }
    }

    fn prescan_fn_body_returns(
        &self,
        body: &[Stmt],
        direct_refl: &mut bool,
        forwarded_callees: &mut BTreeSet<String>,
    ) {
        let mut local_refl: BTreeSet<String> = BTreeSet::new();
        let mut local_call_var: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut stmts_stack: Vec<&Stmt> = body.iter().collect();
        let mut all_stmts: Vec<&Stmt> = Vec::new();
        while let Some(st) = stmts_stack.pop() {
            all_stmts.push(st);
            match st {
                Stmt::If(i) => {
                    stmts_stack.extend(i.body.iter());
                    for cl in &i.elif_else_clauses {
                        stmts_stack.extend(cl.body.iter());
                    }
                }
                Stmt::For(f) => {
                    stmts_stack.extend(f.body.iter());
                    stmts_stack.extend(f.orelse.iter());
                }
                Stmt::While(w) => {
                    stmts_stack.extend(w.body.iter());
                    stmts_stack.extend(w.orelse.iter());
                }
                Stmt::With(w) => stmts_stack.extend(w.body.iter()),
                Stmt::Try(t) => {
                    stmts_stack.extend(t.body.iter());
                    for h in &t.handlers {
                        let ast::ExceptHandler::ExceptHandler(eh) = h;
                        stmts_stack.extend(eh.body.iter());
                    }
                    stmts_stack.extend(t.orelse.iter());
                    stmts_stack.extend(t.finalbody.iter());
                }
                Stmt::Match(m) => {
                    for case in &m.cases {
                        stmts_stack.extend(case.body.iter());
                    }
                }
                _ => {}
            }
        }
        // Small fixed-point over local aliases (`a = getattr(m, k); b = a; return b`).
        let mut changed = true;
        while changed {
            changed = false;
            for st in &all_stmts {
                let assign_pair: Option<(Vec<&str>, &Expr)> = match st {
                    Stmt::Assign(a) => {
                        let ns: Vec<&str> = a
                            .targets
                            .iter()
                            .filter_map(|t| match t {
                                Expr::Name(n) => Some(n.id.as_str()),
                                _ => None,
                            })
                            .collect();
                        (!ns.is_empty()).then_some((ns, &a.value))
                    }
                    Stmt::AnnAssign(a) => match (a.target.as_ref(), a.value.as_deref()) {
                        (Expr::Name(n), Some(v)) => Some((vec![n.id.as_str()], v)),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some((ns, val)) = assign_pair {
                    if self.expr_returns_dynamic_reflective(val, &local_refl) {
                        for n in &ns {
                            if local_refl.insert((*n).to_owned()) {
                                changed = true;
                            }
                        }
                    }
                    let inner = unwrap_named_expr(val);
                    if let Expr::Call(c) = inner
                        && let Some(raw) = dotted_expr_name(&c.func)
                    {
                        for n in &ns {
                            if local_call_var
                                .entry((*n).to_owned())
                                .or_default()
                                .insert(raw.clone())
                            {
                                changed = true;
                            }
                        }
                    } else if let Expr::Name(rn) = inner
                        && let Some(prev) = local_call_var.get(rn.id.as_str()).cloned()
                    {
                        for n in &ns {
                            let ent = local_call_var.entry((*n).to_owned()).or_default();
                            for item in &prev {
                                if ent.insert(item.clone()) {
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        for st in &all_stmts {
            if let Stmt::Return(r) = st
                && let Some(v) = &r.value
            {
                if self.expr_returns_dynamic_reflective(v, &local_refl) {
                    *direct_refl = true;
                }
                let inner = unwrap_named_expr(v);
                if let Expr::Call(c) = inner
                    && let Some(raw) = dotted_expr_name(&c.func)
                {
                    forwarded_callees.insert(raw);
                } else if let Expr::Name(rn) = inner
                    && let Some(prev) = local_call_var.get(rn.id.as_str())
                {
                    forwarded_callees.extend(prev.iter().cloned());
                }
            }
        }
    }

    fn prescan_reflective_returning_fns(&mut self, suite: &[Stmt]) {
        let mut forwards: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut defined_names: BTreeSet<String> = BTreeSet::new();
        let mut stack: Vec<(Option<String>, &Stmt)> = suite.iter().map(|s| (None, s)).collect();
        while let Some((cls_prefix, st)) = stack.pop() {
            match st {
                Stmt::FunctionDef(f) => {
                    let key = match &cls_prefix {
                        Some(cls) => format!("{cls}.{}", f.name.as_str()),
                        None => f.name.to_string(),
                    };
                    defined_names.insert(key.clone());
                    let mut is_refl = false;
                    let mut fwds = BTreeSet::new();
                    self.prescan_fn_body_returns(&f.body, &mut is_refl, &mut fwds);
                    if is_refl {
                        self.reflective_returning_fns.insert(key.clone());
                        self.top_level_reflective_returning.insert(key.clone());
                        if let Some(cls) = &cls_prefix
                            && matches!(f.name.as_str(), "__new__" | "__call__")
                        {
                            self.reflective_returning_fns.insert(cls.clone());
                            self.top_level_reflective_returning.insert(cls.clone());
                        }
                    }
                    if !fwds.is_empty() {
                        forwards.entry(key).or_default().extend(fwds);
                    }
                }
                Stmt::ClassDef(c) if cls_prefix.is_none() => {
                    let cname = c.name.to_string();
                    for inner in &c.body {
                        if matches!(
                            inner,
                            Stmt::FunctionDef(_)
                                | Stmt::If(_)
                                | Stmt::Try(_)
                                | Stmt::With(_)
                                | Stmt::Match(_)
                        ) {
                            stack.push((Some(cname.clone()), inner));
                        }
                    }
                }
                Stmt::Assign(a) if cls_prefix.is_none() => {
                    if let Expr::Lambda(l) = unwrap_named_expr(&a.value)
                        && self.is_dynamic_reflective_expr_or_alias(&l.body)
                    {
                        for t in &a.targets {
                            if let Expr::Name(n) = t {
                                self.reflective_returning_fns.insert(n.id.to_string());
                                self.top_level_reflective_returning.insert(n.id.to_string());
                            }
                        }
                    }
                }
                Stmt::AnnAssign(a) if cls_prefix.is_none() => {
                    if let (Expr::Name(n), Some(v)) = (a.target.as_ref(), a.value.as_deref())
                        && let Expr::Lambda(l) = unwrap_named_expr(v)
                        && self.is_dynamic_reflective_expr_or_alias(&l.body)
                    {
                        self.reflective_returning_fns.insert(n.id.to_string());
                        self.top_level_reflective_returning.insert(n.id.to_string());
                    }
                }
                Stmt::If(i) => {
                    let skip_branch = |test: Option<&Expr>| -> bool {
                        cls_prefix.is_none()
                            && test.is_some_and(|t| {
                                is_strictly_verified_type_checking(
                                    t,
                                    self.provenance,
                                    self.nested_rebindings,
                                ) || (is_verified_dunder_main_body_guard(t, self.provenance)
                                    && !self.nested_rebindings.contains("__name__")
                                    && !self.namespace_bindings.contains("*"))
                            })
                    };
                    if !skip_branch(Some(&i.test)) {
                        for inner in &i.body {
                            stack.push((cls_prefix.clone(), inner));
                        }
                    }
                    for cl in &i.elif_else_clauses {
                        if !skip_branch(cl.test.as_ref()) {
                            for inner in &cl.body {
                                stack.push((cls_prefix.clone(), inner));
                            }
                        }
                    }
                }
                Stmt::Try(t) => {
                    for inner in t
                        .body
                        .iter()
                        .chain(t.orelse.iter())
                        .chain(t.finalbody.iter())
                    {
                        stack.push((cls_prefix.clone(), inner));
                    }
                    for h in &t.handlers {
                        let ast::ExceptHandler::ExceptHandler(eh) = h;
                        for inner in &eh.body {
                            stack.push((cls_prefix.clone(), inner));
                        }
                    }
                }
                Stmt::With(w) => {
                    for inner in &w.body {
                        stack.push((cls_prefix.clone(), inner));
                    }
                }
                Stmt::For(f) => {
                    for inner in f.body.iter().chain(f.orelse.iter()) {
                        stack.push((cls_prefix.clone(), inner));
                    }
                }
                Stmt::While(w) => {
                    for inner in w.body.iter().chain(w.orelse.iter()) {
                        stack.push((cls_prefix.clone(), inner));
                    }
                }
                Stmt::Match(m) => {
                    for case in &m.cases {
                        for inner in &case.body {
                            stack.push((cls_prefix.clone(), inner));
                        }
                    }
                }
                _ => {}
            }
        }
        let mut changed = true;
        while changed {
            changed = false;
            for (sym, targets) in &forwards {
                if self.top_level_reflective_returning.contains(sym) {
                    continue;
                }
                if targets
                    .iter()
                    .any(|t| self.reflective_returning_fns.contains(t))
                {
                    self.reflective_returning_fns.insert(sym.clone());
                    self.top_level_reflective_returning.insert(sym.clone());
                    changed = true;
                }
            }
        }
        for (sym, targets) in forwards {
            if self.top_level_reflective_returning.contains(&sym) {
                continue;
            }
            for t in targets {
                if !defined_names.contains(&t) && self.is_candidate_imported_callee(&t) {
                    self.forwarded_return_callees
                        .entry(sym.clone())
                        .or_default()
                        .insert(t);
                }
            }
        }
    }

    fn prescan_local_reflective_returning_fns(&mut self, body: &[Stmt]) {
        let mut forwards: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for st in body {
            if let Stmt::FunctionDef(f) = st {
                let mut is_refl = false;
                let mut fwds = BTreeSet::new();
                self.prescan_fn_body_returns(&f.body, &mut is_refl, &mut fwds);
                if is_refl {
                    self.reflective_returning_fns.insert(f.name.to_string());
                } else if !fwds.is_empty() {
                    forwards.insert(f.name.to_string(), fwds);
                }
            }
        }
        let mut changed = true;
        while changed {
            changed = false;
            for (sym, targets) in &forwards {
                if self.reflective_returning_fns.contains(sym) {
                    continue;
                }
                if targets
                    .iter()
                    .any(|t| self.reflective_returning_fns.contains(t))
                {
                    self.reflective_returning_fns.insert(sym.clone());
                    changed = true;
                }
            }
        }
    }

    fn record_shared_hook_target_binding(&mut self, target: &Expr) {
        let mut names = Vec::new();
        collect_assign_target_names_rec(target, &mut names);
        if self.in_class_body {
            if names.iter().any(|n| is_shared_class_hook_name(n)) {
                self.current_class_has_shared_hook = true;
            }
        } else {
            for n in names {
                if is_shared_module_hook_name(n) {
                    self.has_shared_module_hook = true;
                    self.hook_symbols.insert(n.to_owned());
                }
            }
        }
    }

    fn take_dynamic_site_flags(&mut self) -> DynamicSiteFlags {
        DynamicSiteFlags {
            dyn_import: std::mem::take(&mut self.uses_unresolvable_dynamic_import),
            dyn_exec: std::mem::take(&mut self.uses_dynamic_file_exec),
            content_io: std::mem::take(&mut self.uses_unresolvable_asset_io),
            audited_io: std::mem::take(&mut self.uses_unresolvable_audited_asset_io),
            existence_io: std::mem::take(&mut self.uses_unresolvable_existence_asset_io),
            unresolved_namespace: std::mem::take(&mut self.uses_unresolved_namespace),
        }
    }

    fn restore_dynamic_site_flags(&mut self, saved: DynamicSiteFlags) {
        self.uses_unresolvable_dynamic_import = saved.dyn_import;
        self.uses_dynamic_file_exec = saved.dyn_exec;
        self.uses_unresolvable_asset_io = saved.content_io;
        self.uses_unresolvable_audited_asset_io = saved.audited_io;
        self.uses_unresolvable_existence_asset_io = saved.existence_io;
        self.uses_unresolved_namespace = saved.unresolved_namespace;
    }

    fn record_fn_dynamic_site_flags(
        &mut self,
        qual: &str,
        body: DynamicSiteFlags,
        is_static_lazy: bool,
    ) {
        let bm = body.to_mask();
        if bm == 0 && !body.unresolved_namespace {
            return;
        }
        self.any_dynamic_flags.or_assign(body);
        if bm != 0 {
            self.fn_dynamic_sites
                .entry(qual.to_owned())
                .and_modify(|m| *m |= bm)
                .or_insert(bm);
        }
        if is_static_lazy {
            if body.dyn_import {
                self.symbol_dynamic_import.insert(qual.to_owned());
            }
            if body.dyn_exec {
                self.symbol_dynamic_file_exec.insert(qual.to_owned());
            }
            if body.content_io {
                self.symbol_content_asset_io.insert(qual.to_owned());
            }
            if body.audited_io {
                self.symbol_audited_asset_io.insert(qual.to_owned());
            }
            if body.existence_io {
                self.symbol_existence_asset_io.insert(qual.to_owned());
            }
            if body.unresolved_namespace {
                self.symbol_unresolved_namespace.insert(qual.to_owned());
            }
        } else {
            self.non_lazy_fn_dynamic_flags.or_assign(body);
        }
    }

    fn record_current_reflect_span(&mut self) {
        let Some(sym) = self.current_enclosing_symbol.clone() else {
            return;
        };
        if let Some(range) = self.current_reflect_range {
            let start_off: u32 = range.start().into();
            let raw_end: u32 = range.end().into();
            let end_off = if raw_end > start_off {
                raw_end - 1
            } else {
                start_off
            };
            let start_line = self.byte_offset_to_line_1based(start_off);
            let end_line = self.byte_offset_to_line_1based(end_off);
            let sites = self.symbol_reflect_lines.entry(sym.clone()).or_default();
            sites.spans.push((start_line, end_line));
            if let Some(qual) = &self.current_fn_qualname
                && qual.split_once('.').is_some_and(|(name, _)| name == sym)
            {
                sites.methods.insert(qual.clone());
            } else {
                sites.unattributed = true;
            }
        } else {
            self.symbol_reflect_lines_incomplete.insert(sym);
        }
    }

    fn push_taint_unique(&mut self, taints: &mut Vec<String>, tag: String) {
        if is_reflect_taint_reason(&tag) {
            self.record_current_reflect_span();
        }
        if !taints.contains(&tag) {
            taints.push(tag);
        }
    }

    fn try_record_getattr_ctx_method(
        &mut self,
        f: &ast::StmtFunctionDef,
        top_sym: &str,
    ) -> Option<ruff_text_size::TextRange> {
        if f.is_async
            || !f.decorator_list.is_empty()
            || (f.name.starts_with("__") && f.name.ends_with("__"))
            || f.parameters.posonlyargs.len() + f.parameters.args.len() != 1
            || f.parameters.vararg.is_some()
            || !f.parameters.kwonlyargs.is_empty()
            || f.parameters.kwarg.is_some()
        {
            return None;
        }
        let param = f
            .parameters
            .posonlyargs
            .first()
            .or_else(|| f.parameters.args.first())?;
        if param.default.is_some() {
            return None;
        }
        let self_param = param.parameter.name.as_str();
        if self_param == "getattr" {
            return None;
        }
        let stmts = match f.body.first() {
            Some(Stmt::Expr(e)) if expr_is_str_literal(&e.value) => &f.body[1..],
            _ => f.body.as_slice(),
        };
        if stmts.len() != 1 {
            return None;
        }
        let Stmt::Return(ret) = &stmts[0] else {
            return None;
        };
        let Some(Expr::Dict(d)) = ret.value.as_deref() else {
            return None;
        };
        let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
        let mut req_range: Option<ruff_text_size::TextRange> = None;
        for item in &d.items {
            let key_str = expr_as_str(item.key.as_ref()?)?;
            if !seen_keys.insert(key_str) || matches!(item.value, Expr::Named(_)) {
                return None;
            }
            if key_str == "request" {
                let Expr::Call(c) = &item.value else {
                    return None;
                };
                if !matches!(c.func.as_ref(), Expr::Name(n) if n.id.as_str() == "getattr")
                    || self.extract_unshadowed_literal_getattr(c) != Some("request")
                    || c.arguments.args.len() != 3
                    || !c.arguments.keywords.is_empty()
                    || !matches!(&c.arguments.args[0], Expr::Name(n) if n.id.as_str() == self_param)
                    || !is_benign_getattr_ctx_default(&c.arguments.args[2], true)
                {
                    return None;
                }
                req_range = Some(c.range());
            } else if matches!(&item.value, Expr::Name(n) if n.id.as_str() == self_param)
                || is_benign_getattr_ctx_default(&item.value, false)
            {
                continue;
            } else if let Expr::Call(c) = &item.value
                && matches!(c.func.as_ref(), Expr::Name(n) if n.id.as_str() == "getattr")
                && let Some(attr) = self.extract_unshadowed_literal_getattr(c)
                && is_safe_getattr_ctx_aux_attr(attr)
                && c.arguments.args.len() == 3
                && c.arguments.keywords.is_empty()
                && matches!(&c.arguments.args[0], Expr::Name(n) if n.id.as_str() == self_param)
                && is_benign_getattr_ctx_default(&c.arguments.args[2], false)
            {
                continue;
            } else {
                return None;
            }
        }
        let rr = req_range?;
        let def_start_line = self.byte_offset_to_line_1based(f.range().start().into());
        let start_off: u32 = ret.range().start().into();
        let raw_end: u32 = ret.range().end().into();
        let end_off = if raw_end > start_off {
            raw_end - 1
        } else {
            start_off
        };
        let start_line = self.byte_offset_to_line_1based(start_off);
        let end_line = self.byte_offset_to_line_1based(end_off);
        // Require `return { ... }` on a strictly later line than `def ...:` so the enclosing
        // class body's `MAKE_FUNCTION` line never overlaps the method's armed `PY_START`.
        if start_line <= def_start_line {
            return None;
        }
        self.symbol_getattr_ctx_lines
            .entry(top_sym.to_owned())
            .or_default()
            .push((start_line, end_line));
        Some(rr)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_literal_getattr_effects(
        &mut self,
        base_expr: &Expr,
        attr_name: &str,
        has_default: bool,
        is_resolved_direct_io: bool,
        is_safe_sig_call: bool,
        is_audited_request_ctx: bool,
        taints: &mut Vec<String>,
    ) {
        let target_dotted = dotted_expr_name(base_expr);
        let cand_bases = target_dotted
            .as_deref()
            .map(|raw| self.expand_literal_getattr_bases(raw))
            .unwrap_or_default();

        let builtin_reflection =
            is_reflection_builtin(attr_name) && cand_bases.iter().any(|b| b == "builtins");
        if is_namespace_builtin(attr_name)
            || is_namespace_inspector(attr_name)
            || builtin_reflection
            || is_namespace_container(attr_name)
            || is_reflective_dunder_attr(attr_name)
            || matches!(
                attr_name,
                "getattr" | "setattr" | "delattr" | "eval" | "exec"
            )
        {
            self.uses_unresolved_namespace = true;
        }
        if is_annotation_evaluator(attr_name) {
            self.uses_unresolvable_dynamic_import = true;
            self.dynamic_import_reasons
                .insert(format!("eval_annotations:{attr_name}"));
            if is_unconditional_annotation_evaluator_attr(attr_name) || !is_safe_sig_call {
                self.push_taint_unique(taints, "call:reflect.eval".to_owned());
            }
        }
        if attr_name == "modules" {
            self.uses_unresolvable_dynamic_import = true;
            self.dynamic_import_reasons
                .insert("module_registry:sys.modules".to_owned());
        }
        if matches!(attr_name, "__dict__" | "__getattribute__") {
            if cand_bases.iter().any(|b| b == "sys" || b.ends_with(".sys")) {
                self.uses_unresolvable_dynamic_import = true;
                self.dynamic_import_reasons
                    .insert(format!("module_registry:sys.{attr_name}"));
            }
            if let Some(io_mod) = cand_bases.iter().find(|b| is_io_asset_module(b)) {
                self.uses_unresolvable_asset_io = true;
                self.dynamic_import_reasons
                    .insert(format!("reflected_io:{io_mod}.{attr_name}"));
            }
            for base in &cand_bases {
                self.push_reflective_module_taint(base, true, taints);
            }
        }
        if matches!(attr_name, "__builtins__" | "f_builtins") {
            self.uses_unresolvable_asset_io = true;
            self.dynamic_import_reasons
                .insert(format!("reflected_io:{attr_name}"));
            self.push_taint_unique(taints, "call:reflect.builtins".to_owned());
        }
        if matches!(attr_name, "__defaults__" | "__kwdefaults__") {
            self.uses_unresolved_namespace = true;
            self.uses_unresolvable_asset_io = true;
            self.dynamic_import_reasons
                .insert(format!("reflected_io:{attr_name}"));
            self.push_taint_unique(taints, "call:reflect.defaults".to_owned());
        }
        if attr_name == "getfixturevalue" {
            self.push_taint_unique(taints, "call:reflect.getfixturevalue".to_owned());
        }
        let is_inspect_sig_recv = cand_bases
            .iter()
            .any(|b| matches!(b.as_str(), "inspect" | "inspect.Signature"));
        if matches!(attr_name, "getfullargspec" | "getargspec" | "getcallargs")
            || (is_inspect_sig_recv && matches!(attr_name, "signature" | "from_callable"))
        {
            self.record_signature_introspection();
        }
        if !is_safe_sig_call
            && matches!(attr_name, "signature" | "from_callable")
            && (is_inspect_sig_recv || attr_name == "from_callable" || !has_default)
        {
            self.uses_unresolvable_dynamic_import = true;
            self.uses_unresolved_namespace = true;
            self.dynamic_import_reasons
                .insert(format!("eval_annotations:getattr.{attr_name}"));
            self.push_taint_unique(taints, "call:reflect.eval".to_owned());
        }
        let known_mod_io = cand_bases
            .iter()
            .any(|b| is_known_io_module_attr(b, attr_name));
        let reflect_exists = attr_name == "exists" && (known_mod_io || !has_default);
        if !is_resolved_direct_io
            && (is_unambiguous_reflected_io_attr(attr_name)
                || matches!(attr_name, "read_text" | "read_binary")
                || known_mod_io
                || reflect_exists)
        {
            self.uses_unresolvable_asset_io = true;
            self.uses_unresolved_namespace = true;
            self.dynamic_import_reasons
                .insert(format!("reflected_io:getattr.{attr_name}"));
            if is_unaudited_fs_metadata_attr(attr_name) || reflect_exists {
                self.push_taint_unique(taints, format!("call:reflect.fs.{attr_name}"));
            }
        }
        if is_checkout_location_attr(attr_name) {
            push_checkout_loc_tag(taints);
        }
        if is_interpreter_location_attr(attr_name)
            && cand_bases
                .iter()
                .any(|base| base == "sys" || base.ends_with(".sys"))
        {
            self.push_taint_unique(taints, INTERPRETER_LOCATION_TAINT.to_owned());
        }
        if attr_name == "__doc__"
            || is_source_reader_name(attr_name)
            || (is_dis_line_reader(attr_name) && cand_bases.contains("dis"))
        {
            self.uses_source_introspection = true;
        }

        let mut emitted_call_taint = false;
        let mut emitted_network_taint = false;
        for base in &cand_bases {
            if is_dynamic_import_loader_module(base) {
                self.uses_unresolvable_dynamic_import = true;
                self.dynamic_import_reasons
                    .insert(format!("getattr:{base}"));
            }
            let synthetic = format!("{base}.{attr_name}");
            if let Some(canon) = self.resolve_dynamic_import_callee(&synthetic) {
                self.uses_unresolvable_dynamic_import = true;
                self.dynamic_import_reasons
                    .insert(format!("getattr:{canon}"));
            }
            let is_subprocess_or_exec_call = matches!(
                synthetic.as_str(),
                "subprocess.run"
                    | "subprocess.Popen"
                    | "subprocess.call"
                    | "subprocess.check_output"
                    | "subprocess.check_call"
                    | "os.popen"
            ) || is_direct_unaudited_process_callee(&synthetic)
                || synthetic.ends_with(".Popen")
                || synthetic.ends_with(".create_subprocess_exec")
                || synthetic.ends_with(".create_subprocess_shell");
            if is_subprocess_or_exec_call {
                self.push_taint_unique(taints, format!("call:{synthetic}"));
                self.uses_dynamic_file_exec = true;
                self.dynamic_import_reasons.insert(synthetic.clone());
                emitted_call_taint = true;
            }
            if matches!(
                synthetic.as_str(),
                "pydoc.locate"
                    | "pydoc.resolve"
                    | "pydoc.safeimport"
                    | "logging.config.dictConfig"
                    | "logging.config.fileConfig"
            ) {
                self.uses_unresolvable_dynamic_import = true;
                self.uses_unresolved_namespace = true;
                self.dynamic_import_reasons
                    .insert(format!("getattr:{synthetic}"));
            }
            if matches!(
                synthetic.as_str(),
                "timeit.timeit"
                    | "timeit.repeat"
                    | "cProfile.run"
                    | "cProfile.runctx"
                    | "profile.run"
                    | "profile.runctx"
                    | "code.compile_command"
                    | "code.InteractiveInterpreter.runsource"
                    | "pdb.run"
                    | "pdb.runeval"
                    | "pdb.runcall"
                    | "doctest.run_docstring_examples"
                    | "doctest.testmod"
                    | "doctest.testfile"
            ) {
                self.uses_unresolvable_dynamic_import = true;
                self.uses_dynamic_file_exec = true;
                self.uses_unresolved_namespace = true;
                self.dynamic_import_reasons
                    .insert(format!("getattr:{synthetic}"));
            }
            if is_opaque_code_exec_callee(&synthetic) {
                self.uses_dynamic_file_exec = true;
                self.dynamic_import_reasons
                    .insert(format!("getattr:{synthetic}"));
                let tag = if synthetic == "builtins.compile" {
                    "call:reflect.compile"
                } else {
                    "call:reflect.exec"
                };
                self.push_taint_unique(taints, tag.to_owned());
            }
            let is_extra_file_exec = matches!(
                synthetic.as_str(),
                "pytest.main" | "builtins.exec" | "builtins.eval" | "builtins.compile"
            ) || synthetic.ends_with(".run_path")
                || synthetic.ends_with(".run_module")
                || synthetic.ends_with(".spec_from_file_location")
                || synthetic.ends_with(".SourceFileLoader")
                || synthetic.ends_with(".runpytest")
                || synthetic.ends_with(".runpytest_subprocess")
                || synthetic.ends_with(".runpytest_inprocess")
                || synthetic.ends_with(".runpython");
            if is_extra_file_exec {
                self.uses_dynamic_file_exec = true;
                self.dynamic_import_reasons.insert(synthetic.clone());
            }
            if is_direct_network_callee(&synthetic) {
                self.push_taint_unique(taints, format!("network:{synthetic}"));
                emitted_network_taint = true;
            }
            if matches!(synthetic.as_str(), "ast.parse" | "tokenize.generate_tokens") {
                self.uses_source_introspection = true;
            }
            if matches!(
                synthetic.as_str(),
                "os.environ"
                    | "os.environb"
                    | "os.getenv"
                    | "os.getenvb"
                    | "environ.get"
                    | "environb.get"
                    | "os.listdir"
                    | "os.scandir"
                    | "builtins.open"
                    | "io.open"
                    | "unittest.mock.patch"
            ) {
                self.uses_unresolved_namespace = true;
            }
            if matches!(synthetic.as_str(), "django.urls.reverse" | "urls.reverse") {
                self.uses_django_client_or_url = true;
            }
        }

        // Receiver-agnostic fallbacks so indirect module variables (`m = os; getattr(m, "system")`)
        // and call-based or cross-module mutations (`setattr(platform, "system", os.system)`)
        // cannot bypass static call/network/exec/env/Django tracking either. Direct
        // `platform.system()` calls remain unaffected; only reflective `getattr(..., "system")`
        // emits `call:getattr.system`.
        if is_unaudited_exec_attr(attr_name) {
            if !emitted_call_taint {
                self.push_taint_unique(taints, format!("call:getattr.{attr_name}"));
            }
            self.uses_dynamic_file_exec = true;
            self.dynamic_import_reasons
                .insert(format!("getattr.{attr_name}"));
            self.uses_unresolved_namespace = true;
        } else if !emitted_call_taint {
            let audited_fallback = match attr_name {
                "Popen" => Some("subprocess.Popen"),
                "popen" => Some("os.popen"),
                "check_output" => Some("subprocess.check_output"),
                "check_call" => Some("subprocess.check_call"),
                "create_subprocess_exec" => Some("asyncio.create_subprocess_exec"),
                "create_subprocess_shell" => Some("asyncio.create_subprocess_shell"),
                _ => None,
            };
            if let Some(callee) = audited_fallback {
                self.push_taint_unique(taints, format!("call:{callee}"));
                self.uses_dynamic_file_exec = true;
                self.dynamic_import_reasons.insert(callee.to_owned());
            }
        }
        if !emitted_network_taint {
            match attr_name {
                "create_connection" => {
                    self.push_taint_unique(taints, "network:socket.create_connection".to_owned());
                }
                "urlopen" => {
                    self.push_taint_unique(taints, "network:urllib.request.urlopen".to_owned());
                }
                "getaddrinfo" | "getnameinfo" | "gethostbyname" | "gethostbyname_ex"
                | "gethostbyaddr" | "getfqdn" | "getservbyname" | "getservbyport"
                | "getprotobyname" | "sethostname" | "create_server" => {
                    self.push_taint_unique(taints, format!("network:socket.{attr_name}"));
                }
                "get" | "post" | "put" | "delete" | "patch" => {
                    self.push_taint_unique(taints, format!("network:getattr.{attr_name}"));
                }
                "request" => {
                    let tag = if is_audited_request_ctx {
                        GETATTR_REQUEST_CTX_TAINT.to_owned()
                    } else {
                        "network:getattr.request".to_owned()
                    };
                    self.push_taint_unique(taints, tag);
                }
                _ => {}
            }
        }
        if let Some(tag) = opaque_exec_taint_for_attr(attr_name) {
            self.uses_dynamic_file_exec = true;
            self.dynamic_import_reasons
                .insert(format!("getattr.{attr_name}"));
            self.push_taint_unique(taints, tag.to_owned());
        }
        if matches!(
            attr_name,
            "run_path"
                | "run_module"
                | "spec_from_file_location"
                | "SourceFileLoader"
                | "runpytest"
                | "runpytest_subprocess"
                | "runpytest_inprocess"
                | "runpython"
                | "exec"
                | "eval"
        ) {
            self.uses_dynamic_file_exec = true;
            self.dynamic_import_reasons
                .insert(format!("getattr.{attr_name}"));
        }
        if matches!(
            attr_name,
            "import_module"
                | "__import__"
                | "import_string"
                | "resolve_name"
                | "iter_modules"
                | "walk_packages"
                | "dictConfig"
                | "fileConfig"
                | "safeimport"
        ) {
            self.uses_unresolvable_dynamic_import = true;
            self.dynamic_import_reasons
                .insert(format!("getattr.{attr_name}"));
        }
        if matches!(
            attr_name,
            "runctx"
                | "compile_command"
                | "runeval"
                | "run_docstring_examples"
                | "testmod"
                | "testfile"
        ) {
            self.uses_unresolvable_dynamic_import = true;
            self.uses_dynamic_file_exec = true;
            self.dynamic_import_reasons
                .insert(format!("getattr.{attr_name}"));
        }
        if matches!(
            attr_name,
            "environ" | "environb" | "getenv" | "getenvb" | "call_command"
        ) {
            self.uses_unresolved_namespace = true;
        }
        if attr_name == "MigrationExecutor" {
            self.uses_migration_executor = true;
            self.uses_django_db_module = true;
        }
        if matches!(attr_name, "override_settings" | "modify_settings") {
            self.uses_django_settings = true;
        }
        if attr_name == "reverse_lazy" {
            self.uses_django_client_or_url = true;
        }
    }

    fn visit_callee_or_attr_base(&mut self, expr: &Expr, taints: &mut Vec<String>) {
        if let Expr::Name(n) = expr {
            self.inspect_name_common(n, taints);
        } else {
            self.visit_expr(expr, taints);
        }
    }

    fn inspect_name_common(&mut self, n: &ast::ExprName, taints: &mut Vec<String>) {
        if is_checkout_location_name(n.id.as_str()) {
            push_checkout_loc_tag(taints);
        }
        if is_reflection_builtin(n.id.as_str())
            || is_namespace_inspector(n.id.as_str())
            || n.id.as_str() == "__builtins__"
        {
            self.uses_unresolved_namespace = true;
        }
        if n.id.as_str() == "__builtins__" {
            self.uses_unresolvable_asset_io = true;
            self.dynamic_import_reasons
                .insert("reflected_io:__builtins__".to_owned());
            self.push_taint_unique(taints, "call:reflect.builtins".to_owned());
        }
        if is_annotation_evaluator(n.id.as_str()) {
            self.uses_unresolvable_dynamic_import = true;
            self.dynamic_import_reasons
                .insert(format!("eval_annotations:{}", n.id.as_str()));
            if matches!(n.ctx, ast::ExprContext::Load)
                && is_unconditional_annotation_evaluator_attr(n.id.as_str())
            {
                self.push_taint_unique(taints, "call:reflect.eval".to_owned());
            }
        }
        if matches!(n.ctx, ast::ExprContext::Load) {
            let id = n.id.as_str();
            let unshadowed_builtin =
                !self.namespace_bindings.contains(id) && !self.local_bound_names.contains(id);
            let mut emitted_opaque = false;
            if matches!(id, "eval" | "exec") && !self.namespace_bindings.contains(id) {
                self.uses_dynamic_file_exec = true;
                self.dynamic_import_reasons.insert(id.to_owned());
                if unshadowed_builtin {
                    self.push_taint_unique(taints, format!("call:reflect.{id}"));
                    emitted_opaque = true;
                }
            } else if id == "compile" && unshadowed_builtin {
                self.uses_dynamic_file_exec = true;
                self.dynamic_import_reasons.insert("compile".to_owned());
                self.push_taint_unique(taints, "call:reflect.compile".to_owned());
                emitted_opaque = true;
            }
            if !emitted_opaque {
                for cand in self.expand_literal_getattr_bases(id) {
                    match cand.as_str() {
                        "builtins.eval" => {
                            self.uses_dynamic_file_exec = true;
                            self.dynamic_import_reasons
                                .insert("builtins.eval".to_owned());
                            self.push_taint_unique(taints, "call:reflect.eval".to_owned());
                        }
                        "builtins.exec" => {
                            self.uses_dynamic_file_exec = true;
                            self.dynamic_import_reasons
                                .insert("builtins.exec".to_owned());
                            self.push_taint_unique(taints, "call:reflect.exec".to_owned());
                        }
                        "builtins.compile" => {
                            self.uses_dynamic_file_exec = true;
                            self.dynamic_import_reasons
                                .insert("builtins.compile".to_owned());
                            self.push_taint_unique(taints, "call:reflect.compile".to_owned());
                        }
                        other if is_unconditional_annotation_evaluator_callee(other) => {
                            self.uses_unresolvable_dynamic_import = true;
                            self.uses_unresolved_namespace = true;
                            self.dynamic_import_reasons
                                .insert(format!("eval_annotations:{other}"));
                            self.push_taint_unique(taints, "call:reflect.eval".to_owned());
                        }
                        other
                            if other
                                .strip_prefix("sys.")
                                .is_some_and(is_interpreter_location_attr) =>
                        {
                            self.push_taint_unique(taints, INTERPRETER_LOCATION_TAINT.to_owned());
                        }
                        _ => {}
                    }
                }
            }
        }
        if let Some(canon) = self.resolve_dynamic_import_callee(n.id.as_str()) {
            self.uses_unresolvable_dynamic_import = true;
            self.dynamic_import_reasons
                .insert(format!("loader_ref:{canon}"));
        }
    }

    fn visit_comprehension(&mut self, g: &Comprehension, taints: &mut Vec<String>) {
        self.visit_expr(&g.target, taints);
        self.visit_expr(&g.iter, taints);
        for cond in &g.ifs {
            self.visit_expr(cond, taints);
        }
    }

    fn check_import_signals(&mut self, module: Option<&str>, names: &[String]) {
        let mut check_one = |m: &str| {
            if is_django_ecosystem_module(m) {
                self.imports_django = true;
            }
            if m.starts_with("django.contrib.admin") {
                self.uses_django_admin = true;
            }
            if m.starts_with("django.urls")
                || m.starts_with("django.core.urlresolvers")
                || m.starts_with("django.template")
                || m == "django.test"
            {
                self.uses_django_client_or_url = true;
            }
            if m.starts_with("django.conf") {
                self.uses_django_settings = true;
            }
            if m.starts_with("django.tasks") {
                self.uses_django_tasks = true;
            }
            if m.starts_with("django.db.migrations") {
                self.uses_migration_executor = true;
                self.uses_django_db_module = true;
            }
            if m == "subprocess" || m.starts_with("subprocess.") {
                self.uses_dynamic_file_exec = true;
            } else if m == "pyrn.child" {
                self.uses_dynamic_file_exec = true;
                self.dynamic_import_reasons
                    .insert("import:pyrn.child".to_owned());
            } else if m == "runpy" || m.starts_with("runpy.") {
                self.uses_dynamic_file_exec = true;
                self.dynamic_import_reasons
                    .insert("import:runpy".to_owned());
            }
        };
        if let Some(m) = module {
            check_one(m);
            for n in names {
                if n != "*" {
                    let sub = format!("{m}.{n}");
                    check_one(&sub);
                }
            }
            if m == "django.test" {
                for n in names {
                    if matches!(
                        n.as_str(),
                        "Client" | "RequestFactory" | "TestCase" | "TransactionTestCase"
                    ) {
                        self.uses_django_client_or_url = true;
                    }
                    if matches!(n.as_str(), "override_settings" | "modify_settings") {
                        self.uses_django_settings = true;
                    }
                }
            }
        } else {
            for n in names {
                check_one(n);
            }
        }
    }

    fn inspect_string_literal(&mut self, s: &str) {
        let s = s.trim();
        if s.is_empty() || s.len() > 220 || s.contains('\n') || s.contains('\r') || s.contains('\t')
        {
            return;
        }
        if is_bare_asset_path_literal(s) {
            self.asset_path_refs.insert(s.to_string());
        }

        let is_lazy_config_file = self.is_conftest
            || self.rel_path.ends_with("/settings.py")
            || self.rel_path.ends_with("_settings.py")
            || self.rel_path.ends_with("/__init__.py");
        if !is_lazy_config_file
            && !s.contains(' ')
            && looks_like_dotted_module(s)
            && s.split('.').count() >= 2
            && !s.starts_with("django.")
            && !s.starts_with("pytest.")
            && !s.starts_with("unittest.")
        {
            self.string_module_refs.insert(s.to_string());
        }
    }
}

/// Validate a string literal appearing in an explicit IO/path context (`open`, `Path`,
/// `Path / ...`, `CDLL`, etc.). Preserves valid filename punctuation such as `(`, `)`, `[`, `]`,
/// `,`, `+`, `@`, `#`, and spaces while rejecting empty strings, control characters, absolute
/// paths, URLs, and `:memory:`.
fn is_valid_io_asset_path(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty()
        || s.len() > 512
        || s == "."
        || s == ".."
        || s.bytes().any(|b| b < 0x20 || b == 0x7f)
        || s.starts_with('/')
        || s.contains("://")
        || s == ":memory:"
    {
        return false;
    }
    let bytes = s.as_bytes();
    !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// Stricter filter for ambiguous bare string literals (outside explicit IO/path calls) so prose,
/// code snippets, SQL, and glob patterns are not misclassified as repo asset paths.
fn is_valid_bare_asset_path(s: &str) -> bool {
    let s = s.trim();
    if !is_valid_io_asset_path(s) || s.len() > 220 {
        return false;
    }
    !(s.contains(';')
        || s.contains('{')
        || s.contains('}')
        || s.contains('(')
        || s.contains(')')
        || s.contains('[')
        || s.contains(']')
        || s.contains('=')
        || s.contains('<')
        || s.contains('>')
        || s.contains('*')
        || s.contains('?')
        || s.contains('"')
        || s.contains('\'')
        || s.contains(','))
}

fn has_asset_file_extension(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.split_once(".so.").is_some_and(|(_, tail)| {
        !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    }) {
        return true;
    }
    let Some((_, ext)) = lower.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "yml"
            | "yaml"
            | "toml"
            | "json"
            | "mjs"
            | "js"
            | "ts"
            | "css"
            | "html"
            | "htm"
            | "j2"
            | "jinja"
            | "jinja2"
            | "sql"
            | "ini"
            | "cfg"
            | "conf"
            | "env"
            | "example"
            | "txt"
            | "md"
            | "rst"
            | "csv"
            | "tsv"
            | "xml"
            | "svg"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "ico"
            | "pdf"
            | "bin"
            | "dat"
            | "lock"
            | "sh"
            | "bat"
            | "ps1"
            | "pem"
            | "crt"
            | "key"
            | "sqlite3"
            | "db"
            | "so"
            | "dll"
            | "dylib"
            | "pyd"
            | "exe"
            | "wasm"
            | "whl"
            | "jar"
    )
}

/// Match bare string literals that look like repo-relative paths or filename literals with
/// extensions, while intentionally NOT matching arbitrary bare extensionless words (e.g. `"VERSION"`
/// or `"STATUS"` in dicts/headers — those are extracted ONLY in explicit IO/path contexts).
fn is_bare_asset_path_literal(s: &str) -> bool {
    if !is_valid_bare_asset_path(s) {
        return false;
    }
    if s.contains('/') {
        if s.starts_with(".github/")
            || s.starts_with("docs/")
            || s.starts_with("k8s/")
            || s.starts_with("mk/")
            || s.starts_with("scripts/")
            || s.starts_with("src/")
            || s.starts_with("tests/")
            || s.starts_with("qualification/")
            || s.starts_with("templates/")
            || s.starts_with("static/")
            || s.starts_with("config/")
            || s.starts_with("migrations/")
            || s.ends_with(".py")
            || s.ends_with(".pyi")
            || has_asset_file_extension(s)
        {
            return true;
        }
        return false;
    }
    if matches!(
        s,
        "pyproject.toml"
            | "uv.lock"
            | "Makefile"
            | "README.md"
            | "CONTRIBUTING.md"
            | "LICENSE"
            | ".pyrn.toml"
            | "pyrn.toml"
            | "zensical.toml"
            | "Dockerfile"
            | "docker-compose.yml"
            | ".python-version"
            | ".env"
            | ".env.example"
            | ".pytest.ini"
            | ".pytest.toml"
            | "pytest.toml"
    ) {
        return true;
    }
    if s.starts_with(".env.") {
        return true;
    }
    has_asset_file_extension(s)
}

/// Collapse internal `.` and `dir/..` segments in a relative asset path, returning the collapsed
/// path plus (when leading `..` segments remain) the normalized suffix after leading `..` segments
/// (e.g. `"../fixtures/expected.yaml"` -> `("../fixtures/expected.yaml", Some("fixtures/expected.yaml"))`).
fn collapse_relative_path_segments(raw: &str) -> Option<(String, Option<String>)> {
    let norm = raw.trim().replace('\\', "/");
    let mut stack: Vec<&str> = Vec::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.last().is_some_and(|&top| top != "..") {
                stack.pop();
            } else {
                stack.push("..");
            }
        } else {
            stack.push(seg);
        }
    }
    if stack.is_empty() || stack.iter().all(|&s| s == "..") {
        return None;
    }
    let collapsed = stack.join("/");
    let stripped: String = stack
        .iter()
        .skip_while(|&&s| s == "..")
        .copied()
        .collect::<Vec<_>>()
        .join("/");
    let suffix = (stripped != collapsed && !stripped.is_empty()).then_some(stripped);
    Some((collapsed, suffix))
}

fn unwrap_named_expr(mut expr: &Expr) -> &Expr {
    while let Expr::Named(named) = expr {
        expr = named.value.as_ref();
    }
    expr
}

fn record_io_asset_path_valid(raw: &str, out: &mut BTreeSet<String>) -> bool {
    if !is_valid_io_asset_path(raw) {
        return false;
    }
    let Some((collapsed, suffix)) = collapse_relative_path_segments(raw) else {
        return false;
    };
    let mut recorded = false;
    if is_valid_io_asset_path(&collapsed) {
        out.insert(collapsed);
        recorded = true;
    }
    if let Some(suf) = suffix
        && is_valid_io_asset_path(&suf)
    {
        out.insert(suf);
        recorded = true;
    }
    recorded
}

fn record_io_asset_path(raw: &str, out: &mut BTreeSet<String>) {
    let _ = record_io_asset_path_valid(raw, out);
}

fn is_unaudited_process_or_ffi_module(mod_name: &str) -> bool {
    matches!(
        mod_name,
        "os" | "posix"
            | "nt"
            | "subprocess"
            | "pty"
            | "runpy"
            | "ctypes"
            | "_ctypes"
            | "cffi"
            | "_winapi"
            | "_posixsubprocess"
            | "webbrowser"
            | "multiprocessing"
            | "fcntl"
            | "resource"
            | "winreg"
            | "msvcrt"
    ) || mod_name.starts_with("subprocess.")
        || mod_name.starts_with("multiprocessing.")
        || mod_name.starts_with("ctypes.")
        || mod_name.starts_with("cffi.")
        || mod_name.starts_with("runpy.")
}

fn is_unaudited_network_module(mod_name: &str) -> bool {
    matches!(
        mod_name,
        "socket"
            | "_socket"
            | "urllib.request"
            | "http.client"
            | "requests"
            | "httpx"
            | "aiohttp"
            | "ftplib"
            | "smtplib"
            | "imaplib"
            | "poplib"
            | "nntplib"
            | "telnetlib"
    ) || mod_name.starts_with("requests.")
        || mod_name.starts_with("httpx.")
        || mod_name.starts_with("aiohttp.")
}

fn is_escapable_process_or_ffi_module(mod_name: &str) -> bool {
    // Exact module / loader paths only so benign constants and exceptions (such as
    // `subprocess.PIPE`, `subprocess.SubprocessError`, or `ctypes.wintypes.BOOL`) do not taint
    // first-class value contexts. Excludes `os` because benign filesystem DI (`os_module=os`) is
    // common in production code while `os` process/signal operations emit PEP 578 audit events in
    // both tracers (and direct `os.system` / `os.exec*` / `os.spawn*` callables remain caught via
    // `is_direct_unaudited_process_callee`).
    matches!(
        mod_name,
        "posix"
            | "nt"
            | "subprocess"
            | "pty"
            | "runpy"
            | "ctypes"
            | "_ctypes"
            | "ctypes.cdll"
            | "ctypes.windll"
            | "ctypes.oledll"
            | "ctypes.pydll"
            | "ctypes.pythonapi"
            | "ctypes.util"
            | "cffi"
            | "_winapi"
            | "_posixsubprocess"
            | "webbrowser"
            | "multiprocessing"
            | "multiprocessing.connection"
            | "multiprocessing.process"
            | "multiprocessing.pool"
            | "fcntl"
            | "resource"
            | "winreg"
            | "msvcrt"
            | "builtins"
            | "importlib"
            | "sys"
    )
}

fn is_escapable_dynamic_exec_callee(callee: &str) -> bool {
    // Excludes `importlib.import_module` because passing it directly as an optional-dependency
    // loader (`import_module_fn=importlib.import_module`) is common in production code and follows
    // the same policy as direct `importlib.import_module(var)` calls (relying on verified PEP 669
    // + PEP 578 tracing), while escaping the `importlib` module itself or `eval`/`exec`/`__import__`
    // remains statically tainted.
    matches!(
        callee,
        "builtins.eval" | "builtins.exec" | "builtins.__import__" | "importlib.__import__"
    )
}

fn is_escapable_network_module(mod_name: &str) -> bool {
    // Exact module paths only so exception classes (`requests.exceptions.HTTPError`,
    // `httpx.HTTPError`) stay cacheable in `isinstance(...)` / `except (...)` tuples. Excludes the
    // top-level `requests` module object so optional-import exception helpers
    // (`requests_mod=requests`) stay cacheable under verified PEP 578 tracing (`socket.getaddrinfo`,
    // `http.client.connect`, `socket.connect`, `http.client.send`), while direct `requests.*`
    // callables and `requests.api` / `requests.sessions` remain caught statically.
    matches!(
        mod_name,
        "socket"
            | "_socket"
            | "urllib.request"
            | "http.client"
            | "requests.api"
            | "requests.sessions"
            | "httpx"
            | "aiohttp"
            | "ftplib"
            | "smtplib"
            | "imaplib"
            | "poplib"
            | "nntplib"
            | "telnetlib"
    )
}

fn is_direct_network_callee(callee: &str) -> bool {
    matches!(
        callee,
        "socket.create_connection"
            | "socket.create_server"
            | "socket.getaddrinfo"
            | "socket.getnameinfo"
            | "socket.gethostbyname"
            | "socket.gethostbyname_ex"
            | "socket.gethostbyaddr"
            | "socket.getfqdn"
            | "socket.getservbyname"
            | "socket.getservbyport"
            | "socket.getprotobyname"
            | "socket.sethostname"
            | "urllib.request.urlopen"
            | "requests.get"
            | "requests.post"
            | "requests.put"
            | "requests.delete"
            | "requests.patch"
            | "requests.request"
            | "requests.head"
            | "requests.options"
            | "httpx.get"
            | "httpx.post"
            | "httpx.put"
            | "httpx.delete"
            | "httpx.patch"
            | "httpx.request"
            | "httpx.head"
            | "httpx.options"
            | "httpx.stream"
            | "ftplib.FTP"
            | "ftplib.FTP_TLS"
            | "smtplib.SMTP"
            | "smtplib.SMTP_SSL"
            | "imaplib.IMAP4"
            | "imaplib.IMAP4_SSL"
            | "poplib.POP3"
            | "poplib.POP3_SSL"
    )
}

fn is_non_escaping_module_arg0_callee(callee: &str) -> bool {
    matches!(
        callee,
        "setattr"
            | "builtins.setattr"
            | "delattr"
            | "builtins.delattr"
            | "hasattr"
            | "builtins.hasattr"
            | "getattr"
            | "builtins.getattr"
            | "isinstance"
            | "builtins.isinstance"
            | "issubclass"
            | "builtins.issubclass"
            | "callable"
            | "builtins.callable"
            | "type"
            | "builtins.type"
            | "id"
            | "builtins.id"
            | "repr"
            | "builtins.repr"
            | "dir"
            | "builtins.dir"
            | "reload"
            | "importlib.reload"
            | "monkeypatch.setattr"
            | "monkeypatch.delattr"
            | "patch.object"
            | "mock.patch.object"
            | "unittest.mock.patch.object"
    )
}

fn is_patch_target_kwarg_callee(callee: &str) -> bool {
    matches!(
        callee,
        "monkeypatch.setattr"
            | "monkeypatch.delattr"
            | "patch.object"
            | "mock.patch.object"
            | "unittest.mock.patch.object"
    )
}

fn is_unaudited_exec_attr(attr_name: &str) -> bool {
    matches!(
        attr_name,
        "system"
            | "spawn"
            | "posix_spawn"
            | "posix_spawnp"
            | "fork"
            | "forkpty"
            | "startfile"
            | "CreateProcess"
            | "fork_exec"
            | "execl"
            | "execle"
            | "execlp"
            | "execlpe"
            | "execv"
            | "execve"
            | "execvp"
            | "execvpe"
    ) || attr_name.strip_prefix("spawn").is_some_and(|suffix| {
        matches!(
            suffix,
            "l" | "le" | "lp" | "lpe" | "v" | "ve" | "vp" | "vpe"
        )
    })
}

fn is_direct_unaudited_process_callee(callee: &str) -> bool {
    matches!(
        callee,
        "os.system"
            | "posix.system"
            | "nt.system"
            | "os.posix_spawn"
            | "os.posix_spawnp"
            | "posix.posix_spawn"
            | "posix.posix_spawnp"
            | "os.fork"
            | "os.forkpty"
            | "posix.fork"
            | "posix.forkpty"
            | "pty.spawn"
            | "pty.fork"
            | "os.startfile"
            | "nt.startfile"
            | "_winapi.CreateProcess"
            | "_posixsubprocess.fork_exec"
            | "webbrowser.open"
    ) || callee.starts_with("os.exec")
        || callee.starts_with("posix.exec")
        || callee.starts_with("nt.exec")
        || callee.starts_with("os.spawn")
        || callee.starts_with("posix.spawn")
        || callee.starts_with("nt.spawn")
}

fn is_path_taking_open_module(mod_name: &str) -> bool {
    matches!(
        mod_name,
        "io" | "_io" | "builtins" | "codecs" | "_codecs" | "os" | "posix" | "nt"
    )
}

fn suite_binds_ident_anywhere(stmts: &[Stmt], target: &str) -> bool {
    use ruff_python_ast::visitor::{self, Visitor};
    struct BindFinder<'a> {
        target: &'a str,
        found: bool,
    }
    impl<'a> Visitor<'a> for BindFinder<'_> {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            if self.found {
                return;
            }
            match stmt {
                Stmt::FunctionDef(f) if f.name.as_str() == self.target => self.found = true,
                Stmt::ClassDef(c) if c.name.as_str() == self.target => self.found = true,
                Stmt::Global(g) if g.names.iter().any(|n| n.as_str() == self.target) => {
                    self.found = true;
                }
                Stmt::Nonlocal(nl) if nl.names.iter().any(|n| n.as_str() == self.target) => {
                    self.found = true;
                }
                _ => visitor::walk_stmt(self, stmt),
            }
        }
        fn visit_expr(&mut self, expr: &'a Expr) {
            if self.found {
                return;
            }
            if let Expr::Name(n) = expr
                && n.id.as_str() == self.target
                && !matches!(n.ctx, ast::ExprContext::Load)
            {
                self.found = true;
                return;
            }
            visitor::walk_expr(self, expr);
        }
        fn visit_parameter(&mut self, parameter: &'a ast::Parameter) {
            if parameter.name.as_str() == self.target {
                self.found = true;
            }
        }
        fn visit_alias(&mut self, alias: &'a ast::Alias) {
            let bound = alias.asname.as_ref().map_or_else(
                || alias.name.split('.').next().unwrap_or(""),
                |a| a.as_str(),
            );
            if bound == self.target {
                self.found = true;
            }
        }
        fn visit_except_handler(&mut self, eh: &'a ast::ExceptHandler) {
            if let ast::ExceptHandler::ExceptHandler(h) = eh
                && h.name.as_ref().is_some_and(|n| n.as_str() == self.target)
            {
                self.found = true;
                return;
            }
            visitor::walk_except_handler(self, eh);
        }
        fn visit_pattern(&mut self, pattern: &'a ast::Pattern) {
            if self.found {
                return;
            }
            match pattern {
                ast::Pattern::MatchAs(m)
                    if m.name.as_ref().is_some_and(|n| n.as_str() == self.target) =>
                {
                    self.found = true;
                }
                ast::Pattern::MatchStar(m)
                    if m.name.as_ref().is_some_and(|n| n.as_str() == self.target) =>
                {
                    self.found = true;
                }
                ast::Pattern::MatchMapping(m)
                    if m.rest.as_ref().is_some_and(|n| n.as_str() == self.target) =>
                {
                    self.found = true;
                }
                _ => visitor::walk_pattern(self, pattern),
            }
        }
    }
    let mut finder = BindFinder {
        target,
        found: false,
    };
    finder.visit_body(stmts);
    finder.found
}

fn is_signature_introspection_callee(cand: &str) -> bool {
    matches!(
        cand,
        "inspect.signature"
            | "inspect.getfullargspec"
            | "inspect.getargspec"
            | "inspect.getcallargs"
            | "inspect.Signature.from_callable"
    )
}

fn is_unambiguous_fs_meta_escape_attr(attr: &str) -> bool {
    matches!(
        attr,
        "stat"
            | "lstat"
            | "access"
            | "statvfs"
            | "fwalk"
            | "pathconf"
            | "listxattr"
            | "getxattr"
            | "readlink"
            | "samefile"
            | "sameopenfile"
            | "lexists"
            | "isfile"
            | "isdir"
            | "islink"
            | "ismount"
            | "isjunction"
            | "getsize"
            | "getmtime"
            | "getatime"
            | "getctime"
            | "realpath"
            | "is_file"
            | "is_dir"
            | "is_symlink"
            | "is_junction"
            | "is_mount"
            | "is_fifo"
            | "is_socket"
            | "is_block_device"
            | "is_char_device"
            | "disk_usage"
            | "cmpfiles"
    )
}

fn synth_fs_metadata_callee(attr: &str, is_os_path: bool) -> String {
    if is_os_path
        || matches!(
            attr,
            "lexists"
                | "isfile"
                | "isdir"
                | "islink"
                | "ismount"
                | "isjunction"
                | "getsize"
                | "getmtime"
                | "getatime"
                | "getctime"
                | "realpath"
                | "abspath"
                | "samefile"
        )
    {
        format!("os.path.{attr}")
    } else if attr == "disk_usage" {
        "shutil.disk_usage".to_owned()
    } else if attr == "cmpfiles" {
        "filecmp.cmpfiles".to_owned()
    } else {
        format!("os.{attr}")
    }
}

fn is_escapable_io_asset_module(mod_name: &str) -> bool {
    // Same exact-module discipline as `is_escapable_process_or_ffi_module`: excludes bare `os`
    // because benign filesystem DI (`os_module=os`, `size(os)`) is widespread in production code
    // (direct `os.open` / `os.listdir` / `os.scandir` / `os.stat` / `os.path` escapes remain caught
    // via `is_known_io_module_attr`, `sys.modules["os"]` stays caught via
    // `is_unaudited_fs_io_module`, and callee-side `fs.stat(...)` / `fs.path.<meta>(...)` /
    // `getattr(fs, method)(...)` are all caught directly), while including `sys` and `importlib`.
    (is_io_asset_module(mod_name) && mod_name != "os") || matches!(mod_name, "sys" | "importlib")
}

fn is_io_asset_type_class(cand: &str) -> bool {
    matches!(
        cand,
        "pathlib.Path"
            | "pathlib.PurePath"
            | "pathlib.PurePosixPath"
            | "pathlib.PureWindowsPath"
            | "pathlib.PosixPath"
            | "pathlib.WindowsPath"
            | "io.FileIO"
            | "_io.FileIO"
            | "fileinput.FileInput"
            | "alembic.config.Config"
            | "ctypes.CDLL"
            | "ctypes.PyDLL"
            | "ctypes.WinDLL"
            | "ctypes.OleDLL"
    )
}

fn trailing_io_asset_module(cand: &str) -> Option<&str> {
    for suffix in [
        "os.path",
        "logging.config",
        "alembic.config",
        "importlib.resources",
    ] {
        if let Some(prefix) = cand.strip_suffix(suffix)
            && prefix.ends_with('.')
        {
            return Some(suffix);
        }
    }
    let (_, tail) = cand.rsplit_once('.')?;
    is_io_asset_module(tail).then_some(tail)
}

fn is_io_asset_module(mod_name: &str) -> bool {
    matches!(
        mod_name,
        "io" | "_io"
            | "builtins"
            | "os"
            | "posix"
            | "nt"
            | "os.path"
            | "posixpath"
            | "ntpath"
            | "pathlib"
            | "codecs"
            | "_codecs"
            | "fileinput"
            | "filecmp"
            | "shutil"
            | "glob"
            | "sqlite3"
            | "ctypes"
            | "logging.config"
            | "dotenv"
            | "alembic.config"
            | "importlib.resources"
            | "pkgutil"
    )
}

fn is_unaudited_fs_io_module(mod_name: &str) -> bool {
    matches!(
        mod_name,
        "os" | "posix"
            | "nt"
            | "os.path"
            | "posixpath"
            | "ntpath"
            | "pathlib"
            | "shutil"
            | "glob"
            | "sqlite3"
            | "filecmp"
    )
}

fn is_path_ctor_name(name: &str) -> bool {
    matches!(
        name,
        "Path" | "PurePath" | "PurePosixPath" | "PureWindowsPath" | "PosixPath" | "WindowsPath"
    )
}

fn open_may_read(call: &ast::ExprCall, mode_index: usize) -> bool {
    let mode = call.arguments.args.get(mode_index).or_else(|| {
        call.arguments
            .keywords
            .iter()
            .find(|kw| kw.arg.as_deref() == Some("mode"))
            .map(|kw| &kw.value)
    });
    // Missing, computed and update (+) modes may all read the file.
    mode.and_then(expr_as_str)
        .is_none_or(|s| s.contains('+') || !s.contains(['w', 'a', 'x']))
}

fn is_non_content_fs_metadata_attr(attr: &str) -> bool {
    // Non-byte-content filesystem metadata / probe attributes (timestamps, mode/permissions,
    // UID/GID, inode/device, symlink target, mount/special-file type, free space, xattrs, or
    // shallow stat comparison) absent from BLAKE3 byte hashes. Direct literal calls to
    // `exists`/`isfile`/`isdir`/`is_file`/`is_dir`/`getsize`/`resolve`/`realpath`/`abspath`
    // remain cacheable on exact literal paths.
    matches!(
        attr,
        "stat"
            | "lstat"
            | "access"
            | "getmtime"
            | "getatime"
            | "getctime"
            | "statvfs"
            | "pathconf"
            | "listxattr"
            | "getxattr"
            | "owner"
            | "group"
            | "readlink"
            | "islink"
            | "is_symlink"
            | "ismount"
            | "is_mount"
            | "isjunction"
            | "is_junction"
            | "is_fifo"
            | "is_socket"
            | "is_block_device"
            | "is_char_device"
            | "lexists"
            | "samefile"
            | "sameopenfile"
            | "disk_usage"
            | "which"
            | "cmp"
            | "cmpfiles"
            | "fwalk"
    )
}

fn is_unaudited_fs_metadata_attr(attr: &str) -> bool {
    // Filesystem metadata / stat / path-probe attributes that emit NO subscribed PEP 578 audit
    // event in CPython (or observe metadata beyond byte content, such as mtime/mode/inode/links).
    // Reflected calls retain a non-cleared `call:reflect.fs.<attr>` CAS taint even on literal
    // paths (and additionally set `uses_unresolvable_asset_io` when path arguments are dynamic).
    matches!(
        attr,
        "stat"
            | "lstat"
            | "access"
            | "lexists"
            | "isfile"
            | "isdir"
            | "islink"
            | "ismount"
            | "isjunction"
            | "is_file"
            | "is_dir"
            | "is_symlink"
            | "is_junction"
            | "is_mount"
            | "is_fifo"
            | "is_socket"
            | "is_block_device"
            | "is_char_device"
            | "getsize"
            | "getmtime"
            | "getatime"
            | "getctime"
            | "samefile"
            | "sameopenfile"
            | "realpath"
            | "abspath"
            | "readlink"
            | "fwalk"
            | "statvfs"
            | "pathconf"
            | "listxattr"
            | "getxattr"
            | "owner"
            | "group"
            | "disk_usage"
            | "which"
            | "glob"
            | "iglob"
            | "rglob"
            | "resolve"
            | "cmp"
            | "cmpfiles"
    )
}

fn is_receiver_path_io_attr(attr: &str) -> bool {
    matches!(
        attr,
        "open"
            | "read_text"
            | "read_bytes"
            | "stat"
            | "lstat"
            | "exists"
            | "resolve"
            | "is_file"
            | "is_dir"
            | "is_symlink"
            | "is_junction"
            | "is_mount"
            | "is_fifo"
            | "is_socket"
            | "is_block_device"
            | "is_char_device"
            | "readlink"
            | "statvfs"
            | "owner"
            | "group"
            | "iterdir"
    )
}

fn is_unambiguous_reflected_io_attr(attr: &str) -> bool {
    is_unaudited_fs_metadata_attr(attr)
        || matches!(
            attr,
            "open"
                | "open_code"
                | "FileIO"
                | "FileInput"
                | "open_resource"
                | "open_instance_resource"
                | "from_pyfile"
                | "from_file"
                | "from_toml"
                | "from_json"
                | "render_template"
                | "get_template"
                | "send_file"
                | "send_from_directory"
                | "read_file"
                | "read_files"
                | "read_bytes"
                | "fileConfig"
                | "dotenv_values"
                | "load_dotenv"
                | "find_dotenv"
                | "joinpath"
                | "with_name"
                | "listdir"
                | "scandir"
                | "rglob"
                | "iterdir"
                | "copyfile"
                | "copy2"
                | "copytree"
                | "Path"
                | "PurePath"
                | "PurePosixPath"
                | "PureWindowsPath"
                | "PosixPath"
                | "WindowsPath"
                | "CDLL"
                | "PyDLL"
                | "WinDLL"
                | "OleDLL"
                | "LoadLibrary"
                | "dlopen"
                | "get_data"
                | "open_text"
                | "open_binary"
        )
}

fn is_known_io_module_attr(base: &str, attr: &str) -> bool {
    matches!(
        (base, attr),
        ("io" | "_io", "open" | "open_code" | "FileIO")
            | ("builtins", "open")
            | ("codecs" | "_codecs", "open")
            | (
                "os" | "posix" | "nt",
                "open"
                    | "stat"
                    | "lstat"
                    | "access"
                    | "readlink"
                    | "listdir"
                    | "scandir"
                    | "walk"
                    | "fwalk"
                    | "statvfs"
                    | "pathconf"
                    | "listxattr"
                    | "getxattr"
                    | "path"
            )
            | (
                "os.path" | "posixpath" | "ntpath",
                "join"
                    | "exists"
                    | "lexists"
                    | "isfile"
                    | "isdir"
                    | "islink"
                    | "ismount"
                    | "isjunction"
                    | "getsize"
                    | "getmtime"
                    | "getatime"
                    | "getctime"
                    | "samefile"
                    | "sameopenfile"
                    | "abspath"
                    | "realpath"
            )
            | (
                "pathlib",
                "Path"
                    | "PurePath"
                    | "PurePosixPath"
                    | "PureWindowsPath"
                    | "PosixPath"
                    | "WindowsPath"
            )
            | ("fileinput", "input" | "FileInput")
            | ("filecmp", "cmp" | "cmpfiles")
            | (
                "shutil",
                "copy" | "copyfile" | "copy2" | "copytree" | "disk_usage" | "which"
            )
            | ("glob", "glob" | "iglob")
            | ("sqlite3", "connect")
            | (
                "ctypes",
                "CDLL" | "PyDLL" | "WinDLL" | "OleDLL" | "cdll" | "pydll" | "windll" | "oledll"
            )
            | ("logging.config", "fileConfig")
            | ("dotenv", "dotenv_values" | "load_dotenv" | "find_dotenv")
            | ("alembic.config", "Config")
            | ("pkgutil", "get_data")
            | ("importlib", "resources")
            | (
                "importlib.resources",
                "files" | "open_text" | "open_binary" | "read_text" | "read_binary" | "path"
            )
    )
}

fn collect_io_path_arg(expr: &Expr, out: &mut BTreeSet<String>) -> bool {
    match expr {
        Expr::StringLiteral(s) => record_io_asset_path_valid(s.value.to_str(), out),
        Expr::List(l) => {
            !l.elts.is_empty()
                && l.elts.iter().fold(true, |acc, e| {
                    let ok = collect_io_path_arg(e, out);
                    acc && ok
                })
        }
        Expr::Tuple(t) => {
            !t.elts.is_empty()
                && t.elts.iter().fold(true, |acc, e| {
                    let ok = collect_io_path_arg(e, out);
                    acc && ok
                })
        }
        _ => false,
    }
}

fn extract_io_call_asset_paths(callee: &str, call: &ast::ExprCall, out: &mut BTreeSet<String>) {
    let _ = extract_io_call_asset_paths_status(callee, call, None, out);
}

/// Extract static asset path references from an I/O / config / template / DB call, returning
/// `(matched_io_callee, all_path_args_statically_resolved)`.
fn extract_io_call_asset_paths_status(
    callee: &str,
    call: &ast::ExprCall,
    receiver_override: Option<&Expr>,
    out: &mut BTreeSet<String>,
) -> (bool, bool) {
    let call_args = &call.arguments.args;
    let call_keywords = &call.arguments.keywords;
    let has_unpack = call_args.iter().any(|a| matches!(a, Expr::Starred(_)))
        || call_keywords.iter().any(|kw| kw.arg.is_none());
    // 1. Multi-segment path constructors / joiners (`Path("a", "b")`, `os.path.join(ROOT, "VERSION")`,
    //    `ROOT.joinpath("config", "app.ini")`).
    let is_path_joiner = matches!(
        callee,
        "Path"
            | "pathlib.Path"
            | "PurePath"
            | "pathlib.PurePath"
            | "PurePosixPath"
            | "pathlib.PurePosixPath"
            | "PureWindowsPath"
            | "pathlib.PureWindowsPath"
            | "PosixPath"
            | "pathlib.PosixPath"
            | "WindowsPath"
            | "pathlib.WindowsPath"
            | "os.path.join"
            | "path.join"
            | "posixpath.join"
            | "ntpath.join"
    ) || callee.ends_with(".joinpath");
    if is_path_joiner {
        // Collect the trailing contiguous run of string literals (skipping leading base vars like `ROOT`).
        let mut tail_parts: Vec<&str> = Vec::new();
        for arg in call_args.iter().rev() {
            if let Some(s) = expr_as_str(arg) {
                let trimmed = s.trim();
                if !trimmed.is_empty() && trimmed != "." {
                    tail_parts.push(trimmed);
                    continue;
                }
            }
            break;
        }
        let mut recorded_valid = false;
        let mut resolved_recv_pkg = false;
        if !tail_parts.is_empty() {
            tail_parts.reverse();
            let tail_joined = tail_parts.join("/");
            // Handle `importlib.resources.files("pkg.sub").joinpath("VERSION_TAG")`.
            if callee.ends_with(".joinpath") {
                let recv = receiver_override.or_else(|| match call.func.as_ref() {
                    Expr::Attribute(attr) => Some(attr.value.as_ref()),
                    _ => None,
                });
                if let Some(recv_expr) = recv
                    && let Some(pkg_dir) = extract_resources_files_pkg_dir(recv_expr)
                {
                    let full = format!("{pkg_dir}/{tail_joined}");
                    if record_io_asset_path_valid(&full, out) {
                        recorded_valid = true;
                        resolved_recv_pkg = true;
                    }
                }
            }
            if record_io_asset_path_valid(&tail_joined, out) {
                recorded_valid = true;
            }
        }
        let all_args_literal = !has_unpack
            && call_keywords.is_empty()
            && !call_args.is_empty()
            && tail_parts.len() == call_args.len()
            && (!callee.ends_with(".joinpath") || resolved_recv_pkg);
        return (true, recorded_valid && all_args_literal);
    }

    // 2. Two-argument directory+filename helpers (`send_from_directory("static", "app.js")`,
    //    `pkgutil.get_data("myapp.sub", "data/rules.json")`,
    //    `importlib.resources.open_text("myapp.sub", "VERSION")`).
    let is_pkg_resource = matches!(
        callee,
        "pkgutil.get_data"
            | "get_data"
            | "importlib.resources.open_text"
            | "importlib.resources.open_binary"
            | "importlib.resources.read_text"
            | "importlib.resources.read_binary"
            | "importlib.resources.path"
    );
    if callee == "send_from_directory"
        || callee.ends_with(".send_from_directory")
        || is_pkg_resource
    {
        let mut parts: Vec<&str> = Vec::new();
        for arg in call_args.iter().take(2) {
            if let Some(s) = expr_as_str(arg)
                && is_valid_io_asset_path(s)
            {
                parts.push(s.trim());
            }
        }
        if parts.len() == 2 {
            let base_dir = if is_pkg_resource {
                parts[0].replace('.', "/")
            } else {
                parts[0].to_owned()
            };
            let joined = format!("{}/{}", base_dir.trim_end_matches('/'), parts[1]);
            let joined_valid = record_io_asset_path_valid(&joined, out);
            record_io_asset_path(parts[1], out);
            return (true, !has_unpack && joined_valid);
        } else if let Some(&single) = parts.first() {
            record_io_asset_path(single, out);
        }
        return (true, false);
    }

    if matches!(
        callee,
        "os.path.samefile"
            | "posixpath.samefile"
            | "ntpath.samefile"
            | "samefile"
            | "filecmp.cmp"
            | "cmp"
    ) {
        let f1 = call_args.first().or_else(|| {
            call_keywords
                .iter()
                .find(|kw| kw.arg.as_deref() == Some("f1"))
                .map(|kw| &kw.value)
        });
        let f2 = call_args.get(1).or_else(|| {
            call_keywords
                .iter()
                .find(|kw| kw.arg.as_deref() == Some("f2"))
                .map(|kw| &kw.value)
        });
        let ok1 = f1.is_some_and(|e| collect_io_path_arg(e, out));
        let ok2 = f2.is_some_and(|e| collect_io_path_arg(e, out));
        return (true, !has_unpack && ok1 && ok2);
    }
    if matches!(callee, "filecmp.cmpfiles" | "cmpfiles") {
        if let Some(a) = call_args.first().or_else(|| {
            call_keywords
                .iter()
                .find(|kw| kw.arg.as_deref() == Some("a"))
                .map(|kw| &kw.value)
        }) {
            let _ = collect_io_path_arg(a, out);
        }
        if let Some(b) = call_args.get(1).or_else(|| {
            call_keywords
                .iter()
                .find(|kw| kw.arg.as_deref() == Some("b"))
                .map(|kw| &kw.value)
        }) {
            let _ = collect_io_path_arg(b, out);
        }
        return (true, false);
    }

    // 3. Single-path IO / config / template / DB calls (including extensionless root files like
    //    `open("VERSION")`, `from_pyfile("flask_settings.cfg")`, `render_template("index.html")`).
    let single_path_kwarg: Option<&[&str]> = if matches!(
        callee,
        "open"
            | "builtins.open"
            | "io.open"
            | "_io.open"
            | "io.open_code"
            | "_io.open_code"
            | "open_code"
            | "io.FileIO"
            | "_io.FileIO"
            | "FileIO"
            | "codecs.open"
            | "_codecs.open"
            | "os.open"
            | "posix.open"
            | "nt.open"
            | "fileinput.input"
            | "fileinput.FileInput"
            | "FileInput"
    ) {
        Some(&["file", "filename", "files", "path"])
    } else if callee == "from_pyfile"
        || callee.ends_with(".from_pyfile")
        || callee == "from_file"
        || callee.ends_with(".from_file")
        || callee == "from_toml"
        || callee.ends_with(".from_toml")
        || callee == "from_json"
        || callee.ends_with(".from_json")
    {
        Some(&["filename", "file"])
    } else if callee == "render_template"
        || callee.ends_with(".render_template")
        || callee == "get_template"
        || callee.ends_with(".get_template")
    {
        Some(&["template_name_or_list", "name"])
    } else if callee == "open_resource"
        || callee.ends_with(".open_resource")
        || callee == "open_instance_resource"
        || callee.ends_with(".open_instance_resource")
    {
        Some(&["resource"])
    } else if callee == "send_file" || callee.ends_with(".send_file") {
        Some(&["path_or_file", "filename_or_fp"])
    } else if callee == "sqlite3.connect" || callee.ends_with(".connect") {
        Some(&["database"])
    } else if callee.ends_with(".read")
        || callee.ends_with(".read_file")
        || callee.ends_with(".read_files")
        || callee == "fileConfig"
        || callee.ends_with(".fileConfig")
        || callee == "alembic.config.Config"
        || callee == "Config"
    {
        Some(&["filenames", "filename", "fname", "file_", "path"])
    } else if callee == "dotenv_values"
        || callee.ends_with(".dotenv_values")
        || callee == "load_dotenv"
        || callee.ends_with(".load_dotenv")
        || callee == "find_dotenv"
        || callee.ends_with(".find_dotenv")
    {
        Some(&["dotenv_path", "filename"])
    } else if callee == "CDLL"
        || callee.ends_with(".CDLL")
        || callee == "PyDLL"
        || callee.ends_with(".PyDLL")
        || callee == "WinDLL"
        || callee.ends_with(".WinDLL")
        || callee == "OleDLL"
        || callee.ends_with(".OleDLL")
        || callee == "LoadLibrary"
        || callee.ends_with(".LoadLibrary")
        || callee == "dlopen"
        || callee.ends_with(".dlopen")
    {
        Some(&["name", "filename"])
    } else if matches!(
        callee,
        "os.path.exists"
            | "os.path.lexists"
            | "os.path.isfile"
            | "os.path.isdir"
            | "os.path.islink"
            | "os.path.ismount"
            | "os.path.isjunction"
            | "os.path.getsize"
            | "os.path.getmtime"
            | "os.path.getatime"
            | "os.path.getctime"
            | "os.path.abspath"
            | "os.path.realpath"
            | "posixpath.exists"
            | "posixpath.lexists"
            | "posixpath.isfile"
            | "posixpath.isdir"
            | "posixpath.islink"
            | "posixpath.ismount"
            | "posixpath.isjunction"
            | "posixpath.getsize"
            | "posixpath.getmtime"
            | "posixpath.getatime"
            | "posixpath.getctime"
            | "posixpath.abspath"
            | "posixpath.realpath"
            | "ntpath.exists"
            | "ntpath.lexists"
            | "ntpath.isfile"
            | "ntpath.isdir"
            | "ntpath.islink"
            | "ntpath.ismount"
            | "ntpath.isjunction"
            | "ntpath.getsize"
            | "ntpath.getmtime"
            | "ntpath.getatime"
            | "ntpath.getctime"
            | "ntpath.abspath"
            | "ntpath.realpath"
            | "os.stat"
            | "os.lstat"
            | "os.access"
            | "os.readlink"
            | "os.listdir"
            | "os.scandir"
            | "os.walk"
            | "os.fwalk"
            | "os.statvfs"
            | "os.pathconf"
            | "os.listxattr"
            | "os.getxattr"
            | "posix.stat"
            | "posix.lstat"
            | "posix.access"
            | "posix.readlink"
            | "posix.listdir"
            | "posix.scandir"
            | "posix.walk"
            | "posix.fwalk"
            | "posix.statvfs"
            | "posix.pathconf"
            | "posix.listxattr"
            | "posix.getxattr"
            | "nt.stat"
            | "nt.lstat"
            | "nt.access"
            | "nt.readlink"
            | "nt.listdir"
            | "nt.scandir"
            | "nt.walk"
            | "nt.fwalk"
            | "nt.statvfs"
            | "nt.pathconf"
            | "nt.listxattr"
            | "nt.getxattr"
            | "glob.glob"
            | "glob.iglob"
            | "shutil.copy"
            | "shutil.copyfile"
            | "shutil.copy2"
            | "shutil.copytree"
            | "shutil.disk_usage"
            | "listdir"
            | "scandir"
            | "walk"
            | "fwalk"
            | "glob"
            | "iglob"
            | "stat"
            | "lstat"
            | "access"
            | "readlink"
            | "statvfs"
            | "pathconf"
            | "listxattr"
            | "getxattr"
            | "copyfile"
            | "copy2"
            | "copytree"
            | "disk_usage"
            | "exists"
            | "lexists"
            | "isfile"
            | "isdir"
            | "islink"
            | "ismount"
            | "isjunction"
            | "getsize"
            | "getmtime"
            | "getatime"
            | "getctime"
            | "abspath"
            | "realpath"
    ) || callee.ends_with(".with_name")
    {
        Some(&["path", "pathname", "src", "name", "top"])
    } else {
        None
    };

    let is_glob_callee = matches!(callee, "glob.glob" | "glob.iglob" | "glob" | "iglob")
        || callee.ends_with(".glob")
        || callee.ends_with(".iglob")
        || callee.ends_with(".rglob");
    let has_glob_wildcard = |expr: &Expr| -> bool {
        matches!(
            expr,
            Expr::StringLiteral(s)
                if s.value
                    .to_str()
                    .chars()
                    .any(|c| matches!(c, '*' | '?' | '['))
        )
    };
    let mut matched = false;
    let mut saw_path_slot = false;
    let mut all_slots_literal = !has_unpack
        && !call_keywords.iter().any(|kw| {
            kw.arg.as_deref() == Some("dir_fd")
                || (is_glob_callee && kw.arg.as_deref() == Some("root_dir"))
        });
    if let Some(kw_names) = single_path_kwarg {
        matched = true;
        if let Some(first) = call_args.first() {
            saw_path_slot = true;
            if !collect_io_path_arg(first, out) || (is_glob_callee && has_glob_wildcard(first)) {
                all_slots_literal = false;
            }
        }
        for kw in call_keywords {
            if let Some(ref arg_name) = kw.arg
                && kw_names.contains(&arg_name.as_str())
            {
                saw_path_slot = true;
                if !collect_io_path_arg(&kw.value, out)
                    || (is_glob_callee && has_glob_wildcard(&kw.value))
                {
                    all_slots_literal = false;
                }
            }
        }
        if callee.ends_with(".with_name")
            || callee == "disk_usage"
            || callee.ends_with(".disk_usage")
        {
            all_slots_literal = false;
        }
    }

    // 4. Web framework folder kwargs (`Flask(__name__, template_folder="views", static_folder="assets")`,
    //    `Blueprint(..., template_folder="views")`).
    for kw in call_keywords {
        if let Some(ref arg_name) = kw.arg
            && matches!(arg_name.as_str(), "template_folder" | "static_folder")
        {
            let _ = collect_io_path_arg(&kw.value, out);
        }
    }
    (matched, matched && saw_path_slot && all_slots_literal)
}

/// Environment variables strictly controlled (overridden or stripped) by `WorkerSandbox`
/// (`isolation.rs:apply_env_with_cov_branch` + `STRIPPED_ENV_KEYS`) AND excluded by
/// `pyrn_worker.py:_IGNORED_TRACE_ENV_KEYS`. Excluding only these keys from static AST env
/// extraction and cache-key hashing prevents spurious CAS misses when the caller's shell
/// environment differs from the worker sandbox while preserving inherited `PYRN_*` variables.
pub(crate) fn is_sandbox_managed_env_key(key: &str) -> bool {
    matches!(
        key,
        "TMP"
            | "TEMP"
            | "TMPDIR"
            | "PYTEST_CURRENT_TEST"
            | "PYTHONPYCACHEPREFIX"
            | "PYRN_WORKER_ID"
            | "PYRN_PORT_START"
            | "PYRN_PORT_END"
            | "DJANGO_LIVE_TEST_SERVER_ADDRESS"
            | "COVERAGE_FILE"
            | "COVERAGE_CORE"
            | "COV_CORE_SOURCE"
            | "COV_CORE_CONFIG"
            | "COV_CORE_DATAFILE"
    )
}

/// Extract a slash-separated package directory when `expr` is a call to
/// `importlib.resources.files("pkg.sub")` (or aliased `ir.files("pkg.sub")` / `files("pkg.sub")`).
fn extract_resources_files_pkg_dir(expr: &Expr) -> Option<String> {
    let Expr::Call(call) = expr else {
        return None;
    };
    let callee = dotted_expr_name(&call.func)?;
    if callee != "files" && !callee.ends_with(".files") {
        return None;
    }
    let pkg = call.arguments.args.first().and_then(expr_as_str)?;
    let trimmed = pkg.trim();
    if trimmed.is_empty() || !trimmed.split('.').all(is_valid_py_ident) {
        return None;
    }
    Some(trimmed.replace('.', "/"))
}

struct LocalPathReads {
    constructor: ruff_text_size::TextRange,
    leaves: BTreeMap<ruff_text_size::TextSize, String>,
}

fn plain_path_function(f: &ast::StmtFunctionDef) -> bool {
    !f.is_async && f.decorator_list.is_empty() && f.type_params.is_none() && f.parameters.is_empty()
}

fn plain_path_reader(f: &ast::StmtFunctionDef) -> bool {
    plain_path_function(f) && f.returns.as_deref().is_none_or(expr_is_none_literal)
}

fn literal_relative_path(expr: &Expr) -> Option<&str> {
    let s = expr_as_str(expr)?;
    (!s.contains(['\\', ':'])
        && s.split('/')
            .all(|part| part == part.trim() && is_valid_io_asset_path(part)))
    .then_some(s)
}

fn directory_helper<'a>(
    helper: &'a ast::StmtFunctionDef,
    provenance: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> Option<(&'a str, ruff_text_size::TextRange)> {
    if !plain_path_function(helper)
        || helper.returns.as_deref().is_some_and(
            |annotation| !matches!(annotation, Expr::Name(n) if n.id.as_str() == "Path"),
        )
        || helper.name.as_str() == "Path"
        || rebindings.contains("*")
        || rebindings.contains("Path")
        || !provenance.is_from_origin("Path", &["pathlib"], "Path", None)
    {
        return None;
    }
    let [Stmt::Return(ret)] = helper.body.as_slice() else {
        return None;
    };
    let Expr::Call(ctor) = ret.value.as_deref()? else {
        return None;
    };
    let [arg] = ctor.arguments.args.as_slice() else {
        return None;
    };
    if !matches!(ctor.func.as_ref(), Expr::Name(n) if n.id.as_str() == "Path")
        || !ctor.arguments.keywords.is_empty()
        || !provenance.is_import_available_at(&ctor.func)
    {
        return None;
    }
    Some((literal_relative_path(arg)?, ctor.range()))
}

/// Match only direct reads. In particular, do not treat a literal prefix before a
/// computed component, a directory listing, or a call passing the path on as a read.
fn literal_helper_read(
    stmt: &Stmt,
    helper: &str,
    directory: &str,
) -> Option<(ruff_text_size::TextSize, String)> {
    let value = match stmt {
        Stmt::Assert(a) if a.msg.is_none() => a.test.as_ref(),
        Stmt::Expr(e) => e.value.as_ref(),
        Stmt::Return(r) => r.value.as_deref()?,
        _ => return None,
    };
    let read = match value {
        Expr::Compare(c) => match c.operands.as_ref() {
            [read, lit] if expr_is_any_literal(lit) => read,
            [lit, read] if expr_is_any_literal(lit) => read,
            _ => return None,
        },
        other => other,
    };
    let Expr::Call(call) = read else { return None };
    let Expr::Attribute(method) = call.func.as_ref() else {
        return None;
    };
    match (method.attr.as_str(), call.arguments.keywords.as_slice()) {
        ("read_bytes" | "read_text", []) => {}
        ("read_text", [kw])
            if kw.arg.as_deref() == Some("encoding") && expr_as_str(&kw.value) == Some("utf-8") => {
        }
        _ => return None,
    }
    if !call.arguments.args.is_empty() {
        return None;
    }
    let mut path = method.value.as_ref();
    let mut parts = Vec::new();
    while let Expr::BinOp(op) = path {
        if !matches!(op.op, Operator::Div) {
            return None;
        }
        parts.push(literal_relative_path(&op.right)?);
        path = &op.left;
    }
    let Expr::Call(base) = path else { return None };
    if parts.is_empty()
        || !matches!(base.func.as_ref(), Expr::Name(n) if n.id.as_str() == helper)
        || !base.arguments.args.is_empty()
        || !base.arguments.keywords.is_empty()
    {
        return None;
    }
    parts.push(directory);
    parts.reverse();
    let joined = parts.join("/");
    is_valid_io_asset_path(&joined).then_some((method.value.range().start(), joined))
}

/// A nested helper cannot have outside callers when every statement in its
/// enclosing function is a verified read.
fn local_path_reads(
    outer: &ast::StmtFunctionDef,
    provenance: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> Option<LocalPathReads> {
    let [Stmt::FunctionDef(helper), uses @ ..] = outer.body.as_slice() else {
        return None;
    };
    if uses.is_empty() || !plain_path_reader(outer) {
        return None;
    }
    let (directory, constructor) = directory_helper(helper, provenance, rebindings)?;
    let leaves = uses
        .iter()
        .map(|stmt| literal_helper_read(stmt, helper.name.as_str(), directory))
        .collect::<Option<_>>()?;
    Some(LocalPathReads {
        constructor,
        leaves,
    })
}

#[derive(Debug, Clone)]
pub(crate) struct ModulePathReads {
    pub(crate) directory: String,
    pub(crate) leaves: BTreeSet<String>,
}

/// Require a closed test module consisting of a single pathlib import, one
/// directory helper and plain tests. The graph must still rule out other users.
fn module_path_reads(
    suite: &[Stmt],
    config: &PyrnConfig,
    provenance: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> Option<ModulePathReads> {
    let [
        Stmt::ImportFrom(import),
        Stmt::FunctionDef(helper),
        callers @ ..,
    ] = suite
    else {
        return None;
    };
    let name = helper.name.as_str();
    if import.level != 0
        || import.names.len() != 1
        || callers.is_empty()
        || name.starts_with("__")
        || name.starts_with("pytest_")
        || is_shared_module_hook_name(name)
        || config.matches_test_function(name)
        || provenance.binding_counts.get(name) != Some(&1)
    {
        return None;
    }
    let (directory, _) = directory_helper(helper, provenance, rebindings)?;
    let mut leaves = BTreeSet::new();
    for stmt in callers {
        let Stmt::FunctionDef(f) = stmt else {
            return None;
        };
        if !config.matches_test_function(f.name.as_str())
            || provenance.binding_counts.get(f.name.as_str()) != Some(&1)
            || !plain_path_reader(f)
        {
            return None;
        }
        for stmt in &f.body {
            let (_, leaf) = literal_helper_read(stmt, name, directory)?;
            leaves.insert(leaf);
        }
    }
    Some(ModulePathReads {
        directory: directory.to_owned(),
        leaves,
    })
}

fn extract_path_div_chain(expr: &Expr) -> Option<(String, &Expr)> {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = expr;
    while let Expr::BinOp(b) = cur {
        if !matches!(b.op, Operator::Div) {
            break;
        }
        if let Some(s) = expr_as_str(&b.right) {
            parts.push(s.to_owned());
            cur = &b.left;
            continue;
        }
        return None;
    }
    if parts.is_empty() {
        return None;
    }
    // If the chain starts from `Path("a", "b") / "c"` or `importlib.resources.files("pkg.sub") / "TAG"`,
    // prepend its literal path / package segments too.
    let mut base_expr = cur;
    if let Some(pkg_dir) = extract_resources_files_pkg_dir(cur) {
        for seg in pkg_dir.split('/').rev() {
            parts.push(seg.to_owned());
        }
        // Keep `base_expr = cur` (the `files(...)` call itself) so `visit_expr` still traverses
        // its package argument and records the package/initializer module dependency.
    } else if let Expr::Call(call) = cur
        && let Some(callee) = dotted_expr_name(&call.func)
        && matches!(
            callee.as_str(),
            "Path"
                | "pathlib.Path"
                | "PurePath"
                | "pathlib.PurePath"
                | "PurePosixPath"
                | "pathlib.PurePosixPath"
                | "PureWindowsPath"
                | "pathlib.PureWindowsPath"
        )
    {
        let mut all_str = !call.arguments.args.is_empty();
        let mut prefix_parts = Vec::new();
        for arg in &call.arguments.args {
            if let Some(s) = expr_as_str(arg) {
                let trimmed = s.trim();
                if !trimmed.is_empty() && trimmed != "." {
                    prefix_parts.push(trimmed);
                }
            } else {
                all_str = false;
                break;
            }
        }
        if all_str && !prefix_parts.is_empty() {
            for p in prefix_parts.into_iter().rev() {
                parts.push(p.to_owned());
            }
            base_expr = &call.func;
        }
    }
    parts.reverse();
    let joined = parts.join("/");
    if !is_valid_io_asset_path(&joined) {
        return None;
    }
    Some((joined, base_expr))
}

fn dotted_expr_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Name(n) => Some(n.id.to_string()),
        Expr::Attribute(a) => {
            let prefix = dotted_expr_name(&a.value)?;
            Some(format!("{prefix}.{}", a.attr))
        }
        _ => None,
    }
}

fn is_definitely_empty_databases_expr(expr: &Expr) -> bool {
    match expr {
        Expr::List(l) => l.elts.is_empty(),
        Expr::Tuple(t) => t.elts.is_empty(),
        Expr::Set(s) => s.elts.is_empty(),
        Expr::Dict(d) => d.items.is_empty(),
        Expr::NoneLiteral(_) => true,
        Expr::StringLiteral(s) => s.value.is_empty(),
        Expr::Call(call) => {
            matches!(
                dotted_expr_name(&call.func).as_deref(),
                Some("set" | "frozenset" | "list" | "tuple")
            ) && call.arguments.args.is_empty()
                && call.arguments.keywords.is_empty()
        }
        _ => false,
    }
}

/// Return `true` when a class body defines a non-empty Django `databases = ...` attribute
/// (e.g. `databases = {"default"}` or `databases = "__all__"` on a `SimpleTestCase` subclass).
fn class_enables_django_databases(body: &[Stmt]) -> bool {
    for stmt in body {
        match stmt {
            Stmt::Assign(a) => {
                let assigns_databases = a
                    .targets
                    .iter()
                    .any(|t| matches!(t, Expr::Name(n) if n.id.as_str() == "databases"));
                if assigns_databases && !is_definitely_empty_databases_expr(&a.value) {
                    return true;
                }
            }
            Stmt::AnnAssign(a) => {
                if matches!(a.target.as_ref(), Expr::Name(n) if n.id.as_str() == "databases")
                    && let Some(ref val) = a.value
                    && !is_definitely_empty_databases_expr(val)
                {
                    return true;
                }
            }
            Stmt::If(if_stmt)
                if class_enables_django_databases(&if_stmt.body)
                    || if_stmt
                        .elif_else_clauses
                        .iter()
                        .any(|cl| class_enables_django_databases(&cl.body)) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

pub(crate) fn is_valid_py_ident(seg: &str) -> bool {
    let mut chars = seg.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_non_module_extension(seg: &str) -> bool {
    matches!(
        seg.to_ascii_lowercase().as_str(),
        "html"
            | "htm"
            | "ini"
            | "cfg"
            | "conf"
            | "json"
            | "yml"
            | "yaml"
            | "toml"
            | "sql"
            | "txt"
            | "md"
            | "rst"
            | "css"
            | "js"
            | "mjs"
            | "ts"
            | "xml"
            | "csv"
            | "tsv"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "svg"
            | "ico"
            | "pdf"
            | "bin"
            | "dat"
            | "com"
            | "org"
            | "net"
            | "io"
            | "dev"
            | "local"
            | "example"
            | "env"
            | "log"
            | "lock"
            | "py"
            | "pyi"
            | "sh"
            | "bat"
            | "ps1"
    )
}

/// Bare dotted string literal candidate (strict: >= 2 valid Python identifier segments,
/// never ending in a common file/TLD extension, never starting/ending with `.`).
fn looks_like_dotted_module(s: &str) -> bool {
    if !s.contains('.') || s.starts_with('.') || s.ends_with('.') || s.contains('/') {
        return false;
    }
    let mut last = "";
    for seg in s.split('.') {
        if !is_valid_py_ident(seg) {
            return false;
        }
        last = seg;
    }
    !is_non_module_extension(last)
}

/// Module/symbol spec for explicit dynamic import, patch, or config call sites.
/// Supports 1-segment names (`"wsgi"`), dotted paths (`"app.services.billing.charge"`,
/// `"app.io"`, `"app.net"`), and colon syntax (`"app.views:index"` / `"app.views:Cls.meth"`).
///
/// Unlike ambiguous bare string literals (`looks_like_dotted_module`), explicit import/patch call
/// sites accept valid Python module names whose final segment matches a common extension or TLD
/// (such as `app.io`, `app.net`, `app.log`, `app.env`).
fn looks_like_explicit_module_ref(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.len() > 220 || s.contains('/') || s.contains(' ') {
        return false;
    }
    let mod_part = match s.split_once(':') {
        Some((m, a)) => {
            if a.is_empty() || a.contains(':') || !a.split('.').all(is_valid_py_ident) {
                return false;
            }
            m
        }
        None => s,
    };
    if mod_part.is_empty() || mod_part.starts_with('.') || mod_part.ends_with('.') {
        return false;
    }
    mod_part.split('.').all(is_valid_py_ident)
}

fn is_dynamic_import_loader_module(mod_name: &str) -> bool {
    matches!(
        mod_name,
        "importlib"
            | "importlib.util"
            | "importlib.machinery"
            | "pkgutil"
            | "runpy"
            | "builtins"
            | "werkzeug.utils"
            | "django.utils.module_loading"
    )
}

fn is_tracked_loader_module(mod_name: &str) -> bool {
    is_dynamic_import_loader_module(mod_name)
        || matches!(
            mod_name,
            "werkzeug" | "django.utils" | "unittest" | "unittest.mock"
        )
}

fn canonical_loader_submodule(mod_name: &str, attr: &str) -> Option<&'static str> {
    match (mod_name, attr) {
        ("importlib", "util") => Some("importlib.util"),
        ("importlib", "machinery") => Some("importlib.machinery"),
        ("werkzeug", "utils") => Some("werkzeug.utils"),
        ("django.utils", "module_loading") => Some("django.utils.module_loading"),
        ("unittest", "mock") => Some("unittest.mock"),
        _ => None,
    }
}

fn canonical_loader_callable(mod_name: &str, attr: &str) -> Option<&'static str> {
    match (mod_name, attr) {
        ("importlib", "import_module") => Some("importlib.import_module"),
        ("importlib.util", "find_spec") => Some("importlib.util.find_spec"),
        ("importlib", "find_loader") => Some("importlib.find_loader"),
        ("pkgutil", "find_loader") => Some("pkgutil.find_loader"),
        ("pkgutil", "get_loader") => Some("pkgutil.get_loader"),
        ("pytest", "importorskip") => Some("pytest.importorskip"),
        ("importlib.util", "spec_from_file_location") => {
            Some("importlib.util.spec_from_file_location")
        }
        ("importlib.machinery", "SourceFileLoader") => Some("importlib.machinery.SourceFileLoader"),
        ("pkgutil", "resolve_name") => Some("pkgutil.resolve_name"),
        ("pkgutil", "iter_modules") => Some("pkgutil.iter_modules"),
        ("pkgutil", "walk_packages") => Some("pkgutil.walk_packages"),
        ("runpy", "run_module") => Some("runpy.run_module"),
        ("runpy", "run_path") => Some("runpy.run_path"),
        ("builtins", "__import__") => Some("builtins.__import__"),
        ("werkzeug.utils", "import_string") => Some("werkzeug.utils.import_string"),
        ("django.utils.module_loading", "import_string") => {
            Some("django.utils.module_loading.import_string")
        }
        ("unittest.mock", "patch") => Some("unittest.mock.patch"),
        _ => None,
    }
}

fn is_module_probe(callee: &str) -> bool {
    matches!(
        callee,
        "find_spec"
            | "importorskip"
            | "importlib.find_loader"
            | "pkgutil.find_loader"
            | "pkgutil.get_loader"
    ) || callee.ends_with(".find_spec")
        || callee.ends_with(".importorskip")
}

/// Resolve Python `importlib.import_module(name, package)` when `name` begins with `.`
/// and `package` is a literal dotted package name.
fn resolve_importlib_relative(name: &str, package: &str) -> Option<String> {
    let level = name.bytes().take_while(|&b| b == b'.').count();
    if level == 0 {
        return None;
    }
    let rest = &name[level..];
    if !rest.is_empty() && !rest.split('.').all(is_valid_py_ident) {
        return None;
    }
    let mut pkg_parts: Vec<&str> = package.split('.').collect();
    if pkg_parts.is_empty() || !pkg_parts.iter().all(|s| is_valid_py_ident(s)) {
        return None;
    }
    let pops = level.saturating_sub(1);
    if pops >= pkg_parts.len() {
        return None;
    }
    pkg_parts.truncate(pkg_parts.len() - pops);
    if !rest.is_empty() {
        pkg_parts.extend(rest.split('.'));
    }
    Some(pkg_parts.join("."))
}

fn find_call_str_arg<'a>(
    call: &'a ast::ExprCall,
    pos_idx: usize,
    kw_names: &[&str],
) -> Option<&'a str> {
    if let Some(s) = call.arguments.args.get(pos_idx).and_then(expr_as_str) {
        return Some(s);
    }
    for kw in &call.arguments.keywords {
        if let Some(ref arg) = kw.arg
            && kw_names.contains(&arg.as_str())
            && let Some(s) = expr_as_str(&kw.value)
        {
            return Some(s);
        }
    }
    None
}

/// Extract module/symbol references from explicit dynamic import, patch, or config call sites
/// (even inside `__init__.py` / `conftest.py` / `settings.py`).
/// Returns `true` if positional argument 0 was a handled string literal that does not need
/// re-scanning as a bare string literal.
fn extract_explicit_module_call(
    callee: &str,
    call: &ast::ExprCall,
    enclosing_symbol: &Option<String>,
    explicit_out: &mut BTreeSet<(String, Option<String>)>,
    pkgutil_out: &mut BTreeSet<String>,
    uses_unresolvable_dynamic_import: &mut bool,
    dynamic_import_reasons: &mut BTreeSet<String>,
) -> bool {
    let call_args = &call.arguments.args;
    let call_keywords = &call.arguments.keywords;
    // 1. `pkgutil.iter_modules(pkg.__path__)` / `pkgutil.walk_packages(pkg.__path__, prefix="pkg.")`
    if callee == "iter_modules"
        || callee.ends_with(".iter_modules")
        || callee == "walk_packages"
        || callee.ends_with(".walk_packages")
    {
        let mut extracted_any = false;
        let path_expr = call_args.first().or_else(|| {
            call_keywords
                .iter()
                .find(|kw| kw.arg.as_deref() == Some("path"))
                .map(|kw| &kw.value)
        });
        if let Some(Expr::Attribute(attr)) = path_expr
            && attr.attr.as_str() == "__path__"
            && let Some(pkg) = dotted_expr_name(&attr.value)
        {
            pkgutil_out.insert(pkg);
            extracted_any = true;
        }
        if let Some(pref) = find_call_str_arg(call, 1, &["prefix"]) {
            let trimmed = pref.trim().trim_end_matches('.');
            if !trimmed.is_empty() && trimmed.split('.').all(is_valid_py_ident) {
                pkgutil_out.insert(trimmed.to_string());
                extracted_any = true;
            }
        }
        if !extracted_any {
            *uses_unresolvable_dynamic_import = true;
            dynamic_import_reasons.insert(format!("{callee}(<dynamic>)"));
        }
        return false;
    }

    // 1b. File-loader / runpy dynamic module loaders whose target is not statically resolved.
    if callee == "spec_from_file_location"
        || callee.ends_with(".spec_from_file_location")
        || callee == "SourceFileLoader"
        || callee.ends_with(".SourceFileLoader")
        || callee == "run_module"
        || callee.ends_with(".run_module")
        || callee == "run_path"
        || callee.ends_with(".run_path")
    {
        *uses_unresolvable_dynamic_import = true;
        dynamic_import_reasons.insert(callee.to_owned());
        return false;
    }

    // 2. A presence check can change a result without executing the target.
    if callee == "import_module" || callee.ends_with(".import_module") || is_module_probe(callee) {
        if let Some(raw_name) =
            find_call_str_arg(call, 0, &["name", "fullname", "modname", "module_or_name"])
        {
            let trimmed = raw_name.trim();
            if trimmed.starts_with('.') {
                let has_package_arg = call_args.len() >= 2
                    || call_keywords
                        .iter()
                        .any(|kw| kw.arg.as_deref() == Some("package"));
                if let Some(pkg) = find_call_str_arg(call, 1, &["package"]) {
                    if let Some(resolved) = resolve_importlib_relative(trimmed, pkg.trim()) {
                        explicit_out.insert((resolved, enclosing_symbol.clone()));
                        return true;
                    }
                } else if !has_package_arg {
                    let level = trimmed.bytes().take_while(|&b| b == b'.').count();
                    let rest = &trimmed[level..];
                    if rest.is_empty() || rest.split('.').all(is_valid_py_ident) {
                        explicit_out.insert((trimmed.to_string(), enclosing_symbol.clone()));
                        return true;
                    }
                }
            } else if looks_like_explicit_module_ref(trimmed) {
                explicit_out.insert((trimmed.to_string(), enclosing_symbol.clone()));
                return true;
            }
        }
        *uses_unresolvable_dynamic_import = true;
        dynamic_import_reasons.insert(format!("{callee}(<dynamic>)"));
        return false;
    }

    // 3. `__import__("flatmod")` / `builtins.__import__("pkg.mod")`
    if callee == "__import__" || callee == "builtins.__import__" {
        if let Some(raw) = find_call_str_arg(call, 0, &["name"]) {
            let trimmed = raw.trim();
            if looks_like_explicit_module_ref(trimmed) {
                explicit_out.insert((trimmed.to_string(), enclosing_symbol.clone()));
                return true;
            }
        }
        *uses_unresolvable_dynamic_import = true;
        dynamic_import_reasons.insert(format!("{callee}(<dynamic>)"));
        return false;
    }

    // 3b. `importlib.resources.files("pkg.sub")` and `pkgutil.get_data("pkg.sub", "res")`
    //     import the target package and run its `__init__.py` (plus package ancestors), including
    //     for single-segment package names without dots.
    if callee == "files"
        || callee.ends_with(".files")
        || callee == "get_data"
        || callee.ends_with(".get_data")
    {
        if let Some(raw_pkg) = find_call_str_arg(call, 0, &["anchor", "package"]) {
            let trimmed = raw_pkg.trim();
            if !trimmed.is_empty() && trimmed.split('.').all(is_valid_py_ident) {
                explicit_out.insert((trimmed.to_string(), enclosing_symbol.clone()));
            }
        }
        return false;
    }

    // 4. `unittest.mock.patch`, `monkeypatch.setattr`, `werkzeug.utils.import_string`,
    //    Flask `app.config.from_object`
    let (kw_names, require_dot, mark_unresolvable_kind): (&[&str], bool, u8) =
        if callee == "patch" || callee.ends_with(".patch") {
            (&["target"], false, 0)
        } else if callee.ends_with(".setattr") {
            // 2-arg form `monkeypatch.setattr("pkg.mod.attr", val)` always has a dotted target string
            (&["target"], true, 0)
        } else if callee == "import_string" || callee.ends_with(".import_string") {
            (&["import_name"], false, 1)
        } else if callee == "resolve_name" || callee.ends_with(".resolve_name") {
            (&["name"], false, 1)
        } else if callee == "from_object" || callee.ends_with(".from_object") {
            // `from_object(MyConfigClass)` passes an already-imported object (`Name`/`Attribute`),
            // whereas dynamic string expressions (e.g. `from_object(f"pkg.{env}")`) are unresolvable.
            (&["obj"], false, 2)
        } else {
            return false;
        };

    if let Some(raw) = find_call_str_arg(call, 0, kw_names) {
        let trimmed = raw.trim();
        if (!require_dot || trimmed.contains('.') || trimmed.contains(':'))
            && looks_like_explicit_module_ref(trimmed)
        {
            explicit_out.insert((trimmed.to_string(), enclosing_symbol.clone()));
            return true;
        }
    } else if mark_unresolvable_kind == 1 {
        *uses_unresolvable_dynamic_import = true;
        dynamic_import_reasons.insert(format!("{callee}(<dynamic>)"));
    } else if mark_unresolvable_kind == 2 {
        let arg_expr = call_args.first().or_else(|| {
            call_keywords
                .iter()
                .find(|kw| kw.arg.as_deref() == Some("obj"))
                .map(|kw| &kw.value)
        });
        if let Some(expr) = arg_expr
            && !matches!(expr, Expr::Name(_) | Expr::Attribute(_))
        {
            *uses_unresolvable_dynamic_import = true;
            dynamic_import_reasons.insert(format!("{callee}(<dynamic>)"));
        }
    }
    false
}

fn extract_param_names(args: &Parameters) -> Vec<String> {
    let mut out = Vec::new();
    for a in &args.posonlyargs {
        if a.parameter.name.as_str() != "self" && a.parameter.name.as_str() != "cls" {
            out.push(a.parameter.name.to_string());
        }
    }
    for a in &args.args {
        if a.parameter.name.as_str() != "self" && a.parameter.name.as_str() != "cls" {
            out.push(a.parameter.name.to_string());
        }
    }
    for a in &args.kwonlyargs {
        out.push(a.parameter.name.to_string());
    }
    out
}

fn resolve_pytest_marker_name(target: &Expr, prov: &TopLevelProvenance) -> Option<String> {
    if let Some((mod_name, attr)) = prov.resolve_verified_qualname(target, None) {
        if mod_name == "pytest.mark" && !attr.is_empty() && !attr.starts_with("__") {
            return Some(attr.split('.').next().unwrap_or(&attr).to_owned());
        }
        if let Some(rest) = mod_name.strip_prefix("pytest.mark.")
            && let Some(first) = rest.split('.').next()
            && !first.is_empty()
        {
            return Some(first.to_owned());
        }
        return None;
    }
    let name = dotted_expr_name(target)?;
    let head = name.split('.').next().unwrap_or(&name);
    // Reject locally defined non-imported shadows (`class mark: ...`), while keeping unbound or
    // conditionally imported `pytest.mark.*` / `mark.*` spellings recognized.
    if prov.binding_counts.contains_key(head) && !prov.imports.contains_key(head) {
        return None;
    }
    let mark = name
        .strip_prefix("pytest.mark.")
        .or_else(|| name.strip_prefix("mark."))?;
    let first = mark.split('.').next()?;
    (!first.is_empty() && !first.starts_with("__")).then(|| first.to_owned())
}

fn extract_markers_from_expr(expr: &Expr, prov: &TopLevelProvenance, out: &mut Vec<String>) {
    match expr {
        Expr::Call(c) => {
            if let Some(mark) = resolve_pytest_marker_name(&c.func, prov)
                && !out.contains(&mark)
            {
                out.push(mark);
            }
        }
        Expr::Attribute(_) | Expr::Name(_) => {
            if let Some(mark) = resolve_pytest_marker_name(expr, prov)
                && !out.contains(&mark)
            {
                out.push(mark);
            }
        }
        Expr::List(l) => {
            for e in &l.elts {
                extract_markers_from_expr(e, prov, out);
            }
        }
        Expr::Tuple(t) => {
            for e in &t.elts {
                extract_markers_from_expr(e, prov, out);
            }
        }
        _ => {}
    }
}

fn extract_import_from_aliases(aliases: &[ast::Alias]) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for a in aliases {
        let orig = a.name.to_string();
        if orig == "*" {
            continue;
        }
        let bound = a
            .asname
            .as_ref()
            .map(|s| s.to_string())
            .unwrap_or_else(|| orig.clone());
        let entry = map.entry(orig).or_default();
        if !entry.contains(&bound) {
            entry.push(bound);
        }
    }
    // Keep entries that include at least one renamed alias, while retaining any co-occurring
    // unaliased binding (e.g. `from base import value, value as alias` -> `["value", "alias"]`).
    map.retain(|orig, bounds| bounds.iter().any(|b| b != orig));
    map
}

fn collect_type_checking_imports(stmts: &[Stmt], out: &mut Vec<ImportRef>) {
    for stmt in stmts {
        match stmt {
            Stmt::Import(imp) => {
                let names: Vec<String> = imp.names.iter().map(|a| a.name.to_string()).collect();
                out.push(ImportRef {
                    module: None,
                    names,
                    level: 0,
                    is_local: false,
                    is_whole_module: true,
                    is_wildcard: false,
                    is_cache_reset_only: false,
                    in_fixture_scope_filtered: false,
                    enclosing_symbol: None,
                    aliases: BTreeMap::new(),
                });
            }
            Stmt::ImportFrom(imp) => {
                let module = imp.module.as_ref().map(|m| m.to_string());
                let names: Vec<String> = imp.names.iter().map(|a| a.name.to_string()).collect();
                let is_wildcard = names.iter().any(|n| n == "*");
                let level = imp.level as usize;
                out.push(ImportRef {
                    module,
                    names,
                    level,
                    is_local: false,
                    is_whole_module: false,
                    is_wildcard,
                    is_cache_reset_only: false,
                    in_fixture_scope_filtered: false,
                    enclosing_symbol: None,
                    aliases: extract_import_from_aliases(&imp.names),
                });
            }
            Stmt::If(i) => {
                collect_type_checking_imports(&i.body, out);
                for clause in &i.elif_else_clauses {
                    collect_type_checking_imports(&clause.body, out);
                }
            }
            Stmt::Try(t) => {
                collect_type_checking_imports(&t.body, out);
                for h in &t.handlers {
                    let ExceptHandler::ExceptHandler(eh) = h;
                    collect_type_checking_imports(&eh.body, out);
                }
                collect_type_checking_imports(&t.orelse, out);
                collect_type_checking_imports(&t.finalbody, out);
            }
            _ => {}
        }
    }
}

fn extract_usefixtures_from_expr(expr: &Expr, prov: &TopLevelProvenance, out: &mut Vec<String>) {
    match expr {
        Expr::Call(c) => {
            let is_usefixtures = resolve_pytest_marker_name(&c.func, prov)
                .is_some_and(|m| m == "usefixtures")
                || dotted_expr_name(&c.func).is_some_and(|name| {
                    name == "pytest.mark.usefixtures"
                        || name == "mark.usefixtures"
                        || name == "usefixtures"
                });
            if is_usefixtures {
                for arg in &c.arguments.args {
                    if let Some(s) = expr_as_str(arg)
                        && !s.is_empty()
                        && !out.iter().any(|existing| existing == s)
                    {
                        out.push(s.to_owned());
                    }
                }
            }
        }
        Expr::List(l) => {
            for e in &l.elts {
                extract_usefixtures_from_expr(e, prov, out);
            }
        }
        Expr::Tuple(t) => {
            for e in &t.elts {
                extract_usefixtures_from_expr(e, prov, out);
            }
        }
        _ => {}
    }
}

fn is_fixture_decorator_target(
    target: &Expr,
    prov: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> bool {
    if rebindings.contains("*") || !prov.is_import_available_at(target) {
        return false;
    }
    matches!(
        prov.resolve_verified_qualname(target, Some(rebindings)),
        Some((ref mod_name, ref attr))
            if attr == "fixture" && is_proven_pytest_fixture_module(mod_name)
    )
}

fn extract_fixture_decorator(
    expr: &Expr,
    prov: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> Option<(String, bool, Option<String>)> {
    match expr {
        Expr::Attribute(_) | Expr::Name(_) => {
            if is_fixture_decorator_target(expr, prov, rebindings) {
                return Some(("function".to_string(), false, None));
            }
            None
        }
        Expr::Call(c) => {
            if !is_fixture_decorator_target(&c.func, prov, rebindings) {
                return None;
            }
            let mut scope = "function".to_string();
            // Fail closed (`autouse = true`) when `*args` unpacking, `**kwargs` unpacking, or a
            // non-`BooleanLiteral(false)` `autouse=...` expression is supplied so `SmartFixtureScoped`
            // never strips local imports from a dynamically enabled autouse fixture.
            let mut autouse = c
                .arguments
                .args
                .iter()
                .any(|a| matches!(a, Expr::Starred(_)));
            let mut explicit_name = None;
            if let Some(first_arg) = c.arguments.args.first() {
                if let Some(s) = expr_as_str(first_arg) {
                    scope = s.to_owned();
                } else {
                    scope = "dynamic".to_owned();
                }
            }
            for kw in &c.arguments.keywords {
                let Some(ref arg) = kw.arg else {
                    autouse = true;
                    scope = "dynamic".to_owned();
                    continue;
                };
                if arg.as_str() == "scope" {
                    if let Some(s) = expr_as_str(&kw.value) {
                        scope = s.to_owned();
                    } else {
                        scope = "dynamic".to_owned();
                    }
                } else if arg.as_str() == "autouse" {
                    match &kw.value {
                        Expr::BooleanLiteral(b) => autouse |= b.value,
                        _ => autouse = true,
                    }
                } else if arg.as_str() == "name"
                    && let Some(s) = expr_as_str(&kw.value)
                    && !s.is_empty()
                {
                    explicit_name = Some(s.to_owned());
                }
            }
            Some((scope, autouse, explicit_name))
        }
        _ => None,
    }
}

fn fixture_stmt_has_deferred_teardown(
    stmt: &Stmt,
    params: &[String],
    prov: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> bool {
    use ruff_python_ast::visitor::{self, Visitor};

    let Stmt::FunctionDef(func) = stmt else {
        return true;
    };
    for dec in &func.decorator_list {
        let is_fixture_dec = extract_fixture_decorator(&dec.expression, prov, rebindings).is_some();
        let is_method_kind = matches!(
            &dec.expression,
            Expr::Name(n) if matches!(n.id.as_str(), "staticmethod" | "classmethod")
        );
        if !is_fixture_dec && !is_method_kind {
            return true;
        }
    }

    struct DeferredTeardownVisitor {
        in_root_frame: bool,
        check_request: bool,
        check_pytestconfig: bool,
        found: bool,
    }

    impl<'a> Visitor<'a> for DeferredTeardownVisitor {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            if self.found {
                return;
            }
            match stmt {
                Stmt::FunctionDef(_) | Stmt::ClassDef(_) => {
                    let prev = self.in_root_frame;
                    self.in_root_frame = false;
                    visitor::walk_stmt(self, stmt);
                    self.in_root_frame = prev;
                }
                Stmt::Import(imp) => {
                    if imp.names.iter().any(|a| {
                        a.name.as_str() == "atexit" || a.name.as_str().starts_with("atexit.")
                    }) {
                        self.found = true;
                    }
                }
                Stmt::ImportFrom(imp) => {
                    if imp.module.as_ref().is_some_and(|m| {
                        m.as_str() == "atexit" || m.as_str().starts_with("atexit.")
                    }) {
                        self.found = true;
                    }
                }
                _ => visitor::walk_stmt(self, stmt),
            }
        }

        fn visit_expr(&mut self, expr: &'a Expr) {
            if self.found {
                return;
            }
            match expr {
                Expr::Yield(_) | Expr::YieldFrom(_) if self.in_root_frame => {
                    self.found = true;
                }
                Expr::Lambda(_) => {
                    let prev = self.in_root_frame;
                    self.in_root_frame = false;
                    visitor::walk_expr(self, expr);
                    self.in_root_frame = prev;
                }
                Expr::Attribute(a) => {
                    let attr = a.attr.as_str();
                    if matches!(
                        attr,
                        "addfinalizer" | "add_cleanup" | "_cleanup" | "_setupstate" | "finalize"
                    ) {
                        self.found = true;
                        return;
                    }
                    if self.check_request
                        && matches!(unwrap_named_expr(&a.value), Expr::Name(n) if n.id.as_str() == "request")
                        && matches!(
                            attr,
                            "param"
                                | "param_index"
                                | "fixturename"
                                | "fixturenames"
                                | "scope"
                                | "fspath"
                                | "path"
                                | "keywords"
                        )
                    {
                        return;
                    }
                    if self.check_pytestconfig
                        && matches!(unwrap_named_expr(&a.value), Expr::Name(n) if n.id.as_str() == "pytestconfig")
                        && matches!(
                            attr,
                            "getoption" | "getini" | "rootpath" | "rootdir" | "inipath" | "option"
                        )
                    {
                        return;
                    }
                    visitor::walk_expr(self, expr);
                }
                Expr::StringLiteral(s) => {
                    if matches!(
                        s.value.to_str(),
                        "addfinalizer" | "add_cleanup" | "_cleanup" | "_setupstate"
                    ) {
                        self.found = true;
                    }
                }
                Expr::Name(n) => {
                    let id = n.id.as_str();
                    if id == "atexit"
                        || (self.check_request && id == "request")
                        || (self.check_pytestconfig && id == "pytestconfig")
                    {
                        self.found = true;
                    }
                }
                _ => visitor::walk_expr(self, expr),
            }
        }
    }

    let mut v = DeferredTeardownVisitor {
        in_root_frame: true,
        check_request: params.iter().any(|p| p == "request"),
        check_pytestconfig: params.iter().any(|p| p == "pytestconfig"),
        found: false,
    };
    for s in &func.body {
        v.visit_stmt(s);
        if v.found {
            return true;
        }
    }
    false
}

fn collect_string_literals(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::StringLiteral(s) => {
            out.push(s.value.to_str().to_owned());
        }
        Expr::Tuple(t) => {
            for e in &t.elts {
                collect_string_literals(e, out);
            }
        }
        Expr::List(l) => {
            for e in &l.elts {
                collect_string_literals(e, out);
            }
        }
        _ => {}
    }
}

fn is_cache_reset_fixture_body(body: &[Stmt]) -> bool {
    if body.is_empty() {
        return false;
    }
    let mut saw_try = false;
    for stmt in body {
        match stmt {
            Stmt::Expr(e) if expr_is_any_literal(&e.value) => continue,
            Stmt::Try(t) => {
                if t.is_star {
                    return false;
                }
                saw_try = true;
                if !t.orelse.is_empty() || !t.finalbody.is_empty() {
                    return false;
                }
                let handlers_ok = t.handlers.len() == 1
                    && t.handlers.iter().all(|h| {
                        let ExceptHandler::ExceptHandler(eh) = h;
                        eh.body.iter().all(|s| matches!(s, Stmt::Pass(_)))
                    });
                if !handlers_ok {
                    return false;
                }
                let body_ok = t.body.iter().all(|s| match s {
                    Stmt::Import(_) | Stmt::ImportFrom(_) => true,
                    Stmt::Assign(a) => {
                        expr_is_none_literal(&a.value)
                            && a.targets
                                .iter()
                                .all(|tgt| matches!(tgt, Expr::Attribute(_)))
                    }
                    _ => false,
                });
                if !body_ok {
                    return false;
                }
            }
            _ => return false,
        }
    }
    saw_try
}

fn is_strict_db_guard_name(s: &str) -> bool {
    matches!(s, "django_db" | "transactional_db") || DB_FIXTURES.contains(&s)
}

fn is_db_guard_literal_or_collection(expr: &Expr) -> bool {
    match expr {
        Expr::StringLiteral(s) => {
            matches!(s.value.to_str(), "django_db" | "transactional_db" | "db")
        }
        Expr::Set(s) => {
            !s.elts.is_empty()
                && s.elts
                    .iter()
                    .all(|e| expr_as_str(e).is_some_and(is_strict_db_guard_name))
        }
        Expr::Tuple(t) => {
            !t.elts.is_empty()
                && t.elts
                    .iter()
                    .all(|e| expr_as_str(e).is_some_and(is_strict_db_guard_name))
        }
        Expr::List(l) => {
            !l.elts.is_empty()
                && l.elts
                    .iter()
                    .all(|e| expr_as_str(e).is_some_and(is_strict_db_guard_name))
        }
        Expr::Call(c)
            if matches!(c.func.as_ref(), Expr::Name(n) if n.id.as_str() == "frozenset")
                && c.arguments.keywords.is_empty()
                && c.arguments.args.len() == 1 =>
        {
            is_db_guard_literal_or_collection(&c.arguments.args[0])
        }
        _ => false,
    }
}

fn is_request_keywords_or_fixturenames(expr: &Expr) -> bool {
    matches!(
        dotted_expr_name(expr).as_deref(),
        Some("request.keywords" | "request.fixturenames")
    )
}

fn is_get_closest_db_marker_call(expr: &Expr, allowed_var: Option<&str>) -> bool {
    let Expr::Call(c) = expr else {
        return false;
    };
    if !c.arguments.keywords.is_empty() || c.arguments.args.len() != 1 {
        return false;
    }
    if dotted_expr_name(&c.func).as_deref() != Some("request.node.get_closest_marker") {
        return false;
    }
    match &c.arguments.args[0] {
        Expr::StringLiteral(s) => matches!(s.value.to_str(), "django_db" | "transactional_db"),
        Expr::Name(n) => allowed_var == Some(n.id.as_str()),
        _ => false,
    }
}

fn is_loop_var_db_presence_expr(expr: &Expr, loop_var: &str) -> bool {
    match expr {
        Expr::Call(c)
            if matches!(c.func.as_ref(), Expr::Name(n) if n.id.as_str() == "bool")
                && c.arguments.keywords.is_empty()
                && c.arguments.args.len() == 1 =>
        {
            is_loop_var_db_presence_expr(&c.arguments.args[0], loop_var)
        }
        Expr::Call(_) => is_get_closest_db_marker_call(expr, Some(loop_var)),
        Expr::Compare(cmp) if cmp.ops.len() == 1 && cmp.operands.len() == 2 => match cmp.ops[0] {
            ast::CmpOp::In => {
                matches!(&cmp.operands[0], Expr::Name(n) if n.id.as_str() == loop_var)
                    && is_request_keywords_or_fixturenames(&cmp.operands[1])
            }
            ast::CmpOp::IsNot => {
                is_get_closest_db_marker_call(&cmp.operands[0], Some(loop_var))
                    && expr_is_none_literal(&cmp.operands[1])
            }
            _ => false,
        },
        _ => false,
    }
}

/// True ONLY when `expr` evaluates to Falsy for every non-DB test (i.e. checks DB presence).
fn is_verified_db_presence_check(
    expr: &Expr,
    db_marker_vars: &BTreeSet<String>,
    bool_presence_vars: &BTreeSet<String>,
) -> bool {
    match expr {
        Expr::Name(n) => bool_presence_vars.contains(n.id.as_str()),
        Expr::Call(c) => {
            if is_get_closest_db_marker_call(expr, None) {
                return true;
            }
            if !c.arguments.keywords.is_empty() || c.arguments.args.len() != 1 {
                return false;
            }
            let Expr::Name(fn_name) = c.func.as_ref() else {
                return false;
            };
            match fn_name.id.as_str() {
                "bool" => is_verified_db_presence_check(
                    &c.arguments.args[0],
                    db_marker_vars,
                    bool_presence_vars,
                ),
                "any" => {
                    let (elt, generators): (&Expr, &[Comprehension]) = match &c.arguments.args[0] {
                        Expr::Generator(g) => (&g.elt, &g.generators),
                        Expr::ListComp(lc) => (&lc.elt, &lc.generators),
                        _ => return false,
                    };
                    if generators.len() != 1 {
                        return false;
                    }
                    let comp = &generators[0];
                    if comp.is_async || !comp.ifs.is_empty() {
                        return false;
                    }
                    let Expr::Name(target_var) = &comp.target else {
                        return false;
                    };
                    let iter_is_db_set = match &comp.iter {
                        Expr::Name(n) => db_marker_vars.contains(n.id.as_str()),
                        other => is_db_guard_literal_or_collection(other),
                    };
                    iter_is_db_set && is_loop_var_db_presence_expr(elt, target_var.id.as_str())
                }
                _ => false,
            }
        }
        Expr::Compare(cmp) if cmp.ops.len() == 1 && cmp.operands.len() == 2 => match cmp.ops[0] {
            ast::CmpOp::In => {
                expr_as_str(&cmp.operands[0]).is_some_and(is_strict_db_guard_name)
                    && is_request_keywords_or_fixturenames(&cmp.operands[1])
            }
            ast::CmpOp::IsNot => {
                is_get_closest_db_marker_call(&cmp.operands[0], None)
                    && expr_is_none_literal(&cmp.operands[1])
            }
            _ => false,
        },
        Expr::BoolOp(b) if matches!(b.op, ast::BoolOp::Or) => b
            .values
            .iter()
            .all(|v| is_verified_db_presence_check(v, db_marker_vars, bool_presence_vars)),
        _ => false,
    }
}

/// True ONLY when `expr` evaluates to Truthy for every non-DB test (i.e. proves DB absence for an
/// early-return `if <expr>: return` guard). Positive checks such as
/// `if request.node.get_closest_marker("django_db"): return` return `false`.
fn is_verified_db_absence_check(
    expr: &Expr,
    db_marker_vars: &BTreeSet<String>,
    bool_presence_vars: &BTreeSet<String>,
    bool_absence_vars: &BTreeSet<String>,
) -> bool {
    match expr {
        Expr::Name(n) => bool_absence_vars.contains(n.id.as_str()),
        Expr::UnaryOp(u) if matches!(u.op, ast::UnaryOp::Not) => {
            is_verified_db_presence_check(&u.operand, db_marker_vars, bool_presence_vars)
        }
        Expr::Compare(cmp) if cmp.ops.len() == 1 && cmp.operands.len() == 2 => match cmp.ops[0] {
            ast::CmpOp::NotIn => {
                expr_as_str(&cmp.operands[0]).is_some_and(is_strict_db_guard_name)
                    && is_request_keywords_or_fixturenames(&cmp.operands[1])
            }
            ast::CmpOp::Is => {
                is_get_closest_db_marker_call(&cmp.operands[0], None)
                    && expr_is_none_literal(&cmp.operands[1])
            }
            _ => false,
        },
        Expr::Call(c) if c.arguments.keywords.is_empty() && c.arguments.args.len() == 1 => {
            let Expr::Attribute(attr) = c.func.as_ref() else {
                return false;
            };
            if attr.attr.as_str() != "isdisjoint" {
                return false;
            }
            let is_db_coll = |e: &Expr| match e {
                Expr::Name(n) => db_marker_vars.contains(n.id.as_str()),
                other => is_db_guard_literal_or_collection(other),
            };
            let is_req_coll = |e: &Expr| match e {
                Expr::Call(sc)
                    if matches!(sc.func.as_ref(), Expr::Name(n) if matches!(n.id.as_str(), "set" | "frozenset"))
                        && sc.arguments.keywords.is_empty()
                        && sc.arguments.args.len() == 1 =>
                {
                    is_request_keywords_or_fixturenames(&sc.arguments.args[0])
                }
                other => is_request_keywords_or_fixturenames(other),
            };
            (is_db_coll(&attr.value) && is_req_coll(&c.arguments.args[0]))
                || (is_req_coll(&attr.value) && is_db_coll(&c.arguments.args[0]))
        }
        Expr::BoolOp(b) if matches!(b.op, ast::BoolOp::And) => b.values.iter().all(|v| {
            is_verified_db_absence_check(v, db_marker_vars, bool_presence_vars, bool_absence_vars)
        }),
        _ => false,
    }
}

fn expr_contains_dynamic_loader_call(expr: &Expr) -> bool {
    match expr {
        Expr::Call(c) => {
            if let Some(name) = dotted_expr_name(&c.func)
                && (name == "__import__"
                    || name == "import_module"
                    || name.ends_with(".import_module")
                    || name == "import_string"
                    || name.ends_with(".import_string")
                    || name.ends_with(".from_object")
                    || name == "run_path"
                    || name.ends_with(".run_path")
                    || name == "run_module"
                    || name.ends_with(".run_module"))
            {
                return true;
            }
            expr_contains_dynamic_loader_call(&c.func)
                || c.arguments
                    .args
                    .iter()
                    .any(expr_contains_dynamic_loader_call)
                || c.arguments
                    .keywords
                    .iter()
                    .any(|kw| expr_contains_dynamic_loader_call(&kw.value))
        }
        Expr::UnaryOp(u) => expr_contains_dynamic_loader_call(&u.operand),
        Expr::BinOp(b) => {
            expr_contains_dynamic_loader_call(&b.left)
                || expr_contains_dynamic_loader_call(&b.right)
        }
        Expr::BoolOp(b) => b.values.iter().any(expr_contains_dynamic_loader_call),
        Expr::Compare(c) => c.operands.iter().any(expr_contains_dynamic_loader_call),
        Expr::Attribute(a) => expr_contains_dynamic_loader_call(&a.value),
        Expr::Subscript(s) => {
            expr_contains_dynamic_loader_call(&s.value)
                || expr_contains_dynamic_loader_call(&s.slice)
        }
        Expr::Tuple(t) => t.elts.iter().any(expr_contains_dynamic_loader_call),
        Expr::List(l) => l.elts.iter().any(expr_contains_dynamic_loader_call),
        Expr::Set(s) => s.elts.iter().any(expr_contains_dynamic_loader_call),
        Expr::Dict(d) => d.items.iter().any(|item| {
            item.key
                .as_ref()
                .is_some_and(expr_contains_dynamic_loader_call)
                || expr_contains_dynamic_loader_call(&item.value)
        }),
        Expr::Named(n) => expr_contains_dynamic_loader_call(&n.value),
        Expr::If(i) => {
            expr_contains_dynamic_loader_call(&i.test)
                || expr_contains_dynamic_loader_call(&i.body)
                || expr_contains_dynamic_loader_call(&i.orelse)
        }
        _ => false,
    }
}

fn is_reserved_db_guard_ident(name: &str) -> bool {
    matches!(name, "request" | "any" | "bool" | "set" | "frozenset")
}

/// True ONLY when a fixture accepts an unshadowed `request` parameter (without default), verifies
/// DB absence on `request` (negative polarity such as `if not request.node.get_closest_marker("django_db"): return`
/// or `if not any(m in request.keywords for m in db_markers): return`), and executes a pure early
/// `return` BEFORE any `import` / `from ... import`, attribute/subscript mutation, or call can run.
fn is_db_conditional_fixture_body(
    body: &[Stmt],
    args: &Parameters,
    provenance: &TopLevelProvenance,
) -> bool {
    let has_direct_request_param = args
        .posonlyargs
        .iter()
        .chain(&args.args)
        .chain(&args.kwonlyargs)
        .any(|a| a.parameter.name.as_str() == "request" && a.default.is_none());
    if !has_direct_request_param {
        return false;
    }
    let shadows_guard_builtin = extract_param_names(args)
        .iter()
        .any(|p| matches!(p.as_str(), "any" | "bool" | "set" | "frozenset"))
        || ["any", "bool", "set", "frozenset"]
            .iter()
            .any(|b| provenance.binding_counts.contains_key(*b));
    if shadows_guard_builtin {
        return false;
    }

    let mut db_marker_vars: BTreeSet<String> = BTreeSet::new();
    let mut bool_presence_vars: BTreeSet<String> = BTreeSet::new();
    let mut bool_absence_vars: BTreeSet<String> = BTreeSet::new();

    for stmt in body {
        match stmt {
            Stmt::Pass(_) => {}
            Stmt::Expr(e) if expr_is_any_literal(&e.value) => {}
            Stmt::Assign(a) => {
                if a.targets.len() != 1 || expr_contains_dynamic_loader_call(&a.value) {
                    return false;
                }
                let Some(Expr::Name(n)) = a.targets.first() else {
                    return false;
                };
                let mut walrus = false;
                collect_expr_named_expr_targets(&a.value, &mut |_| {
                    walrus = true;
                });
                if walrus || is_reserved_db_guard_ident(n.id.as_str()) {
                    return false;
                }
                let id = n.id.as_str();
                db_marker_vars.remove(id);
                bool_presence_vars.remove(id);
                bool_absence_vars.remove(id);
                if is_db_guard_literal_or_collection(&a.value) {
                    db_marker_vars.insert(id.to_owned());
                } else if is_verified_db_presence_check(
                    &a.value,
                    &db_marker_vars,
                    &bool_presence_vars,
                ) {
                    bool_presence_vars.insert(id.to_owned());
                } else if is_verified_db_absence_check(
                    &a.value,
                    &db_marker_vars,
                    &bool_presence_vars,
                    &bool_absence_vars,
                ) {
                    bool_absence_vars.insert(id.to_owned());
                } else if !is_pure_const_expr(&a.value, provenance, None, true) {
                    return false;
                }
            }
            Stmt::AnnAssign(a) => {
                if !a.simple
                    || !is_pure_const_expr(&a.annotation, provenance, None, true)
                    || a.value
                        .as_deref()
                        .is_some_and(expr_contains_dynamic_loader_call)
                {
                    return false;
                }
                let Expr::Name(n) = a.target.as_ref() else {
                    return false;
                };
                let mut walrus = false;
                collect_stmt_named_expr_targets_shallow(stmt, &mut |_| {
                    walrus = true;
                });
                if walrus || is_reserved_db_guard_ident(n.id.as_str()) {
                    return false;
                }
                let id = n.id.as_str();
                db_marker_vars.remove(id);
                bool_presence_vars.remove(id);
                bool_absence_vars.remove(id);
                if let Some(val) = a.value.as_deref() {
                    if is_db_guard_literal_or_collection(val) {
                        db_marker_vars.insert(id.to_owned());
                    } else if is_verified_db_presence_check(
                        val,
                        &db_marker_vars,
                        &bool_presence_vars,
                    ) {
                        bool_presence_vars.insert(id.to_owned());
                    } else if is_verified_db_absence_check(
                        val,
                        &db_marker_vars,
                        &bool_presence_vars,
                        &bool_absence_vars,
                    ) {
                        bool_absence_vars.insert(id.to_owned());
                    } else if !is_pure_const_expr(val, provenance, None, true) {
                        return false;
                    }
                }
            }
            Stmt::If(i) => {
                if !i.elif_else_clauses.is_empty() || expr_contains_dynamic_loader_call(&i.test) {
                    return false;
                }
                let mut walrus = false;
                collect_expr_named_expr_targets(&i.test, &mut |_| {
                    walrus = true;
                });
                if walrus {
                    return false;
                }
                let verified_absence = is_verified_db_absence_check(
                    &i.test,
                    &db_marker_vars,
                    &bool_presence_vars,
                    &bool_absence_vars,
                );
                if !verified_absence {
                    return false;
                }
                for branch_stmt in &i.body {
                    match branch_stmt {
                        Stmt::Pass(_) => {}
                        Stmt::Return(r) => {
                            return r
                                .value
                                .as_deref()
                                .is_none_or(|v| is_pure_const_expr(v, provenance, None, true));
                        }
                        _ => return false,
                    }
                }
                return false;
            }
            // Any `Import`, `ImportFrom`, call statement, loop, or `with`/`try` preceding the
            // early-return guard executes unconditionally for non-DB tests too -> NOT DB-conditional!
            _ => return false,
        }
    }
    false
}

// ============================================================================
// Zero-allocation canonical AST BLAKE3 hasher (comment/whitespace/formatting invariant)
// ============================================================================

fn compute_suite_ast_hash(suite: &[Stmt], source: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_AST_BLOB.as_bytes());
    hasher.update(b"\0");
    hash_stmts(&mut hasher, suite, source);
    hasher.finalize().to_hex().to_string()
}

fn compute_stmt_ast_hash(stmt: &Stmt, source: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_AST_SYMBOL.as_bytes());
    hasher.update(b"\0");
    hash_stmt(&mut hasher, stmt, source);
    hasher.finalize().to_hex().to_string()
}

// ============================================================================
// Fail-closed static collection-surface & import-surface prover
// ============================================================================

struct PureStaticSurface {
    has_pure_static_collection_surface: bool,
    has_pure_static_import_surface: bool,
    defines_module_getattr: bool,
    top_level_runtime_imports: Vec<ImportRef>,
    top_level_runtime_bound_names: BTreeSet<String>,
}

#[derive(Debug, Clone)]
enum ImportOrigin {
    WholeModule(String),
    From { module: String, orig_name: String },
}

struct TopLevelProvenance {
    /// Total top-level binding/deletion occurrences per identifier (to catch forward & backward shadowing).
    binding_counts: BTreeMap<String, usize>,
    /// Verified top-level `level == 0` import provenance for bound names.
    imports: BTreeMap<String, ImportOrigin>,
    /// End of the binding import statement, before which the name is not available.
    import_ends: BTreeMap<String, u32>,
}

impl TopLevelProvenance {
    fn from_suite(suite: &[Stmt]) -> Self {
        let mut binding_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut imports: BTreeMap<String, ImportOrigin> = BTreeMap::new();
        let mut import_ends = BTreeMap::new();
        let mut bump = |name: &str| {
            *binding_counts.entry(name.to_owned()).or_insert(0) += 1;
        };

        for stmt in suite {
            collect_stmt_named_expr_targets_shallow(stmt, &mut bump);
            match stmt {
                Stmt::Import(imp) => {
                    for alias in &imp.names {
                        let bound =
                            alias
                                .asname
                                .as_ref()
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| {
                                    alias
                                        .name
                                        .as_str()
                                        .split('.')
                                        .next()
                                        .unwrap_or(alias.name.as_str())
                                        .to_owned()
                                });
                        bump(&bound);
                        let mod_name = if alias.asname.is_some() {
                            alias.name.to_string()
                        } else {
                            bound.clone()
                        };
                        import_ends.insert(bound.clone(), imp.range.end().into());
                        imports.insert(bound, ImportOrigin::WholeModule(mod_name));
                    }
                }
                Stmt::ImportFrom(imp) => {
                    let level = imp.level as usize;
                    for alias in &imp.names {
                        if alias.name.as_str() == "*" {
                            continue;
                        }
                        let bound = alias
                            .asname
                            .as_ref()
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| alias.name.to_string());
                        bump(&bound);
                        if level == 0
                            && let Some(ref m) = imp.module
                        {
                            import_ends.insert(bound.clone(), imp.range.end().into());
                            imports.insert(
                                bound,
                                ImportOrigin::From {
                                    module: m.to_string(),
                                    orig_name: alias.name.to_string(),
                                },
                            );
                        }
                    }
                }
                Stmt::FunctionDef(f) => bump(f.name.as_str()),
                Stmt::ClassDef(c) => bump(c.name.as_str()),
                Stmt::Assign(a) => {
                    for tgt in &a.targets {
                        collect_target_bound_names(tgt, &mut bump);
                    }
                }
                Stmt::AnnAssign(a) => {
                    collect_target_bound_names(&a.target, &mut bump);
                }
                Stmt::AugAssign(a) => {
                    collect_target_bound_names(&a.target, &mut bump);
                }
                Stmt::Delete(d) => {
                    for tgt in &d.targets {
                        collect_target_bound_names(tgt, &mut bump);
                    }
                }
                Stmt::TypeAlias(ta) => {
                    collect_target_bound_names(&ta.name, &mut bump);
                }
                Stmt::For(f) => collect_target_bound_names(&f.target, &mut bump),
                Stmt::With(w) => {
                    for item in &w.items {
                        if let Some(ref ov) = item.optional_vars {
                            collect_target_bound_names(ov, &mut bump);
                        }
                    }
                }
                Stmt::Match(m) => {
                    for case in &m.cases {
                        walk_pattern_parts(&case.pattern, &mut |_| {}, &mut bump);
                    }
                }
                _ => {}
            }
        }
        Self {
            binding_counts,
            imports,
            import_ends,
        }
    }

    /// Import provenance alone does not establish that a decorator can be evaluated:
    /// its unique binding must already have executed before the definition is reached.
    fn is_import_available_at(&self, expr: &Expr) -> bool {
        let mut root = expr;
        while let Expr::Attribute(attribute) = root {
            root = &attribute.value;
        }
        let Expr::Name(name) = root else {
            return false;
        };
        let use_start: u32 = expr.range().start().into();
        self.import_ends
            .get(name.id.as_str())
            .is_some_and(|end| *end <= use_start)
    }

    fn is_unshadowed_builtin(&self, name: &str, class_bounds: Option<&BTreeSet<String>>) -> bool {
        !self.binding_counts.contains_key(name) && !class_bounds.is_some_and(|cb| cb.contains(name))
    }

    fn is_module_origin(
        &self,
        ident: &str,
        expected_mod: &str,
        class_bounds: Option<&BTreeSet<String>>,
    ) -> bool {
        if class_bounds.is_some_and(|cb| cb.contains(ident)) {
            return false;
        }
        self.binding_counts.get(ident) == Some(&1)
            && matches!(
                self.imports.get(ident),
                Some(ImportOrigin::WholeModule(m)) if m == expected_mod
            )
    }

    fn is_from_origin(
        &self,
        ident: &str,
        expected_mods: &[&str],
        expected_orig: &str,
        class_bounds: Option<&BTreeSet<String>>,
    ) -> bool {
        if class_bounds.is_some_and(|cb| cb.contains(ident)) {
            return false;
        }
        self.binding_counts.get(ident) == Some(&1)
            && matches!(
                self.imports.get(ident),
                Some(ImportOrigin::From { module, orig_name })
                    if orig_name == expected_orig && expected_mods.contains(&module.as_str())
            )
    }

    /// Resolve a dotted name expression (`Foo` or `mod.Foo` or `mod.sub.Foo`) to verified
    /// `(canonical_module, attr_name)` when its root has unique unshadowed import provenance.
    fn resolve_verified_qualname(
        &self,
        expr: &Expr,
        class_bounds: Option<&BTreeSet<String>>,
    ) -> Option<(String, String)> {
        let mut chain = Vec::new();
        let mut cur = expr;
        loop {
            match cur {
                Expr::Attribute(a) => {
                    chain.push(a.attr.as_str());
                    cur = &a.value;
                }
                Expr::Name(n) => {
                    let root = n.id.as_str();
                    if class_bounds.is_some_and(|cb| cb.contains(root))
                        || self.binding_counts.get(root) != Some(&1)
                    {
                        return None;
                    }
                    let origin = self.imports.get(root)?;
                    chain.reverse();
                    return match origin {
                        ImportOrigin::WholeModule(m) => {
                            if chain.is_empty() {
                                None
                            } else {
                                let last = chain.pop()?;
                                let full_mod = if chain.is_empty() {
                                    m.clone()
                                } else {
                                    format!("{m}.{}", chain.join("."))
                                };
                                Some((full_mod, last.to_owned()))
                            }
                        }
                        ImportOrigin::From { module, orig_name } => {
                            if chain.is_empty() {
                                Some((module.clone(), orig_name.clone()))
                            } else {
                                let last = chain.pop()?;
                                let mut full_mod = format!("{module}.{orig_name}");
                                for seg in chain {
                                    full_mod.push('.');
                                    full_mod.push_str(seg);
                                }
                                Some((full_mod, last.to_owned()))
                            }
                        }
                    };
                }
                _ => return None,
            }
        }
    }
}

fn collect_target_bound_names<F: FnMut(&str)>(expr: &Expr, out: &mut F) {
    match expr {
        Expr::Name(n) => out(n.id.as_str()),
        Expr::Tuple(t) => {
            for e in &t.elts {
                collect_target_bound_names(e, out);
            }
        }
        Expr::List(l) => {
            for e in &l.elts {
                collect_target_bound_names(e, out);
            }
        }
        Expr::Starred(s) => collect_target_bound_names(&s.value, out),
        _ => {}
    }
}

fn compute_pure_static_surface(suite: &[Stmt], config: &PyrnConfig) -> PureStaticSurface {
    let prov = TopLevelProvenance::from_suite(suite);
    let mut collection_ok = true;
    let mut import_ok = true;
    let mut defines_module_getattr = false;
    let mut has_future_annotations = false;
    let mut top_level_runtime_imports = Vec::new();
    let mut top_level_runtime_bound_names = BTreeSet::new();

    for stmt in suite {
        match stmt {
            Stmt::Pass(_) => {}
            Stmt::Expr(e) => {
                if !expr_is_str_literal(&e.value) {
                    collection_ok = false;
                    import_ok = false;
                }
            }
            Stmt::Import(imp) => {
                if imp.is_lazy {
                    collection_ok = false;
                    import_ok = false;
                }
                let mut names = Vec::with_capacity(imp.names.len());
                for alias in &imp.names {
                    names.push(alias.name.to_string());
                    let bound = alias
                        .asname
                        .as_ref()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| {
                            alias
                                .name
                                .as_str()
                                .split('.')
                                .next()
                                .unwrap_or(alias.name.as_str())
                                .to_owned()
                        });
                    if is_forbidden_collection_binding(&bound, config, None) {
                        collection_ok = false;
                    }
                    if matches!(bound.as_str(), "__getattr__" | "__dir__") {
                        defines_module_getattr = true;
                        collection_ok = false;
                        import_ok = false;
                    } else if bound == "__path__" {
                        collection_ok = false;
                        import_ok = false;
                    }
                    top_level_runtime_bound_names.insert(bound);
                }
                top_level_runtime_imports.push(ImportRef {
                    module: None,
                    names,
                    level: 0,
                    is_local: false,
                    is_whole_module: true,
                    is_wildcard: false,
                    is_cache_reset_only: false,
                    in_fixture_scope_filtered: false,
                    enclosing_symbol: None,
                    aliases: BTreeMap::new(),
                });
            }
            Stmt::ImportFrom(imp) => {
                if imp.is_lazy {
                    collection_ok = false;
                    import_ok = false;
                }
                let level = imp.level as usize;
                if level == 0 && imp.module.as_deref() == Some("__future__") {
                    for alias in &imp.names {
                        if alias.name.as_str() == "annotations" {
                            has_future_annotations = true;
                        }
                        if alias.name.as_str() == "*" {
                            collection_ok = false;
                            import_ok = false;
                            continue;
                        }
                        let bound = alias
                            .asname
                            .as_ref()
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| alias.name.to_string());
                        if is_forbidden_collection_binding(&bound, config, None) {
                            collection_ok = false;
                        }
                        if matches!(bound.as_str(), "__getattr__" | "__dir__") {
                            defines_module_getattr = true;
                            collection_ok = false;
                            import_ok = false;
                        } else if bound == "__path__" {
                            collection_ok = false;
                            import_ok = false;
                        }
                        top_level_runtime_bound_names.insert(bound);
                    }
                    continue;
                }
                let is_wildcard = imp.names.iter().any(|a| a.name.as_str() == "*");
                if is_wildcard {
                    collection_ok = false;
                    import_ok = false;
                }
                let mut names = Vec::with_capacity(imp.names.len());
                for alias in &imp.names {
                    names.push(alias.name.to_string());
                    if alias.name.as_str() == "*" {
                        continue;
                    }
                    let bound = alias
                        .asname
                        .as_ref()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| alias.name.to_string());
                    let allowed_base_cls = level == 0
                        && imp
                            .module
                            .as_deref()
                            .is_some_and(|m| is_verified_test_case_origin(m, alias.name.as_str()));
                    if is_forbidden_collection_binding(
                        &bound,
                        config,
                        allowed_base_cls.then_some(bound.as_str()),
                    ) {
                        collection_ok = false;
                    }
                    if matches!(bound.as_str(), "__getattr__" | "__dir__") {
                        defines_module_getattr = true;
                        collection_ok = false;
                        import_ok = false;
                    } else if bound == "__path__" {
                        collection_ok = false;
                        import_ok = false;
                    }
                    top_level_runtime_bound_names.insert(bound);
                }
                top_level_runtime_imports.push(ImportRef {
                    module: imp.module.as_ref().map(|m| m.to_string()),
                    names,
                    level,
                    is_local: false,
                    is_whole_module: false,
                    is_wildcard,
                    is_cache_reset_only: false,
                    in_fixture_scope_filtered: false,
                    enclosing_symbol: None,
                    aliases: BTreeMap::new(),
                });
            }
            Stmt::If(if_stmt) => {
                if !if_stmt.elif_else_clauses.is_empty()
                    || (!is_verified_type_checking_guard(&if_stmt.test, &prov)
                        && !is_verified_dunder_main_guard(&if_stmt.test, &prov))
                {
                    collection_ok = false;
                    import_ok = false;
                }
            }
            Stmt::Assign(a) => {
                let all_simple_names = a.targets.iter().all(|t| matches!(t, Expr::Name(_)));
                if !all_simple_names {
                    collection_ok = false;
                    import_ok = false;
                }
                for tgt in &a.targets {
                    if let Expr::Name(n) = tgt {
                        let name = n.id.as_str();
                        top_level_runtime_bound_names.insert(name.to_owned());
                        if matches!(name, "__getattr__" | "__dir__") {
                            defines_module_getattr = true;
                            collection_ok = false;
                            import_ok = false;
                        } else if name == "__path__" {
                            collection_ok = false;
                            import_ok = false;
                        } else if (name.starts_with("pytest_") && name != "pytestmark")
                            || name == "load_tests"
                            || config.matches_test_function(name)
                            || config.matches_test_class(name)
                        {
                            collection_ok = false;
                        }
                    }
                }
                let is_pytestmark = a.targets.len() == 1
                    && matches!(a.targets.first(), Some(Expr::Name(n)) if n.id.as_str() == "pytestmark");
                if is_pytestmark {
                    if !is_pure_pytestmark_value(&a.value, &prov, None) {
                        collection_ok = false;
                        import_ok = false;
                    }
                } else {
                    if !is_pure_const_expr(&a.value, &prov, None, false) {
                        collection_ok = false;
                    }
                    if !is_pure_const_expr(&a.value, &prov, None, true) {
                        import_ok = false;
                    }
                }
            }
            Stmt::AnnAssign(a) => {
                if let Expr::Name(n) = a.target.as_ref() {
                    let name = n.id.as_str();
                    if a.value.is_some() {
                        top_level_runtime_bound_names.insert(name.to_owned());
                        if matches!(name, "__getattr__" | "__dir__") {
                            defines_module_getattr = true;
                            collection_ok = false;
                            import_ok = false;
                        } else if name == "__path__" {
                            collection_ok = false;
                            import_ok = false;
                        } else if (name.starts_with("pytest_") && name != "pytestmark")
                            || name == "load_tests"
                            || config.matches_test_function(name)
                            || config.matches_test_class(name)
                        {
                            collection_ok = false;
                        }
                    }
                    if !is_safe_annotation_expr(&a.annotation, has_future_annotations, &prov, None)
                    {
                        collection_ok = false;
                        import_ok = false;
                    }
                    if let Some(ref val) = a.value {
                        if name == "pytestmark" {
                            if !is_pure_pytestmark_value(val, &prov, None) {
                                collection_ok = false;
                                import_ok = false;
                            }
                        } else {
                            if !is_pure_const_expr(val, &prov, None, false) {
                                collection_ok = false;
                            }
                            if !is_pure_const_expr(val, &prov, None, true) {
                                import_ok = false;
                            }
                        }
                    }
                } else {
                    collection_ok = false;
                    import_ok = false;
                }
            }
            Stmt::FunctionDef(f) => {
                let name = f.name.as_str();
                top_level_runtime_bound_names.insert(name.to_owned());
                let (c_ok, i_ok, is_getattr) = validate_func_header(
                    name,
                    &f.parameters,
                    &f.decorator_list,
                    f.returns.as_deref(),
                    f.type_params.as_deref(),
                    has_future_annotations,
                    &prov,
                    None,
                );
                defines_module_getattr |= is_getattr;
                collection_ok &= c_ok;
                import_ok &= i_ok;
            }
            Stmt::ClassDef(c) => {
                let name = c.name.as_str();
                top_level_runtime_bound_names.insert(name.to_owned());
                let (c_ok, i_ok) = validate_class_def(c, has_future_annotations, &prov, config);
                collection_ok &= c_ok;
                import_ok &= i_ok;
            }
            _ => {
                collection_ok = false;
                import_ok = false;
            }
        }
    }

    PureStaticSurface {
        has_pure_static_collection_surface: collection_ok,
        has_pure_static_import_surface: import_ok,
        defines_module_getattr,
        top_level_runtime_imports,
        top_level_runtime_bound_names,
    }
}

fn is_forbidden_collection_binding(
    bound: &str,
    config: &PyrnConfig,
    allowed_base_class: Option<&str>,
) -> bool {
    if (bound.starts_with("pytest_") && bound != "pytestmark")
        || matches!(bound, "load_tests" | "__getattr__" | "__dir__")
    {
        return true;
    }
    if config.matches_test_function(bound) {
        return true;
    }
    if config.matches_test_class(bound) && allowed_base_class != Some(bound) {
        return true;
    }
    false
}

fn is_verified_test_case_origin(module: &str, orig_name: &str) -> bool {
    (matches!(module, "unittest" | "unittest.case") && orig_name == "TestCase")
        || (matches!(module, "django.test" | "django.test.testcases")
            && matches!(
                orig_name,
                "TestCase" | "SimpleTestCase" | "TransactionTestCase" | "LiveServerTestCase"
            ))
}

fn is_verified_type_checking_guard(test: &Expr, prov: &TopLevelProvenance) -> bool {
    match test {
        Expr::Name(n) => prov.is_from_origin(
            n.id.as_str(),
            &["typing", "typing_extensions"],
            "TYPE_CHECKING",
            None,
        ),
        Expr::Attribute(a) if a.attr.as_str() == "TYPE_CHECKING" => {
            if let Expr::Name(n) = a.value.as_ref() {
                prov.is_module_origin(n.id.as_str(), "typing", None)
                    || prov.is_module_origin(n.id.as_str(), "typing_extensions", None)
            } else {
                false
            }
        }
        _ => false,
    }
}

fn is_direct_dunder_main_compare(test: &Expr) -> bool {
    let Expr::Compare(cmp) = test else {
        return false;
    };
    if cmp.ops.len() != 1 || cmp.operands.len() != 2 || !matches!(cmp.ops[0], ast::CmpOp::Eq) {
        return false;
    }
    let is_name_dunder = |e: &Expr| matches!(e, Expr::Name(n) if n.id.as_str() == "__name__");
    let is_main_lit = |e: &Expr| expr_as_str(e) == Some("__main__");
    (is_name_dunder(&cmp.operands[0]) && is_main_lit(&cmp.operands[1]))
        || (is_main_lit(&cmp.operands[0]) && is_name_dunder(&cmp.operands[1]))
}

fn is_pure_platform_probe_atom(expr: &Expr, prov: &TopLevelProvenance) -> bool {
    if is_pure_const_expr(expr, prov, None, false) {
        return true;
    }
    if let Expr::Attribute(a) = expr
        && let Expr::Name(n) = a.value.as_ref()
    {
        return (matches!(a.attr.as_str(), "platform" | "version_info")
            && prov.is_module_origin(n.id.as_str(), "sys", None))
            || (a.attr.as_str() == "name" && prov.is_module_origin(n.id.as_str(), "os", None));
    }
    false
}

fn is_pure_dunder_main_prefix_operand(expr: &Expr, prov: &TopLevelProvenance) -> bool {
    match expr {
        Expr::UnaryOp(u) if matches!(u.op, ast::UnaryOp::Not) => {
            is_pure_dunder_main_prefix_operand(&u.operand, prov)
        }
        Expr::BoolOp(b) => b
            .values
            .iter()
            .all(|v| is_pure_dunder_main_prefix_operand(v, prov)),
        Expr::Compare(cmp) => {
            !cmp.ops.is_empty()
                && cmp.ops.iter().all(|op| {
                    matches!(
                        op,
                        ast::CmpOp::Eq
                            | ast::CmpOp::NotEq
                            | ast::CmpOp::Lt
                            | ast::CmpOp::LtE
                            | ast::CmpOp::Gt
                            | ast::CmpOp::GtE
                            | ast::CmpOp::In
                            | ast::CmpOp::NotIn
                            | ast::CmpOp::Is
                            | ast::CmpOp::IsNot
                    )
                })
                && cmp
                    .operands
                    .iter()
                    .all(|o| is_pure_platform_probe_atom(o, prov))
        }
        _ => is_pure_platform_probe_atom(expr, prov),
    }
}

/// True when `test` is an unshadowed `__name__ == "__main__"` guard or an `and` conjunction whose
/// preceding operands are strictly pure (so neither the guard nor the body produces import-time
/// side effects). Used for preamble classification and pure static collection proofs.
fn is_verified_dunder_main_guard(test: &Expr, prov: &TopLevelProvenance) -> bool {
    if !prov.is_unshadowed_builtin("__name__", None) {
        return false;
    }
    if is_direct_dunder_main_compare(test) {
        return true;
    }
    if let Expr::BoolOp(b) = test
        && matches!(b.op, ast::BoolOp::And)
    {
        for val in &b.values {
            if is_verified_dunder_main_guard(val, prov) {
                return true;
            }
            if !is_pure_dunder_main_prefix_operand(val, prov) {
                return false;
            }
        }
    }
    false
}

/// True when the *body* of `if <test>:` can never execute on module import because `<test>` is
/// an unshadowed `__name__ == "__main__"` comparison or an `and` conjunction containing one.
/// Callers MUST still visit `<test>` itself with real `taints` because operands preceding
/// `__name__ == "__main__"` execute at import time.
fn is_verified_dunder_main_body_guard(test: &Expr, prov: &TopLevelProvenance) -> bool {
    if !prov.is_unshadowed_builtin("__name__", None) {
        return false;
    }
    if is_direct_dunder_main_compare(test) {
        return true;
    }
    if let Expr::BoolOp(b) = test
        && matches!(b.op, ast::BoolOp::And)
    {
        return b
            .values
            .iter()
            .any(|v| is_verified_dunder_main_body_guard(v, prov));
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn validate_func_header(
    name: &str,
    args: &Parameters,
    decorators: &[Decorator],
    returns: Option<&Expr>,
    type_params: Option<&ast::TypeParams>,
    has_future_annotations: bool,
    prov: &TopLevelProvenance,
    class_bounds: Option<&BTreeSet<String>>,
) -> (bool, bool, bool) {
    let is_getattr = class_bounds.is_none() && matches!(name, "__getattr__" | "__dir__");
    if !type_params_slice(type_params).is_empty() {
        return (false, false, is_getattr);
    }
    if name.starts_with("pytest_") || matches!(name, "pytestmark" | "load_tests" | "__path__") {
        return (false, false, is_getattr);
    }
    if class_bounds.is_some() && is_forbidden_class_hook(name, false, false, false) {
        return (false, false, is_getattr);
    }

    // Parameter defaults evaluate at `def` time -> MUST be pure constants.
    for arg in args
        .posonlyargs
        .iter()
        .chain(args.args.iter())
        .chain(args.kwonlyargs.iter())
    {
        if let Some(ref def_expr) = arg.default
            && !is_pure_const_expr(def_expr, prov, class_bounds, false)
        {
            return (false, false, is_getattr);
        }
        if let Some(ref ann) = arg.parameter.annotation
            && !is_safe_annotation_expr(ann, has_future_annotations, prov, class_bounds)
        {
            return (false, false, is_getattr);
        }
    }
    if let Some(ref vararg) = args.vararg
        && let Some(ref ann) = vararg.annotation
        && !is_safe_annotation_expr(ann, has_future_annotations, prov, class_bounds)
    {
        return (false, false, is_getattr);
    }
    if let Some(ref kwarg) = args.kwarg
        && let Some(ref ann) = kwarg.annotation
        && !is_safe_annotation_expr(ann, has_future_annotations, prov, class_bounds)
    {
        return (false, false, is_getattr);
    }
    if let Some(ret) = returns
        && !is_safe_annotation_expr(ret, has_future_annotations, prov, class_bounds)
    {
        return (false, false, is_getattr);
    }

    if is_getattr {
        // PEP 562 module `__getattr__`/`__dir__`: never pure for a test collection module,
        // allowed for an imported module only when undecorated (and gated at import sites).
        return (false, decorators.is_empty(), true);
    }

    if !has_safe_decorator_stack(decorators, prov, class_bounds) {
        return (false, false, false);
    }

    let c_ok = decorators
        .iter()
        .all(|d| is_safe_collection_func_decorator(&d.expression, prov, class_bounds));
    let i_ok = decorators
        .iter()
        .all(|d| is_safe_import_func_decorator(&d.expression, prov, class_bounds));
    (c_ok, i_ok, false)
}

fn has_safe_decorator_stack(
    decorators: &[Decorator],
    prov: &TopLevelProvenance,
    class_bounds: Option<&BTreeSet<String>>,
) -> bool {
    if decorators.len() <= 1 {
        return true;
    }
    let mut descriptor_count = 0usize;
    for dec in decorators {
        if let Expr::Name(n) = &dec.expression
            && prov.is_unshadowed_builtin(n.id.as_str(), class_bounds)
        {
            match n.id.as_str() {
                // Reject `@property` in any stacked decorator combination (e.g. `@classmethod`
                // over `@property`, which executes the getter on class attribute access in
                // Python 3.9-3.12).
                "property" => return false,
                "classmethod" | "staticmethod" => {
                    descriptor_count += 1;
                    if descriptor_count > 1 {
                        return false;
                    }
                }
                _ => {}
            }
        }
    }
    if descriptor_count == 1 {
        return decorators.iter().all(|dec| {
            let d = &dec.expression;
            if let Expr::Name(n) = d
                && matches!(n.id.as_str(), "classmethod" | "staticmethod")
                && prov.is_unshadowed_builtin(n.id.as_str(), class_bounds)
            {
                return true;
            }
            if is_pure_pytest_mark_expr(d, prov, class_bounds) {
                return true;
            }
            let target = match d {
                Expr::Call(c) => c.func.as_ref(),
                other => other,
            };
            matches!(
                prov.resolve_verified_qualname(target, class_bounds),
                Some((m, orig))
                    if m == "unittest" && matches!(orig.as_str(), "skip" | "expectedFailure")
            )
        });
    }
    true
}

fn validate_class_def(
    c: &ast::StmtClassDef,
    has_future_annotations: bool,
    prov: &TopLevelProvenance,
    config: &PyrnConfig,
) -> (bool, bool) {
    if c.type_params.is_some()
        || !c.keywords().is_empty()
        || c.name.as_str().starts_with("pytest_")
        || matches!(
            c.name.as_str(),
            "pytestmark" | "load_tests" | "__getattr__" | "__dir__" | "__path__"
        )
    {
        return (false, false);
    }
    let has_test_case_base = c.bases().iter().any(|b| {
        prov.resolve_verified_qualname(b, None)
            .is_some_and(|(m, o)| is_verified_test_case_origin(&m, &o))
    });
    let has_enum_base = c.bases().iter().any(|b| {
        prov.resolve_verified_qualname(b, None)
            .is_some_and(|(m, o)| {
                m == "enum" && matches!(o.as_str(), "Enum" | "IntEnum" | "StrEnum")
            })
    });
    let is_test_cls = config.matches_test_class(c.name.as_str()) || has_test_case_base;
    let mut c_ok = c
        .decorator_list
        .iter()
        .all(|d| is_safe_collection_class_decorator(&d.expression, prov, is_test_cls));
    let mut i_ok = c
        .decorator_list
        .iter()
        .all(|d| is_safe_import_class_decorator(&d.expression, prov));

    for base in c.bases() {
        let base_c = is_safe_class_base(base, prov, is_test_cls, false);
        let base_i = is_safe_class_base(base, prov, is_test_cls, true);
        c_ok &= base_c;
        i_ok &= base_i;
    }

    // Collect all class-scope bound/deleted names first so forward/backward shadowing inside
    // the class body (e.g. `staticmethod = evil`) is always rejected.
    let mut class_bounds = BTreeSet::new();
    for stmt in &c.body {
        match stmt {
            Stmt::FunctionDef(f) => {
                class_bounds.insert(f.name.to_string());
            }
            Stmt::ClassDef(inner) => {
                class_bounds.insert(inner.name.to_string());
            }
            Stmt::Assign(a) => {
                for t in &a.targets {
                    collect_target_bound_names(t, &mut |n| {
                        class_bounds.insert(n.to_owned());
                    });
                }
            }
            Stmt::AnnAssign(a) => {
                collect_target_bound_names(&a.target, &mut |n| {
                    class_bounds.insert(n.to_owned());
                });
            }
            Stmt::AugAssign(a) => {
                collect_target_bound_names(&a.target, &mut |n| {
                    class_bounds.insert(n.to_owned());
                });
            }
            Stmt::Delete(d) => {
                for t in &d.targets {
                    collect_target_bound_names(t, &mut |n| {
                        class_bounds.insert(n.to_owned());
                    });
                }
            }
            _ => {}
        }
    }

    for stmt in &c.body {
        match stmt {
            Stmt::Pass(_) => {}
            Stmt::Expr(e) => {
                if !expr_is_str_literal(&e.value) {
                    return (false, false);
                }
            }
            Stmt::Assign(a) => {
                if !a.targets.iter().all(|t| matches!(t, Expr::Name(_))) {
                    return (false, false);
                }
                for t in &a.targets {
                    if let Expr::Name(n) = t {
                        if is_forbidden_class_hook(
                            n.id.as_str(),
                            is_test_cls,
                            has_test_case_base,
                            has_enum_base,
                        ) {
                            c_ok = false;
                            i_ok = false;
                        } else if is_test_cls && config.matches_test_function(n.id.as_str()) {
                            c_ok = false;
                        }
                    }
                }
                let is_class_pytestmark = a.targets.len() == 1
                    && matches!(a.targets.first(), Some(Expr::Name(n)) if n.id.as_str() == "pytestmark");
                if is_class_pytestmark {
                    if !is_pure_pytestmark_value(&a.value, prov, Some(&class_bounds)) {
                        c_ok = false;
                        i_ok = false;
                    }
                } else {
                    if !is_pure_const_expr(&a.value, prov, Some(&class_bounds), false) {
                        c_ok = false;
                    }
                    if !is_pure_const_expr(&a.value, prov, Some(&class_bounds), true) {
                        i_ok = false;
                    }
                }
            }
            Stmt::AnnAssign(a) => {
                let Expr::Name(n) = a.target.as_ref() else {
                    return (false, false);
                };
                if a.value.is_some() {
                    if is_forbidden_class_hook(
                        n.id.as_str(),
                        is_test_cls,
                        has_test_case_base,
                        has_enum_base,
                    ) {
                        c_ok = false;
                        i_ok = false;
                    } else if is_test_cls && config.matches_test_function(n.id.as_str()) {
                        c_ok = false;
                    }
                }
                if !is_safe_annotation_expr(
                    &a.annotation,
                    has_future_annotations,
                    prov,
                    Some(&class_bounds),
                ) {
                    return (false, false);
                }
                if let Some(ref val) = a.value {
                    if n.id.as_str() == "pytestmark" {
                        if !is_pure_pytestmark_value(val, prov, Some(&class_bounds)) {
                            c_ok = false;
                            i_ok = false;
                        }
                    } else {
                        if !is_pure_const_expr(val, prov, Some(&class_bounds), false) {
                            c_ok = false;
                        }
                        if !is_pure_const_expr(val, prov, Some(&class_bounds), true) {
                            i_ok = false;
                        }
                    }
                }
            }
            Stmt::FunctionDef(f) => {
                if is_forbidden_class_hook(
                    f.name.as_str(),
                    is_test_cls,
                    has_test_case_base,
                    has_enum_base,
                ) {
                    return (false, false);
                }
                let (fc, fi, _) = validate_func_header(
                    f.name.as_str(),
                    &f.parameters,
                    &f.decorator_list,
                    f.returns.as_deref(),
                    f.type_params.as_deref(),
                    has_future_annotations,
                    prov,
                    Some(&class_bounds),
                );
                c_ok &= fc;
                i_ok &= fi;
            }
            _ => return (false, false),
        }
    }

    (c_ok, i_ok)
}

fn is_forbidden_class_hook(
    name: &str,
    is_test_cls: bool,
    has_test_case_base: bool,
    has_enum_base: bool,
) -> bool {
    if name.starts_with("pytest_")
        || matches!(
            name,
            "load_tests"
                | "__test__"
                | "__init_subclass__"
                | "__set_name__"
                | "__prepare__"
                | "__class_getitem__"
                | "__getattr__"
                | "__dir__"
                | "__getattribute__"
                | "__del__"
        )
    {
        return true;
    }
    if is_test_cls && name.starts_with("__") && name.ends_with("__") {
        // Pytest instantiates `TestCase` and `Test*` classes during collection (calling
        // `__new__`/`__init__`, inserting the instance into `_holderobjseen` via `__hash__`/`__eq__`,
        // and inspecting attributes/repr), so reject all dunder overrides on test classes.
        return true;
    }
    if has_test_case_base
        && matches!(
            name,
            "addTypeEqualityFunc"
                | "runTest"
                | "_testMethodName"
                | "_outcome"
                | "_testMethodDoc"
                | "_cleanups"
                | "_subtest"
                | "_type_equality_funcs"
        )
    {
        // `unittest.TestCase.__init__(self, "runTest")` invokes `self.addTypeEqualityFunc(...)`,
        // accesses `getattr(self, "runTest")`, and sets these internal attributes during collection.
        return true;
    }
    if has_enum_base
        && (matches!(
            name,
            "_generate_next_value_" | "_missing_" | "_ignore_" | "_order_"
        ) || (name.starts_with("__") && name.ends_with("__")))
    {
        // `EnumType.__new__` executes member constructors (`__new__`/`__init__`) and hooks at class
        // creation time.
        return true;
    }
    false
}

fn is_safe_class_base(
    base: &Expr,
    prov: &TopLevelProvenance,
    is_test_cls: bool,
    import_mode: bool,
) -> bool {
    if let Expr::Name(n) = base {
        let id = n.id.as_str();
        if id == "object" && prov.is_unshadowed_builtin("object", None) {
            return true;
        }
        if !is_test_cls
            && matches!(
                id,
                "Exception"
                    | "RuntimeError"
                    | "ValueError"
                    | "TypeError"
                    | "KeyError"
                    | "LookupError"
                    | "OSError"
                    | "AttributeError"
                    | "AssertionError"
            )
            && prov.is_unshadowed_builtin(id, None)
        {
            return true;
        }
    }
    let Some((module, orig)) = prov.resolve_verified_qualname(base, None) else {
        return false;
    };
    if is_verified_test_case_origin(&module, &orig) {
        return true;
    }
    if !is_test_cls || import_mode {
        if module == "abc" && orig == "ABC" {
            return true;
        }
        if module == "enum" && matches!(orig.as_str(), "Enum" | "IntEnum" | "StrEnum") {
            return true;
        }
    }
    false
}

fn is_pure_pytestmark_value(
    expr: &Expr,
    prov: &TopLevelProvenance,
    class_bounds: Option<&BTreeSet<String>>,
) -> bool {
    if is_pure_pytest_mark_expr(expr, prov, class_bounds) {
        return true;
    }
    match expr {
        Expr::List(l) => {
            !l.elts.is_empty()
                && l.elts
                    .iter()
                    .all(|e| is_pure_pytest_mark_expr(e, prov, class_bounds))
        }
        Expr::Tuple(t) => {
            !t.elts.is_empty()
                && t.elts
                    .iter()
                    .all(|e| is_pure_pytest_mark_expr(e, prov, class_bounds))
        }
        _ => false,
    }
}

fn is_pure_pytest_mark_expr(
    expr: &Expr,
    prov: &TopLevelProvenance,
    class_bounds: Option<&BTreeSet<String>>,
) -> bool {
    match expr {
        Expr::Attribute(_) => {
            matches!(
                prov.resolve_verified_qualname(expr, class_bounds),
                Some((m, attr)) if m == "pytest.mark" && !attr.starts_with("__")
            )
        }
        Expr::Call(call) => {
            let Some((m, attr)) = prov.resolve_verified_qualname(&call.func, class_bounds) else {
                return false;
            };
            if m != "pytest.mark" || attr.starts_with("__") {
                return false;
            }
            if attr == "skipif" {
                // Pytest evaluates string conditions in `skipif(*conditions, ...)` via `eval()`.
                if !call
                    .arguments
                    .args
                    .iter()
                    .all(|a| matches!(a, Expr::BooleanLiteral(_)))
                {
                    return false;
                }
                if call.arguments.keywords.iter().any(|kw| {
                    kw.arg.as_deref() == Some("condition")
                        && !matches!(&kw.value, Expr::BooleanLiteral(_))
                }) {
                    return false;
                }
            } else if attr == "xfail" {
                // Pytest evaluates string conditions in `xfail(condition=..., ...)` via `eval()`.
                if let Some(first) = call.arguments.args.first()
                    && !matches!(first, Expr::BooleanLiteral(_))
                {
                    return false;
                }
                if call.arguments.keywords.iter().any(|kw| {
                    kw.arg.as_deref() == Some("condition")
                        && !matches!(&kw.value, Expr::BooleanLiteral(_))
                }) {
                    return false;
                }
            }
            call_args_are_pure_const(call, prov, class_bounds, false)
        }
        _ => false,
    }
}

fn is_safe_collection_func_decorator(
    dec: &Expr,
    prov: &TopLevelProvenance,
    class_bounds: Option<&BTreeSet<String>>,
) -> bool {
    if is_pure_pytest_mark_expr(dec, prov, class_bounds) {
        return true;
    }
    if class_bounds.is_some()
        && let Expr::Name(n) = dec
        && matches!(n.id.as_str(), "staticmethod" | "classmethod" | "property")
        && prov.is_unshadowed_builtin(n.id.as_str(), class_bounds)
    {
        return true;
    }
    let (target, call_opt) = match dec {
        Expr::Call(c) => (c.func.as_ref(), Some(c)),
        other => (other, None),
    };
    if !prov.is_import_available_at(target) {
        return false;
    }
    let Some((module, orig)) = prov.resolve_verified_qualname(target, class_bounds) else {
        return false;
    };
    let allowed = (module == "pytest" && orig == "fixture")
        || (module == "unittest" && matches!(orig.as_str(), "skip" | "expectedFailure"));
    if !allowed {
        return false;
    }
    call_opt.is_none_or(|c| call_args_are_pure_const(c, prov, class_bounds, false))
}

fn is_safe_import_func_decorator(
    dec: &Expr,
    prov: &TopLevelProvenance,
    class_bounds: Option<&BTreeSet<String>>,
) -> bool {
    if class_bounds.is_some()
        && let Expr::Name(n) = dec
        && matches!(n.id.as_str(), "staticmethod" | "classmethod" | "property")
        && prov.is_unshadowed_builtin(n.id.as_str(), class_bounds)
    {
        return true;
    }
    let (target, call_opt) = match dec {
        Expr::Call(c) => (c.func.as_ref(), Some(c)),
        other => (other, None),
    };
    if !prov.is_import_available_at(target) {
        return false;
    }
    let Some((module, orig)) = prov.resolve_verified_qualname(target, class_bounds) else {
        return false;
    };
    let allowed = (module == "functools" && matches!(orig.as_str(), "lru_cache" | "cache"))
        || (module == "contextlib" && orig == "contextmanager");
    if !allowed {
        return false;
    }
    call_opt.is_none_or(|c| call_args_are_pure_const(c, prov, class_bounds, false))
}

fn is_safe_collection_class_decorator(
    dec: &Expr,
    prov: &TopLevelProvenance,
    is_test_cls: bool,
) -> bool {
    if is_pure_pytest_mark_expr(dec, prov, None) {
        return true;
    }
    let (target, call_opt) = match dec {
        Expr::Call(c) => (c.func.as_ref(), Some(c)),
        other => (other, None),
    };
    let Some((module, orig)) = prov.resolve_verified_qualname(target, None) else {
        return false;
    };
    let allowed = (module == "unittest" && orig == "skip")
        || (!is_test_cls && module == "dataclasses" && orig == "dataclass");
    if !allowed {
        return false;
    }
    call_opt.is_none_or(|c| call_args_are_pure_const(c, prov, None, false))
}

fn is_safe_import_class_decorator(dec: &Expr, prov: &TopLevelProvenance) -> bool {
    let (target, call_opt) = match dec {
        Expr::Call(c) => (c.func.as_ref(), Some(c)),
        other => (other, None),
    };
    let Some((module, orig)) = prov.resolve_verified_qualname(target, None) else {
        return false;
    };
    module == "dataclasses"
        && orig == "dataclass"
        && call_opt.is_none_or(|c| call_args_are_pure_const(c, prov, None, false))
}

fn is_safe_annotation_expr(
    expr: &Expr,
    has_future_annotations: bool,
    prov: &TopLevelProvenance,
    class_bounds: Option<&BTreeSet<String>>,
) -> bool {
    if has_future_annotations {
        return true;
    }
    match expr {
        Expr::NoneLiteral(_) | Expr::StringLiteral(_) => true,
        Expr::Name(n) => {
            matches!(
                n.id.as_str(),
                "int"
                    | "str"
                    | "bool"
                    | "float"
                    | "bytes"
                    | "object"
                    | "list"
                    | "dict"
                    | "set"
                    | "tuple"
            ) && prov.is_unshadowed_builtin(n.id.as_str(), class_bounds)
        }
        _ => false,
    }
}

fn call_args_are_pure_const(
    call: &ast::ExprCall,
    prov: &TopLevelProvenance,
    class_bounds: Option<&BTreeSet<String>>,
    import_mode: bool,
) -> bool {
    for arg in &call.arguments.args {
        if matches!(arg, Expr::Starred(_))
            || !is_pure_const_expr(arg, prov, class_bounds, import_mode)
        {
            return false;
        }
    }
    for kw in &call.arguments.keywords {
        if kw.arg.is_none() || !is_pure_const_expr(&kw.value, prov, class_bounds, import_mode) {
            return false;
        }
    }
    true
}

fn is_pure_const_expr(
    expr: &Expr,
    prov: &TopLevelProvenance,
    class_bounds: Option<&BTreeSet<String>>,
    import_mode: bool,
) -> bool {
    match expr {
        Expr::NoneLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::StringLiteral(_)
        | Expr::BytesLiteral(_)
        | Expr::EllipsisLiteral(_) => true,
        Expr::NumberLiteral(n) => !matches!(n.value, ast::Number::Complex { .. }),
        Expr::Tuple(t) => t.elts.iter().all(|e| {
            !matches!(e, Expr::Starred(_)) && is_pure_const_expr(e, prov, class_bounds, import_mode)
        }),
        Expr::List(l) => l.elts.iter().all(|e| {
            !matches!(e, Expr::Starred(_)) && is_pure_const_expr(e, prov, class_bounds, import_mode)
        }),
        Expr::Set(s) => s.elts.iter().all(|e| {
            !matches!(e, Expr::Starred(_)) && is_pure_const_expr(e, prov, class_bounds, import_mode)
        }),
        Expr::Dict(d) => d.items.iter().all(|item| {
            item.key
                .as_ref()
                .is_some_and(|ke| is_pure_const_expr(ke, prov, class_bounds, import_mode))
                && is_pure_const_expr(&item.value, prov, class_bounds, import_mode)
        }),
        Expr::UnaryOp(u) => is_pure_const_expr(&u.operand, prov, class_bounds, import_mode),
        Expr::BinOp(b) => {
            matches!(
                b.op,
                Operator::Add
                    | Operator::Sub
                    | Operator::Mult
                    | Operator::Div
                    | Operator::FloorDiv
                    | Operator::Mod
                    | Operator::BitOr
                    | Operator::BitAnd
                    | Operator::BitXor
                    | Operator::LShift
                    | Operator::RShift
            ) && is_pure_const_expr(&b.left, prov, class_bounds, import_mode)
                && is_pure_const_expr(&b.right, prov, class_bounds, import_mode)
        }
        Expr::FString(j) => j.value.iter().all(|part| match part {
            ast::FStringPartRef::Literal(_) => true,
            ast::FStringPartRef::FString(fpart) => fpart.elements.iter().all(|elem| match elem {
                ast::InterpolatedStringElement::Literal(_) => true,
                ast::InterpolatedStringElement::Interpolation(fv) => {
                    fv.format_spec.is_none() && is_pure_scalar_const_expr(&fv.expression)
                }
            }),
        }),
        Expr::TString(ts) => ts.value.iter().all(|tpart| {
            tpart.elements.iter().all(|elem| match elem {
                ast::InterpolatedStringElement::Literal(_) => true,
                ast::InterpolatedStringElement::Interpolation(fv) => {
                    fv.format_spec.is_none() && is_pure_scalar_const_expr(&fv.expression)
                }
            })
        }),
        Expr::Call(call) => {
            // Pure builtin container constructors (`frozenset({...})`, `tuple(...)`, etc.).
            if let Expr::Name(n) = call.func.as_ref() {
                let id = n.id.as_str();
                if matches!(id, "frozenset" | "set" | "tuple" | "list" | "dict")
                    && prov.is_unshadowed_builtin(id, class_bounds)
                {
                    return call_args_are_pure_const(call, prov, class_bounds, import_mode);
                }
                if import_mode
                    && id == "object"
                    && call.arguments.args.is_empty()
                    && call.arguments.keywords.is_empty()
                    && prov.is_unshadowed_builtin("object", class_bounds)
                {
                    return true;
                }
            }
            if !import_mode {
                return false;
            }
            let Some((module, orig)) = prov.resolve_verified_qualname(&call.func, class_bounds)
            else {
                return false;
            };
            if module == "re" && orig == "compile" {
                return call_args_are_pure_const(call, prov, class_bounds, true);
            }
            if matches!(module.as_str(), "typing" | "typing_extensions")
                && matches!(orig.as_str(), "TypeVar" | "ParamSpec" | "NewType")
            {
                return call_args_are_pure_const(call, prov, class_bounds, true);
            }
            false
        }
        Expr::Attribute(_) | Expr::Name(_) if import_mode => {
            matches!(
                prov.resolve_verified_qualname(expr, class_bounds),
                Some((m, attr))
                    if m == "re"
                        && matches!(
                            attr.as_str(),
                            "IGNORECASE"
                                | "MULTILINE"
                                | "DOTALL"
                                | "ASCII"
                                | "VERBOSE"
                                | "UNICODE"
                                | "I"
                                | "M"
                                | "S"
                                | "A"
                                | "X"
                                | "U"
                        )
            )
        }
        _ => false,
    }
}

fn is_pure_scalar_const_expr(expr: &Expr) -> bool {
    match expr {
        Expr::NoneLiteral(_) | Expr::BooleanLiteral(_) | Expr::StringLiteral(_) => true,
        Expr::NumberLiteral(n) => !matches!(n.value, ast::Number::Complex { .. }),
        Expr::UnaryOp(u) => is_pure_scalar_const_expr(&u.operand),
        Expr::BinOp(b) => {
            matches!(
                b.op,
                Operator::Add
                    | Operator::Sub
                    | Operator::Mult
                    | Operator::Div
                    | Operator::FloorDiv
                    | Operator::Mod
                    | Operator::BitOr
                    | Operator::BitAnd
                    | Operator::BitXor
                    | Operator::LShift
                    | Operator::RShift
            ) && is_pure_scalar_const_expr(&b.left)
                && is_pure_scalar_const_expr(&b.right)
        }
        _ => false,
    }
}
