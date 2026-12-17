//! Initial pytest hooks can live in a conftest or in a literal plugin import.
//! Discovery never imports a plugin. Pytest decides whether a candidate is collected.
use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{Expr, Stmt};

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

mod effects;
mod markers;

use super::{
    CandidatePath, CollectorStmt, CustomCollectorHook, conftest_defines_custom_collector,
    parse_custom_collector_hook, resolve_module_file_in_repo,
};

// Consider both sides of a conditional registration. Only pytest evaluates
// the condition. An inactive plugin cannot manufacture an item.
#[derive(Default)]
struct PluginDeclarations(Vec<String>);

impl PluginDeclarations {
    fn collect(&mut self, value: &Expr) {
        match value {
            Expr::StringLiteral(name) => self.0.extend(
                name.value
                    .to_str()
                    .split(',')
                    .map(|part| part.trim().to_owned()),
            ),
            Expr::If(test) => {
                self.collect(&test.body);
                self.collect(&test.orelse);
            }
            Expr::List(list) => list.elts.iter().for_each(|e| self.collect(e)),
            Expr::Tuple(tuple) => tuple.elts.iter().for_each(|e| self.collect(e)),
            Expr::BinOp(bin) if bin.op == ruff_python_ast::Operator::Add => {
                self.collect(&bin.left);
                self.collect(&bin.right);
            }
            _ => {}
        }
    }
}

impl<'a> Visitor<'a> for PluginDeclarations {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        let declaration = |target: &Expr| matches!(target, Expr::Name(name) if name.id.as_str() == "pytest_plugins");
        match stmt {
            Stmt::FunctionDef(_) | Stmt::ClassDef(_) => {}
            Stmt::Assign(assign) if assign.targets.iter().any(declaration) => {
                self.collect(&assign.value)
            }
            Stmt::AnnAssign(assign) if declaration(&assign.target) => {
                if let Some(value) = &assign.value {
                    self.collect(value);
                }
            }
            Stmt::AugAssign(assign) if declaration(&assign.target) => self.collect(&assign.value),
            _ => visitor::walk_stmt(self, stmt),
        }
    }
}

fn providers(
    root: &Path,
    file: &Path,
    plugins: &[String],
    search: &[String],
    mut visit: impl FnMut(&Path, &str, bool),
) {
    // A plugin can be both autoloaded and named in pytest_plugins. In
    // that case its explicit role must survive either traversal order.
    let mut pending = vec![(file.to_path_buf(), true)];
    let mut visited = HashSet::new();
    let resolve = |name: &str| resolve_module_file_in_repo(root, file, 0, name, search);
    pending.extend(
        plugins
            .iter()
            .filter_map(|name| resolve(name))
            .map(|p| (p, false)),
    );
    while let Some((path, declared)) = pending.pop() {
        if !visited.insert((path.clone(), declared)) {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(&path) else {
            continue;
        };
        visit(&path, &source, declared);
        if source.contains("pytest_plugins")
            && let Ok(module) = ruff_python_parser::parse_module(&source)
        {
            let mut declarations = PluginDeclarations::default();
            for stmt in &module.syntax().body {
                declarations.visit_stmt(stmt);
            }
            pending.extend(
                declarations
                    .0
                    .iter()
                    .filter_map(|name| resolve(name))
                    .map(|p| (p, true)),
            );
        }
    }
}

pub(super) struct Collectors<'a> {
    root: &'a Path,
    plugins: &'a [String],
    search: &'a [String],
    by_directory: HashMap<PathBuf, Vec<CustomCollectorHook>>,
}

impl<'a> Collectors<'a> {
    pub(super) fn new(root: &'a Path, plugins: &'a [String], search: &'a [String]) -> Self {
        Self {
            root,
            plugins,
            search,
            by_directory: HashMap::new(),
        }
    }

    pub(super) fn accepts(&mut self, path: &Path) -> bool {
        let mut candidate = None;
        for dir in path.ancestors().skip(1) {
            let hooks = self.by_directory.entry(dir.to_owned()).or_insert_with(|| {
                let mut result = Vec::new();
                let plugins = if dir == self.root { self.plugins } else { &[] };
                providers(
                    self.root,
                    &dir.join("conftest.py"),
                    plugins,
                    self.search,
                    |file, source, _| {
                        if source.contains("pytest_collect_file")
                            && conftest_defines_custom_collector(file)
                        {
                            result.push(parse_custom_collector_hook(file).unwrap_or_else(|| {
                                CustomCollectorHook {
                                    path_param: "__unknown__".to_owned(),
                                    str_consts: HashMap::new(),
                                    seq_consts: HashMap::new(),
                                    bool_helpers: HashMap::new(),
                                    body: vec![CollectorStmt::Unknown],
                                }
                            }));
                        }
                    },
                );
                result
            });
            if !hooks.is_empty()
                && candidate
                    .get_or_insert_with(|| CandidatePath::from_path(path))
                    .as_ref()
                    .is_some_and(|c| hooks.iter().any(|hook| hook.definitely_accepts(c)))
            {
                return true;
            }
            if dir == self.root {
                break;
            }
        }
        false
    }
}

fn is_items(expr: &Expr) -> bool {
    matches!(expr, Expr::Attribute(a) if a.attr.as_str() == "items"
        && matches!(a.value.as_ref(), Expr::Name(n) if n.id.as_str() == "session"))
}

// Iterating the inventory to expand individual items (e.g. async backend
// parametrization) does not by itself establish a shared lifetime. Require
// an isolated loop and writes confined to that item's position. A read of
// any other session state or a reduction still requires a joint collection.
fn item_expansion(f: &ruff_python_ast::StmtFunctionDef) -> bool {
    let [Stmt::For(loop_)] = f.body.as_slice() else {
        return false;
    };
    if !loop_.orelse.is_empty() {
        return false;
    }
    let Expr::Tuple(target) = loop_.target.as_ref() else {
        return false;
    };
    let [Expr::Name(index), Expr::Name(_)] = target.elts.as_slice() else {
        return false;
    };
    let mut arg = loop_.iter.as_ref();
    while let Expr::Call(call) = arg {
        let (Expr::Name(name), [inner]) = (call.func.as_ref(), call.arguments.args.as_ref()) else {
            return false;
        };
        if !call.arguments.keywords.is_empty() {
            return false;
        }
        match name.id.as_str() {
            "list" | "tuple" | "reversed" => arg = inner,
            "enumerate" if is_items(inner) => {
                arg = inner;
                break;
            }
            _ => return false,
        }
    }
    if !is_items(arg) {
        return false;
    }
    struct Uses<'a> {
        index: &'a str,
        writes: bool,
        shared: bool,
    }
    impl<'a> Visitor<'a> for Uses<'_> {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            match stmt {
                Stmt::Return(_) | Stmt::Break(_) | Stmt::Global(_) | Stmt::Nonlocal(_) => {
                    self.shared = true
                }
                _ => visitor::walk_stmt(self, stmt),
            }
        }
        fn visit_expr(&mut self, expr: &'a Expr) {
            if let Expr::Subscript(sub) = expr
                && sub.ctx == ruff_python_ast::ExprContext::Store
                && is_items(&sub.value)
                && let Expr::Slice(slice) = sub.slice.as_ref()
                && matches!(slice.lower.as_deref(), Some(Expr::Name(n)) if n.id.as_str()==self.index)
                && let Some(Expr::BinOp(end)) = slice.upper.as_deref()
                && matches!(end.left.as_ref(), Expr::Name(n) if n.id.as_str()==self.index)
                && end.op == ruff_python_ast::Operator::Add
                && matches!(end.right.as_ref(), Expr::NumberLiteral(n) if matches!(&n.value,ruff_python_ast::Number::Int(v) if v.as_i32()==Some(1)))
                && slice.step.is_none()
            {
                self.writes = true;
                return;
            }
            if matches!(expr, Expr::Name(n) if n.id.as_str()=="session" || n.id.as_str()==self.index)
            {
                self.shared = true;
            }
            visitor::walk_expr(self, expr);
        }
    }
    let mut uses = Uses {
        index: index.id.as_str(),
        writes: false,
        shared: false,
    };
    for stmt in &loop_.body {
        uses.visit_stmt(stmt);
    }
    uses.writes && !uses.shared
}

pub(crate) use crate::protocol::CollectionScope;

/// A reporting plugin's counters are ordinarily UI state. If a test or its
/// fixtures consume one, the count becomes an observable suite-wide input.
/// Both discovery paths already have the test bytes available.
#[derive(Default)]
pub(crate) struct CollectionRequirements {
    scope: CollectionScope,
    pub(super) wrappers: crate::protocol::CollectionWrappers,
    report_fields: HashSet<String>,
    consumed: AtomicBool,
}

impl CollectionRequirements {
    pub(crate) fn check_report_consumers(&self) -> bool {
        self.scope == CollectionScope::Independent && !self.report_fields.is_empty()
    }

    pub(crate) fn observe_test(&self, source: Option<&[u8]>) {
        if self.check_report_consumers()
            && source.is_none_or(|bytes| {
                let source = String::from_utf8_lossy(bytes);
                source.contains("terminalreporter")
                    || self
                        .report_fields
                        .iter()
                        .any(|field| super::identifier_in_source(&source, field))
                    || (source.contains("pytestconfig") || source.contains("request"))
                        && ruff_python_parser::parse_module(&source).map_or(true, |module| {
                            module
                                .syntax()
                                .body
                                .iter()
                                .any(|stmt| effects::consumes_reporter(stmt, true))
                        })
            })
        {
            self.consumed.store(true, Ordering::Relaxed);
        }
    }

    pub(crate) fn scope(&self) -> CollectionScope {
        if self.consumed.load(Ordering::Relaxed) {
            self.scope.max(CollectionScope::PerWorker)
        } else {
            self.scope
        }
    }
}

pub(crate) fn collection_requirements(
    root: &Path,
    conftests: &std::collections::BTreeSet<String>,
    plugins: &[String],
    search: &[String],
    markers: Option<&str>,
) -> CollectionRequirements {
    use CollectionScope::{Independent, PerWorker, Serial};
    let mut result = CollectionRequirements::default();
    let mut reporter_used = false;
    let mut requires_filter = false;
    let mut guarded_markers = std::collections::BTreeSet::new();
    let mut marker_writes = effects::MarkerWrites::default();
    // Inspect global providers once, including when there is no root conftest.
    let root_hook = root.join("conftest.py");
    let paths = std::iter::once((root_hook, plugins)).chain(
        conftests
            .iter()
            .filter(|name| name.as_str() != "conftest.py")
            .map(|name| (root.join(name), &[][..])),
    );
    for (path, active) in paths {
        providers(root, &path, active, search, |provider, source, declared| {
            let check_consumers = source.contains("terminalreporter")
                || source.contains("pytestconfig")
                || declared && source.contains("request");
            let check_markers = markers.is_some()
                && [
                    "add_marker",
                    "own_markers",
                    "markexpr",
                    "pytest_collection_modifyitems",
                    "pytest_deselected",
                ]
                .iter()
                .any(|name| source.contains(name));
            let check_finish = source.contains("pytest_sessionfinish")
                && (source.contains("items") || source.contains("testscollected"));
            if !source.contains("pytest_collection_finish")
                && !check_finish
                && !source.contains("xdist_group")
                && !source.contains("pytest_collection_modifyitems")
                && !source.contains("pytest_itemcollected")
                && !source.contains("pytest_generate_tests")
                && !check_consumers
                && !check_markers
            {
                return;
            }
            let Ok(module) = ruff_python_parser::parse_module(source) else {
                result.scope = result.scope.max(PerWorker);
                return;
            };
            let body = &module.syntax().body;
            if check_finish && effects::finalizer_needs_inventory(body)
                || source.contains("pytest_collection_finish")
                    && effects::opaque_finish_binding(body)
            {
                result.scope = result.scope.max(PerWorker);
            }
            if check_markers && markers.is_some() && !marker_writes.restores_any {
                effects::collect_marker_writes(body, &mut marker_writes);
                if !marker_writes.restores_any {
                    markers::collect_delegated_writes(
                        root,
                        provider,
                        search,
                        body,
                        &mut marker_writes,
                    );
                }
            }
            // Marker creation can be delegated to a helper in this provider.
            // A consumer which only reads a mark should not force one worker.
            let assigns_groups = source.contains("xdist_group")
                && ["add_marker", "own_markers", "marks=", "marks ="]
                    .iter()
                    .any(|s| source.contains(s));
            for stmt in body {
                // Autoloaded reporting hooks often update their own UI.
                // Fixtures and explicitly loaded modules can pass the
                // counter to tests even when tests never name the reporter.
                if check_consumers
                    && (declared
                        || matches!(stmt, Stmt::FunctionDef(f)
                        if !f.decorator_list.is_empty() && !f.name.as_str().starts_with("pytest_")))
                    && !matches!(stmt, Stmt::FunctionDef(f) if f.name.as_str() == "pytest_collection_finish")
                {
                    reporter_used |= effects::consumes_reporter(stmt, declared);
                }
                let required = match stmt {
                    Stmt::FunctionDef(f) => match f.name.as_str() {
                        "pytest_collection_finish" if assigns_groups => PerWorker,
                        "pytest_collection_finish" if !item_expansion(f) => {
                            if effects::independent(
                                body,
                                f,
                                None,
                                &mut result.report_fields,
                                &mut std::collections::BTreeSet::new(),
                            ) {
                                Independent
                            } else if markers.is_some()
                                && effects::independent(
                                    body,
                                    f,
                                    markers,
                                    &mut result.report_fields,
                                    &mut guarded_markers,
                                )
                            {
                                requires_filter = true;
                                Independent
                            } else if provider == path
                                && let Ok(rel) = provider.strip_prefix(root)
                                && let Some(bindings) = effects::module_patches(body, f)
                            {
                                result
                                    .wrappers
                                    .insert(rel.to_string_lossy().replace('\\', "/"), bindings);
                                Independent
                            } else {
                                PerWorker
                            }
                        }
                        "pytest_collection_modifyitems"
                        | "pytest_itemcollected"
                        | "pytest_generate_tests"
                            if assigns_groups =>
                        {
                            PerWorker
                        }
                        _ => Independent,
                    },
                    // Imported hook implementations may set groups in another module.
                    Stmt::ImportFrom(import)
                        if import.names.iter().any(|alias| {
                            let name = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
                            matches!(
                                name,
                                "pytest_collection_finish"
                                    | "pytest_collection_modifyitems"
                                    | "pytest_itemcollected"
                                    | "pytest_generate_tests"
                            )
                        }) =>
                    {
                        Serial
                    }
                    _ => Independent,
                };
                result.scope = result.scope.max(required);
            }
        });
        if result.scope == Serial {
            break;
        }
    }
    let may_restore_markers = requires_filter
        && (guarded_markers.is_empty() || marker_writes.restores_any_of(&guarded_markers));
    if reporter_used && result.check_report_consumers() || may_restore_markers {
        result.scope = result.scope.max(PerWorker);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::fs;

    const GUARDED_FINISH: &str = r#"
def pytest_collection_finish(session):
    count = sum(case.get_closest_marker("real_ray") is not None for case in session.items)
    if count == 0:
        return
    session.total = len(session.items)
"#;

    fn scope_for(
        files: &[(&str, &str)],
        conftests: &[&str],
        plugins: &[&str],
        markers: &str,
    ) -> CollectionScope {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for (rel, body) in files {
            let full = root.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, body).unwrap();
        }
        let conftests: BTreeSet<String> = conftests.iter().map(|s| (*s).to_owned()).collect();
        let plugins: Vec<String> = plugins.iter().map(|s| (*s).to_owned()).collect();
        collection_requirements(root, &conftests, &plugins, &[], Some(markers)).scope()
    }

    #[test]
    fn plain_tryfirst_modifyitems_is_exempt_including_class_plugins() {
        let filter = "not real_ray and not tooling";
        for hook in [
            r#"import pytest
@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config, items):
    if config.option.markexpr:
        pass
    for item in items:
        item.add_marker(pytest.mark.tooling)
        item.add_marker(pytest.mark.real_ray)
"#,
            r#"import pytest
class ToolingPlugin:
    @pytest.hookimpl(tryfirst=True)
    def pytest_collection_modifyitems(self, config, items):
        for item in items:
            item.add_marker(pytest.mark.tooling)
"#,
        ] {
            let source = format!("{hook}\n{GUARDED_FINISH}");
            assert_eq!(
                scope_for(&[("conftest.py", &source)], &["conftest.py"], &[], filter),
                CollectionScope::Independent,
                "{hook}"
            );
        }
    }

    #[test]
    fn wrappers_shadowed_pytest_rebound_hook_and_markexpr_mutation_stay_conservative() {
        let filter = "not real_ray and not tooling";
        for hook in [
            r#"import pytest
@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_collection_modifyitems(items):
    yield
    for item in items:
        item.add_marker(pytest.mark.real_ray)
"#,
            r#"import pytest
@pytest.hookimpl(tryfirst=True, wrapper=True)
def pytest_collection_modifyitems(items):
    yield
    for item in items:
        item.add_marker(pytest.mark.real_ray)
"#,
            r#"import fake as pytest
@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items):
    for item in items:
        item.add_marker(pytest.mark.tooling)
"#,
            r#"import pytest
class ShadowPlugin:
    pytest = object()
    @pytest.hookimpl(tryfirst=True)
    def pytest_collection_modifyitems(self, items):
        for item in items:
            item.add_marker(pytest.mark.tooling)
"#,
            r#"import pytest
@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items):
    for item in items:
        item.add_marker(pytest.mark.real_ray)
pytest_collection_modifyitems.tryfirst = False
"#,
            r#"import pytest
@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config, items):
    config.option.markexpr = ""
"#,
            r#"import pytest
@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config, items):
    config.option.__dict__.update({"markexpr": ""})
"#,
            r#"import pytest
@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config, items):
    config.option.__dict__.update(markexpr="")
"#,
            r#"import pytest
@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config, items):
    key = "markexpr"
    setattr(config.option, key, "")
"#,
        ] {
            let source = format!("{hook}\n{GUARDED_FINISH}");
            assert_eq!(
                scope_for(&[("conftest.py", &source)], &["conftest.py"], &[], filter),
                CollectionScope::PerWorker,
                "{hook}"
            );
        }
    }

    #[test]
    fn late_modifyitems_scopes_restoration_to_guarded_markers_independent_of_provider_order() {
        let filter = "not real_ray and not tooling and not repo_policy";
        let finish_mod = format!("import pytest\n{GUARDED_FINISH}");

        // Unrelated excluded markers (direct, parametrized mark call, string, or helper) stay Independent.
        let unrelated = r#"import pytest
from helpers import mark_policy
@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(items):
    for item in items:
        item.add_marker(pytest.mark.tooling)
        item.add_marker(pytest.mark.tooling(reason="static"))
        item.add_marker("repo_policy")
        mark_policy(item)
"#;
        let helper_unrelated =
            "import pytest\ndef mark_policy(item):\n    item.add_marker(pytest.mark.repo_policy)\n";
        for (conftest, plugin) in [
            (finish_mod.as_str(), unrelated),
            (unrelated, finish_mod.as_str()),
        ] {
            assert_eq!(
                scope_for(
                    &[
                        ("conftest.py", conftest),
                        ("late_plugin.py", plugin),
                        ("helpers.py", helper_unrelated),
                    ],
                    &["conftest.py"],
                    &["late_plugin"],
                    filter,
                ),
                CollectionScope::Independent,
            );
        }

        // Restoring the actual guarded marker (directly, dynamically, or via helper) escalates in either order.
        let restores_guarded = r#"import pytest
@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(items):
    for item in items:
        item.add_marker(pytest.mark.real_ray)
"#;
        let restores_dynamic = r#"import pytest
@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(items):
    mark = pytest.mark.real_ray
    for item in items:
        item.add_marker(mark)
"#;
        let restores_via_helper = r#"import pytest
from helpers import mark_ray
@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(items):
    for item in items:
        mark_ray(item)
"#;
        let helper_ray =
            "import pytest\ndef mark_ray(item):\n    item.add_marker(pytest.mark.real_ray)\n";
        for late in [restores_guarded, restores_dynamic, restores_via_helper] {
            for (conftest, plugin) in [(finish_mod.as_str(), late), (late, finish_mod.as_str())] {
                assert_eq!(
                    scope_for(
                        &[
                            ("conftest.py", conftest),
                            ("late_plugin.py", plugin),
                            ("helpers.py", helper_ray),
                        ],
                        &["conftest.py"],
                        &["late_plugin"],
                        filter,
                    ),
                    CollectionScope::PerWorker,
                    "{late}"
                );
            }
        }
    }
}
