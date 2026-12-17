//! A marker filter applies before late modifyitems hooks. A hook may pass
//! the selected items to code that is not itself a pytest plugin.
use super::{effects, resolve_module_file_in_repo};
use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{Expr, Stmt, StmtFunctionDef};
use std::collections::HashSet;
use std::path::Path;

pub(super) fn collect_delegated_writes(
    root: &Path,
    file: &Path,
    search: &[String],
    body: &[Stmt],
    writes: &mut effects::MarkerWrites,
) {
    struct HookScan<'a> {
        module_body: &'a [Stmt],
        root: &'a Path,
        file: &'a Path,
        search: &'a [String],
        writes: &'a mut effects::MarkerWrites,
    }
    impl HookScan<'_> {
        fn scan(&mut self, stmts: &[Stmt], pytest_unshadowed: bool, modifyitems_rebound: bool) {
            for s in stmts {
                if self.writes.restores_any {
                    return;
                }
                match s {
                    Stmt::ClassDef(c) => {
                        let class_scope = effects::ScopeNames::inspect(&c.body);
                        self.scan(
                            &c.body,
                            pytest_unshadowed && !class_scope.pytest_shadowed,
                            modifyitems_rebound || class_scope.modifyitems_rebound,
                        );
                    }
                    Stmt::FunctionDef(f) if late(f, pytest_unshadowed, modifyitems_rebound) => {
                        escapes(
                            f,
                            self.module_body,
                            self.root,
                            self.file,
                            self.search,
                            self.writes,
                        );
                    }
                    Stmt::If(i) => {
                        self.scan(&i.body, pytest_unshadowed, modifyitems_rebound);
                        for clause in &i.elif_else_clauses {
                            self.scan(&clause.body, pytest_unshadowed, modifyitems_rebound);
                        }
                    }
                    Stmt::Try(t) => {
                        self.scan(&t.body, pytest_unshadowed, modifyitems_rebound);
                        for ruff_python_ast::ExceptHandler::ExceptHandler(h) in &t.handlers {
                            self.scan(&h.body, pytest_unshadowed, modifyitems_rebound);
                        }
                        self.scan(&t.orelse, pytest_unshadowed, modifyitems_rebound);
                        self.scan(&t.finalbody, pytest_unshadowed, modifyitems_rebound);
                    }
                    Stmt::With(w) => self.scan(&w.body, pytest_unshadowed, modifyitems_rebound),
                    _ => {}
                }
            }
        }
    }
    let scope = effects::ScopeNames::inspect(body);
    HookScan {
        module_body: body,
        root,
        file,
        search,
        writes,
    }
    .scan(body, scope.pytest_unshadowed(), scope.modifyitems_rebound);
}

fn late(f: &StmtFunctionDef, pytest_unshadowed: bool, modifyitems_rebound: bool) -> bool {
    if f.name.as_str() == "pytest_deselected"
        || f.decorator_list.iter().any(|d| {
            matches!(
                &d.expression,
                Expr::Call(c)
                    if c.arguments.keywords.iter().any(|kw| {
                        kw.arg.as_deref() == Some("specname")
                            && matches!(
                                &kw.value,
                                Expr::StringLiteral(s)
                                    if matches!(
                                        s.value.to_str(),
                                        "pytest_collection_modifyitems" | "pytest_deselected"
                                    )
                            )
                    })
            )
        })
    {
        return true;
    }
    if f.name.as_str() != "pytest_collection_modifyitems" {
        return false;
    }
    // A plain tryfirst hook runs before pytest's mark filter. A wrapper
    // can still run arbitrary code after the yield.
    !effects::is_plain_tryfirst_modifyitems(f, pytest_unshadowed, modifyitems_rebound)
}

fn escapes(
    f: &StmtFunctionDef,
    body: &[Stmt],
    root: &Path,
    file: &Path,
    search: &[String],
    writes: &mut effects::MarkerWrites,
) {
    let mut calls = Calls::new(["items", "session"]);
    calls.visit_body(&f.body);
    if calls.opaque || shadowed(body, &calls) || shadowed(&f.body, &calls) {
        writes.restores_any = true;
        return;
    }
    for (name, method) in &calls.targets {
        // Inspect one level of direct helpers. Nested delegation, unresolved
        // imports and ambiguous targets require the complete selection.
        let mut checked = None;
        if let Some(h) = definition(body, name, method.as_deref()) {
            let mut local = effects::MarkerWrites::default();
            if reader(h, method.is_some(), body, &mut local) {
                checked = Some(local);
            } else {
                writes.restores_any = true;
                return;
            }
        }
        for stmt in body {
            let Stmt::ImportFrom(i) = stmt else { continue };
            for alias in &i.names {
                if alias.asname.as_ref().unwrap_or(&alias.name).as_str() != name {
                    continue;
                }
                if checked.is_some() {
                    writes.restores_any = true;
                    return;
                }
                let Some(source) = i
                    .module
                    .as_ref()
                    .and_then(|m| {
                        resolve_module_file_in_repo(
                            root,
                            file,
                            i.level as usize,
                            m.as_str(),
                            search,
                        )
                    })
                    .and_then(|p| std::fs::read_to_string(p).ok())
                else {
                    writes.restores_any = true;
                    return;
                };
                let Ok(module) = ruff_python_parser::parse_module(&source) else {
                    writes.restores_any = true;
                    return;
                };
                let Some(helper) = definition(
                    &module.syntax().body,
                    alias.name.as_str(),
                    method.as_deref(),
                ) else {
                    writes.restores_any = true;
                    return;
                };
                let mut local = effects::MarkerWrites::default();
                if reader(helper, method.is_some(), &module.syntax().body, &mut local) {
                    checked = Some(local);
                } else {
                    writes.restores_any = true;
                    return;
                }
            }
        }
        if let Some(local) = checked {
            writes.extend(local);
            if writes.restores_any {
                return;
            }
        } else {
            writes.restores_any = true;
            return;
        }
    }
}

fn definition<'a>(
    body: &'a [Stmt],
    name: &str,
    method: Option<&str>,
) -> Option<&'a StmtFunctionDef> {
    let mut candidates = body.iter().filter_map(|s| match s {
        Stmt::FunctionDef(h) if h.name.as_str() == name && method.is_none() => Some(h),
        Stmt::ClassDef(c) if c.name.as_str() == name => definition(&c.body, method?, None),
        _ => None,
    });
    let first = candidates.next()?;
    candidates.next().is_none().then_some(first)
}

fn reader(
    f: &StmtFunctionDef,
    method: bool,
    module: &[Stmt],
    writes: &mut effects::MarkerWrites,
) -> bool {
    // The caller passes the item as the sole exposed argument, in the
    // first position. Other values such as a path need no such restriction.
    if method {
        if !matches!(&f.decorator_list[..],[d] if matches!(&d.expression,Expr::Name(n) if n.id.as_str()=="classmethod"))
        {
            return false;
        }
    } else if !f.decorator_list.is_empty() {
        return false;
    }
    if !f.parameters.posonlyargs.is_empty() {
        return false;
    }
    let Some(param) = f.parameters.args.get(usize::from(method)) else {
        return false;
    };
    let mut calls = Calls::new([param.parameter.name.as_str()]);
    calls.visit_body(&f.body);
    if calls.opaque
        || !calls.targets.is_empty()
        || shadowed(module, &calls)
        || shadowed(&f.body, &calls)
    {
        return false;
    }
    effects::collect_function_marker_writes(f, module, writes);
    !writes.restores_any
}

// If any of the names treated as reads have been rebound, require the
// complete inventory. Never trust a user helper based on its name alone.
fn shadowed(body: &[Stmt], calls: &Calls) -> bool {
    let builtin = |name: &str| {
        matches!(
            name,
            "len" | "enumerate" | "list" | "tuple" | "iter" | "str" | "getattr" | "*"
        )
    };
    let shadows =
        |name: &str| builtin(name) || calls.targets.iter().any(|(helper, _)| helper == name);
    body.iter().any(|stmt| match stmt {
        Stmt::Assign(a) => a
            .targets
            .iter()
            .any(|target| matches!(target,Expr::Name(n) if shadows(n.id.as_str()))),
        Stmt::AnnAssign(a) => matches!(a.target.as_ref(),Expr::Name(n) if shadows(n.id.as_str())),
        Stmt::FunctionDef(f) => builtin(f.name.as_str()),
        Stmt::ClassDef(c) => builtin(c.name.as_str()),
        Stmt::ImportFrom(i) => i
            .names
            .iter()
            .any(|a| builtin(a.asname.as_ref().unwrap_or(&a.name).as_str())),
        Stmt::Import(i) => i
            .names
            .iter()
            .any(|a| shadows(a.asname.as_ref().unwrap_or(&a.name).as_str())),
        _ => false,
    })
}

struct Calls {
    aliases: HashSet<String>,
    targets: HashSet<(String, Option<String>)>,
    opaque: bool,
}

impl Calls {
    fn new<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            aliases: names.into_iter().map(str::to_owned).collect(),
            targets: HashSet::new(),
            opaque: false,
        }
    }

    fn carries(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Name(n) => self.aliases.contains(n.id.as_str()),
            Expr::Attribute(a) => matches!(
                a.attr.as_str(),
                "items" | "session" | "own_markers" | "parent"
            ),
            Expr::BoolOp(b) => b.values.iter().any(|v| self.carries(v)),
            Expr::If(i) => self.carries(&i.body) || self.carries(&i.orelse),
            Expr::BinOp(b) => self.carries(&b.left) || self.carries(&b.right),
            Expr::Dict(d) => d.items.iter().any(|i| self.carries(&i.value)),
            Expr::ListComp(c) => c.generators.iter().any(|g| self.carries(&g.iter)),
            Expr::SetComp(c) => c.generators.iter().any(|g| self.carries(&g.iter)),
            Expr::DictComp(c) => c.generators.iter().any(|g| self.carries(&g.iter)),
            Expr::Generator(c) => c.generators.iter().any(|g| self.carries(&g.iter)),
            Expr::Subscript(s) => self.carries(&s.value),
            Expr::Starred(s) => self.carries(&s.value),
            Expr::List(l) => l.elts.iter().any(|v| self.carries(v)),
            Expr::Tuple(l) => l.elts.iter().any(|v| self.carries(v)),
            Expr::Call(c) if matches!(c.func.as_ref(),Expr::Name(n) if matches!(n.id.as_str(),"list"|"tuple"|"iter"|"enumerate"|"next"|"reversed")) => {
                c.arguments.args.iter().any(|v| self.carries(v))
            }
            _ => false,
        }
    }

    fn bind(&mut self, target: &Expr) {
        match target {
            Expr::Name(n) => {
                self.aliases.insert(n.id.to_string());
            }
            Expr::Tuple(t) => {
                for x in &t.elts {
                    self.bind(x)
                }
            }
            _ => self.opaque = true,
        }
    }
}

impl<'a> Visitor<'a> for Calls {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::For(l) if self.carries(&l.iter) => self.bind(&l.target),
            Stmt::Assign(s) if self.carries(&s.value) => {
                for target in &s.targets {
                    if matches!(target, Expr::Name(_) | Expr::Tuple(_)) {
                        self.bind(target)
                    }
                }
            }
            Stmt::AnnAssign(s) if s.value.as_deref().is_some_and(|v| self.carries(v)) => {
                self.bind(&s.target)
            }
            _ => {}
        }
        visitor::walk_stmt(self, stmt);
    }

    fn visit_comprehension(&mut self, c: &'a ruff_python_ast::Comprehension) {
        if self.carries(&c.iter) {
            self.bind(&c.target);
        }
        visitor::walk_comprehension(self, c);
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Call(c) = expr {
            // pytest_deselected implementations are visited as separate hooks.
            if matches!(c.func.as_ref(),Expr::Attribute(a) if a.attr.as_str()=="pytest_deselected" &&
                matches!(a.value.as_ref(),Expr::Attribute(h) if h.attr.as_str()=="hook" &&
                    matches!(h.value.as_ref(),Expr::Name(n) if n.id.as_str()=="config")))
            {
                visitor::walk_expr(self, expr);
                return;
            }
            let exposed = c.arguments.args.iter().any(|v| self.carries(v))
                || c.arguments
                    .keywords
                    .iter()
                    .any(|kw| self.carries(&kw.value));
            if exposed
                && (c.arguments.args.iter().skip(1).any(|v| self.carries(v))
                    || !c.arguments.keywords.is_empty()
                    || matches!(c.arguments.args.first(), Some(Expr::Starred(_))))
            {
                self.opaque = true;
            }
            match c.func.as_ref() {
                Expr::Name(n) if exposed => match n.id.as_str() {
                    "len" | "enumerate" | "list" | "tuple" | "iter" | "str" => {}
                    "getattr"
                        if matches!(c.arguments.args.get(1),Some(Expr::StringLiteral(s))
                        if matches!(s.value.to_str(),"path"|"callspec"|"_fixtureinfo"|"name2fixturedefs")) =>
                        {}
                    _ => {
                        self.targets.insert((n.id.to_string(), None));
                    }
                },
                Expr::Attribute(a) if exposed && a.attr.as_str() == "append" => self.bind(&a.value),
                Expr::Attribute(a) if self.carries(&a.value) => {
                    self.opaque |= !matches!(
                        a.attr.as_str(),
                        "get_closest_marker" | "iter_markers" | "add_marker"
                    )
                }
                Expr::Attribute(a) if exposed => {
                    if let Expr::Name(n) = a.value.as_ref() {
                        self.targets
                            .insert((n.id.to_string(), Some(a.attr.to_string())));
                    } else {
                        self.opaque = true;
                    }
                }
                Expr::Name(_) | Expr::Attribute(_) => {}
                _ => self.opaque = true,
            }
        }
        visitor::walk_expr(self, expr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn may_delegate(
        root: &Path,
        file: &Path,
        search: &[String],
        body: &[Stmt],
        filter: &str,
    ) -> bool {
        let mut writes = effects::MarkerWrites::default();
        collect_delegated_writes(root, file, search, body, &mut writes);
        writes.restores_excluded_by(filter)
    }

    #[test]
    fn late_hooks_cannot_hide_marker_writes_by_repackaging_items() {
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        for expression in [
            "restore([case for case in items])",
            "restore(case for case in items)",
            "restore({'selection': items})",
            "restore(items or [])",
            "chosen = []\n    for item in items: chosen.append(item)\n    restore(chosen)",
            "from helper import restore as list\n    list(items)",
            "for item in items: restore(item.parent)",
            "items.sort(key=restore)",
        ] {
            let code = format!("def pytest_collection_modifyitems(items):\n    {expression}\n");
            let module = ruff_python_parser::parse_module(&code).unwrap();
            assert!(
                may_delegate(
                    root,
                    &root.join("conftest.py"),
                    &[],
                    &module.syntax().body,
                    "not isolated"
                ),
                "{expression}"
            );
        }
    }
}
