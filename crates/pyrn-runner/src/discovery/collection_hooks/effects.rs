//! Inventory effects of a collection-finish hook. Only known local effects
//! can be split across independent file collections.
use super::is_items;
use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{CmpOp, Expr, Stmt, StmtFunctionDef};
use std::collections::{HashMap, HashSet};

/// The visible body need not be the implementation pluggy calls. Only
/// pytest's own registration metadata preserves the function identity.
pub(super) fn opaque_finish_binding(body: &[Stmt]) -> bool {
    const FINISH: &str = "pytest_collection_finish";
    let bound = |e: &Expr| matches!(e,Expr::Name(n) if matches!(n.id.as_str(), FINISH | "pytest"));
    let mut definition = false;
    let mut pytest_import = false;
    for stmt in body {
        match stmt {
            Stmt::Import(i) => {
                pytest_import |= i
                    .names
                    .iter()
                    .any(|n| n.name.as_str() == "pytest" && n.asname.is_none())
            }
            Stmt::Assign(a) if a.targets.iter().any(&bound) => return true,
            Stmt::AnnAssign(a) if bound(&a.target) => return true,
            Stmt::FunctionDef(f) if f.name.as_str() == FINISH => {
                if definition || f.is_async {
                    return true;
                }
                definition = true;
                for d in &f.decorator_list {
                    let decorator = match &d.expression {
                        Expr::Call(c)
                            if c.arguments.args.is_empty()
                                && c.arguments.keywords.iter().all(|kw| {
                                    matches!(
                                        kw.arg.as_deref(),
                                        Some("tryfirst" | "trylast" | "optionalhook")
                                    ) && matches!(&kw.value, Expr::BooleanLiteral(_))
                                }) =>
                        {
                            c.func.as_ref()
                        }
                        e => e,
                    };
                    if !pytest_import || !path(decorator, "pytest.hookimpl") {
                        return true;
                    }
                }
            }
            Stmt::FunctionDef(f)
                if f.decorator_list.iter().any(|d| {
                    matches!(&d.expression, Expr::Call(c) if c.arguments.keywords.iter().any(|kw|
                    kw.arg.as_deref()==Some("specname") && str_is(&kw.value,FINISH)))
                }) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// A session finalizer can decide the exit status from the full inventory,
/// even when collection itself has no finish hook.
pub(super) fn finalizer_needs_inventory(body: &[Stmt]) -> bool {
    #[derive(Default)]
    struct Finalizer {
        inventory: bool,
        reported_count: bool,
        controls_result: bool,
    }
    impl<'a> Visitor<'a> for Finalizer {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            if let Stmt::FunctionDef(f) = stmt
                && f.name.as_str() != "pytest_sessionfinish"
            {
                // A local implementation need not be a telemetry sink.
                self.controls_result |= f.name.as_str() == "set_attribute";
                return;
            }
            // Only the standalone, write-only telemetry operation. A count in
            // a condition, assertion, callback, or computed argument is still
            // a suite input, as is any access to the actual items.
            if let Stmt::Expr(e) = stmt
                && let Expr::Call(c) = e.value.as_ref()
                && matches!(c.func.as_ref(), Expr::Attribute(a) if a.attr.as_str() == "set_attribute"
                    && matches!(a.value.as_ref(), Expr::Name(n) if n.id.as_str() != "session"))
                && c.arguments.keywords.is_empty()
                && matches!(&c.arguments.args[..], [Expr::StringLiteral(_), count] if path(count,"session.testscollected"))
            {
                self.reported_count = true;
                return;
            }
            self.controls_result |= matches!(stmt, Stmt::Assert(_) | Stmt::Raise(_));
            visitor::walk_stmt(self, stmt);
        }

        fn visit_expr(&mut self, expr: &'a Expr) {
            self.inventory |= is_items(expr) || path(expr, "session.testscollected");
            self.controls_result |= path(expr, "session.exitstatus")
                || str_is(expr, "set_attribute")
                || matches!(expr, Expr::Attribute(a) if a.attr.as_str() == "set_attribute"
                    && a.ctx != ruff_python_ast::ExprContext::Load);
            visitor::walk_expr(self, expr);
        }
    }
    let mut reader = Finalizer::default();
    for stmt in body {
        reader.visit_stmt(stmt);
    }
    reader.inventory || (reader.reported_count && reader.controls_result)
}

/// A helper that receives pytest's config can read the counter without
/// mentioning the reporter or the field at the call site. Treat escaping
/// config as observable even through aliases and locally imported helpers.
pub(super) fn consumes_reporter(stmt: &Stmt, project: bool) -> bool {
    struct Reads {
        project: bool,
        request: bool,
        found: bool,
    }
    impl<'a> Visitor<'a> for Reads {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            let previous = self.request;
            if self.project
                && let Stmt::FunctionDef(f) = stmt
                && f.parameters
                    .args
                    .iter()
                    .any(|a| a.parameter.name.as_str() == "request")
            {
                // Other application functions (e.g. HTTP handlers) can
                // legitimately have a parameter named request.
                self.request = f.name.as_str().starts_with("test")
                    || f.decorator_list.iter().any(|d| {
                        let mut e = &d.expression;
                        if let Expr::Call(c) = e {
                            e = &c.func;
                        }
                        matches!(e, Expr::Name(n) if n.id.as_str() == "fixture")
                            || matches!(e, Expr::Attribute(a) if a.attr.as_str() == "fixture")
                    });
            }
            visitor::walk_stmt(self, stmt);
            self.request = previous;
        }

        fn visit_expr(&mut self, expr: &'a Expr) {
            let config = |e| path(e, "pytestconfig") || self.project && path(e, "request.config");
            if let Expr::Attribute(a) = expr
                && (config(&a.value)
                    && matches!(
                        a.attr.as_str(),
                        "getoption" | "getini" | "option" | "rootpath"
                    )
                    || self.request && path(expr, "request.param"))
            {
                return;
            }
            self.found |= str_is(expr, "terminalreporter")
                || config(expr)
                || self.request && path(expr, "request");
            visitor::walk_expr(self, expr);
        }
    }
    let mut reads = Reads {
        project,
        request: false,
        found: false,
    };
    reads.visit_stmt(stmt);
    reads.found
}

/// A filter proves absence only while subsequent hooks cannot add the
/// excluded marks back. Marker setup before pytest's deselection is fine.
pub(super) fn may_restore_markers(body: &[Stmt], filter: &str) -> bool {
    struct Writes<'a> {
        filter: &'a str,
        changed: bool,
    }
    impl<'a> Visitor<'a> for Writes<'_> {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            if matches!(stmt, Stmt::FunctionDef(f)
                if matches!(f.name.as_str(),"pytest_collectstart"|"pytest_itemcollected"))
            {
                return;
            }
            visitor::walk_stmt(self, stmt);
        }

        fn visit_expr(&mut self, expr: &'a Expr) {
            if let Expr::Call(c) = expr
                && matches!(c.func.as_ref(), Expr::Attribute(a) if a.attr.as_str()=="add_marker")
                && let Some(first) = c.arguments.args.first()
            {
                let mark = match first {
                    Expr::StringLiteral(s) => Some(s.value.to_str()),
                    Expr::Attribute(a) if path(&a.value, "pytest.mark") => Some(a.attr.as_str()),
                    _ => None,
                };
                if mark.is_some_and(|m| !super::super::marker_excluded_by_expr(self.filter, m)) {
                    return;
                }
            }
            self.changed |= matches!(expr, Expr::Attribute(a) if matches!(a.attr.as_str(),
                "add_marker" | "own_markers" | "markexpr"))
                || str_is(expr, "markexpr");
            visitor::walk_expr(self, expr);
        }
    }
    let mut writes = Writes {
        filter,
        changed: false,
    };
    for stmt in body {
        writes.visit_stmt(stmt);
    }
    writes.changed
}

fn path(expr: &Expr, dotted: &str) -> bool {
    match (expr, dotted.rsplit_once('.')) {
        (Expr::Name(n), None) => n.id.as_str() == dotted,
        (Expr::Attribute(a), Some((base, attr))) => a.attr.as_str() == attr && path(&a.value, base),
        _ => false,
    }
}

fn args<'a>(expr: &'a Expr, name: &str) -> Option<&'a [Expr]> {
    match expr {
        Expr::Call(c) if path(&c.func, name) && c.arguments.keywords.is_empty() => {
            Some(&c.arguments.args)
        }
        _ => None,
    }
}

fn str_is(value: &Expr, expected: &str) -> bool {
    matches!(value, Expr::StringLiteral(s) if s.value.to_str() == expected)
}

fn simple_return(stmt: &Stmt) -> bool {
    matches!(stmt, Stmt::Return(r) if r.value.as_deref().is_none_or(|e| matches!(e, Expr::NoneLiteral(_))))
}

/// A boolean reduction can guard an effect which is unreachable under the
/// effective pytest filter. Do not assume that an arbitrary count is zero.
fn absent_count(value: &Expr, markers: &str) -> bool {
    let Some([Expr::Generator(g)]) = args(value, "sum") else {
        return false;
    };
    let [iter] = &g.generators[..] else {
        return false;
    };
    let (Expr::Name(item), Expr::Compare(c)) = (&iter.target, g.elt.as_ref()) else {
        return false;
    };
    let [Expr::Call(call), Expr::NoneLiteral(_)] = &c.operands[..] else {
        return false;
    };
    let [Expr::StringLiteral(marker)] = &call.arguments.args[..] else {
        return false;
    };
    !iter.is_async
        && is_items(&iter.iter)
        && iter.ifs.is_empty()
        && c.ops.as_ref() == [CmpOp::IsNot]
        && call.arguments.keywords.is_empty()
        && matches!(call.func.as_ref(), Expr::Attribute(a) if a.attr.as_str()=="get_closest_marker" && path(&a.value, item.id.as_str()))
        && super::super::marker_excluded_by_expr(markers, marker.value.to_str())
}

// Effects accepted by the proof depend on ordinary builtins and the genuine
// sys.modules binding. Do not treat shadowed helpers as read-only by spelling.
#[derive(Default)]
struct Bindings {
    sys: bool,
    shadow: bool,
}

impl Bindings {
    fn bind(&mut self, symbol: &str) {
        self.shadow |= matches!(
            symbol,
            "len" | "print" | "sum" | "list" | "getattr" | "setattr" | "sys" | "*"
        );
    }
}

impl<'a> Visitor<'a> for Bindings {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(f) => self.bind(f.name.as_str()),
            Stmt::ClassDef(c) => self.bind(c.name.as_str()),
            Stmt::Import(i) => {
                for alias in &i.names {
                    let bound = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
                    if alias.name.as_str() == "sys" && bound == "sys" {
                        self.sys = true;
                    } else {
                        self.bind(bound);
                    }
                }
            }
            Stmt::ImportFrom(i) => {
                for alias in &i.names {
                    self.bind(alias.asname.as_ref().unwrap_or(&alias.name).as_str());
                }
            }
            _ => visitor::walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Name(n) = expr
            && n.ctx != ruff_python_ast::ExprContext::Load
        {
            self.bind(n.id.as_str());
        }
        visitor::walk_expr(self, expr);
    }
}

// Local observations cannot influence the test inventory. Permit only reporting
// sinks. Assigning a session attribute, asserting, or passing the data to an
// unknown function requires the complete inventory.
#[derive(Clone, Copy, PartialEq)]
enum Local {
    Read,
    Zero,
    Reporter,
    Item,
}
type Locals = HashMap<String, Local>;

fn local(expr: &Expr, vars: &Locals) -> Option<Local> {
    match expr {
        Expr::Name(n) => vars.get(n.id.as_str()).copied(),
        _ => None,
    }
}

fn read(expr: &Expr, vars: &Locals, bindings: &Bindings) -> bool {
    match expr {
        Expr::StringLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::NumberLiteral(_)
        | Expr::NoneLiteral(_) => true,
        Expr::Name(_) => local(expr, vars).is_some(),
        Expr::Attribute(a) => {
            is_items(expr)
                || path(expr, "session.testsfailed")
                || path(expr, "session.testscollected")
                || path(expr, "session.config.option.collectonly")
                || local(&a.value, vars) == Some(Local::Item)
                    && matches!(a.attr.as_str(), "name" | "nodeid" | "path")
        }
        Expr::BoolOp(b) => b.values.iter().all(|v| read(v, vars, bindings)),
        Expr::UnaryOp(u) => {
            u.op == ruff_python_ast::UnaryOp::Not && read(&u.operand, vars, bindings)
        }
        Expr::Compare(c) => c.operands.iter().all(|v| read(v, vars, bindings)),
        Expr::Call(_) => {
            matches!(args(expr, "len"), Some([x]) if is_items(x))
                || matches!(args(expr, "list"), Some([x]) if is_items(x) || (bindings.sys && matches!(args(x, "sys.modules.values"), Some([]))))
        }
        Expr::FString(_) => {
            struct Fields<'a>(&'a Locals, &'a Bindings, bool);
            impl<'a> Visitor<'a> for Fields<'_> {
                fn visit_expr(&mut self, expr: &'a Expr) {
                    self.2 &= read(expr, self.0, self.1);
                }
            }
            let mut fields = Fields(vars, bindings, true);
            visitor::walk_expr(&mut fields, expr);
            fields.2
        }
        _ => false,
    }
}

fn zero_test(expr: &Expr, vars: &Locals) -> bool {
    match expr {
        Expr::Compare(c) => {
            c.ops.as_ref() == [CmpOp::Eq]
                && matches!(&c.operands[..],
            [left, Expr::NumberLiteral(n)] if local(left, vars)==Some(Local::Zero)
            && matches!(&n.value, ruff_python_ast::Number::Int(v) if v.as_i32()==Some(0)))
        }
        Expr::UnaryOp(u) => {
            u.op == ruff_python_ast::UnaryOp::Not && local(&u.operand, vars) == Some(Local::Zero)
        }
        _ => false,
    }
}

/// A fresh wrapper around an imported object is independent of the loaded
/// modules only if its constructor does nothing except store that object.
fn simple_wrapper(body: &[Stmt], name: &str) -> Option<String> {
    let class = body.iter().find_map(|s| match s {
        Stmt::ClassDef(c) if c.name.as_str() == name => Some(c),
        _ => None,
    })?;
    let mut simple = None;
    if !class.decorator_list.is_empty() || class.arguments.is_some() {
        return None;
    }
    for stmt in &class.body {
        match stmt {
            Stmt::Expr(e) if matches!(e.value.as_ref(), Expr::StringLiteral(_)) => {}
            Stmt::FunctionDef(f)
                if f.decorator_list.is_empty() && f.name.as_str() == "__init__" =>
            {
                let [this, target] = &f.parameters.args[..] else {
                    return None;
                };
                let [Stmt::Assign(a)] = f.body.as_slice() else {
                    return None;
                };
                let [Expr::Attribute(attr)] = a.targets.as_slice() else {
                    return None;
                };
                if simple.is_some()
                    || !path(&attr.value, this.parameter.name.as_str())
                    || attr.attr.as_str().starts_with("__")
                    || !path(&a.value, target.parameter.name.as_str())
                {
                    return None;
                }
                simple = Some(attr.attr.to_string());
            }
            Stmt::FunctionDef(f)
                if f.decorator_list.is_empty()
                    && !matches!(f.name.as_str(), "__new__" | "__setattr__" | "__del__") => {}
            _ => return None,
        }
    }
    simple
}

fn replacement(body: &[Stmt], expr: &Expr) -> Option<(String, String, String)> {
    let Expr::Tuple(row) = expr else { return None };
    let [
        Expr::StringLiteral(name),
        Expr::Name(original),
        Expr::Call(wrap),
    ] = row.elts.as_slice()
    else {
        return None;
    };
    let Expr::Name(wrapper) = wrap.func.as_ref() else {
        return None;
    };
    if name.value.to_str() == original.id.as_str()
        && !name.value.to_str().starts_with("__")
        && wrap.arguments.keywords.is_empty()
        && matches!(&wrap.arguments.args[..], [v] if path(v, original.id.as_str()))
        && body.iter().any(|s| {
            matches!(s, Stmt::ImportFrom(i) if i.names.iter().any(|a|
            a.asname.as_ref().unwrap_or(&a.name).as_str() == original.id.as_str()))
        })
    {
        Some((
            original.id.to_string(),
            wrapper.id.to_string(),
            simple_wrapper(body, wrapper.id.as_str())?,
        ))
    } else {
        None
    }
}

// Module-local substitutions are safe only when each write has an identity
// guard against the original import in that *same* module. Never allow an
// inventory reduction, a callback builder or a value from another iteration.
fn patch_loop(stmts: &[Stmt]) -> bool {
    let [Stmt::Assign(table), Stmt::For(outer)] = stmts else {
        return false;
    };
    let [Expr::Name(rows)] = table.targets.as_slice() else {
        return false;
    };
    let Expr::Name(module) = outer.target.as_ref() else {
        return false;
    };
    let [Stmt::Assign(file), Stmt::If(within)] = outer.body.as_slice() else {
        return false;
    };
    let [Expr::Name(filename)] = file.targets.as_slice() else {
        return false;
    };
    let Some([receiver, attr, Expr::NoneLiteral(_)]) = args(&file.value, "getattr") else {
        return false;
    };
    let Expr::BoolOp(cond) = within.test.as_ref() else {
        return false;
    };
    let [Expr::Compare(exists), Expr::Call(under)] = &cond.values[..] else {
        return false;
    };
    let [Stmt::For(inner)] = within.body.as_slice() else {
        return false;
    };
    let Expr::Tuple(names) = inner.target.as_ref() else {
        return false;
    };
    let [Expr::Name(key), Expr::Name(old), Expr::Name(new)] = names.elts.as_slice() else {
        return false;
    };
    let [Stmt::If(guard)] = inner.body.as_slice() else {
        return false;
    };
    let Expr::Compare(c) = guard.test.as_ref() else {
        return false;
    };
    let [read, original] = &c.operands[..] else {
        return false;
    };
    let Some([src, prop, Expr::NoneLiteral(_)]) = args(read, "getattr") else {
        return false;
    };
    let [Stmt::Expr(write)] = guard.body.as_slice() else {
        return false;
    };
    let Some([dst, field, value]) = args(&write.value, "setattr") else {
        return false;
    };
    let distinct: HashSet<_> = [rows, module, filename, key, old, new]
        .map(|n| n.id.as_str())
        .into();
    distinct.len() == 6
        && outer.orelse.is_empty()
        && inner.orelse.is_empty()
        && within.elif_else_clauses.is_empty()
        && guard.elif_else_clauses.is_empty()
        && matches!(args(&outer.iter,"list"), Some([x]) if matches!(args(x,"sys.modules.values"), Some([])))
        && path(receiver, module.id.as_str())
        && str_is(attr, "__file__")
        && cond.op == ruff_python_ast::BoolOp::And
        && exists.ops.as_ref() == [CmpOp::IsNot]
        && matches!(&exists.operands[..], [p, Expr::NoneLiteral(_)] if path(p,filename.id.as_str()))
        && matches!(under.func.as_ref(), Expr::Attribute(a) if a.attr.as_str()=="startswith" && path(&a.value,filename.id.as_str()))
        && under.arguments.keywords.is_empty()
        && matches!(&under.arguments.args[..], [Expr::Name(root)] if !distinct.contains(root.id.as_str()) && root.id.as_str()!="session")
        && path(&inner.iter, rows.id.as_str())
        && c.ops.as_ref() == [CmpOp::Is]
        && path(original, old.id.as_str())
        && path(value, new.id.as_str())
        && path(src, module.id.as_str())
        && path(dst, module.id.as_str())
        && path(prop, key.id.as_str())
        && path(field, key.id.as_str())
}

pub(super) fn module_patches(
    body: &[Stmt],
    f: &StmtFunctionDef,
) -> Option<Vec<(String, String, String)>> {
    let mut bindings = Bindings::default();
    for stmt in body.iter().chain(&f.body) {
        bindings.visit_stmt(stmt);
    }
    let code = match f.body.as_slice() {
        [Stmt::Expr(doc), rest @ ..] if matches!(doc.value.as_ref(), Expr::StringLiteral(_)) => {
            rest
        }
        other => other,
    };
    if !bindings.sys || bindings.shadow || !patch_loop(code) {
        return None;
    }
    let Stmt::Assign(table) = &code[0] else {
        return None;
    };
    let entries = match table.value.as_ref() {
        Expr::List(l) => &l.elts,
        Expr::Tuple(t) => &t.elts,
        _ => return None,
    };
    entries.iter().map(|e| replacement(body, e)).collect()
}

fn block(
    body: &[Stmt],
    mut vars: Locals,
    b: &Bindings,
    markers: Option<&str>,
    fields: &mut HashSet<String>,
) -> bool {
    for stmt in body {
        match stmt {
            Stmt::Pass(_) => {}
            _ if simple_return(stmt) => return true,
            Stmt::Expr(s) if read(&s.value, &vars, b) => {}
            Stmt::Expr(s) => {
                let Expr::Call(c) = s.value.as_ref() else {
                    return false;
                };
                if !(path(&c.func, "print")
                    || matches!(c.func.as_ref(), Expr::Attribute(a)
                    if local(&a.value, &vars)==Some(Local::Reporter) && matches!(a.attr.as_str(),"write"|"write_line"|"line")))
                    || !c.arguments.keywords.is_empty()
                    || !c.arguments.args.iter().all(|v| read(v, &vars, b))
                {
                    return false;
                }
            }
            Stmt::Assign(a) => match a.targets.as_slice() {
                [Expr::Name(n)] if n.id.as_str() != "session" => {
                    let kind = if ["getplugin", "get_plugin"].iter().any(|method|
                        matches!(args(&a.value, &format!("session.config.pluginmanager.{method}")), Some([x]) if str_is(x,"terminalreporter"))) {
                        Local::Reporter
                    } else if markers.is_some_and(|m| absent_count(&a.value, m)) {
                        Local::Zero
                    } else if read(&a.value, &vars, b) {
                        Local::Read
                    } else {
                        return false;
                    };
                    if vars.insert(n.id.to_string(), kind).is_some() {
                        return false;
                    }
                }
                [Expr::Attribute(attr)]
                    if local(&attr.value, &vars) == Some(Local::Reporter)
                        && !attr.attr.as_str().starts_with('_')
                        && read(&a.value, &vars, b) =>
                {
                    fields.insert(attr.attr.to_string());
                }
                _ => return false,
            },
            Stmt::If(i) if i.elif_else_clauses.is_empty() => {
                if zero_test(&i.test, &vars) && matches!(i.body.as_slice(), [r] if simple_return(r))
                {
                    return true;
                }
                if !read(&i.test, &vars, b) || !block(&i.body, vars.clone(), b, markers, fields) {
                    return false;
                }
            }
            Stmt::For(f) if is_items(&f.iter) && f.orelse.is_empty() => {
                let Expr::Name(n) = f.target.as_ref() else {
                    return false;
                };
                let mut inner = vars.clone();
                if n.id.as_str() == "session"
                    || inner.insert(n.id.to_string(), Local::Item).is_some()
                    || !block(&f.body, inner, b, markers, fields)
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

pub(super) fn independent(
    body: &[Stmt],
    f: &StmtFunctionDef,
    markers: Option<&str>,
    fields: &mut HashSet<String>,
) -> bool {
    let mut bindings = Bindings::default();
    for stmt in body.iter().chain(&f.body) {
        bindings.visit_stmt(stmt);
    }
    let code = match f.body.as_slice() {
        [Stmt::Expr(doc), rest @ ..] if matches!(doc.value.as_ref(), Expr::StringLiteral(_)) => {
            rest
        }
        other => other,
    };
    !bindings.shadow && block(code, Locals::new(), &bindings, markers, fields)
}
