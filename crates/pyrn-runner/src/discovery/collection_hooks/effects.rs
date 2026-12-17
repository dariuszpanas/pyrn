//! Inventory effects of a collection-finish hook. Only known local effects
//! can be split across independent file collections.
use super::is_items;
use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{CmpOp, Expr, ExprContext, Pattern, Stmt, StmtFunctionDef};
use std::collections::{BTreeSet, HashMap, HashSet};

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

/// Marker writes observed in post-deselection hooks or helper functions.
#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct MarkerWrites {
    /// Any dynamic/unresolvable `add_marker`, `own_markers`, `markexpr`,
    /// or opaque delegation that could restore any excluded marker.
    pub(super) restores_any: bool,
    /// Specific literal/static marker names written by post-deselection code.
    pub(super) restored_markers: BTreeSet<String>,
}

impl MarkerWrites {
    pub(super) fn extend(&mut self, other: Self) {
        self.restores_any |= other.restores_any;
        if !self.restores_any {
            self.restored_markers.extend(other.restored_markers);
        }
    }

    pub(super) fn restores_any_of(&self, guarded: &BTreeSet<String>) -> bool {
        self.restores_any || guarded.iter().any(|m| self.restored_markers.contains(m))
    }

    #[cfg(test)]
    pub(super) fn restores_excluded_by(&self, filter: &str) -> bool {
        self.restores_any
            || self
                .restored_markers
                .iter()
                .any(|m| super::super::marker_excluded_by_expr(filter, m))
    }
}

#[derive(Default)]
pub(super) struct ScopeNames {
    pub(super) pytest_imported: bool,
    pub(super) pytest_shadowed: bool,
    pub(super) modifyitems_rebound: bool,
    depth: usize,
}

impl ScopeNames {
    pub(super) fn inspect(body: &[Stmt]) -> Self {
        let mut state = Self::default();
        for stmt in body {
            state.visit_stmt(stmt);
        }
        state
    }

    pub(super) fn pytest_unshadowed(&self) -> bool {
        self.pytest_imported && !self.pytest_shadowed
    }

    fn record_binding(&mut self, name: &str) {
        if name == "pytest" {
            self.pytest_shadowed = true;
        } else if name == "pytest_collection_modifyitems" {
            self.modifyitems_rebound = true;
        } else if name == "*" {
            self.pytest_shadowed = true;
            self.modifyitems_rebound = true;
        }
    }
}

impl<'a> Visitor<'a> for ScopeNames {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(f) => {
                if self.depth == 0 && f.name.as_str() == "pytest" {
                    self.pytest_shadowed = true;
                }
                for d in &f.decorator_list {
                    self.visit_decorator(d);
                }
                self.depth += 1;
                for inner in &f.body {
                    self.visit_stmt(inner);
                }
                self.depth -= 1;
            }
            Stmt::ClassDef(c) => {
                if self.depth == 0 {
                    self.record_binding(c.name.as_str());
                }
                for d in &c.decorator_list {
                    self.visit_decorator(d);
                }
                if let Some(args) = &c.arguments {
                    self.visit_arguments(args);
                }
                self.depth += 1;
                for inner in &c.body {
                    self.visit_stmt(inner);
                }
                self.depth -= 1;
            }
            Stmt::Global(g) => {
                for name in &g.names {
                    self.record_binding(name.as_str());
                }
            }
            Stmt::Import(i) if self.depth == 0 => {
                for alias in &i.names {
                    let bound = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
                    if alias.asname.is_none()
                        && (alias.name.as_str() == "pytest"
                            || alias.name.as_str().starts_with("pytest."))
                    {
                        self.pytest_imported = true;
                    } else {
                        self.record_binding(bound);
                    }
                }
            }
            Stmt::ImportFrom(i) if self.depth == 0 => {
                for alias in &i.names {
                    self.record_binding(alias.asname.as_ref().unwrap_or(&alias.name).as_str());
                }
            }
            _ => visitor::walk_stmt(self, stmt),
        }
    }

    fn visit_except_handler(&mut self, handler: &'a ruff_python_ast::ExceptHandler) {
        let ruff_python_ast::ExceptHandler::ExceptHandler(h) = handler;
        if self.depth == 0
            && let Some(name) = &h.name
        {
            self.record_binding(name.as_str());
        }
        visitor::walk_except_handler(self, handler);
    }

    fn visit_pattern(&mut self, pattern: &'a Pattern) {
        if self.depth == 0 {
            let name = match pattern {
                Pattern::MatchAs(p) => p.name.as_deref(),
                Pattern::MatchStar(p) => p.name.as_deref(),
                Pattern::MatchMapping(p) => p.rest.as_deref(),
                _ => None,
            };
            if let Some(name) = name {
                self.record_binding(name);
            }
        }
        visitor::walk_pattern(self, pattern);
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if self.depth == 0
            && let Expr::Name(n) = expr
            && n.ctx != ExprContext::Load
        {
            self.record_binding(n.id.as_str());
        }
        if let Expr::Attribute(a) = expr
            && a.ctx != ExprContext::Load
        {
            if path(&a.value, "pytest") {
                self.pytest_shadowed = true;
            } else if path(&a.value, "pytest_collection_modifyitems")
                || a.attr.as_str() == "pytest_collection_modifyitems"
                || matches!(
                    a.value.as_ref(),
                    Expr::Attribute(inner) if inner.attr.as_str() == "pytest_collection_modifyitems"
                )
            {
                self.modifyitems_rebound = true;
            }
        }
        visitor::walk_expr(self, expr);
    }
}

fn function_shadows_pytest(f: &StmtFunctionDef) -> bool {
    let param_is_pytest = f
        .parameters
        .posonlyargs
        .iter()
        .chain(&f.parameters.args)
        .chain(&f.parameters.kwonlyargs)
        .any(|p| p.parameter.name.as_str() == "pytest")
        || f.parameters
            .vararg
            .as_deref()
            .is_some_and(|p| p.name.as_str() == "pytest")
        || f.parameters
            .kwarg
            .as_deref()
            .is_some_and(|p| p.name.as_str() == "pytest");
    param_is_pytest || ScopeNames::inspect(&f.body).pytest_shadowed
}

/// True iff `f` is a plain (non-wrapper) `@pytest.hookimpl(tryfirst=True)`
/// `pytest_collection_modifyitems` hook with an unshadowed `pytest` binding.
/// Such hooks run before pytest's `-m` deselection; wrappers (`hookwrapper=True` /
/// `wrapper=True`) can still execute code after `yield` and remain conservative.
pub(super) fn is_plain_tryfirst_modifyitems(
    f: &StmtFunctionDef,
    pytest_unshadowed: bool,
    modifyitems_rebound: bool,
) -> bool {
    pytest_unshadowed
        && !modifyitems_rebound
        && !f.is_async
        && f.name.as_str() == "pytest_collection_modifyitems"
        && matches!(
            &f.decorator_list[..],
            [d] if matches!(
                &d.expression,
                Expr::Call(c)
                    if path(&c.func, "pytest.hookimpl")
                        && c.arguments.args.is_empty()
                        && matches!(
                            &c.arguments.keywords[..],
                            [k] if k.arg.as_deref() == Some("tryfirst")
                                && matches!(&k.value, Expr::BooleanLiteral(b) if b.value)
                        )
            )
        )
}

fn has_specname_decorator(f: &StmtFunctionDef) -> bool {
    f.decorator_list.iter().any(|d| {
        matches!(
            &d.expression,
            Expr::Call(c)
                if c.arguments
                    .keywords
                    .iter()
                    .any(|kw| kw.arg.as_deref() == Some("specname"))
        )
    })
}

fn mutates_markexpr(body: &[Stmt]) -> bool {
    #[derive(Default)]
    struct Mutates(bool);
    impl<'a> Visitor<'a> for Mutates {
        fn visit_expr(&mut self, expr: &'a Expr) {
            if self.0 {
                return;
            }
            match expr {
                Expr::Attribute(a)
                    if a.attr.as_str() == "markexpr" && a.ctx != ExprContext::Load =>
                {
                    self.0 = true;
                    return;
                }
                Expr::Subscript(s)
                    if s.ctx != ExprContext::Load && str_is(&s.slice, "markexpr") =>
                {
                    self.0 = true;
                    return;
                }
                Expr::Call(c)
                    if matches!(c.func.as_ref(), Expr::Name(n) if matches!(n.id.as_str(), "setattr" | "delattr"))
                        && c.arguments.args.iter().any(|arg| str_is(arg, "markexpr")) =>
                {
                    self.0 = true;
                    return;
                }
                _ => {}
            }
            visitor::walk_expr(self, expr);
        }
    }
    let mut check = Mutates::default();
    for stmt in body {
        check.visit_stmt(stmt);
    }
    check.0
}

fn static_marker_name(args: &ruff_python_ast::Arguments, pytest_unshadowed: bool) -> Option<&str> {
    let first = if let Some(arg) = args.args.first() {
        if matches!(arg, Expr::Starred(_)) {
            return None;
        }
        arg
    } else {
        if args.keywords.iter().any(|kw| kw.arg.is_none()) {
            return None;
        }
        &args
            .keywords
            .iter()
            .find(|kw| kw.arg.as_deref() == Some("marker"))?
            .value
    };
    match first {
        Expr::StringLiteral(s) => Some(s.value.to_str()),
        Expr::Attribute(a) if pytest_unshadowed && path(&a.value, "pytest.mark") => {
            Some(a.attr.as_str())
        }
        Expr::Call(inner)
            if pytest_unshadowed
                && matches!(inner.func.as_ref(), Expr::Attribute(a) if path(&a.value, "pytest.mark")) =>
        {
            match inner.func.as_ref() {
                Expr::Attribute(a) => Some(a.attr.as_str()),
                _ => None,
            }
        }
        _ => None,
    }
}

struct Writes<'a> {
    writes: &'a mut MarkerWrites,
    pytest_unshadowed: bool,
    modifyitems_rebound: bool,
    in_function: bool,
}

impl<'a> Visitor<'a> for Writes<'_> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        if self.writes.restores_any {
            return;
        }
        match stmt {
            Stmt::ClassDef(c) if !self.in_function => {
                for d in &c.decorator_list {
                    self.visit_decorator(d);
                }
                if let Some(args) = &c.arguments {
                    self.visit_arguments(args);
                }
                let prev_pytest = self.pytest_unshadowed;
                let prev_rebound = self.modifyitems_rebound;
                let class_scope = ScopeNames::inspect(&c.body);
                self.pytest_unshadowed = prev_pytest && !class_scope.pytest_shadowed;
                self.modifyitems_rebound = prev_rebound || class_scope.modifyitems_rebound;
                for inner in &c.body {
                    self.visit_stmt(inner);
                }
                self.pytest_unshadowed = prev_pytest;
                self.modifyitems_rebound = prev_rebound;
            }
            Stmt::FunctionDef(f) => {
                for d in &f.decorator_list {
                    self.visit_decorator(d);
                }
                if !self.in_function
                    && ((matches!(
                        f.name.as_str(),
                        "pytest_collectstart" | "pytest_itemcollected"
                    ) && !has_specname_decorator(f))
                        || is_plain_tryfirst_modifyitems(
                            f,
                            self.pytest_unshadowed,
                            self.modifyitems_rebound,
                        ))
                {
                    if mutates_markexpr(&f.body) {
                        self.writes.restores_any = true;
                    }
                    return;
                }
                let prev_in_fn = self.in_function;
                let prev_pytest = self.pytest_unshadowed;
                self.in_function = true;
                self.pytest_unshadowed = prev_pytest && !function_shadows_pytest(f);
                self.visit_parameters(&f.parameters);
                if let Some(ret) = &f.returns {
                    self.visit_expr(ret);
                }
                for inner in &f.body {
                    self.visit_stmt(inner);
                }
                self.in_function = prev_in_fn;
                self.pytest_unshadowed = prev_pytest;
            }
            _ => visitor::walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if self.writes.restores_any {
            return;
        }
        if let Expr::Call(c) = expr
            && let Expr::Attribute(a) = c.func.as_ref()
            && a.attr.as_str() == "add_marker"
        {
            if let Some(mark) = static_marker_name(&c.arguments, self.pytest_unshadowed) {
                self.writes.restored_markers.insert(mark.to_owned());
                // Still inspect receiver and arguments for nested marker/markexpr operations.
                self.visit_expr(&a.value);
                self.visit_arguments(&c.arguments);
            } else {
                self.writes.restores_any = true;
            }
            return;
        }
        if matches!(
            expr,
            Expr::Attribute(a)
                if matches!(a.attr.as_str(), "add_marker" | "own_markers" | "markexpr")
        ) || str_is(expr, "markexpr")
        {
            self.writes.restores_any = true;
            return;
        }
        visitor::walk_expr(self, expr);
    }
}

/// A filter proves absence only while subsequent hooks cannot add the
/// excluded marks back. Marker setup before pytest's deselection is fine.
pub(super) fn collect_marker_writes(body: &[Stmt], writes: &mut MarkerWrites) {
    let scope = ScopeNames::inspect(body);
    let mut visitor = Writes {
        writes,
        pytest_unshadowed: scope.pytest_unshadowed(),
        modifyitems_rebound: scope.modifyitems_rebound,
        in_function: false,
    };
    for stmt in body {
        visitor.visit_stmt(stmt);
    }
}

/// Collect marker writes inside a direct helper function invoked by a late hook.
pub(super) fn collect_function_marker_writes(
    f: &StmtFunctionDef,
    module: &[Stmt],
    writes: &mut MarkerWrites,
) {
    let mut visitor = Writes {
        writes,
        pytest_unshadowed: ScopeNames::inspect(module).pytest_unshadowed()
            && !function_shadows_pytest(f),
        modifyitems_rebound: true,
        in_function: true,
    };
    for stmt in &f.body {
        visitor.visit_stmt(stmt);
    }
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
fn absent_count<'a>(value: &'a Expr, markers: &str) -> Option<&'a str> {
    let [Expr::Generator(g)] = args(value, "sum")? else {
        return None;
    };
    let [iter] = &g.generators[..] else {
        return None;
    };
    let (Expr::Name(item), Expr::Compare(c)) = (&iter.target, g.elt.as_ref()) else {
        return None;
    };
    let [Expr::Call(call), Expr::NoneLiteral(_)] = &c.operands[..] else {
        return None;
    };
    let [Expr::StringLiteral(marker)] = &call.arguments.args[..] else {
        return None;
    };
    let name = marker.value.to_str();
    (!iter.is_async
        && is_items(&iter.iter)
        && iter.ifs.is_empty()
        && c.ops.as_ref() == [CmpOp::IsNot]
        && call.arguments.keywords.is_empty()
        && matches!(call.func.as_ref(), Expr::Attribute(a) if a.attr.as_str()=="get_closest_marker" && path(&a.value, item.id.as_str()))
        && super::super::marker_excluded_by_expr(markers, name))
    .then_some(name)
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
    guarded: &mut BTreeSet<String>,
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
                    } else if let Some(marker) = markers.and_then(|m| absent_count(&a.value, m)) {
                        guarded.insert(marker.to_owned());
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
                if !read(&i.test, &vars, b)
                    || !block(&i.body, vars.clone(), b, markers, fields, guarded)
                {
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
                    || !block(&f.body, inner, b, markers, fields, guarded)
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
    guarded: &mut BTreeSet<String>,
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
    let mut local_fields = HashSet::new();
    let mut local_guarded = BTreeSet::new();
    let ok = !bindings.shadow
        && block(
            code,
            Locals::new(),
            &bindings,
            markers,
            &mut local_fields,
            &mut local_guarded,
        );
    if ok {
        fields.extend(local_fields);
        guarded.extend(local_guarded);
    }
    ok
}
