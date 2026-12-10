use std::collections::{BTreeMap, BTreeSet};

use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{CmpOp, Expr, ExprContext, ExprName, Stmt};
use ruff_text_size::{Ranged, TextRange};
use serde::{Deserialize, Serialize};

use super::{
    TopLevelProvenance, dotted_expr_name, expr_as_str, is_namespace_container,
    is_namespace_inspector, is_valid_py_ident, suite_binds_ident_anywhere,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypeRegistryKind {
    MembershipSet,
    InstanceCheckTuple,
}

/// Source analysis of a module-local registry. The graph checks other modules
/// for exposure and the worker verifies the actual Python bindings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeRegistryCandidate {
    pub kind: TypeRegistryKind,
    pub declaration: (u32, u32),
    pub consumers: Vec<(u32, u32)>,
    #[serde(default)]
    pub(crate) witness: String,
}

/// Accesses the graph must check even when the registry spelling does not appear in the file.
#[derive(Debug, Clone, Default)]
pub(crate) struct TypeRegistryExposures {
    pub(crate) transformed_names: BTreeSet<String>,
    pub(crate) namespace_values: BTreeSet<String>,
    pub(crate) namespace_receivers: BTreeSet<String>,
    pub(crate) current_namespace: bool,
    pub(crate) shutdown_or_gc_hook: bool,
}

pub(super) fn collect_exposures(suite: &[Stmt], source: &str) -> TypeRegistryExposures {
    let unshadowed = |name| source.contains(name) && !suite_binds_ident_anywhere(suite, name);
    let mut visitor = RegistryExposures {
        source,
        found: TypeRegistryExposures::default(),
        stock_getattr: unshadowed("getattr"),
        stock_hasattr: unshadowed("hasattr"),
        stock_dir: unshadowed("dir"),
    };
    for stmt in suite {
        visitor.visit_stmt(stmt);
    }
    visitor.found
}

struct RegistryExposures<'a> {
    source: &'a str,
    found: TypeRegistryExposures,
    stock_getattr: bool,
    stock_hasattr: bool,
    stock_dir: bool,
}

fn builtin_args<'a>(expr: &'a Expr, name: &str, arity: usize) -> Option<&'a [Expr]> {
    let Expr::Call(call) = expr else {
        return None;
    };
    (matches!(call.func.as_ref(), Expr::Name(func) if func.id.as_str() == name)
        && call.arguments.args.len() == arity
        && call.arguments.keywords.is_empty()
        && !call
            .arguments
            .args
            .iter()
            .any(|arg| matches!(arg, Expr::Starred(_))))
    .then_some(&call.arguments.args)
}

fn discarded_exports(loop_stmt: &ruff_python_ast::StmtFor) -> Option<&Expr> {
    // This loop consumes only names from dir() and discards each retrieved attribute.
    let [Stmt::Expr(body)] = loop_stmt.body.as_slice() else {
        return None;
    };
    let [receiver] = builtin_args(&loop_stmt.iter, "dir", 1)? else {
        return None;
    };
    let [read_receiver, Expr::Name(key)] = builtin_args(&body.value, "getattr", 2)? else {
        return None;
    };
    if loop_stmt.is_async
        || !loop_stmt.orelse.is_empty()
        || !matches!(loop_stmt.target.as_ref(), Expr::Name(target) if target.id == key.id)
    {
        return None;
    }
    let receiver_name = dotted_expr_name(receiver)?;
    (dotted_expr_name(read_receiver).as_deref() == Some(receiver_name.as_str())).then_some(receiver)
}

impl RegistryExposures<'_> {
    fn check_name(&mut self, name: &str, range: TextRange) {
        if matches!(
            name,
            "__del__" | "atexit" | "finalize" | "get_referrers" | "get_objects"
        ) {
            self.found.shutdown_or_gc_hook = true;
        }
        if is_valid_py_ident(name) && !self.source[range].contains(name) {
            self.found.transformed_names.insert(name.to_owned());
        }
    }

    fn visit_attribute(&mut self, expr: &Expr, as_value: bool) {
        if as_value {
            self.found.namespace_values.extend(dotted_expr_name(expr));
        }
        let mut base = expr;
        while let Expr::Attribute(attr) = base {
            let name = attr.attr.as_str();
            self.check_name(name, attr.attr.range());
            if is_namespace_container(name) || is_namespace_inspector(name) {
                self.found
                    .namespace_receivers
                    .extend(dotted_expr_name(&attr.value));
            }
            base = &attr.value;
        }
        if let Expr::Name(name) = base {
            self.check_name(name.id.as_str(), name.range);
        } else {
            self.visit_expr(base);
        }
    }

    fn observe_receiver(&mut self, expr: &Expr) {
        match expr {
            Expr::Name(name) => self.check_name(name.id.as_str(), name.range),
            Expr::Attribute(_) => self.visit_attribute(expr, false),
            _ => self.visit_expr(expr),
        }
    }
}

impl<'a> Visitor<'a> for RegistryExposures<'_> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(def) => self.check_name(def.name.as_str(), def.name.range()),
            Stmt::ImportFrom(import) => {
                if let Some(module) = &import.module {
                    self.check_name(module.as_str(), module.range());
                }
            }
            Stmt::For(loop_stmt) if self.stock_dir && self.stock_getattr => {
                if let Some(receiver) = discarded_exports(loop_stmt) {
                    self.observe_receiver(receiver);
                    return;
                }
            }
            Stmt::Expr(stmt) if self.stock_getattr => {
                if let Some([receiver, key]) = builtin_args(&stmt.value, "getattr", 2) {
                    self.observe_receiver(receiver);
                    self.visit_expr(key);
                    return;
                }
            }
            _ => {}
        }
        visitor::walk_stmt(self, stmt);
    }

    fn visit_alias(&mut self, alias: &'a ruff_python_ast::Alias) {
        self.check_name(alias.name.as_str(), alias.name.range());
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Name(name) => {
                self.check_name(name.id.as_str(), name.range);
                if name.ctx == ExprContext::Load {
                    self.found.namespace_values.insert(name.id.to_string());
                }
                if matches!(name.id.as_str(), "globals" | "locals" | "__builtins__") {
                    self.found.current_namespace = true;
                }
            }
            Expr::StringLiteral(literal) => self.check_name(literal.value.to_str(), literal.range),
            Expr::Attribute(_) => self.visit_attribute(expr, true),
            Expr::Call(call) => {
                if self.stock_hasattr
                    && let Some([receiver, key]) = builtin_args(expr, "hasattr", 2)
                {
                    self.observe_receiver(receiver);
                    self.visit_expr(key);
                    return;
                }
                if let Some(callee) = dotted_expr_name(&call.func) {
                    let member = callee.rsplit('.').next().unwrap_or(&callee);
                    if matches!(member, "globals" | "locals")
                        || (member == "vars"
                            && call.arguments.args.is_empty()
                            && call.arguments.keywords.is_empty())
                    {
                        self.found.current_namespace = true;
                    }
                    if matches!(member, "getattr" | "setattr" | "delattr" | "vars" | "dir")
                        || is_namespace_inspector(member)
                    {
                        self.found
                            .namespace_receivers
                            .extend(call.arguments.args.first().and_then(dotted_expr_name));
                    }
                }
                visitor::walk_expr(self, expr);
            }
            _ => visitor::walk_expr(self, expr),
        }
    }
}

pub(super) fn assignment(stmt: &Stmt) -> Option<(&ExprName, &Expr)> {
    let (target, value) = match stmt {
        Stmt::Assign(assign) if assign.targets.len() == 1 => {
            (&assign.targets[0], assign.value.as_ref())
        }
        Stmt::AnnAssign(assign) => (assign.target.as_ref(), assign.value.as_deref()?),
        _ => return None,
    };
    let Expr::Name(target) = target else {
        return None;
    };
    Some((target, value))
}

pub(super) fn collect_candidates(
    suite: &[Stmt],
    source: &str,
    provenance: &TopLevelProvenance,
    nested_rebindings: &BTreeSet<String>,
) -> BTreeMap<String, TypeRegistryCandidate> {
    if !can_contain_registry(source) {
        return BTreeMap::new();
    }
    let mut candidates = BTreeMap::new();
    let line = |offset| {
        source.as_bytes()[..usize::from(offset)]
            .iter()
            .filter(|&&b| b == b'\n')
            .count() as u32
            + 1
    };
    let lines = |range: TextRange| (line(range.start()), line(range.end()));
    for stmt in suite {
        let Some((target, value)) = assignment(stmt) else {
            continue;
        };
        let name = target.id.as_str();
        if !name.is_ascii()
            || provenance.binding_counts.get(name) != Some(&1)
            || nested_rebindings.contains(name)
        {
            continue;
        }
        let (elements, kind) = match value {
            Expr::Set(set) => (&set.elts, TypeRegistryKind::MembershipSet),
            Expr::Tuple(tuple) => (&tuple.elts, TypeRegistryKind::InstanceCheckTuple),
            _ => continue,
        };
        if !elements.iter().all(|expr| match expr {
            Expr::Name(_) => true,
            Expr::Attribute(attr) => matches!(attr.value.as_ref(), Expr::Name(_)),
            _ => false,
        }) || !elements.iter().any(|expr| {
            provenance.is_import_available_at(expr)
                && provenance
                    .resolve_verified_qualname(expr, None)
                    .is_some_and(|(module, member)| {
                        module == "types" && matches!(member.as_str(), "CodeType" | "FunctionType")
                    })
        }) {
            continue;
        }
        if kind == TypeRegistryKind::InstanceCheckTuple
            && suite_binds_ident_anywhere(suite, "isinstance")
        {
            continue;
        }
        let mut uses = RegistryUses {
            name,
            target_range: target.range,
            kind,
            consumers: Vec::new(),
            escaped: false,
        };
        for stmt in suite {
            uses.visit_stmt(stmt);
        }
        if !uses.escaped && !uses.consumers.is_empty() {
            candidates.insert(
                name.to_owned(),
                TypeRegistryCandidate {
                    kind,
                    declaration: lines(stmt.range()),
                    consumers: uses.consumers.into_iter().map(lines).collect(),
                    witness: String::new(),
                },
            );
        }
    }
    candidates
}

pub(crate) fn can_contain_registry(source: &str) -> bool {
    source.contains("CodeType") || source.contains("FunctionType")
}

struct RegistryUses<'a> {
    name: &'a str,
    target_range: TextRange,
    kind: TypeRegistryKind,
    consumers: Vec<TextRange>,
    escaped: bool,
}

impl RegistryUses<'_> {
    fn reads_binding(&self, expr: &Expr) -> bool {
        matches!(expr, Expr::Name(name) if name.id.as_str() == self.name && name.ctx == ExprContext::Load)
    }
}

impl<'a> Visitor<'a> for RegistryUses<'_> {
    fn visit_expr(&mut self, expr: &'a Expr) {
        if self.escaped {
            return;
        }
        match expr {
            Expr::Compare(compare)
                if self.kind == TypeRegistryKind::MembershipSet
                    && compare.ops.as_ref() == [CmpOp::In]
                    && compare.operands.len() == 2
                    && self.reads_binding(&compare.operands[1]) =>
            {
                self.consumers.push(expr.range());
                self.visit_expr(&compare.operands[0]);
            }
            Expr::Call(call)
                if self.kind == TypeRegistryKind::InstanceCheckTuple
                    && matches!(call.func.as_ref(), Expr::Name(name) if name.id.as_str() == "isinstance")
                    && call.arguments.args.len() == 2
                    && call.arguments.keywords.is_empty()
                    && self.reads_binding(&call.arguments.args[1]) =>
            {
                self.consumers.push(expr.range());
                self.visit_expr(&call.arguments.args[0]);
            }
            Expr::Name(name)
                if name.id.as_str() == self.name && name.range != self.target_range =>
            {
                self.escaped = true;
            }
            Expr::Attribute(attr) if attr.attr.as_str() == self.name => self.escaped = true,
            _ if expr_as_str(expr) == Some(self.name) => self.escaped = true,
            _ => visitor::walk_expr(self, expr),
        }
    }
}
