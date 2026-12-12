//! Closed module shapes for strict cache keys. These receipts describe the
//! entire module, including eager expressions. A single unknown site vetoes it.

use std::collections::{BTreeMap, BTreeSet};

use ruff_python_ast::{Expr, Stmt, StmtClassDef};

use super::is_valid_py_ident;

#[derive(Debug, Clone)]
pub(crate) enum Surface {
    Empty,
    /// Plain classes and their own scalar fields.
    Classes(BTreeMap<String, BTreeSet<String>>),
    /// Zero-argument scalar exports alongside a passive callable registry.
    Functions(BTreeSet<String>),
    /// One named import used only through a fixed operation in plain functions.
    Import {
        name: String,
        usage: Usage,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Usage {
    Call,
    ClassField(String),
}

fn scalar(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::BooleanLiteral(_)
            | Expr::NoneLiteral(_)
            | Expr::StringLiteral(_)
            | Expr::BytesLiteral(_)
            | Expr::NumberLiteral(_)
    )
}

fn ordinary(name: &str) -> bool {
    is_valid_py_ident(name) && !name.starts_with("__") && !name.starts_with("pytest_")
}

fn body(stmts: &[Stmt]) -> &[Stmt] {
    match stmts {
        [Stmt::Expr(e), rest @ ..] if matches!(e.value.as_ref(), Expr::StringLiteral(_)) => rest,
        _ => stmts,
    }
}

fn plain_header(f: &ruff_python_ast::StmtFunctionDef) -> bool {
    f.decorator_list.is_empty()
        && f.type_params.is_none()
        && f.returns.is_none()
        && f.parameters.vararg.is_none()
        && f.parameters.kwarg.is_none()
        && f.parameters
            .posonlyargs
            .iter()
            .chain(&f.parameters.args)
            .chain(&f.parameters.kwonlyargs)
            .all(|p| p.default.is_none() && p.parameter.annotation.is_none())
}

// A dictionary of already-bound functions stores references without calling
// them. Restrict keys to literals so construction cannot run custom hash or
// equality methods. A consumer may call only a separate scalar export.
fn function_registry(stmts: &[Stmt]) -> Option<Surface> {
    let mut names = BTreeSet::new();
    let mut functions = BTreeSet::new();
    let mut exports = BTreeSet::new();
    let mut registry_seen = false;
    for stmt in stmts {
        let name = match stmt {
            Stmt::FunctionDef(f) if plain_header(f) && !f.is_async => {
                functions.insert(f.name.as_str());
                if f.parameters.is_empty()
                    && matches!(body(&f.body), [Stmt::Return(r)] if r.value.as_deref().is_some_and(scalar))
                {
                    exports.insert(f.name.to_string());
                }
                f.name.as_str()
            }
            Stmt::Assign(a) => {
                let ([Expr::Name(n)], Expr::Dict(dict)) = (a.targets.as_slice(), a.value.as_ref())
                else {
                    return None;
                };
                if dict.items.is_empty() || !dict.items.iter().all(|item| {
                    item.key.as_ref().is_some_and(scalar)
                        && matches!(&item.value, Expr::Name(value) if functions.contains(value.id.as_str()))
                }) {
                    return None;
                }
                registry_seen = true;
                n.id.as_str()
            }
            _ => return None,
        };
        if !ordinary(name) || !names.insert(name) {
            return None;
        }
    }
    (registry_seen && !exports.is_empty()).then_some(Surface::Functions(exports))
}

fn fields(class: &StmtClassDef) -> Option<BTreeSet<String>> {
    if !class.bases().is_empty()
        || !class.keywords().is_empty()
        || !class.decorator_list.is_empty()
        || class.type_params.is_some()
    {
        return None;
    }
    let mut names = BTreeSet::new();
    let mut fields = BTreeSet::new();
    for stmt in body(&class.body) {
        let name = match stmt {
            Stmt::Pass(_) => continue,
            Stmt::Assign(assign) if scalar(&assign.value) => {
                let [Expr::Name(target)] = assign.targets.as_slice() else {
                    return None;
                };
                fields.insert(target.id.to_string());
                target.id.as_str()
            }
            // Only plain functions. No decorators, evaluated headers or custom descriptors.
            Stmt::FunctionDef(f) if plain_header(f) => f.name.as_str(),
            _ => return None,
        };
        if !ordinary(name) || !names.insert(name) {
            return None;
        }
    }
    Some(fields)
}

fn operation(expr: &Expr, binding: &str) -> Option<Usage> {
    let receiver = |expr: &Expr| matches!(expr, Expr::Name(n) if n.id.as_str() == binding);
    match expr {
        Expr::Call(c)
            if receiver(&c.func)
                && c.arguments.args.is_empty()
                && c.arguments.keywords.is_empty() =>
        {
            Some(Usage::Call)
        }
        Expr::Subscript(sub)
            if matches!(sub.value.as_ref(), Expr::Attribute(a)
            if a.attr.as_str() == "__dict__" && receiver(&a.value)) =>
        {
            let Expr::StringLiteral(key) = sub.slice.as_ref() else {
                return None;
            };
            let key = key.value.to_str();
            ordinary(key).then(|| Usage::ClassField(key.to_owned()))
        }
        Expr::Compare(c) => match c.operands.as_ref() {
            [left, right] if scalar(right) => operation(left, binding),
            [left, right] if scalar(left) => operation(right, binding),
            _ => None,
        },
        _ => None,
    }
}

pub(super) fn analyze(suite: &[Stmt]) -> Option<Surface> {
    let suite = body(suite);
    if suite.is_empty() {
        return Some(Surface::Empty);
    }
    match &suite[0] {
        Stmt::FunctionDef(_) => function_registry(suite),
        Stmt::ClassDef(_) => {
            let mut classes = BTreeMap::new();
            for stmt in suite {
                let Stmt::ClassDef(class) = stmt else {
                    return None;
                };
                if !ordinary(class.name.as_str())
                    || classes
                        .insert(class.name.to_string(), fields(class)?)
                        .is_some()
                {
                    return None;
                }
            }
            Some(Surface::Classes(classes))
        }
        Stmt::ImportFrom(import) if !import.is_lazy && import.module.is_some() => {
            let [alias] = import.names.as_slice() else {
                return None;
            };
            let binding = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
            if !ordinary(binding) || !ordinary(alias.name.as_str()) {
                return None;
            }
            let mut seen = BTreeSet::new();
            let mut usage = None;
            for stmt in &suite[1..] {
                let Stmt::FunctionDef(f) = stmt else {
                    return None;
                };
                let name = f.name.as_str();
                if !ordinary(name)
                    || name == binding
                    || !seen.insert(name)
                    || f.is_async
                    || !f.parameters.is_empty()
                    || f.returns.is_some()
                    || f.type_params.is_some()
                    || !f.decorator_list.is_empty()
                {
                    return None;
                }
                let value = match body(&f.body) {
                    [Stmt::Return(r)] => r.value.as_deref()?,
                    [Stmt::Assert(a)] if a.msg.is_none() => a.test.as_ref(),
                    _ => return None,
                };
                let op = operation(value, binding)?;
                if usage.as_ref().is_some_and(|old| old != &op) {
                    return None;
                }
                usage = Some(op);
            }
            Some(Surface::Import {
                name: alias.name.to_string(),
                usage: usage?,
            })
        }
        _ => None,
    }
}
