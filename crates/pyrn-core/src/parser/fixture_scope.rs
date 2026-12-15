//! Closed forms for separating a fixture's provider from shared startup code.
//! Record only the shape here. The graph must also resolve every binding and
//! account for autouse, transitive and observed fixture consumers.

use ruff_python_ast::{Expr, Stmt, StmtFunctionDef};
use std::collections::BTreeSet;

use super::{FixtureDef, TestNode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Surface {
    Tests,
    Fixtures,
    Provider,
}

fn scalar(e: &Expr) -> bool {
    matches!(
        e,
        Expr::NumberLiteral(_)
            | Expr::StringLiteral(_)
            | Expr::BytesLiteral(_)
            | Expr::NoneLiteral(_)
            | Expr::BooleanLiteral(_)
    )
}

fn plain(f: &StmtFunctionDef) -> bool {
    !f.is_async
        && f.type_params.is_none()
        && f.returns.is_none()
        && f.parameters.posonlyargs.is_empty()
        && f.parameters.kwonlyargs.is_empty()
        && f.parameters.vararg.is_none()
        && f.parameters.kwarg.is_none()
        && f.parameters.args.iter().all(|arg| {
            arg.default.is_none()
                && arg.parameter.annotation.is_none()
                && arg.parameter.name.as_str() != "request"
        })
}

fn named_import(stmt: &Stmt) -> bool {
    matches!(stmt, Stmt::ImportFrom(i) if !i.is_lazy && i.module.is_some()
        && i.names.iter().all(|alias| alias.asname.is_none() && alias.name.as_str() != "*"
            && alias.name.as_str() != "pytest" && !alias.name.starts_with('_') && !alias.name.starts_with("pytest_")))
}

// No callbacks, arbitrary attribute access or runtime fixture lookup. A fixture
// can invoke a named scalar provider. Tests only observe their parameters.
fn value(expr: &Expr, calls: bool) -> bool {
    match expr {
        Expr::Name(_) => true,
        Expr::Call(c) => {
            calls
                && matches!(c.func.as_ref(), Expr::Name(_))
                && c.arguments.args.is_empty()
                && c.arguments.keywords.is_empty()
        }
        Expr::Compare(c) => c.operands.iter().all(|e| value(e, calls)),
        _ => scalar(expr),
    }
}

// Provider functions may forward a named import or combine literals and
// arguments. No arbitrary globals, calls through attributes or startup work.
fn provider_value(expr: &Expr, bindings: &BTreeSet<&str>, f: &StmtFunctionDef) -> bool {
    let valid = |expr| provider_value(expr, bindings, f);
    match expr {
        Expr::Name(n) => {
            bindings.contains(n.id.as_str())
                || f.parameters
                    .args
                    .iter()
                    .any(|a| a.parameter.name.as_str() == n.id.as_str())
        }
        Expr::Call(c) => {
            matches!(c.func.as_ref(), Expr::Name(n) if bindings.contains(n.id.as_str()))
                && c.arguments.keywords.is_empty()
                && c.arguments.args.iter().all(valid)
        }
        Expr::BinOp(op) => valid(&op.left) && valid(&op.right),
        Expr::UnaryOp(op) => valid(&op.operand),
        Expr::Compare(c) => c.operands.iter().all(valid),
        _ => scalar(expr),
    }
}

fn fixture_body(f: &StmtFunctionDef) -> bool {
    let [decorator] = f.decorator_list.as_slice() else {
        return false;
    };
    let target = match &decorator.expression {
        Expr::Call(c) => c.func.as_ref(),
        expr => expr,
    };
    if !matches!(target, Expr::Attribute(attr) if attr.attr.as_str() == "fixture"
        && matches!(attr.value.as_ref(), Expr::Name(name) if name.id.as_str() == "pytest"))
    {
        return false;
    }
    if let Expr::Call(c) = &decorator.expression
        && (!c.arguments.args.is_empty()
            || !c.arguments.keywords.iter().all(|kw| {
                matches!(kw.arg.as_deref(), Some("scope" | "autouse")) && scalar(&kw.value)
            }))
    {
        return false;
    }
    f.body.iter().all(|stmt| match stmt {
        Stmt::Pass(_) => true,
        Stmt::Return(ret) => ret.value.as_deref().is_none_or(|e| value(e, true)),
        Stmt::Assert(a) => a.msg.is_none() && value(&a.test, true),
        _ => named_import(stmt),
    })
}

pub(super) fn analyze(
    suite: &[Stmt],
    tests: &[TestNode],
    fixtures: &[FixtureDef],
) -> Option<Surface> {
    let suite = match suite {
        [Stmt::Expr(e), rest @ ..] if matches!(e.value.as_ref(), Expr::StringLiteral(_)) => rest,
        other => other,
    };
    if suite.is_empty() {
        return None;
    }
    let kind = if !tests.is_empty() && fixtures.is_empty() {
        Surface::Tests
    } else if !fixtures.is_empty() && tests.is_empty() {
        Surface::Fixtures
    } else if tests.is_empty() && fixtures.is_empty() {
        Surface::Provider
    } else {
        return None;
    };
    let mut definitions = 0;
    let mut bindings = BTreeSet::new();
    for stmt in suite {
        let name = match (kind, stmt) {
            (Surface::Fixtures | Surface::Tests, Stmt::Import(i)) if matches!(i.names.as_slice(), [n] if n.name.as_str() == "pytest" && n.asname.is_none()) =>
            {
                continue;
            }
            (Surface::Fixtures | Surface::Provider, Stmt::ImportFrom(i)) if named_import(stmt) => {
                if !i
                    .names
                    .iter()
                    .all(|alias| bindings.insert(alias.name.as_str()))
                {
                    return None;
                }
                continue;
            }
            (Surface::Provider, Stmt::Assign(a)) if scalar(&a.value) => {
                let [Expr::Name(n)] = a.targets.as_slice() else {
                    return None;
                };
                n.id.as_str()
            }
            (_, Stmt::FunctionDef(f)) if plain(f) => {
                let name = f.name.as_str();
                let ok = match kind {
                    Surface::Tests => {
                        f.decorator_list.is_empty()
                            && f.body.iter().all(|stmt| match stmt {
                                Stmt::Pass(_) => true,
                                Stmt::Assert(a) => a.msg.is_none() && value(&a.test, false),
                                _ => false,
                            })
                    }
                    Surface::Fixtures => fixture_body(f),
                    Surface::Provider => {
                        f.decorator_list.is_empty()
                            && matches!(f.body.as_slice(), [Stmt::Return(ret)] if ret.value.as_deref().is_some_and(|expr| provider_value(expr, &bindings, f)))
                    }
                };
                if !ok {
                    return None;
                }
                name
            }
            _ => return None,
        };
        if name == "pytest"
            || name.starts_with("__")
            || name.starts_with("pytest_")
            || !bindings.insert(name)
        {
            return None;
        }
        definitions += 1;
    }
    match kind {
        Surface::Tests if tests.len() != definitions => None,
        Surface::Fixtures if fixtures.len() != definitions => None,
        _ => Some(kind),
    }
}
