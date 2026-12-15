//! Narrow proof for computed constants in a package conftest. An otherwise opaque
//! factory call can only be discounted if both the call and its result are understood.

use std::collections::{HashMap, HashSet};

use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{
    Expr, ExprContext, FStringPartRef, InterpolatedStringElement, Operator, Stmt, StmtFunctionDef,
};

/// Bindings in source order. Never infer a type from an annotation or a method name alone.
#[derive(Default)]
struct Bindings<'a> {
    bound: HashSet<&'a str>,
    scalars: HashSet<&'a str>,
    helpers: HashMap<&'a str, usize>,
    os: bool,
    pytest: bool,
}

impl<'a> Bindings<'a> {
    // Functions look up globals at call time. Disallow shadowing even after definition.
    fn bind(&mut self, name: &'a str) -> bool {
        !matches!(name, "str" | "int" | "__builtins__" | "*") && self.bound.insert(name)
    }

    fn os_module(&self, expr: &Expr, params: &[&str]) -> bool {
        self.os && !params.contains(&"os") && matches!(expr, Expr::Name(n) if n.id.as_str() == "os")
    }

    fn environ(&self, expr: &Expr, params: &[&str]) -> bool {
        matches!(expr, Expr::Attribute(a)
            if a.attr.as_str() == "environ" && self.os_module(&a.value, params))
    }

    fn scalar(&self, expr: &Expr, params: &[&str], depth: usize) -> bool {
        if depth > 16 {
            return false;
        }
        let scalar = |arg: &Expr| self.scalar(arg, params, depth + 1);
        match expr {
            Expr::StringLiteral(_) | Expr::NumberLiteral(_) | Expr::BooleanLiteral(_) => true,
            Expr::Name(n) => {
                params.contains(&n.id.as_str()) || self.scalars.contains(n.id.as_str())
            }
            Expr::BinOp(op) => op.op == Operator::Add && scalar(&op.left) && scalar(&op.right),
            Expr::If(cond) => scalar(&cond.test) && scalar(&cond.body) && scalar(&cond.orelse),
            Expr::Subscript(sub) if self.environ(&sub.value, params) => {
                matches!(sub.slice.as_ref(), Expr::StringLiteral(_))
            }
            Expr::Subscript(sub) => {
                scalar(&sub.value)
                    && match sub.slice.as_ref() {
                        Expr::Slice(slice) => [
                            slice.lower.as_deref(),
                            slice.upper.as_deref(),
                            slice.step.as_deref(),
                        ]
                        .into_iter()
                        .flatten()
                        .all(|e| matches!(e, Expr::NumberLiteral(_))),
                        Expr::NumberLiteral(_) => true,
                        _ => false,
                    }
            }
            Expr::FString(s) => s.value.iter().all(|part| match part {
                FStringPartRef::Literal(_) => true,
                FStringPartRef::FString(f) => f.elements.iter().all(|el| match el {
                    InterpolatedStringElement::Literal(_) => true,
                    InterpolatedStringElement::Interpolation(i) => {
                        i.format_spec.is_none() && scalar(&i.expression)
                    }
                }),
            }),
            Expr::Call(call) if call.arguments.keywords.is_empty() => {
                let args = call.arguments.args.as_slice();
                match call.func.as_ref() {
                    Expr::Attribute(method) => {
                        let receiver = method.value.as_ref();
                        let env_read = match method.attr.as_str() {
                            "getenv" => self.os_module(receiver, params),
                            "get" => self.environ(receiver, params),
                            _ => false,
                        };
                        if env_read {
                            // A user-supplied default can itself be a fixture or arbitrary object.
                            return matches!(
                                args,
                                [Expr::StringLiteral(_)]
                                    | [Expr::StringLiteral(_), Expr::StringLiteral(_)]
                            );
                        }
                        matches!(
                            method.attr.as_str(),
                            "removeprefix"
                                | "removesuffix"
                                | "startswith"
                                | "endswith"
                                | "strip"
                                | "lower"
                                | "upper"
                                | "replace"
                        ) && scalar(receiver)
                            && args.iter().all(scalar)
                    }
                    Expr::Name(n) if !params.contains(&n.id.as_str()) => {
                        let name = n.id.as_str();
                        if matches!(name, "str" | "int") {
                            return args.len() == 1 && scalar(&args[0]);
                        }
                        self.helpers
                            .get(name)
                            .is_some_and(|&n| n == args.len() && args.iter().all(scalar))
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn fixture_decorator(&self, expr: &Expr) -> bool {
        let Expr::Attribute(attr) = expr else {
            return false;
        };
        self.pytest
            && attr.attr.as_str() == "fixture"
            && matches!(attr.value.as_ref(), Expr::Name(n) if n.id.as_str() == "pytest")
    }

    fn plain_signature(def: &StmtFunctionDef) -> bool {
        let annotation =
            |e: &Expr| matches!(e, Expr::Name(n) if matches!(n.id.as_str(), "int" | "str"));
        let params = &def.parameters;
        !def.is_async
            && def.type_params.is_none()
            && params.posonlyargs.is_empty()
            && params.kwonlyargs.is_empty()
            && params.vararg.is_none()
            && params.kwarg.is_none()
            && params.args.iter().all(|p| {
                p.default.is_none() && p.parameter.annotation.as_deref().is_none_or(annotation)
            })
            && def.returns.as_deref().is_none_or(annotation)
    }

    fn plain_helper(&self, def: &StmtFunctionDef) -> bool {
        let [Stmt::Return(ret)] = def.body.as_slice() else {
            return false;
        };
        let names: Vec<_> = def
            .parameters
            .args
            .iter()
            .map(|p| p.parameter.name.as_str())
            .collect();
        ret.value
            .as_deref()
            .is_some_and(|expr| self.scalar(expr, &names, 0))
    }
}

// The line-oriented caller identifies assignments by target. Remove ambiguous names
// even when a second write occurs inside a later conditional or unpacking assignment.
struct LaterWrites<'a>(&'a mut HashSet<String>);

impl<'a> Visitor<'a> for LaterWrites<'_> {
    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Name(n) = expr
            && n.ctx != ExprContext::Load
        {
            self.0.remove(n.id.as_str());
        }
        visitor::walk_expr(self, expr);
    }
}

pub(super) fn verified(content: &str) -> HashSet<String> {
    let Ok(parsed) = ruff_python_parser::parse_module(content) else {
        return HashSet::new();
    };
    let mut env = Bindings::default();
    // Only reason about a closed sequence at module startup. A callback in any
    // unverified statement could change globals before a later helper is called.
    let mut rest = parsed.syntax().body.as_slice();
    while let Some((stmt, tail)) = rest.split_first() {
        match stmt {
            Stmt::Import(import) if !import.is_lazy => {
                for alias in &import.names {
                    let module = alias.name.as_str();
                    let name = alias
                        .asname
                        .as_deref()
                        .unwrap_or_else(|| module.split('.').next().unwrap_or(module));
                    if !env.bind(name) {
                        return HashSet::new();
                    }
                    env.os |= name == "os" && module == "os";
                    env.pytest |= name == "pytest" && module == "pytest";
                }
            }
            Stmt::ImportFrom(import) if !import.is_lazy => {
                for alias in &import.names {
                    let name = alias.asname.as_deref().unwrap_or(alias.name.as_str());
                    if !env.bind(name) {
                        return HashSet::new();
                    }
                }
            }
            Stmt::FunctionDef(def)
                if Bindings::plain_signature(def) && env.bind(def.name.as_str()) =>
            {
                let name = def.name.as_str();
                match def.decorator_list.as_slice() {
                    [] => {
                        if env.plain_helper(def) {
                            env.helpers.insert(name, def.parameters.args.len());
                        }
                    }
                    [d] if env.fixture_decorator(&d.expression) => {}
                    _ => break,
                }
            }
            Stmt::Assign(assign) => {
                let [Expr::Name(n)] = assign.targets.as_slice() else {
                    break;
                };
                let name = n.id.as_str();
                if !env.bind(name) || !env.scalar(&assign.value, &[], 0) {
                    break;
                }
                env.scalars.insert(name);
            }
            Stmt::Expr(s) if matches!(s.value.as_ref(), Expr::StringLiteral(_)) => {}
            _ => break,
        }
        rest = tail;
    }
    let mut verified = env.scalars.into_iter().map(str::to_owned).collect();
    LaterWrites(&mut verified).visit_body(rest);
    verified
}
