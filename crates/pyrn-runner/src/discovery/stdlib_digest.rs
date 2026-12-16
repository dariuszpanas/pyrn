//! A digest returned by a stock hashlib constructor cannot itself be a
//! fixture. A method with the same name on an unknown object can be one.

use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{Expr, Stmt};

use super::{
    is_dynamic_stdlib_module, is_pure_stdlib_module_root, split_top_level_last_dot,
    split_trailing_call,
};

fn constructor(name: &str) -> bool {
    matches!(
        name,
        "new"
            | "md5"
            | "sha1"
            | "sha224"
            | "sha256"
            | "sha384"
            | "sha512"
            | "sha3_224"
            | "sha3_256"
            | "sha3_384"
            | "sha3_512"
            | "blake2b"
            | "blake2s"
    )
}

/// Keep the whole receiver for the regular startup analysis, including
/// nested calls and any dynamic arguments.
pub(super) fn receiver<'a>(expr: &'a str, module: &str) -> Option<&'a str> {
    let (method, "") = split_trailing_call(expr)? else {
        return None;
    };
    let (object, "digest" | "hexdigest") = split_top_level_last_dot(method)? else {
        return None;
    };
    let (callee, _) = split_trailing_call(object)?;
    let (root, name) = callee.split_once('.')?;
    (root == module && constructor(name)).then_some(object)
}

/// The module binding can be loaded only as the receiver of a constructor.
/// Reject alias escapes and writes, including loop targets and walruses.
struct Uses<'a> {
    name: &'a str,
    ambiguous: bool,
}

impl<'a> Visitor<'a> for Uses<'_> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::Import(_) | Stmt::ImportFrom(_) | Stmt::Try(_) | Stmt::Match(_) => {
                self.ambiguous = true;
            }
            Stmt::FunctionDef(f) if f.name.as_str() == self.name => self.ambiguous = true,
            Stmt::ClassDef(c) if c.name.as_str() == self.name => self.ambiguous = true,
            _ => visitor::walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Call(call) = expr
            && let Expr::Attribute(func) = call.func.as_ref()
            && constructor(func.attr.as_str())
            && matches!(func.value.as_ref(), Expr::Name(n) if n.id.as_str() == self.name)
        {
            self.visit_arguments(&call.arguments);
        } else if matches!(expr, Expr::Name(n) if n.id.as_str() == self.name) {
            self.ambiguous = true;
        } else {
            visitor::walk_expr(self, expr);
        }
    }
}

pub(super) fn unshadowed_module(
    content: &str,
    mut shadowed: impl FnMut(&str) -> bool,
) -> Option<String> {
    if !content.contains("hashlib") || !content.contains("digest") {
        return None;
    }
    let module = ruff_python_parser::parse_module(content).ok()?;
    let mut body = module.syntax().body.as_slice();
    if let [Stmt::Expr(doc), rest @ ..] = body
        && matches!(doc.value.as_ref(), Expr::StringLiteral(_))
    {
        body = rest;
    }
    let mut binding = None;
    while let [Stmt::Import(import), rest @ ..] = body {
        for alias in &import.names {
            let path = alias.name.as_str();
            let root = path.split('.').next()?;
            let name = alias.asname.as_deref().unwrap_or(root);
            if import.is_lazy
                || !is_pure_stdlib_module_root(root)
                || is_dynamic_stdlib_module(root)
                || shadowed(root)
                || binding == Some(name)
            {
                return None;
            }
            if path == "hashlib" && binding.replace(name).is_some() {
                return None;
            }
        }
        body = rest;
    }
    let name = binding?;
    let mut uses = Uses {
        name,
        ambiguous: false,
    };
    uses.visit_body(body);
    (!uses.ambiguous).then(|| name.to_owned())
}
