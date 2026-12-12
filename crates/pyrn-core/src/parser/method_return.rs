//! Candidate digests only. A projection says nothing about whether the
//! decorator, a fixture, an introspector or a test observed the omitted code.
//! Cache admission needs independent runtime evidence for those obligations.

use std::collections::{BTreeMap, BTreeSet};

use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{Expr, Stmt, StmtClassDef, StmtFunctionDef};
use ruff_text_size::Ranged;

use super::{
    TopLevelProvenance, has_func_import_side_effects, hash_text, is_pure_eager_annotation,
    is_unshadowed_pure_builtin_type, is_valid_py_ident, suite_binds_ident_anywhere,
};

// Each projection hashes the whole file except one expression. Bound the
// aggregate work even on generated modules with thousands of methods.
const MAX_BYTES: usize = 128 * 1024;
const MAX_RETURNS: usize = 8;
const MAX_METHODS: usize = 64;

pub(super) fn collect(
    path: &str,
    bytes: &[u8],
    source: &str,
    suite: &[Stmt],
    provenance: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut projections = BTreeMap::new();
    if bytes.len() > MAX_BYTES
        || !provenance.is_module_origin("dataclasses", "dataclasses", Some(rebindings))
        || rebindings.contains("*")
        || source.as_bytes() != bytes
        || !matches!(
            super::detect_pep263_encoding(bytes),
            super::Pep263Encoding::DefaultUtf8 | super::Pep263Encoding::Utf8
        )
        || suite_binds_ident_anywhere(suite, "isinstance")
    {
        return projections;
    }
    let postponed = suite.iter().any(|stmt| {
        matches!(stmt, Stmt::ImportFrom(imp) if imp.level == 0
            && imp.module.as_deref() == Some("__future__")
            && imp.names.iter().any(|alias| alias.name.as_str() == "annotations"))
    });
    let mut methods_left = MAX_METHODS;
    let mut candidates = 0;
    for stmt in suite {
        let Stmt::ClassDef(class) = stmt else {
            continue;
        };
        if !simple_class(class, provenance, rebindings, postponed) {
            continue;
        }
        for member in &class.body {
            let Stmt::FunctionDef(method) = member else {
                continue;
            };
            if method.name.starts_with("__") {
                continue;
            }
            // Even a rejected conditional may require a module-wide check
            // for shadowed builtins. Bound unsuccessful probes as well.
            if methods_left == 0 {
                return BTreeMap::new();
            }
            methods_left -= 1;
            let Some((name, start, end)) =
                terminal_local(method, source, suite, provenance, rebindings)
            else {
                continue;
            };
            candidates += 1;
            if candidates > MAX_RETURNS {
                return BTreeMap::new();
            }
            // A receipt describes exactly one omitted return. Keep source order stable
            // even when an alphabetically earlier method follows the selected one.
            if !projections.is_empty() {
                continue;
            }
            let qualified = format!("{}.{}", class.name, method.name);
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"pyrn.method-return.v1\0");
            for part in [path, &qualified, name, &source[..start], &source[end..]] {
                hash_text(&mut hasher, part);
            }
            projections.insert(qualified, hasher.finalize().to_hex().to_string());
        }
    }
    projections
}

fn simple_class(
    class: &StmtClassDef,
    provenance: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
    postponed: bool,
) -> bool {
    let [decorator] = class.decorator_list.as_slice() else {
        return false;
    };
    let Expr::Call(call) = &decorator.expression else {
        return false;
    };
    let [slots] = call.arguments.keywords.as_ref() else {
        return false;
    };
    if !matches!(call.func.as_ref(), Expr::Attribute(attr)
        if attr.attr.as_str() == "dataclass"
        && matches!(attr.value.as_ref(), Expr::Name(root) if root.id.as_str() == "dataclasses"))
        || !provenance.is_import_available_at(&call.func)
        || !call.arguments.args.is_empty()
        || slots.arg.as_deref() != Some("slots")
        || !matches!(&slots.value, Expr::BooleanLiteral(flag) if flag.value)
        || !class.bases().is_empty()
        || !class.keywords().is_empty()
        || class.type_params.is_some()
        || provenance.binding_counts.get(class.name.as_str()) != Some(&1)
        || rebindings.contains(class.name.as_str())
    {
        return false;
    }
    let empty = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (index, member) in class.body.iter().enumerate() {
        let name = match member {
            Stmt::Expr(expr) if index == 0 && matches!(&*expr.value, Expr::StringLiteral(_)) => {
                continue;
            }
            Stmt::AnnAssign(field)
                if field.simple
                    && field.value.as_deref().is_none_or(|value| {
                        matches!(
                            value,
                            Expr::NoneLiteral(_)
                                | Expr::BooleanLiteral(_)
                                | Expr::NumberLiteral(_)
                                | Expr::StringLiteral(_)
                                | Expr::BytesLiteral(_)
                        )
                    })
                    && (postponed
                        || is_pure_eager_annotation(
                            &field.annotation,
                            provenance,
                            &empty,
                            rebindings,
                        )) =>
            {
                let Expr::Name(field) = field.target.as_ref() else {
                    return false;
                };
                if field.id.starts_with("__") {
                    return false;
                }
                field.id.as_str()
            }
            Stmt::FunctionDef(method)
                if !method.is_async
                    && (!method.name.starts_with("__") || method.name.as_str() == "__init__")
                    && method.decorator_list.is_empty()
                    && method.type_params.is_none()
                    && !has_func_import_side_effects(
                        method, postponed, provenance, &empty, rebindings,
                    ) =>
            {
                method.name.as_str()
            }
            _ => return false,
        };
        if !seen.insert(name) {
            return false;
        }
    }
    true
}

// Only the same local may appear as receiver, as the argument of a
// builtin type check and as the fallback. No nested calls or arguments
// supplied to the method itself. Its dispatch remains a runtime dependency
// whenever the enclosing function could be observed or executed.
fn operand<'a>(
    value: &'a Expr,
    suite: &[Stmt],
    provenance: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> Option<&'a str> {
    let condition = match value {
        Expr::Name(local) => return Some(local.id.as_str()),
        Expr::If(condition) => condition,
        _ => return None,
    };
    let (Expr::Call(call), Expr::Call(guard), Expr::Name(local)) = (
        condition.body.as_ref(),
        condition.test.as_ref(),
        condition.orelse.as_ref(),
    ) else {
        return None;
    };
    let Expr::Attribute(attr) = call.func.as_ref() else {
        return None;
    };
    let [Expr::Name(checked), Expr::Name(ty)] = guard.arguments.args.as_slice() else {
        return None;
    };
    let kind = ty.id.as_str();
    if !matches!(attr.value.as_ref(), Expr::Name(receiver) if receiver.id == local.id)
        || attr.attr.as_str().starts_with("__")
        || !call.arguments.args.is_empty()
        || !call.arguments.keywords.is_empty()
        || !matches!(guard.func.as_ref(), Expr::Name(name) if name.id.as_str() == "isinstance")
        || !guard.arguments.keywords.is_empty()
        || checked.id != local.id
        || !is_unshadowed_pure_builtin_type(kind, provenance, rebindings)
        || suite_binds_ident_anywhere(suite, kind)
    {
        return None;
    }
    Some(local.id.as_str())
}

// Keep the enclosing scope invariant. A bare return operand must already
// belong to this frame. No new binding, constant, cell or suspension point
// can be introduced by the alternative expression.
fn terminal_local<'a>(
    method: &'a StmtFunctionDef,
    source: &str,
    suite: &[Stmt],
    provenance: &TopLevelProvenance,
    rebindings: &BTreeSet<String>,
) -> Option<(&'a str, usize, usize)> {
    let Stmt::Return(ret) = method.body.last()? else {
        return None;
    };
    let value = ret.value.as_deref()?;
    let start = value.start().to_usize();
    let end = value.end().to_usize();
    let stmt = ret.start().to_usize();
    if value.end() != ret.end()
        || !source[..stmt]
            .rsplit('\n')
            .next()?
            .bytes()
            .all(|c| matches!(c, b' ' | b'\t'))
        || &source[stmt..start] != "return "
        || !source[end..]
            .split('\n')
            .next()?
            .bytes()
            .all(|c| matches!(c, b' ' | b'\t' | b'\r'))
    {
        return None;
    }

    // AST ranges alone do not rule out continuation lines and comments.
    let text = &source[start..end];
    if !text.is_ascii()
        || text.contains(['#', '\\', '\r', '\n', ';'])
        || text.starts_with('(')
        || text.ends_with(')')
    {
        return None;
    }
    let name = operand(value, suite, provenance, rebindings)?;
    let parameters = &method.parameters;
    let argument = parameters
        .args
        .iter()
        .chain(&parameters.posonlyargs)
        .chain(&parameters.kwonlyargs)
        .any(|p| p.parameter.name.as_str() == name);
    let assigned = method.body.iter().any(|stmt| {
        matches!(stmt, Stmt::Assign(a) if matches!(a.targets.as_slice(), [Expr::Name(target)] if target.id.as_str() == name))
    });
    if !is_valid_py_ident(name) || name.starts_with("__") || !(argument || assigned) {
        return None;
    }
    let mut shape = BodyHazard(false);
    shape.visit_body(&method.body);
    (!shape.0).then_some((name, start, end))
}

struct BodyHazard(bool);

impl<'a> Visitor<'a> for BodyHazard {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        if matches!(
            stmt,
            Stmt::ClassDef(_)
                | Stmt::FunctionDef(_)
                | Stmt::TypeAlias(_)
                | Stmt::Global(_)
                | Stmt::Nonlocal(_)
        ) {
            self.0 = true;
        } else if !self.0 {
            visitor::walk_stmt(self, stmt);
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if matches!(
            expr,
            Expr::Yield(_)
                | Expr::YieldFrom(_)
                | Expr::Await(_)
                | Expr::Lambda(_)
                | Expr::Generator(_)
                | Expr::ListComp(_)
                | Expr::DictComp(_)
                | Expr::SetComp(_)
                | Expr::Named(_)
        ) || matches!(expr, Expr::Name(n) if matches!(n.id.as_str(), "__class__" | "super"))
        {
            self.0 = true;
        } else if !self.0 {
            visitor::walk_expr(self, expr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PyrnConfig, parse_python_file};

    const SOURCE: &str = r#"from __future__ import annotations
import dataclasses

@dataclasses.dataclass(slots=True)
class Lookup:
    """Class contract."""
    path: list[str]

    def __init__(self, key: str, *keys: str):
        self.path = [key, *keys]

    def search(self, data: dict):
        """Lookup contract."""
        v = data
        for key in self.path:
            # original
            try:
                v = v[key]
            except (KeyError, TypeError):
                return None
        return v

    def observer(self, value):
        return value
"#;
    const CHANGED: &str = "return v.upper() if isinstance(v, str) else v";

    fn projections(source: &str) -> BTreeMap<String, String> {
        parse_python_file("provider.py", source.as_bytes(), "", &PyrnConfig::default())
            .method_returns
    }

    #[test]
    fn method_returns_preserve_all_other_source_bytes() {
        let before = projections(SOURCE);
        let after = projections(&SOURCE.replace("return v\n", &format!("{CHANGED}\n")));
        assert_eq!(before.len(), 1);
        for other in [
            "v.bit_length() if isinstance(v, int) else v",
            "v.copy() if isinstance( v,dict ) else v",
        ] {
            let edited = projections(&SOURCE.replace("return v\n", &format!("return {other}\n")));
            assert_eq!(before["Lookup.search"], edited["Lookup.search"]);
        }
        assert_eq!(before["Lookup.search"], after["Lookup.search"]);
        assert!(!after.contains_key("Lookup.observer"));
        for (old, new) in [
            ("# original", "# modified"),
            ("Class contract", "Class metadata"),
            ("Lookup contract", "Lookup metadata"),
            ("key: str", "key: int"),
            ("return None", "return False"),
            (
                "return value",
                "return value.lower() if isinstance(value, str) else value",
            ),
            ("return v\n", "return v  \n"),
            ("def search", "\n    def search"),
            ("\n", "\r\n"),
        ] {
            let altered = projections(&SOURCE.replace(old, new));
            assert_ne!(
                before["Lookup.search"], altered["Lookup.search"],
                "{old} -> {new}"
            );
        }
        let other = parse_python_file("other.py", SOURCE.as_bytes(), "", &PyrnConfig::default());
        assert_ne!(
            before["Lookup.search"],
            other.method_returns["Lookup.search"]
        );
    }

    #[test]
    fn method_returns_reject_unproved_shapes() {
        for replacement in [
            "return (v)",
            "return \\\n            v",
            "return v; pass",
            "return v # extra",
            "return v.encode()",
            "return v.__repr__() if isinstance(v, dict) else v",
            "return v.copy(data) if isinstance(v, dict) else v",
            "return v.copy(a=1) if isinstance(v, dict) else v",
            "return v.copy() if isinstance(v, dict, data) else v",
            "return v.copy() if isinstance(v, Custom) else v",
            "return v.data.copy() if isinstance(v, dict) else v",
            "return data.copy() if isinstance(v, dict) else v",
            "return v.copy() if custom(v, dict) else v",
            "return v.copy() if isinstance(v, dict) else data",
            "return eval(v)",
            "return v.upper() if isinstance(data, str) else v",
            "return (v := data)",
            "return __class__",
            "return super()",
            "return (yield v)",
            "return lambda: v",
            "return [i for i in v]",
            "yield v\n        return v",
            "def nested(): return v\n        return v",
        ] {
            let source = SOURCE.replace("return v\n", &format!("{replacement}\n"));
            assert!(
                !projections(&source).contains_key("Lookup.search"),
                "{replacement}"
            );
        }
        assert!(projections(&SOURCE.replace("def search", "def __repr__")).is_empty());
        for shadowed in ["isinstance", "str"] {
            let source = SOURCE
                .replace("return v\n", &format!("{CHANGED}\n"))
                .replace(
                    "v = data",
                    &format!("{shadowed} = custom\n        v = data"),
                );
            assert!(
                !projections(&source).contains_key("Lookup.search"),
                "{shadowed}"
            );
        }
        for (old, new) in [
            ("slots=True", "slots=False"),
            (
                "import dataclasses",
                "import dataclasses\ndataclasses.dataclass = wrapper",
            ),
            ("@dataclasses.dataclass", "@other.dataclass"),
            ("class Lookup:", "class Lookup(Base):"),
            ("path: list[str]", "path: list[str] = Descriptor()"),
            ("def search", "@observer\n    def search"),
            ("def search", "async def search"),
            ("data: dict", "data: dict = build()"),
            ("v = data", "global v\n        v = data"),
        ] {
            assert!(
                !projections(&SOURCE.replace(old, new)).contains_key("Lookup.search"),
                "{new}"
            );
        }
    }

    #[test]
    fn method_returns_keep_the_first_shape_in_source_order() {
        let two = format!("{SOURCE}\n    def another(self, arg):\n        return arg\n");
        let selected = projections(&two);
        assert_eq!(selected.len(), 1);
        assert!(selected.contains_key("Lookup.search"));
        assert_ne!(
            selected,
            projections(&two.replace(
                "return arg",
                "return arg.upper() if isinstance(arg, str) else arg"
            ))
        );
    }

    #[test]
    fn method_returns_bound_work_and_discard_missing_evidence() {
        let mut source = SOURCE.to_owned();
        for i in 0..MAX_RETURNS {
            source.push_str(&format!(
                "\n    def lookup{i}(self, arg):\n        return arg\n"
            ));
        }
        assert!(projections(&source).is_empty());
        assert!(projections(&format!("{SOURCE}#{}", "a".repeat(MAX_BYTES))).is_empty());
        assert!(projections(&format!("{SOURCE}if (\n")).is_empty());
        assert!(projections(&format!("# coding: latin-1\n{SOURCE}")).is_empty());
        let parsed =
            parse_python_file("provider.py", SOURCE.as_bytes(), "", &PyrnConfig::default());
        let json = serde_json::to_value(&parsed).unwrap();
        assert!(json.get("method_returns").is_none());
        let restored: super::super::ParsedPyFile = serde_json::from_value(json).unwrap();
        assert!(restored.method_returns.is_empty());
    }
}
