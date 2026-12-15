//! Recognize ordinary Django startup in a conftest without excusing other calls.
//! Track the straight-line prefix in source order. A name alone is never proof.

use std::collections::{HashMap, HashSet};

use ruff_python_ast::{Expr, Stmt};

fn refers_to(names: &HashMap<String, String>, expr: &Expr, path: &str) -> bool {
    match expr {
        Expr::Name(n) => names.get(n.id.as_str()).is_some_and(|name| name == path),
        Expr::Attribute(a) => path.rsplit_once('.').is_some_and(|(parent, attr)| {
            attr == a.attr.as_str() && refers_to(names, &a.value, parent)
        }),
        _ => false,
    }
}

/// Return indices into the scanner's logical lines, not a set of trusted names.
/// Stop at control flow, rebinding or unknown execution. The normal scanner
/// still inspects all imports, fixtures, hooks and mutations in the module.
pub(super) fn verified(lines: &[(usize, String)]) -> HashSet<usize> {
    let mut names = HashMap::new();
    let mut verified = HashSet::new();
    'prefix: for (idx, (indent, line)) in lines.iter().enumerate() {
        if *indent != 0 {
            break;
        }
        let Ok(parsed) = ruff_python_parser::parse_module(line.trim()) else {
            break;
        };
        // Never exempt another statement sharing this logical line.
        let [stmt] = parsed.syntax().body.as_slice() else {
            break;
        };
        let (module, imports) = match stmt {
            Stmt::Import(i) if !i.is_lazy => (None, &i.names),
            Stmt::ImportFrom(i) if !i.is_lazy && i.level == 0 => (i.module.as_deref(), &i.names),
            Stmt::Expr(e) => {
                let Expr::Call(call) = e.value.as_ref() else {
                    if matches!(e.value.as_ref(), Expr::StringLiteral(_)) {
                        continue;
                    }
                    break;
                };
                let keywords = call.arguments.keywords.as_slice();
                let plain_setup = keywords.is_empty()
                    || matches!(keywords, [kw] if kw.arg.as_deref() == Some("set_prefix")
                        && matches!(kw.value, Expr::BooleanLiteral(_)));
                match call.arguments.args.as_slice() {
                    [] if plain_setup && refers_to(&names, &call.func, "django.setup") => {
                        verified.insert(idx);
                    }
                    [Expr::StringLiteral(_), Expr::StringLiteral(_)]
                        if keywords.is_empty()
                            && refers_to(&names, &call.func, "os.environ.setdefault") => {}
                    _ => break,
                }
                continue;
            }
            Stmt::Assign(a) => {
                let [Expr::Name(target)] = a.targets.as_slice() else {
                    break;
                };
                let name = target.id.as_str();
                // Plugin declarations have their own registration and shadowing
                // checks. A literal does not change the Django import bindings.
                if name == "pytest_plugins" && !names.contains_key(name) {
                    let items = match a.value.as_ref() {
                        Expr::Tuple(t) => &t.elts,
                        Expr::List(l) => &l.elts,
                        _ => break,
                    };
                    if items
                        .iter()
                        .all(|item| matches!(item, Expr::StringLiteral(_)))
                    {
                        names.insert(name.to_owned(), String::new());
                        continue;
                    }
                }
                if names.contains_key(name) || name.starts_with("__") || name.starts_with("pytest_")
                {
                    break;
                }
                match a.value.as_ref() {
                    Expr::Call(call)
                        if call.arguments.args.is_empty()
                            && call.arguments.keywords.is_empty()
                            && refers_to(
                                &names,
                                &call.func,
                                "django.contrib.auth.get_user_model",
                            ) =>
                    {
                        verified.insert(idx);
                    }
                    Expr::StringLiteral(_)
                    | Expr::NumberLiteral(_)
                    | Expr::BooleanLiteral(_)
                    | Expr::NoneLiteral(_) => {}
                    _ => break,
                }
                names.insert(name.to_owned(), String::new());
                continue;
            }
            _ => break,
        };
        for alias in imports {
            let name = alias.name.as_str();
            let (binding, path) = match module {
                Some(parent) => (name, format!("{parent}.{name}")),
                None if alias.asname.is_some() => (name, name.to_owned()),
                None => {
                    let root = name.split('.').next().unwrap_or(name);
                    (root, root.to_owned())
                }
            };
            let binding = alias.asname.as_deref().unwrap_or(binding);
            if binding == "*" || names.insert(binding.to_owned(), path).is_some() {
                break 'prefix;
            }
        }
    }
    verified
}
