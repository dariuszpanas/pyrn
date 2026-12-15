//! A setuptools editable finder can expose modules without a sys.path entry.
//! Keep the startup fingerprint broad unless the generated hook only registers
//! packages the dependency graph already covers.
use super::{RepoIndexCache, clean_canonical_path, decode_file_url, is_safe_ascii_ident};
use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{Expr, ExprCall, Stmt};
use std::fs;
use std::path::Path;

pub(super) fn checkout_finder(
    site: &Path,
    filename: &str,
    text: &str,
    repo: &mut RepoIndexCache<'_>,
) -> Option<()> {
    let dist = filename
        .strip_prefix("__editable__.")?
        .strip_suffix(".pth")?;
    let module = format!("__editable___{}_finder", dist.replace(['.', '-'], "_"));
    if !is_safe_ascii_ident(&module)
        || text.trim_end() != format!("import {module}; {module}.install()")
        || site.join(&module).exists()
    {
        return None;
    }

    // Require the matching installed distribution. An unrelated editable
    // direct URL in the same environment cannot vouch for this finder.
    let info = site.join(format!("{dist}.dist-info"));
    let wheel = fs::read_to_string(info.join("WHEEL")).ok()?;
    let meta: serde_json::Value =
        serde_json::from_slice(&fs::read(info.join("direct_url.json")).ok()?).ok()?;
    let root = decode_file_url(meta["url"].as_str()?)?;
    if !wheel
        .lines()
        .any(|line| line.starts_with("Generator: setuptools "))
        || meta["dir_info"]["editable"] != true
        || meta.get("subdirectory").is_some()
        || !root.is_absolute()
        || clean_canonical_path(fs::canonicalize(root).ok()?) != repo.project_canon
    {
        return None;
    }

    let file = site.join(format!("{module}.py"));
    let stat = fs::symlink_metadata(&file).ok()?;
    if !stat.is_file() || stat.len() > 64 * 1024 {
        return None;
    }
    let source = fs::read_to_string(file).ok()?;
    let parsed = ruff_python_parser::parse_module(&source).ok()?;
    let mut operations = Operations::default();
    let (mut mapping, mut namespaces, mut finder, mut installer) = (false, false, false, false);
    for stmt in &parsed.syntax().body {
        match stmt {
            Stmt::Import(i)
                if i.names
                    .iter()
                    .all(|n| n.name.as_str() == "sys" && n.asname.is_none()) => {}
            Stmt::ImportFrom(i)
                if i.level == 0
                    && i.names.iter().all(|n| {
                        let key = (
                            i.module.as_deref().unwrap_or(""),
                            n.name.as_str(),
                            n.asname.as_deref(),
                        );
                        matches!(
                            key,
                            ("__future__", "annotations", None)
                                | ("importlib.machinery", "ModuleSpec" | "PathFinder", None)
                                | (
                                    "importlib.machinery",
                                    "all_suffixes",
                                    Some("module_suffixes")
                                )
                                | ("importlib.util", "spec_from_file_location", None)
                                | ("itertools", "chain", None)
                                | ("pathlib", "Path", None)
                        )
                    }) => {}
            Stmt::AnnAssign(a) => {
                let (Expr::Name(key), Expr::Dict(dict)) = (&*a.target, a.value.as_deref()?) else {
                    return None;
                };
                operations.visit_expr(&a.annotation);
                match key.id.as_str() {
                    "MAPPING" if !mapping && !dict.items.is_empty() => {
                        for entry in &dict.items {
                            let name = literal(entry.key.as_ref()?)?;
                            checkout_package(repo, name, Path::new(literal(&entry.value)?))?;
                        }
                        mapping = true;
                    }
                    "NAMESPACES" if !namespaces && dict.items.is_empty() => namespaces = true,
                    _ => return None,
                }
            }
            Stmt::Assign(a) if matches!(a.targets.as_slice(), [Expr::Name(n)] if n.id == "PATH_PLACEHOLDER") =>
            {
                let Expr::BinOp(b) = &*a.value else {
                    return None;
                };
                if b.op != ruff_python_ast::Operator::Add
                    || literal(&b.left)? != format!("__editable__.{dist}.finder")
                    || literal(&b.right)? != ".__path_hook__"
                {
                    return None;
                }
            }
            Stmt::ClassDef(c)
                if c.arguments.is_none()
                    && c.decorator_list.is_empty()
                    && matches!(
                        c.name.as_str(),
                        "_EditableFinder" | "_EditableNamespaceFinder"
                    ) =>
            {
                finder |= c.name.as_str() == "_EditableFinder";
                operations.visit_body(&c.body);
            }
            Stmt::FunctionDef(f) if f.name.as_str() == "install" && !installer => {
                operations.visit_stmt(stmt);
                installer = true;
            }
            _ => return None,
        }
    }
    (mapping && namespaces && finder && installer && operations.registered && !operations.unknown)
        .then_some(())
}

fn literal(expr: &Expr) -> Option<&str> {
    let Expr::StringLiteral(s) = expr else {
        return None;
    };
    Some(s.value.to_str())
}

fn checkout_package(repo: &mut RepoIndexCache<'_>, name: &str, path: &Path) -> Option<()> {
    let relative = path.strip_prefix(repo.project_canon).ok()?;
    let init = path.join("__init__.py");
    if !is_safe_ascii_ident(name)
        || matches!(
            name.to_ascii_lowercase().as_str(),
            "sitecustomize" | "usercustomize" | "pytest" | "_pytest" | "pluggy"
        )
        || relative.file_name()?.to_str()? != name
        || !repo.is_known_source_root(relative.parent()?.to_str()?)
        || clean_canonical_path(fs::canonicalize(&init).ok()?) != init
    {
        return None;
    }
    let file = relative.join("__init__.py");
    repo.indexed_py_files()?
        .contains(&file.to_str()?.replace('\\', "/"))
        .then_some(())
}

// Reject extra operations even inside a method. find_spec may be called for
// startup imports before the worker can observe file and environment reads.
#[derive(Default)]
struct Operations {
    registered: bool,
    unknown: bool,
}

impl Operations {
    fn helper(name: &str) -> bool {
        matches!(
            name,
            "any" | "chain" | "Path" | "ModuleSpec" | "spec_from_file_location" | "module_suffixes"
        )
    }

    fn call(&mut self, call: &ExprCall) -> bool {
        let func = &*call.func;
        if let Expr::Name(n) = func {
            return Self::helper(&n.id);
        }
        let Expr::Attribute(attr) = func else {
            return false;
        };
        if attr.attr.as_str() != "append" {
            return matches!(
                attr.attr.as_str(),
                "exists" | "with_suffix" | "rpartition" | "_find_spec" | "find_spec" | "_paths"
            );
        }
        let Expr::Attribute(list) = &*attr.value else {
            return false;
        };
        if !matches!(&*list.value, Expr::Name(n) if n.id == "sys")
            || !call.arguments.keywords.is_empty()
        {
            return false;
        }
        match (list.attr.as_str(), call.arguments.args.as_slice()) {
            ("meta_path", [Expr::Name(n)]) if n.id == "_EditableFinder" => {
                self.registered = true;
                true
            }
            ("path", [Expr::Name(n)]) => n.id == "PATH_PLACEHOLDER",
            ("path_hooks", [Expr::Attribute(a)]) => {
                a.attr.as_str() == "_path_hook"
                    && matches!(&*a.value, Expr::Name(n) if n.id == "_EditableNamespaceFinder")
            }
            _ => false,
        }
    }
}

impl<'a> Visitor<'a> for Operations {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        let supported = match stmt {
            Stmt::FunctionDef(f) => {
                matches!(
                    f.name.as_str(),
                    "install"
                        | "find_spec"
                        | "_find_spec"
                        | "_path_hook"
                        | "_paths"
                        | "find_module"
                ) && f
                    .decorator_list
                    .iter()
                    .all(|d| matches!(&d.expression, Expr::Name(n) if n.id == "classmethod"))
            }
            Stmt::Assign(a) => {
                matches!(a.targets.as_slice(), [Expr::Name(_) | Expr::Tuple(_)])
                    || matches!(a.targets.as_slice(), [Expr::Attribute(a)] if a.attr.as_str() == "submodule_search_locations")
            }
            Stmt::If(_) | Stmt::For(_) | Stmt::Return(_) | Stmt::Raise(_) | Stmt::Expr(_) => true,
            _ => false,
        };
        if supported {
            visitor::walk_stmt(self, stmt);
        } else {
            self.unknown = true;
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        let supported = match expr {
            Expr::Call(call) => self.call(call),
            Expr::Name(n) if matches!(n.ctx, ruff_python_ast::ExprContext::Store) => {
                !Self::helper(&n.id)
                    && !matches!(
                        n.id.as_str(),
                        "sys" | "MAPPING" | "NAMESPACES" | "PATH_PLACEHOLDER"
                    )
            }
            Expr::Attribute(a) => matches!(
                a.attr.as_str(),
                "path"
                    | "path_hooks"
                    | "meta_path"
                    | "append"
                    | "find_spec"
                    | "_find_spec"
                    | "with_suffix"
                    | "exists"
                    | "rpartition"
                    | "_path_hook"
                    | "_paths"
                    | "submodule_search_locations"
            ),
            Expr::StringLiteral(s) => matches!(s.value.to_str(), "." | "__init__.py"),
            Expr::Named(_) | Expr::Lambda(_) | Expr::FString(_) => false,
            _ => true,
        };
        if supported {
            visitor::walk_expr(self, expr);
        } else {
            self.unknown = true;
        }
    }
}
