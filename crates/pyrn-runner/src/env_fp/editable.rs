//! An editable finder can expose modules without a sys.path entry.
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
    if let Some(module) = filename.strip_suffix(".pth")
        && let Some(project) = module.strip_prefix("_editable_impl_")
    {
        return hatch_checkout(site, project, module, text, repo);
    }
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
    checkout_distribution(&info, "setuptools", repo)?;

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
            Stmt::Assign(a) if matches!(a.targets.as_slice(), [Expr::Name(n)] if n.id.as_str() == "PATH_PLACEHOLDER") =>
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

fn checkout_distribution(info: &Path, backend: &str, repo: &RepoIndexCache<'_>) -> Option<()> {
    let generator = format!("Generator: {backend} ");
    let wheel = fs::read_to_string(info.join("WHEEL")).ok()?;
    let meta: serde_json::Value =
        serde_json::from_slice(&fs::read(info.join("direct_url.json")).ok()?).ok()?;
    let root = decode_file_url(meta["url"].as_str()?)?;
    (wheel.lines().any(|line| line.starts_with(&generator))
        && meta["dir_info"]["editable"] == true
        && meta.get("subdirectory").is_none()
        && root.is_absolute()
        && clean_canonical_path(fs::canonicalize(root).ok()?) == repo.project_canon)
        .then_some(())
}

fn source(path: &Path) -> Option<String> {
    let stat = fs::symlink_metadata(path).ok()?;
    if !stat.is_file() || stat.len() > 64 * 1024 {
        return None;
    }
    fs::read_to_string(path).ok()
}

// Hatch's exact mode installs a module containing only a redirector import,
// an install call and one or more literal package initializers. A project
// with a similar distribution name must not vouch for another mapping.
fn hatch_checkout(
    site: &Path,
    project: &str,
    module: &str,
    text: &str,
    repo: &mut RepoIndexCache<'_>,
) -> Option<()> {
    if !is_safe_ascii_ident(project)
        || text.trim_end() != format!("import {module}")
        || site.join(module).try_exists().ok()?
    {
        return None;
    }
    let prefix = format!("{project}-");
    let mut info = None;
    for entry in fs::read_dir(site).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name = name.to_str()?;
        if name.starts_with(&prefix)
            && name.ends_with(".dist-info")
            && info.replace(entry.path()).is_some()
        {
            return None;
        }
    }
    checkout_distribution(&info?, "hatchling", repo)?;
    let parsed =
        ruff_python_parser::parse_module(&source(&site.join(format!("{module}.py")))?).ok()?;
    let [Stmt::ImportFrom(import), Stmt::Expr(install), mappings @ ..] =
        parsed.syntax().body.as_slice()
    else {
        return None;
    };
    if import.level != 0
        || import.module.as_deref() != Some("editables.redirector")
        || !matches!(import.names.as_slice(), [alias] if alias.name.as_str() == "RedirectingFinder" && alias.asname.as_deref() == Some("F"))
        || !finder_call(&install.value, "install")?.is_empty()
        || mappings.is_empty()
    {
        return None;
    }
    let mut seen = std::collections::BTreeSet::new();
    for stmt in mappings {
        let Stmt::Expr(expr) = stmt else { return None };
        let [name, target] = finder_call(&expr.value, "map_module")? else {
            return None;
        };
        let name = literal(name)?;
        let init = Path::new(literal(target)?);
        if init.file_name()? != "__init__.py"
            || !seen.insert(name.to_ascii_lowercase())
            || name.eq_ignore_ascii_case("editables")
        {
            return None;
        }
        checkout_package(repo, name, init.parent()?)?;
    }
    redirector(site)
}

fn finder_call<'a>(expr: &'a Expr, method: &str) -> Option<&'a [Expr]> {
    let Expr::Call(call) = expr else { return None };
    let Expr::Attribute(attr) = &*call.func else {
        return None;
    };
    (attr.attr.as_str() == method
        && matches!(&*attr.value, Expr::Name(n) if n.id.as_str() == "F")
        && call.arguments.keywords.is_empty())
    .then_some(&call.arguments.args)
}

// Verify the imported helper as well as the generated bootstrap. Distribution
// metadata alone cannot prove that startup executed the expected Python code.
fn redirector(site: &Path) -> Option<()> {
    let package = site.join("editables");
    if !fs::symlink_metadata(&package).ok()?.is_dir()
        || package.join("redirector").try_exists().ok()?
    {
        return None;
    }
    for entry in fs::read_dir(&package).ok()? {
        let name = entry.ok()?.file_name().to_str()?.to_ascii_lowercase();
        if (name.starts_with("redirector.") || name.starts_with("__init__."))
            && super::is_native_shared_lib(&name)
        {
            return None;
        }
    }
    for (name, finder) in [("__init__.py", false), ("redirector.py", true)] {
        let parsed = ruff_python_parser::parse_module(&source(&package.join(name))?).ok()?;
        let mut visitor = Redirector {
            finder,
            registered: false,
            unknown: false,
        };
        visitor.visit_body(&parsed.syntax().body);
        if visitor.unknown || visitor.registered != finder {
            return None;
        }
    }
    Some(())
}

struct Redirector {
    finder: bool,
    registered: bool,
    unknown: bool,
}

fn is_reference(expr: &Expr, name: &str) -> bool {
    match name.rsplit_once('.') {
        Some((base, attr)) => matches!(expr, Expr::Attribute(a)
            if a.attr.as_str() == attr && is_reference(&a.value, base)),
        None => matches!(expr, Expr::Name(n) if n.id.as_str() == name),
    }
}

fn redirect_index(expr: &Expr, index: &str) -> bool {
    matches!(expr, Expr::Subscript(s)
        if is_reference(&s.value, "cls._redirections") && is_reference(&s.slice, index))
}

fn redirect_assignment(target: &Expr, value: &Expr) -> bool {
    if let Expr::Name(n) = target {
        match n.id.as_str() {
            "_redirections" => matches!(value, Expr::Dict(d) if d.items.is_empty()),
            "redir" => redirect_index(value, "fullname"),
            "spec" => matches!(value, Expr::Call(_)),
            "ModulePath" => matches!(value, Expr::Subscript(_)),
            _ => false,
        }
    } else {
        redirect_index(target, "name") && matches!(value, Expr::Name(n) if n.id.as_str() == "path")
    }
}

impl<'a> Visitor<'a> for Redirector {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        let ok = match stmt {
            Stmt::Import(i) => i.names.iter().all(|a| {
                a.asname.is_none()
                    && matches!(
                        a.name.as_str(),
                        "sys"
                            | "os"
                            | "re"
                            | "importlib.abc"
                            | "importlib.machinery"
                            | "importlib.util"
                    )
            }),
            Stmt::ImportFrom(i) => {
                i.level == 0
                    && matches!(i.module.as_deref(), Some("pathlib" | "typing" | "types"))
                    && i.names
                        .iter()
                        .all(|a| a.asname.is_none() && a.name.as_str() != "*")
            }
            Stmt::ClassDef(c) => {
                let extends = |base| {
                    c.arguments.as_ref().is_some_and(|args| {
                        args.keywords.is_empty()
                            && matches!(args.args.as_ref(), [arg] if is_reference(arg, base))
                    })
                };
                c.decorator_list.is_empty()
                    && c.type_params.is_none()
                    && match c.name.as_str() {
                        "RedirectingFinder" => {
                            self.finder && extends("importlib.abc.MetaPathFinder")
                        }
                        "EditableProject" => !self.finder && c.arguments.is_none(),
                        "EditableException" => !self.finder && extends("Exception"),
                        _ => false,
                    }
            }
            Stmt::FunctionDef(f) if !self.finder => {
                // Build-time methods aren't invoked by the redirector. Their
                // decorators, defaults and annotations still run at import.
                self.visit_parameters(&f.parameters);
                if let Some(ret) = f.returns.as_deref() {
                    self.visit_expr(ret);
                }
                self.unknown |= f.type_params.is_some()
                    || (f.name.starts_with("__") && f.name.as_str() != "__init__")
                    || f.name.as_str() == "property"
                    || f.decorator_list.iter().any(|d| {
                        !is_reference(&d.expression, "property")
                            && !is_reference(&d.expression, "map_method.setter")
                    });
                return;
            }
            Stmt::FunctionDef(f) => {
                matches!(
                    f.name.as_str(),
                    "install" | "find_spec" | "map_module" | "invalidate_caches"
                ) && matches!(f.decorator_list.as_slice(), [d] if matches!(&d.expression, Expr::Name(n) if n.id.as_str() == "classmethod"))
            }
            Stmt::Assign(a) if self.finder => {
                matches!(a.targets.as_slice(), [target] if redirect_assignment(target, &a.value))
            }
            Stmt::AnnAssign(a) if self.finder => a
                .value
                .as_deref()
                .is_some_and(|v| redirect_assignment(&a.target, v)),
            // Package constants must be data. A subscript can execute a
            // build helper through __class_getitem__ before tracing starts.
            Stmt::Assign(a) => match (a.targets.as_slice(), &*a.value) {
                ([Expr::Name(n)], Expr::StringLiteral(_)) => {
                    matches!(n.id.as_str(), "__version__" | "SELF_REPLACER")
                }
                ([Expr::Name(n)], Expr::Tuple(t)) => {
                    n.id.as_str() == "__all__"
                        && t.elts.iter().all(|v| matches!(v, Expr::StringLiteral(_)))
                }
                _ => false,
            },
            Stmt::Pass(_) | Stmt::Expr(_) => true,
            Stmt::Return(_) | Stmt::If(_) | Stmt::Try(_) => self.finder,
            _ => false,
        };
        if ok {
            visitor::walk_stmt(self, stmt);
        } else {
            self.unknown = true;
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        let ok = match expr {
            Expr::Call(call) if self.finder && call.arguments.keywords.is_empty() => {
                let Expr::Attribute(a) = &*call.func else {
                    self.unknown = true;
                    return;
                };
                match (a.attr.as_str(), call.arguments.args.as_slice()) {
                    ("append", [Expr::Name(n)])
                        if n.id.as_str() == "cls" && is_reference(&a.value, "sys.meta_path") =>
                    {
                        self.registered = true;
                        true
                    }
                    ("spec_from_file_location", [Expr::Name(n), Expr::Name(p)]) => {
                        is_reference(&a.value, "importlib.util")
                            && n.id.as_str() == "fullname"
                            && p.id.as_str() == "redir"
                    }
                    _ => false,
                }
            }
            Expr::Name(n) if n.ctx == ruff_python_ast::ExprContext::Store => matches!(
                n.id.as_str(),
                "__version__"
                    | "__all__"
                    | "SELF_REPLACER"
                    | "ModulePath"
                    | "_redirections"
                    | "redir"
                    | "spec"
            ),
            Expr::Attribute(a) => matches!(
                a.attr.as_str(),
                "PathLike"
                    | "abc"
                    | "MetaPathFinder"
                    | "machinery"
                    | "ModuleSpec"
                    | "util"
                    | "spec_from_file_location"
                    | "meta_path"
                    | "append"
                    | "_redirections"
            ),
            Expr::StringLiteral(s) => !self.finder || s.value.to_str() == ".",
            Expr::Subscript(s) => {
                matches!(&*s.value, Expr::Name(n) if matches!(n.id.as_str(),
                    "Dict" | "Iterable" | "List" | "Optional" | "Sequence" | "Tuple" | "Union"))
                    || (self.finder
                        && (redirect_index(expr, "fullname") || redirect_index(expr, "name")))
            }
            Expr::Name(_)
            | Expr::NoneLiteral(_)
            | Expr::Tuple(_)
            | Expr::Compare(_)
            | Expr::Dict(_) => true,
            _ => false,
        };
        if ok {
            visitor::walk_expr(self, expr);
        } else {
            self.unknown = true;
        }
    }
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
        if !matches!(&*list.value, Expr::Name(n) if n.id.as_str() == "sys")
            || !call.arguments.keywords.is_empty()
        {
            return false;
        }
        match (list.attr.as_str(), call.arguments.args.as_slice()) {
            ("meta_path", [Expr::Name(n)]) if n.id.as_str() == "_EditableFinder" => {
                self.registered = true;
                true
            }
            ("path", [Expr::Name(n)]) => n.id.as_str() == "PATH_PLACEHOLDER",
            ("path_hooks", [Expr::Attribute(a)]) => {
                a.attr.as_str() == "_path_hook"
                    && matches!(&*a.value, Expr::Name(n) if n.id.as_str() == "_EditableNamespaceFinder")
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
                ) && f.decorator_list.iter().all(
                    |d| matches!(&d.expression, Expr::Name(n) if n.id.as_str() == "classmethod"),
                )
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
