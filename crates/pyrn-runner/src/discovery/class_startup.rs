//! A class declaration can execute arbitrary code through its bases, decorators,
//! annotations or body. Recognize closed declaration-only modules before treating
//! an imported base as a possible source of pytest plugin registration.

use std::collections::HashSet;
use std::path::Path;

use ruff_python_ast::{Expr, Stmt, StmtClassDef};

use super::{
    FixtureScanCtx, build_base_module_search_roots, inert_package_initializers,
    is_known_non_fixture_module_root, is_module_hook_name, is_pytest_plugin_binding,
    probe_module_under_base, resolve_module_file_with_cache,
};

fn without_docstring(body: &[Stmt]) -> &[Stmt] {
    match body {
        [Stmt::Expr(doc), rest @ ..] if matches!(doc.value.as_ref(), Expr::StringLiteral(_)) => {
            rest
        }
        _ => body,
    }
}

fn plain_name(name: &str) -> bool {
    !name.starts_with("__")
        && !is_module_hook_name(name)
        && !is_pytest_plugin_binding(name)
        && !matches!(
            name,
            "int"
                | "str"
                | "float"
                | "bytes"
                | "bool"
                | "object"
                | "DeclarativeBase"
                | "Mapped"
                | "mapped_column"
        )
}

fn class_decl(stmt: &Stmt) -> Option<&StmtClassDef> {
    let Stmt::ClassDef(class) = stmt else {
        return None;
    };
    (plain_name(class.name.as_str())
        && class.decorator_list.is_empty()
        && class.type_params.is_none()
        && class.keywords().is_empty())
    .then_some(class)
}

fn empty(stmt: &Stmt) -> bool {
    matches!(stmt, Stmt::Pass(_))
        || matches!(stmt, Stmt::Expr(e) if matches!(e.value.as_ref(), Expr::EllipsisLiteral(_)))
}

fn plain_member(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Assign(a) => {
            matches!(a.targets.as_slice(), [Expr::Name(n)] if plain_name(n.id.as_str()))
                && matches!(
                    a.value.as_ref(),
                    Expr::StringLiteral(_)
                        | Expr::NumberLiteral(_)
                        | Expr::BooleanLiteral(_)
                        | Expr::NoneLiteral(_)
                )
        }
        // Method bodies are deferred. Exclude class creation hooks, descriptors and
        // executable signatures. Callers still analyze use of these methods separately.
        Stmt::FunctionDef(f) => {
            (f.name.as_str() == "__init__" || plain_name(f.name.as_str()))
                && f.decorator_list.is_empty()
                && f.type_params.is_none()
                && f.returns.is_none()
                && f.parameters.vararg.is_none()
                && f.parameters.kwarg.is_none()
                && f.parameters
                    .iter_non_variadic_params()
                    .all(|p| p.default.is_none() && p.parameter.annotation.is_none())
        }
        _ => empty(stmt),
    }
}

/// A newly declared class with object construction and no executable
/// members cannot return a fixture or register a plugin when instantiated.
/// Limit this to the next statement. Even a plain class can be rebound or
/// acquire a custom constructor before a later call. Index occurrences, not
/// names, so a later factory assignment is checked independently.
pub(super) fn ordinary_instances(content: &str) -> HashSet<usize> {
    let mut lines = HashSet::new();
    if !content.contains("class ") || !content.contains('(') {
        return lines;
    }
    let Ok(module) = ruff_python_parser::parse_module(content) else {
        return lines;
    };
    let mut offset = 0;
    let mut line = 1;
    for pair in module.syntax().body.windows(2) {
        let (Some(class), Stmt::Assign(assign)) = (class_decl(&pair[0]), &pair[1]) else {
            continue;
        };
        let ([Expr::Name(target)], Expr::Call(call)) =
            (assign.targets.as_slice(), assign.value.as_ref())
        else {
            continue;
        };
        if !class.bases().is_empty()
            || !plain_name(target.id.as_str())
            || !matches!(call.func.as_ref(), Expr::Name(n) if n.id.as_str() == class.name.as_str())
            || !call.arguments.args.is_empty()
            || !call.arguments.keywords.is_empty()
            || !without_docstring(&class.body).iter().all(|stmt| {
                plain_member(stmt)
                    && !matches!(stmt, Stmt::FunctionDef(f) if f.name.as_str() == "__init__")
            })
        {
            continue;
        }
        let start = assign.range.start().to_usize();
        line += content[offset..start]
            .bytes()
            .filter(|&b| b == b'\n')
            .count();
        offset = start;
        lines.insert(line);
    }
    lines
}

fn ordinary<'a>(body: &'a [Stmt], imported: Option<&'a str>) -> Option<HashSet<&'a str>> {
    let mut bases = HashSet::from(["object"]);
    if let Some(name) = imported {
        if !plain_name(name) {
            return None;
        }
        bases.insert(name);
    }
    for stmt in body {
        let class = class_decl(stmt)?;
        match class.bases() {
            [] => {}
            [Expr::Name(n)] if bases.contains(n.id.as_str()) => {}
            _ => return None,
        }
        if !bases.insert(class.name.as_str())
            || !without_docstring(&class.body).iter().all(plain_member)
        {
            return None;
        }
    }
    Some(bases)
}

fn column(stmt: &Stmt) -> bool {
    let Stmt::AnnAssign(a) = stmt else {
        return false;
    };
    let (Expr::Name(name), Expr::Subscript(ty), Some(Expr::Call(call))) =
        (a.target.as_ref(), a.annotation.as_ref(), a.value.as_deref())
    else {
        return false;
    };
    plain_name(name.id.as_str())
        && matches!(ty.value.as_ref(), Expr::Name(n) if n.id.as_str() == "Mapped")
        && matches!(ty.slice.as_ref(), Expr::Name(n) if matches!(n.id.as_str(), "int" | "str" | "float" | "bytes" | "bool"))
        && matches!(call.func.as_ref(), Expr::Name(n) if n.id.as_str() == "mapped_column")
        && call.arguments.args.is_empty()
        && call.arguments.keywords.iter().all(|kw| {
            matches!(
                kw.arg.as_deref(),
                Some("primary_key" | "nullable" | "unique" | "index")
            ) && matches!(kw.value, Expr::BooleanLiteral(_))
        })
}

fn declarative(body: &[Stmt]) -> bool {
    let Some((first, rest)) = body.split_first() else {
        return false;
    };
    let Some(base) = class_decl(first) else {
        return false;
    };
    if !matches!(base.bases(), [Expr::Name(n)] if n.id.as_str() == "DeclarativeBase")
        || !without_docstring(&base.body).iter().all(empty)
    {
        return false;
    }
    let mut names = HashSet::from([base.name.as_str()]);
    rest.iter().all(|stmt| {
        let Some(model) = class_decl(stmt) else { return false };
        let [Stmt::Assign(table), columns @ ..] = without_docstring(&model.body) else { return false };
        names.insert(model.name.as_str())
            && matches!(model.bases(), [Expr::Name(n)] if n.id.as_str() == base.name.as_str())
            && matches!(table.targets.as_slice(), [Expr::Name(n)] if n.id.as_str() == "__tablename__")
            && matches!(table.value.as_ref(), Expr::StringLiteral(_))
            && !columns.is_empty()
            && columns.iter().all(column)
    })
}

pub(super) fn verified(
    root: &Path,
    file: &Path,
    content: &str,
    pythonpath: &[String],
    ctx: &mut FixtureScanCtx<'_>,
) -> bool {
    if !content.contains("class ") || !content.contains("from ") || !content.contains('(') {
        return false;
    }
    let Ok(module) = ruff_python_parser::parse_module(content) else {
        return false;
    };
    let mut resolve = |level, name: &str| {
        resolve_module_file_with_cache(
            root,
            file,
            level,
            name,
            pythonpath,
            ctx.shared,
            ctx.recorder.as_deref_mut(),
        )
    };
    let mut body = without_docstring(&module.syntax().body);
    if let [Stmt::ImportFrom(f), rest @ ..] = body
        && f.module.as_deref() == Some("__future__")
        && f.level == 0
        && matches!(f.names.as_slice(), [a] if a.name.as_str() == "annotations" && a.asname.is_none())
        && resolve(0, "__future__").is_none()
    {
        body = rest;
    }
    let [Stmt::ImportFrom(import), classes @ ..] = body else {
        return false;
    };
    let Some(source) = import.module.as_deref() else {
        return false;
    };
    if import.is_lazy || classes.is_empty() {
        return false;
    }
    if import.level == 0 && source == "sqlalchemy.orm" {
        let names: HashSet<_> = import.names.iter().map(|a| a.name.as_str()).collect();
        return import.names.len() == 3
            && names == HashSet::from(["DeclarativeBase", "Mapped", "mapped_column"])
            && import.names.iter().all(|a| a.asname.is_none())
            && declarative(classes)
            && resolve(0, "sqlalchemy").is_none()
            && resolve(0, "sqlalchemy.orm").is_none()
            && inert_package_initializers(root, file, ctx);
    }
    // Follow one named import to its exact definition. A re-export, custom base,
    // initializer with side effects or unresolved provider keeps the normal checks.
    let [alias] = import.names.as_slice() else {
        return false;
    };
    let name = alias.name.as_str();
    if !plain_name(name)
        || ordinary(classes, Some(alias.asname.as_deref().unwrap_or(name))).is_none()
    {
        return false;
    }
    let Some(provider) = resolve(import.level as usize, source) else {
        return false;
    };
    // The ordinary resolver also probes the importing file's directory. Python
    // may pick a different absolute import or prefer a package over a .py file.
    if import.level == 0 {
        if is_known_non_fixture_module_root(source.split('.').next().unwrap_or(source)) {
            return false;
        }
        let mut found = false;
        for base in build_base_module_search_roots(root, pythonpath) {
            if let Some(other) =
                probe_module_under_base(&base, source, ctx.recorder.as_deref_mut(), ctx.shared)
            {
                if other != provider {
                    return false;
                }
                found = true;
            }
        }
        if !found {
            return false;
        }
    }
    let alternate = provider.with_extension("").join("__init__.py");
    if !matches!(alternate.try_exists(), Ok(false)) {
        return false;
    }
    if let Some(recorder) = ctx.recorder.as_deref_mut() {
        recorder.record_negative(&alternate);
    }
    if !inert_package_initializers(root, file, ctx)
        || !inert_package_initializers(root, &provider, ctx)
    {
        return false;
    }
    let Some(text) = ctx.read_source(&provider) else {
        return false;
    };
    ruff_python_parser::parse_module(&text).is_ok_and(|parent| {
        ordinary(without_docstring(&parent.syntax().body), None)
            .is_some_and(|bases| bases.contains(name))
    })
}
