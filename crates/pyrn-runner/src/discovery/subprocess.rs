//! Cold scheduling hint for repeated calls through imported test decorators.
//! This estimates cost only. Fixture and hook checks still decide ownership.
use super::{
    SharedDiscoveryCache, canonicalize_with_cache, is_site_packages_plugin_path,
    matches_pytest_name_pattern, resolve_module_file_with_cache,
};
use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{Expr, Stmt};
use std::collections::HashMap;
use std::path::Path;

/// Look only in the returned wrapper, not in unrelated functions in the helper.
fn launches_process(source: &str, name: &str) -> bool {
    if !source.contains("subprocess") {
        return false;
    }
    let Ok(module) = ruff_python_parser::parse_module(source) else {
        return false;
    };
    let mut calls = Launches::default();
    for statement in &module.syntax().body {
        match statement {
            Stmt::Import(i) => {
                for alias in &i.names {
                    if alias.name.as_str() == "subprocess" {
                        calls
                            .modules
                            .push(alias.asname.as_ref().unwrap_or(&alias.name).as_str());
                    }
                }
            }
            Stmt::ImportFrom(i) if i.level == 0 && i.module.as_deref() == Some("subprocess") => {
                for alias in &i.names {
                    if alias.name.as_str() == "run" {
                        calls
                            .runners
                            .push(alias.asname.as_ref().unwrap_or(&alias.name).as_str());
                    }
                }
            }
            Stmt::FunctionDef(f) if f.name.as_str() == name => {
                let Some(Stmt::Return(ret)) = f.body.last() else {
                    return false;
                };
                let Some(Expr::Name(wrapper)) = ret.value.as_deref() else {
                    return false;
                };
                for stmt in &f.body {
                    if let Stmt::FunctionDef(def) = stmt
                        && def.name.as_str() == wrapper.id.as_str()
                    {
                        calls.visit_body(&def.body);
                        return calls.found;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

#[derive(Default)]
struct Launches<'a> {
    modules: Vec<&'a str>,
    runners: Vec<&'a str>,
    found: bool,
}

impl<'a> Visitor<'a> for Launches<'_> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        if !matches!(stmt, Stmt::FunctionDef(_) | Stmt::ClassDef(_)) {
            visitor::walk_stmt(self, stmt);
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Call(call) = expr {
            self.found |= match call.func.as_ref() {
                Expr::Name(n) => self.runners.contains(&n.id.as_str()),
                Expr::Attribute(a) if a.attr.as_str() == "run" => {
                    matches!(a.value.as_ref(), Expr::Name(n) if self.modules.contains(&n.id.as_str()))
                }
                _ => false,
            };
        }
        if !self.found {
            visitor::walk_expr(self, expr);
        }
    }
}

fn literal(value: &Expr) -> bool {
    match value {
        Expr::StringLiteral(_)
        | Expr::NumberLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::NoneLiteral(_) => true,
        Expr::Tuple(t) => t.elts.iter().all(literal),
        Expr::List(l) => l.elts.iter().all(literal),
        Expr::Dict(d) => d
            .items
            .iter()
            .all(|i| i.key.as_ref().is_some_and(literal) && literal(&i.value)),
        _ => false,
    }
}

/// Count only direct literal cases on this decorated test. In particular the
/// ordinary test-count estimate for a dynamic expression is not evidence of
/// repeated launches, and an indirect parameter may share fixture state.
fn cases(f: &ruff_python_ast::StmtFunctionDef) -> Option<usize> {
    let mut count = 1usize;
    for d in &f.decorator_list {
        let Expr::Call(call) = &d.expression else {
            continue;
        };
        let Expr::Attribute(attr) = call.func.as_ref() else {
            continue;
        };
        if attr.attr.as_str() != "parametrize" {
            continue;
        }
        let [Expr::StringLiteral(_), values] = call.arguments.args.as_slice() else {
            return None;
        };
        if !matches!(attr.value.as_ref(), Expr::Attribute(mark) if mark.attr.as_str() == "mark"
            && matches!(mark.value.as_ref(), Expr::Name(n) if n.id.as_str() == "pytest"))
            || !call.arguments.keywords.is_empty()
            || !literal(values)
        {
            return None;
        }
        let n = match values {
            Expr::Tuple(t) => t.elts.len(),
            Expr::List(l) => l.elts.len(),
            _ => return None,
        };
        count = count.saturating_mul(n).min(256);
    }
    Some(count)
}

pub(super) fn decorated_tests(
    root: &Path,
    file: &Path,
    source: &str,
    functions: &[String],
    pythonpath: &[String],
    cache: Option<&SharedDiscoveryCache>,
) -> usize {
    if !source.contains("from ") || source.matches('@').nth(1).is_none() {
        return 0;
    }
    let Ok(module) = ruff_python_parser::parse_module(source) else {
        return 0;
    };
    let mut decorators = HashMap::<_, usize>::new();
    for statement in &module.syntax().body {
        if let Stmt::FunctionDef(f) = statement
            && !f.is_async
            && matches_pytest_name_pattern(f.name.as_str(), functions, "test_")
            && let Some(ncases) = cases(f)
        {
            for d in &f.decorator_list {
                if let Expr::Name(n) = &d.expression {
                    *decorators.entry(n.id.as_str()).or_default() += ncases;
                }
            }
        }
    }

    let mut probes = 0;
    for statement in &module.syntax().body {
        let Stmt::ImportFrom(i) = statement else {
            continue;
        };
        let Some(module) = i.module.as_ref() else {
            continue;
        };
        for alias in &i.names {
            let local = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
            let Some(&count) = decorators.get(local).filter(|&&n| n >= 2) else {
                continue;
            };
            probes += 1;
            if probes > 8 {
                return 0;
            }
            if let Some(path) = resolve_module_file_with_cache(
                root,
                file,
                i.level as usize,
                module.as_str(),
                pythonpath,
                cache,
                None,
            ) {
                let path = canonicalize_with_cache(&path, cache);
                if path.starts_with(root)
                    && !is_site_packages_plugin_path(&path)
                    && std::fs::metadata(&path).is_ok_and(|m| m.len() <= 256 * 1024)
                    && std::fs::read_to_string(&path)
                        .is_ok_and(|s| launches_process(&s, alias.name.as_str()))
                {
                    return count;
                }
            }
        }
    }
    0
}
