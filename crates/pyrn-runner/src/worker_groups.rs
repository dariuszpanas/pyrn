use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use ruff_python_ast::{Expr, Stmt};

use crate::discovery::{DiscoveredFile, resolve_module_file_in_repo};
use crate::isolation::{clean_canonical_path, path_is_within};

/// Per-file pytest groups resolved from static marker declarations.
pub(crate) type WorkerGroups = BTreeMap<String, BTreeSet<String>>;

const DEFAULT_GROUP: &str = "default";

#[derive(Clone)]
enum GroupMark {
    Named(String),
    Imported {
        level: usize,
        module: String,
        name: String,
    },
}

#[derive(Clone)]
enum Binding {
    Pytest,
    Mark,
    Param,
    Parametrize,
    GroupFactory,
    Group(GroupMark),
}

#[derive(Default)]
struct ModuleMarks {
    used: Vec<GroupMark>,
    exported: BTreeMap<String, GroupMark>,
}

fn resolve_binding(expr: &Expr, bindings: &BTreeMap<String, Binding>) -> Option<Binding> {
    match expr {
        Expr::Name(name) => bindings.get(name.id.as_str()).cloned(),
        Expr::Attribute(attr) => {
            match (resolve_binding(&attr.value, bindings)?, attr.attr.as_str()) {
                (Binding::Pytest, "mark") => Some(Binding::Mark),
                (Binding::Pytest, "param") => Some(Binding::Param),
                (Binding::Mark, "parametrize") => Some(Binding::Parametrize),
                (Binding::Mark, "xdist_group") => Some(Binding::GroupFactory),
                _ => None,
            }
        }
        Expr::Call(call) => {
            match resolve_binding(&call.func, bindings)? {
                binding @ Binding::Group(_)
                    if call.arguments.args.is_empty() && call.arguments.keywords.is_empty() =>
                {
                    return Some(binding);
                }
                Binding::GroupFactory => {}
                _ => return None,
            }
            let arg = call
                .arguments
                .args
                .first()
                .or_else(|| keyword(&call.arguments, "name"));
            let group = match arg {
                Some(Expr::StringLiteral(name)) => name.value.to_str(),
                None if call.arguments.keywords.is_empty() => DEFAULT_GROUP,
                _ => return None,
            };
            Some(Binding::Group(GroupMark::Named(group.to_owned())))
        }
        _ => None,
    }
}

fn keyword<'a>(arguments: &'a ruff_python_ast::Arguments, name: &str) -> Option<&'a Expr> {
    arguments
        .keywords
        .iter()
        .find(|kw| kw.arg.as_ref().is_some_and(|arg| arg.as_str() == name))
        .map(|kw| &kw.value)
}

fn collect_mark_expr(
    expr: &Expr,
    bindings: &BTreeMap<String, Binding>,
    marks: &mut Vec<GroupMark>,
) {
    match expr {
        Expr::List(list) => {
            for expr in &list.elts {
                collect_mark_expr(expr, bindings, marks);
            }
        }
        Expr::Tuple(tuple) => {
            for expr in &tuple.elts {
                collect_mark_expr(expr, bindings, marks);
            }
        }
        expr => match resolve_binding(expr, bindings) {
            Some(Binding::Group(mark)) => marks.push(mark),
            Some(Binding::GroupFactory) => marks.push(GroupMark::Named(DEFAULT_GROUP.to_owned())),
            _ => {
                if let Expr::Call(call) = expr {
                    let value = match resolve_binding(&call.func, bindings) {
                        Some(Binding::Parametrize) => call
                            .arguments
                            .args
                            .get(1)
                            .or_else(|| keyword(&call.arguments, "argvalues")),
                        Some(Binding::Param) => keyword(&call.arguments, "marks"),
                        _ => None,
                    };
                    if let Some(value) = value {
                        collect_mark_expr(value, bindings, marks);
                    }
                }
            }
        },
    }
}

fn collect_mark_declarations(
    stmt: &Stmt,
    bindings: &BTreeMap<String, Binding>,
    marks: &mut Vec<GroupMark>,
) {
    let decorators = match stmt {
        Stmt::FunctionDef(function) => &function.decorator_list,
        Stmt::ClassDef(class) => {
            let mut class_bindings = bindings.clone();
            for stmt in &class.body {
                collect_mark_declarations(stmt, &class_bindings, marks);
                update_bindings(stmt, &mut class_bindings);
            }
            &class.decorator_list
        }
        Stmt::Assign(assign)
            if assign.targets.iter().any(
                |target| matches!(target, Expr::Name(name) if name.id.as_str() == "pytestmark"),
            ) =>
        {
            collect_mark_expr(&assign.value, bindings, marks);
            return;
        }
        _ => return,
    };
    for decorator in decorators {
        collect_mark_expr(&decorator.expression, bindings, marks);
    }
}

fn update_bindings(stmt: &Stmt, bindings: &mut BTreeMap<String, Binding>) {
    match stmt {
        Stmt::Import(import) => {
            for alias in &import.names {
                let module = alias.name.as_str();
                let head = module.split('.').next().unwrap_or(module);
                let bound = alias.asname.as_ref().map_or(head, |alias| alias.as_str());
                if module == "pytest" {
                    bindings.insert(bound.to_owned(), Binding::Pytest);
                } else {
                    bindings.remove(bound);
                }
            }
        }
        Stmt::ImportFrom(import) => {
            let module = import.module.as_ref().map_or("", |name| name.as_str());
            for alias in &import.names {
                let name = alias.name.as_str();
                if name == "*" {
                    continue;
                }
                let bound = alias.asname.as_ref().map_or(name, |alias| alias.as_str());
                let binding = match (import.level, module, name) {
                    (0, "pytest", "mark") => Binding::Mark,
                    (0, "pytest", "param") => Binding::Param,
                    (level, module, name) => Binding::Group(GroupMark::Imported {
                        level: level as usize,
                        module: module.to_owned(),
                        name: name.to_owned(),
                    }),
                };
                bindings.insert(bound.to_owned(), binding);
            }
        }
        Stmt::Assign(assign) => {
            let binding = resolve_binding(&assign.value, bindings);
            for target in &assign.targets {
                if let Expr::Name(name) = target {
                    if let Some(binding) = &binding {
                        bindings.insert(name.id.to_string(), binding.clone());
                    } else {
                        bindings.remove(name.id.as_str());
                    }
                }
            }
        }
        Stmt::FunctionDef(function) => {
            bindings.remove(function.name.as_str());
        }
        Stmt::ClassDef(class) => {
            bindings.remove(class.name.as_str());
        }
        _ => {}
    }
}

fn parse_marks(source: &str) -> ModuleMarks {
    let Ok(parsed) = ruff_python_parser::parse_module(source) else {
        return ModuleMarks::default();
    };
    let mut bindings = BTreeMap::new();
    let mut used = Vec::new();
    for stmt in &parsed.syntax().body {
        collect_mark_declarations(stmt, &bindings, &mut used);
        update_bindings(stmt, &mut bindings);
    }
    ModuleMarks {
        used,
        exported: bindings
            .into_iter()
            .filter_map(|(name, binding)| match binding {
                Binding::Group(mark) => Some((name, mark)),
                Binding::GroupFactory => Some((name, GroupMark::Named(DEFAULT_GROUP.to_owned()))),
                _ => None,
            })
            .collect(),
    }
}

pub(crate) fn collect_worker_groups(
    project_root: &Path,
    files: &[DiscoveredFile],
    pythonpath: &[String],
) -> WorkerGroups {
    let root = clean_canonical_path(
        project_root
            .canonicalize()
            .unwrap_or_else(|_| project_root.to_owned()),
    );
    let mut providers: HashMap<PathBuf, ModuleMarks> = HashMap::new();
    let mut by_file = BTreeMap::new();
    for file in files {
        if file.abs_path.extension().and_then(|suffix| suffix.to_str()) != Some("py") {
            continue;
        }
        let Ok(source) = fs::read_to_string(&file.abs_path) else {
            continue;
        };
        if !source.contains('@') && !source.contains("pytestmark") {
            continue;
        }
        let marks = parse_marks(&source);
        let mut groups = BTreeSet::new();
        for mark in marks.used {
            let resolved = match mark {
                GroupMark::Named(group) => Some(group),
                GroupMark::Imported {
                    level,
                    module,
                    name,
                } => resolve_module_file_in_repo(&root, &file.abs_path, level, &module, pythonpath)
                    .and_then(|path| path.canonicalize().ok())
                    .map(clean_canonical_path)
                    .filter(|path| path_is_within(path, &root))
                    .and_then(|provider| {
                        let exported = &providers
                            .entry(provider.clone())
                            .or_insert_with(|| {
                                let Ok(source) = fs::read_to_string(provider) else {
                                    return ModuleMarks::default();
                                };
                                if !source.contains("xdist_group") {
                                    return ModuleMarks::default();
                                }
                                parse_marks(&source)
                            })
                            .exported;
                        match exported.get(&name) {
                            Some(GroupMark::Named(group)) => Some(group.clone()),
                            _ => None,
                        }
                    }),
            };
            if let Some(group) = resolved {
                groups.insert(group);
            }
        }
        if !groups.is_empty() {
            by_file.insert(file.rel_path.clone(), groups);
        }
    }
    by_file
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_GROUP, GroupMark, parse_marks};

    #[test]
    fn bare_worker_group_uses_the_same_default_as_an_empty_call() {
        let parsed = parse_marks(
            r#"
import pytest
exported = pytest.mark.xdist_group

@pytest.mark.xdist_group
def test_bare(): ...

@pytest.mark.xdist_group()
def test_called(): ...

@pytest.mark.xdist_group("default")
def test_explicit(): ...

class TestModule:
    pytestmark = exported

    def test_in_class(self): ...
"#,
        );
        assert_eq!(parsed.used.len(), 4);
        assert!(
            parsed
                .used
                .iter()
                .all(|mark| matches!(mark, GroupMark::Named(name) if name == DEFAULT_GROUP))
        );
        assert!(
            matches!(parsed.exported.get("exported"), Some(GroupMark::Named(name)) if name == DEFAULT_GROUP)
        );
    }
}
