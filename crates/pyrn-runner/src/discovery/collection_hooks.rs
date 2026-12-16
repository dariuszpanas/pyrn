//! Initial pytest hooks can live in a conftest or in a literal plugin import.
//! Discovery never imports a plugin. Pytest decides whether a candidate is collected.
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::{
    CandidatePath, CollectorStmt, CustomCollectorHook, conftest_defines_custom_collector,
    parse_custom_collector_hook, parse_pytest_plugins_stmt, resolve_module_file_in_repo,
    split_python_logical_lines,
};

fn providers(
    root: &Path,
    file: &Path,
    plugins: &[String],
    search: &[String],
    mut visit: impl FnMut(&Path, &str),
) {
    let mut pending = vec![file.to_path_buf()];
    let mut visited = HashSet::new();
    let resolve = |name: &str| resolve_module_file_in_repo(root, file, 0, name, search);
    pending.extend(plugins.iter().filter_map(|name| resolve(name)));
    while let Some(path) = pending.pop() {
        if !visited.insert(path.clone()) {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(&path) else {
            continue;
        };
        visit(&path, &source);
        if source.contains("pytest_plugins") {
            for (indent, line) in split_python_logical_lines(&source) {
                if indent == 0
                    && let Some(modules) = parse_pytest_plugins_stmt(&line)
                {
                    pending.extend(modules.iter().filter_map(|name| resolve(name)));
                }
            }
        }
    }
}

pub(super) struct Collectors<'a> {
    root: &'a Path,
    plugins: &'a [String],
    search: &'a [String],
    by_directory: HashMap<PathBuf, Vec<CustomCollectorHook>>,
}

impl<'a> Collectors<'a> {
    pub(super) fn new(root: &'a Path, plugins: &'a [String], search: &'a [String]) -> Self {
        Self {
            root,
            plugins,
            search,
            by_directory: HashMap::new(),
        }
    }

    pub(super) fn accepts(&mut self, path: &Path) -> bool {
        let mut candidate = None;
        for dir in path.ancestors().skip(1) {
            let hooks = self.by_directory.entry(dir.to_owned()).or_insert_with(|| {
                let mut result = Vec::new();
                let plugins = if dir == self.root { self.plugins } else { &[] };
                providers(
                    self.root,
                    &dir.join("conftest.py"),
                    plugins,
                    self.search,
                    |file, source| {
                        if source.contains("pytest_collect_file")
                            && conftest_defines_custom_collector(file)
                        {
                            result.push(parse_custom_collector_hook(file).unwrap_or_else(|| {
                                CustomCollectorHook {
                                    path_param: "__unknown__".to_owned(),
                                    str_consts: HashMap::new(),
                                    seq_consts: HashMap::new(),
                                    bool_helpers: HashMap::new(),
                                    body: vec![CollectorStmt::Unknown],
                                }
                            }));
                        }
                    },
                );
                result
            });
            if !hooks.is_empty()
                && candidate
                    .get_or_insert_with(|| CandidatePath::from_path(path))
                    .as_ref()
                    .is_some_and(|c| hooks.iter().any(|hook| hook.definitely_accepts(c)))
            {
                return true;
            }
            if dir == self.root {
                break;
            }
        }
        false
    }
}

/// Hooks observing the finished inventory and groups assigned during
/// collection require a single collection, before any item is dispatched.
pub(super) fn needs_joint_collection(
    root: &Path,
    conftests: &std::collections::BTreeSet<String>,
    plugins: &[String],
    search: &[String],
) -> bool {
    let mut joint = false;
    // Inspect global providers once, including when there is no root conftest.
    let root_hook = root.join("conftest.py");
    let paths = std::iter::once((root_hook, plugins)).chain(
        conftests
            .iter()
            .filter(|name| name.as_str() != "conftest.py")
            .map(|name| (root.join(name), &[][..])),
    );
    for (path, active) in paths {
        providers(root, &path, active, search, |_, source| {
            if !source.contains("pytest_collection_finish") && !source.contains("xdist_group") {
                return;
            }
            let Ok(module) = ruff_python_parser::parse_module(source) else {
                return;
            };
            joint |= module.syntax().body.iter().any(|stmt| {
                let ruff_python_ast::Stmt::FunctionDef(f) = stmt else {
                    return false;
                };
                match f.name.as_str() {
                    "pytest_collection_finish" => true,
                    "pytest_collection_modifyitems"
                    | "pytest_itemcollected"
                    | "pytest_generate_tests" => {
                        // A consumer that only reads xdist markers must not force
                        // an otherwise independent suite onto one worker.
                        let body =
                            &source[usize::from(f.range.start())..usize::from(f.range.end())];
                        source.contains("xdist_group")
                            && ["add_marker", "own_markers", "marks=", "marks ="]
                                .iter()
                                .any(|op| body.contains(op))
                    }
                    _ => false,
                }
            });
        });
        if joint {
            return true;
        }
    }
    false
}
