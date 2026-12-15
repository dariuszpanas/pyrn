//! Narrow only isolated fixture providers. An unknown import, fixture binding,
//! startup action or trace keeps the complete test file and its normal key.

use std::collections::{BTreeMap, BTreeSet};

use super::{ConftestPolicy, DependencyGraph, DynamicTraceIndex, EdgeKind, is_conftest_path};
use crate::parser::{ImportRef, fixture_scope::Surface, passive_provider};

// A plugin can inject a fixture into a file without any explicit parameter.
// Preserve the existing local-import rule for in-tree fixture-only plugins.
pub(super) fn has_implicit_requests(
    files: &BTreeMap<String, super::ParsedPyFile>,
    modules: &BTreeMap<String, Vec<String>>,
) -> bool {
    files.iter().any(|(path, file)| {
        (is_conftest_path(path)
            && (!file.hook_symbols.is_empty()
                || (file.symbols.contains_key("pytest_plugins") && file.pytest_plugins.is_empty())))
            || file.pytest_plugins.iter().any(|plugin| {
                !matches!(modules.get(plugin).map(Vec::as_slice), Some([target])
                    if files[target].fixture_surface == Some(Surface::Fixtures))
            })
    })
}

impl super::ChangedFileSpec {
    pub(crate) fn python_edit(
        path: &str,
        before: &super::ParsedPyFile,
        after: &super::ParsedPyFile,
    ) -> Self {
        let mut change =
            Self::with_symbols(path, crate::parser::diff_python_symbols(before, after));
        change.same_fixture_exports = before.fixture_surface == Some(Surface::Provider)
            && after.fixture_surface == Some(Surface::Provider)
            && before.symbols.keys().eq(after.symbols.keys())
            && before.imports.len() == after.imports.len()
            && before
                .imports
                .iter()
                .zip(&after.imports)
                .all(|(a, b)| a.module == b.module && a.level == b.level && a.names == b.names);
        change
    }
}

struct FixtureInputs<'a> {
    owners: BTreeMap<&'a str, BTreeSet<&'a str>>,
    eager: BTreeSet<&'a str>,
}

impl DependencyGraph {
    pub(super) fn fixture_edit_is_isolated(&self, change: &super::ChangedFileSpec) -> bool {
        // A formerly failing import can start succeeding after an edit. Never
        // prune an eager dependency from a candidate-only observation.
        let path = crate::normalize_rel_path(&change.path);
        change.same_fixture_exports
            || !self
                .reverse_deps
                .get(&path)
                .into_iter()
                .flatten()
                .any(|src| {
                    self.forward_deps
                        .get(src)
                        .and_then(|deps| deps.get(&path))
                        .is_none_or(|edge| {
                            edge.kinds.contains(&EdgeKind::ConftestTopImport)
                                || edge.kinds.contains(&EdgeKind::StaticImport)
                        })
                })
    }

    fn fixture_provider(&self, source: &str, import: &ImportRef) -> Option<&str> {
        let module = if import.level == 0 {
            import.module.clone()?
        } else {
            super::resolve_relative_module(
                self.path_to_module.get(source)?,
                source.ends_with("/__init__.py"),
                import.level,
                import.module.as_deref(),
            )?
        };
        let [target] = self.module_to_all_paths.get(&module)?.as_slice() else {
            return None;
        };
        let provider = self.py_files.get(target)?;
        if is_conftest_path(target)
            || target == "__init__.py"
            || target.ends_with("/__init__.py")
            || provider.fixture_surface != Some(Surface::Provider)
            || import
                .names
                .iter()
                .any(|name| !provider.symbols.contains_key(name))
        {
            return None;
        }
        Some(target)
    }

    // A named re-export can pass through several modules. Include every hop
    // in the same fixture's inputs. Reject cycles, package initialization and
    // any route other than the static imports certified by the parser.
    fn provider_chain<'a>(&'a self, root: &'a str) -> Option<BTreeSet<&'a str>> {
        let mut pending = vec![(root, false)];
        let mut visiting = BTreeSet::new();
        let mut done = BTreeSet::new();
        while let Some((path, exiting)) = pending.pop() {
            if exiting {
                visiting.remove(path);
                done.insert(path);
                continue;
            }
            if done.contains(path) {
                continue;
            }
            if !visiting.insert(path) {
                return None;
            }
            pending.push((path, true));
            let edges = self.forward_deps.get(path);
            let mut named = BTreeSet::new();
            for import in &self.py_files.get(path)?.imports {
                let target = self.fixture_provider(path, import)?;
                if !edges?.get(target)?.kinds.contains(&EdgeKind::StaticImport) {
                    return None;
                }
                named.insert(target);
                pending.push((target, false));
            }
            for (target, edge) in edges.into_iter().flatten() {
                if !edge.kinds.iter().all(|kind| match kind {
                    EdgeKind::StaticImport => named.contains(target.as_str()),
                    EdgeKind::PackageInit => self.py_files.get(target).is_some_and(|p| {
                        matches!(
                            p.passive_surface.as_deref(),
                            Some(passive_provider::Surface::Empty)
                        )
                    }),
                    _ => false,
                }) {
                    return None;
                }
            }
        }
        Some(done)
    }

    fn fixture_owners(&self, file: &str) -> Option<FixtureInputs<'_>> {
        let edges = self.forward_deps.get(file)?;
        let mut bindings = BTreeSet::new();
        let mut owners = BTreeMap::<&str, BTreeSet<&str>>::new();
        let mut eager = BTreeSet::new();
        let mut requested = BTreeSet::new();
        for test in &self.py_files[file].tests {
            requested.extend(test.fixture_params.iter());
        }
        for (path, edge) in edges {
            if !edge.kinds.contains(&EdgeKind::ConftestFile) {
                continue;
            }
            let conf = self.py_files.get(path)?;
            if matches!(
                conf.passive_surface.as_deref(),
                Some(passive_provider::Surface::Empty)
            ) {
                continue;
            }
            if conf.fixture_surface != Some(Surface::Fixtures)
                || !conf.hook_symbols.is_empty()
                || conf.uses_unresolved_namespace
                || conf.uses_source_introspection
                || super::effective_dynamic_flags(conf).mask != 0
            {
                return None;
            }
            for fx in &conf.fixtures {
                if fx.scope != "function"
                    || fx.has_deferred_teardown
                    || fx.name != fx.def_name
                    || fx.is_db_conditional
                    || fx.is_cache_reset_only
                    || !bindings.insert(&fx.name)
                {
                    return None;
                }
                requested.extend(fx.params.iter());
            }
            for import in &conf.imports {
                if import.module.is_none() {
                    // The only plain import allowed by the parser is pytest.
                    if self.module_to_path.contains_key("pytest") {
                        return None;
                    }
                    continue;
                }
                let target = self.fixture_provider(path, import)?;
                if !import.is_local
                    && !self
                        .forward_deps
                        .get(path)
                        .and_then(|deps| deps.get(target))
                        .is_some_and(|e| e.kinds.contains(&EdgeKind::ConftestTopImport))
                {
                    return None;
                }
                let consumers = if import.is_local {
                    if !edges
                        .get(target)
                        .is_some_and(|e| e.kinds.contains(&EdgeKind::FixtureDep))
                    {
                        continue;
                    }
                    BTreeSet::from([import.enclosing_symbol.as_deref()?])
                } else {
                    conf.fixtures
                        .iter()
                        .filter(|fx| {
                            import
                                .names
                                .iter()
                                .any(|name| fx.referenced_names.contains(name))
                        })
                        .map(|fx| fx.name.as_str())
                        .collect()
                };
                if consumers.is_empty() {
                    return None;
                }
                for input in self.provider_chain(target)? {
                    owners.entry(input).or_default().extend(&consumers);
                    if !import.is_local {
                        eager.insert(input);
                    }
                }
            }
        }
        if !requested.is_subset(&bindings) || owners.is_empty() {
            return None;
        }
        // Never discard a second route, including a source read or package
        // initializer. Executed provider symbols are checked per item below.
        for (path, edge) in edges {
            if edge.kinds.iter().any(|kind| {
                !matches!(
                    kind,
                    EdgeKind::ConftestFile
                        | EdgeKind::FixtureDep
                        | EdgeKind::DynamicTracePy
                        | EdgeKind::DynamicTraceAsset
                        | EdgeKind::PackageInit
                )
            }) || !(is_conftest_path(path)
                || (!self.py_files.contains_key(path) && !self.forward_deps.contains_key(path))
                || owners.contains_key(path.as_str())
                || self.py_files.get(path).is_some_and(|p| {
                    matches!(
                        p.passive_surface.as_deref(),
                        Some(passive_provider::Surface::Empty)
                    )
                }))
            {
                return None;
            }
        }
        Some(FixtureInputs { owners, eager })
    }

    fn allow_fixture_scope(&self) -> bool {
        !self.config.project.implicit_fixture_requests
            && self.config.symbol_level_tia
            && self.config.conftest_policy == ConftestPolicy::SmartFixtureScoped
            && !self.py_files.values().any(|p| !p.pytest_plugins.is_empty())
    }

    /// Ask the worker for per-item file evidence only where static analysis
    /// can use it. A missing or stale trace must never suppress fresh evidence.
    #[must_use]
    pub fn fixture_trace_plan(&self) -> BTreeMap<String, Vec<(u32, u32)>> {
        let mut plan = BTreeMap::new();
        if self.allow_fixture_scope() {
            for file in self.tests_by_file.keys() {
                if self.py_files.get(file).and_then(|py| py.fixture_surface) == Some(Surface::Tests)
                    && let Some(inputs) = self.fixture_owners(file)
                {
                    for provider in inputs.owners.keys() {
                        plan.insert(format!("\0fixture-import:{file}\0{provider}"), Vec::new());
                    }
                }
            }
        }
        plan
    }

    pub(super) fn index_fixture_inputs(
        &mut self,
        dynamic: Option<&DynamicTraceIndex>,
        active: &[BTreeSet<String>],
    ) {
        if !self.allow_fixture_scope() {
            return;
        }
        for (file, indices) in &self.tests_by_file {
            if indices.is_empty()
                || self.py_files.get(file).and_then(|py| py.fixture_surface) != Some(Surface::Tests)
                || indices.iter().any(|&idx| {
                    self.test_safety[idx].is_tainted() || self.test_deferred_fixture_teardown[idx]
                })
            {
                continue;
            }
            let Some(FixtureInputs { owners, eager }) = self.fixture_owners(file) else {
                continue;
            };
            let traced = dynamic.filter(|d| !d.is_empty());
            if traced.is_some_and(|d| !d.by_test_file.contains_key(file)) {
                continue;
            }
            if traced.is_some_and(|d| {
                let agg = &d.by_test_file[file];
                !agg.verified_pep669_audit
                    || !agg.all_passed()
                    || agg.dynamic_test_count != indices.len()
                    || !agg.taint_reasons.is_empty()
                    || !agg.listed_dirs.is_empty()
                    || !agg.boot_absent_assets.is_empty()
                    || indices.iter().any(|&idx| {
                        let id = &self.tests[idx].nodeid;
                        d.by_nodeid
                            .get(id)
                            .is_none_or(|trace| trace.file_path != *file)
                            || !d.has_verified_base_trace(id)
                            || d.by_base_nodeid.get(id).is_none_or(|base| {
                                base.dynamic_test_count != 1
                                    || !base.executed_py_files.contains(file)
                                    || (base.verified_symbols
                                        && !base.executed_symbols.contains(id))
                            })
                    })
            }) {
                continue;
            }
            // A wrapper can read a value imported from a leaf without
            // executing the leaf. Retain every input of an observed owner.
            let mut observed = BTreeMap::<usize, BTreeSet<&str>>::new();
            if let Some(index) = traced {
                for &idx in indices {
                    let id = &self.tests[idx].nodeid;
                    let Some(deps) = index.by_base_nodeid.get(id) else {
                        continue;
                    };
                    for (&path, names) in &owners {
                        let loader_only = index.by_nodeid.get(id).is_some_and(|trace| {
                            trace.verified_fixture_imports.contains(path)
                                && (!deps.verified_symbols
                                    || deps.executed_symbols.contains(&format!("{path}::<module>")))
                        });
                        if deps.executed_py_files.contains(path)
                            || (!loader_only
                                && (eager.contains(path) || deps.read_assets.contains(path)))
                            || deps.executed_symbols.iter().any(|name| {
                                name.split_once("::").is_some_and(|(p, symbol)| {
                                    p == path && !(loader_only && symbol == "<module>")
                                })
                            })
                        {
                            observed.entry(idx).or_default().extend(names);
                        }
                    }
                }
            }
            let mut exclusions = BTreeMap::new();
            for (path, fixtures) in owners {
                let unused: BTreeSet<_> = indices
                    .iter()
                    .copied()
                    .filter(|&idx| {
                        !fixtures.iter().any(|name| {
                            active[idx].contains(*name)
                                || observed.get(&idx).is_some_and(|names| names.contains(name))
                        })
                    })
                    .collect();
                if !unused.is_empty() {
                    exclusions.insert(path.to_owned(), unused);
                }
            }
            if !exclusions.is_empty() {
                self.case_leaf_exclusions
                    .entry(file.clone())
                    .or_default()
                    .extend(exclusions);
            }
        }
    }
}
