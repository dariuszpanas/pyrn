//! Narrow only isolated fixture providers. An unknown import, fixture binding,
//! startup action or trace keeps the complete test file and its normal key.

use std::collections::{BTreeMap, BTreeSet};

use super::{ConftestPolicy, DependencyGraph, DynamicTraceIndex, EdgeKind, is_conftest_path};
use crate::parser::{fixture_scope::Surface, passive_provider};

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
            && before.symbols.keys().eq(after.symbols.keys());
        change
    }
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
                        .is_none_or(|edge| edge.kinds.contains(&EdgeKind::ConftestTopImport))
                })
    }

    fn fixture_owners(&self, file: &str) -> Option<BTreeMap<&str, BTreeSet<&str>>> {
        let edges = self.forward_deps.get(file)?;
        let mut bindings = BTreeSet::new();
        let mut owners = BTreeMap::<&str, BTreeSet<&str>>::new();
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
                let Some(module) = &import.module else {
                    // The only plain import allowed by the parser is pytest.
                    if self.module_to_path.contains_key("pytest") {
                        return None;
                    }
                    continue;
                };
                let [target] = self.module_to_all_paths.get(module)?.as_slice() else {
                    return None;
                };
                let provider = self.py_files.get(target)?;
                if is_conftest_path(target)
                    || provider.fixture_surface != Some(Surface::Provider)
                    || import
                        .names
                        .iter()
                        .any(|name| !provider.symbols.contains_key(name))
                    || self
                        .forward_deps
                        .get(target)
                        .is_some_and(|out| !out.is_empty())
                {
                    return None;
                }
                if !import.is_local
                    && !self
                        .forward_deps
                        .get(path)
                        .and_then(|deps| deps.get(target))
                        .is_some_and(|e| e.kinds.contains(&EdgeKind::ConftestTopImport))
                {
                    return None;
                }
                if import.is_local {
                    if !edges
                        .get(target)
                        .is_some_and(|e| e.kinds.contains(&EdgeKind::FixtureDep))
                    {
                        continue;
                    }
                    let owner = import.enclosing_symbol.as_deref()?;
                    owners.entry(target).or_default().insert(owner);
                } else {
                    // The import itself is shared. Only a module with ordinary
                    // literal assignments and scalar-returning functions can
                    // prove that evaluating the binding has no other effect.
                    for fx in &conf.fixtures {
                        if import
                            .names
                            .iter()
                            .any(|name| fx.referenced_names.contains(name))
                        {
                            owners.entry(target).or_default().insert(&fx.name);
                        }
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
        Some(owners)
    }

    pub(super) fn index_fixture_inputs(
        &mut self,
        dynamic: Option<&DynamicTraceIndex>,
        active: &[BTreeSet<String>],
    ) {
        if self.config.project.implicit_fixture_requests
            || !self.config.symbol_level_tia
            || self.config.conftest_policy != ConftestPolicy::SmartFixtureScoped
            || self.py_files.values().any(|p| !p.pytest_plugins.is_empty())
        {
            return;
        }
        for (file, indices) in &self.tests_by_file {
            if indices.is_empty()
                || self.py_files[file].fixture_surface != Some(Surface::Tests)
                || indices.iter().any(|&idx| {
                    self.test_safety[idx].is_tainted() || self.test_deferred_fixture_teardown[idx]
                })
            {
                continue;
            }
            let Some(owners) = self.fixture_owners(file) else {
                continue;
            };
            let traced = dynamic.filter(|d| d.by_test_file.contains_key(file));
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
                            || d.by_base_nodeid
                                .get(id)
                                .is_none_or(|base| base.dynamic_test_count != 1)
                    })
            }) {
                continue;
            }
            let mut exclusions = BTreeMap::new();
            for (path, fixtures) in owners {
                let unused: BTreeSet<_> = indices
                    .iter()
                    .copied()
                    .filter(|&idx| {
                        if fixtures.iter().any(|name| active[idx].contains(*name)) {
                            return false;
                        }
                        traced.is_none_or(|index| {
                            let Some(deps) = index.by_base_nodeid.get(&self.tests[idx].nodeid)
                            else {
                                return false;
                            };
                            !deps.executed_py_files.contains(path)
                                && !deps.read_assets.contains(path)
                                && !deps.executed_symbols.iter().any(|name| {
                                    name.split_once("::").is_some_and(|(p, _)| p == path)
                                })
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
