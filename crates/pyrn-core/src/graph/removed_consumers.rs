//! Narrow an unmapped Python deletion only when its entire former consumer
//! graph is accounted for by deleted tests and their static imports.

use std::collections::BTreeMap;

use super::{
    BTreeSet, ChangedFileSpec, ChangedSymbols, ConfidenceTier, DependencyGraph, ParsedPyFile,
    TreeSource, UnknownPathPolicy, is_conftest_path,
};

fn has_unresolved_lookups_or_registration(file: &ParsedPyFile) -> bool {
    file.parse_fallback
        || file.uses_unresolvable_dynamic_import
        || file.uses_unresolved_namespace
        || file.uses_dynamic_file_exec
        || file.uses_unresolvable_asset_io
        || !file.hook_symbols.is_empty()
        || !file.pytest_plugins.is_empty()
}

impl DependencyGraph {
    /// None leaves ordinary mapped deletions and explicit policy choices alone.
    /// A mixed deletion requires both a closed base graph and no surviving
    /// candidate lookups (checked in the normal deleted-file pass).
    pub(super) fn removed_consumers(
        &self,
        tree: &dyn TreeSource,
        changes: &[ChangedFileSpec],
        tier: ConfidenceTier,
    ) -> Option<bool> {
        let project = &self.config.project;
        if tier != ConfidenceTier::StrictImpacted
            || self.config.unknown_path_policy != UnknownPathPolicy::Full
            || changes.len() < 2
            || changes.iter().any(|s| {
                (s.symbols == ChangedSymbols::Deleted && !s.path.ends_with(".py"))
                    || project.is_ignored(&s.path)
                    || project.is_tia_excluded(&s.path)
                    || self.is_global_trigger(&s.path)
                    || is_conftest_path(&s.path)
                    || s.path.rsplit('/').next() == Some("__init__.py")
            })
        {
            return None;
        }
        let removed: BTreeSet<_> = changes
            .iter()
            .filter(|s| s.symbols == ChangedSymbols::Deleted)
            .map(|s| s.path.as_str())
            .collect();
        let tests = removed
            .iter()
            .filter(|p| project.matches_test_filename(p))
            .count();
        if tests == 0 || tests == removed.len() {
            return None;
        }
        let edits: BTreeMap<_, _> = changes
            .iter()
            .filter(|s| s.symbols != ChangedSymbols::Deleted)
            .map(|s| (s.path.as_str(), s))
            .collect();
        Some(
            edits.len() + removed.len() == changes.len()
                && self.isolated_deletions(tree, &removed, &edits),
        )
    }

    fn isolated_deletions(
        &self,
        tree: &dyn TreeSource,
        removed: &BTreeSet<&str>,
        edits: &BTreeMap<&str, &ChangedFileSpec>,
    ) -> bool {
        // An external collection hook can import a removed helper on behalf
        // of surviving tests without any in-tree import edge.
        if self.config.project.implicit_fixture_requests
            || self.is_django_project
            || !self.subprocess_test_files.is_empty()
            || self.py_files.iter().any(|(path, file)| {
                has_unresolved_lookups_or_registration(file)
                    || (is_conftest_path(path) && !file.has_pure_static_import_surface)
                    || (self.tests_by_file.contains_key(path)
                        && !file.has_pure_static_collection_surface)
            })
            || removed
                .iter()
                .any(|path| self.raw_hashes.contains_key(*path) || tree.get(path).is_none())
        {
            return false;
        }
        // Only mixed source/test deletions reach this second build. Never infer
        // prior test ownership from filenames, import strings or candidate edges.
        let base = Self::build(tree, None, self.config.clone());
        let added: BTreeSet<_> = edits
            .keys()
            .copied()
            .filter(|p| !tree.contains(p))
            .collect();
        if base.is_django_project
            || base.raw_hashes.len() != tree.paths().len()
            || base.raw_hashes.len() + added.len() != self.raw_hashes.len() + removed.len()
            || base.py_files.len() + added.iter().filter(|p| p.ends_with(".py")).count()
                != self.py_files.len() + removed.len()
            || tree
                .paths()
                .iter()
                .any(|p| p.ends_with(".py") && !base.py_files.contains_key(p))
            || self.raw_hashes.iter().any(|(p, hash)| {
                base.raw_hashes.get(p) != Some(hash) && !edits.contains_key(p.as_str())
            })
            || !self.ordinary_edits_match(&base, edits)
            || base.module_to_all_paths.iter().any(|(name, paths)| {
                if paths.iter().any(|p| removed.contains(p.as_str())) {
                    paths.len() != 1 || self.module_to_path.contains_key(name) || self.has_module_below(name)
                } else {
                    self.module_to_all_paths.get(name) != Some(paths)
                }
            })
            || self.module_to_all_paths.iter().any(|(name, paths)| {
                !base.module_to_all_paths.contains_key(name)
                    && (paths.len() != 1 || !added.contains(paths[0].as_str()) || base.has_module_below(name))
            })
            // A new module must not shadow an old lookup or change the source
            // roots used to resolve the surviving tests.
            || (!added.is_empty()
                && (self.source_roots != base.source_roots
                    || added.iter().any(|path| !base.find_deleted_file_referencers(path).is_empty())))
        {
            return false;
        }
        let mut consumed = BTreeSet::new();
        for &path in removed {
            let Some(file) = base.py_files.get(path) else {
                return false;
            };
            if has_unresolved_lookups_or_registration(file)
                || !file.fixtures.is_empty()
                || base
                    .reverse_deps
                    .get(path)
                    .is_some_and(|users| users.iter().any(|user| !removed.contains(user.as_str())))
                || (!edits.is_empty()
                    && base
                        .find_deleted_file_referencers(path)
                        .iter()
                        .any(|user| !removed.contains(user.as_str())))
            {
                return false;
            }
            // External imports can execute arbitrary code when a test is collected.
            // Require top-level imports to resolve inside the removed component.
            if !base.imports_are_local(file, Some(removed)) {
                return false;
            }
            if base
                .tests_by_file
                .get(path)
                .is_some_and(|nodes| !nodes.is_empty())
            {
                let (pure, closure) = base.collection_import_closure(path);
                // An ancestor initializer may also load code outside this graph.
                if !pure
                    || file.tests.is_empty()
                    || closure.iter().any(|p| {
                        !removed.contains(p.as_str())
                            && !base.py_files[p].top_level_runtime_imports.is_empty()
                    })
                {
                    return false;
                }
                consumed.extend(closure);
            }
        }
        removed.iter().all(|path| consumed.contains(*path))
    }

    /// Surviving edits still pass through normal impact analysis. Only let them
    /// accompany a deletion proof when both versions are accounted for, including
    /// collection side effects that could have disappeared in the candidate.
    fn ordinary_edits_match(&self, base: &Self, edits: &BTreeMap<&str, &ChangedFileSpec>) -> bool {
        for (&path, change) in edits {
            if !self.raw_hashes.contains_key(path) {
                return false;
            }
            if !path.ends_with(".py") {
                if change.symbols != ChangedSymbols::All {
                    return false;
                }
                continue;
            }
            let Some(after) = self.py_files.get(path) else {
                return false;
            };
            let before = base.py_files.get(path);
            if !self.passive_edited_module(path, after)
                || before.is_some_and(|file| !base.passive_edited_module(path, file))
            {
                return false;
            }
            // Never let an incomplete externally supplied symbol list turn a
            // semantic edit into a comment-only change.
            if change.symbols != ChangedSymbols::All
                && before.is_none_or(|file| {
                    change.symbols != ChangedFileSpec::python_edit(path, file, after).symbols
                })
            {
                return false;
            }
        }
        true
    }

    fn passive_edited_module(&self, path: &str, file: &ParsedPyFile) -> bool {
        if has_unresolved_lookups_or_registration(file)
            || !file.fixtures.is_empty()
            || !file.has_pure_static_import_surface
        {
            return false;
        }
        let (pure, closure) = self.collection_import_closure(path);
        pure && closure
            .iter()
            .all(|p| self.imports_are_local(&self.py_files[p], None))
    }

    fn imports_are_local(&self, file: &ParsedPyFile, within: Option<&BTreeSet<&str>>) -> bool {
        file.top_level_runtime_imports.iter().all(|import| {
            import.level == 0
                && !import.is_wildcard
                && import
                    .module
                    .iter()
                    .chain(import.names.iter().filter(|_| import.is_whole_module))
                    .all(|module| {
                        self.module_to_path.get(module).is_some_and(|target| {
                            within.is_none_or(|paths| paths.contains(target.as_str()))
                        })
                    })
        })
    }

    // Adding a module can shadow a namespace package. Its children need
    // not have imported the new module by its exact name, or vice versa.
    fn has_module_below(&self, name: &str) -> bool {
        let prefix = format!("{name}.");
        self.module_to_path
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(module, _)| module.starts_with(&prefix))
    }
}
