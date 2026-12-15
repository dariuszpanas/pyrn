//! Narrow an unmapped Python deletion only when its entire former consumer
//! graph is accounted for by deleted tests and their static imports.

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
                s.symbols != ChangedSymbols::Deleted
                    || !s.path.ends_with(".py")
                    || project.is_ignored(&s.path)
                    || project.is_tia_excluded(&s.path)
                    || self.is_global_trigger(&s.path)
                    || is_conftest_path(&s.path)
                    || s.path.rsplit('/').next() == Some("__init__.py")
            })
        {
            return None;
        }
        let removed: BTreeSet<_> = changes.iter().map(|s| s.path.as_str()).collect();
        let tests = removed
            .iter()
            .filter(|p| project.matches_test_filename(p))
            .count();
        if tests == 0 || tests == removed.len() {
            return None;
        }
        Some(self.isolated_deletions(tree, &removed))
    }

    fn isolated_deletions(&self, tree: &dyn TreeSource, removed: &BTreeSet<&str>) -> bool {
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
        if base.is_django_project
            || base.raw_hashes.len() != tree.paths().len()
            || base.raw_hashes.len() != self.raw_hashes.len() + removed.len()
            || base.py_files.len() != self.py_files.len() + removed.len()
            || tree
                .paths()
                .iter()
                .any(|p| p.ends_with(".py") && !base.py_files.contains_key(p))
            || self
                .raw_hashes
                .iter()
                .any(|(p, hash)| base.raw_hashes.get(p) != Some(hash))
            || base.module_to_all_paths.iter().any(|(name, paths)| {
                if paths.iter().any(|p| removed.contains(p.as_str())) {
                    paths.len() != 1 || self.module_to_path.contains_key(name)
                } else {
                    self.module_to_all_paths.get(name) != Some(paths)
                }
            })
            || self
                .module_to_all_paths
                .keys()
                .any(|m| !base.module_to_all_paths.contains_key(m))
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
            {
                return false;
            }
            // External imports can execute arbitrary code when a test is collected.
            // Require top-level imports to resolve inside the removed component.
            for import in &file.top_level_runtime_imports {
                let mut modules = import
                    .module
                    .iter()
                    .chain(import.names.iter().filter(|_| import.is_whole_module));
                if import.level != 0
                    || import.is_wildcard
                    || !modules.all(|m| {
                        base.module_to_path
                            .get(m)
                            .is_some_and(|target| removed.contains(target.as_str()))
                    })
                {
                    return false;
                }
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
}
