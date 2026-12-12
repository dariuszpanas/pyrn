//! A literal read does not justify pruning another namespace observation.
//! Check the whole unpruned closure and retain byte hashing everywhere else.

use std::collections::BTreeSet;

use super::{
    DependencyGraph, DynamicTraceIndex, EdgeKind, IndexedClosure, SymbolKind,
    resolve_relative_module,
};
use crate::parser::passive_provider::{Surface, Usage};

#[derive(Debug, Clone)]
pub(super) struct Proof {
    chain: BTreeSet<String>,
    provider: String,
    name: String,
}

impl DependencyGraph {
    fn inert_initializer(&self, path: &str) -> bool {
        (path == "__init__.py" || path.ends_with("/__init__.py"))
            && self
                .py_files
                .get(path)
                .is_some_and(|p| matches!(p.passive_surface.as_deref(), Some(Surface::Empty)))
    }

    fn passive_provider_proof(&self, test: &str, index: &DynamicTraceIndex) -> Option<Proof> {
        let trace = index.by_test_file.get(test)?;
        let mut chain = BTreeSet::new();
        let mut required = BTreeSet::new();
        let mut path = test;
        let (provider, name) = loop {
            if !chain.insert(path.to_owned()) {
                return None;
            }
            let parsed = self.py_files.get(path)?;
            let Surface::Import { name, usage } = parsed.passive_surface.as_deref()? else {
                return None;
            };
            required.insert(format!("{path}::<module>"));
            let [import] = parsed.imports.as_slice() else {
                return None;
            };
            let module = if import.level == 0 {
                import.module.clone()?
            } else {
                resolve_relative_module(
                    self.path_to_module.get(path)?,
                    path.ends_with("/__init__.py"),
                    import.level,
                    import.module.as_deref(),
                )?
            };
            // Bare sibling fallback, duplicate source roots and reexports cannot
            // certify which object a named import returned.
            let [target] = self.module_to_all_paths.get(&module)?.as_slice() else {
                return None;
            };
            let edge = self.forward_deps.get(path)?.get(target)?;
            if !edge.kinds.contains(&EdgeKind::StaticImport) {
                return None;
            }
            let next = self.py_files.get(target)?;
            match (usage, next.passive_surface.as_deref()?) {
                (Usage::Call, Surface::Functions(exports)) if exports.contains(name) => {
                    required.insert(format!("{target}::{name}"));
                    required.insert(format!("{target}::<module>"));
                    chain.insert(target.clone());
                    break (target, name);
                }
                (Usage::Call, Surface::Import { .. })
                    if next.symbols.get(name)?.kind == SymbolKind::Function =>
                {
                    required.insert(format!("{target}::{name}"));
                    path = target;
                }
                (Usage::ClassField(key), Surface::Classes(classes))
                    if classes.get(name)?.contains(key) =>
                {
                    // PY_START enters every class body at import. No method or
                    // nested symbol may be mistaken for a class definition.
                    required.insert(format!("{target}::<module>"));
                    for class in classes.keys() {
                        required.insert(format!("{target}::{class}"));
                    }
                    chain.insert(target.clone());
                    break (target, name);
                }
                _ => return None,
            }
        };

        let indices = self.tests_by_file.get(test)?;
        let mut allowed = required.clone();
        for &idx in indices {
            let nodeid = &self.tests[idx].nodeid;
            let base = index.by_base_nodeid.get(nodeid)?;
            if !index.has_verified_base_trace(nodeid)
                || !index.has_verified_symbols_base_trace(nodeid)
                || base.dynamic_test_count != 1
                || index.by_nodeid.get(nodeid)?.file_path != test
                || !base.executed_symbols.contains(nodeid)
                || !required.is_subset(&base.executed_symbols)
            {
                return None;
            }
            allowed.insert(nodeid.clone());
        }
        let outside = |path: &str| !chain.contains(path) && !self.inert_initializer(path);
        if trace.dynamic_test_count != indices.len()
            || !trace.all_passed()
            || !trace.taint_reasons.is_empty()
            || trace.executed_py_files.iter().any(|f| outside(f))
            || trace.executed_symbols.iter().any(|entry| {
                !allowed.contains(entry) && entry.strip_suffix("::<module>").is_none_or(outside)
            })
        {
            return None;
        }
        Some(Proof {
            chain,
            provider: provider.clone(),
            name: name.clone(),
        })
    }

    pub(super) fn index_passive_providers(
        &mut self,
        index: &DynamicTraceIndex,
        active_fixtures: &[BTreeSet<String>],
        missing_fixture: &[bool],
    ) {
        if !self.config.symbol_level_tia {
            return;
        }
        for (file, indices) in &self.tests_by_file {
            if !matches!(
                self.py_files
                    .get(file)
                    .and_then(|p| p.passive_surface.as_deref()),
                Some(Surface::Import { .. })
            ) || indices.iter().any(|&idx| {
                self.test_safety[idx].is_tainted()
                    || missing_fixture[idx]
                    || self.test_deferred_fixture_teardown[idx]
                    || !active_fixtures[idx].is_empty()
            }) {
                continue;
            }
            if let Some(proof) = self.passive_provider_proof(file, index) {
                self.passive_providers.insert(file.clone(), proof);
            }
        }
    }

    pub(crate) fn passive_provider_digest(
        &self,
        file: &str,
        closure: &IndexedClosure,
    ) -> Option<(&str, String)> {
        let proof = self.passive_providers.get(file)?;
        // The namespace fallback already forced an unpruned walk. For a
        // scoped function import, also check routes omitted by that walk.
        let unpruned;
        let closure = if closure.has_unresolved_ns {
            closure
        } else {
            unpruned = self.dependency_closure_indexed(file, false)?;
            &unpruned
        };
        if closure.source_introspection {
            return None;
        }
        for (idx, slot) in closure.visited.iter().enumerate() {
            if slot.is_none() || !self.node_meta[idx].is_py {
                continue;
            }
            let path = &self.node_names[idx];
            if closure.raw_source_flags[idx]
                || (!proof.chain.contains(path) && !self.inert_initializer(path))
            {
                return None;
            }
        }
        let provider = self.py_files.get(&proof.provider)?;
        if provider.uses_unresolved_namespace || provider.uses_source_introspection {
            return None;
        }
        let digest = provider.symbol_scoped_digest(&BTreeSet::from([proof.name.clone()]));
        Some((&proof.provider, digest))
    }
}
