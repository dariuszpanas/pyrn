//! Deterministic 64-hex BLAKE3 content-addressed cache-key engine (`pyrn.test-key.v3`).
//!
//! Pure in-memory (zero filesystem/SQLite coupling):
//! - Zero absolute paths in any cache key -> portable across commits, branches, and git worktrees.
//! - Symbol-aware closure hashing under `StrictImpacted`: when a dependency module `M` is reached
//!   ONLY via `SymbolFilter::Named(S)`, hashes `M.symbol_scoped_digest(S)` (preamble + intra-file closure
//!   of `S`), preserving mathematical duality with `DependencyGraph::compute_impact_with_symbols`.
//! - Automatically upgrades closures to `raw_hash` under `TransitiveImpacted`/`FullVerified` or whenever
//!   a test or executable dependency uses source introspection (`inspect.getsource`, `__doc__`,
//!   `ast.parse`), or the test has parse fallback. Asset reads hash bytes at any closure depth.
//! - Hashes both test-observed `os.environ` keys (static + dynamic proxy) AND allowlisted environment
//!   prefixes (e.g. `DJANGO_*`) from `PyrnConfig::env_allowlist_prefixes`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::dynamic::DynamicTraceIndex;
use crate::graph::{
    CacheSafety, DependencyGraph, EdgeKind, IndexedClosure, SymbolFilter,
    is_sandbox_managed_env_key_for_platform, is_virtual_hub_node, is_windows_platform_tag,
};
use crate::receipt::ConfidenceTier;
use crate::tree::{DOMAIN_COLLECTION_KEY, DOMAIN_TEST_KEY};

/// Platform-aware environment lookup view that preserves exact case sensitivity on POSIX while
/// folding environment variable keys and allowlist prefixes case-insensitively on Windows.
struct PlatformEnvView<'a> {
    is_windows: bool,
    raw: &'a BTreeMap<String, String>,
    win_upper: BTreeMap<String, &'a str>,
    allowlisted_bytes: Vec<u8>,
    hashed_allowlist_keys: BTreeSet<String>,
}

impl<'a> PlatformEnvView<'a> {
    fn new(
        env_values: &'a BTreeMap<String, String>,
        allowlist_prefixes: &[String],
        platform_tag: &str,
    ) -> Self {
        let is_windows = is_windows_platform_tag(platform_tag);
        let mut win_upper: BTreeMap<String, &'a str> = BTreeMap::new();
        let mut allowlisted_bytes = Vec::new();
        let mut hashed_allowlist_keys = BTreeSet::new();

        if is_windows {
            for (k, v) in env_values {
                win_upper.insert(k.to_ascii_uppercase(), v.as_str());
            }
            let upper_prefixes: Vec<String> = allowlist_prefixes
                .iter()
                .map(|p| p.to_ascii_uppercase())
                .collect();
            for (upper_k, &v) in &win_upper {
                if !is_sandbox_managed_env_key_for_platform(upper_k, true)
                    && upper_prefixes
                        .iter()
                        .any(|pref| upper_k.starts_with(pref.as_str()))
                {
                    hashed_allowlist_keys.insert(upper_k.clone());
                    allowlisted_bytes.extend_from_slice(b"ALLOW:");
                    allowlisted_bytes.extend_from_slice(upper_k.as_bytes());
                    allowlisted_bytes.extend_from_slice(b"=");
                    allowlisted_bytes.extend_from_slice(v.as_bytes());
                    allowlisted_bytes.extend_from_slice(b"\n");
                }
            }
        } else {
            for (k, v) in env_values {
                if !is_sandbox_managed_env_key_for_platform(k, false)
                    && allowlist_prefixes.iter().any(|pref| k.starts_with(pref))
                {
                    hashed_allowlist_keys.insert(k.clone());
                    allowlisted_bytes.extend_from_slice(b"ALLOW:");
                    allowlisted_bytes.extend_from_slice(k.as_bytes());
                    allowlisted_bytes.extend_from_slice(b"=");
                    allowlisted_bytes.extend_from_slice(v.as_bytes());
                    allowlisted_bytes.extend_from_slice(b"\n");
                }
            }
        }

        Self {
            is_windows,
            raw: env_values,
            win_upper,
            allowlisted_bytes,
            hashed_allowlist_keys,
        }
    }

    fn normalize_key<'k>(&self, key: &'k str) -> Cow<'k, str> {
        if self.is_windows {
            Cow::Owned(key.to_ascii_uppercase())
        } else {
            Cow::Borrowed(key)
        }
    }

    fn is_ignored_or_allowlisted(&self, norm_key: &str) -> bool {
        self.hashed_allowlist_keys.contains(norm_key)
            || is_sandbox_managed_env_key_for_platform(norm_key, self.is_windows)
    }

    fn get_normalized(&self, norm_key: &str) -> Option<&'a str> {
        if self.is_windows {
            self.win_upper.get(norm_key).copied()
        } else {
            self.raw.get(norm_key).map(String::as_str)
        }
    }
}

/// Per-test computed content-addressed cache key + safety + closure diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCacheKeyRecord {
    pub nodeid: String,
    pub file_path: String,
    pub cache_key: String,
    pub safety: CacheSafety,
    pub closure_file_count: usize,
    pub uses_raw_hash: bool,
    pub uses_symbol_hashing: bool,
}

/// Per-file computed empty-collection cache key + pure-static collection proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileCollectionKeyRecord {
    pub file_path: String,
    pub cache_key: String,
    pub pure_static_collection_surface: bool,
    pub closure_file_count: usize,
}

// The projection is conditional on a *new* check of the collected item's live
// inputs. A historical trace identifies candidates only. Its absence of a
// method entry cannot prove e.g. that a fixture didn't observe the source.
struct MethodProjection<'a> {
    node: usize,
    digest: &'a str,
    module: String,
    class: String,
}

impl MethodProjection<'_> {
    fn observed_initialization(&self, index: &DynamicTraceIndex, file: &str, nodeid: &str) -> bool {
        let Some(trace) = index.by_nodeid.get(nodeid) else {
            return false;
        };
        let Some(base) = index.by_base_nodeid.get(nodeid) else {
            return false;
        };
        trace.file_path == file
            && trace.nodeid == nodeid
            && base.dynamic_test_count == 1
            && base.all_passed()
            && base.taint_reasons.is_empty()
            && base.verified_pep669_audit
            && base.verified_symbols
            && base.executed_symbols.contains(nodeid)
            && base.executed_symbols.contains(&self.module)
            && base.executed_symbols.contains(&self.class)
    }
}

impl DependencyGraph {
    /// Compute deterministic 64-hex BLAKE3 content-addressed cache keys for every discovered test node.
    #[must_use]
    pub fn compute_all_cache_keys(
        &self,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
    ) -> Vec<TestCacheKeyRecord> {
        self.compute_cache_keys_internal(None, env_values, tier, None, false, None, None)
    }

    /// Compute deterministic 64-hex BLAKE3 content-addressed cache keys (`pyrn.test-key.v3`)
    /// strictly for test nodes belonging to `selected_files`, avoiding full-suite closure sweeps
    /// during incremental `--tia --cache` runs while producing bit-for-bit identical keys.
    #[must_use]
    pub fn compute_cache_keys_for_files(
        &self,
        selected_files: &BTreeSet<String>,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
    ) -> Vec<TestCacheKeyRecord> {
        self.compute_cache_keys_with_interpreter_prefix(selected_files, env_values, tier, None)
    }

    /// Scope results that observe the interpreter's prefix to its verified runtime value.
    /// A missing value keeps those results ineligible.
    #[must_use]
    pub fn compute_cache_keys_with_interpreter_prefix(
        &self,
        selected_files: &BTreeSet<String>,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
        interpreter_prefix: Option<&str>,
    ) -> Vec<TestCacheKeyRecord> {
        self.compute_cache_keys_with_metadata_root_absence(
            selected_files,
            env_values,
            tier,
            interpreter_prefix,
            false,
        )
    }

    /// Bind a live metadata-root absence proof to every test in an eligible file.
    ///
    /// The caller must prove that no metadata candidates were present and that
    /// membership remained stable throughout cache lookup or result publication.
    #[must_use]
    pub fn compute_cache_keys_with_metadata_root_absence(
        &self,
        selected_files: &BTreeSet<String>,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
        interpreter_prefix: Option<&str>,
        verified_metadata_root_absence: bool,
    ) -> Vec<TestCacheKeyRecord> {
        if selected_files.is_empty() {
            return Vec::new();
        }
        self.compute_cache_keys_internal(
            Some(selected_files),
            env_values,
            tier,
            interpreter_prefix,
            verified_metadata_root_absence,
            None,
            None,
        )
    }

    /// For strict Verify, bind each file's eligible metadata lookups to live inventory
    /// digests instead of hashing bytes reached solely through those directory listings.
    /// The caller must check candidate absence and inventory stability before lookup
    /// and after execution for every sibling, including ones without their own listing.
    /// Missing directories retain their normal content dependencies.
    #[must_use]
    pub fn compute_cache_keys_with_metadata_inventories(
        &self,
        selected_files: &BTreeSet<String>,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
        interpreter_prefix: Option<&str>,
        verified_metadata_root_absence: bool,
        inventories: &BTreeMap<String, BTreeMap<String, String>>,
    ) -> Vec<TestCacheKeyRecord> {
        self.compute_cache_keys_internal(
            Some(selected_files),
            env_values,
            tier,
            interpreter_prefix,
            verified_metadata_root_absence,
            (tier == ConfidenceTier::StrictImpacted && !inventories.is_empty())
                .then_some(inventories),
            None,
        )
    }

    /// Compute candidate keys for a live, per-item input check in strict Verify.
    ///
    /// These keys must never be used for ordinary cache hits. Use the trace
    /// index that built this graph, require the same directory proofs as for
    /// normal lookup, and verify the collected item again before reuse.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn conditional_method_keys(
        &self,
        selected_files: &BTreeSet<String>,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
        interpreter_prefix: Option<&str>,
        verified_metadata_root_absence: bool,
        inventories: &BTreeMap<String, BTreeMap<String, String>>,
        index: &DynamicTraceIndex,
    ) -> Vec<TestCacheKeyRecord> {
        if tier != ConfidenceTier::StrictImpacted
            || !self.config.symbol_level_tia
            || !self.has_dynamic_traces
            || index.is_empty()
            || selected_files.is_empty()
            || !self
                .py_files
                .values()
                .any(|parsed| parsed.method_returns.len() == 1)
        {
            return Vec::new();
        }
        self.compute_cache_keys_internal(
            Some(selected_files),
            env_values,
            tier,
            interpreter_prefix,
            verified_metadata_root_absence,
            (!inventories.is_empty()).then_some(inventories),
            Some(index),
        )
    }

    fn method_projection<'a>(
        &'a self,
        file: &str,
        closure: &IndexedClosure,
        index: &DynamicTraceIndex,
    ) -> Option<MethodProjection<'a>> {
        let observed = index.by_test_file.get(file)?;
        if !observed.verified_pep669_audit || !observed.verified_symbols {
            return None;
        }
        let mut candidate = None;
        for (node, slot) in closure.visited.iter().enumerate() {
            if slot.is_none() || !self.node_meta[node].is_py {
                continue;
            }
            let path = &self.node_names[node];
            let parsed = self.py_files.get(path)?;
            if parsed.parse_fallback {
                return None;
            }
            if parsed.method_returns.is_empty() {
                continue;
            }
            // A key can omit a single expression in a single module. Do not
            // choose between providers based on which method happened to run.
            if candidate.is_some() || parsed.method_returns.len() != 1 {
                return None;
            }
            let (method, digest) = parsed.method_returns.first_key_value()?;
            let (class, _) = method.split_once('.')?;
            let module = self.path_to_module.get(path)?;
            if path == file
                || self.module_to_all_paths.get(module)?.len() != 1
                || self.node_meta[node].raw_hash.is_none()
                || self
                    .case_leaf_exclusions
                    .get(file)
                    .is_some_and(|assets| assets.contains_key(path))
                || observed.read_assets.contains(path)
                || observed.boot_absent_assets.contains(path)
                || observed
                    .executed_symbols
                    .contains(&format!("{path}::{method}"))
            {
                return None;
            }
            // A source-introspection fallback sets raw_source_flags for every
            // node. Inspect asset edges separately so a real read (including a
            // mixed read/import edge) cannot be mistaken for a plain import.
            for owner in self.reverse_deps.get(path)? {
                if closure.visited[*self.node_index.get(owner)? as usize].is_none() {
                    continue;
                }
                let edge = self.forward_deps.get(owner)?.get(path)?;
                if edge.kinds.contains(&EdgeKind::RepoAssetLiteral)
                    || edge.kinds.contains(&EdgeKind::RepoAssetDirPrefix)
                    || edge.kinds.contains(&EdgeKind::DynamicTraceAsset)
                {
                    return None;
                }
            }
            candidate = Some(MethodProjection {
                node,
                digest,
                module: format!("{path}::<module>"),
                class: format!("{path}::{class}"),
            });
        }
        candidate
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_cache_keys_internal(
        &self,
        file_filter: Option<&BTreeSet<String>>,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
        interpreter_prefix: Option<&str>,
        verified_metadata_root_absence: bool,
        inventories: Option<&BTreeMap<String, BTreeMap<String, String>>>,
        conditional_index: Option<&DynamicTraceIndex>,
    ) -> Vec<TestCacheKeyRecord> {
        let force_raw_hashes = tier != ConfidenceTier::StrictImpacted;
        let symbol_aware = !force_raw_hashes && self.config.symbol_level_tia;

        let test_files: Vec<&String> = match file_filter {
            None => self.tests_by_file.keys().collect(),
            Some(selected) => selected
                .iter()
                .filter(|tf| self.tests_by_file.contains_key(*tf))
                .collect(),
        };
        if test_files.is_empty() {
            return Vec::new();
        }

        let env_view = PlatformEnvView::new(
            env_values,
            &self.config.project.env_allowlist_prefixes,
            &self.config.platform_tag,
        );

        // Compute transitive closure digests per selected test file once in parallel over
        // dense integer node indices (zero per-walk String clones or BTreeMap allocations).
        let closures: BTreeMap<&str, _> = test_files
            .par_iter()
            .filter_map(|&tf| {
                let mut uses_raw = force_raw_hashes
                    || self
                        .py_files
                        .get(tf)
                        .map(|p| p.uses_source_introspection || p.parse_fallback)
                        .unwrap_or(true);

                let mut missing_dep: Option<String> = None;
                let mut projection = None;
                let scoped_leaves = symbol_aware
                    .then(|| self.case_leaf_exclusions.get(tf))
                    .flatten();
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"pyrn.closure.v1\0");

                let proofs = inventories
                    .and_then(|files| files.get(tf))
                    .filter(|proofs| {
                        !proofs.is_empty()
                            && self.metadata_inventory_dirs(tf).is_some_and(|eligible| {
                                proofs.iter().all(|(dir, digest)| {
                                    eligible.contains(dir) && !digest.is_empty()
                                })
                            })
                    });
                let (closure_len, use_sym) = if let Some(indexed) =
                    self.cache_dependency_closure_indexed(tf, symbol_aware && !uses_raw, proofs)
                {
                    uses_raw =
                        uses_raw || indexed.source_introspection || indexed.has_unresolved_ns;
                    // Only a closed import chain can bind its named provider slice.
                    let passive = if symbol_aware {
                        self.passive_provider_digest(tf, &indexed)
                    } else {
                        None
                    };
                    if let Some(index) = conditional_index {
                        if !uses_raw || passive.is_some() {
                            return None;
                        }
                        projection = Some(self.method_projection(tf, &indexed, index)?);
                        hasher.update(b"pyrn.conditional-method.v1\0");
                    }
                    let use_sym = symbol_aware && !uses_raw && !indexed.has_unresolved_ns;
                    hasher.update(if uses_raw {
                        b"raw\0"
                    } else if use_sym {
                        b"sym\0"
                    } else {
                        b"ast\0"
                    });

                    let mut count = 0usize;
                    for (i, slot) in indexed.visited.iter().enumerate() {
                        let meta = &self.node_meta[i];
                        if meta.is_hub {
                            continue;
                        }
                        let Some((_r, _exp, ref sym_filter)) = *slot else {
                            continue;
                        };
                        count += 1;
                        let dep = &self.node_names[i];
                        hasher.update(dep.as_bytes());
                        hasher.update(b"=");
                        // A missing module has no edge to change an older key
                        // that was computed without tracking its presence.
                        if meta.has_lookup_probe {
                            hasher.update(b"pyrn.lookup.v1\0");
                        }
                        if scoped_leaves.is_some_and(|assets| assets.contains_key(dep)) {
                            // Bind these bytes per case below. The path remains part of
                            // the shared digest, including when it is added or removed.
                            hasher.update(b"case-asset\n");
                            continue;
                        }
                        if let Some(method) = &projection
                            && method.node == i
                        {
                            hasher.update(b"method-return\0");
                            hasher.update(method.digest.as_bytes());
                        } else if let Some((provider, digest)) = &passive
                            && *provider == dep.as_str()
                        {
                            hasher.update(b"passive-provider-v1\0");
                            hasher.update(digest.as_bytes());
                        } else if uses_raw || indexed.raw_source_flags[i] {
                            match meta.raw_hash.as_deref() {
                                Some(d) => {
                                    hasher.update(d.as_bytes());
                                }
                                None => {
                                    if missing_dep.is_none() {
                                        missing_dep = Some(dep.clone());
                                    }
                                    hasher.update(b"MISSING");
                                }
                            }
                        } else if meta.is_py {
                            if meta.parse_fallback {
                                hasher.update(meta.py_raw_hash.as_bytes());
                            } else if use_sym {
                                match sym_filter {
                                    SymbolFilter::All => {
                                        hasher.update(meta.ast_hash.as_bytes());
                                    }
                                    SymbolFilter::Named(names) => {
                                        let scoped = self.py_files[dep].symbol_scoped_digest(names);
                                        hasher.update(scoped.as_bytes());
                                    }
                                    SymbolFilter::PreambleOnly => {
                                        if meta.is_pkg_init {
                                            hasher.update(b"init:");
                                            hasher.update(meta.ast_hash.as_bytes());
                                        } else {
                                            hasher.update(b"pre:");
                                            hasher.update(meta.preamble_hash.as_bytes());
                                        }
                                    }
                                }
                            } else {
                                hasher.update(meta.ast_hash.as_bytes());
                            }
                        } else {
                            match meta.raw_hash.as_deref() {
                                Some(d) => {
                                    hasher.update(d.as_bytes());
                                }
                                None => {
                                    if missing_dep.is_none() {
                                        missing_dep = Some(dep.clone());
                                    }
                                    hasher.update(b"MISSING");
                                }
                            }
                        }
                        hasher.update(b"\n");
                    }
                    (count, use_sym)
                } else {
                    if conditional_index.is_some() {
                        return None;
                    }
                    let use_sym = symbol_aware && !uses_raw;
                    hasher.update(if uses_raw {
                        b"raw\0"
                    } else if use_sym {
                        b"sym\0"
                    } else {
                        b"ast\0"
                    });
                    let mut count = 0usize;
                    if !is_virtual_hub_node(tf) {
                        count = 1;
                        hasher.update(tf.as_bytes());
                        hasher.update(b"=");
                        match self.raw_hashes.get(tf) {
                            Some(d) => hasher.update(d.as_bytes()),
                            None => {
                                missing_dep = Some(tf.clone());
                                hasher.update(b"MISSING")
                            }
                        };
                        hasher.update(b"\n");
                    }
                    (count, use_sym)
                };

                if let Some(proofs) = proofs {
                    hasher.update(b"pyrn.closure.metadata-inventories.v1\0");
                    hasher.update(&(proofs.len() as u64).to_le_bytes());
                    for (dir, digest) in proofs {
                        hasher.update(&(dir.len() as u64).to_le_bytes());
                        hasher.update(dir.as_bytes());
                        hasher.update(&(digest.len() as u64).to_le_bytes());
                        hasher.update(digest.as_bytes());
                    }
                }
                let closure_digest = hasher.finalize().to_hex().to_string();
                Some((
                    tf.as_str(),
                    (
                        (closure_len, uses_raw, use_sym, closure_digest, missing_dep),
                        projection,
                    ),
                ))
            })
            .collect();

        // Keep every definition in the dependency graph. A result, however, belongs
        // to one pytest node ID. With repeated bindings we cannot infer which
        // definition survived import, even if the function bodies look identical.
        let mut indices = Vec::new();
        let mut seen = HashSet::new();
        let mut redefined = HashSet::new();
        for file in test_files {
            seen.clear();
            for &idx in &self.tests_by_file[file] {
                let id = self.tests[idx].nodeid.as_str();
                if seen.insert(id) {
                    indices.push(idx);
                } else {
                    redefined.insert(id);
                }
            }
        }
        indices.sort_unstable();

        let build_record = |idx: usize| -> TestCacheKeyRecord {
            let t = &self.tests[idx];
            let mut safety = self.test_safety[idx].clone();
            let reads_interpreter_prefix = self
                .test_reads_interpreter_prefix
                .get(idx)
                .copied()
                .unwrap_or(false);
            if reads_interpreter_prefix && interpreter_prefix.is_none() && !safety.is_tainted() {
                safety = CacheSafety::TaintedAlwaysRun {
                    reasons: vec!["runtime:unverified_interpreter_prefix".to_owned()],
                };
            }
            let metadata_root_verified = verified_metadata_root_absence
                && self.has_verified_metadata_root_absence(&t.file_path);
            if !metadata_root_verified
                && self.requires_metadata_root_absence(&t.file_path)
                && !safety.is_tainted()
            {
                safety = CacheSafety::TaintedAlwaysRun {
                    reasons: vec!["runtime:unverified_metadata_root_absence".to_owned()],
                };
            }
            let (mut closure_len, uses_raw, use_sym, closure_digest, missing_dep) = closures
                .get(t.file_path.as_str())
                .map(|((c, r, s, d, m), _)| (*c, *r, *s, d.as_str(), m.as_deref()))
                .unwrap_or((0, true, false, "EMPTY", None));
            let missing = missing_dep.map(|dep| format!("unindexed_closure_dep:{dep}"));
            let duplicate = redefined
                .contains(t.nodeid.as_str())
                .then(|| "duplicate_test_definition".to_owned());
            for tag in missing.into_iter().chain(duplicate) {
                match &mut safety {
                    CacheSafety::TaintedAlwaysRun { reasons } => {
                        if !reasons.contains(&tag) {
                            reasons.push(tag);
                            reasons.sort();
                        }
                    }
                    _ => {
                        safety = CacheSafety::TaintedAlwaysRun { reasons: vec![tag] };
                    }
                }
            }

            let mut key_hasher = blake3::Hasher::new();
            key_hasher.update(DOMAIN_TEST_KEY.as_bytes());
            key_hasher.update(b"\0");
            key_hasher.update(self.env_fingerprint.as_bytes());
            key_hasher.update(b"\0");
            if let Some(workspace) = &self.workspace {
                key_hasher.update(workspace.fingerprint(&t.file_path).as_bytes());
                key_hasher.update(b"\0");
            }
            key_hasher.update(tier.as_str().as_bytes());
            key_hasher.update(b"\0");
            key_hasher.update(t.nodeid.as_bytes());
            key_hasher.update(b"\0");
            key_hasher.update(t.ast_hash.as_bytes());
            key_hasher.update(b"\0");
            key_hasher.update(closure_digest.as_bytes());
            key_hasher.update(b"\0");
            if symbol_aware && let Some(assets) = self.case_leaf_exclusions.get(&t.file_path) {
                key_hasher.update(b"pyrn.case-assets.v1\0");
                for (asset, excluded) in assets {
                    key_hasher.update(&(asset.len() as u64).to_le_bytes());
                    key_hasher.update(asset.as_bytes());
                    if excluded.contains(&idx) {
                        key_hasher.update(b"\0");
                        closure_len -= 1;
                    } else {
                        key_hasher.update(b"\x01");
                        key_hasher.update(self.raw_hashes[asset].as_bytes());
                    }
                }
            }
            if metadata_root_verified {
                key_hasher.update(b"pyrn.metadata-root-absence.v1\0");
            }
            if let Some(assets) = self.test_boot_absent_assets.get(&t.nodeid) {
                key_hasher.update(b"absent-boot-assets\0");
                key_hasher.update(&(assets.len() as u64).to_le_bytes());
                for asset in assets {
                    key_hasher.update(&(asset.len() as u64).to_le_bytes());
                    key_hasher.update(asset.as_bytes());
                }
            }
            if reads_interpreter_prefix && let Some(prefix) = interpreter_prefix {
                key_hasher.update(b"interpreter-prefix\0");
                key_hasher.update(prefix.as_bytes());
                key_hasher.update(b"\0");
            }

            // Hash allowlisted environment prefixes (e.g., `DJANGO_*`) deterministically
            if !env_view.allowlisted_bytes.is_empty() {
                key_hasher.update(&env_view.allowlisted_bytes);
            }

            // Hash explicitly read environment variables (static AST + dynamic `os.environ` proxy)
            if let CacheSafety::EnvDependentCacheable { ref env_keys } = safety {
                let mut seen_read_keys: BTreeSet<Cow<'_, str>> = BTreeSet::new();
                for k in env_keys {
                    let norm_k = env_view.normalize_key(k);
                    if env_view.is_ignored_or_allowlisted(norm_k.as_ref()) {
                        continue;
                    }
                    seen_read_keys.insert(norm_k);
                }
                for norm_k in seen_read_keys {
                    key_hasher.update(b"READ:");
                    key_hasher.update(norm_k.as_bytes());
                    key_hasher.update(b"=");
                    if let Some(v) = env_view.get_normalized(norm_k.as_ref()) {
                        key_hasher.update(b"SET:");
                        key_hasher.update(v.as_bytes());
                    } else {
                        key_hasher.update(b"UNSET");
                    }
                    key_hasher.update(b"\n");
                }
            }

            TestCacheKeyRecord {
                nodeid: t.nodeid.clone(),
                file_path: t.file_path.clone(),
                cache_key: key_hasher.finalize().to_hex().to_string(),
                safety,
                closure_file_count: closure_len,
                uses_raw_hash: uses_raw,
                uses_symbol_hashing: use_sym,
            }
        };

        if let Some(index) = conditional_index {
            return indices
                .into_par_iter()
                .filter_map(|idx| {
                    let test = &self.tests[idx];
                    let (_, projection) = closures.get(test.file_path.as_str())?;
                    if !projection.as_ref()?.observed_initialization(
                        index,
                        &test.file_path,
                        &test.nodeid,
                    ) {
                        return None;
                    }
                    let record = build_record(idx);
                    (!record.safety.is_tainted()).then_some(record)
                })
                .collect();
        }
        indices.into_par_iter().map(build_record).collect()
    }

    /// Compute deterministic 64-hex BLAKE3 empty-collection cache keys (`pyrn.collection-key.v3`)
    /// for every discovered test file, pairing each key with its fail-closed static collection
    /// surface proof over the file's transitive top-level import & `PackageInit` closure.
    #[must_use]
    pub fn compute_file_collection_keys(
        &self,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
    ) -> Vec<FileCollectionKeyRecord> {
        let env_view = PlatformEnvView::new(
            env_values,
            &self.config.project.env_allowlist_prefixes,
            &self.config.platform_tag,
        );

        let test_files: Vec<String> = self.tests_by_file.keys().cloned().collect();
        test_files
            .par_iter()
            .map(|tf| self.compute_file_collection_key_internal(tf, &env_view, tier))
            .collect()
    }

    /// Compute the deterministic empty-collection cache key and static collection-surface proof
    /// for a single repository-relative Python file path.
    #[must_use]
    pub fn compute_file_collection_key_for_path(
        &self,
        file_path: &str,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
    ) -> FileCollectionKeyRecord {
        let env_view = PlatformEnvView::new(
            env_values,
            &self.config.project.env_allowlist_prefixes,
            &self.config.platform_tag,
        );
        self.compute_file_collection_key_internal(file_path, &env_view, tier)
    }

    fn compute_file_collection_key_internal(
        &self,
        tf: &str,
        env_view: &PlatformEnvView<'_>,
        tier: ConfidenceTier,
    ) -> FileCollectionKeyRecord {
        let (pure_static, closure) = self.collection_import_closure(tf);
        let mut key_hasher = blake3::Hasher::new();
        key_hasher.update(DOMAIN_COLLECTION_KEY.as_bytes());
        key_hasher.update(b"\0");
        key_hasher.update(self.env_fingerprint.as_bytes());
        key_hasher.update(b"\0");
        if let Some(workspace) = &self.workspace {
            key_hasher.update(workspace.fingerprint(tf).as_bytes());
            key_hasher.update(b"\0");
        }
        key_hasher.update(tier.as_str().as_bytes());
        key_hasher.update(b"\0");
        key_hasher.update(tf.as_bytes());
        key_hasher.update(b"\0");

        let mut closure_env_keys: BTreeSet<Cow<'_, str>> = BTreeSet::new();
        for dep in &closure {
            key_hasher.update(dep.as_bytes());
            key_hasher.update(b"=");
            let d = self
                .raw_hashes
                .get(dep)
                .map(String::as_str)
                .unwrap_or("MISSING");
            key_hasher.update(d.as_bytes());
            key_hasher.update(b"\n");
            if let Some(parsed) = self.py_files.get(dep) {
                if parsed.has_lookup_probe {
                    key_hasher.update(b"pyrn.lookup.v1\0");
                }
                for k in &parsed.env_vars_read {
                    closure_env_keys.insert(env_view.normalize_key(k));
                }
            }
        }
        key_hasher.update(b"\0");

        if !env_view.allowlisted_bytes.is_empty() {
            key_hasher.update(&env_view.allowlisted_bytes);
        }
        for norm_k in closure_env_keys {
            if env_view.is_ignored_or_allowlisted(norm_k.as_ref()) {
                continue;
            }
            key_hasher.update(b"READ:");
            key_hasher.update(norm_k.as_bytes());
            key_hasher.update(b"=");
            if let Some(v) = env_view.get_normalized(norm_k.as_ref()) {
                key_hasher.update(b"SET:");
                key_hasher.update(v.as_bytes());
            } else {
                key_hasher.update(b"UNSET");
            }
            key_hasher.update(b"\n");
        }

        FileCollectionKeyRecord {
            file_path: tf.to_owned(),
            cache_key: key_hasher.finalize().to_hex().to_string(),
            pure_static_collection_surface: pure_static && !self.requires_metadata_root_absence(tf),
            closure_file_count: closure.len(),
        }
    }
}

#[cfg(test)]
mod conditional_method_tests {
    use super::*;
    use crate::{DynamicTestTrace, DynamicTraceFile, GraphConfig, InMemoryTree};

    const PROVIDER: &str = r#"from __future__ import annotations
import dataclasses

@dataclasses.dataclass(slots=True)
class Lookup:
    key: str

    def search(self, value):
        return value
"#;
    const TEST: &str = r#"import inspect
from provider import Lookup

def helper():
    return inspect.getsource(Lookup)

def test_ok():
    assert True

def test_unobserved():
    assert True
"#;
    const FILE: &str = "test_consumer.py";
    const NODE: &str = "test_consumer.py::test_ok";

    fn trace() -> DynamicTraceFile {
        DynamicTraceFile {
            monitoring_backend: "sys.monitoring+audit+environ+symbols+reflect_lines+getattr_ctx"
                .into(),
            tests: vec![DynamicTestTrace {
                nodeid: NODE.into(),
                file_path: FILE.into(),
                outcome: "passed".into(),
                executed_py_files: vec![FILE.into(), "provider.py".into()],
                executed_symbols: vec![
                    NODE.into(),
                    "provider.py::<module>".into(),
                    "provider.py::Lookup".into(),
                ],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn keys(
        provider: &str,
        test: &str,
        traces: DynamicTraceFile,
        tier: ConfidenceTier,
    ) -> (Vec<TestCacheKeyRecord>, Vec<TestCacheKeyRecord>) {
        let mut tree = InMemoryTree::default();
        tree.insert("provider.py", provider.as_bytes().to_vec());
        tree.insert(FILE, test.as_bytes().to_vec());
        tree.insert("other.py", PROVIDER.as_bytes().to_vec());
        let index = DynamicTraceIndex::from_trace_file(traces);
        let graph = DependencyGraph::build(
            &tree,
            Some(&index),
            GraphConfig {
                symbol_level_tia: true,
                ..Default::default()
            },
        );
        let files = BTreeSet::from([FILE.to_owned()]);
        let env = BTreeMap::new();
        let ordinary = graph.compute_all_cache_keys(&env, tier);
        let conditional = graph.conditional_method_keys(
            &files,
            &env,
            tier,
            None,
            false,
            &BTreeMap::new(),
            &index,
        );
        (ordinary, conditional)
    }

    #[test]
    fn redefined_tests_cannot_use_ordinary_or_conditional_cache_hits() {
        let tier = ConfidenceTier::StrictImpacted;
        let test = format!("{TEST}\ndef test_ok():\n    assert True\n");
        let (ordinary, conditional) = keys(PROVIDER, &test, trace(), tier);
        assert_eq!(ordinary.len(), 2);
        assert!(matches!(
            &ordinary.iter().find(|rec| rec.nodeid == NODE).unwrap().safety,
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "duplicate_test_definition")
        ));
        assert!(conditional.is_empty());
    }

    #[test]
    fn conditional_key_only_projects_one_return_for_an_observed_item() {
        let tier = ConfidenceTier::StrictImpacted;
        let (ordinary, before) = keys(PROVIDER, TEST, trace(), tier);
        assert_eq!(ordinary.len(), 2);
        assert!(ordinary[0].uses_raw_hash);
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].nodeid, NODE);
        assert!(before[0].uses_raw_hash);
        assert_eq!(ordinary[0].closure_file_count, before[0].closure_file_count);
        assert_ne!(ordinary[0].cache_key, before[0].cache_key);
        let changed = PROVIDER.replace(
            "return value",
            "return value.upper() if isinstance(value, str) else value",
        );
        let (raw_after, after) = keys(&changed, TEST, trace(), tier);
        assert_ne!(ordinary[0].cache_key, raw_after[0].cache_key);
        assert_eq!(before[0].cache_key, after[0].cache_key);
        for (provider, test) in [
            (format!("{PROVIDER}# edit\n"), TEST.to_owned()),
            (PROVIDER.to_owned(), format!("{TEST}# edit\n")),
        ] {
            let (_, edited) = keys(&provider, &test, trace(), tier);
            assert_ne!(before[0].cache_key, edited[0].cache_key);
        }
    }

    #[test]
    fn conditional_keys_require_complete_unambiguous_evidence() {
        let tier = ConfidenceTier::StrictImpacted;
        let rejected = |traces| assert!(keys(PROVIDER, TEST, traces, tier).1.is_empty());
        let mut unverified = trace();
        unverified.monitoring_backend = "sys.monitoring+audit+environ".into();
        rejected(unverified);
        for missing in [NODE, "provider.py::<module>", "provider.py::Lookup"] {
            let mut incomplete = trace();
            incomplete.tests[0]
                .executed_symbols
                .retain(|s| s != missing);
            rejected(incomplete);
        }
        let mut called = trace();
        called.tests[0]
            .executed_symbols
            .push("provider.py::Lookup.search".into());
        rejected(called);
        let mut read = trace();
        read.tests[0].read_assets.push("provider.py".into());
        rejected(read);
        let mut failed = trace();
        failed.tests[0].outcome = "failed".into();
        rejected(failed);
        let mut duplicate = trace();
        duplicate.tests.push(duplicate.tests[0].clone());
        rejected(duplicate);
        let mut tainted = trace();
        tainted.tests[0]
            .taint_reasons
            .push("dynamic:subprocess.Popen".into());
        rejected(tainted);
        let double = format!("import other\n{TEST}");
        assert!(keys(PROVIDER, &double, trace(), tier).1.is_empty());
        let invalid = format!("{PROVIDER}if (\n");
        assert!(keys(&invalid, TEST, trace(), tier).1.is_empty());
        let plain = "from provider import Lookup\ndef test_ok(): assert True\n";
        assert!(keys(PROVIDER, plain, trace(), tier).1.is_empty());
        assert!(
            keys(PROVIDER, TEST, trace(), ConfidenceTier::TransitiveImpacted)
                .1
                .is_empty()
        );
    }
}
