//! Deterministic 64-hex BLAKE3 content-addressed cache-key engine (`pyrn.test-key.v2`).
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

use std::collections::{BTreeMap, BTreeSet};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::graph::{CacheSafety, DependencyGraph, SymbolFilter, is_virtual_hub_node};
use crate::parser::is_sandbox_managed_env_key;
use crate::receipt::ConfidenceTier;
use crate::tree::{DOMAIN_COLLECTION_KEY, DOMAIN_TEST_KEY};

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

impl DependencyGraph {
    /// Compute deterministic 64-hex BLAKE3 content-addressed cache keys for every discovered test node.
    #[must_use]
    pub fn compute_all_cache_keys(
        &self,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
    ) -> Vec<TestCacheKeyRecord> {
        self.compute_cache_keys_internal(None, env_values, tier)
    }

    /// Compute deterministic 64-hex BLAKE3 content-addressed cache keys (`pyrn.test-key.v2`)
    /// strictly for test nodes belonging to `selected_files`, avoiding full-suite closure sweeps
    /// during incremental `--tia --cache` runs while producing bit-for-bit identical keys.
    #[must_use]
    pub fn compute_cache_keys_for_files(
        &self,
        selected_files: &BTreeSet<String>,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
    ) -> Vec<TestCacheKeyRecord> {
        if selected_files.is_empty() {
            return Vec::new();
        }
        self.compute_cache_keys_internal(Some(selected_files), env_values, tier)
    }

    fn compute_cache_keys_internal(
        &self,
        file_filter: Option<&BTreeSet<String>>,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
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

        // Pre-encode allowlisted env var entries (`DJANGO_*`, etc.) once across all test nodes.
        let mut allowlisted_env_bytes = Vec::new();
        let mut hashed_env_keys: BTreeSet<&str> = BTreeSet::new();
        for (k, v) in env_values {
            if !is_sandbox_managed_env_key(k)
                && self
                    .config
                    .project
                    .env_allowlist_prefixes
                    .iter()
                    .any(|pref| k.starts_with(pref))
            {
                hashed_env_keys.insert(k.as_str());
                allowlisted_env_bytes.extend_from_slice(b"ALLOW:");
                allowlisted_env_bytes.extend_from_slice(k.as_bytes());
                allowlisted_env_bytes.extend_from_slice(b"=");
                allowlisted_env_bytes.extend_from_slice(v.as_bytes());
                allowlisted_env_bytes.extend_from_slice(b"\n");
            }
        }

        // Compute transitive closure digests per selected test file once in parallel over
        // dense integer node indices (zero per-walk String clones or BTreeMap allocations).
        let closures: BTreeMap<&str, (usize, bool, bool, String, Option<String>)> = test_files
            .par_iter()
            .map(|&tf| {
                let mut uses_raw = force_raw_hashes
                    || self
                        .py_files
                        .get(tf)
                        .map(|p| p.uses_source_introspection || p.parse_fallback)
                        .unwrap_or(true);

                let mut missing_dep: Option<String> = None;
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"pyrn.closure.v1\0");

                let (closure_len, use_sym) = if let Some(indexed) =
                    self.dependency_closure_indexed(tf, symbol_aware && !uses_raw)
                {
                    uses_raw = uses_raw || indexed.source_introspection;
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
                        if uses_raw || indexed.raw_source_flags[i] {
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

                let closure_digest = hasher.finalize().to_hex().to_string();
                (
                    tf.as_str(),
                    (closure_len, uses_raw, use_sym, closure_digest, missing_dep),
                )
            })
            .collect();

        let build_record = |idx: usize| -> TestCacheKeyRecord {
            let t = &self.tests[idx];
            let mut safety = self.test_safety[idx].clone();
            let (closure_len, uses_raw, use_sym, closure_digest, missing_dep) = closures
                .get(t.file_path.as_str())
                .map(|(c, r, s, d, m)| (*c, *r, *s, d.as_str(), m.as_deref()))
                .unwrap_or((0, true, false, "EMPTY", None));
            if let Some(dep) = missing_dep {
                let tag = format!("unindexed_closure_dep:{dep}");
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
            key_hasher.update(tier.as_str().as_bytes());
            key_hasher.update(b"\0");
            key_hasher.update(t.nodeid.as_bytes());
            key_hasher.update(b"\0");
            key_hasher.update(t.ast_hash.as_bytes());
            key_hasher.update(b"\0");
            key_hasher.update(closure_digest.as_bytes());
            key_hasher.update(b"\0");

            // Hash allowlisted environment prefixes (e.g., `DJANGO_*`) deterministically
            if !allowlisted_env_bytes.is_empty() {
                key_hasher.update(&allowlisted_env_bytes);
            }

            // Hash explicitly read environment variables (static AST + dynamic `os.environ` proxy)
            if let CacheSafety::EnvDependentCacheable { ref env_keys } = safety {
                for k in env_keys {
                    if hashed_env_keys.contains(k.as_str()) || is_sandbox_managed_env_key(k) {
                        continue;
                    }
                    key_hasher.update(b"READ:");
                    key_hasher.update(k.as_bytes());
                    key_hasher.update(b"=");
                    if let Some(v) = env_values.get(k) {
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

        match file_filter {
            None => (0..self.tests.len())
                .into_par_iter()
                .map(build_record)
                .collect(),
            Some(_) => {
                let mut indices: Vec<usize> = test_files
                    .iter()
                    .filter_map(|tf| self.tests_by_file.get(*tf))
                    .flat_map(|v| v.iter().copied())
                    .collect();
                indices.sort_unstable();
                indices.into_par_iter().map(build_record).collect()
            }
        }
    }

    /// Compute deterministic 64-hex BLAKE3 empty-collection cache keys (`pyrn.collection-key.v2`)
    /// for every discovered test file, pairing each key with its fail-closed static collection
    /// surface proof over the file's transitive top-level import & `PackageInit` closure.
    #[must_use]
    pub fn compute_file_collection_keys(
        &self,
        env_values: &BTreeMap<String, String>,
        tier: ConfidenceTier,
    ) -> Vec<FileCollectionKeyRecord> {
        let allowlisted_env: Vec<(&str, &str)> = env_values
            .iter()
            .filter(|(k, _)| {
                !is_sandbox_managed_env_key(k)
                    && self
                        .config
                        .project
                        .env_allowlist_prefixes
                        .iter()
                        .any(|pref| k.starts_with(pref))
            })
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let test_files: Vec<String> = self.tests_by_file.keys().cloned().collect();
        test_files
            .par_iter()
            .map(|tf| {
                self.compute_file_collection_key_internal(tf, env_values, &allowlisted_env, tier)
            })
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
        let allowlisted_env: Vec<(&str, &str)> = env_values
            .iter()
            .filter(|(k, _)| {
                !is_sandbox_managed_env_key(k)
                    && self
                        .config
                        .project
                        .env_allowlist_prefixes
                        .iter()
                        .any(|pref| k.starts_with(pref))
            })
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        self.compute_file_collection_key_internal(file_path, env_values, &allowlisted_env, tier)
    }

    fn compute_file_collection_key_internal(
        &self,
        tf: &str,
        env_values: &BTreeMap<String, String>,
        allowlisted_env: &[(&str, &str)],
        tier: ConfidenceTier,
    ) -> FileCollectionKeyRecord {
        let (pure_static, closure) = self.collection_import_closure(tf);
        let mut key_hasher = blake3::Hasher::new();
        key_hasher.update(DOMAIN_COLLECTION_KEY.as_bytes());
        key_hasher.update(b"\0");
        key_hasher.update(self.env_fingerprint.as_bytes());
        key_hasher.update(b"\0");
        key_hasher.update(tier.as_str().as_bytes());
        key_hasher.update(b"\0");
        key_hasher.update(tf.as_bytes());
        key_hasher.update(b"\0");

        let mut closure_env_keys: BTreeSet<&str> = BTreeSet::new();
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
                for k in &parsed.env_vars_read {
                    closure_env_keys.insert(k.as_str());
                }
            }
        }
        key_hasher.update(b"\0");

        let mut hashed_env_keys: BTreeSet<&str> = BTreeSet::new();
        for &(k, v) in allowlisted_env {
            hashed_env_keys.insert(k);
            key_hasher.update(b"ALLOW:");
            key_hasher.update(k.as_bytes());
            key_hasher.update(b"=");
            key_hasher.update(v.as_bytes());
            key_hasher.update(b"\n");
        }
        for k in closure_env_keys {
            if hashed_env_keys.contains(k) || is_sandbox_managed_env_key(k) {
                continue;
            }
            key_hasher.update(b"READ:");
            key_hasher.update(k.as_bytes());
            key_hasher.update(b"=");
            if let Some(v) = env_values.get(k) {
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
            pure_static_collection_surface: pure_static,
            closure_file_count: closure.len(),
        }
    }
}
