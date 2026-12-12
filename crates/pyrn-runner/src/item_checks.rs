//! Live-input witnesses for a narrow subset of raw Verify passes.
//! Only the worker can compare an earlier pass with a collected item.
//! Never add a conditional candidate to the pre-collection exclusions.
use crate::directory_inventory::DirectoryInventories;
use crate::fixture_lifecycle::FixtureLifecycles;
use crate::protocol::RunReport;
use crate::supervisor::RunConfig;
use pyrn_core::cache::{CachedTestEntry, CasTestCache};
use pyrn_core::dynamic::DynamicTraceIndex;
use pyrn_core::graph::DependencyGraph;
use pyrn_core::key::TestCacheKeyRecord;
use pyrn_core::receipt::{ConfidenceTier, SlotRole};
use std::collections::{BTreeMap, BTreeSet};

const STRICT: ConfidenceTier = ConfidenceTier::StrictImpacted;
pub(super) const MAX_ITEMS: usize = 256;

pub(super) struct Scope<'a> {
    pub env: &'a BTreeMap<String, String>,
    pub prefix: Option<&'a str>,
    pub inventory: &'a DirectoryInventories,
    pub checkout: &'a str,
    pub lifecycle: &'a FixtureLifecycles,
}

pub(super) fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn witness(ordinary: &str, projected: &str, node: &str, checkout: &str, inputs: &str) -> String {
    // The database lookup binds role, project, environment and tier. Also bind
    // the witness to the original raw key, projected closure, node and checkout.
    let mut tag = blake3::Hasher::new_derive_key("pyrn.verify.live-inputs.v1");
    for part in [ordinary, projected, node, checkout, inputs] {
        tag.update(&(part.len() as u64).to_le_bytes());
        tag.update(part.as_bytes());
    }
    format!("input1:{}:{inputs}", &tag.finalize().to_hex()[..56])
}

fn offered_input(
    row: &CachedTestEntry,
    key: &TestCacheKeyRecord,
    projected: &str,
    checkout: &str,
) -> Option<String> {
    if row.role != SlotRole::Verify
        || row.nodeid != key.nodeid
        || row.cache_key == key.cache_key
        || row.outcome != "passed"
        || row.confidence_tier != STRICT.as_str()
    {
        return None;
    }
    let (_, inputs) = row.witness_128b.rsplit_once(':')?;
    (digest(inputs)
        && row.witness_128b == witness(&row.cache_key, projected, &key.nodeid, checkout, inputs))
    .then(|| inputs.to_owned())
}

pub(super) fn supported(cfg: &RunConfig) -> bool {
    cfg.role == SlotRole::Verify
        && cfg.tier == STRICT
        && cfg.trace_granularity == "test"
        && !cfg.collect_only
        && !cfg.ndjson
        && !cfg.coverage_enabled()
        && cfg.reruns == 0
        && !cfg.last_failed
        && !cfg.failed_first
        && cfg.maxfail.is_none_or(|n| n == 0)
        && cfg.markers.is_none()
        && cfg.keyword.is_none()
}

impl Scope<'_> {
    fn projected(
        &self,
        graph: &DependencyGraph,
        index: &DynamicTraceIndex,
        files: &BTreeSet<String>,
    ) -> BTreeMap<String, String> {
        if files.is_empty() {
            return BTreeMap::new();
        }
        let mut candidates = graph.conditional_method_keys(
            files,
            self.env,
            STRICT,
            self.prefix,
            self.inventory.verified_metadata_root_absence(),
            &self
                .inventory
                .verified_metadata_inventories(files, graph, SlotRole::Verify),
            index,
        );
        super::apply_checkout_scoping_to_test_keys(
            &mut candidates,
            graph,
            index,
            STRICT,
            self.checkout,
        );
        self.inventory.bind_keys(&mut candidates, index, graph);
        candidates
            .into_iter()
            .filter(|r| {
                r.uses_raw_hash
                    && !r.safety.is_tainted()
                    && !self.lifecycle.contains_test(r)
                    && self
                        .inventory
                        .has_proof(index, graph, &r.nodeid, &r.file_path)
            })
            .map(|r| (r.nodeid, r.cache_key))
            .collect()
    }

    pub(super) fn checks(
        &self,
        graph: &DependencyGraph,
        index: &DynamicTraceIndex,
        records: &BTreeMap<String, TestCacheKeyRecord>,
        cas: &CasTestCache,
        partition: &str,
        whole_file: impl Fn(&str) -> bool,
    ) -> BTreeMap<String, String> {
        let mut checks = BTreeMap::new();
        if !graph.py_files.values().any(|p| p.has_method_projection()) {
            return checks;
        }
        let mut files = BTreeSet::new();
        for (nid, r) in records {
            if nid.len() > 1024 || self.lifecycle.contains_test(r) || !whole_file(&r.file_path) {
                continue;
            }
            let Some((file, name)) = nid.split_once("::") else {
                continue;
            };
            if file != r.file_path
                || !graph
                    .py_files
                    .get(file)
                    .is_some_and(|p| p.item_input_candidates.contains(name))
            {
                continue;
            }
            checks.insert(nid.clone(), "capture".to_owned());
            // The first complete trace may refine a cold key's raw/tainted
            // flags. Capture now, but require the refined flags for reuse.
            if r.uses_raw_hash
                && !r.safety.is_tainted()
                && index.has_verified_symbols_base_trace(nid)
            {
                files.insert(file.to_owned());
            }
            if checks.len() >= MAX_ITEMS {
                break;
            }
        }
        for (nid, projected) in self.projected(graph, index, &files) {
            let Some(permit) = checks.get_mut(&nid) else {
                continue;
            };
            let Some(key) = records.get(&nid) else {
                continue;
            };
            if !key.uses_raw_hash || key.safety.is_tainted() {
                continue;
            }
            // A failed optional lookup never prevents normal execution.
            if let Ok(rows) = cas.item_check_candidates(&graph.project_fingerprint, partition, &nid)
                && let Some(inputs) = rows
                    .iter()
                    .find_map(|row| offered_input(row, key, &projected, self.checkout))
            {
                *permit = inputs;
            }
        }
        checks
    }

    pub(super) fn witnesses(
        &self,
        graph: &DependencyGraph,
        index: &DynamicTraceIndex,
        records: &BTreeMap<String, TestCacheKeyRecord>,
        report: &RunReport,
        requested: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        if requested.is_empty()
            || !report.trace_symbols_verified
            || report.worker_restarts != 0
            || !report.collection_errors.is_empty()
            || !report.trace_reflect_lines_verified
        {
            return out;
        }
        let mut seen = BTreeSet::new();
        let mut inputs = BTreeMap::new();
        let mut files = BTreeSet::new();
        for tr in &report.traces {
            if !requested.contains_key(&tr.nodeid) {
                continue;
            }
            if !seen.insert(&tr.nodeid) {
                return out;
            }
            let Some(val) = tr.verified_item_inputs.as_deref() else {
                continue;
            };
            let Some(r) = records.get(&tr.nodeid) else {
                continue;
            };
            if tr.outcome == "passed"
                && tr.taint_reasons.is_empty()
                && tr.file_path == r.file_path
                && r.uses_raw_hash
                && !r.safety.is_tainted()
                && digest(val)
            {
                files.insert(r.file_path.clone());
                inputs.insert(tr.nodeid.as_str(), val);
            }
        }
        for (node, key) in self.projected(graph, index, &files) {
            if let Some(val) = inputs.get(node.as_str())
                && let Some(r) = records.get(&node)
            {
                out.insert(
                    node.clone(),
                    witness(&r.cache_key, &key, &node, self.checkout, val),
                );
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyrn_core::graph::CacheSafety;
    use pyrn_core::receipt::MAX_CRASH_CAPSULE_BYTES;

    const PROJECTED: &str = "method-projection";
    const CHECKOUT: &str = "checkout-a";

    fn prior_pass() -> (CachedTestEntry, TestCacheKeyRecord) {
        let key = TestCacheKeyRecord {
            nodeid: "test_aliases.py::test_fields".to_owned(),
            file_path: "test_aliases.py".to_owned(),
            cache_key: "b".repeat(64),
            safety: CacheSafety::DeterministicCacheable,
            closure_file_count: 2,
            uses_raw_hash: true,
            uses_symbol_hashing: true,
        };
        let old_key = "a".repeat(64);
        let row = CachedTestEntry {
            witness_128b: witness(&old_key, PROJECTED, &key.nodeid, CHECKOUT, &"cd".repeat(32)),
            cache_key: old_key,
            role: SlotRole::Verify,
            project_fp: "project".to_owned(),
            env_fingerprint: "env".to_owned(),
            nodeid: key.nodeid.clone(),
            outcome: "passed".to_owned(),
            duration_ms: 1.0,
            commit_sha: "older".to_owned(),
            confidence_tier: STRICT.as_str().to_owned(),
            created_at_epoch_s: 1,
            hit_count: 0,
        };
        (row, key)
    }

    #[test]
    fn item_witness_survives_storage_and_invalidates_on_scope_changes() {
        let (row, mut key) = prior_pass();
        assert_eq!(row.witness_128b.len(), MAX_CRASH_CAPSULE_BYTES);
        let mut cache = CasTestCache::open_in_memory().unwrap();
        cache.put_passing_batch(&[row]).unwrap();
        let candidates = cache
            .item_check_candidates("project", "env", &key.nodeid)
            .unwrap();
        let row = &candidates[0];
        assert_eq!(
            offered_input(row, &key, PROJECTED, CHECKOUT),
            Some("cd".repeat(32))
        );
        assert_eq!(
            offered_input(row, &key, "changed-dependency", CHECKOUT),
            None
        );
        assert_eq!(offered_input(row, &key, PROJECTED, "checkout-b"), None);
        // An unchanged raw key belongs to the ordinary lookup path.
        key.cache_key.clone_from(&row.cache_key);
        assert_eq!(offered_input(row, &key, PROJECTED, CHECKOUT), None);
    }

    #[test]
    fn item_witness_requires_a_strict_verify_pass() {
        let (row, key) = prior_pass();
        for invalid in [
            CachedTestEntry {
                role: SlotRole::Agent,
                ..row.clone()
            },
            CachedTestEntry {
                outcome: "failed".to_owned(),
                ..row.clone()
            },
            CachedTestEntry {
                confidence_tier: ConfidenceTier::FullVerified.as_str().to_owned(),
                ..row
            },
        ] {
            assert_eq!(offered_input(&invalid, &key, PROJECTED, CHECKOUT), None);
        }
    }

    #[test]
    fn item_witness_cannot_move_between_raw_keys_nodes_or_inputs() {
        let (row, mut key) = prior_pass();
        let mut swapped = row.clone();
        swapped.cache_key = "f".repeat(64);
        assert_eq!(offered_input(&swapped, &key, PROJECTED, CHECKOUT), None);
        let mut swapped = row.clone();
        swapped.witness_128b = row.witness_128b.replace(&"cd".repeat(32), &"ef".repeat(32));
        assert_eq!(offered_input(&swapped, &key, PROJECTED, CHECKOUT), None);
        key.nodeid = "test_aliases.py::test_other".to_owned();
        assert_eq!(offered_input(&row, &key, PROJECTED, CHECKOUT), None);
        let swapped = CachedTestEntry {
            nodeid: key.nodeid.clone(),
            ..row
        };
        assert_eq!(offered_input(&swapped, &key, PROJECTED, CHECKOUT), None);
    }

    #[test]
    fn item_witness_rejects_malformed_inputs_even_with_a_matching_tag() {
        let (mut row, key) = prior_pass();
        for inputs in [
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
        ] {
            row.witness_128b = witness(&row.cache_key, PROJECTED, &key.nodeid, CHECKOUT, &inputs);
            assert_eq!(offered_input(&row, &key, PROJECTED, CHECKOUT), None);
        }
        for invalid in ["pass", "input1:", "input1:truncated"] {
            row.witness_128b = invalid.to_owned();
            assert_eq!(offered_input(&row, &key, PROJECTED, CHECKOUT), None);
        }
    }
}
