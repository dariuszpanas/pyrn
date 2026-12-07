//! Dynamic execution trace model produced by the Python 3.12+ PEP 669 `sys.monitoring`
//! + PEP 578 `sys.addaudithook` + `os.environ` read-proxy tracer and consumed by `pyrn-core`.
//!
//! Pure in-memory JSON parsing in the default build; disk loading gated behind `feature = "fs"`.
//!
//! Schema v2 stores `env_vars_read` as a sorted set of variable **names** only (never raw
//! environment values), omits empty per-test collections, and factors common file-level
//! dependencies into `DynamicTraceFile::file_shared` while maintaining full backward-compatible
//! deserialization for legacy schema v1 trace files (`{"KEY": "val" | null}`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::tree::normalize_rel_path;

/// Current dynamic trace schema version (keys-only `env_vars_read`, `file_shared` deduplication).
pub const TRACE_SCHEMA_VERSION_V2: u32 = 2;

/// Return `true` when `monitoring_backend` attests active Python 3.12+ PEP 669 `sys.monitoring`
/// bytecode tracing paired with PEP 578 `sys.addaudithook` and `os.environ` read-proxy capture.
#[must_use]
pub fn is_verified_pep669_audit_backend(backend: &str) -> bool {
    let trimmed = backend.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with("no-")
        && trimmed.contains("sys.monitoring")
        && trimmed.contains("+audit")
        && trimmed.contains("+environ")
}

/// Return `true` when `monitoring_backend` additionally attests complete PEP 669 `PY_START`
/// per-symbol (`rel::qualname`) capture across test execution, boot/import time, and cached
/// non-function-scoped fixture setups (`+symbols`).
#[must_use]
pub fn is_verified_symbol_backend(backend: &str) -> bool {
    is_verified_pep669_audit_backend(backend) && backend.contains("+symbols")
}

/// Return `true` when `monitoring_backend` additionally attests targeted PEP 669 local `LINE`
/// instrumentation over `ParsedPyFile::symbol_reflect_lines` (`+reflect_lines`).
#[must_use]
pub fn is_verified_reflect_lines_backend(backend: &str) -> bool {
    is_verified_symbol_backend(backend) && backend.contains("+reflect_lines")
}

/// Accept BOTH schema v2 (`["FOO", "BAR"]`) and legacy schema v1 (`{"FOO": "val", "BAR": null}`)
/// representations for `env_vars_read`, preserving only variable names and discarding any raw
/// values from legacy files.
fn deserialize_env_vars_read<'de, D>(deserializer: D) -> Result<BTreeSet<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct EnvVarsVisitor;

    impl<'de> Visitor<'de> for EnvVarsVisitor {
        type Value = BTreeSet<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a sequence of environment variable names or a legacy name->value map")
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(BTreeSet::new())
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(BTreeSet::new())
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut out = BTreeSet::new();
            while let Some(key) = seq.next_element::<String>()? {
                out.insert(key);
            }
            Ok(out)
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut out = BTreeSet::new();
            while let Some((key, _discarded_val)) = map.next_entry::<String, IgnoredAny>()? {
                out.insert(key);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_any(EnvVarsVisitor)
}

/// Shared dependencies factored out across all tests in the same file (schema v2).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SharedFileTrace {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executed_py_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executed_symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_assets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listed_dirs: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "BTreeSet::is_empty",
        deserialize_with = "deserialize_env_vars_read"
    )]
    pub env_vars_read: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixtures: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taint_reasons: Vec<String>,
}

impl SharedFileTrace {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.executed_py_files.is_empty()
            && self.executed_symbols.is_empty()
            && self.read_assets.is_empty()
            && self.listed_dirs.is_empty()
            && self.env_vars_read.is_empty()
            && self.fixtures.is_empty()
            && self.markers.is_empty()
            && self.taint_reasons.is_empty()
    }
}

/// One test node's dynamically observed runtime dependencies and execution metadata.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DynamicTestTrace {
    /// Pytest node ID, e.g. `tests/unit/test_a.py::TestCls::test_foo[case1]`.
    pub nodeid: String,
    /// Repository-relative test file path.
    pub file_path: String,
    /// Outcome (`passed`, `failed`, `skipped`, `xfailed`, `error`).
    pub outcome: String,
    /// Wall-clock duration in milliseconds (setup + call + teardown).
    pub duration_ms: f64,
    /// Repository-relative `.py` files whose bytecode executed during this test (`PY_START`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executed_py_files: Vec<String>,
    /// Executed `rel_path::qualname` symbols captured by `PY_START`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executed_symbols: Vec<String>,
    /// Repository-relative non-Python assets opened/read during this test.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_assets: Vec<String>,
    /// Repository-relative directories listed/globbed during this test (`os.listdir`/`os.scandir`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listed_dirs: Vec<String>,
    /// Environment variable **names** actually read during this test (captured via `os.environ`
    /// read proxy and `os.getenv`). Raw values are never persisted.
    #[serde(
        default,
        skip_serializing_if = "BTreeSet::is_empty",
        deserialize_with = "deserialize_env_vars_read"
    )]
    pub env_vars_read: BTreeSet<String>,
    /// Pytest fixtures requested/activated for this test item.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixtures: Vec<String>,
    /// Pytest markers attached to this test item.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markers: Vec<String>,
    /// Dynamic taint reasons observed at runtime (`dynamic:subprocess.Popen`, `dynamic:socket.connect`, etc.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taint_reasons: Vec<String>,
}

/// Top-level JSON trace bundle emitted by `pyrn_worker.py` or `pytest_pyrn_trace.py`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DynamicTraceFile {
    pub schema_version: u32,
    pub python_version: String,
    pub monitoring_backend: String,
    pub total_wall_ms: f64,
    /// Per-file shared dependencies factored out of `tests[*]` in schema v2.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub file_shared: BTreeMap<String, SharedFileTrace>,
    pub tests: Vec<DynamicTestTrace>,
}

fn intersect_vecs<'a>(lists: impl Iterator<Item = &'a [String]>) -> Vec<String> {
    let mut iter = lists;
    let Some(first) = iter.next() else {
        return Vec::new();
    };
    let mut acc: BTreeSet<String> = first.iter().cloned().collect();
    if acc.is_empty() {
        return Vec::new();
    }
    for next in iter {
        let next_set: BTreeSet<&str> = next.iter().map(String::as_str).collect();
        acc.retain(|item| next_set.contains(item.as_str()));
        if acc.is_empty() {
            return Vec::new();
        }
    }
    acc.into_iter().collect()
}

fn intersect_sets<'a>(sets: impl Iterator<Item = &'a BTreeSet<String>>) -> BTreeSet<String> {
    let mut iter = sets;
    let Some(first) = iter.next() else {
        return BTreeSet::new();
    };
    let mut acc = first.clone();
    if acc.is_empty() {
        return acc;
    }
    for next in iter {
        acc.retain(|item| next.contains(item));
        if acc.is_empty() {
            return acc;
        }
    }
    acc
}

fn subtract_vec(target: &mut Vec<String>, shared: &[String]) {
    if shared.is_empty() || target.is_empty() {
        return;
    }
    let shared_set: BTreeSet<&str> = shared.iter().map(String::as_str).collect();
    target.retain(|item| !shared_set.contains(item.as_str()));
}

fn union_into_sorted_vec(target: &mut Vec<String>, shared: &[String]) {
    if shared.is_empty() {
        return;
    }
    let mut merged: BTreeSet<String> = target.drain(..).collect();
    merged.extend(shared.iter().cloned());
    *target = merged.into_iter().collect();
}

impl DynamicTraceFile {
    /// Build a deduplicated schema v2 trace file, factoring dependencies common to all tests in a
    /// multi-test file into `file_shared[file_path]` while remaining 100% lossless on expansion.
    #[must_use]
    pub fn compact_v2(
        traces: &[DynamicTestTrace],
        total_wall_ms: f64,
        python_version: String,
        monitoring_backend: String,
    ) -> Self {
        let mut tests: Vec<DynamicTestTrace> = traces
            .iter()
            .map(|t| {
                let mut norm = t.clone();
                norm.file_path = normalize_rel_path(&norm.file_path);
                norm.executed_py_files = norm
                    .executed_py_files
                    .into_iter()
                    .map(|p| normalize_rel_path(&p))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                norm.executed_symbols = norm
                    .executed_symbols
                    .into_iter()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                norm.read_assets = norm
                    .read_assets
                    .into_iter()
                    .map(|p| normalize_rel_path(&p))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                norm.listed_dirs = norm
                    .listed_dirs
                    .into_iter()
                    .map(|p| {
                        let n = normalize_rel_path(&p);
                        if n == "." {
                            n
                        } else {
                            n.trim_end_matches('/').to_owned()
                        }
                    })
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                norm.fixtures = norm
                    .fixtures
                    .into_iter()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                norm.markers = norm
                    .markers
                    .into_iter()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                norm.taint_reasons = norm
                    .taint_reasons
                    .into_iter()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                norm
            })
            .collect();

        let mut by_file: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, t) in tests.iter().enumerate() {
            if !t.file_path.is_empty() {
                by_file.entry(t.file_path.clone()).or_default().push(idx);
            }
        }

        let mut file_shared: BTreeMap<String, SharedFileTrace> = BTreeMap::new();
        for (file_path, idxs) in by_file {
            if idxs.len() < 2 {
                continue;
            }
            let shared = SharedFileTrace {
                executed_py_files: intersect_vecs(
                    idxs.iter().map(|&i| tests[i].executed_py_files.as_slice()),
                ),
                executed_symbols: intersect_vecs(
                    idxs.iter().map(|&i| tests[i].executed_symbols.as_slice()),
                ),
                read_assets: intersect_vecs(idxs.iter().map(|&i| tests[i].read_assets.as_slice())),
                listed_dirs: intersect_vecs(idxs.iter().map(|&i| tests[i].listed_dirs.as_slice())),
                env_vars_read: intersect_sets(idxs.iter().map(|&i| &tests[i].env_vars_read)),
                fixtures: intersect_vecs(idxs.iter().map(|&i| tests[i].fixtures.as_slice())),
                markers: intersect_vecs(idxs.iter().map(|&i| tests[i].markers.as_slice())),
                taint_reasons: intersect_vecs(
                    idxs.iter().map(|&i| tests[i].taint_reasons.as_slice()),
                ),
            };
            if shared.is_empty() {
                continue;
            }
            for &i in &idxs {
                let t = &mut tests[i];
                subtract_vec(&mut t.executed_py_files, &shared.executed_py_files);
                subtract_vec(&mut t.executed_symbols, &shared.executed_symbols);
                subtract_vec(&mut t.read_assets, &shared.read_assets);
                subtract_vec(&mut t.listed_dirs, &shared.listed_dirs);
                for k in &shared.env_vars_read {
                    t.env_vars_read.remove(k);
                }
                subtract_vec(&mut t.fixtures, &shared.fixtures);
                subtract_vec(&mut t.markers, &shared.markers);
                subtract_vec(&mut t.taint_reasons, &shared.taint_reasons);
            }
            file_shared.insert(file_path, shared);
        }

        Self {
            schema_version: TRACE_SCHEMA_VERSION_V2,
            python_version,
            monitoring_backend,
            total_wall_ms,
            file_shared,
            tests,
        }
    }

    /// Expand any `file_shared` entries back into each individual `DynamicTestTrace`.
    #[must_use]
    pub fn into_expanded(mut self) -> Self {
        if self.file_shared.is_empty() {
            return self;
        }
        let normalized_shared: BTreeMap<String, SharedFileTrace> =
            std::mem::take(&mut self.file_shared)
                .into_iter()
                .map(|(k, v)| (normalize_rel_path(&k), v))
                .collect();
        for t in &mut self.tests {
            let norm_file = normalize_rel_path(&t.file_path);
            if let Some(shared) = normalized_shared.get(&norm_file) {
                union_into_sorted_vec(&mut t.executed_py_files, &shared.executed_py_files);
                union_into_sorted_vec(&mut t.executed_symbols, &shared.executed_symbols);
                union_into_sorted_vec(&mut t.read_assets, &shared.read_assets);
                union_into_sorted_vec(&mut t.listed_dirs, &shared.listed_dirs);
                t.env_vars_read.extend(shared.env_vars_read.iter().cloned());
                union_into_sorted_vec(&mut t.fixtures, &shared.fixtures);
                union_into_sorted_vec(&mut t.markers, &shared.markers);
                union_into_sorted_vec(&mut t.taint_reasons, &shared.taint_reasons);
            }
        }
        self
    }
}

/// Aggregated dynamic trace index keyed by exact nodeid, base nodeid, and test file path.
#[derive(Debug, Clone, Default)]
pub struct DynamicTraceIndex {
    /// Exact per-nodeid trace (including parametrized variants).
    pub by_nodeid: BTreeMap<String, DynamicTestTrace>,
    /// Aggregated per base nodeid (stripping `[param]` suffix for static AST matching).
    pub by_base_nodeid: BTreeMap<String, AggregatedDynamicDeps>,
    /// Aggregated per test file path.
    pub by_test_file: BTreeMap<String, AggregatedDynamicDeps>,
    /// Total observed durations per test file (ms).
    pub file_durations_ms: BTreeMap<String, f64>,
    /// Total trace records loaded.
    pub trace_count: usize,
}

#[derive(Debug, Clone, Default)]
pub struct AggregatedDynamicDeps {
    pub executed_py_files: BTreeSet<String>,
    pub executed_symbols: BTreeSet<String>,
    pub read_assets: BTreeSet<String>,
    pub listed_dirs: BTreeSet<String>,
    /// Observed environment variable names read dynamically (keys only; raw values are never stored).
    pub env_vars_read: BTreeSet<String>,
    /// Observed pytest fixture names active for this test / file.
    pub fixtures: BTreeSet<String>,
    /// Observed pytest marker names active for this test / file.
    pub markers: BTreeSet<String>,
    pub taint_reasons: BTreeSet<String>,
    pub total_duration_ms: f64,
    pub dynamic_test_count: usize,
    pub passed_count: usize,
    pub failed_count: usize,
    pub skipped_count: usize,
    pub other_outcome_count: usize,
    /// True ONLY when at least one trace record was merged for this key and EVERY merged record
    /// came from a verified PEP 669 `sys.monitoring` + PEP 578 audit + `os.environ` proxy backend
    /// without `dynamic:sys_monitoring_unavailable` or `dynamic:daemon_untraced_imports`.
    pub verified_pep669_audit: bool,
    /// True ONLY when every merged record additionally attested `+symbols` capture with zero gaps.
    pub verified_symbols: bool,
    /// True ONLY when every merged record additionally attested `+reflect_lines` capture with zero gaps.
    pub verified_reflect_lines: bool,
    backend_verified: bool,
    has_unverified_backend: bool,
    symbols_verified: bool,
    has_unverified_symbols: bool,
    reflect_lines_verified: bool,
    has_unverified_reflect_lines: bool,
    has_gap_taint: bool,
}

impl AggregatedDynamicDeps {
    fn record_verification(
        &mut self,
        backend_verified: bool,
        symbols_verified: bool,
        reflect_lines_verified: bool,
        has_gap_taint: bool,
    ) {
        if backend_verified {
            if !self.has_unverified_backend {
                self.backend_verified = true;
            }
        } else {
            self.has_unverified_backend = true;
            self.backend_verified = false;
        }
        if symbols_verified {
            if !self.has_unverified_symbols {
                self.symbols_verified = true;
            }
        } else {
            self.has_unverified_symbols = true;
            self.symbols_verified = false;
        }
        if reflect_lines_verified {
            if !self.has_unverified_reflect_lines {
                self.reflect_lines_verified = true;
            }
        } else {
            self.has_unverified_reflect_lines = true;
            self.reflect_lines_verified = false;
        }
        if has_gap_taint {
            self.has_gap_taint = true;
        }
        self.verified_pep669_audit =
            self.backend_verified && !self.has_unverified_backend && !self.has_gap_taint;
        self.verified_symbols =
            self.symbols_verified && !self.has_unverified_symbols && !self.has_gap_taint;
        self.verified_reflect_lines = self.reflect_lines_verified
            && !self.has_unverified_reflect_lines
            && !self.has_gap_taint;
    }

    /// True ONLY when at least one variant executed and EVERY observed variant passed.
    /// Guarantees failed, errored, skipped, or partially-failing parametrized families are NEVER cached.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.passed_count > 0
            && self.failed_count == 0
            && self.skipped_count == 0
            && self.other_outcome_count == 0
    }
}

impl DynamicTraceIndex {
    /// Parse a JSON trace string purely in memory (works in default no-FS build).
    pub fn from_json_str(raw: &str) -> anyhow::Result<Self> {
        let trace_file: DynamicTraceFile = serde_json::from_str(raw)?;
        Ok(Self::from_trace_file(trace_file))
    }

    #[cfg(feature = "fs")]
    pub fn load_json(path: &std::path::Path) -> anyhow::Result<Self> {
        use anyhow::Context;
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read dynamic trace {}", path.display()))?;
        Self::from_json_str(&raw)
            .with_context(|| format!("failed to parse dynamic trace JSON {}", path.display()))
    }

    #[must_use]
    pub fn from_trace_file(trace_file: DynamicTraceFile) -> Self {
        let mut idx = Self::default();
        idx.merge(trace_file);
        idx
    }

    /// True when `base_nid` has an exact per-test (`by_base_nodeid`) verified PEP 669 + PEP 578
    /// dynamic trace with zero monitoring-availability gaps.
    #[must_use]
    pub fn has_verified_base_trace(&self, base_nid: &str) -> bool {
        self.by_base_nodeid
            .get(base_nid)
            .is_some_and(|a| a.verified_pep669_audit && a.dynamic_test_count > 0)
    }

    /// True when every merged record for `base_nid` came from a verified file-level
    /// `monitoring_backend` header (independent of per-record `dynamic:*` gap taints, which stay
    /// persisted in `DynamicTestTrace.taint_reasons` and re-apply on reload).
    #[must_use]
    pub fn has_verified_backend_base_trace(&self, base_nid: &str) -> bool {
        self.by_base_nodeid.get(base_nid).is_some_and(|a| {
            a.backend_verified && !a.has_unverified_backend && a.dynamic_test_count > 0
        })
    }

    /// True when every indexed base test came from a verified file-level `monitoring_backend`
    /// header (vacuously `true` for an empty index so merging an empty local trace with a verified
    /// shared trace preserves verification). Per-record gap taints remain persisted per test.
    #[must_use]
    pub fn is_all_backend_verified(&self) -> bool {
        self.by_base_nodeid
            .values()
            .all(|a| a.backend_verified && !a.has_unverified_backend && a.dynamic_test_count > 0)
    }

    /// True when `base_nid` has an exact per-test (`by_base_nodeid`) verified PEP 669 + PEP 578
    /// dynamic trace with `+symbols` capture and zero monitoring-availability gaps.
    #[must_use]
    pub fn has_verified_symbols_base_trace(&self, base_nid: &str) -> bool {
        self.by_base_nodeid
            .get(base_nid)
            .is_some_and(|a| a.verified_symbols && a.dynamic_test_count > 0)
    }

    /// True when `base_nid` has an exact per-test (`by_base_nodeid`) verified PEP 669 + PEP 578
    /// dynamic trace with `+symbols+reflect_lines` capture and zero monitoring-availability gaps.
    #[must_use]
    pub fn has_verified_reflect_lines_base_trace(&self, base_nid: &str) -> bool {
        self.by_base_nodeid
            .get(base_nid)
            .is_some_and(|a| a.verified_reflect_lines && a.dynamic_test_count > 0)
    }

    /// True when every merged record for `base_nid` came from a verified file-level
    /// `monitoring_backend` header attesting `+symbols`.
    #[must_use]
    pub fn has_verified_symbols_backend_base_trace(&self, base_nid: &str) -> bool {
        self.by_base_nodeid.get(base_nid).is_some_and(|a| {
            a.symbols_verified && !a.has_unverified_symbols && a.dynamic_test_count > 0
        })
    }

    /// True when every merged record for `base_nid` came from a verified file-level
    /// `monitoring_backend` header attesting `+symbols+reflect_lines`.
    #[must_use]
    pub fn has_verified_reflect_lines_backend_base_trace(&self, base_nid: &str) -> bool {
        self.by_base_nodeid.get(base_nid).is_some_and(|a| {
            a.reflect_lines_verified && !a.has_unverified_reflect_lines && a.dynamic_test_count > 0
        })
    }

    /// True when every indexed base test came from a verified file-level `monitoring_backend`
    /// header attesting `+symbols` (vacuously `true` for an empty index).
    #[must_use]
    pub fn is_all_symbols_backend_verified(&self) -> bool {
        self.by_base_nodeid
            .values()
            .all(|a| a.symbols_verified && !a.has_unverified_symbols && a.dynamic_test_count > 0)
    }

    /// True when every indexed base test came from a verified file-level `monitoring_backend`
    /// header attesting `+symbols+reflect_lines` (vacuously `true` for an empty index).
    #[must_use]
    pub fn is_all_reflect_lines_backend_verified(&self) -> bool {
        self.by_base_nodeid.values().all(|a| {
            a.reflect_lines_verified && !a.has_unverified_reflect_lines && a.dynamic_test_count > 0
        })
    }

    pub fn merge(&mut self, trace_file: DynamicTraceFile) {
        let backend_verified = is_verified_pep669_audit_backend(&trace_file.monitoring_backend);
        let symbols_verified = is_verified_symbol_backend(&trace_file.monitoring_backend);
        let reflect_lines_verified =
            is_verified_reflect_lines_backend(&trace_file.monitoring_backend);
        let trace_file = trace_file.into_expanded();
        for mut t in trace_file.tests {
            t.file_path = normalize_rel_path(&t.file_path);
            let base = base_nodeid(&t.nodeid);
            let has_gap_taint = t.taint_reasons.iter().any(|r| {
                r == "dynamic:sys_monitoring_unavailable" || r == "dynamic:daemon_untraced_imports"
            });

            let file_agg = self.by_test_file.entry(t.file_path.clone()).or_default();
            let base_agg = self.by_base_nodeid.entry(base).or_default();
            file_agg.record_verification(
                backend_verified,
                symbols_verified,
                reflect_lines_verified,
                has_gap_taint,
            );
            base_agg.record_verification(
                backend_verified,
                symbols_verified,
                reflect_lines_verified,
                has_gap_taint,
            );

            for py in &t.executed_py_files {
                let norm = normalize_rel_path(py);
                file_agg.executed_py_files.insert(norm.clone());
                base_agg.executed_py_files.insert(norm);
            }
            for sym in &t.executed_symbols {
                file_agg.executed_symbols.insert(sym.clone());
                base_agg.executed_symbols.insert(sym.clone());
            }
            for asset in &t.read_assets {
                let norm = normalize_rel_path(asset);
                file_agg.read_assets.insert(norm.clone());
                base_agg.read_assets.insert(norm);
            }
            for dir in &t.listed_dirs {
                let norm = normalize_rel_path(dir);
                let clean = if norm == "." {
                    norm
                } else {
                    norm.trim_end_matches('/').to_string()
                };
                file_agg.listed_dirs.insert(clean.clone());
                base_agg.listed_dirs.insert(clean);
            }
            for env_k in &t.env_vars_read {
                file_agg.env_vars_read.insert(env_k.clone());
                base_agg.env_vars_read.insert(env_k.clone());
            }
            for fx in &t.fixtures {
                if !fx.is_empty() {
                    file_agg.fixtures.insert(fx.clone());
                    base_agg.fixtures.insert(fx.clone());
                }
            }
            for mk in &t.markers {
                if !mk.is_empty() {
                    file_agg.markers.insert(mk.clone());
                    base_agg.markers.insert(mk.clone());
                }
            }
            for reason in &t.taint_reasons {
                file_agg.taint_reasons.insert(reason.clone());
                base_agg.taint_reasons.insert(reason.clone());
            }
            file_agg.total_duration_ms += t.duration_ms;
            file_agg.dynamic_test_count += 1;
            base_agg.total_duration_ms += t.duration_ms;
            base_agg.dynamic_test_count += 1;

            match t.outcome.as_str() {
                "passed" => {
                    file_agg.passed_count += 1;
                    base_agg.passed_count += 1;
                }
                "failed" | "error" | "timed_out" | "crashed" => {
                    file_agg.failed_count += 1;
                    base_agg.failed_count += 1;
                }
                "skipped" => {
                    file_agg.skipped_count += 1;
                    base_agg.skipped_count += 1;
                }
                _ => {
                    file_agg.other_outcome_count += 1;
                    base_agg.other_outcome_count += 1;
                }
            }

            *self
                .file_durations_ms
                .entry(t.file_path.clone())
                .or_insert(0.0) += t.duration_ms;
            self.by_nodeid.insert(t.nodeid.clone(), t);
            self.trace_count += 1;
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.trace_count == 0
    }
}

/// Strip pytest parametrization brackets from a nodeid:
/// `tests/unit/test_a.py::TestCls::test_foo[bar-1]` -> `tests/unit/test_a.py::TestCls::test_foo`
#[must_use]
pub fn base_nodeid(nodeid: &str) -> String {
    if let Some((file_part, qual_part)) = nodeid.split_once("::") {
        let norm_file = normalize_rel_path(file_part);
        let base_qual = match qual_part.find('[') {
            Some(idx) => &qual_part[..idx],
            None => qual_part,
        };
        format!("{norm_file}::{base_qual}")
    } else {
        match nodeid.find('[') {
            Some(idx) => normalize_rel_path(&nodeid[..idx]),
            None => normalize_rel_path(nodeid),
        }
    }
}
