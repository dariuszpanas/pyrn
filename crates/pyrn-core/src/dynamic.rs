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

use rayon::prelude::*;
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::tree::normalize_rel_path;

/// Current dynamic trace schema version (keys-only `env_vars_read`, `file_shared` deduplication).
pub const TRACE_SCHEMA_VERSION_V2: u32 = 2;

const PARALLEL_TRACE_RECORDS: usize = 256;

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

/// Return `true` when `monitoring_backend` additionally attests targeted PEP 669 local
/// `PY_START` fail-closed tracking over narrow `getattr(self, "request", ...)` context-dict
/// methods (discharging only when never entered) paired with PEP 578 audit hooks (`+getattr_ctx`).
#[must_use]
pub fn is_verified_getattr_ctx_backend(backend: &str) -> bool {
    is_verified_reflect_lines_backend(backend) && backend.contains("+getattr_ctx")
}

/// The worker checked the concrete POSIX cwd normalization sites on their execution lines.
#[must_use]
pub fn is_verified_cwd_abspath_backend(backend: &str) -> bool {
    is_verified_reflect_lines_backend(backend) && backend.split('+').any(|tag| tag == "cwd_abspath")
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
    pub boot_absent_assets: Vec<String>,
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
            && self.boot_absent_assets.is_empty()
            && self.listed_dirs.is_empty()
            && self.env_vars_read.is_empty()
            && self.fixtures.is_empty()
            && self.markers.is_empty()
            && self.taint_reasons.is_empty()
    }
}

/// A completed isolated Python child. Never stores argv, output or environment values.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct PythonChildEvidence {
    pub version: u8,
    pub entry: String,
    pub parent_sha256: String,
    pub inputs: BTreeMap<String, String>,
    pub manifest_sha256: String,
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
    /// Passive fixture providers observed exclusively through the stock import
    /// loader and module initialization during collection. Keep the raw reads.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub verified_fixture_imports: BTreeSet<String>,
    /// Exact module attribute bindings checked while executing the reflection plan.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub verified_reexport_bindings: BTreeSet<String>,
    /// Passive constructor registries with a verified declaration and no unverified read.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub verified_type_registries: BTreeSet<String>,
    /// Dataclass method scopes whose boot-time field reads were verified for this test.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub verified_dataclass_field_reads: BTreeSet<String>,
    /// Argument names verified as direct pytest parameters for this test item.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub verified_direct_params: BTreeSet<String>,
    /// Repository-relative non-Python assets opened/read during this test.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_assets: Vec<String>,
    /// Repository-relative paths confirmed absent when an external plugin tried to read
    /// them during pytest startup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot_absent_assets: Vec<String>,
    /// Repository-relative directories listed/globbed during this test (`os.listdir`/`os.scandir`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listed_dirs: Vec<String>,
    /// Nonroot entries in `listed_dirs` observed only by verified, empty stock metadata lookups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metadata_inventory_dirs: Vec<String>,
    /// Direct runpy target verified against the executed code and source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_run_module: Option<String>,
    /// Retain the process audit taint alongside this evidence. A reader that
    /// cannot verify the entire manifest must treat the launch as opaque.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_python_child: Option<Box<PythonChildEvidence>>,
    /// Live assertion and fixture fingerprint. Only the current passing execution
    /// may supply it to CAS. Never export this value to a persisted or shared trace.
    #[serde(default, skip_serializing)]
    pub verified_item_inputs: Option<String>,
    /// Stock import finder listings. Keep their full content dependency.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub finder_dirs: Vec<String>,
    /// A verified stock metadata lookup observed no candidates at the checkout root.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub metadata_root_absent: bool,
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
    /// True when `sys.monitoring.events.CALL` observation was disabled or suspended for part or
    /// all of this test. Third-party metadata probes (`os.stat`/`Path.exists`) may have been
    /// missed, so TIA must not narrow or omit this test file based on this trace.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub call_monitoring_skipped: bool,
}

impl DynamicTestTrace {
    /// This is only a candidate for graph validation. Never grants a cache hit.
    #[must_use]
    pub fn has_only_child_launch_taints(&self) -> bool {
        self.verified_python_child.is_some()
            && self
                .taint_reasons
                .iter()
                .any(|t| t == "dynamic:subprocess.Popen")
            && self.taint_reasons.iter().all(|t| {
                matches!(
                    t.as_str(),
                    "dynamic:subprocess.Popen"
                        | "dynamic:_winapi.CreateProcess"
                        | "dynamic:_posixsubprocess.fork_exec"
                        | "dynamic:os.posix_spawn"
                )
            })
    }

    // Validate before compaction can fold distinct spellings into one listing. Keep
    // the receipt per test even when the listing itself moves to file_shared.
    fn validate_metadata_inventory_dirs(&mut self) {
        if self.metadata_inventory_dirs.is_empty() && self.finder_dirs.is_empty() {
            return;
        }
        if self
            .nodeid
            .split_once("::")
            .is_none_or(|(file, _)| normalize_rel_path(file) != normalize_rel_path(&self.file_path))
            || self
                .metadata_inventory_dirs
                .iter()
                .chain(&self.finder_dirs)
                .any(|dir| !canonical_inventory_path(dir) || !self.listed_dirs.contains(dir))
            || self
                .finder_dirs
                .iter()
                .any(|dir| self.metadata_inventory_dirs.contains(dir))
            || self
                .listed_dirs
                .iter()
                .any(|dir| dir != "." && !canonical_inventory_path(dir))
        {
            self.metadata_inventory_dirs.clear();
            self.finder_dirs.clear();
            self.taint_reasons
                .push("dynamic:unverified_directory_path".to_owned());
        }
    }

    /// Hide environment dependencies on an export copy. Replay must rerun this test
    /// because its cache key can no longer account for those reads.
    pub fn redact_env_reads(&mut self) {
        const REASON: &str = "dynamic:redacted_env_v1";
        if !self.env_vars_read.is_empty() {
            self.env_vars_read.clear();
            if !self.taint_reasons.iter().any(|reason| reason == REASON) {
                self.taint_reasons.push(REASON.to_owned());
                self.taint_reasons.sort_unstable();
            }
        }
    }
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

fn is_strictly_sorted(xs: &[String]) -> bool {
    xs.windows(2).all(|w| w[0] < w[1])
}

fn sort_dedup_vec(mut v: Vec<String>) -> Vec<String> {
    if !is_strictly_sorted(&v) {
        v.sort_unstable();
        v.dedup();
    }
    v
}

fn intersect_sorted_vecs<'a>(lists: impl Iterator<Item = &'a [String]>) -> Vec<String> {
    let slices: Vec<&'a [String]> = lists.collect();
    let Some((min_idx, min_slice)) = slices.iter().enumerate().min_by_key(|(_, s)| s.len()) else {
        return Vec::new();
    };
    if min_slice.is_empty() {
        return Vec::new();
    }
    let mut acc: Vec<&'a str> = min_slice.iter().map(String::as_str).collect();
    let mut next_acc: Vec<&'a str> = Vec::with_capacity(acc.len());
    for (idx, s) in slices.into_iter().enumerate() {
        if idx == min_idx {
            continue;
        }
        next_acc.clear();
        let (mut i, mut j) = (0usize, 0usize);
        while i < acc.len() && j < s.len() {
            match acc[i].cmp(s[j].as_str()) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    next_acc.push(acc[i]);
                    i += 1;
                    j += 1;
                }
            }
        }
        std::mem::swap(&mut acc, &mut next_acc);
        if acc.is_empty() {
            return Vec::new();
        }
    }
    acc.into_iter().map(str::to_owned).collect()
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

fn subtract_sorted_vec(target: &mut Vec<String>, shared: &[String]) {
    if shared.is_empty() || target.is_empty() {
        return;
    }
    let mut j = 0usize;
    target.retain(|item| {
        while j < shared.len() && shared[j].as_str() < item.as_str() {
            j += 1;
        }
        !(j < shared.len() && shared[j].as_str() == item.as_str())
    });
}

fn union_into_sorted_vec(target: &mut Vec<String>, shared: &[String]) {
    if shared.is_empty() {
        return;
    }
    if target.is_empty() {
        *target = sort_dedup_vec(shared.to_vec());
        return;
    }
    if is_strictly_sorted(target) && is_strictly_sorted(shared) {
        let old = std::mem::take(target);
        let mut merged = Vec::with_capacity(old.len() + shared.len());
        let mut it = old.into_iter().peekable();
        let mut j = 0usize;
        while let Some(a) = it.peek() {
            if j >= shared.len() {
                break;
            }
            match a.as_str().cmp(shared[j].as_str()) {
                std::cmp::Ordering::Less => merged.push(it.next().unwrap()),
                std::cmp::Ordering::Greater => {
                    merged.push(shared[j].clone());
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    merged.push(it.next().unwrap());
                    j += 1;
                }
            }
        }
        merged.extend(it);
        merged.extend_from_slice(&shared[j..]);
        *target = merged;
        return;
    }
    target.extend_from_slice(shared);
    target.sort_unstable();
    target.dedup();
}

#[inline]
fn insert_str_if_absent(set: &mut BTreeSet<String>, value: &str) {
    if !set.contains(value) {
        set.insert(value.to_owned());
    }
}

fn canonical_inventory_path(path: &str) -> bool {
    !path.contains(['\\', '\0', ':'])
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

fn normalize_listed_directory(path: &str) -> String {
    let normalized = normalize_rel_path(path);
    if normalized.is_empty() && !path.is_empty() {
        return ".".to_owned();
    }
    if normalized.ends_with('/') {
        normalized.trim_end_matches('/').to_owned()
    } else {
        normalized
    }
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
        let normalize = |trace: &DynamicTestTrace| {
            let mut norm = trace.clone();
            norm.validate_metadata_inventory_dirs();
            norm.metadata_inventory_dirs = sort_dedup_vec(norm.metadata_inventory_dirs);
            norm.finder_dirs = sort_dedup_vec(norm.finder_dirs);
            norm.file_path = normalize_rel_path(&norm.file_path);
            norm.executed_py_files = sort_dedup_vec(
                norm.executed_py_files
                    .into_iter()
                    .map(|p| normalize_rel_path(&p))
                    .collect(),
            );
            norm.executed_symbols = sort_dedup_vec(norm.executed_symbols);
            norm.read_assets = sort_dedup_vec(
                norm.read_assets
                    .into_iter()
                    .map(|p| normalize_rel_path(&p))
                    .collect(),
            );
            norm.boot_absent_assets = sort_dedup_vec(
                norm.boot_absent_assets
                    .into_iter()
                    .map(|p| normalize_rel_path(&p))
                    .collect(),
            );
            norm.listed_dirs = sort_dedup_vec(
                norm.listed_dirs
                    .into_iter()
                    .map(|p| normalize_listed_directory(&p))
                    .collect(),
            );
            norm.fixtures = sort_dedup_vec(norm.fixtures);
            norm.markers = sort_dedup_vec(norm.markers);
            norm.taint_reasons = sort_dedup_vec(norm.taint_reasons);
            norm
        };
        let parallel = traces.len() >= PARALLEL_TRACE_RECORDS;
        let mut tests: Vec<_> = if parallel {
            traces.par_iter().map(normalize).collect()
        } else {
            traces.iter().map(normalize).collect()
        };

        let mut by_file: BTreeMap<String, Vec<&mut DynamicTestTrace>> = BTreeMap::new();
        for t in &mut tests {
            if !t.file_path.is_empty() {
                by_file.entry(t.file_path.clone()).or_default().push(t);
            }
        }

        let factor = |(file_path, group): (String, Vec<&mut DynamicTestTrace>)| {
            if group.len() < 2 {
                return None;
            }
            let shared = SharedFileTrace {
                executed_py_files: intersect_sorted_vecs(
                    group.iter().map(|t| t.executed_py_files.as_slice()),
                ),
                executed_symbols: intersect_sorted_vecs(
                    group.iter().map(|t| t.executed_symbols.as_slice()),
                ),
                read_assets: intersect_sorted_vecs(group.iter().map(|t| t.read_assets.as_slice())),
                boot_absent_assets: intersect_sorted_vecs(
                    group.iter().map(|t| t.boot_absent_assets.as_slice()),
                ),
                listed_dirs: intersect_sorted_vecs(group.iter().map(|t| t.listed_dirs.as_slice())),
                env_vars_read: intersect_sets(group.iter().map(|t| &t.env_vars_read)),
                fixtures: intersect_sorted_vecs(group.iter().map(|t| t.fixtures.as_slice())),
                markers: intersect_sorted_vecs(group.iter().map(|t| t.markers.as_slice())),
                taint_reasons: intersect_sorted_vecs(
                    group.iter().map(|t| t.taint_reasons.as_slice()),
                ),
            };
            if shared.is_empty() {
                return None;
            }
            for t in group {
                subtract_sorted_vec(&mut t.executed_py_files, &shared.executed_py_files);
                subtract_sorted_vec(&mut t.executed_symbols, &shared.executed_symbols);
                subtract_sorted_vec(&mut t.read_assets, &shared.read_assets);
                subtract_sorted_vec(&mut t.boot_absent_assets, &shared.boot_absent_assets);
                subtract_sorted_vec(&mut t.listed_dirs, &shared.listed_dirs);
                for k in &shared.env_vars_read {
                    t.env_vars_read.remove(k);
                }
                subtract_sorted_vec(&mut t.fixtures, &shared.fixtures);
                subtract_sorted_vec(&mut t.markers, &shared.markers);
                subtract_sorted_vec(&mut t.taint_reasons, &shared.taint_reasons);
            }
            Some((file_path, shared))
        };
        let file_shared = if parallel {
            by_file.into_par_iter().filter_map(factor).collect()
        } else {
            by_file.into_iter().filter_map(factor).collect()
        };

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
        let expand = |t: &mut DynamicTestTrace| {
            let norm_file = normalize_rel_path(&t.file_path);
            if let Some(shared) = normalized_shared.get(&norm_file) {
                union_into_sorted_vec(&mut t.executed_py_files, &shared.executed_py_files);
                union_into_sorted_vec(&mut t.executed_symbols, &shared.executed_symbols);
                union_into_sorted_vec(&mut t.read_assets, &shared.read_assets);
                union_into_sorted_vec(&mut t.boot_absent_assets, &shared.boot_absent_assets);
                union_into_sorted_vec(&mut t.listed_dirs, &shared.listed_dirs);
                t.env_vars_read.extend(shared.env_vars_read.iter().cloned());
                union_into_sorted_vec(&mut t.fixtures, &shared.fixtures);
                union_into_sorted_vec(&mut t.markers, &shared.markers);
                union_into_sorted_vec(&mut t.taint_reasons, &shared.taint_reasons);
            }
        };
        if self.tests.len() >= PARALLEL_TRACE_RECORDS {
            self.tests.par_iter_mut().for_each(expand);
        } else {
            self.tests.iter_mut().for_each(expand);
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
    pub verified_reexport_bindings: BTreeSet<String>,
    pub verified_type_registries: BTreeSet<String>,
    pub verified_dataclass_field_reads: BTreeSet<String>,
    /// Direct parameters verified on every observed variant of this test.
    pub verified_direct_params: BTreeSet<String>,
    pub read_assets: BTreeSet<String>,
    pub boot_absent_assets: BTreeSet<String>,
    pub listed_dirs: BTreeSet<String>,
    /// Every observation of each directory has matching metadata-only evidence.
    pub metadata_inventory_dirs: BTreeSet<String>,
    pub(crate) finder_dirs: BTreeSet<String>,
    pub(crate) run_module_count: usize,
    /// A verified root metadata observation with no broad root listing in the aggregate.
    pub metadata_root_absent: bool,
    pub(crate) has_metadata_root_observation: bool,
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
    /// without runtime gaps in monitoring, audit delivery, or import capture.
    pub verified_pep669_audit: bool,
    /// True ONLY when every merged record additionally attested `+symbols` capture with zero gaps.
    pub verified_symbols: bool,
    /// True ONLY when every merged record additionally attested `+reflect_lines` capture with zero gaps.
    pub verified_reflect_lines: bool,
    /// True ONLY when every merged record additionally attested `+getattr_ctx` verification with zero gaps.
    pub verified_getattr_ctx: bool,
    backend_verified: bool,
    has_unverified_backend: bool,
    symbols_verified: bool,
    has_unverified_symbols: bool,
    reflect_lines_verified: bool,
    has_unverified_reflect_lines: bool,
    getattr_ctx_verified: bool,
    has_unverified_getattr_ctx: bool,
    cwd_abspath_verified: Option<bool>,
    has_gap_taint: bool,
    /// True when any merged trace for this key skipped or suspended `CALL` monitoring.
    pub call_monitoring_skipped: bool,
}

impl AggregatedDynamicDeps {
    pub(crate) fn has_verified_inventory_dirs(&self) -> bool {
        !self.metadata_inventory_dirs.is_empty()
            && self.verified_pep669_audit
            && self.verified_symbols
            && (self.taint_reasons.is_empty() || self.verified_reflect_lines)
            // A sibling's malformed ordinary listing could alias a verified directory.
            && self.listed_dirs.iter().all(|dir| dir == "." || canonical_inventory_path(dir))
    }

    // Collection can record a symbol without recording its file in executed_py_files.
    // Keep those paths in the cache closure even when their only edge is a listing.
    pub(crate) fn inventory_symbol_paths(
        &self,
        directories: &BTreeSet<String>,
    ) -> Option<BTreeSet<String>> {
        let mut paths = BTreeSet::new();
        for entry in &self.executed_symbols {
            let (path, symbol) = entry.split_once("::")?;
            if !canonical_inventory_path(path) || symbol.is_empty() || symbol.contains("::") {
                return None;
            }
            if path
                .match_indices('/')
                .any(|(end, _)| directories.contains(&path[..end]))
            {
                insert_str_if_absent(&mut paths, path);
            }
        }
        Some(paths)
    }

    fn record_listing(&mut self, directory: &str, metadata_only: bool, finder_only: bool) {
        // A single ordinary listing vetoes the import-only proof, regardless of merge order.
        if !finder_only {
            self.finder_dirs.remove(directory);
        } else if !self.listed_dirs.contains(directory) {
            self.finder_dirs.insert(directory.to_owned());
        }
        if !self.listed_dirs.contains(directory) {
            self.listed_dirs.insert(directory.to_owned());
            // A previously warned record did not witness this new directory.
            // Never let a later clean record supply the missing evidence.
            if metadata_only && self.taint_reasons.is_empty() {
                self.metadata_inventory_dirs.insert(directory.to_owned());
            }
        } else if !metadata_only {
            // Never resurrect a proof after an ordinary observation, in either merge order.
            self.metadata_inventory_dirs.remove(directory);
        }
    }

    fn merge_metadata_root_absence(&mut self, observed: bool) {
        self.has_metadata_root_observation |= observed;
        if !(observed || self.metadata_root_absent) {
            return;
        }
        if !self.verified_pep669_audit
            || self
                .taint_reasons
                .contains("dynamic:unverified_directory_path")
            || self
                .taint_reasons
                .contains("dynamic:unverified_metadata_lookup")
        {
            self.listed_dirs.insert(".".to_owned());
        }
        self.metadata_root_absent = !self.listed_dirs.contains(".");
    }

    fn merge_family_evidence(&mut self, trace: &DynamicTestTrace) {
        // An observation from one parameter variant cannot verify another.
        if self.dynamic_test_count == 0 {
            self.verified_reexport_bindings
                .clone_from(&trace.verified_reexport_bindings);
            self.verified_type_registries
                .clone_from(&trace.verified_type_registries);
            self.verified_dataclass_field_reads
                .clone_from(&trace.verified_dataclass_field_reads);
            self.verified_direct_params
                .clone_from(&trace.verified_direct_params);
        } else {
            self.verified_reexport_bindings
                .retain(|binding| trace.verified_reexport_bindings.contains(binding));
            self.verified_type_registries
                .retain(|binding| trace.verified_type_registries.contains(binding));
            self.verified_dataclass_field_reads
                .retain(|scope| trace.verified_dataclass_field_reads.contains(scope));
            self.verified_direct_params
                .retain(|name| trace.verified_direct_params.contains(name));
        }
    }

    fn record_verification(
        &mut self,
        backend_verified: bool,
        symbols_verified: bool,
        reflect_lines_verified: bool,
        getattr_ctx_verified: bool,
        cwd_abspath_verified: bool,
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
        if getattr_ctx_verified {
            if !self.has_unverified_getattr_ctx {
                self.getattr_ctx_verified = true;
            }
        } else {
            self.has_unverified_getattr_ctx = true;
            self.getattr_ctx_verified = false;
        }
        if has_gap_taint {
            self.has_gap_taint = true;
        }
        self.cwd_abspath_verified =
            Some(self.cwd_abspath_verified.unwrap_or(true) && cwd_abspath_verified);
        self.verified_pep669_audit =
            self.backend_verified && !self.has_unverified_backend && !self.has_gap_taint;
        self.verified_symbols =
            self.symbols_verified && !self.has_unverified_symbols && !self.has_gap_taint;
        self.verified_reflect_lines = self.reflect_lines_verified
            && !self.has_unverified_reflect_lines
            && !self.has_gap_taint;
        self.verified_getattr_ctx =
            self.getattr_ctx_verified && !self.has_unverified_getattr_ctx && !self.has_gap_taint;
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
        // An exact node ID and its whole parameter family must belong to one
        // partition. Legacy records can identify a different file, so use the
        // original ordered merge for those snapshots.
        if trace_file.tests.len() >= PARALLEL_TRACE_RECORDS
            && rayon::current_num_threads() > 1
            && trace_file.tests.iter().all(|trace| {
                trace.nodeid.split_once("::").is_some_and(|(file, _)| {
                    normalize_rel_path(file) == normalize_rel_path(&trace.file_path)
                })
            })
        {
            let trace_file = trace_file.into_expanded();
            let mut files: BTreeMap<String, Vec<DynamicTestTrace>> = BTreeMap::new();
            for trace in trace_file.tests {
                files
                    .entry(normalize_rel_path(&trace.file_path))
                    .or_default()
                    .push(trace);
            }
            let parts: Vec<Self> = files
                .into_par_iter()
                .map(|(_, tests)| {
                    let mut part = Self::default();
                    part.merge_expanded(tests, &trace_file.monitoring_backend);
                    part
                })
                .collect();
            let mut index = Self::default();
            for part in parts {
                index.by_nodeid.extend(part.by_nodeid);
                index.by_base_nodeid.extend(part.by_base_nodeid);
                index.by_test_file.extend(part.by_test_file);
                index.file_durations_ms.extend(part.file_durations_ms);
                index.trace_count += part.trace_count;
            }
            return index;
        }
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

    /// True when at least one indexed base test came from a verified file-level
    /// `monitoring_backend` header.
    #[must_use]
    pub fn has_any_verified_backend_trace(&self) -> bool {
        self.by_base_nodeid
            .values()
            .any(|a| a.backend_verified && !a.has_unverified_backend && a.dynamic_test_count > 0)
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

    /// True when `base_nid` has an exact per-test (`by_base_nodeid`) verified PEP 669 + PEP 578
    /// dynamic trace with `+symbols+reflect_lines+getattr_ctx` verification and zero gaps.
    #[must_use]
    pub fn has_verified_getattr_ctx_base_trace(&self, base_nid: &str) -> bool {
        self.by_base_nodeid
            .get(base_nid)
            .is_some_and(|a| a.verified_getattr_ctx && a.dynamic_test_count > 0)
    }

    #[must_use]
    pub fn has_verified_cwd_abspath_base_trace(&self, base_nid: &str) -> bool {
        self.by_base_nodeid
            .get(base_nid)
            .is_some_and(|a| a.cwd_abspath_verified == Some(true) && !a.has_gap_taint)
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

    /// True when every merged record for `base_nid` came from a verified file-level
    /// `monitoring_backend` header attesting `+symbols+reflect_lines+getattr_ctx`.
    #[must_use]
    pub fn has_verified_getattr_ctx_backend_base_trace(&self, base_nid: &str) -> bool {
        self.by_base_nodeid.get(base_nid).is_some_and(|a| {
            a.getattr_ctx_verified && !a.has_unverified_getattr_ctx && a.dynamic_test_count > 0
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

    /// True when every indexed base test came from a verified file-level `monitoring_backend`
    /// header attesting `+symbols+reflect_lines+getattr_ctx` (vacuously `true` for an empty index).
    #[must_use]
    pub fn is_all_getattr_ctx_backend_verified(&self) -> bool {
        self.by_base_nodeid.values().all(|a| {
            a.getattr_ctx_verified && !a.has_unverified_getattr_ctx && a.dynamic_test_count > 0
        })
    }

    #[must_use]
    pub fn has_verified_cwd_abspath_backend_base_trace(&self, base_nid: &str) -> bool {
        self.by_base_nodeid
            .get(base_nid)
            .is_some_and(|a| a.cwd_abspath_verified == Some(true))
    }

    #[must_use]
    pub fn is_all_cwd_abspath_backend_verified(&self) -> bool {
        self.by_base_nodeid
            .values()
            .all(|a| a.cwd_abspath_verified == Some(true))
    }

    pub fn merge(&mut self, trace_file: DynamicTraceFile) {
        let trace_file = trace_file.into_expanded();
        self.merge_expanded(trace_file.tests, &trace_file.monitoring_backend);
    }

    fn merge_expanded(&mut self, tests: Vec<DynamicTestTrace>, backend: &str) {
        let backend_verified = is_verified_pep669_audit_backend(backend);
        let symbols_verified = is_verified_symbol_backend(backend);
        let reflect_lines_verified = is_verified_reflect_lines_backend(backend);
        let getattr_ctx_verified = is_verified_getattr_ctx_backend(backend);
        let cwd_abspath_verified = is_verified_cwd_abspath_backend(backend);
        for mut t in tests {
            t.validate_metadata_inventory_dirs();
            t.file_path = normalize_rel_path(&t.file_path);
            let base = base_nodeid(&t.nodeid);
            let call_monitoring_skipped = t.call_monitoring_skipped
                || t.taint_reasons
                    .iter()
                    .any(|r| r == "dynamic:seed_trace_omitted");
            let has_gap_taint = call_monitoring_skipped
                || t.taint_reasons.iter().any(|r| {
                    matches!(
                        r.as_str(),
                        "dynamic:sys_monitoring_unavailable"
                            | "dynamic:audit_hook_unavailable"
                            | "dynamic:unverified_audit_callback"
                            | "dynamic:seed_trace_omitted"
                            | "dynamic:daemon_untraced_imports"
                    )
                });

            let file_agg = self.by_test_file.entry(t.file_path.clone()).or_default();
            let base_agg = self.by_base_nodeid.entry(base).or_default();
            if call_monitoring_skipped {
                file_agg.call_monitoring_skipped = true;
                base_agg.call_monitoring_skipped = true;
            }
            file_agg.record_verification(
                backend_verified,
                symbols_verified,
                reflect_lines_verified,
                getattr_ctx_verified,
                cwd_abspath_verified,
                has_gap_taint,
            );
            base_agg.record_verification(
                backend_verified,
                symbols_verified,
                reflect_lines_verified,
                getattr_ctx_verified,
                cwd_abspath_verified,
                has_gap_taint,
            );

            for py in &t.executed_py_files {
                let norm = normalize_rel_path(py);
                insert_str_if_absent(&mut file_agg.executed_py_files, &norm);
                insert_str_if_absent(&mut base_agg.executed_py_files, &norm);
            }
            for sym in &t.executed_symbols {
                insert_str_if_absent(&mut file_agg.executed_symbols, sym);
                insert_str_if_absent(&mut base_agg.executed_symbols, sym);
            }
            base_agg.merge_family_evidence(&t);
            // Validate each target before merging parameters. A sibling can
            // contribute the same source or listing without running this call.
            if let Some(path) = &t.verified_run_module {
                if reflect_lines_verified
                    && symbols_verified
                    && canonical_inventory_path(path)
                    && t.executed_py_files.contains(path)
                    && t.executed_symbols.contains(&format!("{path}::<module>"))
                    && t.read_assets.contains(path)
                    && path.strip_suffix(".py").is_some_and(|stem| {
                        t.boot_absent_assets
                            .iter()
                            .any(|candidate| candidate == stem)
                    })
                {
                    file_agg.run_module_count += 1;
                    base_agg.run_module_count += 1;
                } else {
                    t.taint_reasons
                        .push("dynamic:unverified_run_module".to_owned());
                }
            }
            for asset in &t.read_assets {
                let norm = normalize_rel_path(asset);
                insert_str_if_absent(&mut file_agg.read_assets, &norm);
                insert_str_if_absent(&mut base_agg.read_assets, &norm);
            }
            for asset in &t.boot_absent_assets {
                let norm = normalize_rel_path(asset);
                insert_str_if_absent(&mut file_agg.boot_absent_assets, &norm);
                insert_str_if_absent(&mut base_agg.boot_absent_assets, &norm);
            }
            for dir in &t.listed_dirs {
                let clean = normalize_listed_directory(dir);
                let metadata_only = t.metadata_inventory_dirs.contains(dir);
                let finder_only = !t.executed_symbols.is_empty() && t.finder_dirs.contains(dir);
                file_agg.record_listing(&clean, metadata_only, finder_only);
                base_agg.record_listing(&clean, metadata_only, finder_only);
            }
            for env_k in &t.env_vars_read {
                insert_str_if_absent(&mut file_agg.env_vars_read, env_k);
                insert_str_if_absent(&mut base_agg.env_vars_read, env_k);
            }
            for fx in &t.fixtures {
                if !fx.is_empty() {
                    insert_str_if_absent(&mut file_agg.fixtures, fx);
                    insert_str_if_absent(&mut base_agg.fixtures, fx);
                }
            }
            for mk in &t.markers {
                if !mk.is_empty() {
                    insert_str_if_absent(&mut file_agg.markers, mk);
                    insert_str_if_absent(&mut base_agg.markers, mk);
                }
            }
            for reason in &t.taint_reasons {
                insert_str_if_absent(&mut file_agg.taint_reasons, reason);
                insert_str_if_absent(&mut base_agg.taint_reasons, reason);
            }
            // Require the warning, its executed symbol and the inventory to
            // occur on the *same* trace, before merging parameter variants.
            let reflection_only = !t.metadata_inventory_dirs.is_empty()
                && reflect_lines_verified
                && t.taint_reasons.iter().all(|reason| {
                    reason
                        .strip_prefix("dynamic:reflect_line:")
                        .is_some_and(|key| t.executed_symbols.iter().any(|symbol| symbol == key))
                });
            for deps in [&mut *file_agg, &mut *base_agg] {
                if !deps.verified_pep669_audit || !deps.verified_symbols {
                    deps.finder_dirs.clear();
                    deps.metadata_inventory_dirs.clear();
                } else if !t.taint_reasons.is_empty() {
                    deps.metadata_inventory_dirs
                        .retain(|dir| reflection_only && t.metadata_inventory_dirs.contains(dir));
                }
                deps.merge_metadata_root_absence(t.metadata_root_absent);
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
