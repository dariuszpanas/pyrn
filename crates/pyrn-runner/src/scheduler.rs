//! Resource- & Fixture-Affinity LPT Scheduler with dynamic work-stealing,
//! safe deterministic sub-file sharding for heavy-tail files, and historical timing persistence.

mod inventory;
use crate::discovery::{DiscoveredFile, FileConftestScope};
use crate::protocol::{ResourceLane, ScheduleDiagnostics, TestRecord};
use crate::worker_groups::WorkerGroups;
use inventory::Inventory;
pub(crate) use inventory::InventorySession;
use pyrn_core::graph::{DependencyGraph, EdgeKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// Persisted historical duration data (stored in external cache dir, NEVER in target repo).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TimingHistory {
    /// EWMA duration in milliseconds per repo-relative test file path.
    pub file_ms: BTreeMap<String, f64>,
    /// EWMA duration in milliseconds per test nodeid.
    pub test_ms: BTreeMap<String, f64>,
    /// Files whose collection triggered reflection in shared imports. Placement only.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub collection_reflection: BTreeSet<String>,
}

impl TimingHistory {
    #[must_use]
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Prefer measured collection history once a file has timings. On a fresh
    /// checkout, an eager call to a reflective helper or a callback parameter
    /// can cause annotation evaluation during collection. Keep these
    /// guesses separate from the actual observations persisted after a run.
    pub(crate) fn collection_reflection_hints(
        &self,
        files: &[DiscoveredFile],
        graph: Option<&DependencyGraph>,
    ) -> BTreeSet<String> {
        let mut hints = BTreeSet::new();
        let Some(graph) = graph else {
            return hints;
        };
        let mut untimed = files
            .iter()
            .filter(|file| {
                file.lane == ResourceLane::Hermetic && !self.file_ms.contains_key(&file.rel_path)
            })
            .peekable();
        if untimed.peek().is_none()
            || !graph
                .py_files
                .values()
                .any(|p| !p.symbol_reflect_lines.is_empty())
        {
            return hints;
        }
        for file in untimed {
            let path = &file.rel_path;
            let Some(parsed) = graph.py_files.get(path) else {
                continue;
            };
            // Limit propagation to direct, module-level imports. A transitive
            // walk through a framework initializer would flag nearly every file.
            let imports_candidate = graph.forward_deps.get(path).is_some_and(|deps| {
                deps.iter().any(|(target, edge)| {
                    edge.caller_symbols.is_none()
                        && edge.kinds.contains(&EdgeKind::StaticImport)
                        && graph
                            .py_files
                            .get(target)
                            .is_some_and(|p| p.collection_reflection_hint)
                })
            });
            if imports_candidate || parsed.collection_reflection_hint {
                hints.insert(path.clone());
            }
        }
        hints
    }

    pub fn update_and_save(&mut self, path: &Path, results: &[TestRecord]) {
        self.update_and_save_internal(path, results, None);
    }

    /// Update `test_ms` for all real test records while updating `file_ms` strictly for files in
    /// `whole_files` (unfiltered whole-file executions without nodeid subsets, `-k`/`-m`,
    /// `--deselect`, CAS exclusions, or early `--maxfail` aborts).
    pub fn update_and_save_for_whole_files(
        &mut self,
        path: &Path,
        results: &[TestRecord],
        whole_files: &BTreeSet<String>,
    ) {
        self.update_and_save_internal(path, results, Some(whole_files));
    }

    fn update_and_save_internal(
        &mut self,
        path: &Path,
        results: &[TestRecord],
        whole_files: Option<&BTreeSet<String>>,
    ) {
        let mut per_file_sum: BTreeMap<String, f64> = BTreeMap::new();
        for r in results {
            if is_synthetic_teardown_nodeid(&r.nodeid) || r.nodeid.starts_with('<') {
                continue;
            }
            let file_part = r
                .nodeid
                .split("::")
                .next()
                .unwrap_or(&r.nodeid)
                .replace('\\', "/");
            if whole_files.is_none_or(|wf| wf.contains(&file_part)) {
                *per_file_sum.entry(file_part).or_insert(0.0) += r.total_ms;
            }

            let prev = self.test_ms.get(&r.nodeid).copied();
            let updated = match prev {
                Some(old) => old * 0.6 + r.total_ms * 0.4,
                None => r.total_ms,
            };
            self.test_ms
                .insert(r.nodeid.clone(), (updated * 100.0).round() / 100.0);
        }

        for (file, ms) in per_file_sum {
            let prev = self.file_ms.get(&file).copied();
            let updated = match prev {
                Some(old) => old * 0.6 + ms * 0.4,
                None => ms,
            };
            self.file_ms.insert(file, (updated * 100.0).round() / 100.0);
        }

        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, path);
            }
        }
    }
}

/// Persisted last-failed nodeids stored in external cache dir (`last_failed.json`) for `--lf` and `--ff`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastFailedStore {
    /// Failed/errored/timed-out/crashed nodeids keyed by repo-relative POSIX test file path.
    #[serde(default)]
    pub failed_by_file: BTreeMap<String, Vec<String>>,
}

impl LastFailedStore {
    #[must_use]
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Load `last_failed.json` and prune any test files that no longer exist under `project_root`.
    #[must_use]
    pub fn load_existing(path: &Path, project_root: &Path) -> Self {
        let mut store = Self::load(path);
        store
            .failed_by_file
            .retain(|rel, nids| !nids.is_empty() && project_root.join(rel).is_file());
        store
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.failed_by_file.values().all(Vec::is_empty)
    }

    #[must_use]
    pub fn failed_files(&self) -> BTreeSet<String> {
        self.failed_by_file
            .iter()
            .filter(|(_, nids)| !nids.is_empty())
            .map(|(file, _)| file.clone())
            .collect()
    }

    /// Update stored failures from completed test results.
    ///
    /// - Full runs (`ran_partial_subset == false`) replace the stored set with failures from `results`.
    /// - Partial runs (`--lf`, `-x`/`--maxfail`, targeted files, `-m`/`-k`, CAS skips) remove any
    ///   executed test that now passed/recovered and add any newly failed test without erasing
    ///   unrelated unexecuted failures.
    pub fn update_from_results(&mut self, results: &[TestRecord], ran_partial_subset: bool) {
        self.update_from_results_and_collection_errors(results, &[], ran_partial_subset);
    }

    /// Update stored failures from completed test results AND collection error diagnostics so
    /// `--lf` / `--lf --lfnf=none` / `--ff` retain files that failed during pytest collection
    /// (e.g. `SyntaxError`, `ImportError`) until they collect and pass cleanly.
    pub fn update_from_results_and_collection_errors(
        &mut self,
        results: &[TestRecord],
        collection_errors: &[String],
        ran_partial_subset: bool,
    ) {
        if !ran_partial_subset {
            self.failed_by_file.clear();
        }

        let failed_in_run: BTreeSet<&str> = results
            .iter()
            .filter(|r| !is_synthetic_teardown_nodeid(&r.nodeid) && r.outcome.is_failure())
            .map(|r| r.nodeid.as_str())
            .collect();

        for r in results {
            if is_synthetic_teardown_nodeid(&r.nodeid) {
                continue;
            }
            let file = r
                .nodeid
                .split("::")
                .next()
                .unwrap_or(&r.nodeid)
                .replace('\\', "/");
            if r.outcome.is_failure() {
                let entry = self.failed_by_file.entry(file).or_default();
                if !entry.contains(&r.nodeid) {
                    entry.push(r.nodeid.clone());
                }
            } else if ran_partial_subset && let Some(entry) = self.failed_by_file.get_mut(&file) {
                // Passing a test in `file` clears both that specific nodeid (unless it also
                // failed in this same run, e.g. `--keep-duplicates`) and any prior whole-file
                // collection-error marker recorded for `file`.
                let failed_same_run = failed_in_run.contains(r.nodeid.as_str());
                entry.retain(|nid| (failed_same_run || nid != &r.nodeid) && nid != &file);
                if entry.is_empty() {
                    self.failed_by_file.remove(&file);
                }
            }
        }

        self.record_collection_errors(collection_errors);

        for nids in self.failed_by_file.values_mut() {
            nids.sort();
            nids.dedup();
        }
        self.failed_by_file.retain(|_, nids| !nids.is_empty());
    }

    /// Record file paths extracted from `RunReport.collection_errors` (format:
    /// `"path1[,path2]: <error>"`) as whole-file failure entries so `--lf` / `--ff` re-run them.
    pub fn record_collection_errors(&mut self, collection_errors: &[String]) {
        for err in collection_errors {
            for rel_path in extract_collection_error_paths(err) {
                let entry = self.failed_by_file.entry(rel_path.clone()).or_default();
                if !entry.contains(&rel_path) {
                    entry.push(rel_path);
                }
            }
        }
        for nids in self.failed_by_file.values_mut() {
            nids.sort();
            nids.dedup();
        }
        self.failed_by_file.retain(|_, nids| !nids.is_empty());
    }

    /// Clear whole-file collection-error markers for files that subsequently collected zero
    /// items cleanly without emitting collection errors.
    pub fn clear_clean_empty_files(
        &mut self,
        empty_files: &[String],
        collection_errors: &[String],
    ) {
        if empty_files.is_empty() || self.failed_by_file.is_empty() {
            return;
        }
        let errored: BTreeSet<String> = collection_errors
            .iter()
            .flat_map(|err| extract_collection_error_paths(err))
            .collect();
        for raw in empty_files {
            let file = raw.replace('\\', "/");
            if errored.contains(&file) {
                continue;
            }
            if let Some(entry) = self.failed_by_file.get_mut(&file) {
                entry.retain(|nid| nid != &file);
                if entry.is_empty() {
                    self.failed_by_file.remove(&file);
                }
            }
        }
    }

    pub fn save(&self, path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, path);
            }
        }
    }
}

pub(crate) fn is_synthetic_teardown_nodeid(nodeid: &str) -> bool {
    nodeid.starts_with('<')
}

fn extract_collection_error_paths(err: &str) -> Vec<String> {
    let first_line = err.lines().next().unwrap_or(err).trim();
    let Some((prefix, _rest)) = first_line.split_once(": ") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for raw in prefix.split(',') {
        let mut norm = raw.trim().replace('\\', "/");
        while let Some(stripped) = norm.strip_prefix("./") {
            norm = stripped.to_owned();
        }
        if norm.is_empty() || norm.starts_with('<') || norm.contains('`') {
            continue;
        }
        // Skip generic non-path diagnostic prefixes (e.g. "worker protocol error").
        let looks_like_file = norm.contains('/')
            || norm
                .rsplit('.')
                .next()
                .is_some_and(|ext| !ext.is_empty() && !ext.contains(' ') && ext != norm);
        if looks_like_file && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

/// Atomic unit of work scheduled to a worker.
#[derive(Clone, Debug)]
pub struct WorkUnit {
    pub unit_id: String,
    pub lane: ResourceLane,
    pub paths: Vec<String>,
    pub shard_index: usize,
    pub shard_total: usize,
    pub explicit_nodeids: Option<Vec<String>>,
    pub exclude_nodeids: Option<Vec<String>>,
    pub estimated_ms: f64,
    pub retry_attempt: u32,
    /// When `true`, scheduled strictly ahead of non-priority units (used by `--ff` / `--failed-first`).
    pub priority: bool,
    /// True when any file in this unit uses transactional Django DB semantics
    /// (`django_db(transaction=True)`, `transactional_db`, `TransactionTestCase`, etc.).
    pub has_transactional_django_db: bool,
    /// Scheduling hint (only `true` when `has_transactional_django_db` is `true`): `true` when
    /// this unit also statically appears to contain ordinary Django DB tests, dynamic
    /// `request.getfixturevalue(...)`, or both ordinary and transactional Django files in a
    /// multi-file group. Runtime `_items_need_unflushed_django_db` remains the sole correctness
    /// boundary.
    pub likely_mixed_django_db: bool,
    /// Subset of `paths` discovered speculatively via directory traversal under a custom
    /// `pytest_collect_file` hook rather than targeted explicitly as files.
    pub speculative_custom_paths: Vec<String>,
}

/// Scheduling tier for Django DB execution order (`pytest-django` parity):
/// - `0`: ordinary Django DB (or non-Django) units — run first on clean workers with 0 recycles.
/// - `1`: mixed Django DB units (transactional + ordinary/dynamic DB) — run next so clean
///   workers absorb up to `W` mixed units with 0 recycles before pure-transactional units flush them.
/// - `2`: pure-transactional Django DB units — run last and reuse flushed workers with 0 recycles.
pub(super) const fn django_db_order_tier(has_transactional: bool, likely_mixed: bool) -> u8 {
    if !has_transactional {
        0
    } else if likely_mixed {
        1
    } else {
        2
    }
}

impl WorkUnit {
    #[must_use]
    pub(crate) const fn django_db_order_tier(&self) -> u8 {
        django_db_order_tier(
            self.has_transactional_django_db,
            self.likely_mixed_django_db,
        )
    }
}

/// Outcome of popping the next unit for a worker when per-worker subdirectory `conftest.py`
/// isolation scopes are active.
#[derive(Debug)]
pub enum PopDecision {
    Run(WorkUnit),
    RecycleWorker,
    Done,
}

fn worker_pytest_args_have_item_filter(tokens: &[String]) -> bool {
    tokens.iter().take_while(|a| a.as_str() != "--").any(|tok| {
        tok == "-k"
            || tok == "-m"
            || tok == "--deselect"
            || tok == "--lf"
            || tok == "--last-failed"
            || tok == "--sw"
            || tok == "--stepwise"
            || tok.starts_with("--deselect=")
            || (tok.starts_with("-k") && !tok.starts_with("--"))
            || (tok.starts_with("-m") && !tok.starts_with("--"))
    })
}

fn worker_pytest_args_maxfail(tokens: &[String]) -> Option<usize> {
    let mut limit: Option<usize> = None;
    let mut idx = 0usize;
    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        if tok == "--" {
            break;
        }
        if tok == "-x" || tok == "--exitfirst" {
            limit = Some(1);
        } else if tok == "--maxfail" {
            if let Some(next) = tokens.get(idx + 1) {
                if let Ok(n) = next.trim().parse::<usize>()
                    && n > 0
                {
                    limit = Some(n);
                }
                idx += 1;
            }
        } else if let Some(val) = tok.strip_prefix("--maxfail=")
            && let Ok(n) = val.trim().parse::<usize>()
            && n > 0
        {
            limit = Some(n);
        }
        idx += 1;
    }
    limit
}

/// Compute the subset of scheduled `files` whose tests executed completely and without any
/// item-level filtering, CAS negative skip-list, collection error, or `--maxfail` early abort.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn compute_unfiltered_whole_files(
    files: &[DiscoveredFile],
    nodeid_filters_by_file: &BTreeMap<String, Vec<String>>,
    exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
    markers: Option<&str>,
    keyword: Option<&str>,
    effective_worker_args: &[String],
    maxfail: Option<usize>,
    deselected: usize,
    total_collected: usize,
    real_results: &[TestRecord],
    collection_errors: &[String],
    total_failures_and_errors: usize,
) -> BTreeSet<String> {
    if markers.is_some_and(|m| !m.trim().is_empty())
        || keyword.is_some_and(|k| !k.trim().is_empty())
        || deselected > 0
        || worker_pytest_args_have_item_filter(effective_worker_args)
    {
        return BTreeSet::new();
    }
    let effective_maxfail = maxfail
        .filter(|&n| n > 0)
        .or_else(|| worker_pytest_args_maxfail(effective_worker_args));
    let aborted = effective_maxfail.is_some_and(|limit| {
        total_failures_and_errors.saturating_add(collection_errors.len()) >= limit
    }) || (total_collected > 0 && real_results.len() < total_collected);
    if aborted {
        return BTreeSet::new();
    }

    let mut faulted_files: BTreeSet<String> = BTreeSet::new();
    for err in collection_errors {
        let extracted = extract_collection_error_paths(err);
        if extracted.is_empty() {
            // Unattributed global/worker-level collection or respawn failure: fail closed rather
            // than risking partial-shard timing updates on files whose remaining shards never ran.
            return BTreeSet::new();
        }
        faulted_files.extend(extracted);
    }
    for r in real_results {
        if r.nodeid.starts_with('<') {
            for p in extract_collection_error_paths(&r.nodeid) {
                faulted_files.insert(p);
            }
        }
    }

    let mut out = BTreeSet::new();
    for f in files {
        let has_nodeid_filter = nodeid_filters_by_file
            .get(&f.rel_path)
            .is_some_and(|v| !v.is_empty());
        let has_exclusions = exclude_nodeids_by_file
            .and_then(|m| m.get(&f.rel_path))
            .is_some_and(|v| !v.is_empty());
        if !has_nodeid_filter && !has_exclusions && !faulted_files.contains(&f.rel_path) {
            out.insert(f.rel_path.clone());
        }
    }
    out
}

/// Return `true` when a worker whose session has loaded `loaded_subdir_conftests` (and dynamic
/// plugin flag `tainted_dynamic_plugin`) can execute all files in `paths` without leaking
/// sibling `conftest.py` hooks or module-level state.
#[must_use]
pub fn worker_compatible_with_paths(
    loaded_subdir_conftests: &BTreeSet<PathBuf>,
    tainted_dynamic_plugin: bool,
    paths: &[String],
    file_conftest_scopes: &HashMap<String, FileConftestScope>,
) -> bool {
    if tainted_dynamic_plugin {
        return false;
    }
    if loaded_subdir_conftests.is_empty() {
        return true;
    }
    for rel in paths {
        let lookup = file_conftest_scopes.get(rel.as_str()).or_else(|| {
            rel.contains('\\')
                .then(|| rel.replace('\\', "/"))
                .and_then(|norm| file_conftest_scopes.get(&norm))
        });
        let Some(scope) = lookup else {
            return false;
        };
        if !loaded_subdir_conftests
            .iter()
            .all(|loaded_dir| crate::isolation::path_is_within(&scope.parent_dir, loaded_dir))
        {
            return false;
        }
    }
    true
}

/// Soft preference within the existing queue. A worker that collects one of these
/// units retains its import evidence until exit. Concentrating them gives other
/// workers a chance to collect independent cases without that inherited evidence.
#[derive(Debug)]
struct ReflectionPlacement {
    producer_units: HashSet<String>,
    producer_slots: usize,
    workers: usize,
    partial_bypasses: HashMap<String, usize>,
}

impl ReflectionPlacement {
    fn preferred_position(
        &mut self,
        slot: usize,
        queue: &VecDeque<WorkUnit>,
        compatible: impl Fn(&WorkUnit) -> bool,
        can_steal: impl Fn(&WorkUnit) -> bool,
    ) -> Option<usize> {
        let first = queue.front()?;
        if first.lane != ResourceLane::Hermetic || first.retry_attempt > 0 {
            return None;
        }
        // Keep the LPT order within each class. A bounded lookahead allows
        // stealing without parking workers or scanning the entire queue.
        let prefers_producer = slot < self.producer_slots;
        let window = queue.iter().take(32);
        if let Some(pos) = window.clone().position(|unit| {
            self.producer_units.contains(&unit.unit_id) == prefers_producer && compatible(unit)
        }) {
            return Some(pos);
        }
        if !prefers_producer {
            return None;
        }

        // A partially cached file still executes its remaining cases. Evidence
        // inherited there can change the file's shared key on the next run.
        // Allow up to one worker's share of the visible jobs to go first.
        // Charge the partial across successive windows, even if several
        // producers are stealing. Stop sooner if it dominates the tail.
        let mut eligible = window.clone().enumerate().filter(|(_, u)| compatible(u));
        let (pos, next) = eligible.next()?;
        if next.exclude_nodeids.is_none() {
            return Some(pos);
        }
        let (steal, _) = eligible.find(|(_, u)| u.exclude_nodeids.is_none() && can_steal(u))?;
        let skipped = self
            .partial_bypasses
            .entry(next.unit_id.clone())
            .or_default();
        if *skipped > 0
            && (*skipped >= window.len() / self.workers
                || next.estimated_ms * self.workers as f64
                    > window.map(|u| u.estimated_ms).sum::<f64>())
        {
            return Some(pos);
        }
        *skipped += 1;
        Some(steal)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WorkerSlotState {
    lane: ResourceLane,
    loaded_subdir_conftests: BTreeSet<PathBuf>,
    tainted_dynamic_plugin: bool,
    flushed_django_db: bool,
}

/// Affinity-partitioned LPT work-stealing queue.
#[derive(Debug)]
pub struct AffinityWorkQueue {
    hermetic: VecDeque<WorkUnit>,
    sqlite_django: VecDeque<WorkUnit>,
    serial_external: VecDeque<WorkUnit>,
    interleaved_priorities: bool,
    progress_estimates: HashMap<String, usize>,
    reflection_placement: Option<ReflectionPlacement>,
    pub(crate) observed_collection_reflection: BTreeSet<String>,
    file_conftest_scopes: HashMap<String, FileConftestScope>,
    has_non_isolated_conftests: bool,
    active_worker_slots: BTreeMap<usize, WorkerSlotState>,
    second_turns: Option<SecondTurns>,
    schedule_diagnostics: ScheduleDiagnostics,
    // Files already admitted by the fixture/lifecycle gates. Explicit subsets
    // and cold shards have no worker-side timing hints.
    sharded_files: HashMap<String, Vec<usize>>,
    pub(crate) inventory: Option<Inventory>,
    inventory_unit: Option<WorkUnit>,
    inventory_unit_ids: HashSet<String>,
    collection_wrappers: crate::protocol::CollectionWrappers,
    pub(crate) collection_nodeids: BTreeMap<String, Vec<String>>,
    package_fixture_files: HashMap<String, Vec<String>>,
    worker_group_files: HashSet<String>,
    module_fixture_files: HashSet<String>,
    serial_files: HashSet<String>,
    django_db_files: HashSet<String>,
    transactional_django_files: HashSet<String>,
    likely_mixed_django_files: HashSet<String>,
    allow_module_fixture_sharding: bool,
}

/// A primed worker can finish several cheap units while its peers are
/// starting. Keep their next opportunity in the shared queue, so a slow
/// worker cannot strand work in a private batch.
#[derive(Debug)]
struct SecondTurns {
    boot_until: Option<Instant>,
    first_unit_until: HashMap<usize, Instant>,
    boot_notify: Arc<Notify>,
}

impl AffinityWorkQueue {
    /// Build LPT-ordered work units from discovered files, optionally applying a negative
    /// skip-list `exclude_nodeids_by_file` (for verified CAS hits while preserving inherited and
    /// dynamically generated tests) or explicit allowlist `explicit_nodeids_by_file`, and sharding
    /// heavy-tail files when `shard_heavy` is true.
    pub fn build(
        files: &[DiscoveredFile],
        history: &TimingHistory,
        workers: usize,
        shard_heavy: bool,
        explicit_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
        exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
    ) -> (Self, usize, usize) {
        if let Some(explicit_map) = explicit_nodeids_by_file {
            let filtered: Vec<DiscoveredFile> = files
                .iter()
                .filter(|f| explicit_map.get(&f.rel_path).is_some_and(|v| !v.is_empty()))
                .cloned()
                .collect();
            return Self::build_with_nodeid_filters(
                &filtered,
                history,
                workers,
                shard_heavy,
                explicit_map,
                exclude_nodeids_by_file,
            );
        }
        let empty = BTreeMap::new();
        Self::build_with_nodeid_filters(
            files,
            history,
            workers,
            shard_heavy,
            &empty,
            exclude_nodeids_by_file,
        )
    }

    /// Build LPT-ordered work units where every file in `files` is scheduled, and files present in
    /// `nodeid_filters_by_file` are restricted to those nodeids while all other files run whole.
    pub fn build_with_nodeid_filters(
        files: &[DiscoveredFile],
        history: &TimingHistory,
        workers: usize,
        shard_heavy: bool,
        nodeid_filters_by_file: &BTreeMap<String, Vec<String>>,
        exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
    ) -> (Self, usize, usize) {
        Self::build_with_nodeid_filters_and_priority(
            files,
            history,
            workers,
            shard_heavy,
            nodeid_filters_by_file,
            exclude_nodeids_by_file,
            None,
        )
    }

    /// Build LPT-ordered work units with optional per-file nodeid filters, CAS exclusions, and
    /// `priority_files` scheduled strictly ahead of non-priority files (for `--ff`).
    pub fn build_with_nodeid_filters_and_priority(
        files: &[DiscoveredFile],
        history: &TimingHistory,
        workers: usize,
        shard_heavy: bool,
        nodeid_filters_by_file: &BTreeMap<String, Vec<String>>,
        exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
        priority_files: Option<&BTreeSet<String>>,
    ) -> (Self, usize, usize) {
        Self::build_with_nodeid_filters_priority_and_empty_candidates(
            files,
            history,
            workers,
            shard_heavy,
            nodeid_filters_by_file,
            exclude_nodeids_by_file,
            priority_files,
            None,
        )
    }

    /// Build LPT-ordered work units with optional `--ff` priority files and optional pure-static
    /// likely-empty collection candidates batched separately ahead of normal units so cold workers
    /// collect and certify empty files before executing tests.
    #[allow(clippy::too_many_arguments)]
    pub fn build_with_nodeid_filters_priority_and_empty_candidates(
        files: &[DiscoveredFile],
        history: &TimingHistory,
        workers: usize,
        shard_heavy: bool,
        nodeid_filters_by_file: &BTreeMap<String, Vec<String>>,
        exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
        priority_files: Option<&BTreeSet<String>>,
        empty_candidates: Option<&BTreeSet<String>>,
    ) -> (Self, usize, usize) {
        Self::build_with_nodeid_filters_priority_empty_and_conftests(
            files,
            history,
            workers,
            shard_heavy,
            nodeid_filters_by_file,
            exclude_nodeids_by_file,
            priority_files,
            empty_candidates,
            HashMap::new(),
        )
    }

    /// Build LPT-ordered work units with optional `--ff` priority files, pure-static empty
    /// collection candidates, and per-file subdirectory `conftest.py` isolation scopes.
    #[allow(clippy::too_many_arguments)]
    pub fn build_with_nodeid_filters_priority_empty_and_conftests(
        files: &[DiscoveredFile],
        history: &TimingHistory,
        workers: usize,
        shard_heavy: bool,
        nodeid_filters_by_file: &BTreeMap<String, Vec<String>>,
        exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
        priority_files: Option<&BTreeSet<String>>,
        empty_candidates: Option<&BTreeSet<String>>,
        file_conftest_scopes: HashMap<String, FileConftestScope>,
    ) -> (Self, usize, usize) {
        Self::build_with_worker_groups(
            files,
            history,
            workers,
            shard_heavy,
            nodeid_filters_by_file,
            exclude_nodeids_by_file,
            priority_files,
            empty_candidates,
            file_conftest_scopes,
            &WorkerGroups::new(),
            None,
            std::env::var(MODULE_FIXTURE_SHARDING_ENV)
                .as_deref()
                .is_ok_and(module_fixture_sharding_enabled),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_with_worker_groups(
        files: &[DiscoveredFile],
        history: &TimingHistory,
        workers: usize,
        shard_heavy: bool,
        nodeid_filters_by_file: &BTreeMap<String, Vec<String>>,
        exclude_nodeids_by_file: Option<&BTreeMap<String, Vec<String>>>,
        priority_files: Option<&BTreeSet<String>>,
        empty_candidates: Option<&BTreeSet<String>>,
        file_conftest_scopes: HashMap<String, FileConftestScope>,
        worker_groups: &WorkerGroups,
        inventory_groups: Option<&WorkerGroups>,
        allow_module_fixture_sharding: bool,
        reflection_hints: Option<&BTreeSet<String>>,
    ) -> (Self, usize, usize) {
        let mut hermetic_units = Vec::new();
        let mut sqlite_units = Vec::new();
        let mut serial_units = Vec::new();
        let mut package_hermetic_units = Vec::new();
        let mut package_sqlite_units = Vec::new();
        let mut package_serial_units = Vec::new();
        let mut empty_herm_units = Vec::new();
        let mut empty_sqlite_units = Vec::new();

        let mut next_id = 1usize;

        let is_auto = crate::discovery::project_is_auto_mode_for_files(files);
        let planning_workers = if is_auto {
            recommend_worker_count(files, history, workers).max(1)
        } else {
            workers.max(1)
        };

        let file_count = files.len();
        let mut parallel_test_counts = Vec::with_capacity(files.len());
        let mut total_est_ms = 0.0f64;
        let mut total_tests = 0usize;
        for f in files {
            if f.lane != ResourceLane::SerialExternal {
                total_est_ms += estimate_file_ms(f, history);
                total_tests += f.estimated_tests;
                parallel_test_counts.push(f.estimated_tests);
            }
        }
        let median_tests = if parallel_test_counts.is_empty() {
            1
        } else {
            parallel_test_counts.sort_unstable();
            parallel_test_counts[parallel_test_counts.len() / 2].max(1)
        };
        let worker_test_share = (total_tests as f64) / (planning_workers as f64);

        let mut package_grouped_files = 0usize;
        let mut package_root_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut sharded_files = HashMap::new();
        let mut inventory = None;
        let mut inventory_unit_ids = HashSet::new();
        let mut package_fixture_files = HashMap::new();
        let mut module_fixture_files = HashSet::new();
        let mut serial_files = HashSet::new();
        let mut django_db_files = HashSet::new();
        let mut transactional_django_files = HashSet::new();
        let mut likely_mixed_django_files = HashSet::new();
        for f in files {
            if !f.package_fixture_roots.is_empty() {
                package_fixture_files.insert(f.rel_path.clone(), f.package_fixture_roots.clone());
            }
            if f.has_module_fixture {
                module_fixture_files.insert(f.rel_path.clone());
            }
            if f.lane == ResourceLane::SerialExternal {
                serial_files.insert(f.rel_path.clone());
            }
            if f.lane == ResourceLane::SqliteDjango || f.has_transactional_django_db {
                django_db_files.insert(f.rel_path.clone());
            }
            if f.has_transactional_django_db {
                transactional_django_files.insert(f.rel_path.clone());
                if f.likely_mixed_django_db {
                    likely_mixed_django_files.insert(f.rel_path.clone());
                }
            }
        }

        for mut group in fixture_affinity_groups(files, worker_groups) {
            if group.len() >= 2 {
                package_grouped_files += group
                    .iter()
                    .filter(|f| !f.package_fixture_roots.is_empty())
                    .count();
                for f in &group {
                    let unique_roots: BTreeSet<&str> =
                        f.package_fixture_roots.iter().map(String::as_str).collect();
                    for root in unique_roots {
                        let label = if root.is_empty() { "." } else { root };
                        *package_root_counts.entry(label.to_owned()).or_insert(0) += 1;
                    }
                }
            }
            let mut priority_prefixes = BTreeSet::new();
            let mut group_priority = false;
            for f in &group {
                if priority_files.is_some_and(|pf| pf.contains(&f.rel_path)) {
                    group_priority = true;
                    insert_path_prefixes(&f.rel_path, &mut priority_prefixes);
                }
            }
            group.sort_by(|a, b| {
                package_tree_sort_key(&a.rel_path, &priority_prefixes)
                    .cmp(&package_tree_sort_key(&b.rel_path, &priority_prefixes))
            });

            let mut lane = ResourceLane::Hermetic;
            let mut parallel_lane = ResourceLane::Hermetic;
            let mut est_ms = 0.0f64;
            let mut paths = Vec::with_capacity(group.len());
            let any_explicit = group.iter().any(|f| {
                nodeid_filters_by_file
                    .get(&f.rel_path)
                    .is_some_and(|v| !v.is_empty())
            });
            let mut combined_explicit = Vec::new();
            let mut combined_exclude = Vec::new();
            let mut group_speculative = Vec::new();
            let mut group_transactional_django_db = false;
            let mut group_any_likely_mixed = false;
            let mut group_any_ordinary_django_db = false;
            for f in &group {
                lane = strictest_lane(lane, f.lane);
                if f.lane != ResourceLane::SerialExternal {
                    parallel_lane = strictest_lane(parallel_lane, f.lane);
                }
                group_transactional_django_db |= f.has_transactional_django_db;
                group_any_likely_mixed |= f.likely_mixed_django_db;
                if !f.has_transactional_django_db && f.lane == ResourceLane::SqliteDjango {
                    group_any_ordinary_django_db = true;
                }
                est_ms += estimate_file_ms(f, history);
                paths.push(f.rel_path.clone());
                if f.speculative_custom_file {
                    group_speculative.push(f.rel_path.clone());
                }
                if any_explicit {
                    if let Some(nids) = nodeid_filters_by_file
                        .get(&f.rel_path)
                        .filter(|v| !v.is_empty())
                    {
                        combined_explicit.extend(nids.iter().cloned());
                    } else {
                        // Whole sibling file selected alongside explicit nodeid(s) in
                        // another file of the same package: file-path selector keeps all
                        // items from this file via `wanted_prefixes` (`"<file>::"`).
                        combined_explicit.push(f.rel_path.clone());
                    }
                }
                if let Some(ex) = exclude_nodeids_by_file
                    .and_then(|m| m.get(&f.rel_path))
                    .filter(|v| !v.is_empty())
                {
                    combined_exclude.extend(ex.iter().cloned());
                }
            }
            let group_likely_mixed_django_db = group_transactional_django_db
                && (group_any_likely_mixed || group_any_ordinary_django_db);
            let mut unit = WorkUnit {
                unit_id: format!("u{next_id:04}"),
                lane,
                paths,
                shard_index: 0,
                shard_total: 1,
                explicit_nodeids: (!combined_explicit.is_empty()).then_some(combined_explicit),
                exclude_nodeids: (!combined_exclude.is_empty()).then_some(combined_exclude),
                estimated_ms: est_ms,
                retry_attempt: 0,
                priority: group_priority,
                has_transactional_django_db: group_transactional_django_db,
                likely_mixed_django_db: group_likely_mixed_django_db,
                speculative_custom_paths: group_speculative,
            };
            let mut unit_is_inventory = false;
            if let Some(groups) = inventory_groups
                && (planning_workers > 1 || (group_transactional_django_db && unit.paths.len() > 1))
            {
                debug_assert_eq!(unit.paths.len(), files.len());
                let plan =
                    Inventory::plan(files, groups, &unit.paths, planning_workers, |f, pinned| {
                        let cost = estimate_file_ms(f, history).max(1.0);
                        let splits = if shard_heavy
                            && planning_workers > 1
                            && !pinned
                            && !any_explicit
                            && !f.speculative_custom_file
                        {
                            compute_file_shard_count(
                                f,
                                cost,
                                history,
                                planning_workers,
                                total_est_ms,
                                file_count,
                                median_tests,
                                worker_test_share,
                                allow_module_fixture_sharding,
                                true,
                            )
                        } else {
                            1
                        };
                        // Schedule known waits early. Never use a timeout
                        // budget to split fixtures or resize the worker pool.
                        let priority = if history.file_ms.contains_key(&f.rel_path) {
                            cost
                        } else {
                            let (_, _, wait_ms) =
                                crate::discovery::recorded_sharding_hints(&f.abs_path);
                            cost.max(f64::from(wait_ms))
                        };
                        (priority, splits)
                    });
                let multi_worker_inventory =
                    plan.replicas() > 1 && !(is_auto && files.len() <= 2 && plan.replicas() <= 2);
                let single_worker_tx_inventory =
                    group_transactional_django_db && plan.capacity() > 1 && plan.replicas() >= 1;
                if multi_worker_inventory || single_worker_tx_inventory {
                    debug_assert!(files.iter().any(|f| f.lane != ResourceLane::SerialExternal));
                    unit.lane = parallel_lane;
                    unit.shard_total = plan.replicas();
                    unit.estimated_ms /= unit.shard_total as f64;
                    inventory = Some(plan);
                    unit_is_inventory = true;
                }
            }
            let units = match unit.lane {
                ResourceLane::Hermetic => &mut package_hermetic_units,
                ResourceLane::SqliteDjango => &mut package_sqlite_units,
                ResourceLane::SerialExternal => &mut package_serial_units,
            };
            // One collection session per worker. Which tests it executes is
            // decided only after the worker reports its final pytest inventory.
            for index in 0..unit.shard_total {
                unit.unit_id = format!("u{next_id:04}");
                unit.shard_index = index;
                if unit_is_inventory {
                    inventory_unit_ids.insert(unit.unit_id.clone());
                }
                units.push(unit.clone());
                next_id += 1;
            }
        }

        for f in files {
            if needs_fixture_affinity(f, worker_groups) {
                continue;
            }
            let explicit = nodeid_filters_by_file
                .get(&f.rel_path)
                .filter(|v| !v.is_empty());

            let excluded = exclude_nodeids_by_file
                .and_then(|m| m.get(&f.rel_path))
                .filter(|v| !v.is_empty())
                .cloned();
            let is_priority = priority_files.is_some_and(|pf| pf.contains(&f.rel_path));
            let is_empty_cand = !is_priority
                && explicit.is_none()
                && excluded.is_none()
                && f.lane != ResourceLane::SerialExternal
                && empty_candidates.is_some_and(|ec| ec.contains(&f.rel_path));

            let est_ms = estimate_file_ms(f, history);

            // Split large or measured-slow explicit nodeid subsets cleanly across shards using
            // greedy LPT bin-packing while keeping overlapping parent/child selectors together
            // and preserving intra-shard declaration order.
            if let Some(nids) = explicit {
                let clusters = cluster_explicit_nodeids(nids);
                let (weights, has_measured_nids, slow_explicit) =
                    explicit_cluster_weights(history, &clusters, est_ms);
                let subset_est_ms = if has_measured_nids {
                    weights.iter().sum::<f64>().max(1.0)
                } else {
                    est_ms
                };
                let shards = if shard_heavy
                    && planning_workers >= 2
                    && f.lane != ResourceLane::SerialExternal
                    && (clusters.len() >= 8 || (slow_explicit >= 2 && clusters.len() >= 2))
                {
                    let base_shards = compute_file_shard_count(
                        f,
                        est_ms.max(subset_est_ms),
                        history,
                        planning_workers,
                        total_est_ms,
                        file_count,
                        median_tests,
                        worker_test_share,
                        allow_module_fixture_sharding,
                        false,
                    );
                    if slow_explicit >= 2
                        && !f.has_module_fixture
                        && !crate::discovery::has_stateful_class(&f.abs_path)
                    {
                        let target_shard_ms =
                            ((total_est_ms / (planning_workers.max(1) as f64)) * 0.6).max(180.0);
                        let significant =
                            weights.iter().filter(|&&ms| ms >= target_shard_ms).count();
                        let cap = (clusters.len() / 4)
                            .max(slow_explicit)
                            .max(significant)
                            .min(clusters.len());
                        let needed = (subset_est_ms / target_shard_ms).ceil() as usize;
                        base_shards
                            .max(needed)
                            .min(planning_workers.clamp(2, 32))
                            .min(cap)
                            .max(1)
                    } else {
                        base_shards.min(clusters.len() / 4).max(1)
                    }
                } else {
                    1
                };
                if shards > 1 {
                    sharded_files.insert(f.rel_path.clone(), Vec::new());
                }
                let packed_subsets: Vec<(Vec<String>, f64)> = if shards == 1 {
                    vec![(nids.clone(), subset_est_ms)]
                } else if let Some((bins, loads)) = lpt_pack_indices(&weights, shards, None) {
                    let total_weight = weights.iter().sum::<f64>().max(1.0);
                    bins.into_iter()
                        .zip(loads)
                        .filter(|(bin, _)| !bin.is_empty())
                        .map(|(bin, load)| {
                            let mut member_idxs: Vec<usize> = bin
                                .into_iter()
                                .flat_map(|cluster_idx| clusters[cluster_idx].1.iter().copied())
                                .collect();
                            member_idxs.sort_unstable();
                            let subset = member_idxs
                                .into_iter()
                                .map(|idx| nids[idx].clone())
                                .collect();
                            let shard_est_ms = if has_measured_nids {
                                load.max(1.0)
                            } else {
                                (est_ms * (load / total_weight)).max(1.0)
                            };
                            (subset, shard_est_ms)
                        })
                        .collect()
                } else {
                    vec![(nids.clone(), subset_est_ms)]
                };
                for (subset, shard_est_ms) in packed_subsets {
                    let unit = WorkUnit {
                        unit_id: format!("u{next_id:04}"),
                        lane: f.lane,
                        paths: vec![f.rel_path.clone()],
                        shard_index: 0,
                        shard_total: 1,
                        explicit_nodeids: Some(subset),
                        exclude_nodeids: excluded.clone(),
                        estimated_ms: shard_est_ms,
                        retry_attempt: 0,
                        priority: is_priority,
                        has_transactional_django_db: f.has_transactional_django_db,
                        likely_mixed_django_db: f.has_transactional_django_db
                            && f.likely_mixed_django_db,
                        speculative_custom_paths: if f.speculative_custom_file {
                            vec![f.rel_path.clone()]
                        } else {
                            Vec::new()
                        },
                    };
                    next_id += 1;
                    match f.lane {
                        ResourceLane::Hermetic => hermetic_units.push(unit),
                        ResourceLane::SqliteDjango => sqlite_units.push(unit),
                        ResourceLane::SerialExternal => serial_units.push(unit),
                    }
                }
                continue;
            }

            if is_empty_cand {
                let unit = WorkUnit {
                    unit_id: format!("u{next_id:04}"),
                    lane: f.lane,
                    paths: vec![f.rel_path.clone()],
                    shard_index: 0,
                    shard_total: 1,
                    explicit_nodeids: None,
                    exclude_nodeids: None,
                    estimated_ms: est_ms,
                    retry_attempt: 0,
                    priority: !f.has_transactional_django_db,
                    has_transactional_django_db: f.has_transactional_django_db,
                    likely_mixed_django_db: f.has_transactional_django_db
                        && f.likely_mixed_django_db,
                    speculative_custom_paths: if f.speculative_custom_file {
                        vec![f.rel_path.clone()]
                    } else {
                        Vec::new()
                    },
                };
                next_id += 1;
                match f.lane {
                    ResourceLane::Hermetic => empty_herm_units.push(unit),
                    ResourceLane::SqliteDjango => empty_sqlite_units.push(unit),
                    ResourceLane::SerialExternal => serial_units.push(unit),
                }
                continue;
            }

            let shards =
                if shard_heavy && planning_workers >= 2 && f.lane != ResourceLane::SerialExternal {
                    compute_file_shard_count(
                        f,
                        est_ms,
                        history,
                        planning_workers,
                        total_est_ms,
                        file_count,
                        median_tests,
                        worker_test_share,
                        allow_module_fixture_sharding,
                        false,
                    )
                } else {
                    1
                };

            let mut shard_est_loads: Option<Vec<f64>> = None;
            if shards > 1 {
                let positions = if history.file_ms.contains_key(&f.rel_path)
                    && !f.speculative_custom_file
                    && excluded.is_none()
                {
                    if let Some((pos, loads)) =
                        function_shard_positions_with_loads(history, f, shards)
                    {
                        let total_load = loads.iter().sum::<f64>().max(1.0);
                        shard_est_loads = Some(
                            loads
                                .into_iter()
                                .map(|load| (est_ms * (load / total_load)).max(1.0))
                                .collect(),
                        );
                        pos
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };
                sharded_files.insert(f.rel_path.clone(), positions);
            }

            for shard_idx in 0..shards {
                let shard_est_ms = shard_est_loads
                    .as_ref()
                    .and_then(|loads| loads.get(shard_idx).copied())
                    .unwrap_or(est_ms / (shards as f64));
                let unit = WorkUnit {
                    unit_id: format!("u{next_id:04}"),
                    lane: f.lane,
                    paths: vec![f.rel_path.clone()],
                    shard_index: shard_idx,
                    shard_total: shards,
                    explicit_nodeids: None,
                    exclude_nodeids: excluded.clone(),
                    estimated_ms: shard_est_ms,
                    retry_attempt: 0,
                    priority: is_priority,
                    has_transactional_django_db: f.has_transactional_django_db,
                    likely_mixed_django_db: f.has_transactional_django_db
                        && f.likely_mixed_django_db,
                    speculative_custom_paths: if f.speculative_custom_file {
                        vec![f.rel_path.clone()]
                    } else {
                        Vec::new()
                    },
                };
                next_id += 1;
                match f.lane {
                    ResourceLane::Hermetic => hermetic_units.push(unit),
                    ResourceLane::SqliteDjango => sqlite_units.push(unit),
                    ResourceLane::SerialExternal => serial_units.push(unit),
                }
            }
        }

        // Batch tiny unsharded single-file units smoothly to cut repeated pytest
        // collection and fixture-manager setup overhead while preserving LPT load balance.
        // Package-fixture units stay isolated from unrelated batching so package scopes
        // remain strictly bounded to their owning WorkUnit.
        hermetic_units = batch_small_units(
            hermetic_units,
            planning_workers,
            history,
            reflection_hints,
            &file_conftest_scopes,
            &mut next_id,
        );
        sqlite_units = batch_small_units(
            sqlite_units,
            planning_workers,
            history,
            None,
            &file_conftest_scopes,
            &mut next_id,
        );
        let bundled_herm_empty =
            batch_empty_candidate_units(empty_herm_units, &file_conftest_scopes, &mut next_id);
        let bundled_sqlite_empty =
            batch_empty_candidate_units(empty_sqlite_units, &file_conftest_scopes, &mut next_id);
        let bundled_small_files: usize = hermetic_units
            .iter()
            .chain(sqlite_units.iter())
            .chain(bundled_herm_empty.iter())
            .chain(bundled_sqlite_empty.iter())
            .filter(|u| u.paths.len() >= 2)
            .map(|u| u.paths.len())
            .sum();
        hermetic_units.extend(package_hermetic_units);
        sqlite_units.extend(package_sqlite_units);
        serial_units.extend(package_serial_units);

        // Priority-first then LPT ordering: `--ff` failed files start first, followed by measured
        // heavy-tail critical-path units ahead of fast `empty_candidates`, then longest estimated
        // duration first so heavy-tail items start at t=0.
        merge_and_sort_lane(&mut hermetic_units, bundled_herm_empty, history);
        merge_and_sort_lane(&mut sqlite_units, bundled_sqlite_empty, history);
        serial_units.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.django_db_order_tier().cmp(&b.django_db_order_tier()))
                .then_with(|| b.estimated_ms.total_cmp(&a.estimated_ms))
                .then_with(|| a.unit_id.cmp(&b.unit_id))
        });

        let mut pkg_roots_sorted: Vec<(String, usize)> = package_root_counts.into_iter().collect();
        pkg_roots_sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let package_fixture_roots: Vec<String> = pkg_roots_sorted
            .into_iter()
            .take(3)
            .map(|(root, _)| root)
            .collect();
        let largest_unit_files = hermetic_units
            .iter()
            .chain(sqlite_units.iter())
            .chain(serial_units.iter())
            .map(|u| u.paths.len())
            .max()
            .unwrap_or(0);
        let scheduled_units = hermetic_units.len() + sqlite_units.len() + serial_units.len();
        // Apply the tiny-suite limit only after sharding. A single heavy file
        // can still supply a full pool, while two ordinary files shouldn't pay
        // for a second cold interpreter just because they contain an I/O call.
        let auto_workers = is_auto.then_some(
            if files.len() <= 2
                && scheduled_units <= 2
                && serial_units.is_empty()
                && sharded_files.is_empty()
            {
                1
            } else {
                planning_workers
            },
        );
        let schedule_diagnostics = ScheduleDiagnostics {
            collection_hook_scope: Default::default(),
            worker_budget: workers.max(1),
            auto_recommended_workers: auto_workers,
            files_scheduled: files.len(),
            scheduled_units,
            package_grouped_files,
            package_fixture_roots,
            package_grouping_causes: Vec::new(),
            serial_external_files: serial_files.len(),
            bundled_small_files,
            largest_unit_files,
            slowest_file_unsharded_reason: None,
        };

        // The first reflective import can persist for the rest of a worker's
        // run. Defer small untimed producers. Keep long, measured, sharded
        // and grouped work in its normal priority and LPT order.
        if let Some(hints) = reflection_hints.filter(|h| !h.is_empty()) {
            hermetic_units.sort_by_cached_key(|unit| {
                !unit.priority
                    && unit.shard_total == 1
                    && unit.estimated_ms <= SMALL_UNIT_MAX_MS
                    && unit.paths.iter().all(|path| {
                        hints.contains(path)
                            && !package_fixture_files.contains_key(path)
                            && !worker_groups.contains_key(path)
                    })
            });
        }

        let total_hermetic = hermetic_units.len();
        let total_sqlite = sqlite_units.len();

        if let Some(count) = auto_workers {
            crate::discovery::record_project_auto_plan_for_files(files, count);
        }

        let has_non_isolated_conftests = file_conftest_scopes
            .values()
            .any(|s| !s.non_isolated_conftests.is_empty());

        let queue = Self {
            hermetic: VecDeque::from(hermetic_units),
            sqlite_django: VecDeque::from(sqlite_units),
            serial_external: VecDeque::from(serial_units),
            interleaved_priorities: false,
            progress_estimates: HashMap::new(),
            reflection_placement: None,
            observed_collection_reflection: BTreeSet::new(),
            file_conftest_scopes,
            has_non_isolated_conftests,
            active_worker_slots: BTreeMap::new(),
            second_turns: None,
            schedule_diagnostics,
            sharded_files,
            inventory,
            inventory_unit: None,
            inventory_unit_ids,
            collection_wrappers: BTreeMap::new(),
            collection_nodeids: BTreeMap::new(),
            package_fixture_files,
            worker_group_files: worker_groups.keys().cloned().collect(),
            module_fixture_files,
            serial_files,
            django_db_files,
            transactional_django_files,
            likely_mixed_django_files,
            allow_module_fixture_sharding,
        };
        (queue, total_hermetic, total_sqlite)
    }

    /// Give one possible session-wide veto an early opportunity to run. A
    /// source match is a scheduling hint only. A call in an untaken branch
    /// or on an unrelated object must never disable tracing or caching.
    pub(crate) fn prefer_plugin_registration(
        &mut self,
        tree: &dyn pyrn_core::TreeSource,
        workers: usize,
        worker_args: &[String],
    ) {
        if workers < 2
            || self.hermetic.len() <= workers
            || self.hermetic.front().is_some_and(|u| u.priority)
            || !self.package_fixture_files.is_empty()
            || !self.worker_group_files.is_empty()
            || worker_pytest_args_have_item_filter(worker_args)
            || worker_pytest_args_maxfail(worker_args).is_some()
            || worker_args
                .iter()
                .any(|arg| matches!(arg.as_str(), "--ff" | "--failed-first"))
        {
            return;
        }
        let units = self.hermetic.make_contiguous();
        let position = units.iter().position(|unit| {
            let [file] = unit.paths.as_slice() else {
                return false;
            };
            unit.shard_total == 1
                && unit.explicit_nodeids.is_none()
                && unit.exclude_nodeids.is_none()
                && unit.speculative_custom_paths.is_empty()
                && tree
                    .get(file)
                    .and_then(|data| std::str::from_utf8(data).ok())
                    .is_some_and(|code| {
                        ["pluginmanager.unregister", "pluginmanager.register"]
                            .iter()
                            .any(|name| {
                                crate::discovery::contains_py_call_outside_strings(code, name)
                            })
                    })
        });
        if let Some(i) = position {
            units[..=i].rotate_right(1);
            units[0].priority = true;
        }
    }

    /// Place units that still need cache-seed tracing ahead of 100%-permanently-tainted units
    /// so workers finish traced units before disarming monitoring, avoiding unnecessary recycles.
    /// Preserves explicit `priority` units, keeps transactional Django DB units after ordinary
    /// Django DB units, and preserves relative order within each group.
    pub(crate) fn prefer_cacheable_before_tainted(
        &mut self,
        untraced_tainted_files: &BTreeSet<String>,
    ) {
        if untraced_tainted_files.is_empty() {
            return;
        }
        let reorder = |lane: &mut VecDeque<WorkUnit>| {
            if lane.len() < 2 {
                return;
            }
            let is_all_tainted = |u: &WorkUnit| {
                !u.priority
                    && !u.paths.is_empty()
                    && u.paths.iter().all(|p| untraced_tainted_files.contains(p))
            };
            lane.make_contiguous().sort_by_key(|u| {
                (
                    !u.priority,
                    if u.priority {
                        0
                    } else {
                        u.django_db_order_tier()
                    },
                    is_all_tainted(u),
                )
            });
        };
        reorder(&mut self.hermetic);
        reorder(&mut self.sqlite_django);
        reorder(&mut self.serial_external);
    }

    /// Start at most one intact unit early, before unrelated imports can taint
    /// its live assertion checks. An existing offer takes precedence over learning
    /// inputs for a later run. Never split a batch or displace explicit priority.
    pub(crate) fn prefer_item_checks(
        &mut self,
        checks: &BTreeMap<String, String>,
        workers: usize,
        worker_args: &[String],
    ) {
        if workers < 2
            || self.hermetic.len() <= workers
            || worker_pytest_args_have_item_filter(worker_args)
            || worker_pytest_args_maxfail(worker_args).is_some()
        {
            return;
        }
        let mut files = BTreeMap::new();
        for (node, check) in checks {
            if let Some((path, _)) = node.split_once("::") {
                *files.entry(path).or_insert(false) |= check != "capture";
            }
        }
        let units = self.hermetic.make_contiguous();
        let start = units.partition_point(|u| u.priority);
        if start >= workers {
            return;
        }
        let best = units[start..]
            .iter()
            .enumerate()
            .filter(|(_, unit)| {
                unit.shard_total == 1
                    && unit.explicit_nodeids.is_none()
                    && unit.exclude_nodeids.is_none()
                    && unit.speculative_custom_paths.is_empty()
                    && unit.paths.iter().all(|file| {
                        !self.package_fixture_files.contains_key(file)
                            && !self.worker_group_files.contains(file)
                    })
            })
            .filter_map(|(i, unit)| {
                let offer = unit
                    .paths
                    .iter()
                    .filter_map(|p| files.get(p.as_str()))
                    .max()?;
                Some((!*offer, i))
            })
            .min();
        if let Some((_, i)) = best {
            units[start..=start + i].rotate_right(1);
            units[start].priority = true;
        }
    }

    /// Before timings exist, protect a fresh start for an independent helper
    /// and an early start for a file that repeatedly launches subprocesses.
    pub(crate) fn prefer_cold_starts(
        &mut self,
        graph: &DependencyGraph,
        history: &TimingHistory,
        workers: usize,
        reflection_hints: &BTreeSet<String>,
        worker_args: &[String],
    ) {
        if workers < 2
            || self.hermetic.len() <= workers
            || !history.file_ms.is_empty()
            || !history.test_ms.is_empty()
            || !history.collection_reflection.is_empty()
            || worker_pytest_args_have_item_filter(worker_args)
        {
            return;
        }

        let units = self.hermetic.make_contiguous();
        let priority_end = units.partition_point(|u| u.priority);
        if priority_end >= workers {
            return;
        }
        let eligible = |unit: &WorkUnit| {
            unit.shard_total == 1
                && unit.explicit_nodeids.is_none()
                && unit.exclude_nodeids.is_none()
                && unit.speculative_custom_paths.is_empty()
                && unit.paths.iter().all(|path| {
                    !self.package_fixture_files.contains_key(path)
                        && !self.worker_group_files.contains(path)
                        && !reflection_hints.contains(path)
                })
        };

        // Collection evidence persists across units. Only the first dispatch
        // is sure to precede other work, even if a peer is still starting up.
        if priority_end == 0 {
            let single = units.iter().position(|unit| {
                unit.paths.len() == 1
                    && eligible(unit)
                    && imports_private_leaf(graph, &unit.paths[0])
                    && !uses_repeated_subprocess_helper(graph, &unit.paths[0])
            });
            if let Some(i) = single {
                units[..=i].rotate_right(1);
            }
            // Keep batches intact. Starting one batch of small, self-contained
            // examples early limits inherited collection evidence without
            // changing fixture boundaries or consuming the subprocess slot.
            let start = usize::from(single.is_some());
            if start + 1 < workers {
                let empty = pyrn_core::blake3_domain_hex(pyrn_core::DOMAIN_RAW_BLOB, b"");
                if let Some(i) = units[start..].iter().position(|unit| {
                    unit.paths.len() > 1
                        && eligible(unit)
                        && most_import_leaf_modules(graph, &unit.paths, &empty)
                }) {
                    units[start..=start + i].rotate_right(1);
                }
            }
        }

        for i in priority_end..units.len() {
            let unit = &units[i];
            if unit.paths.len() == 1
                && eligible(unit)
                && uses_repeated_subprocess_helper(graph, &unit.paths[0])
            {
                // The queue is already in longest-first order within each
                // priority. Leave an existing first-wave start untouched.
                if i >= workers {
                    units[workers - 1..=i].rotate_right(1);
                }
                break;
            }
        }
    }

    /// Apply only after all normal fixture grouping, batching and sharding decisions.
    /// Hints only change dispatch order. Every case still needs its own trace
    /// and the usual cache checks, even if a hint is stale or absent.
    pub(crate) fn prefer_collection_reflection(&mut self, history: &TimingHistory, workers: usize) {
        if history.collection_reflection.is_empty()
            || !self.sqlite_django.is_empty()
            || workers == 0
            || self.hermetic.len() <= workers
        {
            return;
        }
        let mut producer_units = HashSet::new();
        let mut total = 0.0;
        let mut producer_ms = 0.0;
        for unit in &self.hermetic {
            total += unit.estimated_ms;
            if unit
                .paths
                .iter()
                .any(|p| history.collection_reflection.contains(p))
            {
                producer_ms += unit.estimated_ms;
                producer_units.insert(unit.unit_id.clone());
            }
        }
        if producer_units.is_empty() || producer_units.len() == self.hermetic.len() {
            return;
        }
        // A lone worker has no way to avoid inheriting a producer's imports
        // later. Put ordinary work first even if the first 32 units all produce
        // reflection. Keep failed-first and retry handling in the normal queue.
        if workers == 1 {
            self.hermetic
                .make_contiguous()
                .sort_by_key(|unit| !unit.priority && producer_units.contains(&unit.unit_id));
            return;
        }
        // Size the preference by work so long producers can start immediately.
        let share = (workers as f64 * producer_ms / total.max(1.0)).ceil() as usize;
        let producer_slots = share.max(1).min(workers - 1).min(producer_units.len());
        self.reflection_placement = Some(ReflectionPlacement {
            producer_units,
            producer_slots,
            workers,
            partial_bypasses: HashMap::new(),
        });
    }

    /// Snapshot only the selected work. Collection replaces these display-only
    /// counts with real item counts, including any parameter expansion.
    pub(crate) fn prepare_progress_estimates(&mut self, files: &[DiscoveredFile]) {
        let counts: HashMap<_, _> = files
            .iter()
            .map(|file| (file.rel_path.as_str(), file.estimated_tests.max(1)))
            .collect();
        let mut estimates = HashMap::with_capacity(self.remaining());
        for unit in self
            .hermetic
            .iter()
            .chain(&self.sqlite_django)
            .chain(&self.serial_external)
        {
            estimates.insert(
                unit.unit_id.clone(),
                estimate_unit_tests(unit, &counts).max(1),
            );
        }
        self.progress_estimates = estimates;
    }

    pub(crate) fn take_progress_estimates(&mut self) -> HashMap<String, usize> {
        std::mem::take(&mut self.progress_estimates)
    }

    pub(crate) fn progress_estimates_total(&self) -> usize {
        self.progress_estimates.values().sum()
    }

    /// Snapshot the bounded scheduling diagnostics captured when this queue was constructed.
    #[must_use]
    pub fn schedule_diagnostics(&self) -> ScheduleDiagnostics {
        self.schedule_diagnostics.clone()
    }

    pub(crate) fn set_package_grouping(
        &mut self,
        files: &[DiscoveredFile],
        grouping: &crate::discovery::PackageGrouping,
    ) {
        self.collection_wrappers
            .clone_from(&grouping.collection_wrappers);
        self.schedule_diagnostics.collection_hook_scope = grouping.collection;
        if grouping.collection != crate::protocol::CollectionScope::Independent {
            self.inventory_unit = self
                .hermetic
                .front()
                .or(self.sqlite_django.front())
                .or(self.serial_external.front())
                .cloned();
        }
        self.schedule_diagnostics.package_grouping_causes =
            grouping.causes_for(files, &self.schedule_diagnostics.package_fixture_roots);
    }

    /// Explain why `rel_path` was scheduled as a single unsharded unit, if applicable.
    ///
    /// Called only on the single slowest file of a skewed parallel run (`active >= 4`,
    /// `wall_ms >= 5000ms`) so normal runs incur zero extra filesystem lookups.
    #[must_use]
    pub fn unsharded_reason_for_file(
        &self,
        rel_path: &str,
        project_root: &Path,
        shard_heavy: bool,
    ) -> Option<&'static str> {
        let norm = rel_path.replace('\\', "/");
        if self.sharded_files.contains_key(&norm) {
            return None;
        }
        if self.package_fixture_files.contains_key(&norm) {
            return Some("package_fixture");
        }
        if self.serial_files.contains(&norm) {
            return Some("serial_marker");
        }
        if !shard_heavy {
            return Some("sharding_disabled");
        }
        let abs = project_root.join(&norm);
        if crate::discovery::has_stateful_class(&abs) {
            return Some("stateful_class");
        }
        if self.module_fixture_files.contains(&norm) {
            if crate::discovery::has_strict_module_hook(&abs) {
                return Some("strict_module_hook");
            }
            if self.allow_module_fixture_sharding {
                return None;
            }
            return Some("module_fixture");
        }
        None
    }

    fn is_inventory_unit(&self, unit: &WorkUnit) -> bool {
        self.inventory.is_some() && self.inventory_unit_ids.contains(&unit.unit_id)
    }

    pub(crate) fn unit_collection(&self, unit: &WorkUnit) -> crate::protocol::UnitCollection {
        let mut collection_nodeids = BTreeMap::new();
        if !self.collection_nodeids.is_empty() {
            for path in &unit.paths {
                if let Some(targets) = self.collection_nodeids.get(path) {
                    collection_nodeids.insert(path.clone(), targets.clone());
                }
            }
        }
        crate::protocol::UnitCollection {
            full_inventory: self.inventory_unit.is_some(),
            inventory_splits: self
                .inventory
                .as_ref()
                .filter(|_| self.is_inventory_unit(unit))
                .map(|plan| plan.splits.clone())
                .unwrap_or_default(),
            collection_nodeids,
            collection_wrappers: self.collection_wrappers.clone(),
            check_package_scope: self.check_package_scope(unit),
        }
    }

    /// Only the owners used to group this unit can safely host package fixtures.
    /// A known child package must not exempt a newly registered parent fixture.
    fn check_package_scope(&self, unit: &WorkUnit) -> Option<Vec<String>> {
        if self.schedule_diagnostics.scheduled_units <= 1 {
            return None;
        }
        let roots: BTreeSet<_> = unit
            .paths
            .iter()
            // Finish hooks may join files after collection. Every
            // declared root in this inventory can move to the elected owner.
            // Match exact roots so undeclared parent scopes still warn.
            .filter_map(|path| self.package_fixture_files.get(path))
            .flatten()
            .map(|root| if root.is_empty() { "." } else { root.as_str() })
            .collect();
        Some(roots.into_iter().map(str::to_owned).collect())
    }

    pub(crate) fn collection_inventory(&self) -> Option<&WorkUnit> {
        self.inventory_unit.as_ref()
    }

    pub(crate) fn pending_inventory_session(&self) -> bool {
        self.inventory.is_some()
            && self
                .hermetic
                .front()
                .or(self.sqlite_django.front())
                .is_some_and(|unit| self.is_inventory_unit(unit))
    }

    pub(crate) fn shard_positions(&self, unit: &WorkUnit) -> Vec<usize> {
        if self.is_inventory_unit(unit)
            && let Some(plan) = &self.inventory
        {
            return plan.roots.clone();
        }
        if let [path] = unit.paths.as_slice()
            && unit.shard_total > 1
            && let Some(positions) = self.sharded_files.get(path)
        {
            return positions.clone();
        }
        Vec::new()
    }

    pub(crate) fn has_worker_group(&self, paths: &[String]) -> bool {
        paths
            .iter()
            .any(|path| self.worker_group_files.contains(path))
    }

    pub(crate) fn has_transactional_django_metadata(&self) -> bool {
        !self.transactional_django_files.is_empty()
    }

    pub(crate) fn paths_have_transactional_django_db(&self, paths: &[String]) -> bool {
        paths
            .iter()
            .any(|path| self.transactional_django_files.contains(path))
    }

    pub(crate) fn paths_likely_mixed_django_db(&self, paths: &[String]) -> bool {
        let mut any_tx = false;
        let mut any_likely_mixed = false;
        let mut any_ordinary_db = false;
        for path in paths {
            let is_tx = self.transactional_django_files.contains(path);
            if is_tx {
                any_tx = true;
                if self.likely_mixed_django_files.contains(path) {
                    any_likely_mixed = true;
                }
            } else if self.django_db_files.contains(path) {
                any_ordinary_db = true;
            }
        }
        any_tx && (any_likely_mixed || any_ordinary_db)
    }

    pub(crate) fn paths_use_django_db(&self, paths: &[String]) -> bool {
        paths.iter().any(|path| self.django_db_files.contains(path))
    }

    /// Returns `true` when `unit` is statically classified as an ordinary (`Tier 0`) or
    /// likely-mixed (`Tier 1`) Django DB unit that should proactively recycle a flushed worker
    /// before dispatch, eliminating wasted double-collection. Pure-transactional (`Tier 2`) units
    /// (`has_transactional_django_db && !likely_mixed_django_db`) are dispatched directly so
    /// consecutive pure-transactional units reuse flushed workers with zero recycles while the
    /// worker's exact runtime `_items_need_unflushed_django_db` check remains the correctness
    /// boundary.
    pub(crate) fn unit_requires_proactive_clean_django_worker(&self, unit: &WorkUnit) -> bool {
        (!unit.has_transactional_django_db || unit.likely_mixed_django_db)
            && (unit.lane == ResourceLane::SqliteDjango || self.paths_use_django_db(&unit.paths))
    }

    pub fn register_worker_slot(
        &mut self,
        slot_index: usize,
        lane: ResourceLane,
        loaded_subdir_conftests: BTreeSet<PathBuf>,
        tainted_dynamic_plugin: bool,
        flushed_django_db: bool,
    ) {
        if tainted_dynamic_plugin {
            self.cancel_second_turns();
        }
        self.active_worker_slots.insert(
            slot_index,
            WorkerSlotState {
                lane,
                loaded_subdir_conftests,
                tainted_dynamic_plugin,
                flushed_django_db,
            },
        );
    }

    pub(crate) fn set_worker_slot_flushed_django_db(
        &mut self,
        slot_index: usize,
        flushed_django_db: bool,
    ) {
        if let Some(slot) = self.active_worker_slots.get_mut(&slot_index) {
            slot.flushed_django_db = flushed_django_db;
        }
    }

    pub fn unregister_worker_slot(&mut self, slot_index: usize) {
        self.active_worker_slots.remove(&slot_index);
        self.cancel_second_turns();
    }

    #[must_use]
    pub fn file_conftest_scopes(&self) -> &HashMap<String, FileConftestScope> {
        &self.file_conftest_scopes
    }

    #[must_use]
    pub fn non_isolated_conftests_for_paths(&self, paths: &[String]) -> BTreeSet<PathBuf> {
        let mut out = BTreeSet::new();
        if !self.has_non_isolated_conftests {
            return out;
        }
        for rel in paths {
            if let Some(scope) = self.file_conftest_scopes.get(rel.as_str()).or_else(|| {
                rel.contains('\\')
                    .then(|| rel.replace('\\', "/"))
                    .and_then(|norm| self.file_conftest_scopes.get(&norm))
            }) {
                out.extend(scope.non_isolated_conftests.iter().cloned());
            }
        }
        out
    }

    /// Return `true` if `serial_external` has queued units incompatible with an existing warm
    /// `SerialExternal` worker's loaded subdirectory `conftest.py` state.
    #[must_use]
    pub fn serial_worker_needs_recycle(
        &self,
        loaded_subdir_conftests: &BTreeSet<PathBuf>,
        tainted_dynamic_plugin: bool,
    ) -> bool {
        if self.serial_external.is_empty() {
            return false;
        }
        if tainted_dynamic_plugin {
            return true;
        }
        if loaded_subdir_conftests.is_empty() {
            return false;
        }
        let Some(first) = self.serial_external.front() else {
            return false;
        };
        !worker_compatible_with_paths(
            loaded_subdir_conftests,
            tainted_dynamic_plugin,
            &first.paths,
            &self.file_conftest_scopes,
        )
    }

    /// Return the number of distinct uncovered general-lane (`Hermetic` + `SqliteDjango`)
    /// `conftest.py` scopes in `self` that currently have zero compatible workers among `workers`.
    #[must_use]
    pub fn count_uncovered_general_scopes(
        &self,
        workers: &[(ResourceLane, BTreeSet<PathBuf>, bool)],
    ) -> usize {
        // Each full collection needs its own pytest session. Having a single
        // compatible worker for this scope cannot serve all the replicas.
        if self.pending_inventory_session() {
            let available = workers
                .iter()
                .filter(|(lane, loaded, tainted)| {
                    *lane != ResourceLane::SerialExternal
                        && self.general_worker_has_compatible_work(loaded, *tainted)
                })
                .count();
            return self.remaining().saturating_sub(available);
        }
        let mut uncovered_keys: BTreeSet<Vec<PathBuf>> = BTreeSet::new();
        let mut needs_clean_root = false;
        for u in self.hermetic.iter().chain(self.sqlite_django.iter()) {
            let compatible_exists = workers.iter().any(|(lane, loaded, tainted)| {
                *lane != ResourceLane::SerialExternal
                    && worker_compatible_with_paths(
                        loaded,
                        *tainted,
                        &u.paths,
                        &self.file_conftest_scopes,
                    )
            });
            if !compatible_exists {
                let req = self.non_isolated_conftests_for_paths(&u.paths);
                if req.is_empty() {
                    needs_clean_root = true;
                } else {
                    uncovered_keys.insert(req.into_iter().collect());
                }
            }
        }
        if needs_clean_root && uncovered_keys.is_empty() {
            1
        } else {
            uncovered_keys.len()
        }
    }

    /// Return `true` if `worker` is compatible with at least one queued general-lane unit.
    #[must_use]
    pub fn general_worker_has_compatible_work(
        &self,
        loaded_subdir_conftests: &BTreeSet<PathBuf>,
        tainted_dynamic_plugin: bool,
    ) -> bool {
        self.hermetic
            .iter()
            .chain(self.sqlite_django.iter())
            .any(|u| {
                worker_compatible_with_paths(
                    loaded_subdir_conftests,
                    tainted_dynamic_plugin,
                    &u.paths,
                    &self.file_conftest_scopes,
                )
            })
    }

    /// Pop next work unit for a worker, honoring per-worker non-isolated subdirectory
    /// `conftest.py` compatibility, 3-tier flushed-aware Django DB routing, and returning
    /// [`PopDecision::RecycleWorker`] only when remaining work has zero compatible live workers
    /// in the pool.
    pub fn pop_for_worker(
        &mut self,
        slot_index: usize,
        worker_lane: ResourceLane,
        warm_files: &HashSet<String>,
        loaded_subdir_conftests: &BTreeSet<PathBuf>,
        tainted_dynamic_plugin: bool,
        flushed_django_db: bool,
    ) -> PopDecision {
        if !self.has_non_isolated_conftests
            && loaded_subdir_conftests.is_empty()
            && !tainted_dynamic_plugin
        {
            if self.transactional_django_files.is_empty() && !flushed_django_db {
                return match self.pop_for_slot(worker_lane, warm_files, Some(slot_index)) {
                    Some(u) => PopDecision::Run(u),
                    None => PopDecision::Done,
                };
            }
            self.active_worker_slots.insert(
                slot_index,
                WorkerSlotState {
                    lane: worker_lane,
                    loaded_subdir_conftests: BTreeSet::new(),
                    tainted_dynamic_plugin: false,
                    flushed_django_db,
                },
            );
            let prefer_pure_tx = flushed_django_db
                && worker_lane != ResourceLane::SerialExternal
                && !self.sqlite_django.is_empty()
                && !self.sqlite_django.front().is_some_and(|u| u.priority)
                && (!self.interleaved_priorities || !self.sqlite_django.iter().any(|u| u.priority))
                && {
                    let mut remaining_ordinary = 0usize;
                    let mut remaining_mixed = 0usize;
                    for u in &self.sqlite_django {
                        match u.django_db_order_tier() {
                            0 => remaining_ordinary += 1,
                            1 => remaining_mixed += 1,
                            _ => {}
                        }
                    }
                    let other_clean_workers = self
                        .active_worker_slots
                        .iter()
                        .filter(|&(s_idx, st)| {
                            *s_idx != slot_index
                                && st.lane != ResourceLane::SerialExternal
                                && !st.tainted_dynamic_plugin
                                && !st.flushed_django_db
                        })
                        .count();
                    (remaining_ordinary == 0 || other_clean_workers > 0)
                        && remaining_mixed <= other_clean_workers
                };
            let popped = if prefer_pure_tx {
                match worker_lane {
                    ResourceLane::SqliteDjango => {
                        pop_pure_tx_from_deque(&mut self.sqlite_django, warm_files)
                            .or_else(|| {
                                pop_sticky_from_deque(
                                    &mut self.hermetic,
                                    warm_files,
                                    Some(slot_index),
                                    &mut self.reflection_placement,
                                )
                            })
                            .or_else(|| {
                                pop_sticky_from_deque(
                                    &mut self.sqlite_django,
                                    warm_files,
                                    Some(slot_index),
                                    &mut self.reflection_placement,
                                )
                            })
                    }
                    ResourceLane::Hermetic => pop_sticky_from_deque(
                        &mut self.hermetic,
                        warm_files,
                        Some(slot_index),
                        &mut self.reflection_placement,
                    )
                    .or_else(|| pop_pure_tx_from_deque(&mut self.sqlite_django, warm_files))
                    .or_else(|| {
                        pop_sticky_from_deque(
                            &mut self.sqlite_django,
                            warm_files,
                            Some(slot_index),
                            &mut self.reflection_placement,
                        )
                    }),
                    ResourceLane::SerialExternal => self.serial_external.pop_front(),
                }
            } else {
                self.pop_for_slot(worker_lane, warm_files, Some(slot_index))
            };
            return match popped {
                Some(u) => {
                    if let Some(st) = self.active_worker_slots.get_mut(&slot_index) {
                        st.flushed_django_db = flushed_django_db || u.has_transactional_django_db;
                    }
                    PopDecision::Run(u)
                }
                None => {
                    self.active_worker_slots.remove(&slot_index);
                    PopDecision::Done
                }
            };
        }

        self.active_worker_slots.insert(
            slot_index,
            WorkerSlotState {
                lane: worker_lane,
                loaded_subdir_conftests: loaded_subdir_conftests.clone(),
                tainted_dynamic_plugin,
                flushed_django_db,
            },
        );

        let is_clean_general = worker_lane != ResourceLane::SerialExternal
            && loaded_subdir_conftests.is_empty()
            && !tainted_dynamic_plugin;

        enum SelectedQueue {
            Serial(usize),
            Sqlite(usize),
            Hermetic(usize),
        }

        let selected = {
            let scopes = &self.file_conftest_scopes;
            let has_non_isolated = self.has_non_isolated_conftests;
            let active_slots = &self.active_worker_slots;
            let herm_q = &self.hermetic;
            let sql_q = &self.sqlite_django;
            let serial_q = &self.serial_external;

            let lookup_scope = |rel: &str| -> Option<&FileConftestScope> {
                scopes.get(rel).or_else(|| {
                    rel.contains('\\')
                        .then(|| rel.replace('\\', "/"))
                        .and_then(|norm| scopes.get(&norm))
                })
            };

            let unit_req_conftests = |u: &WorkUnit| -> BTreeSet<PathBuf> {
                let mut req = BTreeSet::new();
                if !has_non_isolated {
                    return req;
                }
                for rel in &u.paths {
                    if let Some(sc) = lookup_scope(rel.as_str()) {
                        req.extend(sc.non_isolated_conftests.iter().cloned());
                    }
                }
                req
            };

            let prefer_pure_tx = flushed_django_db
                && worker_lane != ResourceLane::SerialExternal
                && !sql_q.is_empty()
                && !self.transactional_django_files.is_empty()
                && {
                    let mut remaining_ordinary: Vec<&WorkUnit> = Vec::new();
                    let mut remaining_mixed: Vec<&WorkUnit> = Vec::new();
                    for u in sql_q.iter() {
                        if !worker_compatible_with_paths(
                            loaded_subdir_conftests,
                            tainted_dynamic_plugin,
                            &u.paths,
                            scopes,
                        ) {
                            continue;
                        }
                        match u.django_db_order_tier() {
                            0 => remaining_ordinary.push(u),
                            1 => remaining_mixed.push(u),
                            _ => {}
                        }
                    }
                    let other_clean_for_mixed = active_slots
                        .iter()
                        .filter(|&(s_idx, st)| {
                            *s_idx != slot_index
                                && st.lane != ResourceLane::SerialExternal
                                && !st.tainted_dynamic_plugin
                                && !st.flushed_django_db
                                && (st.loaded_subdir_conftests.is_empty()
                                    || remaining_mixed.is_empty()
                                    || remaining_mixed.iter().any(|u| {
                                        worker_compatible_with_paths(
                                            &st.loaded_subdir_conftests,
                                            false,
                                            &u.paths,
                                            scopes,
                                        )
                                    }))
                        })
                        .count();
                    let other_clean_for_ordinary = remaining_ordinary.is_empty()
                        || active_slots.iter().any(|(&s_idx, st)| {
                            s_idx != slot_index
                                && st.lane != ResourceLane::SerialExternal
                                && !st.tainted_dynamic_plugin
                                && !st.flushed_django_db
                                && (st.loaded_subdir_conftests.is_empty()
                                    || remaining_ordinary.iter().any(|u| {
                                        worker_compatible_with_paths(
                                            &st.loaded_subdir_conftests,
                                            false,
                                            &u.paths,
                                            scopes,
                                        )
                                    }))
                        });
                    other_clean_for_ordinary && remaining_mixed.len() <= other_clean_for_mixed
                };

            // When `slot_index` is the last clean general worker in `active_slots`, pre-summarize
            // distinct directory profiles among queued general units not already covered by other
            // active general workers (`O(N)` once rather than `O(N)` per candidate unit).
            let other_clean_general_exists = is_clean_general
                && active_slots.iter().any(|(&s_idx, st)| {
                    s_idx != slot_index
                        && st.lane != ResourceLane::SerialExternal
                        && st.loaded_subdir_conftests.is_empty()
                        && !st.tainted_dynamic_plugin
                });

            type UncoveredProfileMap<'a> = HashMap<(bool, Vec<PathBuf>), (usize, Option<&'a str>)>;

            let uncovered_by_others_profiles: Option<UncoveredProfileMap<'_>> =
                if is_clean_general && !other_clean_general_exists && has_non_isolated {
                    let mut map: UncoveredProfileMap<'_> = HashMap::new();
                    for u in herm_q.iter().chain(sql_q.iter()) {
                        let covered_by_other = active_slots.iter().any(|(&s_idx, st)| {
                            s_idx != slot_index
                                && st.lane != ResourceLane::SerialExternal
                                && worker_compatible_with_paths(
                                    &st.loaded_subdir_conftests,
                                    st.tainted_dynamic_plugin,
                                    &u.paths,
                                    scopes,
                                )
                        });
                        if !covered_by_other {
                            let mut all_known = true;
                            let mut pdirs: BTreeSet<PathBuf> = BTreeSet::new();
                            for rel in &u.paths {
                                if let Some(sc) = lookup_scope(rel.as_str()) {
                                    pdirs.insert(sc.parent_dir.clone());
                                } else {
                                    all_known = false;
                                }
                            }
                            let key = (all_known, pdirs.into_iter().collect());
                            let entry = map.entry(key).or_insert((0, None));
                            entry.0 += 1;
                            if entry.0 == 1 {
                                entry.1 = Some(u.unit_id.as_str());
                            } else {
                                entry.1 = None;
                            }
                        }
                    }
                    Some(map)
                } else {
                    None
                };

            let would_strand_other_unit =
                |candidate_loaded: &BTreeSet<PathBuf>, skip_unit_id: &str| -> bool {
                    let Some(ref profiles) = uncovered_by_others_profiles else {
                        return false;
                    };
                    profiles
                        .iter()
                        .any(|((all_known, pdirs), &(count, only_uid))| {
                            if count == 1 && only_uid == Some(skip_unit_id) {
                                return false;
                            }
                            if !*all_known {
                                return true;
                            }
                            !candidate_loaded.iter().all(|loaded_dir| {
                                pdirs
                                    .iter()
                                    .all(|pd| crate::isolation::path_is_within(pd, loaded_dir))
                            })
                        })
                };

            let mut find_compatible_pos = |dq: &VecDeque<WorkUnit>,
                                           avoid_stranding: bool,
                                           pure_tx_only: bool|
             -> Option<usize> {
                let is_ok = |u: &WorkUnit| -> bool {
                    if !worker_compatible_with_paths(
                        loaded_subdir_conftests,
                        tainted_dynamic_plugin,
                        &u.paths,
                        scopes,
                    ) {
                        return false;
                    }
                    if avoid_stranding && is_clean_general && !other_clean_general_exists {
                        let req = unit_req_conftests(u);
                        if !req.is_empty() && would_strand_other_unit(&req, &u.unit_id) {
                            return false;
                        }
                    }
                    true
                };

                // Priority work is a prefix in every lane unless a recovery
                // put ordinary work ahead of it. Searching the full tail for
                // every dispatch makes even a queue with no priorities quadratic.
                if let Some(pos) = dq
                    .iter()
                    .take_while(|u| u.priority || self.interleaved_priorities)
                    .position(|u| u.priority && is_ok(u))
                {
                    return Some(pos);
                }
                if pure_tx_only {
                    let mut first_tier2: Option<usize> = None;
                    let mut seen_tier2 = 0usize;
                    for (idx, u) in dq.iter().enumerate() {
                        if u.django_db_order_tier() != 2 || !is_ok(u) {
                            continue;
                        }
                        if first_tier2.is_none() {
                            first_tier2 = Some(idx);
                        }
                        if warm_files.is_empty() {
                            return first_tier2;
                        }
                        if u.paths.iter().all(|p| warm_files.contains(p)) {
                            return Some(idx);
                        }
                        seen_tier2 += 1;
                        if seen_tier2 >= 32 {
                            break;
                        }
                    }
                    return first_tier2;
                }
                if !warm_files.is_empty() && dq.len() > 1 {
                    let window = dq.len().min(32);
                    let max_django_tier = dq
                        .iter()
                        .take(window)
                        .find(|u| is_ok(u))
                        .map_or(u8::MAX, WorkUnit::django_db_order_tier);
                    if let Some(pos) = dq.iter().take(window).position(|u| {
                        is_ok(u)
                            && u.django_db_order_tier() <= max_django_tier
                            && u.paths.iter().all(|p| warm_files.contains(p))
                    }) {
                        return Some(pos);
                    }
                }
                // Don't adopt a narrower conftest scope to bypass a partial
                // file. The worker may be needed for that file on its next pop.
                if let Some(placement) = &mut self.reflection_placement
                    && let Some(pos) = placement.preferred_position(slot_index, dq, is_ok, |u| {
                        unit_req_conftests(u).is_subset(loaded_subdir_conftests)
                    })
                {
                    return Some(pos);
                }
                dq.iter().position(is_ok)
            };

            if worker_lane == ResourceLane::SerialExternal {
                find_compatible_pos(serial_q, false, false).map(SelectedQueue::Serial)
            } else {
                // Pass 1: avoid stranding sibling scopes when clean workers are scarce; Pass 2:
                // take any compatible unit when all remaining choices require adopting one of >W scopes.
                let mut found = None;
                for avoid_stranding in [true, false] {
                    found = match worker_lane {
                        ResourceLane::SqliteDjango => {
                            if prefer_pure_tx {
                                find_compatible_pos(sql_q, avoid_stranding, true)
                                    .map(SelectedQueue::Sqlite)
                                    .or_else(|| {
                                        find_compatible_pos(herm_q, avoid_stranding, false)
                                            .map(SelectedQueue::Hermetic)
                                    })
                                    .or_else(|| {
                                        find_compatible_pos(sql_q, avoid_stranding, false)
                                            .map(SelectedQueue::Sqlite)
                                    })
                            } else {
                                find_compatible_pos(sql_q, avoid_stranding, false)
                                    .map(SelectedQueue::Sqlite)
                                    .or_else(|| {
                                        find_compatible_pos(herm_q, avoid_stranding, false)
                                            .map(SelectedQueue::Hermetic)
                                    })
                            }
                        }
                        ResourceLane::Hermetic => {
                            find_compatible_pos(herm_q, avoid_stranding, false)
                                .map(SelectedQueue::Hermetic)
                                .or_else(|| {
                                    if prefer_pure_tx {
                                        find_compatible_pos(sql_q, avoid_stranding, true).or_else(
                                            || find_compatible_pos(sql_q, avoid_stranding, false),
                                        )
                                    } else {
                                        find_compatible_pos(sql_q, avoid_stranding, false)
                                    }
                                    .map(SelectedQueue::Sqlite)
                                })
                        }
                        ResourceLane::SerialExternal => None,
                    };
                    if found.is_some() || !is_clean_general {
                        break;
                    }
                }
                found
            }
        };

        if let Some(sel) = selected {
            let unit = match sel {
                SelectedQueue::Serial(pos) => {
                    self.serial_external.remove(pos).expect("valid serial pos")
                }
                SelectedQueue::Sqlite(pos) => {
                    self.sqlite_django.remove(pos).expect("valid sqlite pos")
                }
                SelectedQueue::Hermetic(pos) => {
                    self.hermetic.remove(pos).expect("valid hermetic pos")
                }
            };
            let mut updated_loaded = loaded_subdir_conftests.clone();
            updated_loaded.extend(self.non_isolated_conftests_for_paths(&unit.paths));
            self.active_worker_slots.insert(
                slot_index,
                WorkerSlotState {
                    lane: worker_lane,
                    loaded_subdir_conftests: updated_loaded,
                    tainted_dynamic_plugin,
                    flushed_django_db: flushed_django_db || unit.has_transactional_django_db,
                },
            );
            return PopDecision::Run(unit);
        }

        if worker_lane == ResourceLane::SerialExternal {
            if !self.serial_external.is_empty() {
                self.active_worker_slots.insert(
                    slot_index,
                    WorkerSlotState {
                        lane: worker_lane,
                        loaded_subdir_conftests: BTreeSet::new(),
                        tainted_dynamic_plugin: false,
                        flushed_django_db: false,
                    },
                );
                return PopDecision::RecycleWorker;
            }
            self.active_worker_slots.remove(&slot_index);
            return PopDecision::Done;
        }

        // No compatible unit for this worker: check whether ANY remaining general unit has zero
        // compatible live workers across the entire active pool.
        let any_orphaned = self
            .hermetic
            .iter()
            .chain(self.sqlite_django.iter())
            .any(|u| {
                !self.active_worker_slots.values().any(|st| {
                    st.lane != ResourceLane::SerialExternal
                        && worker_compatible_with_paths(
                            &st.loaded_subdir_conftests,
                            st.tainted_dynamic_plugin,
                            &u.paths,
                            &self.file_conftest_scopes,
                        )
                })
            });
        if any_orphaned {
            self.active_worker_slots.insert(
                slot_index,
                WorkerSlotState {
                    lane: worker_lane,
                    loaded_subdir_conftests: BTreeSet::new(),
                    tainted_dynamic_plugin: false,
                    flushed_django_db: false,
                },
            );
            PopDecision::RecycleWorker
        } else {
            self.active_worker_slots.remove(&slot_index);
            PopDecision::Done
        }
    }

    /// Pop next work unit for a worker with lane affinity, warm-module sticky preference,
    /// and dynamic work-stealing.
    pub fn pop_for_sticky(
        &mut self,
        worker_lane: ResourceLane,
        warm_files: &HashSet<String>,
    ) -> Option<WorkUnit> {
        self.pop_for_slot(worker_lane, warm_files, None)
    }

    fn pop_for_slot(
        &mut self,
        worker_lane: ResourceLane,
        warm_files: &HashSet<String>,
        slot_index: Option<usize>,
    ) -> Option<WorkUnit> {
        match worker_lane {
            ResourceLane::SqliteDjango => pop_sticky_from_deque(
                &mut self.sqlite_django,
                warm_files,
                slot_index,
                &mut self.reflection_placement,
            )
            .or_else(|| {
                pop_sticky_from_deque(
                    &mut self.hermetic,
                    warm_files,
                    slot_index,
                    &mut self.reflection_placement,
                )
            }),
            ResourceLane::Hermetic => pop_sticky_from_deque(
                &mut self.hermetic,
                warm_files,
                slot_index,
                &mut self.reflection_placement,
            )
            .or_else(|| {
                pop_sticky_from_deque(
                    &mut self.sqlite_django,
                    warm_files,
                    slot_index,
                    &mut self.reflection_placement,
                )
            }),
            ResourceLane::SerialExternal => self.serial_external.pop_front(),
        }
    }

    /// Push a recovery/rerun unit to the front of its affinity queue so stragglers resolve fast.
    pub fn push_front(&mut self, unit: WorkUnit) {
        self.cancel_second_turns();
        let queue = match unit.lane {
            ResourceLane::Hermetic => &mut self.hermetic,
            ResourceLane::SqliteDjango => &mut self.sqlite_django,
            ResourceLane::SerialExternal => &mut self.serial_external,
        };
        self.interleaved_priorities |= !unit.priority && queue.front().is_some_and(|u| u.priority);
        queue.push_front(unit);
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.hermetic.len() + self.sqlite_django.len() + self.serial_external.len()
    }

    #[must_use]
    pub fn has_serial_external(&self) -> bool {
        !self.serial_external.is_empty()
    }

    /// Only the short, uniform tail needs this preference. Do not delay
    /// priorities, mixed affinity, expensive units or partial-file decisions.
    pub(crate) fn prepare_second_turns(&mut self, workers: usize, boot_notify: Arc<Notify>) {
        if workers < 2
            || self.remaining() <= workers
            || self.remaining() > workers.saturating_mul(2)
            || self.has_serial_external()
            || !self.package_fixture_files.is_empty()
            || !self.worker_group_files.is_empty()
            || self.reflection_placement.is_some()
        {
            return;
        }
        let units = if self.hermetic.is_empty() {
            &self.sqlite_django
        } else if self.sqlite_django.is_empty() {
            &self.hermetic
        } else {
            return;
        };
        let scope = |u| unit_non_isolated_conftests(u, &self.file_conftest_scopes);
        let first = &units[0];
        if units.iter().all(|u| {
            u.paths.len() == 1
                && u.shard_total == 1
                && u.explicit_nodeids.is_none()
                && u.exclude_nodeids.is_none()
                && u.speculative_custom_paths.is_empty()
                && !u.priority
                && u.estimated_ms <= 50.0
                && u.estimated_ms * 1.5 >= first.estimated_ms
                && scope(u) == scope(first)
        }) {
            self.second_turns = Some(SecondTurns {
                boot_notify,
                boot_until: None,
                first_unit_until: HashMap::new(),
            });
        }
    }

    /// Recovery or a lost compatible slot invalidates the original worker
    /// split. Wake workers already waiting on the old dispatch deadlines.
    pub(crate) fn cancel_second_turns(&mut self) {
        if let Some(turns) = self.second_turns.take() {
            turns.boot_notify.notify_waiters();
        }
    }

    pub(crate) fn record_cold_dispatch(
        &mut self,
        slot: usize,
        first: bool,
        boot_ms: f64,
        now: Instant,
    ) {
        let Some(turns) = &mut self.second_turns else {
            return;
        };
        if first {
            // A primed worker boots alone. Allow for contention when its
            // peers start together, without extending the window on each
            // Hello. DB creation and template loading happen later.
            turns.boot_until.get_or_insert_with(|| {
                now + Duration::from_millis(((2.0 * boot_ms) as u64).min(4000))
            });
            turns
                .first_unit_until
                .insert(slot, now + Duration::from_millis(350));
        } else {
            turns.first_unit_until.remove(&slot);
        }
    }

    /// A worker has already run two units. Only yield if all remaining
    /// units fit in the first two turns of peers still starting. Recheck
    /// at the earliest expiry or when another slot takes its next unit.
    pub(crate) fn second_turn_deadline(&self, booting: usize, now: Instant) -> Option<Instant> {
        let turns = self.second_turns.as_ref()?;
        let boot = turns.boot_until.filter(|&t| booting > 0 && t > now);
        let mut reserved = if boot.is_some() { 2 * booting } else { booting };
        let mut deadline = boot;
        for &expiry in turns.first_unit_until.values() {
            if expiry > now {
                reserved += 1;
                deadline = Some(expiry.min(deadline.unwrap_or(expiry)));
            }
        }
        (self.remaining() <= reserved).then_some(deadline).flatten()
    }
}

fn pop_sticky_from_deque(
    dq: &mut VecDeque<WorkUnit>,
    warm_files: &HashSet<String>,
    slot_index: Option<usize>,
    reflection_placement: &mut Option<ReflectionPlacement>,
) -> Option<WorkUnit> {
    if dq.front().is_some_and(|u| u.priority) {
        return dq.pop_front();
    }
    if !warm_files.is_empty() && dq.len() > 1 {
        let window = dq.len().min(16);
        let max_django_tier = dq.front().map_or(u8::MAX, WorkUnit::django_db_order_tier);
        if let Some(pos) = dq.iter().take(window).position(|u| {
            u.django_db_order_tier() <= max_django_tier
                && u.paths.iter().all(|p| warm_files.contains(p))
        }) {
            return dq.remove(pos);
        }
    }
    if let (Some(slot), Some(placement)) = (slot_index, reflection_placement)
        && let Some(pos) = placement.preferred_position(slot, dq, |_| true, |_| true)
    {
        return dq.remove(pos);
    }
    dq.pop_front()
}

fn pop_pure_tx_from_deque(
    dq: &mut VecDeque<WorkUnit>,
    warm_files: &HashSet<String>,
) -> Option<WorkUnit> {
    let mut first_tier2: Option<usize> = None;
    let mut seen_tier2 = 0usize;
    for (idx, u) in dq.iter().enumerate() {
        if u.django_db_order_tier() != 2 {
            continue;
        }
        if first_tier2.is_none() {
            first_tier2 = Some(idx);
        }
        if warm_files.is_empty() {
            break;
        }
        if u.paths.iter().all(|p| warm_files.contains(p)) {
            return dq.remove(idx);
        }
        seen_tier2 += 1;
        if seen_tier2 >= 16 {
            break;
        }
    }
    first_tier2.and_then(|idx| dq.remove(idx))
}

fn estimate_unit_tests(unit: &WorkUnit, counts: &HashMap<&str, usize>) -> usize {
    let file_count = |path: &str| counts.get(path).copied().unwrap_or(1);
    let exclusions = unit.exclude_nodeids.as_deref().unwrap_or_default();
    if let Some(selectors) = &unit.explicit_nodeids {
        // Explicit shards already contain only their own subset. A package
        // group can also select an entire sibling file alongside individual IDs.
        let excluded: HashSet<_> = exclusions.iter().map(String::as_str).collect();
        let mut skipped = HashMap::<&str, usize>::new();
        for nodeid in &excluded {
            if let Some((path, _)) = nodeid.split_once("::") {
                *skipped.entry(path).or_default() += 1;
            }
        }
        let selected: usize = selectors
            .iter()
            .map(|id| {
                if !id.contains("::") {
                    return file_count(id)
                        .saturating_sub(skipped.get(id.as_str()).copied().unwrap_or(0));
                }
                let hidden = excluded.contains(id.as_str())
                    || id
                        .split_once('[')
                        .is_some_and(|(base, _)| excluded.contains(base));
                usize::from(!hidden)
            })
            .sum();
        if unit.paths.len() > 1 && unit.shard_total > 1 {
            return selected / unit.shard_total
                + usize::from(unit.shard_index < selected % unit.shard_total);
        }
        return selected;
    }

    // The worker excludes cache hits before distributing the remaining items.
    let selected = unit
        .paths
        .iter()
        .map(|path| file_count(path))
        .sum::<usize>()
        .saturating_sub(exclusions.len());
    let shards = unit.shard_total.max(1);
    selected / shards + usize::from(unit.shard_index < selected % shards)
}

/// Decide optimal worker split `(hermetic_workers, sqlite_workers)` proportional to estimated work.
#[must_use]
pub fn plan_worker_split(
    files: &[DiscoveredFile],
    history: &TimingHistory,
    total_workers: usize,
    herm_units: usize,
    sqlite_units: usize,
) -> (usize, usize) {
    if herm_units == 0 && sqlite_units == 0 {
        return (0, 0);
    }
    let w = total_workers.max(1);
    let mut herm_est = 0.0f64;
    let mut db_est = 0.0f64;

    for f in files {
        let ms = estimate_file_ms(f, history);
        match f.lane {
            ResourceLane::Hermetic => herm_est += ms,
            ResourceLane::SqliteDjango => db_est += ms,
            ResourceLane::SerialExternal => {}
        }
    }

    if sqlite_units == 0 {
        return (w.min(herm_units), 0);
    }
    if herm_units == 0 {
        return (0, w.min(sqlite_units));
    }
    if w == 1 {
        return (0, 1);
    }

    let total_est = (herm_est + db_est).max(1.0);
    let db_share = ((db_est / total_est) * (w as f64)).round() as usize;
    let sqlite_w = db_share.clamp(1, (w - 1).min(sqlite_units.max(1)));
    let herm_w = (w - sqlite_w).max(1);
    (herm_w, sqlite_w)
}

/// Recommend an auto worker count for `files` bounded by `max_workers` so tiny/fast suites do
/// not pay 16-32 cold interpreter spawn overhead while skewed, DB, or I/O-heavy suites saturate
/// the available pool.
#[must_use]
pub fn recommend_worker_count(
    files: &[DiscoveredFile],
    history: &TimingHistory,
    max_workers: usize,
) -> usize {
    let mut parallel_count = 0usize;
    let mut measured_count = 0usize;
    let mut measured_total_ms = 0.0f64;
    let mut cold_total_ms = 0.0f64;
    let mut io_count = 0usize;
    let mut db_count = 0usize;
    let mut max_file_tests = 0usize;
    let mut max_shardable_tests = 0usize;
    let mut test_counts = Vec::with_capacity(files.len());

    for f in files {
        if f.lane == ResourceLane::SerialExternal {
            continue;
        }
        parallel_count += 1;
        test_counts.push(f.estimated_tests);
        max_file_tests = max_file_tests.max(f.estimated_tests);
        if !f.has_module_fixture && !crate::discovery::has_stateful_class(&f.abs_path) {
            max_shardable_tests = max_shardable_tests.max(f.estimated_tests);
        }
        if let Some(&hist_ms) = history.file_ms.get(&f.rel_path) {
            measured_count += 1;
            measured_total_ms += hist_ms.max(0.0);
        }
        let is_io = crate::discovery::file_has_blocking_io(&f.abs_path);
        if is_io {
            io_count += 1;
        }
        if f.lane == ResourceLane::SqliteDjango {
            db_count += 1;
            cold_total_ms +=
                (f.estimated_tests as f64) * 22.0 + (f.line_count as f64) * 0.08 + 20.0;
        } else if is_io {
            cold_total_ms += (f.estimated_tests as f64) * 120.0 + (f.line_count as f64) * 0.08;
        } else {
            cold_total_ms += (f.estimated_tests as f64) * 1.5 + (f.line_count as f64) * 0.08 + 9.0;
        }
    }

    if parallel_count == 0 {
        return 0;
    }
    let cap = max_workers.max(1);
    if cap == 1 {
        return 1;
    }

    // Warm run: use actual measured durations so genuinely fast suites stay on 1-2 workers
    // (beating regular single-process pytest without multi-interpreter boot contention) while
    // multi-second suites saturate available physical cores.
    if measured_count.saturating_mul(4) >= parallel_count.saturating_mul(3) {
        if measured_total_ms < 250.0 && parallel_count < 32 && io_count == 0 && db_count == 0 {
            return 1;
        }
        let work_ms = measured_total_ms + (parallel_count as f64) * 5.0;
        let target_per_worker = if cap > 16 && measured_total_ms < (cap as f64) * 500.0 {
            350.0
        } else {
            220.0
        };
        let ideal = (work_ms / target_per_worker).ceil().max(1.0) as usize;
        let floor = if parallel_count >= 64 && measured_total_ms >= 600.0 {
            4.min(cap)
        } else if parallel_count >= 24 && measured_total_ms >= 350.0 {
            2.min(cap)
        } else {
            1
        };
        return ideal.clamp(floor, cap);
    }

    // Cold run: I/O-bound and DB-heavy suites get full concurrency; pure-CPU fast suites scale
    // proportionally to estimated work so we do not over-spawn cold workers for <1s suites.
    if io_count > 0 || db_count.saturating_mul(2) >= parallel_count {
        let ideal = (cold_total_ms / 180.0).ceil().max(1.0) as usize;
        return ideal.clamp(4.min(cap), cap);
    }

    test_counts.sort_unstable();
    let median_tests = test_counts[test_counts.len() / 2].max(1);
    if max_shardable_tests >= 24 && max_shardable_tests >= median_tests.saturating_mul(8) {
        return cap;
    }

    let ideal = (cold_total_ms / 320.0).ceil().max(1.0) as usize;
    let floor = if max_shardable_tests >= 32 {
        // Cold single- or few-file large parametrized / class-heavy stateless suites shard on
        // Run 1 instead of running all 60-256 tests serially on 1 worker.
        (max_shardable_tests / 8).clamp(4.min(cap), cap)
    } else if max_shardable_tests >= 24 && max_shardable_tests >= median_tests.saturating_mul(4) {
        8.min(cap)
    } else if parallel_count >= 48 {
        4.min(cap)
    } else if parallel_count >= 20 && cold_total_ms >= 400.0 {
        2.min(cap)
    } else {
        1
    };
    let _ = max_file_tests;
    ideal.clamp(floor, cap)
}

/// Join files sharing a package-fixture lifetime or an explicit worker group.
pub(crate) fn fixture_affinity_groups<'a>(
    files: &'a [DiscoveredFile],
    worker_groups: &WorkerGroups,
) -> Vec<Vec<&'a DiscoveredFile>> {
    let grouped_files: Vec<_> = files
        .iter()
        .filter(|f| needs_fixture_affinity(f, worker_groups))
        .collect();
    let mut parent: Vec<usize> = (0..grouped_files.len()).collect();
    let mut first_by_root = HashMap::new();
    let mut first_by_group = HashMap::new();
    for (pos, file) in grouped_files.iter().enumerate() {
        for root in &file.package_fixture_roots {
            let first = *first_by_root.entry(root.as_str()).or_insert(pos);
            dsu_union(&mut parent, pos, first);
        }
        if let Some(groups) = worker_groups.get(&file.rel_path) {
            for group in groups {
                let first = *first_by_group.entry(group.as_str()).or_insert(pos);
                dsu_union(&mut parent, pos, first);
            }
        }
    }
    let mut components: BTreeMap<usize, Vec<&DiscoveredFile>> = BTreeMap::new();
    for (pos, file) in grouped_files.into_iter().enumerate() {
        let rep = dsu_find(&mut parent, pos);
        components.entry(rep).or_default().push(file);
    }
    components.into_values().collect()
}

fn needs_fixture_affinity(file: &DiscoveredFile, worker_groups: &WorkerGroups) -> bool {
    !file.package_fixture_roots.is_empty() || worker_groups.contains_key(&file.rel_path)
}

fn dsu_find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

fn dsu_union(parent: &mut [usize], a: usize, b: usize) {
    let ra = dsu_find(parent, a);
    let rb = dsu_find(parent, b);
    if ra != rb {
        if ra < rb {
            parent[rb] = ra;
        } else {
            parent[ra] = rb;
        }
    }
}

fn strictest_lane(a: ResourceLane, b: ResourceLane) -> ResourceLane {
    match (a, b) {
        (ResourceLane::SerialExternal, _) | (_, ResourceLane::SerialExternal) => {
            ResourceLane::SerialExternal
        }
        (ResourceLane::SqliteDjango, _) | (_, ResourceLane::SqliteDjango) => {
            ResourceLane::SqliteDjango
        }
        (ResourceLane::Hermetic, ResourceLane::Hermetic) => ResourceLane::Hermetic,
    }
}

fn insert_path_prefixes(rel_path: &str, out: &mut BTreeSet<String>) {
    let norm = rel_path.replace('\\', "/");
    let mut prefix = String::new();
    for seg in norm.split('/').filter(|s| !s.is_empty()) {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        out.insert(prefix.clone());
    }
}

/// Tree-preorder key guaranteeing every nested directory subtree forms a single contiguous
/// interval inside a package WorkUnit's `paths`, while still running `--ff` priority subtrees
/// first without breaking inner-package contiguity.
fn package_tree_sort_key(
    rel_path: &str,
    priority_prefixes: &BTreeSet<String>,
) -> Vec<(bool, u8, String)> {
    let norm = rel_path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let mut key = Vec::with_capacity(parts.len());
    let mut prefix = String::new();
    for (idx, seg) in parts.iter().enumerate() {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        let is_dir = u8::from(idx + 1 < parts.len());
        let not_priority = !priority_prefixes.contains(&prefix);
        key.push((not_priority, is_dir, (*seg).to_owned()));
    }
    key
}

// A named import used by just this file can start before a worker has
// gathered unrelated import evidence. This is a scheduling hint only.
// Package initializers and runtime imports still contribute to every trace.
fn imports_private_leaf(graph: &DependencyGraph, path: &str) -> bool {
    named_import(graph, path).is_some_and(|target| {
        graph
            .reverse_deps
            .get(target)
            .is_some_and(|users| users.len() == 1)
            && graph
                .forward_deps
                .get(target)
                .is_none_or(|deps| deps.is_empty())
    })
}

// The module may also have non-import users (e.g. documentation includes).
// Count only direct named imports with no outgoing work except empty initializers.
fn most_import_leaf_modules(graph: &DependencyGraph, paths: &[String], empty: &str) -> bool {
    let mut count = 0;
    for path in paths {
        if let Some(target) = named_import(graph, path)
            && graph.forward_deps.get(target).is_none_or(|deps| {
                deps.iter().all(|(init, edge)| {
                    edge.kinds.len() == 1
                        && edge.kinds.contains(&EdgeKind::PackageInit)
                        && graph.raw_hashes.get(init).is_some_and(|hash| hash == empty)
                })
            })
        {
            count += 1;
            if count > paths.len() / 2 {
                return true;
            }
        }
    }
    false
}

fn named_import<'a>(graph: &'a DependencyGraph, path: &str) -> Option<&'a str> {
    let deps = graph.forward_deps.get(path)?;
    let mut imports = deps.iter().filter(|(_, edge)| {
        edge.kinds.contains(&EdgeKind::StaticImport) || edge.kinds.contains(&EdgeKind::LazyImport)
    });
    let (target, edge) = imports.next()?;
    (imports.next().is_none()
        && edge.caller_symbols.is_none()
        && edge.kinds.contains(&EdgeKind::StaticImport)
        && !edge.local_bindings.is_empty()
        && graph
            .py_files
            .get(target)
            .is_some_and(|module| !module.parse_fallback && !module.collection_reflection_hint))
    .then_some(target.as_str())
}

// Count distinct top-level tests referencing the same named import (including
// as a decorator). An unrelated subprocess call in the helper module isn't enough.
fn uses_repeated_subprocess_helper(graph: &DependencyGraph, path: &str) -> bool {
    let (Some(file), Some(deps)) = (graph.py_files.get(path), graph.forward_deps.get(path)) else {
        return false;
    };
    if file.tests.len() < 2 {
        return false;
    }
    for (target, edge) in deps {
        if edge.local_bindings.is_empty()
            || edge.caller_symbols.is_some()
            || !edge.kinds.contains(&EdgeKind::StaticImport)
        {
            continue;
        }
        let Some(module) = graph.py_files.get(target) else {
            continue;
        };
        for (name, bindings) in &edge.local_bindings {
            if !module.symbols.get(name).is_some_and(|symbol| {
                symbol
                    .taint_reasons
                    .iter()
                    .any(|r| r == "call:subprocess.run")
            }) {
                continue;
            }
            let mut users = file.tests.iter().filter(|test| {
                test.class_name.is_none()
                    && file
                        .symbols
                        .get(&test.symbol_name)
                        .is_some_and(|symbol| !symbol.referenced_names.is_disjoint(bindings))
            });
            if let Some(first) = users.next()
                && users.any(|test| test.symbol_name != first.symbol_name)
            {
                return true;
            }
        }
    }
    false
}

const COLD_HEAVY_IO_FLOOR_MS: f64 = 500.0;
const COLD_IO_MAX_PRIOR_MS: f64 = 1500.0;
const COLD_WAIT_MAX_PRIOR_MS: f64 = 1600.0;

fn estimate_file_ms(f: &DiscoveredFile, history: &TimingHistory) -> f64 {
    if let Some(&hist_ms) = history.file_ms.get(&f.rel_path) {
        return hist_ms.max(1.0);
    }
    let per_test = match f.lane {
        ResourceLane::Hermetic => 1.5,
        ResourceLane::SqliteDjango => 22.0,
        ResourceLane::SerialExternal => 500.0,
    };
    let import_prior = (f.line_count as f64) * 0.08;
    // Apply blocking-I/O, subprocess, and timer priors on cold runs so small-count heavy
    // integration files schedule ahead of fast pure-unit mocked files rather than near 15 ms,
    // while staying below cold sharding cliffs so timeout upper bounds never over-shard.
    let (subprocess_tests, _, wait_ms) = crate::discovery::recorded_sharding_hints(&f.abs_path);
    let mut heavy_prior = 0.0_f64;
    if subprocess_tests > 0 {
        heavy_prior =
            heavy_prior.max((subprocess_tests as f64 * 120.0).max(COLD_HEAVY_IO_FLOOR_MS));
    }
    if crate::discovery::file_has_blocking_io(&f.abs_path) {
        let io_prior = (COLD_HEAVY_IO_FLOOR_MS + f.estimated_tests.saturating_sub(1) as f64 * 80.0)
            .min(COLD_IO_MAX_PRIOR_MS);
        heavy_prior = heavy_prior.max(io_prior);
    }
    if wait_ms > 0 {
        let wait_prior =
            (COLD_HEAVY_IO_FLOOR_MS + f64::from(wait_ms) * 0.25).min(COLD_WAIT_MAX_PRIOR_MS);
        heavy_prior = heavy_prior.max(wait_prior);
    }
    (f.estimated_tests as f64 * per_test + import_prior + heavy_prior).max(15.0)
}

fn unit_non_isolated_conftests<'a>(
    u: &WorkUnit,
    scopes: &'a HashMap<String, FileConftestScope>,
) -> Option<&'a BTreeSet<PathBuf>> {
    if scopes.is_empty() {
        return None;
    }
    let first = u.paths.first()?;
    let norm = first.replace('\\', "/");
    scopes
        .get(first.as_str())
        .or_else(|| scopes.get(&norm))
        .map(|s| &s.non_isolated_conftests)
}

const SMALL_UNIT_MAX_MS: f64 = 400.0;
const SLOW_TEST_SHARD_MS: f64 = 500.0;
const HEAVY_TAIL_PRIORITY_MS: f64 = SMALL_UNIT_MAX_MS;

fn lookup_nodeid_duration_ms(history: &TimingHistory, nodeid: &str) -> Option<f64> {
    if let Some(&ms) = history.test_ms.get(nodeid)
        && ms.is_finite()
        && ms >= 0.0
    {
        return Some(ms);
    }
    let mut sum = 0.0_f64;
    let mut found = false;
    for suffix in ["[", "::"] {
        let prefix = format!("{nodeid}{suffix}");
        for (k, &ms) in history.test_ms.range(prefix.clone()..) {
            if !k.starts_with(&prefix) {
                break;
            }
            if ms.is_finite() && ms >= 0.0 {
                sum += ms;
                found = true;
            }
        }
    }
    found.then_some(sum)
}

/// Yield enclosing parent selectors matching `pyrn_worker.py::_nodeid_owners` (enclosing file,
/// unparametrized function for parametrized nodeids, and enclosing classes).
fn nodeid_owners(nid: &str) -> Vec<String> {
    let mut owners = Vec::new();
    let Some((file, rest)) = nid.split_once("::") else {
        return owners;
    };
    owners.push(file.to_owned());
    let (mut case, has_bracket) = match rest.split_once('[') {
        Some((prefix, _)) => (prefix, true),
        None => (rest, false),
    };
    if !has_bracket {
        case = case.rsplit_once("::").map_or("", |(prefix, _)| prefix);
    }
    while !case.is_empty() {
        owners.push(format!("{file}::{case}"));
        case = case.rsplit_once("::").map_or("", |(prefix, _)| prefix);
    }
    owners
}

/// Group overlapping parent/child and duplicate explicit selectors under their broadest present
/// selector so sharding never splits a parent selector and a covered descendant into different
/// shards (which would execute the covered test twice), while preserving every original selector
/// in the owning shard for pytest missing-nodeid validation.
fn cluster_explicit_nodeids(nids: &[String]) -> Vec<(&str, Vec<usize>)> {
    let present: HashSet<&str> = nids.iter().map(String::as_str).collect();
    let mut cluster_pos: HashMap<&str, usize> = HashMap::new();
    let mut clusters: Vec<(&str, Vec<usize>)> = Vec::new();
    for (idx, nid) in nids.iter().enumerate() {
        let rep: &str = nodeid_owners(nid)
            .into_iter()
            .filter_map(|owner| present.get(owner.as_str()).copied())
            .min_by_key(|owner| owner.len())
            .unwrap_or(nid.as_str());
        if let Some(&pos) = cluster_pos.get(rep) {
            clusters[pos].1.push(idx);
        } else {
            let pos = clusters.len();
            cluster_pos.insert(rep, pos);
            clusters.push((rep, vec![idx]));
        }
    }
    clusters
}

fn explicit_cluster_weights(
    history: &TimingHistory,
    clusters: &[(&str, Vec<usize>)],
    est_ms: f64,
) -> (Vec<f64>, bool, usize) {
    let mut known_opt = Vec::with_capacity(clusters.len());
    let mut known_vals = Vec::new();
    let mut slow_count = 0usize;
    for &(rep, _) in clusters {
        let dur = lookup_nodeid_duration_ms(history, rep);
        if let Some(ms) = dur {
            if ms >= SLOW_TEST_SHARD_MS {
                slow_count += 1;
            }
            known_vals.push(ms);
        }
        known_opt.push(dur);
    }
    let has_measured = !known_vals.is_empty();
    let fallback_ms = if has_measured {
        known_vals.sort_by(f64::total_cmp);
        known_vals[known_vals.len() / 2].max(1.0)
    } else {
        (est_ms / (clusters.len().max(1) as f64)).max(1.0)
    };
    let weights = known_opt
        .into_iter()
        .map(|opt| opt.unwrap_or(fallback_ms).max(0.0))
        .collect();
    (weights, has_measured, slow_count)
}

/// Partition `0..durations_ms.len()` across `shards` bins using greedy Longest-Processing-Time
/// (LPT) bin-packing. Items are assigned in descending duration order (ties broken by original
/// index) to the lightest shard (ties broken by item count, then shard index). Each bin is sorted
/// back into ascending original index order so intra-shard declaration order is preserved.
fn lpt_pack_indices(
    durations_ms: &[f64],
    shards: usize,
    max_items_per_shard: Option<usize>,
) -> Option<(Vec<Vec<usize>>, Vec<f64>)> {
    if shards == 0 {
        return None;
    }
    let mut order: Vec<usize> = (0..durations_ms.len()).collect();
    order.sort_by(|&a, &b| {
        durations_ms[b]
            .total_cmp(&durations_ms[a])
            .then_with(|| a.cmp(&b))
    });
    let mut bins = vec![Vec::new(); shards];
    let mut loads = vec![0.0_f64; shards];
    for idx in order {
        let shard = (0..shards)
            .filter(|&s| max_items_per_shard.is_none_or(|cap| bins[s].len() < cap))
            .min_by(|&a, &b| {
                loads[a]
                    .total_cmp(&loads[b])
                    .then_with(|| bins[a].len().cmp(&bins[b].len()))
                    .then_with(|| a.cmp(&b))
            })?;
        bins[shard].push(idx);
        loads[shard] += durations_ms[idx].max(0.0);
    }
    for bin in &mut bins {
        bin.sort_unstable();
    }
    Some((bins, loads))
}

fn is_measured_heavy_unit(unit: &WorkUnit, history: &TimingHistory) -> bool {
    if unit.paths.iter().any(|p| {
        history
            .file_ms
            .get(p)
            .is_some_and(|&ms| ms >= HEAVY_TAIL_PRIORITY_MS)
    }) {
        return true;
    }
    unit.estimated_ms >= HEAVY_TAIL_PRIORITY_MS
        && unit.explicit_nodeids.as_ref().is_some_and(|nids| {
            nids.iter()
                .any(|nid| lookup_nodeid_duration_ms(history, nid).is_some())
        })
}

fn merge_and_sort_lane(
    units: &mut Vec<WorkUnit>,
    mut empty_units: Vec<WorkUnit>,
    history: &TimingHistory,
) {
    let heavy_ids: HashSet<String> = if empty_units.is_empty() {
        HashSet::new()
    } else {
        units
            .iter()
            .filter(|u| is_measured_heavy_unit(u, history))
            .map(|u| u.unit_id.clone())
            .collect()
    };
    let defer_empty = !heavy_ids.is_empty();
    let empty_ids: HashSet<String> = empty_units
        .iter_mut()
        .map(|u| {
            if defer_empty || u.has_transactional_django_db {
                u.priority = false;
            }
            u.unit_id.clone()
        })
        .collect();
    units.extend(empty_units);
    let sort_key = |u: &WorkUnit| -> (u8, u8, u8) {
        let is_empty = empty_ids.contains(&u.unit_id);
        let django_tier = u.django_db_order_tier();
        if u.priority && !is_empty {
            return (0, django_tier, 0);
        }
        let sub_tier = match (defer_empty, is_empty) {
            (true, false) if heavy_ids.contains(&u.unit_id) => 0,
            (true, true) => 1,
            (true, false) => 2,
            (false, true) => 0,
            (false, false) => 1,
        };
        (1, django_tier, sub_tier)
    };
    units.sort_by(|a, b| {
        sort_key(a)
            .cmp(&sort_key(b))
            .then_with(|| b.estimated_ms.total_cmp(&a.estimated_ms))
            .then_with(|| a.unit_id.cmp(&b.unit_id))
    });
}

fn batch_small_units(
    units: Vec<WorkUnit>,
    workers: usize,
    history: &TimingHistory,
    reflection_hints: Option<&BTreeSet<String>>,
    file_conftest_scopes: &HashMap<String, FileConftestScope>,
    next_id: &mut usize,
) -> Vec<WorkUnit> {
    if units.len() <= 1 {
        return units;
    }

    const BATCH_MAX_MS: f64 = 1200.0;

    let mut kept = Vec::with_capacity(units.len());
    let mut small = Vec::new();
    for u in units {
        let batchable = u.shard_total == 1
            && !u.priority
            && !u.has_transactional_django_db
            && u.explicit_nodeids.is_none()
            && u.exclude_nodeids.is_none()
            && u.paths.len() == 1
            && u.estimated_ms <= SMALL_UNIT_MAX_MS;
        if batchable {
            small.push(u);
        } else {
            kept.push(u);
        }
    }

    const MIN_FILES_TO_BATCH: usize = 8;
    let w = workers.max(1);
    let all_warm = !small.is_empty()
        && small
            .iter()
            .all(|u| history.file_ms.contains_key(&u.paths[0]));

    // Defense in depth on cold runs: never glue two heavier static-outlier files (e.g. two
    // adjacent 20-test files in a sea of 5-test files) into the same multi-file batch.
    if !all_warm && small.len() >= 6 {
        let mut ests: Vec<f64> = small.iter().map(|u| u.estimated_ms).collect();
        ests.sort_by(f64::total_cmp);
        let median_ms = ests[ests.len() / 2];
        let outlier_cutoff = (median_ms * 1.75).max(30.0);
        let mut filtered = Vec::with_capacity(small.len());
        for u in small {
            if u.estimated_ms > outlier_cutoff {
                kept.push(u);
            } else {
                filtered.push(u);
            }
        }
        small = filtered;
    }

    if small.len() <= MIN_FILES_TO_BATCH {
        kept.extend(small);
        return kept;
    }

    // Smooth monotonic target unit count (~2x-3x workers, and 1-2 batches on a single worker so
    // small/fast suites execute in a single pytest collection pass instead of 8+ separate passes).
    // Tiny <=8-file suites stay unbatched above so `-x`/`--maxfail` early-stop and crash isolation
    // retain single-file granularity.
    let target_batches = if all_warm {
        if w == 1 {
            1
        } else {
            (w * 2).min(w + 16).max(w)
        }
    } else if w == 1 {
        2
    } else {
        (w * 3).min(w + 24).max(w)
    };

    if small.len() <= target_batches {
        kept.extend(small);
        return kept;
    }

    // A whole batch is collected before its first test runs. Mixing a likely
    // producer into an ordinary batch defeats subsequent worker placement.
    let active_hints = reflection_hints
        .filter(|paths| !paths.is_empty() || !history.collection_reflection.is_empty());
    let reflective = |unit: &WorkUnit| {
        active_hints.is_some_and(|paths| {
            let path = &unit.paths[0];
            paths.contains(path) || history.collection_reflection.contains(path)
        })
    };
    // Preserve path locality within each class.
    small.sort_by(|a, b| {
        a.django_db_order_tier()
            .cmp(&b.django_db_order_tier())
            .then_with(|| a.paths.cmp(&b.paths))
    });
    if active_hints.is_some() {
        small.sort_by_cached_key(|u| (u.django_db_order_tier(), reflective(u)));
    }

    let n = small.len();
    let avg_ms = small.iter().map(|u| u.estimated_ms).sum::<f64>() / (n as f64);
    let max_files_per_batch = if w == 1 && avg_ms <= 60.0 {
        32
    } else if avg_ms <= 60.0 && n >= 400 {
        if all_warm { 24 } else { 16 }
    } else if avg_ms <= 60.0 && n >= 200 {
        if all_warm { 16 } else { 12 }
    } else if all_warm {
        8
    } else {
        6
    };
    let mut num_batches = target_batches
        .max(n.div_ceil(max_files_per_batch))
        .min(n)
        .max(1);
    // Align large-suite batch counts to a whole multiple of `w` so workers execute balanced
    // waves instead of leaving idle workers during a partial final wave (e.g. 42 -> 48 for
    // 1,000 files on 16 workers = 3 full waves of 20-21 files rather than 2.6 waves).
    if max_files_per_batch >= 12 && w > 1 && num_batches > w && !num_batches.is_multiple_of(w) {
        let aligned = num_batches.div_ceil(w) * w;
        if aligned <= n {
            num_batches = aligned;
        }
    }
    let base_size = n / num_batches;
    let remainder = n % num_batches;

    let flush = |paths: &mut Vec<String>,
                 speculative: &mut Vec<String>,
                 ms: &mut f64,
                 lane: ResourceLane,
                 has_transactional_django_db: bool,
                 likely_mixed_django_db: bool,
                 out: &mut Vec<WorkUnit>,
                 nid: &mut usize| {
        if paths.is_empty() {
            return;
        }
        out.push(WorkUnit {
            unit_id: format!("u{:04}", *nid),
            lane,
            paths: std::mem::take(paths),
            shard_index: 0,
            shard_total: 1,
            explicit_nodeids: None,
            exclude_nodeids: None,
            estimated_ms: *ms,
            retry_attempt: 0,
            priority: false,
            has_transactional_django_db,
            likely_mixed_django_db,
            speculative_custom_paths: std::mem::take(speculative),
        });
        *nid += 1;
        *ms = 0.0;
    };

    let mut small_iter = small.into_iter();
    for batch_idx in 0..num_batches {
        let target_len = base_size + usize::from(batch_idx < remainder);
        let mut current_paths: Vec<String> = Vec::with_capacity(target_len);
        let mut current_speculative: Vec<String> = Vec::new();
        let mut current_ms = 0.0f64;
        let mut current_lane = ResourceLane::Hermetic;
        let mut current_conftests: Option<BTreeSet<PathBuf>> = None;
        let mut current_reflective = false;
        let mut current_transactional = false;
        let mut current_likely_mixed = false;

        for _ in 0..target_len {
            let Some(u) = small_iter.next() else {
                break;
            };
            let u_conftests = unit_non_isolated_conftests(&u, file_conftest_scopes).cloned();
            let u_reflective = reflective(&u);
            let u_transactional = u.has_transactional_django_db;
            let u_likely_mixed = u.likely_mixed_django_db;
            let would_exceed = !current_paths.is_empty()
                && (current_ms + u.estimated_ms > BATCH_MAX_MS
                    || current_lane != u.lane
                    || current_conftests != u_conftests
                    || current_reflective != u_reflective
                    || current_transactional != u_transactional
                    || current_likely_mixed != u_likely_mixed);
            if would_exceed {
                flush(
                    &mut current_paths,
                    &mut current_speculative,
                    &mut current_ms,
                    current_lane,
                    current_transactional,
                    current_likely_mixed,
                    &mut kept,
                    next_id,
                );
            }
            current_lane = u.lane;
            current_conftests = u_conftests;
            current_reflective = u_reflective;
            current_transactional = u_transactional;
            current_likely_mixed = u_likely_mixed;
            current_paths.extend(u.paths);
            current_speculative.extend(u.speculative_custom_paths);
            current_ms += u.estimated_ms;
        }
        flush(
            &mut current_paths,
            &mut current_speculative,
            &mut current_ms,
            current_lane,
            current_transactional,
            current_likely_mixed,
            &mut kept,
            next_id,
        );
    }

    kept
}

fn batch_empty_candidate_units(
    mut units: Vec<WorkUnit>,
    file_conftest_scopes: &HashMap<String, FileConftestScope>,
    next_id: &mut usize,
) -> Vec<WorkUnit> {
    const EMPTY_BATCH_MAX_FILES: usize = 12;
    if units.len() <= 1 {
        return units;
    }
    units.sort_by(|a, b| {
        a.django_db_order_tier()
            .cmp(&b.django_db_order_tier())
            .then_with(|| a.paths.cmp(&b.paths))
    });
    let mut out = Vec::new();
    let mut cur_paths = Vec::new();
    let mut cur_speculative = Vec::new();
    let mut cur_ms = 0.0f64;
    let mut cur_conftests: Option<BTreeSet<PathBuf>> = None;
    let mut cur_transactional = false;
    let mut cur_likely_mixed = false;
    let mut cur_priority = true;
    let lane = units[0].lane;
    for u in units {
        let u_conftests = unit_non_isolated_conftests(&u, file_conftest_scopes).cloned();
        if !cur_paths.is_empty()
            && (cur_paths.len() >= EMPTY_BATCH_MAX_FILES
                || cur_conftests != u_conftests
                || cur_transactional != u.has_transactional_django_db
                || cur_likely_mixed != u.likely_mixed_django_db
                || cur_priority != u.priority)
        {
            out.push(WorkUnit {
                unit_id: format!("u{:04}", *next_id),
                lane,
                paths: std::mem::take(&mut cur_paths),
                shard_index: 0,
                shard_total: 1,
                explicit_nodeids: None,
                exclude_nodeids: None,
                estimated_ms: cur_ms,
                retry_attempt: 0,
                priority: cur_priority,
                has_transactional_django_db: cur_transactional,
                likely_mixed_django_db: cur_likely_mixed,
                speculative_custom_paths: std::mem::take(&mut cur_speculative),
            });
            *next_id += 1;
            cur_ms = 0.0;
        }
        cur_conftests = u_conftests;
        cur_transactional = u.has_transactional_django_db;
        cur_likely_mixed = u.likely_mixed_django_db;
        cur_priority = u.priority;
        cur_paths.extend(u.paths);
        cur_speculative.extend(u.speculative_custom_paths);
        cur_ms += u.estimated_ms;
    }
    if !cur_paths.is_empty() {
        out.push(WorkUnit {
            unit_id: format!("u{:04}", *next_id),
            lane,
            paths: cur_paths,
            shard_index: 0,
            shard_total: 1,
            explicit_nodeids: None,
            exclude_nodeids: None,
            estimated_ms: cur_ms,
            retry_attempt: 0,
            priority: cur_priority,
            has_transactional_django_db: cur_transactional,
            likely_mixed_django_db: cur_likely_mixed,
            speculative_custom_paths: cur_speculative,
        });
        *next_id += 1;
    }
    out
}

/// Build a single positional partition for the existing round-robin path.
/// Function order and historical parameter counts are predictions only. Every
/// worker receives the same assignment, independent of local parameter IDs,
/// item subclasses or wrapper metadata. No historical node ID filters collection.
#[cfg(test)]
fn function_shard_positions(
    history: &TimingHistory,
    file: &DiscoveredFile,
    shards: usize,
) -> Option<Vec<usize>> {
    function_shard_positions_with_loads(history, file, shards).map(|(positions, _)| positions)
}

fn function_shard_positions_with_loads(
    history: &TimingHistory,
    file: &DiscoveredFile,
    shards: usize,
) -> Option<(Vec<usize>, Vec<f64>)> {
    use ruff_python_ast::Stmt;

    let prefix = format!("{}::", file.rel_path);
    let mut totals = BTreeMap::<&str, (f64, usize)>::new();
    for (nodeid, &ms) in history.test_ms.range(prefix.clone()..) {
        let Some(local) = nodeid.strip_prefix(&prefix) else {
            break;
        };
        let name = local.split_once('[').map_or(local, |(name, _)| name);
        if name.contains("::") || !ms.is_finite() || ms < 0.0 {
            return None;
        }
        let (sum, count) = totals.entry(name).or_default();
        *sum += ms;
        *count += 1;
    }
    if totals.len() < 2 {
        return None;
    }
    let source = fs::read_to_string(&file.abs_path).ok()?;
    let parsed = ruff_python_parser::parse_module(&source).ok()?;
    let mut costs = Vec::new();
    for stmt in &parsed.syntax().body {
        match stmt {
            Stmt::ClassDef(_) => return None,
            Stmt::FunctionDef(function) => {
                let name = function.name.as_str();
                if let Some((sum, count)) = totals.remove(name) {
                    costs.extend(std::iter::repeat_n((sum / count as f64).max(1.0), count));
                } else if name.starts_with("test") {
                    return None;
                }
            }
            _ => {}
        }
    }
    if !totals.is_empty() || costs.len() <= shards {
        return None;
    }

    let mut baseline = vec![0.0; shards];
    for (i, &cost) in costs.iter().enumerate() {
        baseline[i % shards] += cost;
    }
    // Avoid changing placement for timing noise. Even a perfect balance
    // cannot help if the mean or a single case is already close to the peak.
    let target = baseline.iter().copied().fold(0.0, f64::max) * 0.95;
    if baseline.iter().sum::<f64>() / shards as f64 >= target
        || costs.iter().any(|&ms| ms >= target)
    {
        return None;
    }
    let capacity = costs.len().div_ceil(shards);
    let packed = lpt_pack_indices(&costs, shards, Some(capacity))
        .filter(|(_, loads)| loads.iter().all(|&load| load < target))
        .or_else(|| {
            lpt_pack_indices(&costs, shards, None).filter(|(bins, loads)| {
                bins.iter().all(|b| !b.is_empty()) && loads.iter().all(|&load| load < target)
            })
        })?;
    let (bins, loads) = packed;
    let mut positions = vec![0; costs.len()];
    for (shard, bin) in bins.into_iter().enumerate() {
        for idx in bin {
            positions[idx] = shard;
        }
    }
    Some((positions, loads))
}

fn file_test_durations(history: &TimingHistory, rel_path: &str) -> Vec<f64> {
    let prefix = format!("{rel_path}::");
    history
        .test_ms
        .range(prefix.clone()..)
        .take_while(|(k, _)| k.starts_with(&prefix))
        .map(|(_, &ms)| ms.max(0.0))
        .collect()
}

pub(crate) const MODULE_FIXTURE_SHARDING_ENV: &str = "PYRN_SHARD_MODULE_FIXTURES";

pub(crate) fn module_fixture_sharding_enabled(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_file_shard_count(
    f: &DiscoveredFile,
    est_ms: f64,
    history: &TimingHistory,
    workers: usize,
    total_est_ms: f64,
    file_count: usize,
    median_tests: usize,
    worker_test_share: f64,
    allow_module_fixture_sharding: bool,
    full_inventory: bool,
) -> usize {
    if crate::discovery::has_stateful_class(&f.abs_path) {
        // Keep files with stateful class lifecycle hooks (`setup_class`/`setUpClass`/
        // `teardown_class`/`tearDownClass`) or `scope="class"` fixtures (inline or ancestor
        // `conftest.py`) unsharded so class setup/teardown executes once per class rather than
        // once per shard when `_select_shard` slices methods across workers — even when
        // `PYRN_SHARD_MODULE_FIXTURES=1` opts into sharding stateless module fixtures.
        return 1;
    }

    let has_history = history.file_ms.contains_key(&f.rel_path);
    let (subprocess_tests, check_scope, _) = crate::discovery::recorded_sharding_hints(&f.abs_path);
    // A speculative provider scope may be disambiguated only after *all*
    // items and fixture closures have been indexed on each worker.
    if f.has_module_fixture && !(full_inventory && check_scope) {
        // Sound default (R2-15): keep files using `scope="module"` or `scope="package"` fixtures
        // (inline OR inherited from ancestor `conftest.py`) unsharded so stateful module/package
        // fixtures execute exactly once per file. Opt in via `PYRN_SHARD_MODULE_FIXTURES=1` only
        // when module fixtures are known stateless (imperative hooks & package scope stay pinned).
        if !allow_module_fixture_sharding || crate::discovery::has_strict_module_hook(&f.abs_path) {
            return 1;
        }
        return compute_module_fixture_shard_count(
            f,
            est_ms,
            has_history,
            history,
            workers,
            total_est_ms,
            file_count,
            median_tests,
            worker_test_share,
        );
    }

    let shards = compute_shard_count(
        f,
        est_ms,
        has_history,
        history,
        workers,
        total_est_ms,
        file_count,
        median_tests,
        worker_test_share,
    );
    if full_inventory && !has_history && subprocess_tests >= 2 {
        // The module is already collected everywhere. Avoid bundling
        // several expensive launches into one assignment while peers idle.
        // The item index enforces actual fixture and group boundaries.
        shards.max(subprocess_tests.min(workers).min(32))
    } else if !has_history && subprocess_tests >= 2 && f.estimated_tests >= 4 {
        // Amortize each extra module import over roughly three launches.
        // A handful of slow parameter cases can outweigh a much larger file.
        let target = subprocess_tests.div_ceil(3).clamp(2, 32).min(workers);
        shards.max(target.min((f.estimated_tests / 4).max(3)))
    } else {
        shards
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_module_fixture_shard_count(
    f: &DiscoveredFile,
    est_ms: f64,
    has_history: bool,
    history: &TimingHistory,
    workers: usize,
    total_est_ms: f64,
    file_count: usize,
    median_tests: usize,
    worker_test_share: f64,
) -> usize {
    let max_shards = workers.clamp(2, 32);
    let worker_share_ms = total_est_ms / (workers.max(1) as f64);

    if has_history {
        let mut durs = file_test_durations(history, &f.rel_path);
        let item_count = if durs.len() >= 4 {
            durs.len()
        } else {
            f.estimated_tests
        };
        if item_count < 8 {
            return 1;
        }

        let (est_fixture_ms, parallel_work_ms) = if durs.len() >= 4 {
            durs.sort_by(f64::total_cmp);
            let median_test = durs[durs.len() / 2];
            let max_test = *durs.last().unwrap_or(&0.0);
            let fixture_ms = (max_test - median_test).max(0.0);
            let body_ms = (est_ms - fixture_ms).max(0.0);
            if body_ms < fixture_ms * 2.5 {
                // Module fixture setup dominates test execution; duplicating it would not pay off.
                return 1;
            }
            (fixture_ms, body_ms)
        } else {
            if est_ms < 3000.0 || f.estimated_tests < 16 {
                return 1;
            }
            (0.0, est_ms)
        };

        if est_ms < (worker_share_ms * 1.5).max(1500.0) {
            return 1;
        }
        let target_ms = (worker_share_ms * 0.6).max(est_fixture_ms * 2.0).max(400.0);
        let needed = (parallel_work_ms / target_ms).ceil() as usize;
        let item_cap = (item_count / 4).max(2);
        return needed.clamp(2, max_shards.min(item_cap));
    }

    // Cold run on a `@pytest.fixture(scope="module")` file (already verified to have no
    // imperative `setUpModule`/`setup_module`/`scope="package"` hook): only shard when the file
    // is an extreme static test-count skew outlier relative to the rest of the suite.
    if file_count >= 6 && f.estimated_tests >= 24 {
        let test_skew = (f.estimated_tests as f64) / (median_tests.max(1) as f64);
        let share_ratio = (f.estimated_tests as f64) / worker_test_share.max(1.0);
        if test_skew >= 8.0 && share_ratio >= 2.0 {
            let target_tests = (worker_test_share * 0.5).max(4.0);
            let needed = ((f.estimated_tests as f64) / target_tests).ceil() as usize;
            let cold_cap = (workers / 2)
                .clamp(2, 16)
                .min((f.estimated_tests / 4).max(2));
            return needed.clamp(2, cold_cap);
        }
    }

    1
}

#[allow(clippy::too_many_arguments)]
fn compute_shard_count(
    f: &DiscoveredFile,
    est_ms: f64,
    has_history: bool,
    history: &TimingHistory,
    workers: usize,
    total_est_ms: f64,
    file_count: usize,
    median_tests: usize,
    worker_test_share: f64,
) -> usize {
    let max_shards = workers.clamp(2, 32);
    let worker_share_ms = total_est_ms / (workers.max(1) as f64);

    if has_history {
        // Warm runs have measured per-file durations: shard any genuine tail straggler that
        // exceeds a worker's fair share without over-capping parallelism via a high ms floor.
        let tail_threshold = (worker_share_ms * 1.15).max(400.0);
        if est_ms < tail_threshold {
            return 1;
        }
        let durs = file_test_durations(history, &f.rel_path);
        let item_count = durs.len().max(f.estimated_tests);
        let target_shard_ms = (worker_share_ms * 0.6).max(180.0);
        let slow_tests = durs.iter().filter(|&&ms| ms >= SLOW_TEST_SHARD_MS).count();
        let item_cap = if slow_tests >= 2 {
            let significant_tests = durs.iter().filter(|&&ms| ms >= target_shard_ms).count();
            (item_count / 2)
                .max(slow_tests)
                .max(significant_tests)
                .min(item_count)
        } else {
            item_count / 2
        };
        if item_cap < 2 {
            return 1;
        }
        let needed = (est_ms / target_shard_ms).ceil() as usize;
        return needed.clamp(2, max_shards.min(item_cap));
    }

    // Cold-run single- or few-file large stateless suite sharding (OPT-2): proactively shard
    // large `@pytest.mark.parametrize` (e.g. 1 fn x 128-256 cases) and class-heavy files
    // (60-120 methods) on Run 1 even when `file_count < 6` or `file_count < workers`.
    if (file_count < workers.max(1) || file_count < 6) && f.estimated_tests >= 24 {
        let share_ratio = (f.estimated_tests as f64) / worker_test_share.max(1.0);
        if share_ratio >= 0.75 {
            let target_tests = (worker_test_share * 0.75).clamp(6.0, 16.0);
            let needed = ((f.estimated_tests as f64) / target_tests).ceil() as usize;
            let item_cap = (f.estimated_tests / 6).max(2);
            return needed.clamp(2, max_shards.min(item_cap));
        }
    }

    // Cold-run static test-count skew heuristic: proactively shard extreme outlier files
    // (e.g. a 30-test file alongside 30 1-test files, or a 128-case parametrize file alongside
    // 39 5-test files) even before timing history exists.
    if file_count >= 6 && f.estimated_tests >= 16 {
        let test_skew = (f.estimated_tests as f64) / (median_tests.max(1) as f64);
        let share_ratio = (f.estimated_tests as f64) / worker_test_share.max(1.0);
        if test_skew >= 3.5 && share_ratio >= 1.4 {
            let target_tests = (worker_test_share * 0.5).max(4.0);
            let needed = ((f.estimated_tests as f64) / target_tests).ceil() as usize;
            let item_cap = (f.estimated_tests / 4).max(2);
            return needed.clamp(2, max_shards.min(item_cap));
        }
        if f.lane == ResourceLane::Hermetic
            && f.estimated_tests >= 20
            && test_skew >= 3.5
            && share_ratio >= 0.75
        {
            let needed = test_skew.floor() as usize;
            let item_cap = (f.estimated_tests / 4).max(2);
            return needed.clamp(2, max_shards.min(item_cap));
        }
    }

    // When there are already plenty of cold unmeasured files without test-count skew, avoid
    // over-sharding medium files until measured history proves a heavy tail.
    if file_count >= workers.max(1) * 4 {
        let tail_threshold = (worker_share_ms * 1.5).max(3000.0);
        if est_ms < tail_threshold {
            return 1;
        }
        let needed = (est_ms / tail_threshold).ceil() as usize;
        return needed.clamp(2, max_shards);
    }

    if f.lane == ResourceLane::SqliteDjango {
        if est_ms >= 12_000.0 {
            return max_shards;
        }
        if est_ms >= 3000.0 || f.line_count >= 2500 {
            return 4.min(max_shards);
        }
        if est_ms >= 1500.0 || f.line_count >= 1200 {
            return 2.min(max_shards);
        }
        return 1;
    }
    if est_ms >= 12_000.0 {
        return max_shards;
    }
    if est_ms >= 4000.0 || f.line_count >= 3500 {
        return 4.min(max_shards);
    }
    if est_ms >= 1800.0 || f.line_count >= 1800 {
        return 2.min(max_shards);
    }
    1
}

#[cfg(test)]
mod cold_start_tests;

#[cfg(test)]
mod heavy_tail_tests;

#[cfg(test)]
mod partial_cache_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn progress_file(path: &str, lane: ResourceLane, estimated_tests: usize) -> DiscoveredFile {
        DiscoveredFile {
            rel_path: path.to_owned(),
            abs_path: PathBuf::from(path),
            lane,
            estimated_tests,
            line_count: 100,
            has_module_fixture: false,
            has_transactional_django_db: false,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        }
    }

    #[test]
    fn plugin_priority_requires_an_eligible_direct_call_and_respects_ordering() {
        let files = ["large", "medium", "small"].map(|name| {
            let count = if name == "small" { 1 } else { 20 };
            progress_file(&format!("test_{name}.py"), ResourceLane::Hermetic, count)
        });
        let tree = pyrn_core::InMemoryTree::from_map(BTreeMap::from([
            (
                "test_large.py".into(),
                b"# pluginmanager.register(x)".to_vec(),
            ),
            (
                "test_medium.py".into(),
                b"s = 'pluginmanager.register(x)'".to_vec(),
            ),
            (
                "test_small.py".into(),
                b"config.pluginmanager.unregister(name='demo')".to_vec(),
            ),
        ]));
        let build =
            || AffinityWorkQueue::build(&files, &TimingHistory::default(), 2, false, None, None).0;
        let mut queue = build();
        queue.prefer_plugin_registration(&tree, 2, &[]);
        assert_eq!(queue.hermetic[0].paths, ["test_small.py"]);
        assert!(queue.hermetic[0].priority);
        for args in ["--maxfail=1", "-x", "-k", "--ff"] {
            let mut queue = build();
            queue.prefer_plugin_registration(&tree, 2, &[args.into()]);
            assert_eq!(queue.hermetic[0].paths, ["test_large.py"]);
        }
        let mut queue = build();
        queue.hermetic[0].priority = true;
        queue.prefer_plugin_registration(&tree, 2, &[]);
        assert_eq!(queue.hermetic[0].paths, ["test_large.py"]);
        let mut queue = build();
        queue.worker_group_files.insert("test_small.py".into());
        queue.prefer_plugin_registration(&tree, 2, &[]);
        assert_eq!(queue.hermetic[0].paths, ["test_large.py"]);
    }

    #[test]
    fn cold_second_turns_leave_surplus_work_stealable_and_expire_for_slow_peers() {
        let files: Vec<_> = (0..16)
            .map(|n| progress_file(&format!("tests/test_{n}.py"), ResourceLane::Hermetic, 1))
            .collect();
        let build = || {
            let (mut q, _, _) =
                AffinityWorkQueue::build(&files, &TimingHistory::default(), 8, false, None, None);
            q.prepare_second_turns(8, Arc::default());
            q
        };
        let mut q = build();
        let start = Instant::now();
        let mut counts = [0; 8];
        let dispatch = |q: &mut AffinityWorkQueue, counts: &mut [usize; 8], slot, now| {
            let first = counts[slot] == 0;
            let unit = q
                .pop_for_sticky(ResourceLane::Hermetic, &HashSet::new())
                .unwrap();
            q.record_cold_dispatch(slot, first, 900.0, now);
            counts[slot] += 1;
            assert_eq!(unit.paths.len(), 1);
        };
        // No start barrier. A primed worker gets two files before any peers boot.
        dispatch(&mut q, &mut counts, 0, start);
        dispatch(&mut q, &mut counts, 0, start);
        let expiry = q.second_turn_deadline(7, start).unwrap();
        assert!(q.second_turn_deadline(7, expiry).is_none());
        // Healthy peers can take their first and second units independently.
        for slot in 1..8 {
            dispatch(&mut q, &mut counts, slot, start);
            assert!(q.second_turn_deadline(7 - slot, start).is_some());
        }
        for slot in 1..8 {
            dispatch(&mut q, &mut counts, slot, start);
        }
        assert_eq!(counts, [2; 8]);
        assert_eq!(q.remaining(), 0);

        // A slow first use cannot hold a second file indefinitely. Exercise
        // the exact deadline with a synthetic clock rather than a sleep.
        let mut q = build();
        let mut counts = [0; 8];
        for slot in 0..8 {
            dispatch(&mut q, &mut counts, slot, start);
            if slot != 7 {
                dispatch(&mut q, &mut counts, slot, start);
            }
        }
        let deadline = q.second_turn_deadline(0, start).unwrap();
        assert!(q.second_turn_deadline(0, deadline).is_none());
        dispatch(&mut q, &mut counts, 0, deadline);
        assert_eq!(counts, [3, 2, 2, 2, 2, 2, 2, 1]);
        assert_eq!(q.remaining(), 0);
    }

    #[test]
    fn cold_second_turns_wake_waiters_on_recovery_or_incompatible_workers() {
        let files: Vec<_> = (0..6)
            .map(|n| progress_file(&format!("tests/test_{n}.py"), ResourceLane::Hermetic, 1))
            .collect();
        for (retry, tainted) in [(true, false), (false, false), (false, true)] {
            let (mut queue, _, _) =
                AffinityWorkQueue::build(&files, &TimingHistory::default(), 3, false, None, None);
            let notify = Arc::new(Notify::new());
            queue.prepare_second_turns(3, Arc::clone(&notify));
            let now = Instant::now();
            for slot in 0..3 {
                queue.register_worker_slot(
                    slot,
                    ResourceLane::Hermetic,
                    BTreeSet::new(),
                    false,
                    false,
                );
            }
            let mut dispatch = |slot, first| {
                let unit = queue
                    .pop_for_sticky(ResourceLane::Hermetic, &HashSet::new())
                    .unwrap();
                queue.record_cold_dispatch(slot, first, 2000.0, now);
                unit
            };
            dispatch(0, true);
            dispatch(1, true);
            dispatch(0, false);
            let failed = dispatch(1, false);
            // Two files reserved for the booting peer, or one for a peer
            // already running its first unit when it becomes unavailable.
            if !retry {
                dispatch(2, true);
            }
            let booting = usize::from(retry);
            assert!(queue.second_turn_deadline(booting, now).is_some());
            let waiter = notify.notified();
            tokio::pin!(waiter);
            assert!(!waiter.as_mut().enable());
            if retry {
                queue.push_front(failed);
            } else if tainted {
                queue.register_worker_slot(2, ResourceLane::Hermetic, BTreeSet::new(), true, false);
            } else {
                queue.unregister_worker_slot(2);
            }
            assert!(waiter.as_mut().enable());
            assert!(queue.second_turn_deadline(booting, now).is_none());
            assert!(queue.remaining() > booting);
        }
    }

    #[test]
    fn cold_second_turns_skip_skew_partial_hits_and_package_groups() {
        let mut files: Vec<_> = (0..8)
            .map(|n| DiscoveredFile {
                line_count: 10,
                ..progress_file(&format!("tests/test_{n}.py"), ResourceLane::SqliteDjango, 2)
            })
            .collect();
        let prepare = |files: &[DiscoveredFile],
                       history: &TimingHistory,
                       exclusions: Option<&BTreeMap<String, Vec<String>>>| {
            let (mut q, _, _) =
                AffinityWorkQueue::build(files, history, 4, false, None, exclusions);
            q.prepare_second_turns(4, Arc::default());
            q
        };
        let history = TimingHistory::default();
        assert!(prepare(&files, &history, None).second_turns.is_some());
        let mut skew = history.clone();
        skew.file_ms.insert(files[0].rel_path.clone(), 900.0);
        assert!(prepare(&files, &skew, None).second_turns.is_none());
        let exclusions = BTreeMap::from([(
            files[1].rel_path.clone(),
            vec!["tests/test_1.py::test_cached".into()],
        )]);
        let partial = prepare(&files, &history, Some(&exclusions));
        assert!(partial.second_turns.is_none());
        assert!(
            partial
                .sqlite_django
                .iter()
                .any(|u| u.exclude_nodeids.is_some())
        );
        for f in &mut files[..2] {
            f.package_fixture_roots.push("tests".into());
        }
        let grouped = prepare(&files, &history, None);
        assert!(grouped.second_turns.is_none());
        assert!(grouped.sqlite_django.iter().any(|u| u.paths.len() == 2));
    }

    #[test]
    fn progress_estimates_cover_all_lanes_and_partition_after_exclusions() {
        let files = [
            progress_file("test_big.py", ResourceLane::Hermetic, 101),
            progress_file("test_db.py", ResourceLane::SqliteDjango, 4),
            progress_file("test_custom.py", ResourceLane::SerialExternal, 0),
            progress_file("test_unselected.py", ResourceLane::Hermetic, 250),
        ];
        let exclusions = BTreeMap::from([(
            "test_big.py".into(),
            vec!["test_big.py::test_a".into(), "test_big.py::test_b".into()],
        )]);
        let (mut queue, _, _) = AffinityWorkQueue::build(
            &files[..3],
            &TimingHistory::default(),
            8,
            true,
            None,
            Some(&exclusions),
        );
        assert!(queue.hermetic.len() > 1);
        assert!(queue.take_progress_estimates().is_empty());
        queue.prepare_progress_estimates(&files);
        let estimates = queue.take_progress_estimates();
        assert_eq!(estimates.len(), queue.remaining());
        assert_eq!(
            queue
                .hermetic
                .iter()
                .map(|unit| estimates[&unit.unit_id])
                .sum::<usize>(),
            99
        );
        assert_eq!(estimates[&queue.sqlite_django[0].unit_id], 4);
        assert_eq!(estimates[&queue.serial_external[0].unit_id], 1);
        assert!(queue.take_progress_estimates().is_empty());
    }

    #[test]
    fn progress_estimate_handles_explicit_ids_and_whole_package_siblings() {
        let mut files = [
            progress_file("pkg/test_one.py", ResourceLane::Hermetic, 50),
            progress_file("pkg/test_two.py", ResourceLane::Hermetic, 7),
        ];
        for file in &mut files {
            file.package_fixture_roots.push("pkg".into());
        }
        let selected = BTreeMap::from([(
            "pkg/test_one.py".into(),
            vec![
                "pkg/test_one.py::test_a[1]".into(),
                "pkg/test_one.py::test_b".into(),
            ],
        )]);
        let exclusions = BTreeMap::from([
            (
                "pkg/test_one.py".into(),
                vec![
                    "pkg/test_one.py::test_a".into(),
                    "pkg/test_one.py::test_other".into(),
                ],
            ),
            (
                "pkg/test_two.py".into(),
                vec!["pkg/test_two.py::test_c".into()],
            ),
        ]);
        let (mut queue, _, _) = AffinityWorkQueue::build_with_nodeid_filters(
            &files,
            &TimingHistory::default(),
            4,
            true,
            &selected,
            Some(&exclusions),
        );
        queue.prepare_progress_estimates(&files);
        let estimates = queue.take_progress_estimates();
        assert_eq!(estimates.len(), 1);
        assert_eq!(estimates[&queue.hermetic[0].unit_id], 1 + 6);
    }

    #[test]
    fn timed_function_shards_reduce_telemetry_peak_and_respect_affinity() {
        let dir = tempfile::tempdir().unwrap();
        let path = "test_runtime.py";
        let mut file = DiscoveredFile {
            rel_path: path.to_owned(),
            abs_path: dir.path().join(path),
            lane: ResourceLane::Hermetic,
            estimated_tests: 44,
            line_count: 60,
            has_module_fixture: false,
            has_transactional_django_db: false,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        // Model 18 expensive child-process cases interspersed with 26 cheap cases.
        let mut source = String::from("import pytest\n");
        let mut history = TimingHistory::default();
        let mut costs = Vec::new();
        for (name, rows, ms) in [
            ("probe", 1, 1.0),
            ("export", 4, 2400.0),
            ("defaults", 12, 1.0),
            ("disabled", 9, 700.0),
            ("missing", 1, 700.0),
            ("external", 3, 700.0),
            ("health", 7, 1.0),
            ("fork", 1, 1.0),
            ("exception", 1, 1600.0),
            ("registration", 5, 1.0),
        ] {
            source.push_str(&format!(
                "\n@pytest.mark.parametrize('n', range({rows}))\ndef test_{name}(n):\n    pass\n"
            ));
            for row in 0..rows {
                history
                    .test_ms
                    .insert(format!("{path}::test_{name}[value::{row}]"), ms);
                costs.push(ms);
            }
        }
        fs::write(&file.abs_path, &source).unwrap();
        history.file_ms.insert(path.into(), costs.iter().sum());
        let build = |file: &DiscoveredFile, groups: &WorkerGroups, excluded| {
            AffinityWorkQueue::build_with_worker_groups(
                std::slice::from_ref(file),
                &history,
                16,
                true,
                &BTreeMap::new(),
                excluded,
                None,
                None,
                HashMap::new(),
                groups,
                None,
                false,
                None,
            )
            .0
        };
        let groups = WorkerGroups::new();
        let queue = build(&file, &groups, None);
        assert_eq!(queue.hermetic.len(), 16);
        let positions = queue.shard_positions(&queue.hermetic[0]);
        assert_eq!(positions.len(), 44);
        let mut loads = [0.0; 16];
        let mut sizes = [0; 16];
        for unit in &queue.hermetic {
            assert_eq!(queue.shard_positions(unit), positions);
        }
        for (i, &shard) in positions.iter().enumerate() {
            loads[shard] += costs[i];
            sizes[shard] += 1;
        }
        // Round robin puts 2,400 + 700 + 1 ms together on shard 1.
        assert!(loads.iter().all(|&ms| ms <= 2402.0), "{loads:?}");
        assert!(sizes.iter().all(|&n| (1..=3).contains(&n)), "{sizes:?}");

        let excluded = BTreeMap::from([(path.into(), vec![format!("{path}::test_export")])]);
        let filtered = build(&file, &groups, Some(&excluded));
        assert!(
            filtered
                .hermetic
                .iter()
                .all(|u| filtered.shard_positions(u).is_empty())
        );
        let grouped = WorkerGroups::from([(path.into(), BTreeSet::from(["same-worker".into()]))]);
        assert_eq!(build(&file, &grouped, None).hermetic.len(), 1);
        file.has_module_fixture = true;
        assert_eq!(build(&file, &groups, None).hermetic.len(), 1);

        file.has_module_fixture = false;
        let mut equal = history.clone();
        for ms in equal.test_ms.values_mut() {
            *ms = 100.0;
        }
        assert!(function_shard_positions(&equal, &file, 16).is_none());
        fs::write(
            &file.abs_path,
            format!("{source}\ndef test_new():\n    pass\n"),
        )
        .unwrap();
        assert!(function_shard_positions(&history, &file, 16).is_none());
    }

    #[test]
    fn scheduler_lpt_sharding_and_sticky_affinity() {
        let files = vec![
            DiscoveredFile {
                rel_path: "tests/unit/test_small.py".to_owned(),
                abs_path: PathBuf::from("tests/unit/test_small.py"),
                lane: ResourceLane::Hermetic,
                estimated_tests: 5,
                line_count: 50,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            },
            DiscoveredFile {
                rel_path: "tests/unit/test_big.py".to_owned(),
                abs_path: PathBuf::from("tests/unit/test_big.py"),
                lane: ResourceLane::Hermetic,
                estimated_tests: 100,
                line_count: 800,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            },
            DiscoveredFile {
                rel_path: "tests/integration/test_db.py".to_owned(),
                abs_path: PathBuf::from("tests/integration/test_db.py"),
                lane: ResourceLane::SqliteDjango,
                estimated_tests: 50,
                line_count: 1500,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            },
        ];

        let history = TimingHistory::default();
        let (mut q, h_units, db_units) =
            AffinityWorkQueue::build(&files, &history, 8, true, None, None);
        // Cold 100-test stateless `test_big.py` proactively shards across workers alongside `test_small.py`.
        assert!(
            h_units >= 5,
            "expected test_big.py to shard cold, got {h_units}"
        );
        assert!(db_units >= 2);

        let mut warm = HashSet::new();
        warm.insert("tests/unit/test_small.py".to_owned());
        let u1 = q.pop_for_sticky(ResourceLane::Hermetic, &warm).expect("u1");
        assert_eq!(u1.paths[0], "tests/unit/test_small.py");

        let u2 = q
            .pop_for_sticky(ResourceLane::SqliteDjango, &HashSet::new())
            .expect("u2");
        assert_eq!(u2.lane, ResourceLane::SqliteDjango);
    }

    #[test]
    fn large_suite_avoids_over_sharding_and_batches_tiny_files() {
        let mut files = Vec::new();
        for i in 0..48 {
            files.push(DiscoveredFile {
                rel_path: format!("tests/unit/test_tiny_{i:02}.py"),
                abs_path: PathBuf::from(format!("tests/unit/test_tiny_{i:02}.py")),
                lane: ResourceLane::Hermetic,
                estimated_tests: 10,
                line_count: 100,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            });
        }
        // Medium DB file in a large 4-worker suite should stay unsharded instead of re-collecting.
        files.push(DiscoveredFile {
            rel_path: "tests/unit/test_medium_db.py".to_owned(),
            abs_path: PathBuf::from("tests/unit/test_medium_db.py"),
            lane: ResourceLane::SqliteDjango,
            estimated_tests: 80,
            line_count: 1800,
            has_module_fixture: false,
            has_transactional_django_db: false,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        });
        let history = TimingHistory::default();
        let (_q, h_units, db_units) =
            AffinityWorkQueue::build(&files, &history, 4, true, None, None);
        assert!(
            h_units < 20,
            "48 tiny files should batch into far fewer units, got {h_units}"
        );
        assert_eq!(
            db_units, 1,
            "medium file in saturated 4-worker suite should not over-shard"
        );
    }

    #[test]
    fn mixed_nodeid_filter_and_whole_file_schedules_both() {
        let files = vec![
            DiscoveredFile {
                rel_path: "tests/test_a.py".to_owned(),
                abs_path: PathBuf::from("tests/test_a.py"),
                lane: ResourceLane::Hermetic,
                estimated_tests: 4,
                line_count: 40,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            },
            DiscoveredFile {
                rel_path: "tests/test_b.py".to_owned(),
                abs_path: PathBuf::from("tests/test_b.py"),
                lane: ResourceLane::Hermetic,
                estimated_tests: 4,
                line_count: 40,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            },
        ];
        let mut filters = BTreeMap::new();
        filters.insert(
            "tests/test_a.py".to_owned(),
            vec!["tests/test_a.py::test_one".to_owned()],
        );

        let (mut q, h_units, _) = AffinityWorkQueue::build_with_nodeid_filters(
            &files,
            &TimingHistory::default(),
            2,
            false,
            &filters,
            None,
        );
        assert_eq!(h_units, 2);

        let mut units = Vec::new();
        while let Some(u) = q.pop_for_sticky(ResourceLane::Hermetic, &HashSet::new()) {
            units.push(u);
        }
        let unit_a = units
            .iter()
            .find(|u| u.paths == vec!["tests/test_a.py".to_owned()])
            .expect("unit for test_a.py");
        assert_eq!(
            unit_a.explicit_nodeids,
            Some(vec!["tests/test_a.py::test_one".to_owned()])
        );
        let unit_b = units
            .iter()
            .find(|u| u.paths == vec!["tests/test_b.py".to_owned()])
            .expect("unit for test_b.py");
        assert_eq!(unit_b.explicit_nodeids, None);
    }

    #[test]
    fn last_failed_store_updates_clears_and_priority_queue_beats_sticky_warm() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("tests")).unwrap();
        fs::write(dir.path().join("tests/test_a.py"), "def test_a(): pass\n").unwrap();
        fs::write(dir.path().join("tests/test_b.py"), "def test_b(): pass\n").unwrap();
        let store_path = dir.path().join("last_failed.json");

        let make_rec = |nodeid: &str, outcome: crate::protocol::TestOutcome| TestRecord {
            nodeid: nodeid.to_owned(),
            outcome,
            setup_ms: 0.1,
            call_ms: 1.0,
            teardown_ms: 0.0,
            total_ms: 1.1,
            worker_id: "w0".to_owned(),
            lane: ResourceLane::Hermetic,
            fast_path: true,
            attempts: 1,
            longrepr: None,
        };

        // Full run: test_a and test_b fail.
        let mut store = LastFailedStore::default();
        store.update_from_results(
            &[
                make_rec(
                    "tests/test_a.py::test_a",
                    crate::protocol::TestOutcome::Failed,
                ),
                make_rec(
                    "tests/test_b.py::test_b",
                    crate::protocol::TestOutcome::Failed,
                ),
            ],
            false,
        );
        store.save(&store_path);
        let loaded = LastFailedStore::load_existing(&store_path, dir.path());
        assert_eq!(loaded.failed_files().len(), 2);

        // Partial rerun: test_a passes -> removed while test_b stays.
        let mut partial = loaded;
        partial.update_from_results(
            &[make_rec(
                "tests/test_a.py::test_a",
                crate::protocol::TestOutcome::Passed,
            )],
            true,
        );
        assert_eq!(
            partial.failed_files(),
            BTreeSet::from(["tests/test_b.py".to_owned()])
        );

        // Priority scheduling puts small failed file ahead of large warm passing file.
        let files = vec![
            DiscoveredFile {
                rel_path: "tests/test_big_pass.py".to_owned(),
                abs_path: PathBuf::from("tests/test_big_pass.py"),
                lane: ResourceLane::Hermetic,
                estimated_tests: 120,
                line_count: 1000,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            },
            DiscoveredFile {
                rel_path: "tests/test_b.py".to_owned(),
                abs_path: PathBuf::from("tests/test_b.py"),
                lane: ResourceLane::Hermetic,
                estimated_tests: 1,
                line_count: 10,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            },
        ];
        let priority = BTreeSet::from(["tests/test_b.py".to_owned()]);
        let (mut q, _, _) = AffinityWorkQueue::build_with_nodeid_filters_and_priority(
            &files,
            &TimingHistory::default(),
            1,
            false,
            &BTreeMap::new(),
            None,
            Some(&priority),
        );
        // Even if test_big_pass.py is warm on this worker, priority unit must pop first!
        let warm = HashSet::from(["tests/test_big_pass.py".to_owned()]);
        let first = q
            .pop_for_sticky(ResourceLane::Hermetic, &warm)
            .expect("first");
        assert_eq!(first.paths, vec!["tests/test_b.py".to_owned()]);
        assert!(first.priority);
    }

    #[test]
    fn plan_worker_split_returns_zero_parallel_workers_for_serial_only_suites() {
        let serial_files = vec![DiscoveredFile {
            rel_path: "tests/test_live_cluster.py".to_owned(),
            abs_path: PathBuf::from("tests/test_live_cluster.py"),
            lane: ResourceLane::SerialExternal,
            estimated_tests: 1,
            line_count: 20,
            has_module_fixture: false,
            has_transactional_django_db: false,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        }];
        assert_eq!(
            plan_worker_split(&serial_files, &TimingHistory::default(), 4, 0, 0),
            (0, 0)
        );
    }

    #[test]
    fn pr95_stateful_class_never_shards_even_when_module_fixture_sharding_enabled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tests_dir = dir.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();

        // 1. File with BOTH `@pytest.fixture(scope="module")` AND `class TestStateful` (`setup_class`).
        let mut combined_src = String::from(concat!(
            "import pytest\n\n",
            "@pytest.fixture(scope='module')\n",
            "def mod_ctx():\n",
            "    return {}\n\n",
            "class TestStateful:\n",
            "    @classmethod\n",
            "    def setup_class(cls):\n",
            "        cls.ready = True\n\n",
        ));
        for i in 0..32 {
            combined_src.push_str(&format!(
                "    def test_m_{i:02}(self, mod_ctx):\n        assert self.ready and mod_ctx is not None\n"
            ));
        }
        fs::write(tests_dir.join("test_mod_and_stateful_cls.py"), combined_src).unwrap();

        // 2. File with BOTH `@pytest.fixture(scope="module")` AND `@pytest.fixture(scope="class")`.
        let mut cls_fx_src = String::from(concat!(
            "import pytest\n\n",
            "@pytest.fixture(scope='module')\n",
            "def mod_ctx():\n",
            "    return {}\n\n",
            "@pytest.fixture(scope='class')\n",
            "def cls_ctx():\n",
            "    return {}\n\n",
            "class TestClsFx:\n",
        ));
        for i in 0..32 {
            cls_fx_src.push_str(&format!(
                "    def test_c_{i:02}(self, mod_ctx, cls_ctx):\n        assert mod_ctx is not None and cls_ctx is not None\n"
            ));
        }
        fs::write(tests_dir.join("test_mod_and_cls_fx.py"), cls_fx_src).unwrap();

        // 3. Control file with ONLY `@pytest.fixture(scope="module")` (stateless, no stateful class).
        let mut mod_only_src = String::from(concat!(
            "import pytest\n\n",
            "@pytest.fixture(scope='module')\n",
            "def mod_ctx():\n",
            "    return {}\n\n",
        ));
        for i in 0..32 {
            mod_only_src.push_str(&format!(
                "def test_s_{i:02}(mod_ctx):\n    assert mod_ctx is not None\n"
            ));
        }
        fs::write(tests_dir.join("test_mod_only.py"), mod_only_src).unwrap();

        // Plus 12 small 1-test files so the cold-skew heuristic (`file_count >= 6`) activates.
        for i in 0..12 {
            fs::write(
                tests_dir.join(format!("test_tiny_{i:02}.py")),
                "def test_t():\n    assert True\n",
            )
            .unwrap();
        }

        let cfg = pyrn_core::PyrnConfig::default();
        let files =
            crate::discovery::discover_test_files(dir.path(), &["tests".to_owned()], None, &cfg)
                .expect("discover");
        let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap();

        let f_combined = find("tests/test_mod_and_stateful_cls.py");
        let f_cls_fx = find("tests/test_mod_and_cls_fx.py");
        let f_mod_only = find("tests/test_mod_only.py");
        assert!(f_combined.has_module_fixture);
        assert!(crate::discovery::has_stateful_class(&f_combined.abs_path));
        assert!(f_cls_fx.has_module_fixture);
        assert!(crate::discovery::has_stateful_class(&f_cls_fx.abs_path));
        assert!(f_mod_only.has_module_fixture);
        assert!(!crate::discovery::has_stateful_class(&f_mod_only.abs_path));

        // Cold run with `allow_module_fixture_sharding = true`:
        // `test_mod_only.py` shards (>= 2), while BOTH stateful-class files stay pinned at 1!
        let cold_history = TimingHistory::default();
        assert!(
            compute_file_shard_count(
                f_mod_only,
                5000.0,
                &cold_history,
                8,
                8000.0,
                files.len(),
                1,
                10.0,
                true,
                false,
            ) >= 2,
            "stateless module-fixture outlier should shard when opt-in is enabled"
        );
        assert_eq!(
            compute_file_shard_count(
                f_combined,
                5000.0,
                &cold_history,
                8,
                8000.0,
                files.len(),
                1,
                10.0,
                true,
                false,
            ),
            1,
            "stateful class (setup_class) + module fixture must stay unsharded even with PYRN_SHARD_MODULE_FIXTURES=1"
        );
        assert_eq!(
            compute_file_shard_count(
                f_cls_fx,
                5000.0,
                &cold_history,
                8,
                8000.0,
                files.len(),
                1,
                10.0,
                true,
                false,
            ),
            1,
            "class-scoped fixture + module fixture must stay unsharded even with PYRN_SHARD_MODULE_FIXTURES=1"
        );

        // Warm run with measured heavy per-test durations and `allow_module_fixture_sharding = true`:
        // `test_mod_only.py` shards (>= 2), while BOTH stateful-class files stay pinned at 1!
        let mut warm_history = TimingHistory::default();
        for rel in [
            "tests/test_mod_and_stateful_cls.py",
            "tests/test_mod_and_cls_fx.py",
            "tests/test_mod_only.py",
        ] {
            warm_history.file_ms.insert(rel.to_owned(), 6400.0);
            for i in 0..32 {
                warm_history
                    .test_ms
                    .insert(format!("{rel}::test_{i:02}"), 200.0);
            }
        }
        assert!(
            compute_file_shard_count(
                f_mod_only,
                6400.0,
                &warm_history,
                8,
                8000.0,
                files.len(),
                1,
                10.0,
                true,
                false,
            ) >= 2,
            "warm stateless module-fixture outlier should shard when opt-in is enabled"
        );
        assert_eq!(
            compute_file_shard_count(
                f_combined,
                6400.0,
                &warm_history,
                8,
                8000.0,
                files.len(),
                1,
                10.0,
                true,
                false,
            ),
            1,
            "warm stateful class (setup_class) + module fixture must stay unsharded even with PYRN_SHARD_MODULE_FIXTURES=1"
        );
        assert_eq!(
            compute_file_shard_count(
                f_cls_fx,
                6400.0,
                &warm_history,
                8,
                8000.0,
                files.len(),
                1,
                10.0,
                true,
                false,
            ),
            1,
            "warm class-scoped fixture + module fixture must stay unsharded even with PYRN_SHARD_MODULE_FIXTURES=1"
        );
    }

    #[test]
    fn fast_warm_small_suite_uses_single_worker_and_single_batch() {
        let files: Vec<DiscoveredFile> = (0..20)
            .map(|i| DiscoveredFile {
                rel_path: format!("tests/test_fast_{i:02}.py"),
                abs_path: PathBuf::from(format!("tests/test_fast_{i:02}.py")),
                lane: ResourceLane::Hermetic,
                estimated_tests: 5,
                line_count: 30,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            })
            .collect();
        let mut warm = TimingHistory::default();
        for f in &files {
            warm.file_ms.insert(f.rel_path.clone(), 4.0);
        }
        assert_eq!(
            recommend_worker_count(&files, &warm, 16),
            1,
            "20-file 80ms warm suite should stay on 1 worker to avoid multi-interpreter boot overhead"
        );
        let (_q, h_units, _) = AffinityWorkQueue::build(&files, &warm, 1, true, None, None);
        assert_eq!(
            h_units, 1,
            "20 tiny warm files on 1 worker should execute in 1 batched collection pass, got {h_units}"
        );
    }

    #[test]
    fn collection_reflection_hints_are_local_and_never_saved_as_observations() {
        use pyrn_core::{graph::GraphConfig, tree::InMemoryTree};
        let project = [
            (
                "schema.py",
                "import typing\ndef evaluate(x):\n    return typing._eval_type(x, globals(), {})\nVALUE = evaluate(typing.ForwardRef('int'))\n",
            ),
            ("relay.py", "from schema import VALUE\n"),
            ("pydantic/__init__.py", "from .main import BaseModel\n"),
            ("pydantic/main.py", "class BaseModel: pass\n"),
            ("fields.py", "class Form: pass\n"),
            ("pkg/__init__.py", ""),
            (
                "pkg/shared.py",
                "from pydantic import BaseModel\nclass Row(BaseModel):\n    values: list[int]\nLABEL = 'row'\n",
            ),
            (
                "test_import.py",
                "from schema import VALUE\ndef test_read(): assert VALUE\n",
            ),
            (
                "test_deferred.py",
                "def test_read():\n    from schema import VALUE\n    assert VALUE\n",
            ),
            (
                "test_relay.py",
                "from relay import VALUE\ndef test_read(): assert VALUE\n",
            ),
            ("test_plain.py", "def test_plain(): pass\n"),
            (
                "test_registry.py",
                "import typing\ndef evaluate(x):\n    return typing._eval_type(x, globals(), {})\nREGISTRY = [evaluate]\ndef test_name(): assert REGISTRY\n",
            ),
            (
                "test_annotated_lookup.py",
                "import typing\ndef evaluate(x):\n    return typing._eval_type(x, globals(), {})\nVALUE: type = evaluate(typing.ForwardRef('int'))\n",
            ),
            (
                "test_class.py",
                "class Model(Base): pass\ndef test_model(): pass\n",
            ),
            // Importing any name from shared.py constructs the model at collection.
            (
                "pkg/test_shared.py",
                "from .shared import LABEL\ndef test_label(): assert LABEL\n",
            ),
            (
                "test_union.py",
                "from pydantic import BaseModel as Parent\nclass Row(Parent):\n    name: str | None = None\n",
            ),
            (
                "test_generic.py",
                "from typing import Generic, TypeVar\nfrom pydantic.main import BaseModel\nT = TypeVar('T')\nclass Box(BaseModel, Generic[T]):\n    items: list[T]\n",
            ),
            (
                "test_qualified.py",
                "import pydantic as pd\nclass Row(pd.BaseModel):\n    values: dict[str, int]\n",
            ),
            (
                "test_scalar.py",
                "from pydantic import BaseModel\nclass Row(BaseModel):\n    name: str\n",
            ),
            (
                "test_nested.py",
                "from pydantic import BaseModel\ndef test_model():\n    class Row(BaseModel):\n        values: list[int]\n",
            ),
            (
                "test_shadowed.py",
                "from pydantic import BaseModel\nclass BaseModel: pass\nclass Row(BaseModel):\n    name: str | None\n",
            ),
            (
                "test_typed_dict.py",
                "from typing_extensions import TypedDict\nclass Row(TypedDict):\n    values: list[int]\n",
            ),
            (
                "test_stdlib.py",
                "from typing import NamedTuple\nclass Row(NamedTuple):\n    values: list[int]\n",
            ),
            (
                "test_form.py",
                "from fields import Form\nclass Signup(Form):\n    values: list[int]\n",
            ),
            (
                "test_external.py",
                "from external import Form\nclass Signup(Form):\n    values: list[int]\n",
            ),
            (
                "test_handler.py",
                "@register\ndef handler(item=inject(provider)): pass\ndef test_handler(): pass\n",
            ),
            (
                "test_mark.py",
                "import pytest\n@pytest.mark.slow\ndef test_mark(item=inject(provider)): pass\n",
            ),
            (
                "test_plain_handler.py",
                "@register\ndef handler(item: int = 1): return inject(provider)\ndef test_handler(): pass\n",
            ),
            (
                "test_annotation.py",
                "@register\ndef handler(item: Annotated[int, inject(source=provider)]): pass\n",
            ),
        ];
        let tree = InMemoryTree::from_map(
            project
                .iter()
                .map(|(p, s)| (p.to_string(), s.as_bytes().to_vec()))
                .collect(),
        );
        let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
        let files: Vec<_> = project
            .iter()
            .filter(|(path, _)| {
                path.rsplit('/')
                    .next()
                    .is_some_and(|name| name.starts_with("test_"))
            })
            .map(|(path, _)| DiscoveredFile {
                rel_path: path.to_string(),
                abs_path: Path::new("/repo").join(path),
                lane: ResourceLane::Hermetic,
                estimated_tests: 1,
                line_count: 1,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            })
            .collect();
        let mut history = TimingHistory::default();
        assert_eq!(
            history.collection_reflection_hints(&files, Some(&graph)),
            BTreeSet::from([
                "test_import.py".to_owned(),
                "test_annotated_lookup.py".to_owned(),
                "test_handler.py".to_owned(),
                "test_annotation.py".to_owned(),
                "pkg/test_shared.py".to_owned(),
                "test_union.py".to_owned(),
                "test_generic.py".to_owned(),
                "test_qualified.py".to_owned(),
                "test_form.py".to_owned(),
            ])
        );
        assert!(history.collection_reflection.is_empty());
        for f in &files {
            history.file_ms.insert(f.rel_path.clone(), 5.0);
        }
        history
            .collection_reflection
            .insert("test_plain.py".to_owned());
        assert!(
            history
                .collection_reflection_hints(&files, Some(&graph))
                .is_empty()
        );
        assert!(history.collection_reflection.contains("test_plain.py"));
    }

    #[test]
    fn collection_reflection_defers_only_untimed_files_after_failed_first() {
        let files = ["schema", "plain", "failed", "other", "large"].map(|name| DiscoveredFile {
            rel_path: format!("test_{name}.py"),
            abs_path: Path::new("/repo").join(format!("test_{name}.py")),
            lane: ResourceLane::Hermetic,
            estimated_tests: 1,
            line_count: match name {
                "schema" => 900,
                "large" => 10_000,
                _ => 10,
            },
            has_module_fixture: false,
            has_transactional_django_db: false,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        });
        let [schema, plain, failed, other, large] = files.each_ref().map(|f| f.rel_path.clone());
        let priority = BTreeSet::from([failed.clone()]);
        let hints = BTreeSet::from([schema.clone(), failed.clone(), large.clone()]);
        let order = |history: &TimingHistory| {
            let fresh = hints
                .iter()
                .filter(|p| !history.file_ms.contains_key(*p))
                .cloned()
                .collect();
            AffinityWorkQueue::build_with_worker_groups(
                &files,
                history,
                2,
                false,
                &BTreeMap::new(),
                None,
                Some(&priority),
                None,
                HashMap::new(),
                &WorkerGroups::new(),
                None,
                false,
                Some(&fresh),
            )
            .0
            .hermetic
            .into_iter()
            .flat_map(|u| u.paths)
            .collect::<Vec<_>>()
        };
        let mut history = TimingHistory::default();
        assert_eq!(
            order(&history),
            [&failed, &large, &plain, &other, &schema].map(String::as_str)
        );
        history.file_ms.insert(schema.clone(), 200.0);
        assert_eq!(
            order(&history),
            [&failed, &large, &schema, &plain, &other].map(String::as_str)
        );
    }

    #[test]
    fn subprocess_decorators_schedule_early_without_overriding_fixture_ownership() {
        use crate::discovery::{
            DiscoveryOptions, ExplicitDiscoveryEnv, discover_test_files_with_cache_report,
        };
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let tests = repo.join("tests");
        fs::create_dir_all(&tests).unwrap();
        fs::write(tests.join("__init__.py"), "").unwrap();
        fs::write(
            tests.join("helper.py"),
            r#"import subprocess as child
def isolated(fn):
    def wrap():
        child.run(["python", "-V"])
    return wrap
def ordinary(fn):
    def wrap():
        return "child.run([])"
    return wrap
"#,
        )
        .unwrap();
        let content = "from .helper import isolated as run\n".to_owned()
            + &(0..12)
                .map(|i| format!("@run\ndef test_case_{i}(): pass\n"))
                .collect::<String>();
        fs::write(tests.join("test_children.py"), &content).unwrap();
        for (name, cases) in [
            ("literal", "[1, 2, 3, 4, 5, 6, 7]"),
            ("dynamic", "make_cases()"),
            ("indirect", "[1, 2, 3, 4, 5, 6, 7], indirect=True"),
            ("scoped", "[1, 2, 3, 4, 5, 6, 7], scope='module'"),
        ] {
            fs::write(
                tests.join(format!("test_{name}.py")),
                format!("import pytest\nfrom .helper import isolated as run\n@pytest.mark.parametrize('mode', {cases})\n@run\ndef test_one(mode): pass\n"),
            ).unwrap();
        }
        fs::write(
            tests.join("test_text.py"),
            content.replace("isolated", "ordinary"),
        )
        .unwrap();
        fs::write(tests.join("test_state.py"), format!(
            "import pytest\n@pytest.fixture(scope='module', autouse=True)\ndef setup(): pass\n{content}"
        )).unwrap();
        fs::write(
            tests.join("test_late.py"),
            format!("def test_lookup(request): request.getfixturevalue(name)\n{content}"),
        )
        .unwrap();
        // A recognized provider whose startup can register additional fixtures.
        let site = tmp.path().join("venv/Lib/site-packages");
        fs::create_dir_all(site.join("pytest_codspeed")).unwrap();
        fs::write(site.join("pytest_codspeed/plugin.py"), "").unwrap();
        let search = site.to_string_lossy();
        for plugins in [None, Some("pytest_codspeed.plugin")] {
            let report = discover_test_files_with_cache_report(
                &repo,
                &[],
                None,
                &Default::default(),
                &DiscoveryOptions::default(),
                &ExplicitDiscoveryEnv {
                    disable_plugin_autoload: true,
                    plugins,
                    pythonpath: Some(&search),
                    ..Default::default()
                },
            )
            .unwrap();
            let cold = TimingHistory::default();
            let file = |path: &str| report.files.iter().find(|f| f.rel_path == path).unwrap();
            let count = |f: &DiscoveredFile, inventory| {
                compute_file_shard_count(
                    f,
                    estimate_file_ms(f, &cold),
                    &cold,
                    8,
                    20_000.,
                    300,
                    5,
                    200.,
                    false,
                    inventory,
                )
            };
            let children = file("tests/test_children.py");
            let text = file("tests/test_text.py");
            assert!(estimate_file_ms(children, &cold) > estimate_file_ms(text, &cold));
            assert_eq!(
                count(children, false),
                if plugins.is_some() { 1 } else { 3 }
            );
            assert_eq!(count(children, true), 8);
            let literal = file("tests/test_literal.py");
            assert_eq!(
                crate::discovery::recorded_sharding_hints(&literal.abs_path).0,
                7
            );
            assert_eq!(count(literal, false), if plugins.is_some() { 1 } else { 3 });
            assert_eq!(count(literal, true), 7);
            for name in ["dynamic", "indirect", "scoped"] {
                let control = file(&format!("tests/test_{name}.py"));
                assert_eq!(
                    crate::discovery::recorded_sharding_hints(&control.abs_path).0,
                    0
                );
                assert_eq!(count(control, true), 1);
            }
            assert_eq!(count(text, true), 1);
            assert_eq!(count(file("tests/test_state.py"), true), 1);
            assert_eq!(count(file("tests/test_late.py"), true), 1);
        }
    }

    #[test]
    fn collection_reflection_single_worker_reaches_past_lookahead() {
        let mut history = TimingHistory::default();
        let files: Vec<_> = (0..40)
            .map(|i| {
                let name = format!("test_{i:02}.py");
                history.file_ms.insert(name.clone(), 1000.0 - f64::from(i));
                if i < 39 {
                    history.collection_reflection.insert(name.clone());
                }
                DiscoveredFile {
                    abs_path: Path::new("/repo").join(&name),
                    rel_path: name,
                    lane: ResourceLane::Hermetic,
                    estimated_tests: 1,
                    line_count: 1,
                    has_module_fixture: false,
                    has_transactional_django_db: false,
                    likely_mixed_django_db: false,
                    package_fixture_roots: Vec::new(),
                    speculative_custom_file: false,
                }
            })
            .collect();
        let (mut queue, _, _) = AffinityWorkQueue::build(&files, &history, 1, false, None, None);
        queue.hermetic[0].priority = true;
        queue.prefer_collection_reflection(&history, 1);
        assert_eq!(queue.hermetic[0].paths, ["test_00.py"]);
        assert_eq!(queue.hermetic[1].paths, ["test_39.py"]);
        assert_eq!(queue.hermetic[2].paths, ["test_01.py"]);
    }

    #[test]
    fn collection_reflection_placement_respects_priority_affinity_and_stealing() {
        let files = ["a", "b", "c", "d"].map(|name| DiscoveredFile {
            rel_path: format!("tests/test_{name}.py"),
            abs_path: PathBuf::from(format!("/repo/tests/test_{name}.py")),
            lane: ResourceLane::Hermetic,
            estimated_tests: 1,
            line_count: 10,
            has_module_fixture: false,
            has_transactional_django_db: false,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        });
        let [a, b, c, d] = files.each_ref().map(|f| f.rel_path.clone());
        let mut history = TimingHistory {
            file_ms: BTreeMap::from([
                (a.clone(), 40.0),
                (b.clone(), 30.0),
                (c.clone(), 20.0),
                (d.clone(), 10.0),
            ]),
            ..TimingHistory::default()
        };
        let pop = |q: &mut AffinityWorkQueue,
                   slot,
                   warm: &HashSet<String>,
                   loaded: &BTreeSet<PathBuf>| {
            let PopDecision::Run(unit) =
                q.pop_for_worker(slot, ResourceLane::Hermetic, warm, loaded, false, false)
            else {
                panic!("expected compatible work")
            };
            unit.paths[0].clone()
        };
        let warm = HashSet::new();
        let loaded = BTreeSet::new();
        let (mut ordinary, _, _) = AffinityWorkQueue::build(&files, &history, 2, false, None, None);
        ordinary.prefer_collection_reflection(&history, 2);
        assert_eq!(pop(&mut ordinary, 1, &warm, &loaded), a);

        let checks = BTreeMap::from([
            (format!("{b}::test_capture"), "capture".to_owned()),
            (format!("{d}::test_offer"), "a".repeat(64)),
        ]);
        let mut early = AffinityWorkQueue::build(&files, &history, 2, false, None, None).0;
        early.hermetic[0].priority = true;
        early.prefer_item_checks(&checks, 2, &[]);
        assert_eq!(pop(&mut early, 0, &warm, &loaded), a);
        assert_eq!(pop(&mut early, 1, &warm, &loaded), d);
        let mut filtered = AffinityWorkQueue::build(&files, &history, 2, false, None, None).0;
        filtered.prefer_item_checks(&checks, 2, &["-x".to_owned()]);
        assert_eq!(pop(&mut filtered, 0, &warm, &loaded), a);

        history.collection_reflection = BTreeSet::from([a.clone(), d.clone()]);
        let build = || {
            let (mut queue, _, _) =
                AffinityWorkQueue::build(&files, &history, 2, false, None, None);
            queue.prefer_collection_reflection(&history, 2);
            queue
        };
        let mut queue = build();
        assert_eq!(pop(&mut queue, 1, &warm, &loaded), b);
        assert_eq!(pop(&mut queue, 0, &warm, &loaded), a);
        assert_eq!(pop(&mut queue, 0, &warm, &loaded), d);
        assert_eq!(pop(&mut queue, 0, &warm, &loaded), c);

        let mut priority = build();
        priority.hermetic[0].priority = true;
        let sticky = HashSet::from([d.clone()]);
        assert_eq!(pop(&mut priority, 1, &sticky, &loaded), a);
        assert_eq!(pop(&mut priority, 1, &sticky, &loaded), d);
        let mut scoped = build();
        let dir = PathBuf::from("/repo/tests");
        scoped.file_conftest_scopes.insert(
            b.clone(),
            FileConftestScope {
                parent_dir: dir.clone(),
                non_isolated_conftests: BTreeSet::new(),
            },
        );
        // Slot zero prefers a producer, but only b has a verified compatible scope.
        let loaded = BTreeSet::from([dir.clone()]);
        assert_eq!(pop(&mut scoped, 0, &warm, &loaded), b);

        // A send failure can put a normal unit in front of compatible priority
        // work. Even a warm recovery must still yield to that priority.
        let mut recovered = build();
        for path in [&a, &d] {
            recovered.file_conftest_scopes.insert(
                path.clone(),
                FileConftestScope {
                    parent_dir: dir.clone(),
                    non_isolated_conftests: BTreeSet::new(),
                },
            );
        }
        recovered.hermetic[0].priority = true;
        let retry = recovered.hermetic.pop_back().unwrap();
        assert_eq!(retry.paths, std::slice::from_ref(&d));
        recovered.push_front(retry);
        assert_eq!(pop(&mut recovered, 0, &sticky, &loaded), a);
        assert_eq!(pop(&mut recovered, 0, &sticky, &loaded), d);
    }

    #[test]
    fn pop_for_worker_10k_units_avoids_quadratic_scope_cloning() {
        let count = 10_000usize;
        let files: Vec<DiscoveredFile> = (0..count)
            .map(|i| DiscoveredFile {
                rel_path: format!("tests/sub_{}/test_u_{i:05}.py", i % 4),
                abs_path: PathBuf::from(format!("/repo/tests/sub_{}/test_u_{i:05}.py", i % 4)),
                lane: ResourceLane::Hermetic,
                estimated_tests: 10,
                line_count: 80,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            })
            .collect();

        let mut warm = TimingHistory::default();
        let mut isolated_scopes = HashMap::with_capacity(count);
        let mut hook_scopes = HashMap::with_capacity(count);
        for (i, f) in files.iter().enumerate() {
            warm.file_ms.insert(f.rel_path.clone(), 500.0);
            let pdir = PathBuf::from(format!("/repo/tests/sub_{}", i % 4));
            isolated_scopes.insert(
                f.rel_path.clone(),
                FileConftestScope {
                    parent_dir: pdir.clone(),
                    non_isolated_conftests: BTreeSet::new(),
                },
            );
            let mut non_iso = BTreeSet::new();
            non_iso.insert(pdir.clone());
            hook_scopes.insert(
                f.rel_path.clone(),
                FileConftestScope {
                    parent_dir: pdir,
                    non_isolated_conftests: non_iso,
                },
            );
        }

        // 1) 10,000 unbatched units with populated isolated `file_conftest_scopes` (common case).
        let start_iso = std::time::Instant::now();
        let (mut q_iso, h_iso, _) =
            AffinityWorkQueue::build_with_nodeid_filters_priority_empty_and_conftests(
                &files,
                &warm,
                4,
                false,
                &BTreeMap::new(),
                None,
                None,
                None,
                isolated_scopes,
            );
        assert_eq!(h_iso, count);
        let empty_warm = HashSet::new();
        let empty_loaded = BTreeSet::new();
        let mut popped_iso = 0usize;
        while let PopDecision::Run(_) = q_iso.pop_for_worker(
            popped_iso % 4,
            ResourceLane::Hermetic,
            &empty_warm,
            &empty_loaded,
            false,
            false,
        ) {
            popped_iso += 1;
        }
        assert_eq!(popped_iso, count);
        assert!(
            start_iso.elapsed() < std::time::Duration::from_secs(2),
            "10k isolated-scope dispatches must remain O(N), took {:?}",
            start_iso.elapsed()
        );

        // 2) 10,000 unbatched units across 4 non-isolated conftest subtrees on 4 workers.
        let start_hook = std::time::Instant::now();
        let (mut q_hook, h_hook, _) =
            AffinityWorkQueue::build_with_nodeid_filters_priority_empty_and_conftests(
                &files,
                &warm,
                4,
                false,
                &BTreeMap::new(),
                None,
                None,
                None,
                hook_scopes,
            );
        assert_eq!(h_hook, count);
        let mut worker_loaded: [BTreeSet<PathBuf>; 4] = Default::default();
        for (slot, loaded) in worker_loaded.iter().enumerate() {
            q_hook.register_worker_slot(slot, ResourceLane::Hermetic, loaded.clone(), false, false);
        }
        let mut popped_hook = 0usize;
        let mut active = [true; 4];
        while active.iter().any(|&a| a) {
            for slot in 0..4 {
                if !active[slot] {
                    continue;
                }
                match q_hook.pop_for_worker(
                    slot,
                    ResourceLane::Hermetic,
                    &empty_warm,
                    &worker_loaded[slot],
                    false,
                    false,
                ) {
                    PopDecision::Run(u) => {
                        worker_loaded[slot]
                            .extend(q_hook.non_isolated_conftests_for_paths(&u.paths));
                        popped_hook += 1;
                    }
                    PopDecision::RecycleWorker => {
                        worker_loaded[slot].clear();
                    }
                    PopDecision::Done => {
                        active[slot] = false;
                    }
                }
            }
        }
        assert_eq!(popped_hook, count);
        assert!(
            start_hook.elapsed() < std::time::Duration::from_secs(2),
            "10k non-isolated multi-conftest dispatches must avoid quadratic cloning, took {:?}",
            start_hook.elapsed()
        );
    }

    #[test]
    fn unsharded_reason_omits_module_fixture_when_opt_in_sharding_enabled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mod_file = dir.path().join("test_mod.py");
        fs::write(
            &mod_file,
            "import pytest\n@pytest.fixture(scope='module')\ndef fx():\n    return 1\ndef test_a(fx):\n    assert fx == 1\n",
        )
        .unwrap();
        let hook_file = dir.path().join("test_hook.py");
        fs::write(
            &hook_file,
            "def setup_module():\n    pass\ndef test_a():\n    assert True\n",
        )
        .unwrap();
        let files = vec![
            DiscoveredFile {
                rel_path: "test_mod.py".to_owned(),
                abs_path: mod_file,
                lane: ResourceLane::Hermetic,
                estimated_tests: 1,
                line_count: 6,
                has_module_fixture: true,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            },
            DiscoveredFile {
                rel_path: "test_hook.py".to_owned(),
                abs_path: hook_file,
                lane: ResourceLane::Hermetic,
                estimated_tests: 1,
                line_count: 4,
                has_module_fixture: true,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            },
        ];
        let history = TimingHistory::default();
        let (mut queue, _, _) = AffinityWorkQueue::build(&files, &history, 4, true, None, None);
        queue.allow_module_fixture_sharding = false;
        assert_eq!(
            queue.unsharded_reason_for_file("test_mod.py", dir.path(), true),
            Some("module_fixture")
        );
        assert_eq!(
            queue.unsharded_reason_for_file("test_hook.py", dir.path(), true),
            Some("strict_module_hook")
        );
        queue.allow_module_fixture_sharding = true;
        assert_eq!(
            queue.unsharded_reason_for_file("test_mod.py", dir.path(), true),
            None
        );
        assert_eq!(
            queue.unsharded_reason_for_file("test_hook.py", dir.path(), true),
            Some("strict_module_hook")
        );
    }

    #[test]
    fn per_worker_inventory_keeps_parallel_units_when_mixed_with_serial_external() {
        let make = |name: &str, lane: ResourceLane| DiscoveredFile {
            rel_path: name.to_owned(),
            abs_path: PathBuf::from(name),
            lane,
            estimated_tests: 4,
            line_count: 25,
            has_module_fixture: false,
            has_transactional_django_db: false,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        let files = vec![
            make("tests/test_pg_0.py", ResourceLane::SerialExternal),
            make("tests/test_pg_1.py", ResourceLane::SerialExternal),
            make("tests/test_fast_0.py", ResourceLane::Hermetic),
            make("tests/test_fast_1.py", ResourceLane::Hermetic),
        ];
        let worker_groups: WorkerGroups = files
            .iter()
            .map(|f| {
                (
                    f.rel_path.clone(),
                    BTreeSet::from(["collection hook".to_owned()]),
                )
            })
            .collect();
        let inventory_groups = WorkerGroups::new();
        let (queue, herm_units, sqlite_units) = AffinityWorkQueue::build_with_worker_groups(
            &files,
            &TimingHistory::default(),
            2,
            true,
            &BTreeMap::new(),
            None,
            None,
            None,
            HashMap::new(),
            &worker_groups,
            Some(&inventory_groups),
            false,
            None,
        );
        assert_eq!((herm_units, sqlite_units), (2, 0));
        assert!(!queue.has_serial_external());
        assert!(queue.pending_inventory_session());

        // Serial-only PerWorker suites still stay on the single serial_external lane.
        let serial_only = files[..2].to_vec();
        let serial_groups: WorkerGroups = serial_only
            .iter()
            .map(|f| {
                (
                    f.rel_path.clone(),
                    BTreeSet::from(["collection hook".to_owned()]),
                )
            })
            .collect();
        let (serial_q, s_herm, s_sqlite) = AffinityWorkQueue::build_with_worker_groups(
            &serial_only,
            &TimingHistory::default(),
            2,
            true,
            &BTreeMap::new(),
            None,
            None,
            None,
            HashMap::new(),
            &serial_groups,
            Some(&inventory_groups),
            false,
            None,
        );
        assert_eq!((s_herm, s_sqlite), (0, 0));
        assert!(serial_q.has_serial_external());
        assert!(!serial_q.pending_inventory_session());
    }

    #[test]
    fn prefer_cacheable_before_tainted_preserves_priority_and_relative_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mk_file = |name: &str| {
            let p = dir.path().join(name);
            fs::write(&p, "def test_x():\n    assert True\n").unwrap();
            DiscoveredFile {
                rel_path: name.to_owned(),
                abs_path: p,
                lane: ResourceLane::Hermetic,
                estimated_tests: 1,
                line_count: 2,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            }
        };
        let files = vec![
            mk_file("test_a_tainted.py"),
            mk_file("test_b_clean.py"),
            mk_file("test_c_tainted.py"),
            mk_file("test_d_clean.py"),
        ];
        let history = TimingHistory::default();
        let (mut queue, _, _) = AffinityWorkQueue::build(&files, &history, 1, false, None, None);
        // Mark the first tainted file as priority to verify priority stays ahead of everything.
        if let Some(u) = queue
            .hermetic
            .iter_mut()
            .find(|u| u.paths == vec!["test_a_tainted.py".to_owned()])
        {
            u.priority = true;
        }
        let tainted: BTreeSet<String> = ["test_a_tainted.py", "test_c_tainted.py"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        queue.prefer_cacheable_before_tainted(&tainted);
        let order: Vec<&str> = queue.hermetic.iter().map(|u| u.paths[0].as_str()).collect();
        assert_eq!(
            order,
            vec![
                "test_a_tainted.py",
                "test_b_clean.py",
                "test_d_clean.py",
                "test_c_tainted.py",
            ]
        );
    }

    #[test]
    fn sqlite_django_orders_ordinary_before_transactional_and_requires_clean_worker() {
        let mk = |path: &str, est_tests: usize, tx: bool| DiscoveredFile {
            rel_path: path.to_owned(),
            abs_path: PathBuf::from(path),
            lane: ResourceLane::SqliteDjango,
            estimated_tests: est_tests,
            line_count: 50,
            has_module_fixture: false,
            has_transactional_django_db: tx,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        let files = vec![
            mk("tests/test_tx_huge.py", 40, true),
            mk("tests/test_tx_medium.py", 10, true),
            mk("tests/test_ord_tiny.py", 1, false),
            mk("tests/test_ord_medium.py", 5, false),
        ];
        let mut history = TimingHistory::default();
        history
            .file_ms
            .insert("tests/test_tx_huge.py".into(), 30_000.0);
        history
            .file_ms
            .insert("tests/test_tx_medium.py".into(), 5_000.0);
        history
            .file_ms
            .insert("tests/test_ord_tiny.py".into(), 10.0);
        history
            .file_ms
            .insert("tests/test_ord_medium.py".into(), 200.0);

        let (queue, _, sqlite_units) =
            AffinityWorkQueue::build(&files, &history, 4, false, None, None);
        assert_eq!(sqlite_units, 4);
        let order: Vec<(&str, bool, bool)> = queue
            .sqlite_django
            .iter()
            .map(|u| {
                (
                    u.paths[0].as_str(),
                    u.has_transactional_django_db,
                    queue.unit_requires_proactive_clean_django_worker(u),
                )
            })
            .collect();
        assert_eq!(
            order,
            vec![
                ("tests/test_ord_medium.py", false, true),
                ("tests/test_ord_tiny.py", false, true),
                ("tests/test_tx_huge.py", true, false),
                ("tests/test_tx_medium.py", true, false),
            ]
        );
        // Ordinary SqliteDjango units proactively require a clean worker; transactional/mixed units
        // rely on the worker's exact runtime collected-item check.
        assert!(queue.paths_have_transactional_django_db(&["tests/test_tx_huge.py".into()]));
        assert!(queue.paths_use_django_db(&["tests/test_tx_huge.py".into()]));
        assert!(!queue.paths_have_transactional_django_db(&["tests/test_ord_tiny.py".into()]));
        assert!(queue.paths_use_django_db(&["tests/test_ord_tiny.py".into()]));

        // Warm sticky affinity must never pull a transactional unit ahead of ordinary units.
        let mut sticky_q = queue;
        let warm_tx = HashSet::from(["tests/test_tx_huge.py".to_owned()]);
        let first = sticky_q
            .pop_for_sticky(ResourceLane::SqliteDjango, &warm_tx)
            .expect("first unit");
        assert_eq!(first.paths, vec!["tests/test_ord_medium.py"]);
        let second = sticky_q
            .pop_for_sticky(ResourceLane::SqliteDjango, &warm_tx)
            .expect("second unit");
        assert_eq!(second.paths, vec!["tests/test_ord_tiny.py"]);
        let third = sticky_q
            .pop_for_sticky(ResourceLane::SqliteDjango, &warm_tx)
            .expect("third unit");
        assert_eq!(third.paths, vec!["tests/test_tx_huge.py"]);
    }

    #[test]
    fn small_unit_batching_never_mixes_ordinary_and_transactional_django_files() {
        let mut files = Vec::new();
        let mut history = TimingHistory::default();
        for i in 0..14 {
            let is_tx = i >= 10;
            let rel = format!("tests/test_db_{i:02}.py");
            history.file_ms.insert(rel.clone(), 20.0);
            files.push(DiscoveredFile {
                rel_path: rel.clone(),
                abs_path: PathBuf::from(&rel),
                lane: ResourceLane::SqliteDjango,
                estimated_tests: 1,
                line_count: 10,
                has_module_fixture: false,
                has_transactional_django_db: is_tx,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            });
        }
        let tx_by_path: HashMap<&str, bool> = files
            .iter()
            .map(|f| (f.rel_path.as_str(), f.has_transactional_django_db))
            .collect();

        let (queue, _, _) = AffinityWorkQueue::build(&files, &history, 1, false, None, None);
        assert!(
            queue.sqlite_django.len() < files.len(),
            "expected small ordinary files to batch"
        );
        let mut saw_tx = false;
        let mut tx_units = 0usize;
        for unit in &queue.sqlite_django {
            let first_tx = tx_by_path[unit.paths[0].as_str()];
            assert!(
                unit.paths
                    .iter()
                    .all(|p| tx_by_path[p.as_str()] == first_tx),
                "unit {:?} mixed ordinary and transactional Django files",
                unit.paths
            );
            assert_eq!(unit.has_transactional_django_db, first_tx);
            assert_eq!(
                queue.unit_requires_proactive_clean_django_worker(unit),
                !first_tx
            );
            if first_tx {
                saw_tx = true;
                tx_units += 1;
                assert_eq!(
                    unit.paths.len(),
                    1,
                    "transactional files stay unbatched to preserve clean per-worker isolation"
                );
            } else {
                assert!(
                    !saw_tx,
                    "ordinary batch {:?} appeared after a transactional unit",
                    unit.paths
                );
            }
        }
        assert_eq!(tx_units, 4);
    }

    #[test]
    fn prefer_cacheable_before_tainted_preserves_ordinary_and_transactional_tiers() {
        let mk = |path: &str, tx: bool| DiscoveredFile {
            rel_path: path.to_owned(),
            abs_path: PathBuf::from(path),
            lane: ResourceLane::SqliteDjango,
            estimated_tests: 2,
            line_count: 20,
            has_module_fixture: false,
            has_transactional_django_db: tx,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        let files = vec![
            mk("tests/test_ff_tx.py", true),
            mk("tests/test_ord_tainted.py", false),
            mk("tests/test_ord_clean.py", false),
            mk("tests/test_tx_clean.py", true),
            mk("tests/test_tx_tainted.py", true),
        ];
        let mut history = TimingHistory::default();
        history.file_ms.insert("tests/test_ff_tx.py".into(), 100.0);
        history
            .file_ms
            .insert("tests/test_ord_tainted.py".into(), 500.0);
        history
            .file_ms
            .insert("tests/test_ord_clean.py".into(), 100.0);
        history
            .file_ms
            .insert("tests/test_tx_clean.py".into(), 900.0);
        history
            .file_ms
            .insert("tests/test_tx_tainted.py".into(), 1200.0);
        let priority = BTreeSet::from(["tests/test_ff_tx.py".to_owned()]);
        let (mut queue, _, _) = AffinityWorkQueue::build_with_nodeid_filters_and_priority(
            &files,
            &history,
            2,
            false,
            &BTreeMap::new(),
            None,
            Some(&priority),
        );
        let tainted = BTreeSet::from([
            "tests/test_ord_tainted.py".to_owned(),
            "tests/test_tx_tainted.py".to_owned(),
        ]);
        queue.prefer_cacheable_before_tainted(&tainted);
        let order: Vec<&str> = queue
            .sqlite_django
            .iter()
            .map(|u| u.paths[0].as_str())
            .collect();
        assert_eq!(
            order,
            vec![
                "tests/test_ff_tx.py",
                "tests/test_ord_clean.py",
                "tests/test_ord_tainted.py",
                "tests/test_tx_clean.py",
                "tests/test_tx_tainted.py",
            ]
        );
    }

    #[test]
    fn package_group_propagates_transactional_django_flag() {
        let mk = |path: &str, tx: bool, pkg: &[&str]| DiscoveredFile {
            rel_path: path.to_owned(),
            abs_path: PathBuf::from(path),
            lane: ResourceLane::SqliteDjango,
            estimated_tests: 2,
            line_count: 20,
            has_module_fixture: !pkg.is_empty(),
            has_transactional_django_db: tx,
            likely_mixed_django_db: false,
            package_fixture_roots: pkg.iter().map(|s| (*s).to_owned()).collect(),
            speculative_custom_file: false,
        };
        let files = vec![
            mk("tests/pkg/test_pkg_ord.py", false, &["tests/pkg"]),
            mk("tests/pkg/test_pkg_tx.py", true, &["tests/pkg"]),
            mk("tests/test_standalone_ord.py", false, &[]),
            mk("tests/test_standalone_tx.py", true, &[]),
        ];
        let mut history = TimingHistory::default();
        history
            .file_ms
            .insert("tests/pkg/test_pkg_ord.py".into(), 1000.0);
        history
            .file_ms
            .insert("tests/pkg/test_pkg_tx.py".into(), 5000.0);
        history
            .file_ms
            .insert("tests/test_standalone_ord.py".into(), 10.0);
        history
            .file_ms
            .insert("tests/test_standalone_tx.py".into(), 9000.0);

        let (queue, _, sqlite_units) =
            AffinityWorkQueue::build(&files, &history, 2, false, None, None);
        assert_eq!(sqlite_units, 3);
        // Ordinary (tier 0) -> mixed package group (tier 1: ord + tx) -> pure transactional (tier 2).
        assert_eq!(
            queue.sqlite_django[0].paths,
            vec!["tests/test_standalone_ord.py"]
        );
        assert!(!queue.sqlite_django[0].has_transactional_django_db);
        assert!(!queue.sqlite_django[0].likely_mixed_django_db);
        assert!(queue.unit_requires_proactive_clean_django_worker(&queue.sqlite_django[0]));

        assert!(queue.sqlite_django[1].has_transactional_django_db);
        assert!(queue.sqlite_django[1].likely_mixed_django_db);
        assert_eq!(queue.sqlite_django[1].paths.len(), 2);
        assert!(queue.unit_requires_proactive_clean_django_worker(&queue.sqlite_django[1]));

        assert_eq!(
            queue.sqlite_django[2].paths,
            vec!["tests/test_standalone_tx.py"]
        );
        assert!(queue.sqlite_django[2].has_transactional_django_db);
        assert!(!queue.sqlite_django[2].likely_mixed_django_db);
        assert!(!queue.unit_requires_proactive_clean_django_worker(&queue.sqlite_django[2]));
    }

    #[test]
    fn three_tier_django_ordering_and_proactive_clean_worker_classification() {
        let mk = |path: &str, lane: ResourceLane, tx: bool, mixed: bool| DiscoveredFile {
            rel_path: path.to_owned(),
            abs_path: PathBuf::from(path),
            lane,
            estimated_tests: 4,
            line_count: 40,
            has_module_fixture: false,
            has_transactional_django_db: tx,
            likely_mixed_django_db: mixed,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        let files = vec![
            mk(
                "tests/test_pure_huge.py",
                ResourceLane::SqliteDjango,
                true,
                false,
            ),
            mk(
                "tests/test_pure_small.py",
                ResourceLane::SqliteDjango,
                true,
                false,
            ),
            mk(
                "tests/test_mixed_heavy.py",
                ResourceLane::SqliteDjango,
                true,
                true,
            ),
            mk(
                "tests/test_mixed_light.py",
                ResourceLane::SqliteDjango,
                true,
                true,
            ),
            mk(
                "tests/test_ord_heavy.py",
                ResourceLane::SqliteDjango,
                false,
                false,
            ),
            mk(
                "tests/test_ord_light.py",
                ResourceLane::SqliteDjango,
                false,
                false,
            ),
            mk("tests/test_herm.py", ResourceLane::Hermetic, false, false),
        ];
        let mut history = TimingHistory::default();
        history
            .file_ms
            .insert("tests/test_pure_huge.py".into(), 50_000.0);
        history
            .file_ms
            .insert("tests/test_pure_small.py".into(), 10_000.0);
        history
            .file_ms
            .insert("tests/test_mixed_heavy.py".into(), 8_000.0);
        history
            .file_ms
            .insert("tests/test_mixed_light.py".into(), 2_000.0);
        history
            .file_ms
            .insert("tests/test_ord_heavy.py".into(), 500.0);
        history
            .file_ms
            .insert("tests/test_ord_light.py".into(), 50.0);
        history.file_ms.insert("tests/test_herm.py".into(), 100.0);

        let (mut queue, _, sqlite_units) =
            AffinityWorkQueue::build(&files, &history, 4, false, None, None);
        assert_eq!(sqlite_units, 6);
        let order: Vec<(&str, u8, bool)> = queue
            .sqlite_django
            .iter()
            .map(|u| {
                (
                    u.paths[0].as_str(),
                    u.django_db_order_tier(),
                    queue.unit_requires_proactive_clean_django_worker(u),
                )
            })
            .collect();
        assert_eq!(
            order,
            vec![
                ("tests/test_ord_heavy.py", 0, true),
                ("tests/test_ord_light.py", 0, true),
                ("tests/test_mixed_heavy.py", 1, true),
                ("tests/test_mixed_light.py", 1, true),
                ("tests/test_pure_huge.py", 2, false),
                ("tests/test_pure_small.py", 2, false),
            ]
        );
        assert!(!queue.unit_requires_proactive_clean_django_worker(&queue.hermetic[0]));
        assert!(queue.paths_likely_mixed_django_db(&["tests/test_mixed_heavy.py".into()]));
        assert!(!queue.paths_likely_mixed_django_db(&["tests/test_pure_huge.py".into()]));
        assert!(queue.paths_likely_mixed_django_db(&[
            "tests/test_ord_light.py".into(),
            "tests/test_pure_huge.py".into(),
        ]));

        // Clean worker warm sticky preference must never jump tiers (0 -> 1 -> 2).
        let warm_pure = HashSet::from(["tests/test_pure_huge.py".to_owned()]);
        assert_eq!(
            queue
                .pop_for_sticky(ResourceLane::SqliteDjango, &warm_pure)
                .unwrap()
                .paths,
            vec!["tests/test_ord_heavy.py"]
        );
        assert_eq!(
            queue
                .pop_for_sticky(ResourceLane::SqliteDjango, &warm_pure)
                .unwrap()
                .paths,
            vec!["tests/test_ord_light.py"]
        );
        assert_eq!(
            queue
                .pop_for_sticky(ResourceLane::SqliteDjango, &warm_pure)
                .unwrap()
                .paths,
            vec!["tests/test_mixed_heavy.py"]
        );
        assert_eq!(
            queue
                .pop_for_sticky(ResourceLane::SqliteDjango, &warm_pure)
                .unwrap()
                .paths,
            vec!["tests/test_mixed_light.py"]
        );
        assert_eq!(
            queue
                .pop_for_sticky(ResourceLane::SqliteDjango, &warm_pure)
                .unwrap()
                .paths,
            vec!["tests/test_pure_huge.py"]
        );
    }

    #[test]
    fn flushed_aware_pop_for_worker_fast_path_and_non_isolated_conftests() {
        let mk = |path: &str, lane: ResourceLane, tx: bool, mixed: bool| DiscoveredFile {
            rel_path: path.to_owned(),
            abs_path: PathBuf::from(path),
            lane,
            estimated_tests: 4,
            line_count: 40,
            has_module_fixture: false,
            has_transactional_django_db: tx,
            likely_mixed_django_db: mixed,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        let build_q = |files: &[DiscoveredFile],
                       history: &TimingHistory,
                       priority: Option<&BTreeSet<String>>,
                       with_non_isolated_conftest: bool| {
            let mut scopes = HashMap::new();
            if with_non_isolated_conftest {
                let root_dir = PathBuf::from("/repo/tests");
                let nested_dir = PathBuf::from("/repo/tests/nested");
                for f in files {
                    let is_nested = f.rel_path.contains("nested/");
                    scopes.insert(
                        f.rel_path.clone(),
                        FileConftestScope {
                            parent_dir: if is_nested {
                                nested_dir.clone()
                            } else {
                                root_dir.clone()
                            },
                            non_isolated_conftests: if is_nested {
                                BTreeSet::from([nested_dir.clone()])
                            } else {
                                BTreeSet::new()
                            },
                        },
                    );
                }
                // Ensure `has_non_isolated_conftests` is always true in the general-path pass.
                scopes.insert(
                    "tests/nested/_sentinel.py".into(),
                    FileConftestScope {
                        parent_dir: nested_dir.clone(),
                        non_isolated_conftests: BTreeSet::from([nested_dir]),
                    },
                );
            }
            let (q, _, _) =
                AffinityWorkQueue::build_with_nodeid_filters_priority_empty_and_conftests(
                    files,
                    history,
                    2,
                    false,
                    &BTreeMap::new(),
                    None,
                    priority,
                    None,
                    scopes,
                );
            assert_eq!(q.has_non_isolated_conftests, with_non_isolated_conftest);
            q
        };

        let empty_warm = HashSet::new();
        let empty_loaded = BTreeSet::new();

        for with_conftest in [false, true] {
            // 1) M <= C: flushed worker picks PureTx (2) while clean worker absorbs Mixed (1).
            let files = vec![
                mk(
                    "tests/test_mixed_1.py",
                    ResourceLane::SqliteDjango,
                    true,
                    true,
                ),
                mk(
                    "tests/test_pure_heavy.py",
                    ResourceLane::SqliteDjango,
                    true,
                    false,
                ),
                mk(
                    "tests/test_pure_light.py",
                    ResourceLane::SqliteDjango,
                    true,
                    false,
                ),
            ];
            let mut hist = TimingHistory::default();
            hist.file_ms.insert("tests/test_mixed_1.py".into(), 3000.0);
            hist.file_ms
                .insert("tests/test_pure_heavy.py".into(), 5000.0);
            hist.file_ms
                .insert("tests/test_pure_light.py".into(), 1000.0);

            let mut q = build_q(&files, &hist, None, with_conftest);
            q.register_worker_slot(0, ResourceLane::SqliteDjango, BTreeSet::new(), false, false);
            q.register_worker_slot(1, ResourceLane::SqliteDjango, BTreeSet::new(), false, true);

            // Flushed slot 1 sees M=1 <= C=1 (slot 0 clean) -> pops PureTx (2) with 0 recycles!
            let PopDecision::Run(u) = q.pop_for_worker(
                1,
                ResourceLane::SqliteDjango,
                &empty_warm,
                &empty_loaded,
                false,
                true,
            ) else {
                panic!("expected PureTx unit (with_conftest={with_conftest})");
            };
            assert_eq!(u.paths, vec!["tests/test_pure_heavy.py"]);

            // Clean slot 0 pops Mixed (1) and immediately marks itself flushed in active_worker_slots!
            let PopDecision::Run(u) = q.pop_for_worker(
                0,
                ResourceLane::SqliteDjango,
                &empty_warm,
                &empty_loaded,
                false,
                false,
            ) else {
                panic!("expected Mixed unit");
            };
            assert_eq!(u.paths, vec!["tests/test_mixed_1.py"]);
            assert!(q.active_worker_slots[&0].flushed_django_db);

            // 2) Clean worker popping Mixed marks itself spoken-for so flushed sibling picks excess Mixed!
            let files_excess = vec![
                mk(
                    "tests/test_mixed_1.py",
                    ResourceLane::SqliteDjango,
                    true,
                    true,
                ),
                mk(
                    "tests/test_mixed_2.py",
                    ResourceLane::SqliteDjango,
                    true,
                    true,
                ),
                mk(
                    "tests/test_pure_1.py",
                    ResourceLane::SqliteDjango,
                    true,
                    false,
                ),
            ];
            let mut hist_excess = TimingHistory::default();
            hist_excess
                .file_ms
                .insert("tests/test_mixed_1.py".into(), 4000.0);
            hist_excess
                .file_ms
                .insert("tests/test_mixed_2.py".into(), 3000.0);
            hist_excess
                .file_ms
                .insert("tests/test_pure_1.py".into(), 9000.0);

            let mut q2 = build_q(&files_excess, &hist_excess, None, with_conftest);
            q2.register_worker_slot(0, ResourceLane::SqliteDjango, BTreeSet::new(), false, false);
            q2.register_worker_slot(1, ResourceLane::SqliteDjango, BTreeSet::new(), false, true);

            // Clean slot 0 takes mixed_1 -> slot 0 becomes flushed in active_worker_slots.
            let PopDecision::Run(u0) = q2.pop_for_worker(
                0,
                ResourceLane::SqliteDjango,
                &empty_warm,
                &empty_loaded,
                false,
                false,
            ) else {
                panic!("expected mixed_1");
            };
            assert_eq!(u0.paths, vec!["tests/test_mixed_1.py"]);
            // Now M=1 (mixed_2) > C=0 (slot 0 already spoken-for!) -> flushed slot 1 pops mixed_2 early!
            let PopDecision::Run(u1) = q2.pop_for_worker(
                1,
                ResourceLane::SqliteDjango,
                &empty_warm,
                &empty_loaded,
                false,
                true,
            ) else {
                panic!("expected excess mixed_2");
            };
            assert_eq!(u1.paths, vec!["tests/test_mixed_2.py"]);

            // 3) Clean worker running Ordinary stays clean -> flushed sibling picks PureTx (0 recycles).
            let files_ord = vec![
                mk(
                    "tests/test_ord_1.py",
                    ResourceLane::SqliteDjango,
                    false,
                    false,
                ),
                mk(
                    "tests/test_mixed_1.py",
                    ResourceLane::SqliteDjango,
                    true,
                    true,
                ),
                mk(
                    "tests/test_pure_1.py",
                    ResourceLane::SqliteDjango,
                    true,
                    false,
                ),
            ];
            let mut q3 = build_q(&files_ord, &TimingHistory::default(), None, with_conftest);
            q3.register_worker_slot(0, ResourceLane::SqliteDjango, BTreeSet::new(), false, false);
            q3.register_worker_slot(1, ResourceLane::SqliteDjango, BTreeSet::new(), false, true);

            let PopDecision::Run(u0) = q3.pop_for_worker(
                0,
                ResourceLane::SqliteDjango,
                &empty_warm,
                &empty_loaded,
                false,
                false,
            ) else {
                panic!("expected ord_1");
            };
            assert_eq!(u0.paths, vec!["tests/test_ord_1.py"]);
            assert!(!q3.active_worker_slots[&0].flushed_django_db);
            // Flushed slot 1 sees slot 0 still clean (C=1 >= M=1) -> pops pure_1!
            let PopDecision::Run(u1) = q3.pop_for_worker(
                1,
                ResourceLane::SqliteDjango,
                &empty_warm,
                &empty_loaded,
                false,
                true,
            ) else {
                panic!("expected pure_1");
            };
            assert_eq!(u1.paths, vec!["tests/test_pure_1.py"]);

            // 4) Flushed SqliteDjango worker steals Hermetic when PureTx is empty before falling back to Mixed.
            let files_steal = vec![
                mk(
                    "tests/test_mixed_1.py",
                    ResourceLane::SqliteDjango,
                    true,
                    true,
                ),
                mk("tests/test_herm_1.py", ResourceLane::Hermetic, false, false),
            ];
            let mut q4 = build_q(&files_steal, &TimingHistory::default(), None, with_conftest);
            q4.register_worker_slot(0, ResourceLane::SqliteDjango, BTreeSet::new(), false, false);
            q4.register_worker_slot(1, ResourceLane::SqliteDjango, BTreeSet::new(), false, true);
            let PopDecision::Run(u) = q4.pop_for_worker(
                1,
                ResourceLane::SqliteDjango,
                &empty_warm,
                &empty_loaded,
                false,
                true,
            ) else {
                panic!("expected stolen hermetic unit");
            };
            assert_eq!(u.paths, vec!["tests/test_herm_1.py"]);
            // Now both PureTx and Hermetic are empty -> flushed worker falls back to Mixed (never idles).
            let PopDecision::Run(u) = q4.pop_for_worker(
                1,
                ResourceLane::SqliteDjango,
                &empty_warm,
                &empty_loaded,
                false,
                true,
            ) else {
                panic!("expected fallback mixed unit");
            };
            assert_eq!(u.paths, vec!["tests/test_mixed_1.py"]);

            // 5) Clean Hermetic worker stealing from sqlite_django picks Mixed before PureTx.
            let files_herm_steal = vec![
                mk(
                    "tests/test_mixed_1.py",
                    ResourceLane::SqliteDjango,
                    true,
                    true,
                ),
                mk(
                    "tests/test_pure_1.py",
                    ResourceLane::SqliteDjango,
                    true,
                    false,
                ),
            ];
            let mut q5 = build_q(
                &files_herm_steal,
                &TimingHistory::default(),
                None,
                with_conftest,
            );
            q5.register_worker_slot(0, ResourceLane::Hermetic, BTreeSet::new(), false, false);
            let PopDecision::Run(u) = q5.pop_for_worker(
                0,
                ResourceLane::Hermetic,
                &empty_warm,
                &empty_loaded,
                false,
                false,
            ) else {
                panic!("expected stolen mixed unit");
            };
            assert_eq!(u.paths, vec!["tests/test_mixed_1.py"]);

            // 6) `--ff` priority overrides flushed prefer_pure_tx.
            let prio = BTreeSet::from(["tests/test_mixed_1.py".to_owned()]);
            let mut q6 = build_q(&files, &hist, Some(&prio), with_conftest);
            q6.register_worker_slot(0, ResourceLane::SqliteDjango, BTreeSet::new(), false, false);
            q6.register_worker_slot(1, ResourceLane::SqliteDjango, BTreeSet::new(), false, true);
            let PopDecision::Run(u) = q6.pop_for_worker(
                1,
                ResourceLane::SqliteDjango,
                &empty_warm,
                &empty_loaded,
                false,
                true,
            ) else {
                panic!("expected priority mixed unit");
            };
            assert_eq!(u.paths, vec!["tests/test_mixed_1.py"]);

            // 7) Warm daemon (all workers flushed, C=0, ordinary > 0) pops Ordinary (front) immediately.
            let files_daemon = vec![
                mk(
                    "tests/test_ord_1.py",
                    ResourceLane::SqliteDjango,
                    false,
                    false,
                ),
                mk(
                    "tests/test_pure_1.py",
                    ResourceLane::SqliteDjango,
                    true,
                    false,
                ),
            ];
            let mut q7 = build_q(
                &files_daemon,
                &TimingHistory::default(),
                None,
                with_conftest,
            );
            q7.register_worker_slot(0, ResourceLane::SqliteDjango, BTreeSet::new(), false, true);
            let PopDecision::Run(u) = q7.pop_for_worker(
                0,
                ResourceLane::SqliteDjango,
                &empty_warm,
                &empty_loaded,
                false,
                true,
            ) else {
                panic!("expected ordinary unit on all-flushed warm daemon");
            };
            assert_eq!(u.paths, vec!["tests/test_ord_1.py"]);
        }
    }
}
