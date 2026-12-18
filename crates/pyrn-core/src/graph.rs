//! Symbol-aware dependency graph, impact analysis, and safety classification.
//!
//! Pure over `TreeSource` so the exact same engine executes:
//! 1. In-process inside host services or library embedders directly over in-memory trees (zero checkout).
//! 2. Locally via `pyrn-runner` and `pyrn-cli`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::OnceLock;
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::config::{ConftestPolicy, PyrnConfig, UnknownPathPolicy};
use crate::dynamic::{AggregatedDynamicDeps, DynamicTraceIndex, base_nodeid};
use crate::parser::{
    ChangedSymbols, DB_FIXTURES, DYN_MASK_AUDITED_IO, DYN_MASK_CONTENT_IO, DYN_MASK_EXEC,
    DYN_MASK_EXISTENCE_IO, DYN_MASK_IMPORT, DYN_MASK_PARSE_FALLBACK, GuardedReflectiveReexport,
    ParsedPyFile, SymbolKind, TYPE_EXPORT_TAINT_PREFIX, TYPE_REGISTRY_TAINT_PREFIX, TestNode,
    TypeRegistryKind, can_contain_registry, is_reflect_taint_reason, parse_python_file,
    parse_python_file_with_registry_scan,
};
use crate::receipt::ConfidenceTier;
use crate::tree::{
    DOMAIN_ENV_FP, DOMAIN_PROJECT_FP, DOMAIN_RAW_BLOB, TreeSource, blake3_domain_hex,
    normalize_rel_path,
};

mod fixture_scope;
mod passive_provider;
mod python_children;
mod removed_consumers;

/// Safety classification for content-addressed caching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum CacheSafety {
    /// Pure/hermetic or in-memory SQLite test whose inputs are completely captured by the closure hash.
    DeterministicCacheable,
    /// Deterministic conditional on explicit environment variable `(key, value)` hashes.
    EnvDependentCacheable { env_keys: Vec<String> },
    /// Impure/external/resource-owning test (configured `tainted_markers` / `tainted_fixtures`,
    /// network, or subprocess calls). NEVER served from cache; always executes when selected.
    TaintedAlwaysRun { reasons: Vec<String> },
}

impl CacheSafety {
    #[must_use]
    pub fn is_tainted(&self) -> bool {
        matches!(self, CacheSafety::TaintedAlwaysRun { .. })
    }
}

/// Typed dependency edge reason for explainability and auditability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    StaticImport,
    LazyImport,
    PackageInit,
    StringModuleRef,
    ConftestFile,
    ConftestTopImport,
    ConftestPlugin,
    FixtureDep,
    DjangoDbModels,
    DjangoDbMigrations,
    DjangoSettings,
    DjangoAdmin,
    DjangoUrlsTemplates,
    DjangoManagementCommand,
    RepoAssetLiteral,
    RepoAssetDirPrefix,
    DynamicTracePy,
    DynamicTraceAsset,
}

/// Symbol specificity on a dependency edge `caller -> target`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SymbolFilter {
    /// Whole module depended upon (`import M`, `from M import *`, `StringModuleRef`, etc.).
    All,
    /// Caller explicitly imports ONLY these named symbols (`from M import a, b`), plus preamble.
    Named(BTreeSet<String>),
    /// Caller only triggers import-time execution of `M`'s preamble (e.g. ancestor `PackageInit`
    /// when importing a sibling submodule, or `from pkg import submod`).
    PreambleOnly,
}

impl SymbolFilter {
    pub fn merge(&mut self, other: SymbolFilter) {
        let _ = self.merge_owned_changed(other);
    }

    pub(crate) fn merge_owned_changed(&mut self, other: SymbolFilter) -> bool {
        match (self, other) {
            (SymbolFilter::All, _) => false,
            (lhs, SymbolFilter::All) => {
                *lhs = SymbolFilter::All;
                true
            }
            (lhs @ SymbolFilter::PreambleOnly, rhs @ SymbolFilter::Named(_)) => {
                *lhs = rhs;
                true
            }
            (SymbolFilter::PreambleOnly, SymbolFilter::PreambleOnly)
            | (SymbolFilter::Named(_), SymbolFilter::PreambleOnly) => false,
            (SymbolFilter::Named(lhs), SymbolFilter::Named(rhs)) => {
                let mut changed = false;
                for name in rhs {
                    if lhs.insert(name) {
                        changed = true;
                    }
                }
                changed
            }
        }
    }
}

/// Compact owned bitset for fast O(V + E) SCC reachability and taint propagation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DenseBitSet {
    words: Vec<u64>,
}

impl DenseBitSet {
    fn new(num_bits: usize) -> Self {
        Self {
            words: vec![0u64; num_bits.div_ceil(64)],
        }
    }

    #[inline]
    fn set(&mut self, bit: usize) {
        self.words[bit >> 6] |= 1u64 << (bit & 63);
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    #[inline]
    fn or_assign(&mut self, other: &Self) {
        for (dst, &src) in self.words.iter_mut().zip(&other.words) {
            *dst |= src;
        }
    }

    #[inline]
    fn is_subset_of(&self, other: &Self) -> bool {
        self.words
            .iter()
            .zip(&other.words)
            .all(|(&a, &b)| (a & !b) == 0)
    }

    fn iter_ones(&self) -> impl Iterator<Item = usize> + '_ {
        self.words.iter().enumerate().flat_map(|(wi, &word)| {
            let mut w = word;
            let base = wi << 6;
            std::iter::from_fn(move || {
                if w == 0 {
                    None
                } else {
                    let tz = w.trailing_zeros() as usize;
                    w &= w - 1;
                    Some(base + tz)
                }
            })
        })
    }
}

/// Iterative Kosaraju SCC condensation returning `(sccs_bottom_up, state_to_scc)` so that every
/// cross-SCC directed edge `u -> v` satisfies `state_to_scc[v] < state_to_scc[u]` (sinks first).
fn compute_sccs_bottom_up(num_states: usize, adj: &[Vec<u32>]) -> (Vec<Vec<u32>>, Vec<u32>) {
    let mut rev_adj: Vec<Vec<u32>> = vec![Vec::new(); num_states];
    for (u, outs) in adj.iter().enumerate() {
        for &v in outs {
            rev_adj[v as usize].push(u as u32);
        }
    }

    let mut visited = vec![false; num_states];
    let mut finish_order: Vec<u32> = Vec::with_capacity(num_states);
    let mut dfs_stack: Vec<(u32, usize)> = Vec::new();
    for start in 0..num_states {
        if visited[start] {
            continue;
        }
        visited[start] = true;
        dfs_stack.push((start as u32, 0));
        while let Some((u, edge_idx)) = dfs_stack.last_mut() {
            let outs = &adj[*u as usize];
            if *edge_idx < outs.len() {
                let v = outs[*edge_idx];
                *edge_idx += 1;
                if !visited[v as usize] {
                    visited[v as usize] = true;
                    dfs_stack.push((v, 0));
                }
            } else {
                finish_order.push(*u);
                dfs_stack.pop();
            }
        }
    }

    let mut assigned = vec![false; num_states];
    let mut sccs: Vec<Vec<u32>> = Vec::new();
    let mut rev_stack: Vec<u32> = Vec::new();
    for &start in finish_order.iter().rev() {
        if assigned[start as usize] {
            continue;
        }
        assigned[start as usize] = true;
        rev_stack.push(start);
        let mut comp = Vec::new();
        while let Some(u) = rev_stack.pop() {
            comp.push(u);
            for &prev in &rev_adj[u as usize] {
                if !assigned[prev as usize] {
                    assigned[prev as usize] = true;
                    rev_stack.push(prev);
                }
            }
        }
        sccs.push(comp);
    }

    // Reverse source-to-sink order into sink-to-source (bottom-up) order.
    sccs.reverse();
    let mut state_to_scc = vec![0u32; num_states];
    for (scc_id, comp) in sccs.iter().enumerate() {
        for &u in comp {
            state_to_scc[u as usize] = scc_id as u32;
        }
    }
    (sccs, state_to_scc)
}

/// Reusable generation-stamped BFS scratch state avoiding repeated `O(V)` allocations.
struct FilterVisitScratch {
    epochs: Vec<u32>,
    slots: Vec<(bool, bool, SymbolFilter)>,
    epoch: u32,
    touched: Vec<u32>,
    queue: VecDeque<(u32, bool, SymbolFilter)>,
}

impl FilterVisitScratch {
    fn new(num_nodes: usize) -> Self {
        Self {
            epochs: vec![0u32; num_nodes],
            slots: vec![(false, false, SymbolFilter::PreambleOnly); num_nodes],
            epoch: 0,
            touched: Vec::new(),
            queue: VecDeque::new(),
        }
    }

    fn reset(&mut self) {
        for &nid in &self.touched {
            self.slots[nid as usize].2 = SymbolFilter::PreambleOnly;
        }
        self.touched.clear();
        self.queue.clear();
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.epochs.fill(0);
            self.epoch = 1;
        }
    }

    /// Merge `(next_restricted, want_expand, next_filter)` into `nid`, returning `true` iff
    /// `nid`'s merged expanded state changed and should be explored.
    fn merge_slot(
        &mut self,
        nid: u32,
        next_restricted: bool,
        want_expand: bool,
        next_filter: SymbolFilter,
    ) -> bool {
        let i = nid as usize;
        if self.epochs[i] != self.epoch {
            self.epochs[i] = self.epoch;
            self.touched.push(nid);
            self.slots[i] = (next_restricted, want_expand, next_filter);
            return want_expand;
        }
        let (prev_restricted, prev_expanded, prev_filter) = &mut self.slots[i];
        let mut changed = false;
        if want_expand && !*prev_expanded {
            *prev_expanded = true;
            changed = true;
        }
        if *prev_restricted && !next_restricted {
            *prev_restricted = false;
            if *prev_expanded {
                changed = true;
            }
        }
        if prev_filter.merge_owned_changed(next_filter) && *prev_expanded {
            changed = true;
        }
        changed
    }
}

/// Compact dense symbol filter encoded against a target node's [`DenseNodeSyms`] vocabulary.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum FastFilterOwned {
    PreambleOnly,
    Named(Vec<u64>),
    All,
}

/// Precomputed per-file dense integer symbol table and intra-file taint-dependency adjacency
/// so symbol-aware taint BFS performs pure bitwise integer operations with zero `String` clones.
struct DenseNodeSyms<'a> {
    sym_count: usize,
    word_count: usize,
    sym_to_id: HashMap<&'a str, u32>,
    all_only: bool,
    unresolved_ns: bool,
    eager_closed_words: Vec<u64>,
    sym_adj: Vec<Vec<u32>>,
    sym_taints: Vec<Option<DenseBitSet>>,
}

impl<'a> DenseNodeSyms<'a> {
    fn from_parsed(
        p: &'a ParsedPyFile,
        sym_taint_map: Option<&HashMap<&'a str, DenseBitSet>>,
    ) -> Self {
        let all_only = p.parse_fallback || p.defines_module_getattr;
        let unresolved_ns = p.uses_unresolved_namespace;
        if all_only {
            return Self {
                sym_count: 0,
                word_count: 0,
                sym_to_id: HashMap::new(),
                all_only: true,
                unresolved_ns,
                eager_closed_words: Vec::new(),
                sym_adj: Vec::new(),
                sym_taints: Vec::new(),
            };
        }
        let sym_count = p.symbols.len();
        let word_count = sym_count.div_ceil(64);
        let mut sym_to_id: HashMap<&'a str, u32> = HashMap::with_capacity(sym_count);
        let mut sym_taints: Vec<Option<DenseBitSet>> = Vec::with_capacity(sym_count);
        for (i, name) in p.symbols.keys().enumerate() {
            sym_to_id.insert(name.as_str(), i as u32);
            sym_taints.push(sym_taint_map.and_then(|m| m.get(name.as_str()).cloned()));
        }
        let mut sym_adj: Vec<Vec<u32>> = if unresolved_ns {
            Vec::new()
        } else {
            let mut adj = Vec::with_capacity(sym_count);
            for def in p.symbols.values() {
                let mut outs = Vec::new();
                for r in &def.taint_referenced_names {
                    if let Some(&tid) = sym_to_id.get(r.as_str()) {
                        outs.push(tid);
                    }
                }
                adj.push(outs);
            }
            adj
        };
        let mut out = Self {
            sym_count,
            word_count,
            sym_to_id,
            all_only: false,
            unresolved_ns,
            eager_closed_words: Vec::new(),
            sym_adj: std::mem::take(&mut sym_adj),
            sym_taints,
        };
        if !unresolved_ns && sym_count > 0 {
            let mut seed = vec![0u64; word_count];
            let mut any_eager = false;
            for pref in &p.eager_taint_referenced_names {
                if let Some(&sid) = out.sym_to_id.get(pref.as_str()) {
                    seed[(sid as usize) >> 6] |= 1u64 << (sid & 63);
                    any_eager = true;
                }
            }
            if any_eager {
                let mut closed = Vec::new();
                let mut stack = Vec::new();
                out.close_bits(&seed, false, &mut closed, &mut stack);
                out.eager_closed_words = closed;
            }
        }
        out
    }

    fn encode_filter(&self, filt: &SymbolFilter) -> FastFilterOwned {
        if self.all_only {
            return FastFilterOwned::All;
        }
        match filt {
            SymbolFilter::All => FastFilterOwned::All,
            SymbolFilter::PreambleOnly => FastFilterOwned::PreambleOnly,
            SymbolFilter::Named(names) => {
                if names.is_empty() {
                    return FastFilterOwned::PreambleOnly;
                }
                if self.unresolved_ns {
                    if names
                        .iter()
                        .all(|nm| self.sym_to_id.contains_key(nm.as_str()))
                    {
                        return FastFilterOwned::PreambleOnly;
                    }
                    return FastFilterOwned::All;
                }
                let mut words = vec![0u64; self.word_count];
                for nm in names {
                    let Some(&sid) = self.sym_to_id.get(nm.as_str()) else {
                        return FastFilterOwned::All;
                    };
                    words[(sid as usize) >> 6] |= 1u64 << (sid & 63);
                }
                FastFilterOwned::Named(words)
            }
        }
    }

    fn close_bits(
        &self,
        seed_words: &[u64],
        include_eager: bool,
        out_words: &mut Vec<u64>,
        stack: &mut Vec<u32>,
    ) {
        out_words.clear();
        out_words.resize(self.word_count, 0);
        stack.clear();
        if include_eager && !self.eager_closed_words.is_empty() {
            for (dst, &src) in out_words.iter_mut().zip(&self.eager_closed_words) {
                *dst |= src;
            }
        }
        for (wi, &word) in seed_words.iter().enumerate() {
            let mut newly = word & !out_words[wi];
            if newly != 0 {
                out_words[wi] |= newly;
                let base = (wi << 6) as u32;
                while newly != 0 {
                    let tz = newly.trailing_zeros();
                    stack.push(base + tz);
                    newly &= newly - 1;
                }
            }
        }
        while let Some(curr) = stack.pop() {
            for &nxt in &self.sym_adj[curr as usize] {
                let wi = (nxt as usize) >> 6;
                let mask = 1u64 << (nxt & 63);
                if (out_words[wi] & mask) == 0 {
                    out_words[wi] |= mask;
                    stack.push(nxt);
                }
            }
        }
    }

    fn fill_all_defined(&self, out_words: &mut Vec<u64>) {
        out_words.clear();
        out_words.resize(self.word_count, u64::MAX);
        let rem = self.sym_count & 63;
        if rem != 0
            && let Some(last) = out_words.last_mut()
        {
            *last = (1u64 << rem) - 1;
        }
    }
}

struct FastNonFixtureEdge {
    /// Pre-encoded `non_fixture_caller_symbols` mask (`Some(all_zeros)` when non-empty in AST but
    /// disjoint from caller's `symbols`, matching `ActiveSyms::is_disjoint`).
    caller_sym_mask: Option<Vec<u64>>,
    /// Precomputed `(target_sym_id, caller_local_sym_id)` pairs for exact import narrowing.
    narrow_pairs: Option<Vec<(u32, u32)>>,
    /// Pre-encoded target filter when caller is unrestricted or narrowing does not apply.
    unrestricted_filter: FastFilterOwned,
}

struct FastTaintEdge {
    next_id: u32,
    allows_restricted: bool,
    only_settings: bool,
    want_expand: bool,
    has_conftest_or_plugin_kind: bool,
    non_fixture: Option<FastNonFixtureEdge>,
}

const FAST_FILTER_PREAMBLE: u8 = 0;
const FAST_FILTER_NAMED: u8 = 1;
const FAST_FILTER_ALL: u8 = 2;

/// Generation-stamped, allocation-reusing BFS scratch state for static taint propagation.
/// Deduplicates queued node IDs via `in_queue` and skips shortcut-resolved nodes via `resolved`.
struct FastTaintScratch {
    epochs: Vec<u32>,
    in_queue: Vec<u32>,
    resolved: Vec<u32>,
    slot_restricted: Vec<bool>,
    slot_expanded: Vec<bool>,
    slot_kind: Vec<u8>,
    slot_words: Vec<Vec<u64>>,
    epoch: u32,
    touched: Vec<u32>,
    queue: VecDeque<u32>,
    active_words: Vec<u64>,
    sym_stack: Vec<u32>,
    tmp_next_words: Vec<u64>,
}

impl FastTaintScratch {
    fn new(num_nodes: usize) -> Self {
        Self {
            epochs: vec![0u32; num_nodes],
            in_queue: vec![0u32; num_nodes],
            resolved: vec![0u32; num_nodes],
            slot_restricted: vec![false; num_nodes],
            slot_expanded: vec![false; num_nodes],
            slot_kind: vec![FAST_FILTER_PREAMBLE; num_nodes],
            slot_words: vec![Vec::new(); num_nodes],
            epoch: 0,
            touched: Vec::new(),
            queue: VecDeque::new(),
            active_words: Vec::new(),
            sym_stack: Vec::new(),
            tmp_next_words: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.touched.clear();
        self.queue.clear();
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.epochs.fill(0);
            self.in_queue.fill(0);
            self.resolved.fill(0);
            self.epoch = 1;
        }
    }

    #[inline]
    fn merge_slot_raw(
        &mut self,
        nid: u32,
        next_restricted: bool,
        want_expand: bool,
        next_kind: u8,
        next_words: &[u64],
    ) -> bool {
        let eff_kind = if next_kind == FAST_FILTER_NAMED && next_words.iter().all(|&w| w == 0) {
            FAST_FILTER_PREAMBLE
        } else {
            next_kind
        };
        let i = nid as usize;
        if self.epochs[i] != self.epoch {
            self.epochs[i] = self.epoch;
            self.resolved[i] = 0;
            self.touched.push(nid);
            self.slot_restricted[i] = next_restricted;
            self.slot_expanded[i] = want_expand;
            self.slot_kind[i] = eff_kind;
            if eff_kind == FAST_FILTER_NAMED {
                self.slot_words[i].clear();
                self.slot_words[i].extend_from_slice(next_words);
            }
            return want_expand;
        }
        let mut changed = false;
        if want_expand && !self.slot_expanded[i] {
            self.slot_expanded[i] = true;
            changed = true;
        }
        if self.slot_restricted[i] && !next_restricted {
            self.slot_restricted[i] = false;
            if self.slot_expanded[i] {
                changed = true;
            }
        }
        let cur_kind = self.slot_kind[i];
        let filter_changed = match (cur_kind, eff_kind) {
            (FAST_FILTER_ALL, _) | (_, FAST_FILTER_PREAMBLE) => false,
            (_, FAST_FILTER_ALL) => {
                self.slot_kind[i] = FAST_FILTER_ALL;
                true
            }
            (FAST_FILTER_PREAMBLE, FAST_FILTER_NAMED) => {
                self.slot_kind[i] = FAST_FILTER_NAMED;
                self.slot_words[i].clear();
                self.slot_words[i].extend_from_slice(next_words);
                true
            }
            (FAST_FILTER_NAMED, FAST_FILTER_NAMED) => {
                let dst = &mut self.slot_words[i];
                if dst.len() < next_words.len() {
                    dst.resize(next_words.len(), 0);
                }
                let mut grew = false;
                for (d, &s) in dst.iter_mut().zip(next_words) {
                    if (s & !*d) != 0 {
                        *d |= s;
                        grew = true;
                    }
                }
                grew
            }
            _ => false,
        };
        if filter_changed && self.slot_expanded[i] {
            changed = true;
        }
        if changed {
            self.resolved[i] = 0;
        }
        changed
    }

    #[inline]
    fn merge_slot_owned(
        &mut self,
        nid: u32,
        next_restricted: bool,
        want_expand: bool,
        filt: &FastFilterOwned,
    ) -> bool {
        match filt {
            FastFilterOwned::PreambleOnly => {
                self.merge_slot_raw(nid, next_restricted, want_expand, FAST_FILTER_PREAMBLE, &[])
            }
            FastFilterOwned::All => {
                self.merge_slot_raw(nid, next_restricted, want_expand, FAST_FILTER_ALL, &[])
            }
            FastFilterOwned::Named(words) => {
                self.merge_slot_raw(nid, next_restricted, want_expand, FAST_FILTER_NAMED, words)
            }
        }
    }

    #[inline]
    fn push_unique(&mut self, nid: u32) {
        let i = nid as usize;
        if self.in_queue[i] != self.epoch {
            self.in_queue[i] = self.epoch;
            self.queue.push_back(nid);
        }
    }

    #[inline]
    fn mark_resolved(&mut self, nid: u32) {
        self.resolved[nid as usize] = self.epoch;
    }
}

/// Precomputed bitset tables and lazy deadlock-free `OnceLock` SCC memos for static taint evaluation.
struct StaticTaintMemo<'a> {
    vocab: Vec<String>,
    num_bits: usize,
    node_py: &'a [Option<&'a ParsedPyFile>],
    node_syms: Vec<Option<DenseNodeSyms<'a>>>,
    fast_adj: Vec<Vec<FastTaintEdge>>,
    can_affect_taint: Vec<bool>,
    node_mod_taints: Vec<Option<DenseBitSet>>,
    node_all_sym_taints: Vec<Option<DenseBitSet>>,
    node_preamble_taints: Vec<Option<DenseBitSet>>,
    /// Over-approximate SCC taint bitset per `(nid, restricted)` (`(nid << 1) | r`) over ALL
    /// outgoing edges (including conftest and non-exec asset edges) for exact early pruning.
    upper_bits: Vec<DenseBitSet>,
    /// Maps `nid -> compact pure-node index` (`u32::MAX` for memo-barrier or unreachable nodes).
    pure_index: Vec<u32>,
    /// True when `nid` is reachable via a `restricted` (`DjangoSettings`) path AND can reach
    /// a restricted-blocked edge (`!allows_restricted` or `ConftestFile`/`ConftestPlugin`) in
    /// `can_affect_taint`, so `restricted` upper-bound pruning must use the unrestricted bound.
    can_cross_restricted: Vec<bool>,
    /// State `(pure_idx << 1) | (restricted as usize)` -> lazily computed exact taint bitset for `All`.
    exact_all: Vec<std::sync::OnceLock<DenseBitSet>>,
    /// State `(pure_idx << 1) | (restricted as usize)` -> lazily computed exact taint bitset for `PreambleOnly`.
    exact_preamble: Vec<std::sync::OnceLock<DenseBitSet>>,
    /// State -> bottom-up SCC id (strictly decreasing order guarantees deadlock-free `OnceLock` init).
    state_to_scc: Vec<u32>,
}

/// Shared forward proof for selection and cache keys. A Python dependency can be both
/// executed through a symbol filter and observed as bytes through an asset edge.
/// Prefix used by internal virtual Django category hub nodes (`O(T + M)` representation).
pub const DJANGO_HUB_PREFIX: &str = "__pyrn_django_hub__:";

const HUB_DJANGO_MODELS: &str = "__pyrn_django_hub__:models";
const HUB_DJANGO_MIGRATIONS: &str = "__pyrn_django_hub__:migrations";
const HUB_DJANGO_SETTINGS: &str = "__pyrn_django_hub__:settings";
const HUB_DJANGO_BACKENDS: &str = "__pyrn_django_hub__:backends";
const HUB_DJANGO_ADMIN: &str = "__pyrn_django_hub__:admin";
const HUB_DJANGO_ADMIN_TEMPLATES: &str = "__pyrn_django_hub__:admin_templates";
const HUB_DJANGO_URLS_TEMPLATES: &str = "__pyrn_django_hub__:urls_templates";

/// Return `true` if `path` is an internal virtual Django category hub node rather than a
/// repository file path.
#[must_use]
pub fn is_virtual_hub_node(path: &str) -> bool {
    path.starts_with(DJANGO_HUB_PREFIX)
}

pub(crate) fn is_windows_platform_tag(platform_tag: &str) -> bool {
    platform_tag
        .trim()
        .to_ascii_lowercase()
        .starts_with("windows")
}

pub(crate) fn is_sandbox_managed_env_key_for_platform(key: &str, is_windows: bool) -> bool {
    if crate::parser::is_sandbox_managed_env_key(key) {
        return true;
    }
    is_windows && crate::parser::is_sandbox_managed_env_key(&key.to_ascii_uppercase())
}

// Trace exports record environment names, never the old values. A source
// diff alone cannot establish equality for these reads or for assets outside
// the indexed tree. Keep their consumers subject to the ordinary CAS gates.
fn needs_runtime_check(
    deps: &AggregatedDynamicDeps,
    raw_hashes: &BTreeMap<String, String>,
    verified_boot_absence: &BTreeSet<String>,
    windows: bool,
) -> bool {
    deps.call_monitoring_skipped
        || deps
            .env_vars_read
            .iter()
            .any(|key| !is_sandbox_managed_env_key_for_platform(key, windows))
        || deps
            .read_assets
            .iter()
            .chain(&deps.executed_py_files)
            .any(|path| !raw_hashes.contains_key(path))
        || !deps.boot_absent_assets.is_subset(verified_boot_absence)
        || deps.listed_dirs.iter().any(|dir| {
            !deps.finder_dirs.contains(dir) && !deps.metadata_inventory_dirs.contains(dir)
        })
        || deps.taint_reasons.iter().any(|reason| {
            reason.starts_with("dynamic:ctypes.")
                || matches!(
                    reason.as_str(),
                    "dynamic:external_file_read"
                        | "dynamic:symlink_read"
                        | "dynamic:environ_iter"
                        | "dynamic:environ_bytes"
                        | "dynamic:redacted_env_v1"
                )
        })
}

pub(crate) struct IndexedClosure {
    pub visited: Vec<Option<(bool, bool, SymbolFilter)>>,
    pub raw_source_flags: Vec<bool>,
    pub source_introspection: bool,
    pub has_unresolved_ns: bool,
}

// Present only when building a result cache key. Impact selection and
// ordinary graph queries keep the complete dynamic execution fallback.
#[derive(Clone, Copy)]
struct CacheDirectoryScope<'a> {
    inventories: Option<&'a BTreeMap<String, String>>,
    verified_finders: bool,
}

enum ClosureWalk {
    Unpruned,
    FallbackOnNamespace,
    FallbackOnSourceOrNamespace,
}

#[derive(Debug, Clone)]
pub(crate) struct NodeMeta {
    pub is_py: bool,
    pub is_hub: bool,
    pub is_pkg_init: bool,
    pub has_lookup_probe: bool,
    pub parse_fallback: bool,
    pub uses_source_introspection: bool,
    pub uses_unresolved_namespace: bool,
    pub can_exec_assets: bool,
    pub raw_hash: Option<String>,
    pub py_raw_hash: String,
    pub ast_hash: String,
    pub preamble_hash: String,
}

#[derive(Debug, Clone)]
struct CompiledEdge {
    next_id: u32,
    allows_restricted: bool,
    only_repo_asset: bool,
    finder_only: bool,
    has_asset_kind: bool,
    only_settings: bool,
    pure_import_kinds: bool,
    has_conftest_or_plugin_kind: bool,
    taint_pure_import_kinds: bool,
    symbols: SymbolFilter,
    caller_symbols: Option<BTreeSet<String>>,
    non_fixture_symbols: Option<SymbolFilter>,
    non_fixture_caller_symbols: Option<BTreeSet<String>>,
    local_bindings: BTreeMap<String, BTreeSet<String>>,
}

impl CompiledEdge {
    fn local_names_for<'a>(&'a self, orig: &'a str) -> Vec<&'a str> {
        match self.local_bindings.get(orig) {
            Some(set) if !set.is_empty() => set.iter().map(String::as_str).collect(),
            _ => vec![orig],
        }
    }
}

/// Metadata attached to a directed dependency edge `from -> to`.
#[derive(Debug, Clone)]
pub struct EdgeDetail {
    pub kinds: BTreeSet<EdgeKind>,
    pub symbols: SymbolFilter,
    /// Enclosing top-level symbols in `from` that perform this import (None if module-level/whole-file).
    /// Used for multi-hop symbol propagation: if `from::validate_settings` imports `to::validate_storage_configuration`,
    /// a change to `to::validate_storage_configuration` only affects `from::validate_settings`!
    pub caller_symbols: Option<BTreeSet<String>>,
    /// Mapping from original imported symbol name in `to` -> local bound symbol name(s) in `from`
    /// (preserves `from .a import foo as bar` alias bindings for sound symbol propagation & CAS duality).
    pub local_bindings: BTreeMap<String, BTreeSet<String>>,
    pub(crate) non_fixture_symbols: Option<SymbolFilter>,
    pub(crate) non_fixture_no_file_dyn_symbols: Option<SymbolFilter>,
    pub(crate) non_fixture_caller_symbols: Option<BTreeSet<String>>,
    /// Static asset provenance is separate from merged import and dynamic edges.
    asset_body_owner: Option<String>,
}

impl Default for EdgeDetail {
    fn default() -> Self {
        Self {
            kinds: BTreeSet::new(),
            symbols: SymbolFilter::PreambleOnly,
            caller_symbols: Some(BTreeSet::new()),
            local_bindings: BTreeMap::new(),
            non_fixture_symbols: None,
            non_fixture_no_file_dyn_symbols: None,
            non_fixture_caller_symbols: Some(BTreeSet::new()),
            asset_body_owner: None,
        }
    }
}

impl EdgeDetail {
    pub fn record(&mut self, kind: EdgeKind, filter: SymbolFilter, caller_sym: Option<&str>) {
        self.record_with_aliases(kind, filter, caller_sym, None);
    }

    pub fn record_with_aliases(
        &mut self,
        kind: EdgeKind,
        filter: SymbolFilter,
        caller_sym: Option<&str>,
        aliases: Option<&BTreeMap<String, Vec<String>>>,
    ) {
        if let SymbolFilter::Named(ref names) = filter {
            for orig in names {
                let entry = self.local_bindings.entry(orig.clone()).or_default();
                if let Some(alias_map) = aliases
                    && let Some(bound_list) = alias_map.get(orig)
                    && !bound_list.is_empty()
                {
                    for b in bound_list {
                        entry.insert(b.clone());
                    }
                } else {
                    entry.insert(orig.clone());
                }
            }
        }
        if !matches!(
            kind,
            EdgeKind::ConftestFile | EdgeKind::ConftestPlugin | EdgeKind::FixtureDep
        ) {
            match &mut self.non_fixture_symbols {
                None => self.non_fixture_symbols = Some(filter.clone()),
                Some(existing) => existing.merge(filter.clone()),
            }
            if !(kind == EdgeKind::DynamicTracePy && matches!(filter, SymbolFilter::All)) {
                match &mut self.non_fixture_no_file_dyn_symbols {
                    None => self.non_fixture_no_file_dyn_symbols = Some(filter.clone()),
                    Some(existing) => existing.merge(filter.clone()),
                }
            }
            match (&mut self.non_fixture_caller_symbols, caller_sym) {
                (Some(set), Some(sym)) => {
                    set.insert(sym.to_string());
                }
                (_, None) => {
                    self.non_fixture_caller_symbols = None;
                }
                (None, _) => {}
            }
        }
        let was_empty = self.kinds.is_empty();
        self.kinds.insert(kind);
        if was_empty {
            self.symbols = filter;
        } else {
            self.symbols.merge(filter);
        }
        match (&mut self.caller_symbols, caller_sym) {
            (Some(set), Some(sym)) => {
                set.insert(sym.to_string());
            }
            (_, None) => {
                self.caller_symbols = None;
            }
            (None, _) => {}
        }
    }

    /// Return the local bound symbol name(s) in `from` corresponding to original symbol `orig` in `to`.
    #[must_use]
    pub fn local_names_for<'a>(&'a self, orig: &'a str) -> Vec<&'a str> {
        match self.local_bindings.get(orig) {
            Some(set) if !set.is_empty() => set.iter().map(String::as_str).collect(),
            _ => vec![orig],
        }
    }
}

/// Changed file with optional symbol-level granularity (from AST diff of base vs candidate).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangedFileSpec {
    pub path: String,
    pub symbols: ChangedSymbols,
    /// True ONLY when an authoritative base comparison (e.g. `git diff --raw`) proves the path
    /// existed as a regular non-symlink file (`100644` or `100755`) and was modified in place with
    /// the exact same regular-file mode (never added, deleted, renamed, copied, type-changed,
    /// symlinked, or mode-changed). Defaults to `false` (fail-closed).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_content_only_regular_edit: bool,
    /// In-memory comparison of two passive providers with the same exports.
    /// Unknown bases and serialized change lists keep eager imports shared.
    #[serde(skip)]
    pub same_fixture_exports: bool,
}

impl ChangedFileSpec {
    #[must_use]
    pub fn all(path: impl Into<String>) -> Self {
        Self {
            path: normalize_rel_path(&path.into()),
            symbols: ChangedSymbols::All,
            is_content_only_regular_edit: false,
            same_fixture_exports: false,
        }
    }

    #[must_use]
    pub fn with_symbols(path: impl Into<String>, symbols: ChangedSymbols) -> Self {
        Self {
            path: normalize_rel_path(&path.into()),
            symbols,
            is_content_only_regular_edit: false,
            same_fixture_exports: false,
        }
    }

    #[must_use]
    pub fn deleted(path: impl Into<String>) -> Self {
        Self {
            path: normalize_rel_path(&path.into()),
            symbols: ChangedSymbols::Deleted,
            is_content_only_regular_edit: false,
            same_fixture_exports: false,
        }
    }

    #[must_use]
    pub fn with_content_only_regular_edit(mut self, value: bool) -> Self {
        self.is_content_only_regular_edit =
            value && !matches!(self.symbols, ChangedSymbols::Deleted);
        self
    }
}

const DYN_MASK_ALL_PY_NO_EXIST: u8 = DYN_MASK_PARSE_FALLBACK
    | DYN_MASK_IMPORT
    | DYN_MASK_EXEC
    | DYN_MASK_CONTENT_IO
    | DYN_MASK_AUDITED_IO;
const DYN_MASK_EXEC_NO_EXIST: u8 =
    DYN_MASK_PARSE_FALLBACK | DYN_MASK_EXEC | DYN_MASK_CONTENT_IO | DYN_MASK_AUDITED_IO;
const DYN_MASK_ASSET_IO_NO_EXIST: u8 =
    DYN_MASK_PARSE_FALLBACK | DYN_MASK_CONTENT_IO | DYN_MASK_AUDITED_IO;

#[derive(Debug, Clone, Default)]
struct DynamicMaskAnalysis {
    test_to_importers: BTreeMap<String, Vec<(String, u8)>>,
    source_reasons: BTreeMap<String, Vec<String>>,
    any_mask: u8,
}

impl DynamicMaskAnalysis {
    fn has_any(&self, required_mask: u8) -> bool {
        (self.any_mask & required_mask) != 0
    }
}

#[derive(Clone, Copy, Default)]
struct EffectiveDynamicFlags {
    mask: u8,
    mod_import: bool,
    mod_exec: bool,
    mod_content_io: bool,
    mod_audited_io: bool,
    mod_existence_io: bool,
}

fn effective_dynamic_flags(p: &ParsedPyFile) -> EffectiveDynamicFlags {
    if p.parse_fallback {
        return EffectiveDynamicFlags {
            mask: DYN_MASK_PARSE_FALLBACK | DYN_MASK_IMPORT | DYN_MASK_EXEC,
            mod_import: true,
            mod_exec: true,
            mod_content_io: false,
            mod_audited_io: false,
            mod_existence_io: false,
        };
    }
    let legacy_unclassified_io = p.uses_unresolvable_asset_io
        && !p.uses_unresolvable_content_asset_io
        && !p.uses_unresolvable_audited_asset_io
        && !p.uses_unresolvable_existence_asset_io
        && !p.uses_unresolvable_lexical_asset_io;
    let has_import = p.uses_unresolvable_dynamic_import;
    let has_exec = p.uses_dynamic_file_exec;
    let has_content_io = p.uses_unresolvable_content_asset_io || legacy_unclassified_io;
    let has_audited_io = p.uses_unresolvable_audited_asset_io;
    let has_existence_io = p.uses_unresolvable_existence_asset_io;

    let mut mask = 0u8;
    if has_import {
        mask |= DYN_MASK_IMPORT;
    }
    if has_exec {
        mask |= DYN_MASK_EXEC;
    }
    if has_content_io {
        mask |= DYN_MASK_CONTENT_IO;
    }
    if has_audited_io {
        mask |= DYN_MASK_AUDITED_IO;
    }
    if has_existence_io {
        mask |= DYN_MASK_EXISTENCE_IO;
    }
    EffectiveDynamicFlags {
        mask,
        mod_import: has_import && (p.module_dynamic_import || p.symbol_dynamic_import.is_empty()),
        mod_exec: has_exec && (p.module_dynamic_file_exec || p.symbol_dynamic_file_exec.is_empty()),
        mod_content_io: has_content_io
            && (legacy_unclassified_io
                || p.module_content_asset_io
                || p.symbol_content_asset_io.is_empty()),
        mod_audited_io: has_audited_io
            && (p.module_audited_asset_io || p.symbol_audited_asset_io.is_empty()),
        mod_existence_io: has_existence_io
            && (p.module_existence_asset_io || p.symbol_existence_asset_io.is_empty()),
    }
}

fn is_non_repo_file_runtime_taint(reason: &str) -> bool {
    reason == "dynamic:environ_iter"
}

fn is_pep578_audited_process_reason(reason: &str) -> bool {
    matches!(
        reason,
        "subprocess.run"
            | "subprocess.Popen"
            | "subprocess.call"
            | "subprocess.check_output"
            | "subprocess.check_call"
            | "Popen"
            | "os.popen"
            | "os.system"
            | "os.startfile"
            | "os.fork"
            | "os.forkpty"
            | "os.posix_spawn"
            | "os.posix_spawnp"
            | "pty.spawn"
            | "create_subprocess_exec"
            | "create_subprocess_shell"
            | "asyncio.create_subprocess_exec"
            | "asyncio.create_subprocess_shell"
    ) || reason.starts_with("os.exec")
        || reason.starts_with("os.spawn")
}

fn is_pure_pep578_process_exec(p: &ParsedPyFile) -> bool {
    if p.parse_fallback || !p.uses_dynamic_file_exec || p.dynamic_import_reasons.is_empty() {
        return false;
    }
    let mut saw_process = false;
    for r in &p.dynamic_import_reasons {
        if is_pep578_audited_process_reason(r) {
            saw_process = true;
        } else if r.starts_with("reflected_io:")
            || r.starts_with("module_registry:")
            || r.starts_with("eval_annotations:")
            || r.starts_with("importlib.")
            || r.starts_with("builtins.__import__")
            || r.starts_with("werkzeug.utils.import_string")
            || r.starts_with("pkgutil.")
            || r.ends_with(".from_object(<dynamic>)")
        {
            continue;
        } else {
            return false;
        }
    }
    saw_process
}

fn qual_contains_execution(scope: &str, executed: &str) -> bool {
    scope == executed
        || executed
            .strip_prefix(scope)
            .is_some_and(|suffix| suffix.starts_with('.'))
}

fn qual_matches_executed(entry: &str, executed_quals: &HashSet<&str>) -> bool {
    executed_quals
        .iter()
        .any(|qual| qual_contains_execution(entry, qual))
}

fn top_sym_of_qual(qual: &str) -> &str {
    qual.split('.').next().unwrap_or("")
}

fn module_reflective_escape_in_trace(
    file: &ParsedPyFile,
    trace: Option<&AggregatedDynamicDeps>,
) -> bool {
    file.module_escaped_dyn_reflect
        || file
            .guarded_reflective_reexports
            .iter()
            .any(|(&line, reexport)| {
                trace.is_none_or(|d| {
                    !d.verified_reexport_bindings
                        .contains(&reexport.witness(&file.rel_path, line))
                        || d.executed_symbols.contains(&format!(
                            "{}::{}",
                            reexport.provider_file, reexport.assignment.member
                        ))
                })
            })
}

fn dataclass_field_witness(file: &str, qualname: &str, lines: &BTreeSet<u32>) -> String {
    let mut witness = format!("{file}::{qualname}");
    for line in lines {
        witness.push('\0');
        witness.push_str(&line.to_string());
    }
    witness
}

fn type_export_witness(file: &ParsedPyFile, binding: &str) -> String {
    format!(
        "\0type-export:{}\0{binding}\0{}",
        file.rel_path, file.raw_hash
    )
}

fn verified_module_binding(
    file: &ParsedPyFile,
    reason: &str,
    trace: &AggregatedDynamicDeps,
) -> bool {
    if let Some(binding) = reason.strip_prefix(TYPE_EXPORT_TAINT_PREFIX) {
        // A version comparison alone says nothing about the live module.
        // Every case must have observed the function branch on these bytes.
        // Invoking that wrapper still requires ordinary reflective execution.
        return trace.verified_symbols
            && trace.verified_reflect_lines
            && file.guarded_type_exports.contains_key(binding)
            && trace
                .verified_reexport_bindings
                .contains(&type_export_witness(file, binding))
            && trace
                .executed_symbols
                .contains(&format!("{}::<module>", file.rel_path))
            && !trace
                .executed_symbols
                .contains(&format!("{}::{binding}", file.rel_path));
    }
    reason
        .strip_prefix(TYPE_REGISTRY_TAINT_PREFIX)
        .and_then(|binding| file.passive_type_registries.get(binding))
        .is_some_and(|registry| trace.verified_type_registries.contains(&registry.witness))
}

fn registry_binding_mentions(source: &[u8], binding: &str) -> usize {
    let ident_byte = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || !byte.is_ascii();
    let decoded = String::from_utf8_lossy(source);
    let bytes = decoded.as_bytes();
    decoded
        .match_indices(binding)
        .filter(|&(index, word)| {
            (index == 0 || !ident_byte(bytes[index - 1]))
                && !bytes
                    .get(index + word.len())
                    .is_some_and(|&byte| ident_byte(byte))
        })
        .count()
}

fn module_suffix<'a>(module: &'a str, root: &str) -> Option<&'a str> {
    module
        .strip_prefix(root)
        .filter(|suffix| suffix.is_empty() || suffix.starts_with('.'))
}

fn registry_namespace_value(importer: &ParsedPyFile, alias: &str, suffix: &str) -> bool {
    // Passing the package or owner as a value exposes the owner. Ordinary reads of its
    // other attributes leave the registry confined.
    let owner = format!("{alias}{suffix}");
    let exposure = &importer.type_registry_exposures;
    exposure
        .namespace_values
        .iter()
        .any(|read| module_suffix(&owner, read).is_some())
        || exposure.namespace_receivers.iter().any(|read| {
            module_suffix(&owner, read).is_some() || module_suffix(read, &owner).is_some()
        })
}

fn import_exposes_registry(
    importer: &ParsedPyFile,
    import: &crate::parser::ImportRef,
    current_module: &str,
    owner: &str,
    module: &str,
    module_to_all_paths: &BTreeMap<String, Vec<String>>,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> bool {
    let importer_path = &importer.rel_path;
    let is_package = importer_path == "__init__.py" || importer_path.ends_with("/__init__.py");
    let base = if import.level > 0 {
        resolve_relative_module(
            current_module,
            is_package,
            import.level,
            import.module.as_deref(),
        )
    } else {
        import.module.clone()
    };
    if import.is_wildcard {
        return base
            .as_ref()
            .is_some_and(|base| module_suffix(module, base).is_some())
            || resolve_import_targets_with_symbols(
                import,
                importer_path,
                current_module,
                is_package,
                module_to_all_paths,
                py_files,
            )
            .iter()
            .any(|(file, _)| file == owner);
    }
    import.names.iter().any(|name| {
        let head = name.split('.').next().unwrap_or(name);
        let escapes = |alias, root: &str| {
            module_suffix(module, root)
                .is_some_and(|suffix| registry_namespace_value(importer, alias, suffix))
        };
        let canonical = if let Some(base) = &base {
            if base == module
                && matches!(
                    name.as_str(),
                    "__dict__" | "__getattribute__" | "__getattr__"
                )
            {
                return true;
            }
            format!("{base}.{name}")
        } else if resolve_sibling_bare_module(importer_path, name, py_files).as_deref()
            == Some(owner)
        {
            module.to_owned()
        } else {
            name.clone()
        };
        let aliases = import.aliases.get(name);
        let inspected = |name| {
            importer
                .type_registry_exposures
                .namespace_receivers
                .contains(name)
        };
        let escaped_alias =
            aliases.is_some_and(|aliases| aliases.iter().any(|alias| escapes(alias, &canonical)));
        let binding_root = if import.is_whole_module && canonical == *name {
            head
        } else {
            &canonical
        };
        // A mixed import can bind both the original name and one or more aliases.
        escaped_alias
            || escapes(head, binding_root)
            || (base.as_deref() == Some(module)
                && (inspected(name)
                    || aliases.is_some_and(|aliases| aliases.iter().any(inspected))))
    })
}

fn retain_unexposed_type_registries(
    tree: &dyn TreeSource,
    py_files: &mut BTreeMap<String, ParsedPyFile>,
    path_to_module: &BTreeMap<String, String>,
    module_to_all_paths: &BTreeMap<String, Vec<String>>,
) {
    let mut allowed_mentions = BTreeMap::<String, usize>::new();
    for parsed in py_files.values() {
        for (name, registry) in &parsed.passive_type_registries {
            *allowed_mentions.entry(name.clone()).or_default() += 1 + registry.consumers.len();
        }
    }
    if allowed_mentions.is_empty() {
        return;
    }
    let sources = tree
        .paths()
        .iter()
        .filter(|path| path.ends_with(".py") || path.ends_with(".pyi"));
    // Source-visible exit hooks can outlive the worker's line callbacks.
    // Missing constructor events during shutdown do not establish confinement.
    if tree.paths().iter().any(|path| {
        path.ends_with(".pyw") || (path.ends_with(".py") && !py_files.contains_key(path))
    }) || py_files
        .values()
        .any(|file| file.parse_fallback || file.type_registry_exposures.shutdown_or_gc_hook)
    {
        allowed_mentions.clear();
    } else {
        allowed_mentions.retain(|binding, allowed| {
            !py_files.values().any(|file| {
                file.type_registry_exposures
                    .transformed_names
                    .contains(binding)
            }) && sources
                .clone()
                .filter_map(|path| tree.get(path))
                .map(|source| registry_binding_mentions(source, binding))
                .sum::<usize>()
                == *allowed
        });
    }

    let mut exposed = BTreeSet::new();
    for (owner, parsed) in py_files.iter().filter(|(_, parsed)| {
        parsed
            .passive_type_registries
            .keys()
            .any(|name| allowed_mentions.contains_key(name))
    }) {
        let Some(module) = path_to_module.get(owner) else {
            exposed.insert(owner.clone());
            continue;
        };
        if parsed.defines_module_getattr
            || parsed.type_registry_exposures.current_namespace
            || module_to_all_paths
                .get(module)
                .is_none_or(|paths| paths.len() != 1 || paths.first() != Some(owner))
            || py_files.iter().any(|(rel, importer)| {
                importer.string_module_refs.contains(module)
                    || importer
                        .explicit_module_refs
                        .iter()
                        .any(|(name, _)| name.split(':').next() == Some(module.as_str()))
                    || importer.imports.iter().any(|import| {
                        import_exposes_registry(
                            importer,
                            import,
                            path_to_module.get(rel).map_or("", String::as_str),
                            owner,
                            module,
                            module_to_all_paths,
                            py_files,
                        )
                    })
            })
        {
            exposed.insert(owner.clone());
        }
    }
    for (path, parsed) in py_files.iter_mut() {
        parsed.passive_type_registries.retain(|name, registry| {
            if exposed.contains(path) || !allowed_mentions.contains_key(name) {
                return false;
            }
            let identity = format!("{path}\0{name}\0{}", parsed.raw_hash);
            registry.witness = blake3_domain_hex("pyrn-type-registry-v1", identity.as_bytes());
            true
        });
    }
}

/// A directory returned by a module-level helper can escape through an import
/// even when every local call is a literal read. Only narrow isolated tests.
fn narrow_module_path_reads(
    files: &mut BTreeMap<String, ParsedPyFile>,
    paths: &[String],
    project: &PyrnConfig,
    dynamic: Option<&DynamicTraceIndex>,
) {
    let mut candidates = BTreeMap::new();
    for (path, file) in files.iter_mut() {
        if let Some(reads) = file.module_path_reads.take() {
            candidates.insert(path.clone(), reads);
        }
    }
    if candidates.is_empty()
        // External pytest hooks can call helpers through item.module without
        // importing the collected module or leaving an in-tree reference.
        || project.implicit_fixture_requests
        || !project.package_dir_aliases.is_empty()
        || paths.iter().any(|p| {
            p.ends_with(".pyw")
                || (p.ends_with(".py") && !files.contains_key(p))
                || p.split('/').any(|part| {
                    part.split('.')
                        .next()
                        .is_some_and(|stem| stem.eq_ignore_ascii_case("pathlib"))
                })
        })
    {
        return;
    }
    // Check unresolved and filtered imports too, including fixture-local imports
    // that may have no ordinary graph edge. A bare sibling import is sufficient.
    let mut exposed = HashSet::new();
    for file in files.values() {
        if file.parse_fallback
            || file.uses_unresolvable_dynamic_import
            || file.uses_dynamic_file_exec
            || file.uses_unresolved_namespace
            || !file.pkgutil_package_refs.is_empty()
            // Plugins, hooks and request objects can reach a collected module without an import.
            || !file.pytest_plugins.is_empty()
            || !file.hook_symbols.is_empty()
            || file.fixtures.iter().any(|fixture| fixture.params.iter().any(|p| p == "request"))
        {
            return;
        }
        let mut expose = |name: &str| {
            exposed.extend(name.split(['.', ':']).map(str::to_ascii_lowercase));
        };
        for import in file.imports.iter().chain(&file.type_checking_imports) {
            if import.is_wildcard {
                return;
            }
            for name in import.module.iter().chain(&import.names) {
                expose(name);
            }
        }
        for name in file
            .string_module_refs
            .iter()
            .chain(file.explicit_module_refs.iter().map(|(name, _)| name))
        {
            expose(name);
        }
    }
    if let Some(index) = dynamic {
        for (test, deps) in &index.by_test_file {
            for path in &deps.executed_py_files {
                if path != test {
                    candidates.remove(path);
                }
            }
        }
    }
    for (path, reads) in candidates {
        let Some(stem) = path
            .rsplit('/')
            .next()
            .and_then(|name| name.strip_suffix(".py"))
        else {
            continue;
        };
        // A reference to a parent package can expose the collected child module.
        if !crate::parser::is_valid_py_ident(stem)
            || matches!(stem, "__init__" | "conftest")
            || exposed.contains(&stem.to_ascii_lowercase())
            || parent_dir(&path)
                .split('/')
                .any(|part| exposed.contains(&part.to_ascii_lowercase()))
        {
            continue;
        }
        let file = files.get_mut(&path).expect("parsed helper owner");
        let mut assets = std::mem::take(&mut file.asset_path_refs)
            .into_iter()
            .collect::<BTreeSet<_>>();
        assets.remove(&reads.directory);
        let prefix = format!("{}/", reads.directory);
        let mut owners = BTreeMap::new();
        for leaf in &reads.leaves {
            // Replace the suffix-only literal from the / expression as well.
            if let Some(suffix) = leaf.strip_prefix(&prefix) {
                assets.remove(suffix);
                if let Some(owner) = file.asset_body_owners.remove(suffix) {
                    owners.insert(leaf.clone(), owner);
                }
            }
        }
        assets.extend(reads.leaves);
        file.asset_body_owners.extend(owners);
        file.asset_path_refs = assets.into_iter().collect();
    }
}

fn trace_verified_dataclass_fields(
    file: &ParsedPyFile,
    scope: &str,
    trace: Option<&AggregatedDynamicDeps>,
) -> bool {
    trace.is_some_and(|trace| {
        file.dataclass_field_read_lines
            .get(scope)
            .is_some_and(|lines| {
                trace
                    .verified_dataclass_field_reads
                    .contains(&dataclass_field_witness(&file.rel_path, scope, lines))
            })
    })
}

fn executed_symbol_has_escape(
    qual: &str,
    module_escape: bool,
    symbol_escapes: &BTreeSet<String>,
    function_escapes: Option<&BTreeSet<String>>,
) -> bool {
    if let Some(function_escapes) = function_escapes.filter(|scopes| !scopes.is_empty()) {
        // A class body and its methods have distinct monitoring qualnames.
        return function_escapes
            .iter()
            .any(|scope| qual_contains_execution(scope, qual));
    }
    let top = top_sym_of_qual(qual);
    if top.is_empty() || top.starts_with('<') {
        module_escape
    } else {
        symbol_escapes.contains(top)
    }
}

fn dynamic_source_reasons(parsed: &ParsedPyFile) -> Vec<String> {
    let mut reasons = parsed.dynamic_import_reasons.clone();
    if reasons.is_empty() {
        if parsed.parse_fallback {
            reasons.push("parse_fallback".to_string());
        } else if parsed.uses_dynamic_file_exec {
            reasons.push("dynamic_file_exec".to_string());
        } else if parsed.uses_unresolvable_asset_io {
            reasons.push("unresolvable_asset_io".to_string());
        } else {
            reasons.push("dynamic_import".to_string());
        }
    }
    reasons
}

/// Configuration for building the dependency graph and computing impact.
#[derive(Debug, Clone)]
pub struct GraphConfig {
    pub project: PyrnConfig,
    pub conftest_policy: ConftestPolicy,
    pub unknown_path_policy: UnknownPathPolicy,
    pub symbol_level_tia: bool,
    pub platform_tag: String,
    pub python_version: String,
    pub django_settings_module: String,
    /// When `true` (set by [`GraphConfig::from_project`]), `self.project` is already resolved
    /// (e.g. from authoritative `base_tree`, `-c custom.ini`, or `-o` CLI overrides) and
    /// `DependencyGraph::build` preserves it verbatim without merging `PyrnConfig::from_tree`.
    pub project_resolved: bool,
    /// Optional trusted Helm chart root directories derived from `base_tree` so candidate PRs
    /// cannot drop Django template edges by injecting a new `Chart.yaml` beside `templates/`.
    pub trusted_helm_chart_roots: Option<BTreeSet<String>>,
    /// When `true` (set from authoritative `base_tree`), forces Django project detection on so
    /// candidate PRs cannot disable Django semantic edges by deleting `manage.py`.
    pub trusted_is_django_project: bool,
}

impl Default for GraphConfig {
    fn default() -> Self {
        let project = PyrnConfig::default();
        Self {
            conftest_policy: project.conftest_policy,
            unknown_path_policy: project.unknown_path_policy,
            symbol_level_tia: project.symbol_level_tia,
            project,
            platform_tag: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            python_version: "3.12".to_string(),
            django_settings_module: "default".to_string(),
            project_resolved: false,
            trusted_helm_chart_roots: None,
            trusted_is_django_project: false,
        }
    }
}

impl GraphConfig {
    /// Build a `GraphConfig` inheriting defaults from a loaded `PyrnConfig`.
    #[must_use]
    pub fn from_project(project: PyrnConfig) -> Self {
        let django_settings_module = project
            .django_settings_module
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "default")
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| "default".to_string());
        Self {
            conftest_policy: project.conftest_policy,
            unknown_path_policy: project.unknown_path_policy,
            symbol_level_tia: project.symbol_level_tia,
            project,
            django_settings_module,
            project_resolved: true,
            ..Self::default()
        }
    }

    /// Enforce confidence-tier soundness invariants:
    /// - `StrictImpacted`: uses configured conftest policy, AST hashing, and symbol-level TIA.
    /// - `TransitiveImpacted` / `FullVerified`: forces `StrictAllImports`, disables symbol filtering,
    ///   and forces raw file hashing.
    #[must_use]
    pub fn effective_for_tier(mut self, tier: ConfidenceTier) -> (Self, bool) {
        match tier {
            ConfidenceTier::StrictImpacted => (self, false),
            ConfidenceTier::TransitiveImpacted | ConfidenceTier::FullVerified => {
                self.conftest_policy = ConftestPolicy::StrictAllImports;
                self.symbol_level_tia = false;
                (self, true)
            }
        }
    }
}

/// Timing breakdown for benchmarking Rust TIA speed.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BuildTimings {
    pub total_files_indexed: usize,
    pub py_files_parsed: usize,
    pub py_parse_fallbacks: usize,
    pub test_files: usize,
    pub test_nodes: usize,
    pub parse_and_hash_ms: f64,
    pub graph_build_ms: f64,
    pub total_ms: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetadataRootDependency {
    VerifiedAbsent,
    Unverified,
    Broad,
}

#[derive(Debug, Clone)]
struct MetadataInventoryDependency {
    dirs: BTreeSet<String>,
    symbol_paths: BTreeSet<String>,
}

// Reflection line events also include operations such as unaudited stat
// calls. Only a known evaluation site can corroborate an inventory while
// its own test remains ineligible for reuse.
fn inventory_evaluation_site(reason: &str, files: &BTreeMap<String, ParsedPyFile>) -> bool {
    let Some((path, symbol)) = reason
        .strip_prefix("dynamic:reflect_line:")
        .and_then(|key| key.split_once("::"))
    else {
        return false;
    };
    files.get(path).is_some_and(|py| {
        !py.parse_fallback
            && py
                .symbol_reflect_lines
                .get(symbol)
                .is_some_and(|lines| !lines.is_empty())
            && py.symbols.get(symbol).is_some_and(
                |def| matches!(def.taint_reasons.as_slice(), [tag] if tag == "call:reflect.eval"),
            )
    })
}

/// Full compiled repository dependency graph and BLAKE3 index.
#[derive(Debug, Clone)]
pub struct DependencyGraph {
    pub config: GraphConfig,
    pub timings: BuildTimings,
    /// `rel_path -> raw BLAKE3 hex` for every indexed file (Python + non-Python assets).
    pub raw_hashes: BTreeMap<String, String>,
    /// Parsed Python file metadata (including per-symbol AST tables).
    pub py_files: BTreeMap<String, ParsedPyFile>,
    /// Dotted Python module name -> `rel_path` (`myapp.admin` -> `src/myapp/admin.py`).
    pub module_to_path: BTreeMap<String, String>,
    /// All candidate `rel_path`s per dotted module name ordered by `source_roots` priority.
    pub(crate) module_to_all_paths: BTreeMap<String, Vec<String>>,
    /// `rel_path` -> dotted Python module name.
    pub path_to_module: BTreeMap<String, String>,
    /// Forward file-to-file dependencies with edge kinds and symbol specificity.
    pub forward_deps: BTreeMap<String, BTreeMap<String, EdgeDetail>>,
    /// Reverse dependencies: `dep_file -> BTreeSet<dependent_file>`.
    pub reverse_deps: BTreeMap<String, BTreeSet<String>>,
    /// Directory-prefix asset subscriptions: `dir_prefix -> BTreeSet<test_file>`.
    pub dir_watchers: BTreeMap<String, BTreeSet<String>>,
    metadata_root_files: BTreeMap<String, MetadataRootDependency>,
    metadata_inventory_files: BTreeMap<String, MetadataInventoryDependency>,
    /// All discovered test nodes.
    pub tests: Vec<TestNode>,
    /// Test file -> indices into `self.tests`.
    pub tests_by_file: BTreeMap<String, Vec<usize>>,
    /// Safety classification per test node (parallel to `self.tests`).
    pub test_safety: Vec<CacheSafety>,
    test_deferred_fixture_teardown: Vec<bool>,
    pub(crate) test_boot_absent_assets: BTreeMap<String, Vec<String>>,
    /// File -> isolated fixture provider or leaf asset -> indices of proven non-consumers.
    pub(crate) case_leaf_exclusions: BTreeMap<String, BTreeMap<String, BTreeSet<usize>>>,
    passive_providers: BTreeMap<String, passive_provider::Proof>,
    pub(crate) test_reads_interpreter_prefix: Vec<bool>,
    /// Initializers observed only entering module code in each verified test file.
    initializer_preamble_traces: BTreeMap<String, BTreeSet<String>>,
    /// Environment fingerprint (64-hex BLAKE3 of platform + python + lockfile + settings).
    pub env_fingerprint: String,
    pub(crate) workspace: Option<crate::workspace::Workspace>,
    /// Project fingerprint (64-hex BLAKE3 of project identity + package roots).
    pub project_fingerprint: String,
    /// Files whose modification triggers conservative full-suite invalidation.
    pub global_trigger_files: BTreeSet<String>,
    /// Dynamic trace files merged (if any).
    pub has_dynamic_traces: bool,
    /// Per-file dynamic duration hints (ms) if dynamic traces or CSV loaded.
    pub file_durations_ms: BTreeMap<String, f64>,
    /// All dynamically traced `executed_py_files` & `read_assets` mapped to the test files that
    /// accessed them (retained even if the target file is absent from `candidate_tree`).
    pub(crate) dynamic_file_refs: BTreeMap<String, BTreeSet<String>>,
    /// Test files observed launching children whose repository reads cannot be traced.
    subprocess_test_files: BTreeSet<String>,
    /// Test files whose dynamic trace skipped or suspended `CALL` monitoring, so third-party
    /// metadata probes (`os.stat`/`Path.exists`) may have been missed.
    call_monitoring_skipped_files: BTreeSet<String>,
    /// Traced inputs with no corresponding entry in a source-only diff.
    unversioned_input_files: BTreeSet<String>,
    /// Effective Python source roots detected/configured for this graph.
    pub(crate) source_roots: Vec<String>,
    /// Python modules imported strictly inside `if TYPE_CHECKING:` blocks with zero runtime edges.
    pub(crate) type_checking_only_files: BTreeSet<String>,
    /// True when Django usage is detected in this repository (gates Django semantic heuristics).
    pub is_django_project: bool,
    /// Repository-relative chart root directories containing `Chart.yaml`/`Chart.yml` (Helm charts).
    pub(crate) helm_chart_roots: BTreeSet<String>,
    /// Test file -> execution-reachable files with unbounded reflective namespace access.
    unresolved_namespace_test_files: BTreeMap<String, BTreeSet<String>>,
    /// Test files using Django database fixtures/markers (`@pytest.mark.django_db`, `db`, etc.).
    django_db_test_files: BTreeSet<String>,
    django_admin_test_files: BTreeSet<String>,
    django_urls_test_files: BTreeSet<String>,
    django_settings_test_files: BTreeSet<String>,
    /// Target paths with at least one incoming `RepoAssetLiteral`/`RepoAssetDirPrefix`/`DynamicTraceAsset` edge.
    has_asset_incoming: BTreeSet<String>,
    /// Test files that can reach at least one `uses_source_introspection` module via non-terminal edges.
    potential_source_introspection_test_files: BTreeSet<String>,
    /// Precomputed file-level (and trace-discharged when verified `--trace-in` is provided)
    /// dynamic import / dynamic file-exec / non-lexical asset-IO bitmasks per test file.
    dynamic_mask_analysis: DynamicMaskAnalysis,
    /// Lazily computed `StrictImpacted` symbol-scoped refinement of `dynamic_mask_analysis`.
    strict_dynamic_mask_analysis: OnceLock<DynamicMaskAnalysis>,
    /// Lexicographically sorted node universe (`0..node_names.len()`) for allocation-free closures.
    pub(crate) node_names: Vec<String>,
    /// Fast `node_name -> u32` lookup table.
    pub(crate) node_index: HashMap<String, u32>,
    /// Dense per-node metadata & pre-extracted hashes aligned with `node_names`.
    pub(crate) node_meta: Vec<NodeMeta>,
    /// Compiled integer forward adjacency list aligned with `node_names`.
    fwd_adj: Vec<Vec<CompiledEdge>>,
    /// Precomputed multi-source reachability from `tests_by_file` (`O(1)` `has_reachable_test`).
    test_reachable: Vec<bool>,
    /// Transitive `(file_path, class_name)` ancestor closure per class for class-owned fixture scoping.
    class_ancestors: ClassAncestorMap,
}

type ClassAncestorMap = BTreeMap<(String, String), BTreeSet<(String, String)>>;

fn class_has_shared_lifecycle_hook(
    file_path: &str,
    class_name: &str,
    py_files: &BTreeMap<String, ParsedPyFile>,
    class_ancestors: &ClassAncestorMap,
) -> bool {
    let direct = py_files.get(file_path).is_some_and(|p| {
        p.classes
            .iter()
            .any(|c| c.name == class_name && c.has_shared_class_hook)
    });
    if direct {
        return true;
    }
    class_ancestors
        .get(&(file_path.to_owned(), class_name.to_owned()))
        .is_some_and(|ancestors| {
            ancestors.iter().any(|(base_file, base_cls)| {
                py_files.get(base_file).is_some_and(|p| {
                    p.classes
                        .iter()
                        .any(|c| c.name == *base_cls && c.has_shared_class_hook)
                })
            })
        })
}

fn has_in_repo_fixture_binding(parsed: &ParsedPyFile, name: &str) -> bool {
    if let Some(sym) = parsed.symbols.get(name)
        && !matches!(
            sym.kind,
            SymbolKind::ImportedName | SymbolKind::StdlibImport
        )
    {
        return true;
    }
    if parsed.conditional_symbol_taint_reasons.contains_key(name) {
        return true;
    }
    if parsed.top_level_runtime_bound_names.contains(name) {
        let is_import_only = parsed.imports.iter().any(|imp| {
            !imp.is_local
                && imp.names.iter().any(|orig| {
                    if let Some(aliases) = imp.aliases.get(orig)
                        && !aliases.is_empty()
                    {
                        aliases.iter().any(|a| a == name)
                    } else if imp.is_whole_module {
                        orig.split('.').next() == Some(name)
                    } else {
                        orig == name
                    }
                })
        });
        return !is_import_only;
    }
    false
}

fn resolve_from_import_symbol_aliases(
    src_py: &ParsedPyFile,
    src_path: &str,
    src_mod: &str,
    src_is_pkg_init: bool,
    local_name: &str,
    module_to_all_paths: &BTreeMap<String, Vec<String>>,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for imp in &src_py.imports {
        if imp.is_local || imp.is_whole_module {
            continue;
        }
        let mut matched_origs: Vec<&str> = Vec::new();
        for orig in &imp.names {
            if orig == "*" {
                matched_origs.push(local_name);
            } else if let Some(aliases) = imp.aliases.get(orig)
                && !aliases.is_empty()
            {
                if aliases.iter().any(|a| a == local_name) {
                    matched_origs.push(orig.as_str());
                }
            } else if orig == local_name {
                matched_origs.push(orig.as_str());
            }
        }
        if matched_origs.is_empty() {
            continue;
        }
        let targets = resolve_import_targets_with_symbols(
            imp,
            src_path,
            src_mod,
            src_is_pkg_init,
            module_to_all_paths,
            py_files,
        );
        for (tgt_path, _) in targets {
            for orig in &matched_origs {
                out.push((tgt_path.clone(), (*orig).to_owned()));
            }
        }
    }
    out
}

fn fixture_applies_to_test(
    fx_file: &str,
    fx_owner_class: Option<&str>,
    test_file: &str,
    test_class: Option<&str>,
    class_ancestors: &ClassAncestorMap,
) -> bool {
    let Some(owner_cls) = fx_owner_class else {
        return true;
    };
    let Some(t_cls) = test_class else {
        return false;
    };
    (fx_file == test_file && owner_cls == t_cls)
        || class_ancestors
            .get(&(test_file.to_owned(), t_cls.to_owned()))
            .is_some_and(|ancestors| {
                ancestors.contains(&(fx_file.to_owned(), owner_cls.to_owned()))
            })
}

/// One impacted test file with explainable dependency reasons.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactedTestFile {
    pub test_file: String,
    pub test_count: usize,
    pub reasons: Vec<String>,
    pub has_tainted_tests: bool,
}

/// A module whose unresolved dynamic import(s) triggered speculative
/// `dynamic_import_suspect` / `deleted_dynamic_import_suspect` fan-out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicImportSource {
    /// Repository-relative path to the dynamic-importing module.
    pub module: String,
    /// Static trigger reason(s) detected in `module` (e.g. `importlib.import_module(<dynamic>)`).
    pub reasons: Vec<String>,
    /// Number of test files reachable from this module.
    pub affected_test_count: usize,
}

/// Full impact analysis result for a set of changed files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactResult {
    pub requested_tier: ConfidenceTier,
    pub effective_tier: ConfidenceTier,
    pub full_fallback_reasons: Vec<String>,
    pub changed_files: Vec<String>,
    pub semantic_changed_files: Vec<String>,
    pub comment_or_format_only_files: Vec<String>,
    /// Changed or deleted paths skipped by `tia_exclude` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_changed_files: Vec<String>,
    /// Dynamic-importing modules responsible for any `dynamic_import_suspect` /
    /// `deleted_dynamic_import_suspect` fan-out that fired during this plan.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_import_sources: Vec<DynamicImportSource>,
    pub symbol_pruned_edges: usize,
    pub total_test_files: usize,
    pub impacted_test_files: usize,
    pub total_test_nodes: usize,
    pub impacted_test_nodes: usize,
    pub tainted_test_nodes: usize,
    pub reduction_pct: f64,
    pub impacted: Vec<ImpactedTestFile>,
    /// Base nodeids for partial files. An absent entry selects the entire file.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub selected_nodeids_by_file: BTreeMap<String, Vec<String>>,
    pub eval_ms: f64,
}

// A name collision in a module imported for something else can block
// verification of a file's metadata even when pytest supplied a direct
// parameter. Never rely on a file-level union or a single passing variant.
fn verified_direct_param_collision(
    test: &TestNode,
    name: &str,
    provider: &ParsedPyFile,
    import: Option<&EdgeDetail>,
    dynamic: Option<&DynamicTraceIndex>,
) -> bool {
    let (Some(edge), Some(index)) = (import, dynamic) else {
        return false;
    };
    if !edge.kinds.contains(&EdgeKind::StaticImport)
        || edge.local_bindings.is_empty()
        || edge.local_bindings.contains_key(name)
        || edge
            .local_bindings
            .values()
            .any(|names| names.contains(name))
        || !provider
            .symbols
            .get(name)
            .is_some_and(|s| s.kind == SymbolKind::Function)
        || !test.fixture_params.iter().any(|param| param == name)
    {
        return false;
    }
    let base = base_nodeid(&test.nodeid);
    index.has_verified_symbols_base_trace(&base)
        && index.by_base_nodeid.get(&base).is_some_and(|trace| {
            trace.passed_count == trace.dynamic_test_count
                && trace.taint_reasons.is_empty()
                && trace.fixtures.contains(name)
                && trace.verified_direct_params.contains(name)
        })
}

impl DependencyGraph {
    /// True when an audited receipt covers this file and every discovered base is traced.
    #[must_use]
    pub fn has_verified_metadata_root_absence(&self, file: &str) -> bool {
        self.metadata_root_files.get(file) == Some(&MetadataRootDependency::VerifiedAbsent)
    }

    /// A broad root listing takes precedence over any receipt in the same file.
    #[must_use]
    pub fn requires_broad_root_inventory(&self, file: &str) -> bool {
        self.metadata_root_files.get(file) == Some(&MetadataRootDependency::Broad)
    }

    /// Nonroot metadata listings eligible for live inventory checks. All siblings
    /// share one dependency closure, so one missing base trace vetoes the whole file.
    #[must_use]
    pub fn metadata_inventory_dirs(&self, file: &str) -> Option<&BTreeSet<String>> {
        self.metadata_inventory_files
            .get(file)
            .map(|deps| &deps.dirs)
    }

    pub(crate) fn requires_metadata_root_absence(&self, file: &str) -> bool {
        self.metadata_root_files
            .get(file)
            .is_some_and(|kind| *kind != MetadataRootDependency::Broad)
    }

    /// Indexed tests in this file that may run shared fixture or xunit teardown.
    pub fn deferred_fixture_teardown_consumers(&self, file: &str) -> impl Iterator<Item = &str> {
        self.tests_by_file
            .get(file)
            .into_iter()
            .flatten()
            .copied()
            .filter(|&index| self.test_deferred_fixture_teardown[index])
            .map(|index| self.tests[index].nodeid.as_str())
    }

    /// Build a complete dependency graph purely from a `TreeSource` (plus optional dynamic traces).
    #[must_use]
    pub fn build(
        tree: &dyn TreeSource,
        dynamic: Option<&DynamicTraceIndex>,
        config: GraphConfig,
    ) -> Self {
        Self::build_with_verified_boot_absence(tree, dynamic, config, &BTreeSet::new())
    }

    /// Build using boot assets that the caller verified are absent from the live checkout.
    #[must_use]
    pub fn build_with_verified_boot_absence(
        tree: &dyn TreeSource,
        dynamic: Option<&DynamicTraceIndex>,
        mut config: GraphConfig,
        verified_boot_absence: &BTreeSet<String>,
    ) -> Self {
        let total_start = Instant::now();
        let all_paths = tree.paths();

        // Merge project configuration from `pyproject.toml` + `.pyrn.toml` only when the caller
        // used `GraphConfig::default()` rather than an explicitly resolved `PyrnConfig` (such as
        // `GraphConfig::from_project(...)` with `-c custom.ini`, `-o`, or authoritative `base_tree`).
        let tree_dsm = if !config.project_resolved {
            let detected_proj = PyrnConfig::from_tree(tree);
            config.project.follow_python_children |= detected_proj.follow_python_children;
            if config.project.workspace.is_none() {
                config.project.workspace = detected_proj.workspace;
            }
            config.project.implicit_fixture_requests |= detected_proj.implicit_fixture_requests;
            if config.project.source_roots.is_empty() {
                config.project.source_roots = detected_proj.source_roots;
            }
            if config.project.package_dir_aliases.is_empty() {
                config.project.package_dir_aliases = detected_proj.package_dir_aliases;
            }
            if config.project.pure_autouse_guards.is_empty() {
                config.project.pure_autouse_guards = detected_proj.pure_autouse_guards;
            }
            if config.project.pure_collection_hooks.is_empty() {
                config.project.pure_collection_hooks = detected_proj.pure_collection_hooks;
            }
            let default_proj = PyrnConfig::default();
            if config.project.serial_markers == default_proj.serial_markers {
                config.project.serial_markers = detected_proj.serial_markers;
            }
            if config.project.tainted_markers == default_proj.tainted_markers {
                config.project.tainted_markers = detected_proj.tainted_markers;
            }
            if config.project.tainted_fixtures == default_proj.tainted_fixtures {
                config.project.tainted_fixtures = detected_proj.tainted_fixtures;
            }
            if config.project.env_allowlist_prefixes == default_proj.env_allowlist_prefixes {
                config.project.env_allowlist_prefixes = detected_proj.env_allowlist_prefixes;
            }
            if config.project.ignore.is_empty() {
                config.project.ignore = detected_proj.ignore;
            }
            if config.project.ignore_globs.is_empty() {
                config.project.ignore_globs = detected_proj.ignore_globs;
            }
            let mut inherited_pytest_ignore = false;
            if config.project.pytest_ignore.is_empty() {
                inherited_pytest_ignore |= !detected_proj.pytest_ignore.is_empty();
                config.project.pytest_ignore = detected_proj.pytest_ignore;
            }
            if config.project.pytest_ignore_globs.is_empty() {
                inherited_pytest_ignore |= !detected_proj.pytest_ignore_globs.is_empty();
                config.project.pytest_ignore_globs = detected_proj.pytest_ignore_globs;
            }
            if inherited_pytest_ignore {
                for root in detected_proj.pytest_addopts_roots {
                    if !config.project.pytest_addopts_roots.contains(&root) {
                        config.project.pytest_addopts_roots.push(root);
                    }
                }
                for root in detected_proj.pytest_addopts_unresolved_roots {
                    if !config
                        .project
                        .pytest_addopts_unresolved_roots
                        .contains(&root)
                    {
                        config.project.pytest_addopts_unresolved_roots.push(root);
                    }
                }
            }
            if config.project.exempt_dynamic_imports.is_empty() {
                config.project.exempt_dynamic_imports = detected_proj.exempt_dynamic_imports;
            }
            if config.project.tia_exclude.is_empty() {
                config.project.tia_exclude = detected_proj.tia_exclude;
            }
            if config.project.extra_full_triggers.is_empty() {
                config.project.extra_full_triggers = detected_proj.extra_full_triggers;
            }
            if config.project.python_files == default_proj.python_files {
                config.project.python_files = detected_proj.python_files;
            }
            if config.project.doctest_globs == default_proj.doctest_globs {
                config.project.doctest_globs = detected_proj.doctest_globs;
            }
            if config.project.python_classes == default_proj.python_classes {
                config.project.python_classes = detected_proj.python_classes;
            }
            if config.project.python_functions == default_proj.python_functions {
                config.project.python_functions = detected_proj.python_functions;
            }
            if config.project.testpaths == default_proj.testpaths {
                config.project.testpaths = detected_proj.testpaths;
                config.project.pytest_resolved_testpaths.clear();
            }
            if config.project.norecursedirs == default_proj.norecursedirs {
                config.project.norecursedirs = detected_proj.norecursedirs;
            }
            if config.project.pytest_config_source.is_none() {
                config.project.pytest_config_source = detected_proj.pytest_config_source;
            }
            if config.project.django_settings_module.is_none() {
                config.project.django_settings_module =
                    detected_proj.django_settings_module.clone();
            }
            detected_proj.django_settings_module
        } else {
            PyrnConfig::from_tree(tree).django_settings_module
        };
        if (config.django_settings_module.trim().is_empty()
            || config.django_settings_module.trim() == "default")
            && let Some(dsm) = config
                .project
                .django_settings_module
                .as_deref()
                .or(tree_dsm.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "default")
        {
            config.django_settings_module = dsm.to_owned();
        }

        config.project.testpaths = config.project.testpaths_in_tree(all_paths);

        // 1. Parallel raw hashing + Python 3.12 AST parsing + per-symbol AST table
        let parse_start = Instant::now();
        let proj_ref = &config.project;
        let scan_registry_exposures = all_paths.par_iter().any(|rel| {
            rel.ends_with(".py")
                && tree
                    .get(rel)
                    .is_some_and(|bytes| can_contain_registry(&String::from_utf8_lossy(bytes)))
        });
        let parsed_results: Vec<(String, String, Option<ParsedPyFile>)> = all_paths
            .par_iter()
            .filter_map(|rel| {
                if let Some(bytes) = tree.get(rel) {
                    let raw_hash = blake3_domain_hex(DOMAIN_RAW_BLOB, bytes);
                    let parsed = if rel.ends_with(".py") {
                        Some(parse_python_file_with_registry_scan(
                            rel,
                            bytes,
                            &raw_hash,
                            proj_ref,
                            scan_registry_exposures,
                        ))
                    } else {
                        None
                    };
                    Some((rel.clone(), raw_hash, parsed))
                } else {
                    let raw_hash = tree.raw_blob_hash(rel)?;
                    Some((rel.clone(), raw_hash, None))
                }
            })
            .collect();
        let parse_and_hash_ms = parse_start.elapsed().as_secs_f64() * 1000.0;

        let graph_start = Instant::now();
        let mut raw_hashes = BTreeMap::new();
        let mut py_files = BTreeMap::new();
        let mut py_parse_fallbacks = 0usize;

        for (rel, raw_hash, parsed) in parsed_results {
            raw_hashes.insert(rel.clone(), raw_hash);
            if let Some(p) = parsed {
                if p.parse_fallback {
                    py_parse_fallbacks += 1;
                }
                py_files.insert(rel, p);
            }
        }

        // An ini-level usefixtures applies without a test parameter. Keep
        // fixture-local imports shared until these requests can be resolved.
        if let Some(path) = config.project.pytest_config_source.as_deref() {
            if let Some(raw) = tree.get(path) {
                let options = String::from_utf8_lossy(raw).to_ascii_lowercase();
                config.project.implicit_fixture_requests |=
                    options.contains("usefixtures") || options.contains("addopts");
            } else {
                config.project.implicit_fixture_requests = true;
            }
        }
        narrow_module_path_reads(&mut py_files, all_paths, &config.project, dynamic);

        // 2. Discover Python source roots (`src/` layout via pyproject.toml + auto-detect)
        let source_roots = detect_source_roots(&config.project, &py_files);

        // 3. Build module <-> path index across all configured source roots, setuptools
        //    package-dir aliases, and repo root, ranking candidates by `source_roots` priority
        //    instead of alphabetical file path order while retaining colliding paths fail-closed.
        let mut ranked_by_module: BTreeMap<String, Vec<(usize, bool, String)>> = BTreeMap::new();
        let mut path_to_module = BTreeMap::new();
        for rel in py_files.keys() {
            let ranked = rel_path_to_ranked_module_candidates(
                rel,
                &source_roots,
                &config.project.package_dir_aliases,
                &py_files,
            );
            if let Some((_, primary)) = ranked.first() {
                path_to_module.insert(rel.clone(), primary.clone());
            }
            let non_pkg_init = !(rel == "__init__.py" || rel.ends_with("/__init__.py"));
            for (rank, mod_name) in ranked {
                ranked_by_module.entry(mod_name).or_default().push((
                    rank,
                    non_pkg_init,
                    rel.clone(),
                ));
            }
        }
        let mut module_to_path = BTreeMap::new();
        let mut module_to_all_paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (mod_name, mut entries) in ranked_by_module {
            entries.sort();
            let mut paths: Vec<String> = Vec::with_capacity(entries.len());
            for (_, _, p) in entries {
                if !paths.contains(&p) {
                    paths.push(p);
                }
            }
            if let Some(winner) = paths.first() {
                module_to_path.insert(mod_name.clone(), winner.clone());
                module_to_all_paths.insert(mod_name, paths);
            }
        }
        config.project.implicit_fixture_requests |=
            fixture_scope::has_implicit_requests(&py_files, &module_to_all_paths);
        if config.project.implicit_fixture_requests {
            config.conftest_policy = ConftestPolicy::StrictAllImports;
        }
        retain_unexposed_type_registries(
            tree,
            &mut py_files,
            &path_to_module,
            &module_to_all_paths,
        );
        for parsed in py_files.values_mut() {
            // A third-party framework may define similar classes without a
            // repository reflection site. Only predict collection work for
            // bases imported from a module in this project.
            parsed.collection_reflection_hint |= parsed
                .collection_field_modules
                .iter()
                .any(|module| module_to_path.contains_key(module));
            if scan_registry_exposures {
                parsed.type_registry_exposures = Default::default();
            }
        }

        // 3b. Propagate indirect `TestCase` / Django `TestCase` / class marker & `usefixtures`
        //     traits across repository base classes (same-file and cross-file) to a fixed point.
        let class_ancestors = propagate_indirect_testcase_traits(
            &mut py_files,
            &path_to_module,
            &module_to_all_paths,
            &config.project,
        );

        // Parser provenance proves the binding spelling, not which import location
        // supplies it. A repository module can replace a trusted decorator library,
        // including through pytest's prepended test directories. Keep those importers
        // fully in the preamble; their decorators may execute any sibling definition.
        let decorator_roots = [
            "abc",
            "contextlib",
            "functools",
            "_pytest",
            "pytest",
            "pytest_asyncio",
            "pytest_trio",
            "typing",
            "typing_extensions",
        ];
        let shadowed_decorator_roots: BTreeSet<&str> = decorator_roots
            .into_iter()
            .filter(|root| {
                dotted_targets_indexed_repo_prefix(root, &module_to_path)
                    || py_files.keys().any(|path| {
                        path.split('/').any(|part| part == *root)
                            || path
                                .rsplit('/')
                                .next()
                                .is_some_and(|name| name.strip_suffix(".py") == Some(*root))
                    })
            })
            .collect();
        for parsed in py_files.values_mut() {
            let shadowed = parsed.top_level_runtime_imports.iter().any(|imp| {
                if imp.level != 0 {
                    return false;
                }
                if let Some(module) = &imp.module {
                    shadowed_decorator_roots.contains(module.split('.').next().unwrap_or(module))
                } else {
                    imp.names.iter().any(|name| {
                        shadowed_decorator_roots.contains(name.split('.').next().unwrap_or(name))
                    })
                }
            });
            if shadowed {
                parsed.module_preamble_hash = parsed.ast_hash.clone();
                parsed
                    .preamble_referenced_names
                    .extend(parsed.symbols.keys().cloned());
                parsed
                    .eager_taint_referenced_names
                    .extend(parsed.symbols.keys().cloned());
                parsed.has_pure_static_collection_surface = false;
                parsed.has_pure_static_import_surface = false;
                parsed.fixture_surface = None;
                for imp in &mut parsed.imports {
                    imp.in_fixture_scope_filtered = false;
                }
            }
        }

        propagate_cross_module_reflective_returning(
            &mut py_files,
            &module_to_all_paths,
            &path_to_module,
        );

        // 4. Identify Helm chart roots (preferring trusted base roots when supplied) and, only
        //    for Django projects, Django semantic groups.
        let helm_chart_roots = config
            .trusted_helm_chart_roots
            .clone()
            .unwrap_or_else(|| collect_helm_chart_roots(all_paths));
        let is_django_project = detect_django_project(tree, all_paths, &py_files, &config);
        let mut django_models_files = BTreeSet::new();
        let mut django_migration_files = BTreeSet::new();
        let mut django_admin_files = BTreeSet::new();
        let mut django_conf_files = BTreeSet::new();
        let mut django_backend_files = BTreeSet::new();
        let mut django_url_view_files = BTreeSet::new();
        let mut django_template_files = BTreeSet::new();
        let mut django_commands: BTreeMap<String, String> = BTreeMap::new();

        if is_django_project {
            for rel in all_paths {
                if rel.ends_with("/models.py") || (rel.contains("/models/") && rel.ends_with(".py"))
                {
                    django_models_files.insert(rel.clone());
                }
                if rel.ends_with("/apps.py") {
                    django_models_files.insert(rel.clone());
                }
                if rel.contains("/migrations/") && rel.ends_with(".py") {
                    django_migration_files.insert(rel.clone());
                }
                if rel.ends_with("/admin.py") || (rel.contains("/admin/") && rel.ends_with(".py")) {
                    django_admin_files.insert(rel.clone());
                }
                if is_django_settings_layout_path(rel)
                    && py_files.get(rel).is_none_or(|p| p.tests.is_empty())
                {
                    django_conf_files.insert(rel.clone());
                }
                if rel.ends_with("/backends.py") {
                    django_backend_files.insert(rel.clone());
                }
                if rel.ends_with("/urls.py")
                    || rel.ends_with("/views.py")
                    || rel.ends_with("/api.py")
                {
                    django_url_view_files.insert(rel.clone());
                }
                if (rel.starts_with("templates/")
                    || rel.contains("/templates/")
                    || rel.starts_with("static/")
                    || rel.contains("/static/"))
                    && !is_helm_template_path(rel, &helm_chart_roots)
                {
                    django_template_files.insert(rel.clone());
                }
                if let Some(idx) = rel.find("/management/commands/") {
                    let tail = &rel[idx + "/management/commands/".len()..];
                    if let Some(stem) = tail.strip_suffix(".py")
                        && !stem.starts_with('_')
                        && !stem.contains('/')
                    {
                        django_commands.insert(stem.to_string(), rel.clone());
                    }
                }
            }
            for raw_dsm in [
                Some(config.django_settings_module.as_str()),
                config.project.django_settings_module.as_deref(),
                tree_dsm.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                resolve_django_settings_module_files(
                    raw_dsm,
                    &module_to_path,
                    &source_roots,
                    &config.project.package_dir_aliases,
                    &py_files,
                    &mut django_conf_files,
                );
            }
        }

        let all_dirs: BTreeSet<String> = all_paths.iter().flat_map(|p| ancestor_dirs(p)).collect();
        // O(log P + K) prefix lookup index and O(1)-bucket basename suffix index to eliminate
        // quadratic O(A * P) asset scans during graph construction.
        let sorted_paths: BTreeSet<&str> = all_paths.iter().map(String::as_str).collect();
        let mut paths_by_basename: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for p in all_paths {
            let base = p.rsplit('/').next().unwrap_or(p.as_str());
            paths_by_basename.entry(base).or_default().push(p.as_str());
        }

        // 5. Build forward dependency edges with symbol specificity
        let mut forward_deps: BTreeMap<String, BTreeMap<String, EdgeDetail>> = BTreeMap::new();
        let mut dir_watchers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        let add_edge = |fwd: &mut BTreeMap<String, BTreeMap<String, EdgeDetail>>,
                        from: &str,
                        to: &str,
                        kind: EdgeKind,
                        filter: SymbolFilter,
                        caller_sym: Option<&str>| {
            if from == to {
                return;
            }
            fwd.entry(from.to_string())
                .or_default()
                .entry(to.to_string())
                .or_default()
                .record(kind, filter, caller_sym);
        };

        let conftest_files: Vec<String> = py_files
            .keys()
            .filter(|p| is_conftest_path(p))
            .cloned()
            .collect();

        struct FixtureProvider {
            cf_path: String,
            owner_class: Option<String>,
            params: Vec<String>,
            markers: Vec<String>,
            taint_reasons: Vec<String>,
            is_cache_reset_only: bool,
            has_deferred_non_fn_teardown: bool,
            local_import_targets: Vec<String>,
        }
        // Index fixtures across all parsed Python files (not only `conftest.py`) so fixtures
        // defined in `pytest_plugins` modules or re-exported through `conftest.py` are tracked.
        let mut fixture_providers: BTreeMap<String, Vec<FixtureProvider>> = BTreeMap::new();
        for (path, parsed) in &py_files {
            for f in &parsed.fixtures {
                fixture_providers
                    .entry(f.name.clone())
                    .or_default()
                    .push(FixtureProvider {
                        cf_path: path.clone(),
                        owner_class: f.class_name.clone(),
                        params: f.params.clone(),
                        markers: f.markers.clone(),
                        taint_reasons: f.taint_reasons.clone(),
                        is_cache_reset_only: f.is_cache_reset_only,
                        has_deferred_non_fn_teardown: f.scope != "function"
                            && f.has_deferred_teardown,
                        local_import_targets: f.local_import_targets.clone(),
                    });
            }
        }

        let mut type_checking_targets: BTreeSet<String> = BTreeSet::new();
        let mut settings_hub_consumers: Vec<String> = Vec::new();

        for (rel, parsed) in &py_files {
            let is_cf = is_conftest_path(rel);
            let current_mod = path_to_module.get(rel).map(String::as_str).unwrap_or("");
            let is_pkg_init = rel.ends_with("/__init__.py") || rel == "__init__.py";

            // 5. Own package ancestor `__init__.py` preamble dependencies (importing `a.b.c`
            //    executes `a/__init__.py` and `a/b/__init__.py`, including test packages).
            for init_path in package_init_ancestors(rel, &py_files) {
                add_edge(
                    &mut forward_deps,
                    rel,
                    &init_path,
                    EdgeKind::PackageInit,
                    SymbolFilter::PreambleOnly,
                    None,
                );
            }

            // 5a. Static & lazy Python imports (with exact symbol filters & alias bindings!)
            for imp in &parsed.imports {
                if is_cf
                    && imp.is_local
                    && config.conftest_policy == ConftestPolicy::SmartFixtureScoped
                    && (imp.is_cache_reset_only || imp.in_fixture_scope_filtered)
                {
                    continue;
                }

                let resolved = resolve_import_targets_with_symbols(
                    imp,
                    rel,
                    current_mod,
                    is_pkg_init,
                    &module_to_all_paths,
                    &py_files,
                );
                let edge_kind = if is_cf && !imp.is_local {
                    EdgeKind::ConftestTopImport
                } else if imp.is_local {
                    EdgeKind::LazyImport
                } else {
                    EdgeKind::StaticImport
                };
                for (target, sym_filter) in resolved {
                    if rel != &target {
                        forward_deps
                            .entry(rel.to_string())
                            .or_default()
                            .entry(target.clone())
                            .or_default()
                            .record_with_aliases(
                                edge_kind,
                                sym_filter,
                                imp.enclosing_symbol.as_deref(),
                                Some(&imp.aliases),
                            );
                    }
                    for init_path in package_init_ancestors(&target, &py_files) {
                        add_edge(
                            &mut forward_deps,
                            rel,
                            &init_path,
                            EdgeKind::PackageInit,
                            SymbolFilter::PreambleOnly,
                            None,
                        );
                    }
                }
            }

            // Record targets imported strictly inside `if TYPE_CHECKING:` (no runtime edge added).
            for tc_imp in &parsed.type_checking_imports {
                for (target, _) in resolve_import_targets_with_symbols(
                    tc_imp,
                    rel,
                    current_mod,
                    is_pkg_init,
                    &module_to_all_paths,
                    &py_files,
                ) {
                    type_checking_targets.insert(target);
                }
            }

            // 5b. `pytest_plugins`
            for plugin_mod in &parsed.pytest_plugins {
                for target in
                    resolve_all_dotted_modules(plugin_mod, rel, &module_to_all_paths, &py_files)
                {
                    add_edge(
                        &mut forward_deps,
                        rel,
                        &target,
                        EdgeKind::ConftestPlugin,
                        SymbolFilter::All,
                        None,
                    );
                    for init_path in package_init_ancestors(&target, &py_files) {
                        add_edge(
                            &mut forward_deps,
                            rel,
                            &init_path,
                            EdgeKind::PackageInit,
                            SymbolFilter::PreambleOnly,
                            None,
                        );
                    }
                }
            }

            // 5c. String-based dotted module references:
            //   - Bare string literals require FULL-PATH resolution (exact module or
            //     `<exact_module>.<existing_defined_symbol>` with `SymbolFilter::Named`),
            //     never prefix-stripping unknown suffixes!
            //   - Explicit dynamic import / mock.patch / monkeypatch.setattr / import_string /
            //     from_object call sites support `:attr` colon syntax, relative `import_module`,
            //     1-segment modules, sibling bare test helpers, and narrow `SymbolFilter::Named`
            //     when the symbol is known.
            for sref in &parsed.string_module_refs {
                for (target, filter) in
                    resolve_bare_dotted_module_strict(sref, &module_to_all_paths, &py_files)
                {
                    add_edge(
                        &mut forward_deps,
                        rel,
                        &target,
                        EdgeKind::StringModuleRef,
                        filter,
                        None,
                    );
                    for init_path in package_init_ancestors(&target, &py_files) {
                        add_edge(
                            &mut forward_deps,
                            rel,
                            &init_path,
                            EdgeKind::PackageInit,
                            SymbolFilter::PreambleOnly,
                            None,
                        );
                    }
                }
            }
            for (sref, caller_sym) in &parsed.explicit_module_refs {
                for (target, filter) in resolve_explicit_module_ref(
                    sref,
                    rel,
                    current_mod,
                    is_pkg_init,
                    &module_to_all_paths,
                    &py_files,
                ) {
                    add_edge(
                        &mut forward_deps,
                        rel,
                        &target,
                        EdgeKind::StringModuleRef,
                        filter,
                        caller_sym.as_deref(),
                    );
                    for init_path in package_init_ancestors(&target, &py_files) {
                        add_edge(
                            &mut forward_deps,
                            rel,
                            &init_path,
                            EdgeKind::PackageInit,
                            SymbolFilter::PreambleOnly,
                            caller_sym.as_deref(),
                        );
                    }
                }
            }
            // 5c2. `pkgutil.iter_modules(pkg.__path__)` / `pkgutil.walk_packages`:
            //      wire all submodules of the iterated package and watch its directory.
            for raw_pkg in &parsed.pkgutil_package_refs {
                let resolved_pkg = resolve_pkgutil_package_name(raw_pkg, parsed, &module_to_path);
                if let Some(pkg_mod) = resolved_pkg {
                    if let Some(pkg_paths) = module_to_all_paths.get(&pkg_mod) {
                        for pkg_path in pkg_paths {
                            add_edge(
                                &mut forward_deps,
                                rel,
                                pkg_path,
                                EdgeKind::StringModuleRef,
                                SymbolFilter::All,
                                None,
                            );
                            let pkg_dir = parent_dir(pkg_path);
                            if !pkg_dir.is_empty() && !is_broad_code_root(&pkg_dir) {
                                dir_watchers.entry(pkg_dir).or_default().insert(rel.clone());
                            }
                        }
                    }
                    let prefix = format!("{pkg_mod}.");
                    for (m, paths) in &module_to_all_paths {
                        if m.starts_with(&prefix) {
                            for p in paths {
                                add_edge(
                                    &mut forward_deps,
                                    rel,
                                    p,
                                    EdgeKind::StringModuleRef,
                                    SymbolFilter::All,
                                    None,
                                );
                            }
                        }
                    }
                }
            }

            // 5d. Django `call_command("cmd")` & non-settings `django.conf` / `override_settings`
            for cmd in &parsed.django_call_commands {
                if let Some(target) = django_commands.get(cmd) {
                    add_edge(
                        &mut forward_deps,
                        rel,
                        target,
                        EdgeKind::DjangoManagementCommand,
                        SymbolFilter::All,
                        None,
                    );
                }
            }
            if is_django_project && parsed.uses_django_settings && !django_conf_files.contains(rel)
            {
                settings_hub_consumers.push(rel.clone());
            }

            // 5e. Repo-relative non-Python asset & directory literals.
            // Because static string extraction does not always know the runtime base directory
            // (e.g. `Path(__file__).parents[1] / "config.json"` vs `Path(__file__).parent / "config.json"`
            // or a variable base `DATA_DIR / "config.json"`), retain ALL plausible repo-root,
            // ancestor-relative, and suffix matches rather than short-circuiting on the first hit.
            for asset in &parsed.asset_path_refs {
                let norm = normalize_rel_path(asset).trim_matches('/').to_string();
                if norm.is_empty() {
                    continue;
                }
                // An asset may resolve through several literals. It is only
                // case-owned when every static route names the same lazy body.
                let owner = parsed.asset_body_owners.get(asset);
                let mut add_asset = |target: &str, kind| {
                    if target == rel {
                        return;
                    }
                    let edge = forward_deps
                        .entry(rel.clone())
                        .or_default()
                        .entry(target.to_owned())
                        .or_default();
                    if !edge.kinds.contains(&EdgeKind::RepoAssetLiteral)
                        && !edge.kinds.contains(&EdgeKind::RepoAssetDirPrefix)
                    {
                        edge.asset_body_owner = owner.cloned();
                    } else if edge.asset_body_owner.as_ref() != owner {
                        edge.asset_body_owner = None;
                    }
                    edge.record(kind, SymbolFilter::All, None);
                };
                if raw_hashes.contains_key(&norm) {
                    add_asset(&norm, EdgeKind::RepoAssetLiteral);
                }
                // Check under configured source roots (`src/respkg/sub/VERSION_TAG`) and
                // setuptools `[tool.setuptools.package-dir]` aliases (`myalias/data` -> `custom_code/data`).
                for sr in &source_roots {
                    if sr.is_empty() {
                        continue;
                    }
                    let cand = format!("{sr}/{norm}");
                    if raw_hashes.contains_key(&cand) {
                        add_asset(&cand, EdgeKind::RepoAssetLiteral);
                    }
                }
                for (pkg_alias, dir_prefix) in &config.project.package_dir_aliases {
                    let alias_slash = pkg_alias.replace('.', "/");
                    if let Some(rest) = norm.strip_prefix(&format!("{alias_slash}/")) {
                        let cand = format!("{dir_prefix}/{rest}");
                        if raw_hashes.contains_key(&cand) {
                            add_asset(&cand, EdgeKind::RepoAssetLiteral);
                        }
                    }
                }
                // Check relative to the referencing file's directory and every ancestor directory
                // (collapsing `..` segments, e.g. `Path(__file__).parent / ".." / "fixtures" / "expected.yaml"`).
                let mut cur_dir = parent_dir(rel);
                while !cur_dir.is_empty() {
                    if let Some(candidate) = join_and_collapse_posix(&cur_dir, &norm) {
                        if raw_hashes.contains_key(&candidate) {
                            add_asset(&candidate, EdgeKind::RepoAssetLiteral);
                        }
                        if all_dirs.contains(&candidate) && !is_broad_code_root(&candidate) {
                            dir_watchers
                                .entry(candidate.clone())
                                .or_default()
                                .insert(rel.clone());
                            let prefix = format!("{candidate}/");
                            for &path in sorted_paths
                                .range(prefix.as_str()..)
                                .take_while(|p| p.starts_with(prefix.as_str()))
                            {
                                add_asset(path, EdgeKind::RepoAssetDirPrefix);
                            }
                        }
                    }
                    cur_dir = parent_dir(&cur_dir);
                }
                // A direct scan still watches its directory after deletion of
                // the last entry. Ordinary source-root literals remain exempt.
                if parsed.scanned_code_roots.contains(&norm)
                    || (all_dirs.contains(&norm) && !is_broad_code_root(&norm))
                {
                    dir_watchers
                        .entry(norm.clone())
                        .or_default()
                        .insert(rel.clone());
                    let prefix = format!("{norm}/");
                    for &path in sorted_paths
                        .range(prefix.as_str()..)
                        .take_while(|p| p.starts_with(prefix.as_str()))
                    {
                        add_asset(path, EdgeKind::RepoAssetDirPrefix);
                    }
                }
                if is_suffix_matchable_asset(&norm) {
                    let target_base = norm.rsplit('/').next().unwrap_or(norm.as_str());
                    if let Some(bucket) = paths_by_basename.get(target_base) {
                        let suffix = format!("/{norm}");
                        for &path in bucket {
                            if path == norm.as_str() || path.ends_with(&suffix) {
                                add_asset(path, EdgeKind::RepoAssetLiteral);
                            }
                        }
                    }
                }
            }
        }

        // 5f. Jinja2 / Django template transitive edges (`{% extends %}`, `{% include %}`,
        //     `{% import %}`, `{% from ... import ... %}`): link child templates to parent/partial
        //     templates across both standard `templates/` and custom Flask `template_folder` dirs.
        for rel in all_paths {
            if !is_jinja_template_file(rel) {
                continue;
            }
            let Some(bytes) = tree.get(rel) else {
                continue;
            };
            if bytes.len() > 512 * 1024 {
                continue;
            }
            let Ok(text) = std::str::from_utf8(bytes) else {
                continue;
            };
            for tpl_ref in extract_jinja_template_refs(text) {
                let norm = normalize_rel_path(&tpl_ref).trim_matches('/').to_string();
                if norm.is_empty() {
                    continue;
                }
                if raw_hashes.contains_key(&norm) {
                    add_edge(
                        &mut forward_deps,
                        rel,
                        &norm,
                        EdgeKind::DjangoUrlsTemplates,
                        SymbolFilter::All,
                        None,
                    );
                }
                let mut cur_dir = parent_dir(rel);
                while !cur_dir.is_empty() {
                    if let Some(candidate) = join_and_collapse_posix(&cur_dir, &norm)
                        && raw_hashes.contains_key(&candidate)
                    {
                        add_edge(
                            &mut forward_deps,
                            rel,
                            &candidate,
                            EdgeKind::DjangoUrlsTemplates,
                            SymbolFilter::All,
                            None,
                        );
                    }
                    cur_dir = parent_dir(&cur_dir);
                }
                let target_base = norm.rsplit('/').next().unwrap_or(norm.as_str());
                if let Some(bucket) = paths_by_basename.get(target_base) {
                    let suffix = format!("/{norm}");
                    for &path in bucket {
                        if path == norm.as_str() || path.ends_with(&suffix) {
                            add_edge(
                                &mut forward_deps,
                                rel,
                                path,
                                EdgeKind::DjangoUrlsTemplates,
                                SymbolFilter::All,
                                None,
                            );
                        }
                    }
                }
            }
        }

        // 6. Wire test files to conftest hierarchy, fixtures, and Django semantic dependencies
        let mut tests = Vec::new();
        let mut per_test_active_fixtures: Vec<BTreeSet<String>> = Vec::new();
        let mut per_test_deferred_non_fn_teardown: Vec<bool> = Vec::new();
        let mut only_direct_parameter_bindings = Vec::new();
        let mut per_test_provider_files: Vec<BTreeSet<String>> = Vec::new();
        let mut per_test_fixture_targets: Vec<Vec<(String, SymbolFilter)>> = Vec::new();
        let mut tests_by_file: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut django_db_test_files: BTreeSet<String> = BTreeSet::new();
        let mut django_admin_test_files: BTreeSet<String> = BTreeSet::new();
        let mut django_urls_test_files: BTreeSet<String> = BTreeSet::new();
        let mut django_settings_test_files: BTreeSet<String> = BTreeSet::new();
        let mut models_hub_consumers: Vec<String> = Vec::new();
        let mut migrations_hub_consumers: Vec<String> = Vec::new();
        let mut backends_hub_consumers: Vec<String> = Vec::new();
        let mut admin_hub_consumers: Vec<String> = Vec::new();
        let mut admin_tpl_hub_consumers: Vec<String> = Vec::new();
        let mut urls_tpl_hub_consumers: Vec<String> = Vec::new();

        // Pre-index read-only repository fixture-alias and binding candidates once so per-test
        // fixture expansion stays O(|matching providers|) instead of O(|tests| * |transitive imports|).
        let s6_rels: Vec<&str> = py_files.keys().map(String::as_str).collect();
        let s6_py: Vec<&ParsedPyFile> = py_files.values().collect();
        let s6_id_by_rel: HashMap<&str, usize> =
            s6_rels.iter().enumerate().map(|(i, &r)| (r, i)).collect();
        let mut from_alias_files_by_name: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut from_wildcard_files: Vec<usize> = Vec::new();
        let mut fixture_binding_files_by_name: HashMap<&str, Vec<usize>> = HashMap::new();
        for (fid, &src_py) in s6_py.iter().enumerate() {
            for imp in &src_py.imports {
                if imp.is_local || imp.is_whole_module {
                    continue;
                }
                for orig in &imp.names {
                    if orig == "*" {
                        if from_wildcard_files.last() != Some(&fid) {
                            from_wildcard_files.push(fid);
                        }
                    } else if let Some(aliases) = imp.aliases.get(orig)
                        && !aliases.is_empty()
                    {
                        for a in aliases {
                            let v = from_alias_files_by_name.entry(a.as_str()).or_default();
                            if v.last() != Some(&fid) {
                                v.push(fid);
                            }
                        }
                    } else {
                        let v = from_alias_files_by_name.entry(orig.as_str()).or_default();
                        if v.last() != Some(&fid) {
                            v.push(fid);
                        }
                    }
                }
            }
            for (nm, sym) in &src_py.symbols {
                if !matches!(
                    sym.kind,
                    SymbolKind::ImportedName | SymbolKind::StdlibImport
                ) {
                    let v = fixture_binding_files_by_name
                        .entry(nm.as_str())
                        .or_default();
                    if v.last() != Some(&fid) {
                        v.push(fid);
                    }
                }
            }
            for nm in src_py.conditional_symbol_taint_reasons.keys() {
                let v = fixture_binding_files_by_name
                    .entry(nm.as_str())
                    .or_default();
                if v.last() != Some(&fid) {
                    v.push(fid);
                }
            }
            for nm in &src_py.top_level_runtime_bound_names {
                let already = fixture_binding_files_by_name
                    .get(nm.as_str())
                    .is_some_and(|v| v.last() == Some(&fid));
                if !already && has_in_repo_fixture_binding(src_py, nm) {
                    fixture_binding_files_by_name
                        .entry(nm.as_str())
                        .or_default()
                        .push(fid);
                }
            }
        }
        let mut resolved_alias_cache: Vec<HashMap<String, Vec<(String, String)>>> =
            (0..s6_rels.len()).map(|_| HashMap::new()).collect();
        let mut fx_local_targets_cache: Vec<HashMap<String, Vec<(String, SymbolFilter)>>> =
            (0..s6_rels.len()).map(|_| HashMap::new()).collect();
        // Dense adjacency for read-only `ConftestPlugin` / `ConftestTopImport` / `StaticImport`
        // edges existing before Step 6 (`ConftestFile` / `FixtureDep` / `PackageInit` edges added
        // inside the loop below are never traversed by the provider BFS).
        let mut s6_static_adj: Vec<Vec<usize>> = (0..s6_rels.len()).map(|_| Vec::new()).collect();
        for (fid, &src_rel) in s6_rels.iter().enumerate() {
            if let Some(deps) = forward_deps.get(src_rel) {
                let outs = &mut s6_static_adj[fid];
                for (dep, detail) in deps {
                    if (detail.kinds.contains(&EdgeKind::ConftestPlugin)
                        || detail.kinds.contains(&EdgeKind::ConftestTopImport)
                        || detail.kinds.contains(&EdgeKind::StaticImport))
                        && let Some(&dep_id) = s6_id_by_rel.get(dep.as_str())
                    {
                        outs.push(dep_id);
                    }
                }
            }
        }
        let mut in_scope_epoch: Vec<u32> = vec![0u32; s6_rels.len()];
        let mut cur_scope_epoch: u32 = 0;

        let within_collection = |rel: &str| {
            let in_testpaths = config.project.testpaths.is_empty()
                || config.project.testpaths.iter().any(|tp| {
                    let norm_tp = crate::normalize_rel_path(tp);
                    let p = norm_tp.trim_end_matches('/');
                    p.is_empty() || p == "." || rel == p || rel.starts_with(&format!("{p}/"))
                });
            in_testpaths
                && !config
                    .project
                    .is_collection_ignored_below(rel, &config.project.testpaths)
                && !config
                    .project
                    .has_norecursedir_ancestor_below(rel, &config.project.testpaths)
        };
        for (rel, parsed) in &py_files {
            if !within_collection(rel) || !config.project.matches_test_filename(rel) {
                continue;
            }
            // Register test files even with 0 static `def test_*` items (e.g., inherited
            // `unittest.TestCase` subclasses or `pytest_generate_tests` modules) so TIA
            // (`compute_impact_with_symbols`, `plan_python_tests`) never silently drops them.
            tests_by_file.entry(rel.clone()).or_default();

            let rel_id = s6_id_by_rel[rel.as_str()];
            cur_scope_epoch = cur_scope_epoch.wrapping_add(1);
            if cur_scope_epoch == 0 {
                in_scope_epoch.fill(0);
                cur_scope_epoch = 1;
            }
            let mut in_scope_ids: Vec<usize> = Vec::new();
            let mut provider_queue: VecDeque<usize> = VecDeque::new();
            for cf in &conftest_files {
                let cf_dir = parent_dir(cf);
                if cf_dir.is_empty()
                    || rel.starts_with(&format!("{cf_dir}/"))
                    || parent_dir(rel) == cf_dir
                {
                    add_edge(
                        &mut forward_deps,
                        rel,
                        cf,
                        EdgeKind::ConftestFile,
                        SymbolFilter::All,
                        None,
                    );
                    if let Some(&cf_id) = s6_id_by_rel.get(cf.as_str())
                        && in_scope_epoch[cf_id] != cur_scope_epoch
                    {
                        in_scope_epoch[cf_id] = cur_scope_epoch;
                        in_scope_ids.push(cf_id);
                        provider_queue.push_back(cf_id);
                    }
                }
            }
            // Also seed the test file itself so fixtures from `pytest_plugins` or imports
            // declared directly by the test file (or transitively from any ancestor `conftest.py`)
            // are recognized as in-scope fixture providers.
            provider_queue.push_back(rel_id);
            while let Some(curr_id) = provider_queue.pop_front() {
                for &dep_id in &s6_static_adj[curr_id] {
                    if dep_id != rel_id && in_scope_epoch[dep_id] != cur_scope_epoch {
                        in_scope_epoch[dep_id] = cur_scope_epoch;
                        in_scope_ids.push(dep_id);
                        provider_queue.push_back(dep_id);
                    }
                }
            }
            in_scope_ids.sort_unstable();
            let in_scope_autouse: Vec<(&str, &crate::parser::FixtureDef)> = in_scope_ids
                .iter()
                .flat_map(|&cid| {
                    let cf_path = s6_rels[cid];
                    s6_py[cid]
                        .fixtures
                        .iter()
                        .filter(|fx| fx.autouse && !fx.is_cache_reset_only)
                        .map(move |fx| (cf_path, fx))
                })
                .collect();
            let local_autouse: Vec<&crate::parser::FixtureDef> = parsed
                .fixtures
                .iter()
                .filter(|fx| fx.autouse && !fx.is_cache_reset_only)
                .collect();
            let in_scope_wildcards: Vec<usize> = from_wildcard_files
                .iter()
                .copied()
                .filter(|&fid| fid == rel_id || in_scope_epoch[fid] == cur_scope_epoch)
                .collect();

            let mut file_uses_db = parsed.uses_migration_executor || parsed.uses_django_db_module;
            let mut file_uses_admin = parsed.uses_django_admin;
            let mut file_uses_urls_templates = parsed.uses_django_client_or_url;
            let mut fixture_queue: VecDeque<String> = VecDeque::new();
            let mut seen_fixtures: BTreeSet<String> = BTreeSet::new();

            for t in &parsed.tests {
                if t.uses_django_db {
                    file_uses_db = true;
                }
                if t.uses_django_admin {
                    file_uses_admin = true;
                }
                if t.uses_django_client_or_url {
                    file_uses_urls_templates = true;
                }
                for fx in &t.fixture_params {
                    if seen_fixtures.insert(fx.clone()) {
                        fixture_queue.push_back(fx.clone());
                    }
                }
            }
            for fx in &parsed.fixtures {
                for p in &fx.params {
                    if seen_fixtures.insert(p.clone()) {
                        fixture_queue.push_back(p.clone());
                    }
                }
            }
            if let Some(dyn_idx) = dynamic
                && let Some(file_agg) = dyn_idx.by_test_file.get(rel)
            {
                if file_agg.markers.contains("django_db") {
                    file_uses_db = true;
                }
                for fx in &file_agg.fixtures {
                    if seen_fixtures.insert(fx.clone()) {
                        fixture_queue.push_back(fx.clone());
                    }
                }
            }

            // Fixed-point transitive fixture BFS alongside DB-conditional `autouse=True` seeding:
            // discovering `db`/`transactional_db` (or `@pytest.mark.django_db` on a fixture)
            // through an intermediate fixture (e.g. `test(sample_user) -> sample_user(db)`)
            // updates `file_uses_db`, `file_uses_admin`, `file_uses_urls_templates`, and unlocks
            // any `is_db_conditional` autouse fixtures in `in_scope_fixture_providers`.
            loop {
                for &(_cf_path, fx) in &in_scope_autouse {
                    if fx.is_db_conditional && !file_uses_db {
                        continue;
                    }
                    if seen_fixtures.insert(fx.name.clone()) {
                        fixture_queue.push_back(fx.name.clone());
                    }
                }
                for &fx in &local_autouse {
                    if fx.is_db_conditional && !file_uses_db {
                        continue;
                    }
                    if seen_fixtures.insert(fx.name.clone()) {
                        fixture_queue.push_back(fx.name.clone());
                    }
                }

                if fixture_queue.is_empty() {
                    break;
                }
                let prev_uses_db = file_uses_db;

                while let Some(fx_name) = fixture_queue.pop_front() {
                    if DB_FIXTURES.contains(&fx_name.as_str()) {
                        file_uses_db = true;
                    }
                    if matches!(fx_name.as_str(), "admin_client" | "admin_user") {
                        file_uses_admin = true;
                    }
                    if matches!(
                        fx_name.as_str(),
                        "client" | "admin_client" | "rf" | "live_server"
                    ) {
                        file_uses_urls_templates = true;
                    }

                    // Same-file fixture parameter, marker, and local-import chain
                    for local_fx in &parsed.fixtures {
                        if local_fx.name == fx_name {
                            if local_fx.markers.iter().any(|m| m == "django_db") {
                                file_uses_db = true;
                            }
                            for dep_param in &local_fx.params {
                                if seen_fixtures.insert(dep_param.clone()) {
                                    fixture_queue.push_back(dep_param.clone());
                                }
                            }
                            let local_mod =
                                path_to_module.get(rel).map(String::as_str).unwrap_or("");
                            for m in &local_fx.local_import_targets {
                                for target in resolve_fixture_local_target(
                                    m,
                                    rel,
                                    local_mod,
                                    &module_to_all_paths,
                                    &py_files,
                                ) {
                                    let filt = fixture_local_target_filter(m, &target, &py_files);
                                    add_edge(
                                        &mut forward_deps,
                                        rel,
                                        &target,
                                        EdgeKind::FixtureDep,
                                        filt,
                                        None,
                                    );
                                    for init_path in package_init_ancestors(&target, &py_files) {
                                        add_edge(
                                            &mut forward_deps,
                                            rel,
                                            &init_path,
                                            EdgeKind::PackageInit,
                                            SymbolFilter::PreambleOnly,
                                            None,
                                        );
                                    }
                                }
                            }
                        }
                    }

                    if let Some(providers) = fixture_providers.get(&fx_name) {
                        for provider in providers {
                            let cf_path = &provider.cf_path;
                            if !s6_id_by_rel
                                .get(cf_path.as_str())
                                .is_some_and(|&id| in_scope_epoch[id] == cur_scope_epoch)
                            {
                                continue;
                            }
                            add_edge(
                                &mut forward_deps,
                                rel,
                                cf_path,
                                EdgeKind::FixtureDep,
                                SymbolFilter::All,
                                None,
                            );
                            if provider.markers.iter().any(|m| m == "django_db") {
                                file_uses_db = true;
                            }
                            for dep_param in &provider.params {
                                if seen_fixtures.insert(dep_param.clone()) {
                                    fixture_queue.push_back(dep_param.clone());
                                }
                            }
                            let cf_mod = path_to_module
                                .get(cf_path)
                                .map(String::as_str)
                                .unwrap_or("");
                            for m in &provider.local_import_targets {
                                for target in resolve_fixture_local_target(
                                    m,
                                    cf_path,
                                    cf_mod,
                                    &module_to_all_paths,
                                    &py_files,
                                ) {
                                    let filt = fixture_local_target_filter(m, &target, &py_files);
                                    add_edge(
                                        &mut forward_deps,
                                        rel,
                                        &target,
                                        EdgeKind::FixtureDep,
                                        filt,
                                        None,
                                    );
                                    for init_path in package_init_ancestors(&target, &py_files) {
                                        add_edge(
                                            &mut forward_deps,
                                            rel,
                                            &init_path,
                                            EdgeKind::PackageInit,
                                            SymbolFilter::PreambleOnly,
                                            None,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }

                if file_uses_db == prev_uses_db && fixture_queue.is_empty() {
                    break;
                }
            }

            let file_uses_settings =
                parsed.uses_django_settings || seen_fixtures.contains("settings");

            if is_django_project {
                let mut needs_settings_hub = false;
                if file_uses_db {
                    django_db_test_files.insert(rel.clone());
                    models_hub_consumers.push(rel.clone());
                    migrations_hub_consumers.push(rel.clone());
                    needs_settings_hub = true;
                } else if file_uses_settings {
                    needs_settings_hub = true;
                }

                if parsed.uses_django_tasks {
                    backends_hub_consumers.push(rel.clone());
                }

                if file_uses_settings {
                    django_settings_test_files.insert(rel.clone());
                }
                if file_uses_admin {
                    django_admin_test_files.insert(rel.clone());
                    admin_hub_consumers.push(rel.clone());
                    admin_tpl_hub_consumers.push(rel.clone());
                }

                if file_uses_urls_templates {
                    django_urls_test_files.insert(rel.clone());
                    urls_tpl_hub_consumers.push(rel.clone());
                    needs_settings_hub = true;
                }

                if needs_settings_hub && !django_conf_files.contains(rel) {
                    settings_hub_consumers.push(rel.clone());
                }
            }

            // Expand per-test transitive fixtures so `tainted_fixtures`, `tainted_markers`,
            // fixture-body taints, and Django trait flags on `TestNode` reflect transitive
            // fixture chains without cross-tainting unrelated pure tests in the same file.
            for t in &parsed.tests {
                let mut t_node = t.clone();
                let mut t_seen_fx: BTreeSet<String> = BTreeSet::new();
                let mut t_prov_files: BTreeSet<String> = BTreeSet::new();
                let mut t_fx_targets: Vec<(String, SymbolFilter)> = Vec::new();
                let mut t_fx_queue: VecDeque<String> = VecDeque::new();
                let mut t_uses_db = t_node.uses_django_db;
                let mut direct_parameter_binding = false;
                let mut t_has_deferred_non_fn_teardown = parsed.has_shared_module_hook
                    || t_node.class_name.as_deref().is_some_and(|cls| {
                        class_has_shared_lifecycle_hook(rel, cls, &py_files, &class_ancestors)
                    });
                if parsed.has_shared_module_hook {
                    let mut hook_seeds = BTreeSet::new();
                    for hook in &parsed.hook_symbols {
                        if matches!(
                            hook.as_str(),
                            "setup_module" | "teardown_module" | "setUpModule" | "tearDownModule"
                        ) {
                            if parsed.symbols.contains_key(hook) {
                                hook_seeds.insert(hook.clone());
                            }
                            if let Some(cond_rs) = parsed.conditional_symbol_taint_reasons.get(hook)
                            {
                                for r in cond_rs {
                                    if !t_node.taint_reasons.contains(r) {
                                        t_node.taint_reasons.push(r.clone());
                                    }
                                }
                            }
                        }
                    }
                    if !hook_seeds.is_empty() {
                        t_fx_targets.push((rel.clone(), SymbolFilter::Named(hook_seeds)));
                    }
                }

                for fx in &t_node.fixture_params {
                    if t_seen_fx.insert(fx.clone()) {
                        t_fx_queue.push_back(fx.clone());
                    }
                }
                if let Some(dyn_idx) = dynamic {
                    let base = base_nodeid(&t_node.nodeid);
                    if let Some(d) = dyn_idx
                        .by_base_nodeid
                        .get(&base)
                        .or_else(|| dyn_idx.by_test_file.get(rel))
                    {
                        for fx in &d.fixtures {
                            if t_seen_fx.insert(fx.clone()) {
                                t_fx_queue.push_back(fx.clone());
                            }
                        }
                        for mk in &d.markers {
                            if !t_node.markers.contains(mk) {
                                t_node.markers.push(mk.clone());
                            }
                            if mk == "django_db" {
                                t_uses_db = true;
                            }
                            if config.project.is_tainted_marker(mk) {
                                let tag = format!("marker:{mk}");
                                if !t_node.taint_reasons.contains(&tag) {
                                    t_node.taint_reasons.push(tag);
                                }
                            }
                        }
                    }
                }

                loop {
                    for &(cf_path, fx) in &in_scope_autouse {
                        if !fixture_applies_to_test(
                            cf_path,
                            fx.class_name.as_deref(),
                            rel,
                            t_node.class_name.as_deref(),
                            &class_ancestors,
                        ) {
                            continue;
                        }
                        if fx.is_db_conditional && !t_uses_db {
                            continue;
                        }
                        if t_seen_fx.insert(fx.name.clone()) {
                            t_fx_queue.push_back(fx.name.clone());
                        }
                    }
                    for &fx in &local_autouse {
                        if !fixture_applies_to_test(
                            rel,
                            fx.class_name.as_deref(),
                            rel,
                            t_node.class_name.as_deref(),
                            &class_ancestors,
                        ) {
                            continue;
                        }
                        if fx.is_db_conditional && !t_uses_db {
                            continue;
                        }
                        if t_seen_fx.insert(fx.name.clone()) {
                            t_fx_queue.push_back(fx.name.clone());
                        }
                    }

                    if t_fx_queue.is_empty() {
                        break;
                    }
                    let prev_db = t_uses_db;

                    while let Some(fx_n) = t_fx_queue.pop_front() {
                        if DB_FIXTURES.contains(&fx_n.as_str()) {
                            t_uses_db = true;
                        }
                        if matches!(fx_n.as_str(), "admin_client" | "admin_user") {
                            t_node.uses_django_admin = true;
                        }
                        if matches!(
                            fx_n.as_str(),
                            "client" | "admin_client" | "rf" | "live_server"
                        ) {
                            t_node.uses_django_client_or_url = true;
                        }
                        if config.project.tainted_fixtures.iter().any(|tf| tf == &fx_n) {
                            let tag = format!("fixture:{fx_n}");
                            if !t_node.taint_reasons.contains(&tag) {
                                t_node.taint_reasons.push(tag);
                            }
                        }

                        let mut matched_fixture_def = false;
                        for local_fx in &parsed.fixtures {
                            if local_fx.name == fx_n
                                && fixture_applies_to_test(
                                    rel,
                                    local_fx.class_name.as_deref(),
                                    rel,
                                    t_node.class_name.as_deref(),
                                    &class_ancestors,
                                )
                            {
                                matched_fixture_def = true;
                                if local_fx.scope != "function" && local_fx.has_deferred_teardown {
                                    t_has_deferred_non_fn_teardown = true;
                                }
                                if local_fx.markers.iter().any(|m| m == "django_db") {
                                    t_uses_db = true;
                                }
                                for m in &local_fx.markers {
                                    if config.project.is_tainted_marker(m) {
                                        let tag = format!("marker:{m}");
                                        if !t_node.taint_reasons.contains(&tag) {
                                            t_node.taint_reasons.push(tag);
                                        }
                                    }
                                }
                                for r in &local_fx.taint_reasons {
                                    if !t_node.taint_reasons.contains(r) {
                                        t_node.taint_reasons.push(r.clone());
                                    }
                                }
                                if !local_fx.is_cache_reset_only {
                                    let local_mod =
                                        path_to_module.get(rel).map(String::as_str).unwrap_or("");
                                    for m in &local_fx.local_import_targets {
                                        if let Some(expanded) =
                                            fx_local_targets_cache[rel_id].get(m.as_str())
                                        {
                                            t_fx_targets.extend(expanded.iter().cloned());
                                            continue;
                                        }
                                        let mut acc = Vec::new();
                                        for target in resolve_fixture_local_target(
                                            m,
                                            rel,
                                            local_mod,
                                            &module_to_all_paths,
                                            &py_files,
                                        ) {
                                            let filt =
                                                fixture_local_target_filter(m, &target, &py_files);
                                            let inits = package_init_ancestors(&target, &py_files);
                                            acc.push((target, filt));
                                            for init_path in inits {
                                                acc.push((init_path, SymbolFilter::PreambleOnly));
                                            }
                                        }
                                        t_fx_targets.extend(acc.iter().cloned());
                                        fx_local_targets_cache[rel_id].insert(m.clone(), acc);
                                    }
                                }
                                for dep_p in &local_fx.params {
                                    if t_seen_fx.insert(dep_p.clone()) {
                                        t_fx_queue.push_back(dep_p.clone());
                                    }
                                }
                            }
                        }

                        if let Some(providers) = fixture_providers.get(&fx_n) {
                            for provider in providers {
                                let Some(&prov_id) = s6_id_by_rel.get(provider.cf_path.as_str())
                                else {
                                    continue;
                                };
                                if in_scope_epoch[prov_id] != cur_scope_epoch
                                    || !fixture_applies_to_test(
                                        &provider.cf_path,
                                        provider.owner_class.as_deref(),
                                        rel,
                                        t_node.class_name.as_deref(),
                                        &class_ancestors,
                                    )
                                {
                                    continue;
                                }
                                matched_fixture_def = true;
                                if provider.has_deferred_non_fn_teardown {
                                    t_has_deferred_non_fn_teardown = true;
                                }
                                if provider.markers.iter().any(|m| m == "django_db") {
                                    t_uses_db = true;
                                }
                                for m in &provider.markers {
                                    if config.project.is_tainted_marker(m) {
                                        let tag = format!("marker:{m}");
                                        if !t_node.taint_reasons.contains(&tag) {
                                            t_node.taint_reasons.push(tag);
                                        }
                                    }
                                }
                                for r in &provider.taint_reasons {
                                    if !t_node.taint_reasons.contains(r) {
                                        t_node.taint_reasons.push(r.clone());
                                    }
                                }
                                if !provider.is_cache_reset_only {
                                    t_prov_files.insert(provider.cf_path.clone());
                                    let cf_mod = path_to_module
                                        .get(&provider.cf_path)
                                        .map(String::as_str)
                                        .unwrap_or("");
                                    for m in &provider.local_import_targets {
                                        if let Some(expanded) =
                                            fx_local_targets_cache[prov_id].get(m.as_str())
                                        {
                                            t_fx_targets.extend(expanded.iter().cloned());
                                            continue;
                                        }
                                        let mut acc = Vec::new();
                                        for target in resolve_fixture_local_target(
                                            m,
                                            &provider.cf_path,
                                            cf_mod,
                                            &module_to_all_paths,
                                            &py_files,
                                        ) {
                                            let filt =
                                                fixture_local_target_filter(m, &target, &py_files);
                                            let inits = package_init_ancestors(&target, &py_files);
                                            acc.push((target, filt));
                                            for init_path in inits {
                                                acc.push((init_path, SymbolFilter::PreambleOnly));
                                            }
                                        }
                                        t_fx_targets.extend(acc.iter().cloned());
                                        fx_local_targets_cache[prov_id].insert(m.clone(), acc);
                                    }
                                }
                                for dep_p in &provider.params {
                                    if t_seen_fx.insert(dep_p.clone()) {
                                        t_fx_queue.push_back(dep_p.clone());
                                    }
                                }
                            }
                        }

                        // Resolve aliased/re-exported fixtures (`from mod import _server as server`
                        // or multi-hop re-exports) across `parsed` and `in_scope_fixture_providers`
                        // using the pre-indexed candidate lists and lazy alias cache.
                        let named_alias_srcs = from_alias_files_by_name
                            .get(fx_n.as_str())
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        if !named_alias_srcs.is_empty() || !in_scope_wildcards.is_empty() {
                            let mut alias_queue: VecDeque<(String, String)> = VecDeque::new();
                            let mut alias_seen: BTreeSet<(String, String)> = BTreeSet::new();
                            let mut cand_fids: Vec<usize> = Vec::new();
                            let mut rel_has_alias = false;
                            for &fid in named_alias_srcs {
                                if fid == rel_id {
                                    rel_has_alias = true;
                                } else if in_scope_epoch[fid] == cur_scope_epoch {
                                    cand_fids.push(fid);
                                }
                            }
                            for &fid in &in_scope_wildcards {
                                if fid == rel_id {
                                    rel_has_alias = true;
                                } else {
                                    cand_fids.push(fid);
                                }
                            }
                            if !in_scope_wildcards.is_empty() && !named_alias_srcs.is_empty() {
                                cand_fids.sort_unstable();
                                cand_fids.dedup();
                            }
                            let src_iter =
                                rel_has_alias.then_some(rel_id).into_iter().chain(cand_fids);
                            for src_id in src_iter {
                                let src_path = s6_rels[src_id];
                                let src_py = s6_py[src_id];
                                if !resolved_alias_cache[src_id].contains_key(fx_n.as_str()) {
                                    let src_mod = path_to_module
                                        .get(src_path)
                                        .map(String::as_str)
                                        .unwrap_or("");
                                    let src_is_pkg_init = src_path.ends_with("/__init__.py")
                                        || src_path == "__init__.py";
                                    let computed = resolve_from_import_symbol_aliases(
                                        src_py,
                                        src_path,
                                        src_mod,
                                        src_is_pkg_init,
                                        &fx_n,
                                        &module_to_all_paths,
                                        &py_files,
                                    );
                                    resolved_alias_cache[src_id].insert(fx_n.clone(), computed);
                                }
                                for (tgt_path, orig_name) in &resolved_alias_cache[src_id][&fx_n] {
                                    if alias_seen.insert((tgt_path.clone(), orig_name.clone())) {
                                        alias_queue
                                            .push_back((tgt_path.clone(), orig_name.clone()));
                                    }
                                }
                            }
                            while let Some((tgt_path, orig_name)) = alias_queue.pop_front() {
                                let Some(&tgt_id) = s6_id_by_rel.get(tgt_path.as_str()) else {
                                    continue;
                                };
                                let tgt_py = s6_py[tgt_id];
                                let mut hit_fx_in_tgt = false;
                                for tgt_fx in &tgt_py.fixtures {
                                    if (tgt_fx.name == orig_name
                                        || tgt_fx.def_symbol_name() == orig_name)
                                        && fixture_applies_to_test(
                                            &tgt_path,
                                            tgt_fx.class_name.as_deref(),
                                            rel,
                                            t_node.class_name.as_deref(),
                                            &class_ancestors,
                                        )
                                    {
                                        hit_fx_in_tgt = true;
                                        matched_fixture_def = true;
                                        if tgt_fx.scope != "function"
                                            && tgt_fx.has_deferred_teardown
                                        {
                                            t_has_deferred_non_fn_teardown = true;
                                        }
                                        if tgt_fx.markers.iter().any(|m| m == "django_db") {
                                            t_uses_db = true;
                                        }
                                        for m in &tgt_fx.markers {
                                            if config.project.is_tainted_marker(m) {
                                                let tag = format!("marker:{m}");
                                                if !t_node.taint_reasons.contains(&tag) {
                                                    t_node.taint_reasons.push(tag);
                                                }
                                            }
                                        }
                                        for r in &tgt_fx.taint_reasons {
                                            if !t_node.taint_reasons.contains(r) {
                                                t_node.taint_reasons.push(r.clone());
                                            }
                                        }
                                        if !tgt_fx.is_cache_reset_only {
                                            if tgt_path != *rel {
                                                t_prov_files.insert(tgt_path.clone());
                                            }
                                            let mut seeds = BTreeSet::new();
                                            let def_sym = tgt_fx.def_symbol_name();
                                            if tgt_py.symbols.contains_key(def_sym) {
                                                seeds.insert(def_sym.to_owned());
                                            }
                                            for rname in &tgt_fx.referenced_names {
                                                if tgt_py.symbols.contains_key(rname) {
                                                    seeds.insert(rname.clone());
                                                }
                                            }
                                            if !seeds.is_empty() {
                                                t_fx_targets.push((
                                                    tgt_path.clone(),
                                                    SymbolFilter::Named(seeds),
                                                ));
                                            }
                                            let tgt_mod = path_to_module
                                                .get(&tgt_path)
                                                .map(String::as_str)
                                                .unwrap_or("");
                                            for m in &tgt_fx.local_import_targets {
                                                if let Some(expanded) =
                                                    fx_local_targets_cache[tgt_id].get(m.as_str())
                                                {
                                                    t_fx_targets.extend(expanded.iter().cloned());
                                                    continue;
                                                }
                                                let mut acc = Vec::new();
                                                for target in resolve_fixture_local_target(
                                                    m,
                                                    &tgt_path,
                                                    tgt_mod,
                                                    &module_to_all_paths,
                                                    &py_files,
                                                ) {
                                                    let filt = fixture_local_target_filter(
                                                        m, &target, &py_files,
                                                    );
                                                    let inits =
                                                        package_init_ancestors(&target, &py_files);
                                                    acc.push((target, filt));
                                                    for init_path in inits {
                                                        acc.push((
                                                            init_path,
                                                            SymbolFilter::PreambleOnly,
                                                        ));
                                                    }
                                                }
                                                t_fx_targets.extend(acc.iter().cloned());
                                                fx_local_targets_cache[tgt_id]
                                                    .insert(m.clone(), acc);
                                            }
                                        }
                                        for dep_p in &tgt_fx.params {
                                            if t_seen_fx.insert(dep_p.clone()) {
                                                t_fx_queue.push_back(dep_p.clone());
                                            }
                                        }
                                    }
                                }
                                if !hit_fx_in_tgt {
                                    if !resolved_alias_cache[tgt_id]
                                        .contains_key(orig_name.as_str())
                                    {
                                        let tgt_mod = path_to_module
                                            .get(&tgt_path)
                                            .map(String::as_str)
                                            .unwrap_or("");
                                        let tgt_is_pkg_init = tgt_path.ends_with("/__init__.py")
                                            || tgt_path == "__init__.py";
                                        let computed = resolve_from_import_symbol_aliases(
                                            tgt_py,
                                            &tgt_path,
                                            tgt_mod,
                                            tgt_is_pkg_init,
                                            &orig_name,
                                            &module_to_all_paths,
                                            &py_files,
                                        );
                                        resolved_alias_cache[tgt_id]
                                            .insert(orig_name.clone(), computed);
                                    }
                                    for (next_path, next_orig) in
                                        &resolved_alias_cache[tgt_id][&orig_name]
                                    {
                                        if alias_seen.insert((next_path.clone(), next_orig.clone()))
                                        {
                                            alias_queue
                                                .push_back((next_path.clone(), next_orig.clone()));
                                        }
                                    }
                                    if has_in_repo_fixture_binding(tgt_py, &orig_name) {
                                        matched_fixture_def = true;
                                        t_has_deferred_non_fn_teardown = true;
                                        if tgt_path != *rel {
                                            t_prov_files.insert(tgt_path.clone());
                                        }
                                        if tgt_py.symbols.contains_key(&orig_name) {
                                            t_fx_targets.push((
                                                tgt_path.clone(),
                                                SymbolFilter::Named(BTreeSet::from([
                                                    orig_name.clone()
                                                ])),
                                            ));
                                        }
                                        if let Some(cond_rs) =
                                            tgt_py.conditional_symbol_taint_reasons.get(&orig_name)
                                        {
                                            for r in cond_rs {
                                                if !t_node.taint_reasons.contains(r) {
                                                    t_node.taint_reasons.push(r.clone());
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // Call-form or factory fixtures (`server = pytest.fixture(...)(fn)`):
                        // if an active fixture name has no extracted `FixtureDef` yet matches a
                        // local non-import binding in `parsed` or an in-scope provider, fail closed
                        // on deferred teardown while leaving external/builtin fixtures untouched.
                        if !matched_fixture_def
                            && let Some(binding_fids) =
                                fixture_binding_files_by_name.get(fx_n.as_str())
                        {
                            let rel_bound = binding_fids.binary_search(&rel_id).is_ok();
                            let iter = rel_bound.then_some(rel_id).into_iter().chain(
                                binding_fids.iter().copied().filter(|&fid| {
                                    fid != rel_id && in_scope_epoch[fid] == cur_scope_epoch
                                }),
                            );
                            for src_id in iter {
                                let src_path = s6_rels[src_id];
                                let src_py = s6_py[src_id];
                                // A provider may define an ordinary function with the same
                                // name as a direct pytest parameter. Keep the binding, its
                                // dependencies and its lifecycle group even in that case.
                                if src_id != rel_id
                                    && verified_direct_param_collision(
                                        &t_node,
                                        &fx_n,
                                        src_py,
                                        forward_deps.get(rel).and_then(|deps| deps.get(src_path)),
                                        dynamic,
                                    )
                                {
                                    direct_parameter_binding = true;
                                } else {
                                    t_has_deferred_non_fn_teardown = true;
                                }
                                if src_id != rel_id {
                                    t_prov_files.insert(src_path.to_owned());
                                }
                                if src_py.symbols.contains_key(&fx_n) {
                                    t_fx_targets.push((
                                        src_path.to_owned(),
                                        SymbolFilter::Named(BTreeSet::from([fx_n.clone()])),
                                    ));
                                }
                                if let Some(cond_rs) =
                                    src_py.conditional_symbol_taint_reasons.get(&fx_n)
                                {
                                    for r in cond_rs {
                                        if !t_node.taint_reasons.contains(r) {
                                            t_node.taint_reasons.push(r.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if t_uses_db == prev_db && t_fx_queue.is_empty() {
                        break;
                    }
                }

                t_node.uses_django_db = t_uses_db;
                t_node.markers.sort();
                t_node.markers.dedup();
                t_node.taint_reasons.sort();
                t_node.taint_reasons.dedup();

                let idx = tests.len();
                tests.push(t_node);
                per_test_active_fixtures.push(t_seen_fx);
                only_direct_parameter_bindings
                    .push(direct_parameter_binding && !t_has_deferred_non_fn_teardown);
                per_test_deferred_non_fn_teardown
                    .push(t_has_deferred_non_fn_teardown || direct_parameter_binding);
                per_test_provider_files.push(t_prov_files);
                per_test_fixture_targets.push(t_fx_targets);
                tests_by_file.entry(rel.clone()).or_default().push(idx);
            }
        }

        // Pytest collects one DoctestItem per text file containing examples. Keep
        // the file even when it has no visible prompts (e.g. a streamed asset).
        // Pytest still does the collection and execution. Never use an estimate
        // of the examples to serve a cache hit or narrow the file to a selector.
        for rel in all_paths {
            if rel.ends_with(".py")
                || !config.project.matches_doctest_filename(rel)
                || !within_collection(rel)
            {
                continue;
            }
            let indices = tests_by_file.entry(rel.clone()).or_default();
            if !tree.get(rel).is_some_and(|bytes| {
                bytes
                    .split(|&b| b == b'\n')
                    .any(|line| line.trim_ascii_start().starts_with(b">>>"))
            }) {
                continue;
            }
            let name = rel.rsplit('/').next().unwrap_or(rel);
            indices.push(tests.len());
            tests.push(TestNode {
                nodeid: format!("{rel}::{name}"),
                file_path: rel.clone(),
                symbol_name: name.to_owned(),
                class_name: None,
                markers: vec![],
                fixture_params: vec![],
                is_unittest_subclass: false,
                uses_django_db: false,
                uses_django_client_or_url: false,
                uses_django_admin: false,
                ast_hash: raw_hashes[rel].clone(),
                taint_reasons: vec!["doctest:unparsed_examples".to_owned()],
                uses_checkout_location: false,
            });
            per_test_active_fixtures.push(BTreeSet::new());
            only_direct_parameter_bindings.push(false);
            per_test_deferred_non_fn_teardown.push(false);
            per_test_provider_files.push(BTreeSet::new());
            per_test_fixture_targets.push(Vec::new());
        }

        // Materialize `O(T + M)` virtual Django category hubs (replacing `O(T * M)` Cartesian edges).
        if is_django_project {
            let mut wire_hub =
                |hub: &str, kind: EdgeKind, consumers: &[String], targets: &BTreeSet<String>| {
                    if consumers.is_empty() || targets.is_empty() {
                        return;
                    }
                    for c in consumers {
                        add_edge(&mut forward_deps, c, hub, kind, SymbolFilter::All, None);
                    }
                    for t in targets {
                        add_edge(&mut forward_deps, hub, t, kind, SymbolFilter::All, None);
                    }
                };
            wire_hub(
                HUB_DJANGO_MODELS,
                EdgeKind::DjangoDbModels,
                &models_hub_consumers,
                &django_models_files,
            );
            wire_hub(
                HUB_DJANGO_MIGRATIONS,
                EdgeKind::DjangoDbMigrations,
                &migrations_hub_consumers,
                &django_migration_files,
            );
            wire_hub(
                HUB_DJANGO_SETTINGS,
                EdgeKind::DjangoSettings,
                &settings_hub_consumers,
                &django_conf_files,
            );
            wire_hub(
                HUB_DJANGO_BACKENDS,
                EdgeKind::StaticImport,
                &backends_hub_consumers,
                &django_backend_files,
            );
            wire_hub(
                HUB_DJANGO_ADMIN,
                EdgeKind::DjangoAdmin,
                &admin_hub_consumers,
                &django_admin_files,
            );
            let django_admin_templates: BTreeSet<String> = django_template_files
                .iter()
                .filter(|t| t.contains("admin"))
                .cloned()
                .collect();
            wire_hub(
                HUB_DJANGO_ADMIN_TEMPLATES,
                EdgeKind::DjangoUrlsTemplates,
                &admin_tpl_hub_consumers,
                &django_admin_templates,
            );
            let mut django_urls_and_templates = django_url_view_files.clone();
            django_urls_and_templates.extend(django_template_files.iter().cloned());
            wire_hub(
                HUB_DJANGO_URLS_TEMPLATES,
                EdgeKind::DjangoUrlsTemplates,
                &urls_tpl_hub_consumers,
                &django_urls_and_templates,
            );
        }

        // Verified children load exact source bytes as data. All other launches
        // keep the broad execution mask and the original process taint.
        let verified_children = python_children::verified_files(
            tree,
            &mut py_files,
            dynamic,
            &config.project,
            &module_to_path,
        );
        // 7. Merge dynamic traces (if provided) into forward edges & dir watchers
        let mut has_dynamic_traces = false;
        let mut file_durations_ms = BTreeMap::new();
        let mut dynamic_file_refs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut subprocess_test_files: BTreeSet<_> = tests_by_file
            .keys()
            .filter(|path| {
                py_files
                    .get(*path)
                    .is_some_and(python_children::uses_launcher)
                    && !verified_children.contains(*path)
            })
            .cloned()
            .collect();
        let mut initializer_preamble_traces = BTreeMap::new();
        let mut call_monitoring_skipped_files = BTreeSet::new();
        let mut unversioned_input_files = BTreeSet::new();
        let is_windows_env = is_windows_platform_tag(&config.platform_tag);
        if let Some(dyn_idx) = dynamic
            && !dyn_idx.is_empty()
        {
            has_dynamic_traces = true;
            file_durations_ms = dyn_idx.file_durations_ms.clone();
            // A test file only contributes to its own forward edges. Give each task
            // the existing edges for that file, then merge the reverse lookups below.
            let inputs: Vec<_> = dyn_idx
                .by_test_file
                .iter()
                .filter(|(test_file, _)| {
                    py_files.contains_key(*test_file) || tests_by_file.contains_key(*test_file)
                })
                .map(|(test_file, agg)| {
                    if tests_by_file.contains_key(test_file)
                        && needs_runtime_check(
                            agg,
                            &raw_hashes,
                            verified_boot_absence,
                            is_windows_env,
                        )
                    {
                        unversioned_input_files.insert(test_file.clone());
                    }
                    if agg.taint_reasons.contains("dynamic:subprocess.Popen")
                        && tests_by_file.contains_key(test_file)
                        && !verified_children.contains(test_file)
                    {
                        subprocess_test_files.insert(test_file.clone());
                    }
                    if agg.call_monitoring_skipped && tests_by_file.contains_key(test_file) {
                        call_monitoring_skipped_files.insert(test_file.clone());
                    }
                    let (file, edges) = match forward_deps.remove_entry(test_file) {
                        Some((file, edges)) => (file, Some(edges)),
                        None => (test_file.clone(), None),
                    };
                    (file, agg, edges)
                })
                .collect();
            let build_overlay = |(test_file, agg, existing): (
                String,
                &AggregatedDynamicDeps,
                Option<BTreeMap<String, EdgeDetail>>,
            )| {
                let had_edges = existing.is_some();
                let mut edges = existing.unwrap_or_default();
                let mut file_refs = BTreeSet::new();
                let mut watched_dirs = BTreeSet::new();
                let mut add_dynamic_edge = |to: &str, kind: EdgeKind, filter: SymbolFilter| {
                    if test_file.as_str() != to {
                        edges
                            .entry(to.to_owned())
                            .or_default()
                            .record(kind, filter, None);
                    }
                };
                // Group observed `rel_path::qualname` symbols by target file when available
                let mut syms_by_file: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
                let mut initializer_entries = BTreeMap::new();
                for sym_entry in &agg.executed_symbols {
                    if let Some((f, q)) = sym_entry.split_once("::") {
                        let path = normalize_rel_path(f);
                        if agg.verified_symbols
                            && (path == "__init__.py" || path.ends_with("/__init__.py"))
                            && py_files.get(&path).is_some_and(|p| {
                                !p.defines_module_getattr && !p.namespace_scoped_symbols.is_empty()
                            })
                        {
                            // Collection can enter a function before a test has an active
                            // capture. Include its symbol even if the trace's file set omits it.
                            let module = q == "<module>";
                            initializer_entries
                                .entry(path.clone())
                                .and_modify(|only_module| *only_module &= module)
                                .or_insert(module);
                        }
                        let top_sym = q.split('.').next().unwrap_or(q);
                        if !top_sym.is_empty() && !top_sym.starts_with('<') {
                            syms_by_file
                                .entry(path)
                                .or_default()
                                .insert(top_sym.to_string());
                        }
                    }
                }

                // A collection hook can enter a module before executed_py_files starts.
                // Preserve these calls and their imports in the executable closure.
                let finder_symbols = (!agg.finder_dirs.is_empty()
                    && agg.verified_pep669_audit
                    && agg.verified_symbols
                    && !agg
                        .taint_reasons
                        .contains("dynamic:unverified_directory_path")
                    && py_files.get(&test_file).is_some_and(|p| {
                        !p.parse_fallback
                            && (!p.uses_dynamic_file_exec
                                || (agg.verified_reflect_lines
                                    && agg.all_passed()
                                    && agg.taint_reasons.is_empty()
                                    && agg.run_module_count == agg.dynamic_test_count
                                    // Importing runpy sets module_dynamic_file_exec.
                                    // Reject mixed loaders and any additional dynamic reason.
                                    && p.dynamic_import_reasons.as_slice() == ["import:runpy", "runpy.run_module"]))
                    }))
                .then(|| agg.inventory_symbol_paths(&agg.finder_dirs))
                .flatten();
                for py_dep in agg.executed_py_files.iter().chain(
                    finder_symbols
                        .iter()
                        .flatten()
                        .filter(|path| !agg.executed_py_files.contains(*path)),
                ) {
                    let norm_py = normalize_rel_path(py_dep);
                    if !norm_py.is_empty() {
                        file_refs.insert(norm_py.clone());
                    }
                    if let Some(target_parsed) = py_files.get(&norm_py) {
                        let filter = match syms_by_file.get(&norm_py) {
                            Some(set) if !set.is_empty() && !target_parsed.parse_fallback => {
                                // PEP 669 `PY_START` fires strictly on code-object entry (`def` /
                                // `async def` and initial `<module>` / `class` body execution); it
                                // never fires when reading a `SymbolKind::Constant`, reading class
                                // attributes or synthesized `@dataclass` methods on an already
                                // constructed `SymbolKind::Class`, or reading re-exported
                                // `ImportedName` / `StdlibImport` bindings. Retain all non-`Function`
                                // top-level symbols alongside observed `Function` symbols so uncalled
                                // functions stay pruned while constant and class-attribute edits
                                // invalidate TIA and CAS!
                                let mut augmented = set.clone();
                                for (sym_name, sym_def) in &target_parsed.symbols {
                                    if sym_def.kind != SymbolKind::Function {
                                        augmented.insert(sym_name.clone());
                                    }
                                }
                                SymbolFilter::Named(augmented)
                            }
                            _ => SymbolFilter::All,
                        };
                        add_dynamic_edge(&norm_py, EdgeKind::DynamicTracePy, filter);
                    } else if raw_hashes.contains_key(&norm_py)
                        || finder_symbols
                            .as_ref()
                            .is_some_and(|paths| paths.contains(&norm_py))
                    {
                        // Keep an unindexed collection symbol in the closure too. Its missing
                        // digest must prevent reuse even if the directory membership is stable.
                        // Compiled templates (e.g. Jinja2/Mako `.html` code objects whose
                        // `co_filename` resolves to an indexed non-Python asset) appear in
                        // PEP 669 `executed_py_files`; wire them into TIA and CAS closures.
                        add_dynamic_edge(&norm_py, EdgeKind::DynamicTraceAsset, SymbolFilter::All);
                    }
                }
                for asset_dep in agg.read_assets.iter().chain(&agg.boot_absent_assets) {
                    let norm_asset = normalize_rel_path(asset_dep);
                    if !norm_asset.is_empty() {
                        file_refs.insert(norm_asset.clone());
                    }
                    if raw_hashes.contains_key(&norm_asset) {
                        add_dynamic_edge(
                            &norm_asset,
                            EdgeKind::DynamicTraceAsset,
                            SymbolFilter::All,
                        );
                    }
                }
                for dir in &agg.listed_dirs {
                    if finder_symbols.is_some() && agg.finder_dirs.contains(dir) {
                        continue;
                    }
                    let norm_dir = normalize_rel_path(dir).trim_matches('/').to_string();
                    if norm_dir.is_empty() {
                        continue;
                    }
                    watched_dirs.insert(norm_dir.clone());
                    if norm_dir == "." {
                        for &path in &sorted_paths {
                            if !path.contains('/') {
                                add_dynamic_edge(
                                    path,
                                    EdgeKind::DynamicTraceAsset,
                                    SymbolFilter::All,
                                );
                            }
                        }
                        continue;
                    }
                    let prefix = format!("{norm_dir}/");
                    for &path in sorted_paths
                        .range(prefix.as_str()..)
                        .take_while(|p| p.starts_with(prefix.as_str()))
                    {
                        add_dynamic_edge(path, EdgeKind::DynamicTraceAsset, SymbolFilter::All);
                    }
                }
                // FileFinder reads names. Keep the full content and selection edges,
                // leaving execution evidence from imports, reads and other scans intact.
                for dir in agg.finder_dirs.iter().filter(|_| finder_symbols.is_some()) {
                    watched_dirs.insert(dir.clone());
                    let prefix = format!("{dir}/");
                    for &path in sorted_paths
                        .range(prefix.as_str()..)
                        .take_while(|p| p.starts_with(prefix.as_str()))
                    {
                        if path == test_file {
                            continue;
                        }
                        let edge = edges.entry(path.to_owned()).or_default();
                        edge.kinds.insert(EdgeKind::DynamicTraceAsset);
                        edge.symbols = SymbolFilter::All;
                        edge.caller_symbols = None;
                    }
                }
                (
                    test_file,
                    (had_edges || !edges.is_empty()).then_some(edges),
                    file_refs,
                    watched_dirs,
                    initializer_entries
                        .into_iter()
                        .filter_map(|(path, only_module)| only_module.then_some(path))
                        .collect::<BTreeSet<_>>(),
                )
            };
            let overlays: Vec<_> = inputs.into_par_iter().map(build_overlay).collect();
            for (test_file, edges, file_refs, watched_dirs, initializers) in overlays {
                if !initializers.is_empty() {
                    initializer_preamble_traces.insert(test_file.clone(), initializers);
                }
                for path in file_refs {
                    dynamic_file_refs
                        .entry(path)
                        .or_default()
                        .insert(test_file.clone());
                }
                for path in watched_dirs {
                    dir_watchers
                        .entry(path)
                        .or_default()
                        .insert(test_file.clone());
                }
                if let Some(edges) = edges {
                    forward_deps.insert(test_file, edges);
                }
            }
        }

        // 7b. Build reverse dependency adjacency map & dense integer graph index BEFORE
        //     propagating transitive `env_vars_read`, reachability, and safety taints.
        let mut reverse_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut has_asset_incoming: BTreeSet<String> = BTreeSet::new();
        let mut all_node_set: BTreeSet<String> = BTreeSet::new();
        for k in raw_hashes.keys() {
            all_node_set.insert(k.clone());
        }
        for k in py_files.keys() {
            all_node_set.insert(k.clone());
        }
        for k in tests_by_file.keys() {
            all_node_set.insert(k.clone());
        }
        for (from, deps) in &forward_deps {
            all_node_set.insert(from.clone());
            for (to, detail) in deps {
                all_node_set.insert(to.clone());
                reverse_deps
                    .entry(to.clone())
                    .or_default()
                    .insert(from.clone());
                if !is_virtual_hub_node(to)
                    && detail.kinds.iter().any(|kind| {
                        matches!(
                            kind,
                            EdgeKind::RepoAssetLiteral
                                | EdgeKind::RepoAssetDirPrefix
                                | EdgeKind::DynamicTraceAsset
                        )
                    })
                {
                    has_asset_incoming.insert(to.clone());
                }
            }
        }

        let node_names: Vec<String> = all_node_set.into_iter().collect();
        let num_nodes = node_names.len();
        let mut node_index: HashMap<String, u32> = HashMap::with_capacity(num_nodes);
        let mut node_meta: Vec<NodeMeta> = Vec::with_capacity(num_nodes);
        for (idx, name) in node_names.iter().enumerate() {
            node_index.insert(name.clone(), idx as u32);
            let is_hub = is_virtual_hub_node(name);
            let py = py_files.get(name);
            let raw_h = raw_hashes.get(name).cloned();
            node_meta.push(NodeMeta {
                is_py: py.is_some(),
                is_hub,
                is_pkg_init: name == "__init__.py" || name.ends_with("/__init__.py"),
                has_lookup_probe: py.is_some_and(|p| p.has_lookup_probe),
                parse_fallback: py.is_some_and(|p| p.parse_fallback),
                uses_source_introspection: py.is_some_and(|p| p.uses_source_introspection),
                uses_unresolved_namespace: py.is_some_and(|p| p.uses_unresolved_namespace),
                can_exec_assets: if is_hub {
                    false
                } else {
                    py.map(|p| p.parse_fallback || p.uses_dynamic_file_exec)
                        .unwrap_or(true)
                },
                raw_hash: raw_h,
                py_raw_hash: py.map(|p| p.raw_hash.clone()).unwrap_or_default(),
                ast_hash: py.map(|p| p.ast_hash.clone()).unwrap_or_default(),
                preamble_hash: py
                    .map(|p| p.module_preamble_hash.clone())
                    .unwrap_or_default(),
            });
        }

        let mut fwd_adj: Vec<Vec<CompiledEdge>> = vec![Vec::new(); num_nodes];
        // Reverse adjacency `(caller_id, is_non_transitive_asset_edge)` for fast multi-source reverse BFS.
        let mut rev_exec_adj: Vec<Vec<(u32, bool)>> = vec![Vec::new(); num_nodes];
        for (from, deps) in &forward_deps {
            let from_id = node_index[from];
            let from_meta = &node_meta[from_id as usize];
            let adj_list = &mut fwd_adj[from_id as usize];
            adj_list.reserve(deps.len());
            for (to, detail) in deps {
                let to_id = node_index[to];
                let to_meta = &node_meta[to_id as usize];
                let only_repo_asset = edge_is_only_repo_asset(detail);
                let non_transitive_asset =
                    only_repo_asset && to_meta.is_py && !from_meta.can_exec_assets;
                rev_exec_adj[to_id as usize].push((from_id, non_transitive_asset));
                adj_list.push(CompiledEdge {
                    next_id: to_id,
                    allows_restricted: detail.kinds.contains(&EdgeKind::StaticImport)
                        || detail.kinds.contains(&EdgeKind::PackageInit),
                    only_repo_asset,
                    // The finder overlay adds its kind last, without a symbol
                    // observation. Even one independent read calls record().
                    finder_only: only_repo_asset
                        && detail.non_fixture_symbols.is_none()
                        && detail.kinds.len() == 1
                        && detail.kinds.contains(&EdgeKind::DynamicTraceAsset),
                    has_asset_kind: detail.kinds.iter().any(|k| {
                        matches!(
                            k,
                            EdgeKind::RepoAssetLiteral
                                | EdgeKind::RepoAssetDirPrefix
                                | EdgeKind::DynamicTraceAsset
                        )
                    }),
                    only_settings: detail.kinds.len() == 1
                        && detail.kinds.contains(&EdgeKind::DjangoSettings),
                    pure_import_kinds: detail.kinds.iter().all(|k| {
                        matches!(
                            k,
                            EdgeKind::StaticImport | EdgeKind::LazyImport | EdgeKind::PackageInit
                        )
                    }),
                    has_conftest_or_plugin_kind: detail.kinds.contains(&EdgeKind::ConftestFile)
                        || detail.kinds.contains(&EdgeKind::ConftestPlugin),
                    taint_pure_import_kinds: detail
                        .kinds
                        .iter()
                        .filter(|k| {
                            !matches!(
                                k,
                                EdgeKind::ConftestFile
                                    | EdgeKind::ConftestPlugin
                                    | EdgeKind::FixtureDep
                            )
                        })
                        .all(|k| {
                            matches!(
                                k,
                                EdgeKind::StaticImport
                                    | EdgeKind::LazyImport
                                    | EdgeKind::ConftestTopImport
                                    | EdgeKind::PackageInit
                            )
                        }),
                    symbols: detail.symbols.clone(),
                    caller_symbols: detail.caller_symbols.clone(),
                    non_fixture_symbols: if is_conftest_path(to) {
                        detail.non_fixture_no_file_dyn_symbols.clone()
                    } else {
                        detail.non_fixture_symbols.clone()
                    },
                    non_fixture_caller_symbols: detail.non_fixture_caller_symbols.clone(),
                    local_bindings: detail.local_bindings.clone(),
                });
            }
        }

        // Precompute `test_reachable` via a single O(V + E) multi-source BFS from `tests_by_file`.
        let mut test_reachable = vec![false; num_nodes];
        let mut tr_queue: VecDeque<u32> = VecDeque::new();
        for tf in tests_by_file.keys() {
            if let Some(&id) = node_index.get(tf)
                && !test_reachable[id as usize]
            {
                test_reachable[id as usize] = true;
                tr_queue.push_back(id);
            }
        }
        while let Some(curr_id) = tr_queue.pop_front() {
            for edge in &fwd_adj[curr_id as usize] {
                if !test_reachable[edge.next_id as usize] {
                    test_reachable[edge.next_id as usize] = true;
                    tr_queue.push_back(edge.next_id);
                }
            }
        }

        let is_test_node: Vec<bool> = node_names
            .iter()
            .map(|name| tests_by_file.contains_key(name))
            .collect();

        // An unindexed path can be absent or ignored. Neither Git nor an open
        // trace observes a successful existence or size check. Follow only executable
        // edges from those probes and prevent hits from the opposite state.
        let mut unindexed_probes = BTreeSet::new();
        let mut probes: Vec<_> = py_files
            .iter()
            .filter(|(_, py)| {
                py.existence_probes
                    .iter()
                    .any(|p| !raw_hashes.contains_key(p) && !all_dirs.contains(p))
            })
            .map(|(path, _)| node_index[path] as usize)
            .collect();
        let mut visited = HashSet::new();
        while let Some(id) = probes.pop() {
            if !visited.insert(id) {
                continue;
            }
            if is_test_node[id] {
                unindexed_probes.insert(node_names[id].clone());
            }
            for &(caller, asset_only) in &rev_exec_adj[id] {
                if !asset_only {
                    probes.push(caller as usize);
                }
            }
        }
        unversioned_input_files.extend(unindexed_probes.iter().cloned());

        // A clean diff is not a baseline for environment or untracked
        // file reads. Before observing a test, follow executable imports
        // back from these inputs. Keep this separate from existence probes,
        // which must also block result hits even with a trace.
        let mut pending: Vec<_> = py_files
            .iter()
            .filter(|(_, py)| {
                py.uses_unresolvable_content_asset_io
                    || py.uses_unresolvable_audited_asset_io
                    || py
                        .asset_path_refs
                        .iter()
                        .any(|p| !raw_hashes.contains_key(p) && !all_dirs.contains(p))
            })
            .map(|(path, _)| node_index[path] as usize)
            .collect();
        visited.clear();
        while let Some(id) = pending.pop() {
            if !visited.insert(id) {
                continue;
            }
            let file = &node_names[id];
            if is_test_node[id] && dynamic.is_none_or(|idx| !idx.by_test_file.contains_key(file)) {
                unversioned_input_files.insert(file.clone());
            }
            pending.extend(
                rev_exec_adj[id]
                    .iter()
                    .filter_map(|&(caller, asset_only)| (!asset_only).then_some(caller as usize)),
            );
        }

        // Precompute `potential_source_introspection_test_files` via multi-source reverse BFS,
        // retaining `seen_si` for narrowing symbol-aware namespace/fallback closure proofs below.
        let mut potential_source_introspection_test_files: BTreeSet<String> = BTreeSet::new();
        let mut seen_si = vec![false; num_nodes];
        {
            let mut q_si: VecDeque<u32> = VecDeque::new();
            for (idx, meta) in node_meta.iter().enumerate() {
                if meta.uses_source_introspection {
                    seen_si[idx] = true;
                    q_si.push_back(idx as u32);
                }
            }
            while let Some(curr_id) = q_si.pop_front() {
                let cid = curr_id as usize;
                if is_test_node[cid] {
                    potential_source_introspection_test_files.insert(node_names[cid].clone());
                }
                for &(caller_id, non_trans_asset) in &rev_exec_adj[cid] {
                    if !non_trans_asset && !seen_si[caller_id as usize] {
                        seen_si[caller_id as usize] = true;
                        q_si.push_back(caller_id);
                    }
                }
            }
        }

        // 7c. Propagate transitive `env_vars_read` from the (typically sparse) set of Python files
        //     that read `os.environ` back to reaching test files via reverse BFS over `py_files` + hubs!
        let mut file_transitive_env_keys: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let env_sources: Vec<(u32, &Vec<String>)> = py_files
            .iter()
            .filter(|(_, p)| !p.env_vars_read.is_empty())
            .filter_map(|(f, p)| node_index.get(f).map(|&id| (id, &p.env_vars_read)))
            .collect();
        if !env_sources.is_empty() {
            // Reverse edges limited strictly to `(py_files || hub)` and `!only_repo_asset`,
            // preserving 100% equivalence with per-test forward Python env walks.
            let mut rev_py_env_adj: Vec<Vec<u32>> = vec![Vec::new(); num_nodes];
            for (caller_id, edges) in fwd_adj.iter().enumerate() {
                let caller_meta = &node_meta[caller_id];
                if !caller_meta.is_py && !caller_meta.is_hub {
                    continue;
                }
                for edge in edges {
                    let next_meta = &node_meta[edge.next_id as usize];
                    if !edge.only_repo_asset && (next_meta.is_py || next_meta.is_hub) {
                        rev_py_env_adj[edge.next_id as usize].push(caller_id as u32);
                    }
                }
            }
            let reached_per_source: Vec<(&Vec<String>, Vec<u32>)> = env_sources
                .par_iter()
                .map_init(
                    || (vec![0u32; num_nodes], 0u32, VecDeque::<u32>::new()),
                    |(epochs, epoch, q), &(src_id, keys)| {
                        *epoch = epoch.wrapping_add(1);
                        if *epoch == 0 {
                            epochs.fill(0);
                            *epoch = 1;
                        }
                        let cur_epoch = *epoch;
                        q.clear();
                        let mut hit_test_ids = Vec::new();
                        epochs[src_id as usize] = cur_epoch;
                        q.push_back(src_id);
                        while let Some(curr_id) = q.pop_front() {
                            let cid = curr_id as usize;
                            if is_test_node[cid] {
                                hit_test_ids.push(curr_id);
                            }
                            for &caller_id in &rev_py_env_adj[cid] {
                                if epochs[caller_id as usize] != cur_epoch {
                                    epochs[caller_id as usize] = cur_epoch;
                                    q.push_back(caller_id);
                                }
                            }
                        }
                        (keys, hit_test_ids)
                    },
                )
                .collect();
            let is_windows = is_windows_platform_tag(&config.platform_tag);
            for (keys, hit_test_ids) in reached_per_source {
                for tf_id in hit_test_ids {
                    let entry = file_transitive_env_keys
                        .entry(node_names[tf_id as usize].clone())
                        .or_default();
                    for k in keys {
                        if is_sandbox_managed_env_key_for_platform(k, is_windows) {
                            continue;
                        }
                        let norm_k = if is_windows {
                            k.to_ascii_uppercase()
                        } else {
                            k.clone()
                        };
                        entry.insert(norm_k);
                    }
                }
            }
        }

        let file_transitive_env_vecs: HashMap<String, Vec<String>> = file_transitive_env_keys
            .into_iter()
            .filter(|(_, s)| !s.is_empty())
            .map(|(k, s)| (k, s.into_iter().collect()))
            .collect();
        for file in file_transitive_env_vecs.keys() {
            if dynamic.is_none_or(|idx| !idx.by_test_file.contains_key(file)) {
                unversioned_input_files.insert(file.clone());
            }
        }

        type VerifiedTraceFlags = (bool, bool, bool, bool, bool);
        let (test_safety, verified_trace_flags): (Vec<CacheSafety>, Vec<VerifiedTraceFlags>) =
            tests
                .par_iter()
                .enumerate()
                .map(|(idx, t)| {
                    let deferred_teardown = per_test_deferred_non_fn_teardown[idx];
                    let base = base_nodeid(&t.nodeid);
                    let has_verified_trace =
                        dynamic.is_some_and(|dyn_idx| dyn_idx.has_verified_base_trace(&base));
                    let has_verified_symbols = dynamic
                        .is_some_and(|dyn_idx| dyn_idx.has_verified_symbols_base_trace(&base));
                    let has_verified_reflect_lines = dynamic.is_some_and(|dyn_idx| {
                        dyn_idx.has_verified_reflect_lines_base_trace(&base)
                    });
                    let has_verified_getattr_ctx = dynamic
                        .is_some_and(|dyn_idx| dyn_idx.has_verified_getattr_ctx_base_trace(&base));
                    let has_verified_cwd_abspath = dynamic
                        .is_some_and(|dyn_idx| dyn_idx.has_verified_cwd_abspath_base_trace(&base));
                    let trace_flags = (
                        has_verified_trace,
                        has_verified_symbols,
                        has_verified_reflect_lines,
                        has_verified_getattr_ctx,
                        has_verified_cwd_abspath,
                    );
                    if unindexed_probes.contains(&t.file_path) {
                        return (
                            CacheSafety::TaintedAlwaysRun {
                                reasons: vec!["unindexed_existence_probe".to_owned()],
                            },
                            trace_flags,
                        );
                    }
                    let dyn_entry = dynamic.and_then(|dyn_idx| {
                        dyn_idx
                            .by_base_nodeid
                            .get(&base)
                            .or_else(|| dyn_idx.by_test_file.get(&t.file_path))
                    });
                    let Some(d) = dyn_entry else {
                        if py_files
                            .get(&t.file_path)
                            .is_some_and(python_children::uses_launcher)
                        {
                            return (
                                CacheSafety::TaintedAlwaysRun {
                                    reasons: vec!["dynamic:unverified_python_child".to_owned()],
                                },
                                trace_flags,
                            );
                        }
                        if !t.taint_reasons.is_empty() {
                            return (
                                CacheSafety::TaintedAlwaysRun {
                                    reasons: t.taint_reasons.clone(),
                                },
                                (false, false, false, false, false),
                            );
                        }
                        if let Some(env_vec) = file_transitive_env_vecs.get(&t.file_path) {
                            return (
                                CacheSafety::EnvDependentCacheable {
                                    env_keys: env_vec.clone(),
                                },
                                (false, false, false, false, false),
                            );
                        }
                        return (
                            CacheSafety::DeterministicCacheable,
                            (false, false, false, false, false),
                        );
                    };

                    let self_top_sym = t.class_name.as_deref().unwrap_or(&t.symbol_name);
                    let self_py = py_files.get(&t.file_path);
                    let self_covered_by_reflect_lines = has_verified_reflect_lines
                        && !deferred_teardown
                        && self_py
                            .is_some_and(|p| p.symbol_reflect_lines.contains_key(self_top_sym));
                    let mut taint_reasons: BTreeSet<String> = t
                        .taint_reasons
                        .iter()
                        .filter(|r| {
                            if has_verified_trace
                                && !deferred_teardown
                                && is_pep578_audited_static_taint(r)
                            {
                                return false;
                            }
                            if has_verified_getattr_ctx
                                && !deferred_teardown
                                && is_getattr_ctx_audited_static_taint(r)
                            {
                                return false;
                            }
                            if has_verified_cwd_abspath
                                && !deferred_teardown
                                && r.as_str() == crate::parser::CWD_ABSPATH_TAINT
                            {
                                return false;
                            }
                            if has_verified_reflect_lines
                                && !deferred_teardown
                                && self_py.is_some_and(|p| verified_module_binding(p, r, d))
                            {
                                return false;
                            }
                            if self_covered_by_reflect_lines
                                && is_reflect_taint_reason(r)
                                && self_py.is_some_and(|p| {
                                    !p.module_taint_reasons.iter().any(|mr| mr == *r)
                                })
                            {
                                return false;
                            }
                            true
                        })
                        .cloned()
                        .collect();
                    if !verified_children.contains(&t.file_path) {
                        taint_reasons.extend(d.taint_reasons.iter().cloned());
                        if self_py.is_some_and(python_children::uses_launcher) {
                            taint_reasons.insert("dynamic:unverified_python_child".to_owned());
                        }
                    }
                    // A warm importer may not list anything. Require an observed
                    // target even in that case and for every parameter variant.
                    if self_py.is_some_and(|p| {
                        p.symbol_dynamic_file_exec.contains(self_top_sym)
                            && p.dynamic_import_reasons
                                .iter()
                                .any(|r| r == "runpy.run_module")
                    }) && (!has_verified_reflect_lines
                        || !has_verified_symbols
                        || d.run_module_count != d.dynamic_test_count)
                    {
                        taint_reasons.insert("dynamic:unverified_run_module".to_owned());
                    }
                    for py_dep in &d.executed_py_files {
                        let norm_py = normalize_rel_path(py_dep);
                        if !norm_py.is_empty()
                            && !py_files.contains_key(&norm_py)
                            && !raw_hashes.contains_key(&norm_py)
                        {
                            taint_reasons.insert(format!("unindexed_executed_py_file:{norm_py}"));
                        }
                    }
                    for asset_dep in &d.read_assets {
                        let norm_asset = normalize_rel_path(asset_dep);
                        if !norm_asset.is_empty() && !raw_hashes.contains_key(&norm_asset) {
                            taint_reasons.insert(format!("unindexed_read_asset:{norm_asset}"));
                        }
                    }
                    for asset in &d.boot_absent_assets {
                        if !has_verified_trace || !verified_boot_absence.contains(asset) {
                            taint_reasons.insert(format!("unverified_boot_asset_absence:{asset}"));
                        }
                    }
                    if !taint_reasons.is_empty() {
                        return (
                            CacheSafety::TaintedAlwaysRun {
                                reasons: taint_reasons.into_iter().collect(),
                            },
                            trace_flags,
                        );
                    }

                    let mut env_keys: BTreeSet<String> = file_transitive_env_vecs
                        .get(&t.file_path)
                        .map(|v| v.iter().cloned().collect())
                        .unwrap_or_default();
                    for k in &d.env_vars_read {
                        if is_sandbox_managed_env_key_for_platform(k, is_windows_env) {
                            continue;
                        }
                        let norm_k = if is_windows_env {
                            k.to_ascii_uppercase()
                        } else {
                            k.clone()
                        };
                        env_keys.insert(norm_k);
                    }
                    let safety = if !env_keys.is_empty() {
                        CacheSafety::EnvDependentCacheable {
                            env_keys: env_keys.into_iter().collect(),
                        }
                    } else {
                        CacheSafety::DeterministicCacheable
                    };
                    (safety, trace_flags)
                })
                .unzip();

        // Modules referenced strictly inside `if TYPE_CHECKING:` with zero runtime dependents.
        let type_checking_only_files: BTreeSet<String> = type_checking_targets
            .into_iter()
            .filter(|p| !reverse_deps.contains_key(p) && !tests_by_file.contains_key(p))
            .collect();

        // 9. Global invalidation triggers (fail-closed `FullVerified` triggers).
        //    Inserted unconditionally so deleting or adding a trigger file in a candidate commit
        //    still triggers `FullVerified` even under `UnknownPathPolicy::MappedOnly`.
        let mut global_trigger_files = BTreeSet::new();
        for p in [
            "pyproject.toml",
            "uv.lock",
            "poetry.lock",
            "pdm.lock",
            "Pipfile.lock",
            "Pipfile",
            "pylock.toml",
            "requirements.txt",
            "pytest.toml",
            ".pytest.toml",
            "pytest.ini",
            ".pytest.ini",
            "tox.ini",
            "setup.cfg",
            "setup.py",
            ".python-version",
            ".pyrn.toml",
            "pyrn.toml",
            "conftest.py",
            "tests/conftest.py",
        ] {
            global_trigger_files.insert(p.to_string());
        }
        for path in raw_hashes.keys() {
            if is_root_dependency_manifest_trigger(path) {
                global_trigger_files.insert(path.clone());
            }
        }
        for extra in &config.project.extra_full_triggers {
            global_trigger_files.insert(normalize_rel_path(extra));
        }

        let workspace = crate::workspace::Workspace::resolve(tree, &config.project);
        let env_fingerprint =
            compute_env_fingerprint(&config, &raw_hashes, workspace.as_ref(), None);
        let project_fingerprint = compute_project_fingerprint(
            &source_roots,
            &raw_hashes,
            crate::workspace::project_hash(tree, &config.project).as_ref(),
        );

        let graph_build_ms = graph_start.elapsed().as_secs_f64() * 1000.0;
        let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;

        let timings = BuildTimings {
            total_files_indexed: raw_hashes.len(),
            py_files_parsed: py_files.len(),
            py_parse_fallbacks,
            test_files: tests_by_file.len(),
            test_nodes: tests.len(),
            parse_and_hash_ms,
            graph_build_ms,
            total_ms,
        };

        // Narrow separate candidate test cones for (a) `unresolved_namespace` / `parse_fallback`
        // and (b) transitive static `module_taint_reasons` & `SymbolDef.taint_reasons` via
        // multi-source reverse BFS over dense integer adjacency.
        let untraced_for_metadata: Vec<bool> = tests
            .par_iter()
            .enumerate()
            .map(|(idx, test)| {
                if !verified_trace_flags[idx].1 {
                    return false;
                }
                if per_test_deferred_non_fn_teardown[idx] && !only_direct_parameter_bindings[idx] {
                    return true;
                }
                let base = base_nodeid(&test.nodeid);
                let Some(d) = dynamic.and_then(|dyn_idx| dyn_idx.by_base_nodeid.get(&base)) else {
                    return true;
                };
                let active = &per_test_active_fixtures[idx];
                if active.is_empty() {
                    return false;
                }
                for prov in per_test_provider_files[idx]
                    .iter()
                    .map(String::as_str)
                    .chain(std::iter::once(test.file_path.as_str()))
                {
                    let Some(p) = py_files.get(prov) else {
                        continue;
                    };
                    for fx in &p.fixtures {
                        if fx.scope == "function" || !active.contains(&fx.name) {
                            continue;
                        }
                        if fx.class_name.is_some()
                            && fx.class_name.as_deref() != test.class_name.as_deref()
                        {
                            continue;
                        }
                        let traced = d.executed_symbols.iter().any(|entry| {
                            let Some((raw_rel, qn)) = entry.split_once("::") else {
                                return false;
                            };
                            if normalize_rel_path(raw_rel) != prov {
                                return false;
                            }
                            if let Some(ref cls) = fx.class_name {
                                let method = if fx.method_name.is_empty() {
                                    fx.name.as_str()
                                } else {
                                    fx.method_name.as_str()
                                };
                                let prefix = format!("{cls}.{method}");
                                qn == prefix
                                    || qn
                                        .strip_prefix(&prefix)
                                        .is_some_and(|rest| rest.starts_with('.'))
                            } else {
                                qn.split('.').next() == Some(fx.def_symbol_name())
                            }
                        });
                        if !traced {
                            return true;
                        }
                    }
                }
                false
            })
            .collect();
        // The direct-parameter proof is specific to root metadata. Retain
        // every existing fallback for source, namespace and fixture analysis.
        let test_has_untraced_non_fn_fixture: Vec<bool> = untraced_for_metadata
            .iter()
            .zip(only_direct_parameter_bindings)
            .map(|(other, direct)| *other || direct)
            .collect();
        let skip_reflect_in_static_bfs = !tests.is_empty()
            && verified_trace_flags
                .iter()
                .enumerate()
                .all(|(idx, &(_, has_sym, _, _, _))| {
                    has_sym && !test_has_untraced_non_fn_fixture[idx]
                });
        let mut seen_ns_fb = vec![false; num_nodes];
        let mut candidate_ns_fb_test_ids: Vec<u32> = Vec::new();
        let mut ns_node_ids: Vec<u32> = Vec::new();
        let mut fb_node_ids: Vec<u32> = Vec::new();
        let mut seen_static_taint = vec![false; num_nodes];
        let mut candidate_static_taint_test_flags = vec![false; num_nodes];
        let mut any_static_code_taint = false;
        let any_lazy_default_escape = py_files.values().any(|p| p.has_lazy_default_escape);
        let mut file_reaches_lazy_default_escape = if any_lazy_default_escape {
            vec![false; num_nodes]
        } else {
            Vec::new()
        };
        let mut file_reaches_sig_introspection = if any_lazy_default_escape {
            vec![false; num_nodes]
        } else {
            Vec::new()
        };
        let any_bare_os_escape = py_files.values().any(|p| p.has_bare_os_escape);
        let mut file_reaches_bare_os_escape = if any_bare_os_escape {
            vec![false; num_nodes]
        } else {
            Vec::new()
        };
        let mut file_reaches_mod_bare_os_escape = if any_bare_os_escape {
            vec![false; num_nodes]
        } else {
            Vec::new()
        };
        let mut file_reaches_escaped_dyn_reflect = if any_bare_os_escape {
            vec![false; num_nodes]
        } else {
            Vec::new()
        };
        let mut file_reaches_mod_escaped_dyn_reflect = if any_bare_os_escape {
            vec![false; num_nodes]
        } else {
            Vec::new()
        };
        let mut bare_os_only_test_ids: HashSet<u32> = HashSet::new();
        {
            let mut q_ns_fb: VecDeque<u32> = VecDeque::new();
            let mut q_st: VecDeque<u32> = VecDeque::new();
            let mut q_lazy_def: VecDeque<u32> = VecDeque::new();
            let mut q_sig_intro: VecDeque<u32> = VecDeque::new();
            let mut q_bare_os: VecDeque<u32> = VecDeque::new();
            let mut q_mod_bare_os: VecDeque<u32> = VecDeque::new();
            let mut q_esc_dyn: VecDeque<u32> = VecDeque::new();
            let mut q_mod_esc_dyn: VecDeque<u32> = VecDeque::new();
            for (idx, meta) in node_meta.iter().enumerate() {
                if !meta.is_hub && (meta.uses_unresolved_namespace || meta.parse_fallback) {
                    if meta.uses_unresolved_namespace {
                        ns_node_ids.push(idx as u32);
                    }
                    if meta.parse_fallback {
                        fb_node_ids.push(idx as u32);
                    }
                    seen_ns_fb[idx] = true;
                    q_ns_fb.push_back(idx as u32);
                }
                let py_opt = (!meta.is_hub && meta.is_py)
                    .then(|| py_files.get(&node_names[idx]))
                    .flatten();
                let has_static_mod_or_sym_taint = py_opt.is_some_and(|p| {
                    let keep =
                        |r: &String| !(skip_reflect_in_static_bfs && is_reflect_taint_reason(r));
                    p.module_taint_reasons.iter().any(keep)
                        || p.symbols.values().any(|s| s.taint_reasons.iter().any(keep))
                        || p.conditional_symbol_taint_reasons
                            .values()
                            .any(|rs| rs.iter().any(keep))
                });
                if has_static_mod_or_sym_taint {
                    any_static_code_taint = true;
                    seen_static_taint[idx] = true;
                    q_st.push_back(idx as u32);
                }
                if any_lazy_default_escape && let Some(p) = py_opt {
                    if p.has_lazy_default_escape {
                        file_reaches_lazy_default_escape[idx] = true;
                        q_lazy_def.push_back(idx as u32);
                    }
                    if p.module_calls_signature_introspection
                        || !p.symbol_signature_introspection.is_empty()
                    {
                        file_reaches_sig_introspection[idx] = true;
                        q_sig_intro.push_back(idx as u32);
                    }
                }
                if any_bare_os_escape && let Some(p) = py_opt {
                    if p.has_bare_os_escape {
                        file_reaches_bare_os_escape[idx] = true;
                        q_bare_os.push_back(idx as u32);
                    }
                    if p.module_bare_os_escape {
                        file_reaches_mod_bare_os_escape[idx] = true;
                        q_mod_bare_os.push_back(idx as u32);
                    }
                    if p.has_module_reflective_escape() || !p.symbol_escaped_dyn_reflect.is_empty()
                    {
                        file_reaches_escaped_dyn_reflect[idx] = true;
                        q_esc_dyn.push_back(idx as u32);
                    }
                    if p.has_module_reflective_escape() {
                        file_reaches_mod_escaped_dyn_reflect[idx] = true;
                        q_mod_esc_dyn.push_back(idx as u32);
                    }
                }
            }
            while let Some(curr_id) = q_ns_fb.pop_front() {
                let cid = curr_id as usize;
                if is_test_node[cid] {
                    candidate_ns_fb_test_ids.push(curr_id);
                }
                for &(caller_id, non_trans_asset) in &rev_exec_adj[cid] {
                    if !non_trans_asset && !seen_ns_fb[caller_id as usize] {
                        seen_ns_fb[caller_id as usize] = true;
                        q_ns_fb.push_back(caller_id);
                    }
                }
            }
            candidate_ns_fb_test_ids.sort_unstable();

            while let Some(curr_id) = q_st.pop_front() {
                let cid = curr_id as usize;
                if is_test_node[cid] {
                    candidate_static_taint_test_flags[cid] = true;
                }
                for &(caller_id, non_trans_asset) in &rev_exec_adj[cid] {
                    if !non_trans_asset && !seen_static_taint[caller_id as usize] {
                        seen_static_taint[caller_id as usize] = true;
                        q_st.push_back(caller_id);
                    }
                }
            }
            while let Some(curr_id) = q_lazy_def.pop_front() {
                for &(caller_id, non_trans_asset) in &rev_exec_adj[curr_id as usize] {
                    if !non_trans_asset && !file_reaches_lazy_default_escape[caller_id as usize] {
                        file_reaches_lazy_default_escape[caller_id as usize] = true;
                        q_lazy_def.push_back(caller_id);
                    }
                }
            }
            while let Some(curr_id) = q_sig_intro.pop_front() {
                for &(caller_id, non_trans_asset) in &rev_exec_adj[curr_id as usize] {
                    if !non_trans_asset && !file_reaches_sig_introspection[caller_id as usize] {
                        file_reaches_sig_introspection[caller_id as usize] = true;
                        q_sig_intro.push_back(caller_id);
                    }
                }
            }
            while let Some(curr_id) = q_bare_os.pop_front() {
                for &(caller_id, non_trans_asset) in &rev_exec_adj[curr_id as usize] {
                    if !non_trans_asset && !file_reaches_bare_os_escape[caller_id as usize] {
                        file_reaches_bare_os_escape[caller_id as usize] = true;
                        q_bare_os.push_back(caller_id);
                    }
                }
            }
            while let Some(curr_id) = q_mod_bare_os.pop_front() {
                for &(caller_id, non_trans_asset) in &rev_exec_adj[curr_id as usize] {
                    if !non_trans_asset && !file_reaches_mod_bare_os_escape[caller_id as usize] {
                        file_reaches_mod_bare_os_escape[caller_id as usize] = true;
                        q_mod_bare_os.push_back(caller_id);
                    }
                }
            }
            while let Some(curr_id) = q_esc_dyn.pop_front() {
                for &(caller_id, non_trans_asset) in &rev_exec_adj[curr_id as usize] {
                    if !non_trans_asset && !file_reaches_escaped_dyn_reflect[caller_id as usize] {
                        file_reaches_escaped_dyn_reflect[caller_id as usize] = true;
                        q_esc_dyn.push_back(caller_id);
                    }
                }
            }
            while let Some(curr_id) = q_mod_esc_dyn.pop_front() {
                for &(caller_id, non_trans_asset) in &rev_exec_adj[curr_id as usize] {
                    if !non_trans_asset && !file_reaches_mod_escaped_dyn_reflect[caller_id as usize]
                    {
                        file_reaches_mod_escaped_dyn_reflect[caller_id as usize] = true;
                        q_mod_esc_dyn.push_back(caller_id);
                    }
                }
            }
            if any_bare_os_escape {
                for idx in 0..num_nodes {
                    if is_test_node[idx]
                        && file_reaches_bare_os_escape[idx]
                        && file_reaches_escaped_dyn_reflect[idx]
                        && let Some(p) = py_files.get_mut(&node_names[idx])
                        && !p.has_checkout_sensitive_asset_io()
                    {
                        p.uses_unresolvable_asset_io = true;
                        p.uses_unresolvable_content_asset_io = true;
                        p.module_content_asset_io = true;
                        bare_os_only_test_ids.insert(idx as u32);
                        let r = "reflected_io:bare_os_with_escaped_dyn_attr".to_owned();
                        if !p.dynamic_import_reasons.contains(&r) {
                            p.dynamic_import_reasons.push(r);
                        }
                    }
                }
            }
        }

        let test_reads_interpreter_prefix = if let Some(dynamic) = dynamic
            && py_files
                .values()
                .any(|p| !p.interpreter_prefix_lines.is_empty())
        {
            tests
                .iter()
                .map(|test| {
                    dynamic
                        .by_base_nodeid
                        .get(&base_nodeid(&test.nodeid))
                        .is_some_and(|trace| {
                            trace.executed_symbols.iter().any(|entry| {
                                let Some((file, qualname)) = entry.split_once("::") else {
                                    return false;
                                };
                                py_files
                                    .get(&normalize_rel_path(file))
                                    .is_some_and(|parsed| {
                                        parsed
                                            .interpreter_prefix_lines
                                            .keys()
                                            .any(|scope| qual_contains_execution(scope, qualname))
                                    })
                            })
                        })
                })
                .collect()
        } else {
            Vec::new()
        };
        initializer_preamble_traces.retain(|path, _| {
            tests_by_file.get(path).is_some_and(|indices| {
                indices.iter().all(|&idx| {
                    verified_trace_flags[idx].1 && !test_has_untraced_non_fn_fixture[idx]
                })
            })
        });
        let metadata_root_files = dynamic.map_or_else(BTreeMap::new, |index| {
            index
                .by_test_file
                .iter()
                .filter(|(file, deps)| {
                    deps.has_metadata_root_observation && py_files.contains_key(*file)
                })
                .map(|(file, deps)| {
                    let kind = if deps.listed_dirs.contains(".") {
                        MetadataRootDependency::Broad
                    } else if deps.metadata_root_absent
                        && tests_by_file.get(file).is_some_and(|indices| {
                            indices.iter().all(|&idx| {
                                verified_trace_flags[idx].0
                                    && (!per_test_deferred_non_fn_teardown[idx]
                                        || verified_trace_flags[idx].1)
                                    && !untraced_for_metadata[idx]
                            })
                        })
                    {
                        MetadataRootDependency::VerifiedAbsent
                    } else {
                        MetadataRootDependency::Unverified
                    };
                    (file.clone(), kind)
                })
                .collect()
        });
        let metadata_inventory_files = dynamic.map_or_else(BTreeMap::new, |index| {
            index
                .by_test_file
                .iter()
                .filter_map(|(file, deps)| {
                    if !deps.has_verified_inventory_dirs() || py_files.get(file)?.parse_fallback {
                        return None;
                    }
                    let mut dirs = BTreeSet::new();
                    let mut covered = 0;
                    for &idx in tests_by_file.get(file)? {
                        let base = index.by_base_nodeid.get(&base_nodeid(&tests[idx].nodeid))?;
                        if !verified_trace_flags[idx].0
                            || !verified_trace_flags[idx].1
                            || test_has_untraced_non_fn_fixture[idx]
                            || per_test_deferred_non_fn_teardown[idx]
                        {
                            return None;
                        }
                        // A warned family must still run. It can corroborate a
                        // clean family's inventory only for known reflection
                        // sites in the current source, never introduce one.
                        if base.taint_reasons.is_empty() {
                            dirs.extend(
                                base.metadata_inventory_dirs
                                    .intersection(&deps.metadata_inventory_dirs)
                                    .cloned(),
                            );
                        } else if !test_safety[idx].is_tainted()
                            || !verified_trace_flags[idx].2
                            || !base
                                .taint_reasons
                                .iter()
                                .all(|reason| inventory_evaluation_site(reason, &py_files))
                        {
                            return None;
                        }
                        covered += base.dynamic_test_count;
                    }
                    // Extra dynamic siblings and records attributed to a different file
                    // cannot furnish coverage for this file's shared cache closure.
                    if dirs.is_empty() || covered != deps.dynamic_test_count {
                        return None;
                    }
                    Some((
                        file.clone(),
                        MetadataInventoryDependency {
                            dirs,
                            symbol_paths: deps
                                .inventory_symbol_paths(&deps.metadata_inventory_dirs)?,
                        },
                    ))
                })
                .collect()
        });
        let test_boot_absent_assets = dynamic.map_or_else(BTreeMap::new, |index| {
            tests
                .iter()
                .filter_map(|test| {
                    let deps = index
                        .by_base_nodeid
                        .get(&base_nodeid(&test.nodeid))
                        .or_else(|| index.by_test_file.get(&test.file_path))?;
                    if deps.boot_absent_assets.is_empty() {
                        return None;
                    }
                    Some((
                        test.nodeid.clone(),
                        deps.boot_absent_assets.iter().cloned().collect(),
                    ))
                })
                .collect()
        });
        let mut graph = Self {
            config,
            timings,
            raw_hashes,
            py_files,
            module_to_path,
            module_to_all_paths,
            path_to_module,
            forward_deps,
            reverse_deps,
            dir_watchers,
            metadata_root_files,
            metadata_inventory_files,
            tests,
            tests_by_file,
            test_safety,
            test_deferred_fixture_teardown: per_test_deferred_non_fn_teardown.clone(),
            test_boot_absent_assets,
            case_leaf_exclusions: BTreeMap::new(),
            passive_providers: BTreeMap::new(),
            test_reads_interpreter_prefix,
            initializer_preamble_traces,
            workspace,
            env_fingerprint,
            project_fingerprint,
            global_trigger_files,
            has_dynamic_traces,
            file_durations_ms,
            dynamic_file_refs,
            subprocess_test_files,
            call_monitoring_skipped_files,
            unversioned_input_files,
            source_roots,
            type_checking_only_files,
            is_django_project,
            helm_chart_roots,
            unresolved_namespace_test_files: BTreeMap::new(),
            django_db_test_files,
            django_admin_test_files,
            django_urls_test_files,
            django_settings_test_files,
            has_asset_incoming,
            potential_source_introspection_test_files,
            dynamic_mask_analysis: DynamicMaskAnalysis::default(),
            strict_dynamic_mask_analysis: OnceLock::new(),
            node_names,
            node_index,
            node_meta,
            fwd_adj,
            test_reachable,
            class_ancestors,
        };

        let (
            dynamic_mask_analysis,
            file_base_reasons,
            ns_test_files,
            per_test_dep_taints,
            taint_vocab,
        ) = {
            let node_py: Vec<Option<&ParsedPyFile>> = graph
                .node_names
                .iter()
                .map(|name| graph.py_files.get(name))
                .collect();

            // Single-pass dense `u32` parallel reverse BFS producing categorized dynamic-importer,
            // dynamic-exec, and non-lexical asset-IO bitmasks (discharged per test file when a
            // complete verified PEP 669 + PEP 578 trace proves safety).
            let dynamic_mask_analysis = graph.compute_unresolved_dynamic_mask_analysis(
                &rev_exec_adj,
                &is_test_node,
                &node_py,
                dynamic,
                &verified_trace_flags,
                &per_test_deferred_non_fn_teardown,
                &test_has_untraced_non_fn_fixture,
                &bare_os_only_test_ids,
                &file_reaches_mod_bare_os_escape,
                &file_reaches_mod_escaped_dyn_reflect,
            );

            // Exact O(V + E) SCC-condensed `unresolved_namespace` + `parse_fallback` closure proofs.
            let (file_base_reasons, ns_test_files) = if candidate_ns_fb_test_ids.is_empty() {
                (vec![None; num_nodes], BTreeMap::new())
            } else {
                graph.compute_ns_fb_closure_taints_fast(
                    &candidate_ns_fb_test_ids,
                    &ns_node_ids,
                    &fb_node_ids,
                    &seen_ns_fb,
                    &seen_si,
                    &rev_exec_adj,
                    &node_py,
                )
            };

            // Exact SCC-memoized, deduplicated per-test static dependency taint evaluation.
            let (per_test_dep_taints, taint_vocab) =
                if any_static_code_taint && candidate_static_taint_test_flags.iter().any(|&f| f) {
                    graph.compute_all_test_dep_taints_fast(
                        &seen_static_taint,
                        &candidate_static_taint_test_flags,
                        &rev_exec_adj,
                        &node_py,
                        &per_test_active_fixtures,
                        &per_test_provider_files,
                        &per_test_fixture_targets,
                    )
                } else {
                    (Vec::new(), Vec::new())
                };

            (
                dynamic_mask_analysis,
                file_base_reasons,
                ns_test_files,
                per_test_dep_taints,
                taint_vocab,
            )
        };

        graph.dynamic_mask_analysis = dynamic_mask_analysis;
        graph.unresolved_namespace_test_files = ns_test_files;

        let any_verified_trace = verified_trace_flags.iter().any(|flags| flags.0);
        let any_verified_symbols = verified_trace_flags.iter().any(|flags| flags.1);
        let any_verified_getattr_ctx = verified_trace_flags.iter().any(|flags| flags.3);
        // When an exact per-test (`by_base_nodeid`) verified PEP 669 + PEP 578 trace exists,
        // `unresolved_namespace:*` static taint is cleared (while `key.rs` still hashes full
        // `SymbolFilter::All` module ASTs across the static + dynamic closure). Without a
        // verified trace, honor `--exempt-dynamic-import` strictly for `unresolved_namespace:*`
        // (never for `parse_fallback`). `graph.unresolved_namespace_test_files` keeps full
        // unpruned entries regardless so TIA symbol pruning stays disabled in-closure.
        let file_traced_fb_reasons: Vec<Option<Vec<String>>> = if any_verified_trace {
            file_base_reasons
                .iter()
                .map(|opt| {
                    let kept: Vec<String> = opt
                        .as_ref()?
                        .iter()
                        .filter(|r| !r.starts_with("unresolved_namespace:"))
                        .cloned()
                        .collect();
                    (!kept.is_empty()).then_some(kept)
                })
                .collect()
        } else {
            Vec::new()
        };
        let file_untraced_reasons: Vec<Option<Vec<String>>> =
            if graph.config.project.exempt_dynamic_imports.is_empty() {
                file_base_reasons
            } else {
                file_base_reasons
                    .into_iter()
                    .map(|opt| {
                        let kept: Vec<String> = opt?
                            .into_iter()
                            .filter(|r| {
                                let Some(file) = r.strip_prefix("unresolved_namespace:") else {
                                    return true;
                                };
                                let mod_name = graph.path_to_module.get(file).map(String::as_str);
                                !graph
                                    .config
                                    .project
                                    .is_dynamic_import_exempt(file, mod_name)
                            })
                            .collect();
                        (!kept.is_empty()).then_some(kept)
                    })
                    .collect()
            };
        let taint_vocab_audited: Vec<bool> = if any_verified_trace {
            taint_vocab
                .iter()
                .map(|r| is_pep578_audited_static_taint(r))
                .collect()
        } else {
            Vec::new()
        };
        let taint_vocab_reflect: Vec<bool> = if any_verified_symbols {
            taint_vocab
                .iter()
                .map(|r| is_reflect_taint_reason(r))
                .collect()
        } else {
            Vec::new()
        };
        let taint_vocab_getattr_ctx: Vec<bool> = if any_verified_getattr_ctx {
            taint_vocab
                .iter()
                .map(|r| is_getattr_ctx_audited_static_taint(r))
                .collect()
        } else {
            Vec::new()
        };
        let cwd_abspath_bit = taint_vocab
            .iter()
            .position(|reason| reason == crate::parser::CWD_ABSPATH_TAINT);

        let has_any_dep_taints = !per_test_dep_taints.is_empty();
        let node_index_ref = &graph.node_index;
        let tests_ref = &graph.tests;
        let py_files_ref = &graph.py_files;
        let tests_by_file_ref = &graph.tests_by_file;
        graph
            .test_safety
            .par_iter_mut()
            .enumerate()
            .for_each(|(idx, slot)| {
                let test = &tests_ref[idx];
                let (
                    has_verified_trace,
                    has_verified_symbols,
                    has_verified_reflect_lines,
                    has_verified_getattr_ctx,
                    has_verified_cwd_abspath,
                ) = verified_trace_flags[idx];
                let deferred_teardown = per_test_deferred_non_fn_teardown[idx];
                let prune_static_reflect =
                    has_verified_symbols && !test_has_untraced_non_fn_fixture[idx];
                let clear_getattr_ctx = has_verified_getattr_ctx
                    && !deferred_teardown
                    && !test_has_untraced_non_fn_fixture[idx];
                let clear_cwd_abspath = has_verified_cwd_abspath
                    && !deferred_teardown
                    && !test_has_untraced_non_fn_fixture[idx];
                let tf_base = node_index_ref.get(&test.file_path).and_then(|&nid| {
                    if has_verified_trace && !deferred_teardown {
                        file_traced_fb_reasons[nid as usize].as_ref()
                    } else {
                        file_untraced_reasons[nid as usize].as_ref()
                    }
                });
                let dep_bits = has_any_dep_taints
                    .then(|| per_test_dep_taints[idx].as_ref())
                    .flatten();
                let mut exec_reflect_reasons: Vec<String> = Vec::new();
                if has_verified_reflect_lines && test_has_untraced_non_fn_fixture[idx] {
                    exec_reflect_reasons.extend(
                        test.taint_reasons
                            .iter()
                            .filter(|reason| {
                                reason.starts_with(TYPE_REGISTRY_TAINT_PREFIX)
                                    || reason.starts_with(TYPE_EXPORT_TAINT_PREFIX)
                            })
                            .cloned(),
                    );
                }
                if has_verified_getattr_ctx
                    && !deferred_teardown
                    && test_has_untraced_non_fn_fixture[idx]
                    && test
                        .taint_reasons
                        .iter()
                        .any(|r| is_getattr_ctx_audited_static_taint(r))
                {
                    exec_reflect_reasons.push(crate::parser::GETATTR_REQUEST_CTX_TAINT.to_owned());
                }
                if has_verified_cwd_abspath
                    && !deferred_teardown
                    && test_has_untraced_non_fn_fixture[idx]
                    && test
                        .taint_reasons
                        .iter()
                        .any(|r| r == crate::parser::CWD_ABSPATH_TAINT)
                {
                    exec_reflect_reasons.push(crate::parser::CWD_ABSPATH_TAINT.to_owned());
                }
                let dyn_base =
                    dynamic.and_then(|di| di.by_base_nodeid.get(&base_nodeid(&test.nodeid)));
                if prune_static_reflect && let Some(d) = dyn_base {
                    let mut checked_mod_files: std::collections::HashSet<String> =
                        std::collections::HashSet::new();
                    let mut push_mod_reflect = |rel: &str, out: &mut Vec<String>| {
                        if !checked_mod_files.insert(rel.to_owned()) {
                            return;
                        }
                        if let Some(p) = py_files_ref.get(rel) {
                            for r in &p.module_taint_reasons {
                                if is_reflect_taint_reason(r)
                                    && !(has_verified_reflect_lines
                                        && !deferred_teardown
                                        && verified_module_binding(p, r, d))
                                {
                                    out.push(r.clone());
                                }
                            }
                        }
                    };
                    push_mod_reflect(&test.file_path, &mut exec_reflect_reasons);
                    for py_dep in &d.executed_py_files {
                        let norm = normalize_rel_path(py_dep);
                        push_mod_reflect(&norm, &mut exec_reflect_reasons);
                    }
                    for sym_entry in &d.executed_symbols {
                        let Some((raw_rel, qualname)) = sym_entry.split_once("::") else {
                            continue;
                        };
                        let norm = normalize_rel_path(raw_rel);
                        let top_sym = qualname.split('.').next().unwrap_or("");
                        if top_sym.is_empty() || top_sym == "<module>" || top_sym.starts_with('<') {
                            push_mod_reflect(&norm, &mut exec_reflect_reasons);
                            continue;
                        }
                        let Some(p) = py_files_ref.get(&norm) else {
                            continue;
                        };
                        let covered_by_lines = has_verified_reflect_lines
                            && p.symbol_reflect_lines.contains_key(top_sym);
                        if covered_by_lines {
                            continue;
                        }
                        // A symbol trace includes class creation and calls to
                        // unrelated methods. Neither enters a lazy method.
                        let could_reflect = deferred_teardown
                            || p.class_reflect_methods.get(top_sym).is_none_or(|methods| {
                                methods.iter().any(|m| qual_contains_execution(m, qualname))
                            });
                        if could_reflect && let Some(sdef) = p.symbols.get(top_sym) {
                            for r in &sdef.taint_reasons {
                                if is_reflect_taint_reason(r) {
                                    exec_reflect_reasons.push(r.clone());
                                }
                            }
                        }
                        if let Some(cond_rs) = p.conditional_symbol_taint_reasons.get(top_sym) {
                            for r in cond_rs {
                                if is_reflect_taint_reason(r) {
                                    exec_reflect_reasons.push(r.clone());
                                }
                            }
                        }
                        for fx in &p.fixtures {
                            if fx.def_name == top_sym {
                                for r in &fx.taint_reasons {
                                    if is_reflect_taint_reason(r) {
                                        exec_reflect_reasons.push(r.clone());
                                    }
                                }
                            }
                        }
                    }
                }
                if any_lazy_default_escape {
                    let reaches_lazy_def = node_index_ref
                        .get(&test.file_path)
                        .is_some_and(|&nid| file_reaches_lazy_default_escape[nid as usize])
                        || per_test_provider_files[idx].iter().any(|prov| {
                            node_index_ref
                                .get(prov)
                                .is_some_and(|&nid| file_reaches_lazy_default_escape[nid as usize])
                        })
                        || dyn_base.is_some_and(|d| {
                            d.executed_py_files.iter().any(|py_dep| {
                                py_files_ref
                                    .get(&normalize_rel_path(py_dep))
                                    .is_some_and(|p| p.has_lazy_default_escape)
                            })
                        });
                    if reaches_lazy_def {
                        let sig_hit = if prune_static_reflect && let Some(d) = dyn_base {
                            py_files_ref
                                .get(&test.file_path)
                                .is_some_and(|p| p.module_calls_signature_introspection)
                                || d.executed_py_files.iter().any(|py_dep| {
                                    py_files_ref
                                        .get(&normalize_rel_path(py_dep))
                                        .is_some_and(|p| p.module_calls_signature_introspection)
                                })
                                || d.executed_symbols.iter().any(|sym_entry| {
                                    let Some((raw_rel, qualname)) = sym_entry.split_once("::")
                                    else {
                                        return false;
                                    };
                                    let top_sym = qualname.split('.').next().unwrap_or("");
                                    let norm = normalize_rel_path(raw_rel);
                                    py_files_ref.get(&norm).is_some_and(|p| {
                                        if top_sym.is_empty()
                                            || top_sym == "<module>"
                                            || top_sym.starts_with('<')
                                        {
                                            p.module_calls_signature_introspection
                                        } else {
                                            p.symbol_signature_introspection.contains(top_sym)
                                        }
                                    })
                                })
                        } else {
                            node_index_ref
                                .get(&test.file_path)
                                .is_some_and(|&nid| file_reaches_sig_introspection[nid as usize])
                                || per_test_provider_files[idx].iter().any(|prov| {
                                    node_index_ref.get(prov).is_some_and(|&nid| {
                                        file_reaches_sig_introspection[nid as usize]
                                    })
                                })
                        };
                        if sig_hit {
                            exec_reflect_reasons.push("call:reflect.defaults.inspect".to_owned());
                        }
                    }
                }
                if any_bare_os_escape {
                    let reaches_bare_os = if prune_static_reflect && let Some(d) = dyn_base {
                        node_index_ref
                            .get(&test.file_path)
                            .is_some_and(|&nid| file_reaches_mod_bare_os_escape[nid as usize])
                            || per_test_provider_files[idx].iter().any(|prov| {
                                node_index_ref.get(prov).is_some_and(|&nid| {
                                    file_reaches_mod_bare_os_escape[nid as usize]
                                })
                            })
                            || d.executed_py_files.iter().any(|py_dep| {
                                py_files_ref
                                    .get(&normalize_rel_path(py_dep))
                                    .is_some_and(|p| p.module_bare_os_escape)
                            })
                            || d.executed_symbols.iter().any(|sym_entry| {
                                let Some((raw_rel, qualname)) = sym_entry.split_once("::") else {
                                    return false;
                                };
                                let norm = normalize_rel_path(raw_rel);
                                py_files_ref.get(&norm).is_some_and(|p| {
                                    let use_function_scopes = !p.top_level_bare_os_escape
                                        && (norm == test.file_path
                                            || !tests_by_file_ref.contains_key(&norm));
                                    executed_symbol_has_escape(
                                        qualname,
                                        p.module_bare_os_escape,
                                        &p.symbol_bare_os_escape,
                                        use_function_scopes.then_some(&p.fn_bare_os_escape),
                                    )
                                })
                            })
                    } else {
                        node_index_ref
                            .get(&test.file_path)
                            .is_some_and(|&nid| file_reaches_bare_os_escape[nid as usize])
                            || per_test_provider_files[idx].iter().any(|prov| {
                                node_index_ref
                                    .get(prov)
                                    .is_some_and(|&nid| file_reaches_bare_os_escape[nid as usize])
                            })
                    };
                    if reaches_bare_os {
                        let esc_hit = if prune_static_reflect && let Some(d) = dyn_base {
                            let binding_trace =
                                (has_verified_reflect_lines && !deferred_teardown).then_some(d);
                            let module_escape =
                                |p| module_reflective_escape_in_trace(p, binding_trace);
                            py_files_ref.get(&test.file_path).is_some_and(module_escape)
                                || d.executed_py_files.iter().any(|py_dep| {
                                    py_files_ref
                                        .get(&normalize_rel_path(py_dep))
                                        .is_some_and(module_escape)
                                })
                                || d.executed_symbols.iter().any(|sym_entry| {
                                    let Some((raw_rel, qualname)) = sym_entry.split_once("::")
                                    else {
                                        return false;
                                    };
                                    let norm = normalize_rel_path(raw_rel);
                                    py_files_ref.get(&norm).is_some_and(|p| {
                                        let use_function_scopes = !p
                                            .has_top_level_reflective_escape()
                                            && (norm == test.file_path
                                                || !tests_by_file_ref.contains_key(&norm));
                                        if use_function_scopes
                                            && !p.fn_escaped_dyn_reflect.is_empty()
                                        {
                                            return p.fn_escaped_dyn_reflect.iter().any(|scope| {
                                                qual_contains_execution(scope, qualname)
                                                    && !trace_verified_dataclass_fields(
                                                        p,
                                                        scope,
                                                        binding_trace,
                                                    )
                                            });
                                        }
                                        executed_symbol_has_escape(
                                            qualname,
                                            module_escape(p),
                                            &p.symbol_escaped_dyn_reflect,
                                            None,
                                        )
                                    })
                                })
                        } else {
                            node_index_ref
                                .get(&test.file_path)
                                .is_some_and(|&nid| file_reaches_escaped_dyn_reflect[nid as usize])
                                || per_test_provider_files[idx].iter().any(|prov| {
                                    node_index_ref.get(prov).is_some_and(|&nid| {
                                        file_reaches_escaped_dyn_reflect[nid as usize]
                                    })
                                })
                        };
                        if esc_hit {
                            exec_reflect_reasons.push("call:reflect.dynamic_call".to_owned());
                        }
                    }
                }
                if tf_base.is_none() && dep_bits.is_none() && exec_reflect_reasons.is_empty() {
                    return;
                }
                if dep_bits.is_none()
                    && exec_reflect_reasons.is_empty()
                    && !matches!(slot, CacheSafety::TaintedAlwaysRun { .. })
                    && let Some(base_reasons) = tf_base
                {
                    *slot = CacheSafety::TaintedAlwaysRun {
                        reasons: base_reasons.clone(),
                    };
                    return;
                }
                let mut reasons: Vec<String> = Vec::with_capacity(
                    tf_base.map_or(0, Vec::len)
                        + dep_bits.map_or(0, |b| b.words.len() * 2)
                        + exec_reflect_reasons.len()
                        + 2,
                );
                if let Some(base_reasons) = tf_base {
                    reasons.extend(
                        base_reasons
                            .iter()
                            .filter(|r| {
                                !clear_cwd_abspath || r.as_str() != crate::parser::CWD_ABSPATH_TAINT
                            })
                            .cloned(),
                    );
                }
                if let Some(bits) = dep_bits {
                    for bit in bits.iter_ones() {
                        if (has_verified_trace && !deferred_teardown && taint_vocab_audited[bit])
                            || (prune_static_reflect && taint_vocab_reflect[bit])
                            || (clear_getattr_ctx && taint_vocab_getattr_ctx[bit])
                            || (clear_cwd_abspath && cwd_abspath_bit == Some(bit))
                        {
                            continue;
                        }
                        reasons.push(taint_vocab[bit].clone());
                    }
                }
                reasons.extend(exec_reflect_reasons);
                if reasons.is_empty() {
                    return;
                }
                if let CacheSafety::TaintedAlwaysRun { reasons: previous } = slot {
                    reasons.extend(previous.iter().cloned());
                }
                reasons.sort();
                reasons.dedup();
                *slot = CacheSafety::TaintedAlwaysRun { reasons };
            });
        // An open trace cannot establish the result of a stat or dynamic
        // existence probe. Use the per-test reasons after symbol and fixture
        // filtering so importing an unrelated helper does not force selection.
        for (test, safety) in graph.tests.iter().zip(&graph.test_safety) {
            if let CacheSafety::TaintedAlwaysRun { reasons } = safety
                && reasons.iter().any(|r| crate::parser::is_fs_probe_taint(r))
            {
                graph.unversioned_input_files.insert(test.file_path.clone());
            }
        }
        if let Some(index) = dynamic {
            graph.index_passive_providers(
                index,
                &per_test_active_fixtures,
                &test_has_untraced_non_fn_fixture,
            );
            graph.index_case_assets(
                index,
                &per_test_active_fixtures,
                &test_has_untraced_non_fn_fixture,
            );
        }
        graph.index_fixture_inputs(dynamic, &per_test_active_fixtures);
        if let Some(mut workspace) = graph.workspace.take() {
            workspace.index_consumers(&graph);
            graph.workspace = Some(workspace);
        }
        graph.timings.graph_build_ms = graph_start.elapsed().as_secs_f64() * 1000.0;
        graph.timings.total_ms = total_start.elapsed().as_secs_f64() * 1000.0;
        graph
    }

    /// A direct read by one test is also present in the file-wide dynamic
    /// overlay. Split only leaf bytes, without pruning any Python dependency,
    /// weakening source hashing or changing impact analysis.
    fn index_case_assets(
        &mut self,
        index: &DynamicTraceIndex,
        active: &[BTreeSet<String>],
        missing_fixture: &[bool],
    ) {
        for (file, indices) in &self.tests_by_file {
            let Some(aggregate) = index.by_test_file.get(file) else {
                continue;
            };
            if indices.len() < 2 || aggregate.read_assets.is_empty() {
                continue;
            }
            let Some(edges) = self.forward_deps.get(file) else {
                continue;
            };
            let evidence = |idx: usize| {
                let test = &self.tests[idx];
                let deps = index.by_base_nodeid.get(&test.nodeid)?;
                (test.class_name.is_none()
                    && !missing_fixture[idx]
                    && !self.test_deferred_fixture_teardown[idx]
                    && index.has_verified_base_trace(&test.nodeid)
                    && index.has_verified_symbols_base_trace(&test.nodeid)
                    && deps.dynamic_test_count == 1
                    && index.by_nodeid.contains_key(&test.nodeid)
                    && deps.executed_symbols.contains(&test.nodeid))
                .then_some(deps)
            };
            let mut candidates = BTreeMap::new();
            for path in &aggregate.read_assets {
                let Some(edge) = edges.get(path) else {
                    continue;
                };
                let Some(owner) = &edge.asset_body_owner else {
                    continue;
                };
                if edge.kinds.len() != 2
                    || !edge.kinds.contains(&EdgeKind::RepoAssetLiteral)
                    || !edge.kinds.contains(&EdgeKind::DynamicTraceAsset)
                    || self.py_files.contains_key(path)
                    || self.forward_deps.get(path).is_some_and(|d| !d.is_empty())
                    || aggregate.boot_absent_assets.contains(path)
                    || aggregate.executed_py_files.contains(path)
                {
                    continue;
                }
                // Positive evidence must tie the literal to an actual reader.
                let owner_id = format!("{file}::{owner}");
                if !indices.iter().any(|&idx| {
                    self.tests[idx].nodeid == owner_id
                        && evidence(idx).is_some_and(|d| d.read_assets.contains(path))
                }) {
                    continue;
                }
                let excluded: BTreeSet<_> = indices
                    .iter()
                    .copied()
                    .filter(|&idx| {
                        evidence(idx).is_some_and(|d| {
                            !d.read_assets.contains(path)
                                && !d
                                    .executed_symbols
                                    .iter()
                                    .any(|sym| qual_contains_execution(&owner_id, sym))
                                && !d.listed_dirs.iter().any(|dir| {
                                    dir == "."
                                        || path
                                            .strip_prefix(dir)
                                            .is_some_and(|s| s.starts_with('/'))
                                })
                        })
                    })
                    .collect();
                if !excluded.is_empty() {
                    candidates.insert(path.clone(), excluded);
                }
            }
            if candidates.is_empty() {
                continue;
            }
            // Look for any other route, even one normally pruned by symbol
            // filtering. A directory literal in an unused conftest fixture can
            // introduce otherwise unreachable Python modules. Ignore only
            // that expansion during this proof, never a read of the asset.
            let mut seen = HashSet::new();
            let mut stack = vec![file];
            while let Some(from) = stack.pop() {
                if candidates.is_empty() || !seen.insert(from) {
                    continue;
                }
                let Some(out) = self.forward_deps.get(from) else {
                    continue;
                };
                for (to, edge) in out {
                    if from == file && candidates.contains_key(to) {
                        continue;
                    }
                    if is_conftest_path(from)
                        && edge.kinds.len() == 1
                        && edge.kinds.contains(&EdgeKind::RepoAssetDirPrefix)
                        && let Some(owner) = &edge.asset_body_owner
                        && self.py_files.contains_key(to)
                        && !aggregate.executed_py_files.contains(to)
                        && !aggregate.read_assets.contains(to)
                        && let Some(fx) = self.py_files[from]
                            .fixtures
                            .iter()
                            .find(|fx| fx.class_name.is_none() && fx.def_symbol_name() == owner)
                        && fx.scope == "function"
                        && !fx.autouse
                        && !aggregate.fixtures.contains(&fx.name)
                        && !indices.iter().any(|&idx| active[idx].contains(&fx.name))
                        && !aggregate
                            .executed_symbols
                            .contains(&format!("{from}::{owner}"))
                    {
                        continue;
                    }
                    candidates.remove(to);
                    if self.forward_deps.contains_key(to) {
                        stack.push(to);
                    }
                }
            }
            if !candidates.is_empty() {
                self.case_leaf_exclusions.insert(file.clone(), candidates);
            }
        }
    }

    /// Collect merged 1-based inclusive `(start_line, end_line)` spans for every repository
    /// `rel_path::top_sym` whose static `:reflect.` taints have exact statement-line coverage,
    /// plus `\0gctx:rel_path::top_sym` entries for narrow `getattr(self, "request", ...)`
    /// context-dict methods monitored via PEP 669 local `PY_START` fail-closed tracking.
    #[must_use]
    pub fn collect_reflect_symbol_lines(&self) -> BTreeMap<String, Vec<(u32, u32)>> {
        let mut out = BTreeMap::new();
        for (rel, py) in &self.py_files {
            for (sym, spans) in &py.symbol_reflect_lines {
                if !spans.is_empty() {
                    out.insert(format!("{rel}::{sym}"), spans.clone());
                }
            }
            for (sym, spans) in &py.symbol_getattr_ctx_lines {
                if !spans.is_empty() {
                    out.insert(format!("\0gctx:{rel}::{sym}"), spans.clone());
                }
            }
            if !py.cwd_abspath_lines.is_empty() {
                out.insert(
                    format!("\0cwd:{rel}::<module>"),
                    py.cwd_abspath_lines
                        .iter()
                        .map(|&line| (line, line))
                        .collect(),
                );
            }
            for (sym, lines) in &py.interpreter_prefix_lines {
                out.insert(
                    format!("\0prefix:{rel}::{sym}"),
                    lines.iter().map(|&line| (line, line)).collect(),
                );
            }
            for (&line, reexport) in &py.guarded_reflective_reexports {
                out.insert(
                    format!("\0reexport:{}", reexport.witness(rel, line)),
                    vec![(line, line)],
                );
            }
            for (binding, site) in &py.guarded_type_exports {
                out.insert(
                    type_export_witness(py, binding),
                    vec![
                        (site.alias_line, site.alias_line),
                        (site.definition_line, site.definition_line),
                    ],
                );
            }
            if let Some(module) = self.path_to_module.get(rel) {
                for (name, registry) in &py.passive_type_registries {
                    let kind = match registry.kind {
                        TypeRegistryKind::MembershipSet => "set",
                        TypeRegistryKind::InstanceCheckTuple => "tuple",
                    };
                    out.insert(
                        format!(
                            "\0type-registry:{rel}\0{name}\0{}\0{module}\0{kind}",
                            registry.witness
                        ),
                        std::iter::once(registry.declaration)
                            .chain(registry.consumers.iter().copied())
                            .collect(),
                    );
                }
            }
            for (qualname, lines) in &py.dataclass_field_read_lines {
                out.insert(
                    format!(
                        "\0dataclass-fields:{}",
                        dataclass_field_witness(rel, qualname, lines)
                    ),
                    lines.iter().map(|&line| (line, line)).collect(),
                );
            }
        }
        out
    }

    /// Compute the full transitive forward closure for any file (returning each reachable file
    /// paired with the merged `SymbolFilter` requested on it).
    ///
    /// Mathematically dual to `compute_impact_with_symbols`:
    /// - Once a synthetic `DjangoSettings` edge is crossed, traversal continues strictly along
    ///   `StaticImport`/`PackageInit` chains (blocking `LazyImport` chains like `validate_settings -> result_storage.py`).
    /// - Under `symbol_aware = true`, if a dependency `M` is reached ONLY via `SymbolFilter::Named(S)`
    ///   (and never via `SymbolFilter::All`), `M`'s symbol filter stays `Named(S)`, allowing `key.rs`
    ///   to hash only `M.module_preamble_hash + intra_deps(S)`!
    #[must_use]
    pub fn transitive_deps_detailed(
        &self,
        start_file: &str,
        symbol_aware: bool,
    ) -> BTreeMap<String, SymbolFilter> {
        let Some(indexed) = self.dependency_closure_indexed(start_file, symbol_aware) else {
            let mut paths = BTreeMap::new();
            if !is_virtual_hub_node(start_file) {
                paths.insert(start_file.to_owned(), SymbolFilter::All);
            }
            return paths;
        };
        let mut paths = BTreeMap::new();
        for (i, slot) in indexed.visited.into_iter().enumerate() {
            if self.node_meta[i].is_hub {
                continue;
            }
            if let Some((_r, _exp, filter)) = slot {
                paths.insert(self.node_names[i].clone(), filter);
            }
        }
        paths
    }

    pub(crate) fn dependency_closure_indexed(
        &self,
        start_file: &str,
        symbol_aware: bool,
    ) -> Option<IndexedClosure> {
        self.dependency_closure_with_scope(start_file, symbol_aware, None, None)
    }

    pub(crate) fn cache_dependency_closure_indexed(
        &self,
        start_file: &str,
        symbol_aware: bool,
        inventories: Option<&BTreeMap<String, String>>,
    ) -> Option<IndexedClosure> {
        self.dependency_closure_with_scope(
            start_file,
            symbol_aware,
            self.initializer_preamble_traces.get(start_file),
            Some(CacheDirectoryScope {
                inventories,
                verified_finders: symbol_aware,
            }),
        )
    }

    // Directory expansions and actual reads share DynamicTraceAsset. Keep every
    // direct read, executed file, boot probe and mixed static edge. Each overlapping
    // watcher must independently qualify and have a live proof. The root listing
    // covers only top-level files and can never qualify here.
    fn inventory_only_edge(
        &self,
        file: &str,
        path: &str,
        inventories: &BTreeMap<String, String>,
    ) -> bool {
        if self
            .dynamic_file_refs
            .get(path)
            .is_some_and(|owners| owners.contains(file))
            || self
                .metadata_inventory_files
                .get(file)
                .is_none_or(|deps| deps.symbol_paths.contains(path))
        {
            return false;
        }
        let Some(edge) = self
            .forward_deps
            .get(file)
            .and_then(|edges| edges.get(path))
        else {
            return false;
        };
        if edge.kinds.len() != 1 || !edge.kinds.contains(&EdgeKind::DynamicTraceAsset) {
            return false;
        }
        let mut covered = false;
        for (end, _) in path.match_indices('/') {
            let dir = &path[..end];
            if self
                .dir_watchers
                .get(dir)
                .is_some_and(|owners| owners.contains(file))
            {
                if !inventories.contains_key(dir) {
                    return false;
                }
                covered = true;
            }
        }
        covered
    }

    fn dependency_closure_with_scope(
        &self,
        start_file: &str,
        symbol_aware: bool,
        initializer_preambles: Option<&BTreeSet<String>>,
        cache: Option<CacheDirectoryScope<'_>>,
    ) -> Option<IndexedClosure> {
        let &start_id = self.node_index.get(start_file)?;
        let scoped = if symbol_aware {
            self.try_walk_dependency_closure_indexed(
                start_id,
                ClosureWalk::FallbackOnSourceOrNamespace,
                initializer_preambles,
                cache,
            )
        } else {
            None
        };
        // An observer can inspect an object supplied by a sibling edge. Start the
        // unpruned walk from the root as soon as the scoped walk encounters that
        // fallback, so its result also includes hazards on later branches.
        let mut closure =
            scoped.unwrap_or_else(|| self.walk_unpruned_dependency_closure(start_id, cache));
        if closure.source_introspection {
            for (i, slot) in closure.visited.iter().enumerate() {
                if slot.is_some() && !self.node_meta[i].is_hub {
                    closure.raw_source_flags[i] = true;
                }
            }
        }
        Some(closure)
    }

    fn walk_unpruned_dependency_closure(
        &self,
        start_id: u32,
        cache: Option<CacheDirectoryScope<'_>>,
    ) -> IndexedClosure {
        self.try_walk_dependency_closure_indexed(start_id, ClosureWalk::Unpruned, None, cache)
            .expect("unpruned closure does not fall back")
    }

    /// Returns no partial result once the current walk requires an unpruned closure.
    fn try_walk_dependency_closure_indexed(
        &self,
        start_id: u32,
        mode: ClosureWalk,
        initializer_preambles: Option<&BTreeSet<String>>,
        cache: Option<CacheDirectoryScope<'_>>,
    ) -> Option<IndexedClosure> {
        let symbol_aware = !matches!(mode, ClosureWalk::Unpruned);
        let fallback_on_source = matches!(mode, ClosureWalk::FallbackOnSourceOrNamespace);
        let n = self.node_names.len();
        // Maps node_id -> (only_via_synthetic_settings, expanded_transitive, merged_symbol_filter)
        let mut visited: Vec<Option<(bool, bool, SymbolFilter)>> = vec![None; n];
        let mut raw_source_flags = vec![false; n];
        let mut source_introspection = false;
        let mut has_unresolved_ns = false;
        let mut queue: VecDeque<(u32, bool, SymbolFilter)> = VecDeque::new();
        visited[start_id as usize] = Some((false, true, SymbolFilter::All));
        queue.push_back((start_id, false, SymbolFilter::All));

        while let Some((curr_id, restricted, curr_filter)) = queue.pop_front() {
            let cid = curr_id as usize;
            let meta = &self.node_meta[cid];
            if !meta.is_hub && meta.uses_source_introspection {
                // Only expanded (executed) nodes can activate introspection. Reading a Python
                // file as data must not execute the introspection calls or imports it contains.
                if fallback_on_source {
                    return None;
                }
                source_introspection = true;
            }

            let can_scope_namespace = matches!(curr_filter, SymbolFilter::PreambleOnly)
                && initializer_preambles.is_some_and(|paths| paths.contains(&self.node_names[cid]));
            if symbol_aware && meta.uses_unresolved_namespace && !can_scope_namespace {
                return None;
            }
            let edges = &self.fwd_adj[cid];
            if edges.is_empty() && !can_scope_namespace {
                has_unresolved_ns |= meta.uses_unresolved_namespace;
                continue;
            }

            let curr_parsed = if !meta.is_hub && meta.is_py {
                self.py_files.get(&self.node_names[cid])
            } else {
                None
            };
            let resolve_active = |p: &ParsedPyFile, seeds: &BTreeSet<String>| {
                if can_scope_namespace {
                    p.lexical_symbol_deps(seeds)
                } else {
                    p.intra_symbol_deps(seeds)
                }
            };
            let active_caller_syms: Option<BTreeSet<String>> = match (&curr_filter, curr_parsed) {
                (SymbolFilter::Named(s), Some(p)) if symbol_aware && !p.parse_fallback => {
                    if s.iter().all(|name| p.symbols.contains_key(name)) {
                        let mut seeds = s.clone();
                        for pref in &p.preamble_referenced_names {
                            if p.symbols.contains_key(pref) {
                                seeds.insert(pref.clone());
                            }
                        }
                        Some(resolve_active(p, &seeds))
                    } else {
                        None
                    }
                }
                (SymbolFilter::PreambleOnly, Some(p)) if symbol_aware && !p.parse_fallback => {
                    let preamble = if can_scope_namespace {
                        p.initializer_preamble_referenced_names
                            .as_ref()
                            .unwrap_or(&p.preamble_referenced_names)
                    } else {
                        &p.preamble_referenced_names
                    };
                    let seeds = preamble
                        .iter()
                        .filter(|pref| p.symbols.contains_key(*pref))
                        .cloned()
                        .collect();
                    Some(resolve_active(p, &seeds))
                }
                _ => None,
            };

            let dormant_namespace = can_scope_namespace
                && curr_parsed
                    .zip(active_caller_syms.as_ref())
                    .is_some_and(|(p, active)| active.is_disjoint(&p.namespace_scoped_symbols));
            if meta.uses_unresolved_namespace && !dormant_namespace {
                if symbol_aware {
                    return None;
                }
                has_unresolved_ns = true;
            }

            for edge in edges {
                if restricted && !meta.is_hub && !edge.allows_restricted {
                    continue;
                }
                // If caller `curr` is only needed for `active_caller_syms`, and edge `curr -> next`
                // occurs strictly inside local functions disjoint from `active_caller_syms`, skip!
                if let (Some(active), Some(caller_syms)) =
                    (&active_caller_syms, &edge.caller_symbols)
                    && !caller_syms.is_empty()
                    && caller_syms.is_disjoint(active)
                {
                    continue;
                }

                let nid = edge.next_id as usize;
                if let Some(proofs) = cache.and_then(|scope| scope.inventories)
                    && curr_id == start_id
                    && edge.only_repo_asset
                    && self.inventory_only_edge(
                        &self.node_names[cid],
                        &self.node_names[nid],
                        proofs,
                    )
                {
                    continue;
                }
                let next_meta = &self.node_meta[nid];
                // Inventory bytes stay in the closure. A real import or
                // execution reached on another path can still expand the node.
                let listing = curr_id == start_id
                    && edge.finder_only
                    && cache.is_some_and(|scope| scope.verified_finders);
                let want_expand = !(edge.only_repo_asset
                    && (!meta.can_exec_assets || listing)
                    && next_meta.is_py);

                if edge.has_asset_kind && !next_meta.is_hub {
                    raw_source_flags[nid] = true;
                }

                let next_restricted = restricted || (!meta.is_hub && edge.only_settings);
                let next_filter = if !symbol_aware {
                    SymbolFilter::All
                } else if let (Some(active), Some(curr_p), SymbolFilter::Named(imported_names)) =
                    (&active_caller_syms, curr_parsed, &edge.symbols)
                    && edge.caller_symbols.is_none()
                    && !imported_names.is_empty()
                    && edge.pure_import_kinds
                    && next_meta.is_py
                    && !next_meta.parse_fallback
                    && let Some(next_p) = self.py_files.get(&self.node_names[nid])
                    && imported_names
                        .iter()
                        .all(|n| next_p.symbols.contains_key(n))
                    && imported_names.iter().all(|n| {
                        edge.local_names_for(n).iter().all(|ln| {
                            matches!(
                                curr_p.symbols.get(*ln).map(|d| d.kind),
                                Some(SymbolKind::ImportedName)
                            )
                        })
                    })
                {
                    let used: BTreeSet<String> = imported_names
                        .iter()
                        .filter(|n| {
                            edge.local_names_for(n)
                                .iter()
                                .any(|ln| active.contains(*ln))
                        })
                        .cloned()
                        .collect();
                    if used.is_empty() {
                        SymbolFilter::PreambleOnly
                    } else {
                        SymbolFilter::Named(used)
                    }
                } else {
                    edge.symbols.clone()
                };

                let needs_visit = match &mut visited[nid] {
                    None => {
                        visited[nid] = Some((next_restricted, want_expand, next_filter.clone()));
                        want_expand
                    }
                    Some((prev_restricted, prev_expanded, prev_filter)) => {
                        let mut changed = false;
                        if want_expand && !*prev_expanded {
                            *prev_expanded = true;
                            changed = true;
                        }
                        if *prev_restricted && !next_restricted {
                            *prev_restricted = false;
                            if *prev_expanded {
                                changed = true;
                            }
                        }
                        if prev_filter.merge_owned_changed(next_filter) && *prev_expanded {
                            changed = true;
                        }
                        changed
                    }
                };
                if needs_visit {
                    let (r, _exp, f) = visited[nid].as_ref().expect("visited set").clone();
                    queue.push_back((edge.next_id, r, f));
                }
            }
        }

        Some(IndexedClosure {
            visited,
            raw_source_flags,
            source_introspection,
            has_unresolved_ns,
        })
    }

    fn plugin_active_symbol_filter(
        &self,
        parsed: &ParsedPyFile,
        target_file: &str,
        active_fx: &BTreeSet<String>,
        test: &TestNode,
    ) -> SymbolFilter {
        if parsed.parse_fallback || parsed.defines_module_getattr {
            return SymbolFilter::All;
        }
        let mut seeds = BTreeSet::new();
        for hook in &parsed.hook_symbols {
            if parsed.symbols.contains_key(hook)
                || parsed.conditional_symbol_taint_reasons.contains_key(hook)
            {
                seeds.insert(hook.clone());
            }
        }
        for fx in &parsed.fixtures {
            if !fx.is_cache_reset_only
                && active_fx.contains(&fx.name)
                && fixture_applies_to_test(
                    target_file,
                    fx.class_name.as_deref(),
                    &test.file_path,
                    test.class_name.as_deref(),
                    &self.class_ancestors,
                )
            {
                if fx.class_name.is_none() {
                    let def_sym = fx.def_symbol_name();
                    if parsed.symbols.contains_key(def_sym) {
                        seeds.insert(def_sym.to_owned());
                    }
                }
                for rname in &fx.referenced_names {
                    if parsed.symbols.contains_key(rname) {
                        seeds.insert(rname.clone());
                    }
                }
            }
        }
        SymbolFilter::Named(seeds)
    }

    /// Compute exact per-test-file `unresolved_namespace` and `parse_fallback` closure proofs
    /// using an O(V + E) bottom-up SCC bitset for `symbol_aware = false` closures and a narrowed,
    /// early-exiting symbol-aware walk (with reusable scratch buffers) when `symbol_level_tia` is
    /// enabled. Produces output bit-for-bit identical to running `dependency_closure_indexed` per
    /// candidate test file.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn compute_ns_fb_closure_taints_fast(
        &self,
        candidate_test_ids: &[u32],
        ns_node_ids: &[u32],
        fb_node_ids: &[u32],
        seen_ns_fb: &[bool],
        seen_si: &[bool],
        rev_exec_adj: &[Vec<(u32, bool)>],
        node_py: &[Option<&ParsedPyFile>],
    ) -> (Vec<Option<Vec<String>>>, BTreeMap<String, BTreeSet<String>>) {
        let num_nodes = self.node_names.len();
        let num_ns = ns_node_ids.len();
        let num_fb = fb_node_ids.len();
        let total_bits = num_ns + num_fb;

        let mut ns_bit_of_node = vec![u32::MAX; num_nodes];
        let mut ns_reason_strings: Vec<String> = Vec::with_capacity(num_ns);
        for (bit, &nid) in ns_node_ids.iter().enumerate() {
            ns_bit_of_node[nid as usize] = bit as u32;
            ns_reason_strings.push(format!(
                "unresolved_namespace:{}",
                self.node_names[nid as usize]
            ));
        }
        let mut fb_bit_of_node = vec![u32::MAX; num_nodes];
        let mut fb_reason_strings: Vec<String> = Vec::with_capacity(num_fb);
        for (bit, &nid) in fb_node_ids.iter().enumerate() {
            fb_bit_of_node[nid as usize] = (num_ns + bit) as u32;
            fb_reason_strings.push(format!("parse_fallback:{}", self.node_names[nid as usize]));
        }

        // Compact active nodes in `seen_ns_fb` to `2 * active_count` `(compact_idx, restricted)`
        // states for exact unpruned (`symbol_aware = false`) SCC reachability.
        let mut compact_of_node = vec![u32::MAX; num_nodes];
        let mut active_nodes: Vec<u32> = Vec::new();
        for (nid, &flag) in seen_ns_fb.iter().enumerate() {
            if flag {
                compact_of_node[nid] = active_nodes.len() as u32;
                active_nodes.push(nid as u32);
            }
        }
        let num_states = active_nodes.len() * 2;
        let mut adj: Vec<Vec<u32>> = vec![Vec::new(); num_states];
        for (cidx, &nid_u32) in active_nodes.iter().enumerate() {
            let cid = nid_u32 as usize;
            let meta = &self.node_meta[cid];
            for r in 0..2usize {
                let restricted = r == 1;
                let outs = &mut adj[(cidx << 1) | r];
                for edge in &self.fwd_adj[cid] {
                    if restricted && !meta.is_hub && !edge.allows_restricted {
                        continue;
                    }
                    let next_id = edge.next_id as usize;
                    let next_compact = compact_of_node[next_id];
                    if next_compact == u32::MAX {
                        continue;
                    }
                    let next_meta = &self.node_meta[next_id];
                    let want_expand =
                        !(edge.only_repo_asset && !meta.can_exec_assets && next_meta.is_py);
                    if !want_expand {
                        continue;
                    }
                    let next_r = usize::from(restricted || (!meta.is_hub && edge.only_settings));
                    outs.push((next_compact << 1) | next_r as u32);
                }
            }
        }

        let (sccs, state_to_scc) = compute_sccs_bottom_up(num_states, &adj);
        let mut scc_bits: Vec<DenseBitSet> = Vec::with_capacity(sccs.len());
        for (scc_id, comp) in sccs.iter().enumerate() {
            let mut bits = DenseBitSet::new(total_bits);
            for &state in comp {
                let nid = active_nodes[(state >> 1) as usize] as usize;
                let nb = ns_bit_of_node[nid];
                if nb != u32::MAX {
                    bits.set(nb as usize);
                }
                let fb = fb_bit_of_node[nid];
                if fb != u32::MAX {
                    bits.set(fb as usize);
                }
                for &next_state in &adj[state as usize] {
                    let target_scc = state_to_scc[next_state as usize] as usize;
                    if target_scc < scc_id {
                        bits.or_assign(&scc_bits[target_scc]);
                    }
                }
            }
            scc_bits.push(bits);
        }

        // Detect Django `restricted` nodes in `seen_ns_fb` that also receive a non-executing `.py`
        // asset edge (`want_expand = false`). In the dependency closure walk, when a test
        // executes BOTH a restricted path to such a node `m` AND an unrestricted path to an asset
        // reader of `m`, merging `(false, false, All)` into `(true, true, All)` drops `restricted`
        // and unlocks `m`'s lazy imports without executing asset-only targets.
        let needs_exact_unpruned: Vec<bool> = {
            let mut restricted_ns = vec![false; num_nodes];
            let mut q_res: VecDeque<u32> = VecDeque::new();
            for &nid_u32 in &active_nodes {
                let cid = nid_u32 as usize;
                let meta = &self.node_meta[cid];
                if meta.is_hub {
                    continue;
                }
                for edge in &self.fwd_adj[cid] {
                    let next_id = edge.next_id as usize;
                    if edge.only_settings
                        && seen_ns_fb[next_id]
                        && !(edge.only_repo_asset
                            && !meta.can_exec_assets
                            && self.node_meta[next_id].is_py)
                        && !restricted_ns[next_id]
                    {
                        restricted_ns[next_id] = true;
                        q_res.push_back(edge.next_id);
                    }
                }
            }
            while let Some(curr_id) = q_res.pop_front() {
                let cid = curr_id as usize;
                let meta = &self.node_meta[cid];
                for edge in &self.fwd_adj[cid] {
                    if !meta.is_hub && !edge.allows_restricted {
                        continue;
                    }
                    let next_id = edge.next_id as usize;
                    if !seen_ns_fb[next_id] || restricted_ns[next_id] {
                        continue;
                    }
                    if edge.only_repo_asset
                        && !meta.can_exec_assets
                        && self.node_meta[next_id].is_py
                    {
                        continue;
                    }
                    restricted_ns[next_id] = true;
                    q_res.push_back(edge.next_id);
                }
            }

            let mut q_target: VecDeque<u32> = VecDeque::new();
            let mut q_reader: VecDeque<u32> = VecDeque::new();
            let mut reaches_target = vec![false; num_nodes];
            let mut reaches_reader = vec![false; num_nodes];
            for &nid_u32 in &active_nodes {
                let nid = nid_u32 as usize;
                if !restricted_ns[nid] {
                    continue;
                }
                let mut has_asset_reader = false;
                for &(caller_id, non_trans_asset) in &rev_exec_adj[nid] {
                    if non_trans_asset {
                        has_asset_reader = true;
                        if !reaches_reader[caller_id as usize] {
                            reaches_reader[caller_id as usize] = true;
                            q_reader.push_back(caller_id);
                        }
                    }
                }
                if has_asset_reader && !reaches_target[nid] {
                    reaches_target[nid] = true;
                    q_target.push_back(nid_u32);
                }
            }
            if q_target.is_empty() {
                Vec::new()
            } else {
                while let Some(curr_id) = q_target.pop_front() {
                    for &(caller_id, non_trans_asset) in &rev_exec_adj[curr_id as usize] {
                        if !non_trans_asset && !reaches_target[caller_id as usize] {
                            reaches_target[caller_id as usize] = true;
                            q_target.push_back(caller_id);
                        }
                    }
                }
                while let Some(curr_id) = q_reader.pop_front() {
                    for &(caller_id, non_trans_asset) in &rev_exec_adj[curr_id as usize] {
                        if !non_trans_asset && !reaches_reader[caller_id as usize] {
                            reaches_reader[caller_id as usize] = true;
                            q_reader.push_back(caller_id);
                        }
                    }
                }
                reaches_target
                    .into_iter()
                    .zip(reaches_reader)
                    .map(|(t, r)| t && r)
                    .collect()
            }
        };

        // For symbol-aware walks, also keep any node that can contribute a non-executing
        // `SymbolFilter::All` asset edge onto a node in `seen_ns_fb | seen_si`.
        let can_affect_ns_fb_si: Vec<bool> = if self.config.symbol_level_tia {
            let mut mask: Vec<bool> = seen_ns_fb
                .iter()
                .zip(seen_si)
                .map(|(&a, &b)| a || b)
                .collect();
            let mut q: VecDeque<u32> = VecDeque::new();
            for (nid, &flag) in mask.iter().enumerate() {
                if flag {
                    q.push_back(nid as u32);
                }
            }
            while let Some(curr_id) = q.pop_front() {
                for &(caller_id, _non_trans_asset) in &rev_exec_adj[curr_id as usize] {
                    if !mask[caller_id as usize] {
                        mask[caller_id as usize] = true;
                        q.push_back(caller_id);
                    }
                }
            }
            mask
        } else {
            Vec::new()
        };

        enum SymNsFbOutcome {
            UseUnpruned,
            ParseFallbacksOnly(Vec<u32>),
        }

        let symbol_aware = self.config.symbol_level_tia;
        let per_file_results: Vec<(u32, Vec<String>, BTreeSet<String>)> = candidate_test_ids
            .par_iter()
            .map_init(
                || {
                    if symbol_aware {
                        Some(FilterVisitScratch::new(num_nodes))
                    } else {
                        None
                    }
                },
                |scratch_opt, &tf_id| {
                    if !needs_exact_unpruned.is_empty() && needs_exact_unpruned[tf_id as usize] {
                        let closure = self.dependency_closure_indexed(
                            &self.node_names[tf_id as usize],
                            symbol_aware,
                        )?;
                        let mut reasons: Vec<String> = Vec::new();
                        let mut ns_files: BTreeSet<String> = BTreeSet::new();
                        for (nid, slot) in closure.visited.iter().enumerate() {
                            if !matches!(slot, Some((_, true, _))) || self.node_meta[nid].is_hub {
                                continue;
                            }
                            let nb = ns_bit_of_node[nid];
                            if nb != u32::MAX {
                                reasons.push(ns_reason_strings[nb as usize].clone());
                                ns_files.insert(self.node_names[nid].clone());
                            }
                            let fb = fb_bit_of_node[nid];
                            if fb != u32::MAX {
                                if nid as u32 == tf_id {
                                    reasons.push("parse_fallback".to_owned());
                                } else {
                                    reasons.push(fb_reason_strings[fb as usize - num_ns].clone());
                                }
                            }
                        }
                        if reasons.is_empty() {
                            return None;
                        }
                        reasons.sort();
                        reasons.dedup();
                        return Some((tf_id, reasons, ns_files));
                    }
                    let compact = compact_of_node[tf_id as usize];
                    if compact == u32::MAX {
                        return None;
                    }
                    let unpruned_bits = &scc_bits[state_to_scc[(compact << 1) as usize] as usize];
                    if unpruned_bits.is_empty() {
                        return None;
                    }

                    let use_unpruned_or_fbs = if !symbol_aware {
                        SymNsFbOutcome::UseUnpruned
                    } else {
                        let scratch = scratch_opt.as_mut().expect("scratch initialized");
                        scratch.reset();
                        scratch.merge_slot(tf_id, false, true, SymbolFilter::All);
                        scratch.queue.push_back((tf_id, false, SymbolFilter::All));
                        let mut hit_unpruned = false;
                        let mut hit_fbs: Vec<u32> = Vec::new();
                        while let Some((curr_id, restricted, curr_filter)) =
                            scratch.queue.pop_front()
                        {
                            let cid = curr_id as usize;
                            let meta = &self.node_meta[cid];
                            if !meta.is_hub {
                                if meta.uses_source_introspection || meta.uses_unresolved_namespace
                                {
                                    hit_unpruned = true;
                                    break;
                                }
                                if meta.parse_fallback {
                                    hit_fbs.push(curr_id);
                                }
                            }
                            let edges = &self.fwd_adj[cid];
                            if edges.is_empty() {
                                continue;
                            }
                            let curr_parsed = if !meta.is_hub && meta.is_py {
                                node_py[cid]
                            } else {
                                None
                            };
                            let active_caller_syms: Option<BTreeSet<String>> =
                                match (&curr_filter, curr_parsed) {
                                    (SymbolFilter::Named(s), Some(p)) if !p.parse_fallback => {
                                        if s.iter().all(|name| p.symbols.contains_key(name)) {
                                            let mut seeds = s.clone();
                                            for pref in &p.preamble_referenced_names {
                                                if p.symbols.contains_key(pref) {
                                                    seeds.insert(pref.clone());
                                                }
                                            }
                                            Some(p.intra_symbol_deps(&seeds))
                                        } else {
                                            None
                                        }
                                    }
                                    (SymbolFilter::PreambleOnly, Some(p)) if !p.parse_fallback => {
                                        let seeds: BTreeSet<String> = p
                                            .preamble_referenced_names
                                            .iter()
                                            .filter(|pref| p.symbols.contains_key(*pref))
                                            .cloned()
                                            .collect();
                                        Some(p.intra_symbol_deps(&seeds))
                                    }
                                    _ => None,
                                };

                            for edge in edges {
                                if restricted && !meta.is_hub && !edge.allows_restricted {
                                    continue;
                                }
                                let nid = edge.next_id as usize;
                                if !can_affect_ns_fb_si[nid] {
                                    continue;
                                }
                                if let (Some(active), Some(caller_syms)) =
                                    (&active_caller_syms, &edge.caller_symbols)
                                    && !caller_syms.is_empty()
                                    && caller_syms.is_disjoint(active)
                                {
                                    continue;
                                }
                                let next_meta = &self.node_meta[nid];
                                let want_expand = !(edge.only_repo_asset
                                    && !meta.can_exec_assets
                                    && next_meta.is_py);
                                let next_restricted =
                                    restricted || (!meta.is_hub && edge.only_settings);
                                let next_filter = if let (
                                    Some(active),
                                    Some(curr_p),
                                    SymbolFilter::Named(imported_names),
                                ) =
                                    (&active_caller_syms, curr_parsed, &edge.symbols)
                                    && edge.caller_symbols.is_none()
                                    && !imported_names.is_empty()
                                    && edge.pure_import_kinds
                                    && next_meta.is_py
                                    && !next_meta.parse_fallback
                                    && let Some(next_p) = node_py[nid]
                                    && imported_names
                                        .iter()
                                        .all(|n| next_p.symbols.contains_key(n))
                                    && imported_names.iter().all(|n| {
                                        edge.local_names_for(n).iter().all(|ln| {
                                            matches!(
                                                curr_p.symbols.get(*ln).map(|d| d.kind),
                                                Some(SymbolKind::ImportedName)
                                            )
                                        })
                                    }) {
                                    let used: BTreeSet<String> = imported_names
                                        .iter()
                                        .filter(|n| {
                                            edge.local_names_for(n)
                                                .iter()
                                                .any(|ln| active.contains(*ln))
                                        })
                                        .cloned()
                                        .collect();
                                    if used.is_empty() {
                                        SymbolFilter::PreambleOnly
                                    } else {
                                        SymbolFilter::Named(used)
                                    }
                                } else {
                                    edge.symbols.clone()
                                };

                                if scratch.merge_slot(
                                    edge.next_id,
                                    next_restricted,
                                    want_expand,
                                    next_filter,
                                ) {
                                    let (r, _exp, ref f) = scratch.slots[nid];
                                    scratch.queue.push_back((edge.next_id, r, f.clone()));
                                }
                            }
                        }
                        if hit_unpruned {
                            SymNsFbOutcome::UseUnpruned
                        } else {
                            SymNsFbOutcome::ParseFallbacksOnly(hit_fbs)
                        }
                    };

                    let mut reasons: Vec<String> = Vec::new();
                    let mut ns_files: BTreeSet<String> = BTreeSet::new();
                    match use_unpruned_or_fbs {
                        SymNsFbOutcome::UseUnpruned => {
                            for bit in unpruned_bits.iter_ones() {
                                if bit < num_ns {
                                    reasons.push(ns_reason_strings[bit].clone());
                                    ns_files
                                        .insert(self.node_names[ns_node_ids[bit] as usize].clone());
                                } else {
                                    let fb_idx = bit - num_ns;
                                    if fb_node_ids[fb_idx] == tf_id {
                                        reasons.push("parse_fallback".to_owned());
                                    } else {
                                        reasons.push(fb_reason_strings[fb_idx].clone());
                                    }
                                }
                            }
                        }
                        SymNsFbOutcome::ParseFallbacksOnly(mut fbs) => {
                            if fbs.is_empty() {
                                return None;
                            }
                            fbs.sort_unstable();
                            fbs.dedup();
                            for nid in fbs {
                                if nid == tf_id {
                                    reasons.push("parse_fallback".to_owned());
                                } else {
                                    let fb_idx = fb_bit_of_node[nid as usize] as usize - num_ns;
                                    reasons.push(fb_reason_strings[fb_idx].clone());
                                }
                            }
                        }
                    }
                    if reasons.is_empty() {
                        return None;
                    }
                    reasons.sort();
                    reasons.dedup();
                    Some((tf_id, reasons, ns_files))
                },
            )
            .flatten()
            .collect();

        let mut file_base_reasons: Vec<Option<Vec<String>>> = vec![None; num_nodes];
        let mut ns_test_files: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (tf_id, reasons, ns_files) in per_file_results {
            if !ns_files.is_empty() {
                ns_test_files.insert(self.node_names[tf_id as usize].clone(), ns_files);
            }
            file_base_reasons[tf_id as usize] = Some(reasons);
        }
        (file_base_reasons, ns_test_files)
    }

    /// Build exact bottom-up SCC taint bitset memos on pure non-conftest/non-asset-barrier nodes
    /// and evaluate per-test static dependency taints in parallel with per-file signature
    /// deduplication and reusable generation-stamped scratch buffers.
    #[allow(clippy::too_many_arguments)]
    fn compute_all_test_dep_taints_fast(
        &self,
        seen_static_taint: &[bool],
        candidate_test_flags: &[bool],
        rev_exec_adj: &[Vec<(u32, bool)>],
        node_py: &[Option<&ParsedPyFile>],
        per_test_active_fixtures: &[BTreeSet<String>],
        per_test_provider_files: &[BTreeSet<String>],
        per_test_fixture_targets: &[Vec<(String, SymbolFilter)>],
    ) -> (Vec<Option<DenseBitSet>>, Vec<String>) {
        let num_nodes = self.node_names.len();

        // Expand `can_affect_taint` across non-executing `.py` asset edges so an asset-read
        // `SymbolFilter::All` merge onto an otherwise symbol-narrowed imported node is never pruned.
        let mut can_affect_taint = seen_static_taint.to_vec();
        {
            let mut q: VecDeque<u32> = VecDeque::new();
            for (nid, &flag) in can_affect_taint.iter().enumerate() {
                if flag {
                    q.push_back(nid as u32);
                }
            }
            while let Some(curr_id) = q.pop_front() {
                for &(caller_id, _non_trans_asset) in &rev_exec_adj[curr_id as usize] {
                    if !can_affect_taint[caller_id as usize] {
                        can_affect_taint[caller_id as usize] = true;
                        q.push_back(caller_id);
                    }
                }
            }
        }

        // 1. Intern all static taint strings into a dense vocabulary.
        let mut vocab_index: HashMap<String, usize> = HashMap::new();
        let mut vocab: Vec<String> = Vec::new();
        let mut intern = |reason: &str| -> usize {
            if let Some(&id) = vocab_index.get(reason) {
                id
            } else {
                let id = vocab.len();
                vocab.push(reason.to_owned());
                vocab_index.insert(reason.to_owned(), id);
                id
            }
        };
        for (nid, &flag) in seen_static_taint.iter().enumerate() {
            if !flag || self.node_meta[nid].is_hub || !self.node_meta[nid].is_py {
                continue;
            }
            let Some(p) = node_py[nid] else {
                continue;
            };
            for r in &p.module_taint_reasons {
                intern(r);
            }
            for s in p.symbols.values() {
                for r in &s.taint_reasons {
                    intern(r);
                }
            }
            for rs in p.conditional_symbol_taint_reasons.values() {
                for r in rs {
                    intern(r);
                }
            }
        }
        let num_bits = vocab.len();
        if num_bits == 0 {
            return (Vec::new(), Vec::new());
        }

        let mut node_mod_taints: Vec<Option<DenseBitSet>> = vec![None; num_nodes];
        let mut node_all_sym_taints: Vec<Option<DenseBitSet>> = vec![None; num_nodes];
        let mut node_preamble_taints: Vec<Option<DenseBitSet>> = vec![None; num_nodes];
        let mut node_sym_taints: Vec<Option<HashMap<&str, DenseBitSet>>> = vec![None; num_nodes];
        for (nid, &flag) in seen_static_taint.iter().enumerate() {
            if !flag || self.node_meta[nid].is_hub || !self.node_meta[nid].is_py {
                continue;
            }
            let Some(p) = node_py[nid] else {
                continue;
            };
            let has_mod = !p.module_taint_reasons.is_empty();
            let has_sym = p.symbols.values().any(|s| !s.taint_reasons.is_empty())
                || p.conditional_symbol_taint_reasons
                    .values()
                    .any(|rs| !rs.is_empty());
            if !has_mod && !has_sym {
                continue;
            }
            let mut mod_bits = DenseBitSet::new(num_bits);
            for r in &p.module_taint_reasons {
                mod_bits.set(vocab_index[r]);
            }
            let mut all_bits = mod_bits.clone();
            let mut sym_map: HashMap<&str, DenseBitSet> = HashMap::new();
            for (sym_name, s) in &p.symbols {
                if s.taint_reasons.is_empty() {
                    continue;
                }
                let mut sb = DenseBitSet::new(num_bits);
                for r in &s.taint_reasons {
                    let id = vocab_index[r];
                    sb.set(id);
                    all_bits.set(id);
                }
                sym_map.insert(sym_name.as_str(), sb);
            }
            for (sym_name, rs) in &p.conditional_symbol_taint_reasons {
                if rs.is_empty() {
                    continue;
                }
                let sb = sym_map
                    .entry(sym_name.as_str())
                    .or_insert_with(|| DenseBitSet::new(num_bits));
                for r in rs {
                    let id = vocab_index[r];
                    sb.set(id);
                    all_bits.set(id);
                }
            }
            let pre_bits =
                if p.parse_fallback || p.defines_module_getattr || p.uses_unresolved_namespace {
                    all_bits.clone()
                } else {
                    let mut pb = mod_bits.clone();
                    if !sym_map.is_empty() {
                        let seeds: BTreeSet<String> = p
                            .eager_taint_referenced_names
                            .iter()
                            .filter(|pref| p.symbols.contains_key(*pref))
                            .cloned()
                            .collect();
                        for sym in p.intra_taint_symbol_deps(&seeds) {
                            if let Some(sb) = sym_map.get(sym.as_str()) {
                                pb.or_assign(sb);
                            }
                        }
                    }
                    pb
                };
            if !mod_bits.is_empty() {
                node_mod_taints[nid] = Some(mod_bits);
            }
            if !all_bits.is_empty() {
                node_all_sym_taints[nid] = Some(all_bits);
            }
            if !pre_bits.is_empty() {
                node_preamble_taints[nid] = Some(pre_bits);
            }
            if !sym_map.is_empty() {
                node_sym_taints[nid] = Some(sym_map);
            }
        }

        // 2. Compute sound O(V + E) over-approximate `upper_bits` across all `(nid, restricted)`
        //    states in `can_affect_taint` (including conftest and non-exec asset edges) so both
        //    pure and barrier walks prune finished branches and early-exit in O(1).
        let mut upper_compact = vec![u32::MAX; num_nodes];
        let mut upper_nodes: Vec<u32> = Vec::new();
        for (nid, &flag) in can_affect_taint.iter().enumerate() {
            if flag {
                upper_compact[nid] = upper_nodes.len() as u32;
                upper_nodes.push(nid as u32);
            }
        }
        let num_upper_states = upper_nodes.len() * 2;
        let mut upper_adj: Vec<Vec<u32>> = vec![Vec::new(); num_upper_states];
        let mut rev_non_fixture_adj: Vec<Vec<u32>> = vec![Vec::new(); num_nodes];
        let mut rev_all_adj: Vec<Vec<u32>> = vec![Vec::new(); num_nodes];
        for (ucidx, &nid_u32) in upper_nodes.iter().enumerate() {
            let cid = nid_u32 as usize;
            let meta = &self.node_meta[cid];
            for edge in &self.fwd_adj[cid] {
                let nid = edge.next_id as usize;
                let next_uc = upper_compact[nid];
                if next_uc == u32::MAX {
                    continue;
                }
                if edge.non_fixture_symbols.is_some() {
                    rev_non_fixture_adj[nid].push(nid_u32);
                }
                if edge.non_fixture_symbols.is_some() || edge.has_conftest_or_plugin_kind {
                    rev_all_adj[nid].push(nid_u32);
                }
                for r in 0..2usize {
                    let restricted = r == 1;
                    if restricted && !meta.is_hub && !edge.allows_restricted {
                        continue;
                    }
                    let next_restricted = restricted || (!meta.is_hub && edge.only_settings);
                    if edge.has_conftest_or_plugin_kind && !next_restricted {
                        upper_adj[(ucidx << 1) | r].push(next_uc << 1);
                    }
                    if edge.non_fixture_symbols.is_some() {
                        upper_adj[(ucidx << 1) | r]
                            .push((next_uc << 1) | u32::from(next_restricted));
                    }
                }
            }
        }
        let (u_sccs, u_state_to_scc) = compute_sccs_bottom_up(num_upper_states, &upper_adj);
        let mut u_scc_bits: Vec<DenseBitSet> = Vec::with_capacity(u_sccs.len());
        for (scc_id, comp) in u_sccs.iter().enumerate() {
            let mut bits = DenseBitSet::new(num_bits);
            for &st in comp {
                let nid = upper_nodes[(st >> 1) as usize] as usize;
                if let Some(ref ab) = node_all_sym_taints[nid] {
                    bits.or_assign(ab);
                }
                for &nxt in &upper_adj[st as usize] {
                    let ts = u_state_to_scc[nxt as usize] as usize;
                    if ts < scc_id {
                        bits.or_assign(&u_scc_bits[ts]);
                    }
                }
            }
            u_scc_bits.push(bits);
        }
        let mut upper_bits: Vec<DenseBitSet> = vec![DenseBitSet::new(num_bits); num_nodes * 2];
        for (ucidx, &nid_u32) in upper_nodes.iter().enumerate() {
            let nid = nid_u32 as usize;
            for r in 0..2usize {
                let sc = u_state_to_scc[(ucidx << 1) | r] as usize;
                upper_bits[(nid << 1) | r] = u_scc_bits[sc].clone();
            }
        }

        // 3. Mark memo barriers strictly along `non_fixture_symbols` edges so pure shortcuts run
        //    only on cones with zero cross-branch lattice coupling:
        //    (a) nodes reaching `ConftestFile`/`ConftestPlugin` edges (per-test `active_fx`),
        //    (b) BOTH source and target of any non-executing `.py` asset edge (`expanded=false`
        //        latent `SymbolFilter::All` merge with sibling narrow imports, test roots,
        //        conftest/fixture providers, or `PreambleOnly` package-init ancestors), and
        //    (c) nodes reachable along a `restricted` (`DjangoSettings`) path that can also reach
        //        a restricted-blocked (`!allows_restricted` or conftest/plugin) edge (cross-branch
        //        `(true, f1) ⊔ (false, f2) -> (false, f1 ⊔ f2)` filter merges).
        let mut is_memo_barrier = vec![false; num_nodes];
        let mut can_cross_restricted = vec![false; num_nodes];
        {
            let mut restricted_reachable = vec![false; num_nodes];
            let mut can_reach_blocked_restricted = vec![false; num_nodes];
            let mut q_bar: VecDeque<u32> = VecDeque::new();
            let mut q_res: VecDeque<u32> = VecDeque::new();
            let mut q_blk: VecDeque<u32> = VecDeque::new();
            for &nid_u32 in &upper_nodes {
                let cid = nid_u32 as usize;
                let meta = &self.node_meta[cid];
                for edge in &self.fwd_adj[cid] {
                    let nid = edge.next_id as usize;
                    if !can_affect_taint[nid] {
                        continue;
                    }
                    let next_meta = &self.node_meta[nid];
                    let is_latent_asset_widener = edge.non_fixture_symbols.is_some()
                        && edge.only_repo_asset
                        && !meta.can_exec_assets
                        && next_meta.is_py;
                    if (edge.has_conftest_or_plugin_kind || is_latent_asset_widener)
                        && !is_memo_barrier[cid]
                    {
                        is_memo_barrier[cid] = true;
                        q_bar.push_back(nid_u32);
                    }
                    if is_latent_asset_widener && !is_memo_barrier[nid] {
                        is_memo_barrier[nid] = true;
                        q_bar.push_back(edge.next_id);
                    }
                    if !meta.is_hub && edge.only_settings && !restricted_reachable[nid] {
                        restricted_reachable[nid] = true;
                        q_res.push_back(edge.next_id);
                    }
                    let edge_blocked_when_restricted = edge.has_conftest_or_plugin_kind
                        || (!meta.is_hub
                            && !edge.allows_restricted
                            && edge.non_fixture_symbols.is_some());
                    if edge_blocked_when_restricted && !can_reach_blocked_restricted[cid] {
                        can_reach_blocked_restricted[cid] = true;
                        q_blk.push_back(nid_u32);
                    }
                }
            }
            while let Some(curr_id) = q_res.pop_front() {
                let cid = curr_id as usize;
                let meta = &self.node_meta[cid];
                for edge in &self.fwd_adj[cid] {
                    if !meta.is_hub && !edge.allows_restricted {
                        continue;
                    }
                    let nid = edge.next_id as usize;
                    if can_affect_taint[nid] && !restricted_reachable[nid] {
                        restricted_reachable[nid] = true;
                        q_res.push_back(edge.next_id);
                    }
                }
            }
            while let Some(curr_id) = q_blk.pop_front() {
                for &caller_id in &rev_all_adj[curr_id as usize] {
                    let c = caller_id as usize;
                    if !can_reach_blocked_restricted[c] {
                        can_reach_blocked_restricted[c] = true;
                        q_blk.push_back(caller_id);
                    }
                }
            }
            for &nid_u32 in &upper_nodes {
                let nid = nid_u32 as usize;
                if restricted_reachable[nid] && can_reach_blocked_restricted[nid] {
                    can_cross_restricted[nid] = true;
                    if !is_memo_barrier[nid] {
                        is_memo_barrier[nid] = true;
                        q_bar.push_back(nid_u32);
                    }
                }
            }
            while let Some(curr_id) = q_bar.pop_front() {
                for &caller_id in &rev_non_fixture_adj[curr_id as usize] {
                    let c = caller_id as usize;
                    if !is_memo_barrier[c] {
                        is_memo_barrier[c] = true;
                        q_bar.push_back(caller_id);
                    }
                }
            }
        }

        // 4. Compact pure memoizable nodes and compute SCC order bottom-up for deadlock-free lazy
        //    `OnceLock` initialization (avoiding eager walks of untouched intra-SCC nodes).
        let mut pure_index = vec![u32::MAX; num_nodes];
        let mut pure_nodes: Vec<u32> = Vec::new();
        for &nid_u32 in &upper_nodes {
            let nid = nid_u32 as usize;
            if !is_memo_barrier[nid] {
                pure_index[nid] = pure_nodes.len() as u32;
                pure_nodes.push(nid_u32);
            }
        }
        let num_pure_states = pure_nodes.len() * 2;
        let mut pure_adj: Vec<Vec<u32>> = vec![Vec::new(); num_pure_states];
        for (pidx, &nid_u32) in pure_nodes.iter().enumerate() {
            let cid = nid_u32 as usize;
            let meta = &self.node_meta[cid];
            for r in 0..2usize {
                let restricted = r == 1;
                let outs = &mut pure_adj[(pidx << 1) | r];
                for edge in &self.fwd_adj[cid] {
                    if edge.non_fixture_symbols.is_none() {
                        continue;
                    }
                    if restricted && !meta.is_hub && !edge.allows_restricted {
                        continue;
                    }
                    let next_pidx = pure_index[edge.next_id as usize];
                    if next_pidx == u32::MAX {
                        continue;
                    }
                    let next_r = usize::from(restricted || (!meta.is_hub && edge.only_settings));
                    outs.push((next_pidx << 1) | next_r as u32);
                }
            }
        }
        let (_sccs, state_to_scc) = compute_sccs_bottom_up(num_pure_states, &pure_adj);

        let mut node_syms: Vec<Option<DenseNodeSyms<'_>>> = (0..num_nodes).map(|_| None).collect();
        for &nid_u32 in &upper_nodes {
            let nid = nid_u32 as usize;
            if !self.node_meta[nid].is_hub
                && self.node_meta[nid].is_py
                && let Some(p) = node_py[nid]
            {
                node_syms[nid] = Some(DenseNodeSyms::from_parsed(p, node_sym_taints[nid].as_ref()));
            }
        }
        drop(node_sym_taints);

        let mut fast_adj: Vec<Vec<FastTaintEdge>> = (0..num_nodes).map(|_| Vec::new()).collect();
        for &nid_u32 in &upper_nodes {
            let cid = nid_u32 as usize;
            let meta = &self.node_meta[cid];
            let curr_parsed = if !meta.is_hub && meta.is_py {
                node_py[cid]
            } else {
                None
            };
            let curr_syms = node_syms[cid].as_ref();
            let mut edges_out = Vec::new();
            for edge in &self.fwd_adj[cid] {
                let nid = edge.next_id as usize;
                if !can_affect_taint[nid] {
                    continue;
                }
                let next_meta = &self.node_meta[nid];
                let want_expand =
                    !(edge.only_repo_asset && !meta.can_exec_assets && next_meta.is_py);
                let non_fixture = edge.non_fixture_symbols.as_ref().map(|imp_symbols| {
                    let caller_sym_mask = edge
                        .non_fixture_caller_symbols
                        .as_ref()
                        .filter(|cs| !cs.is_empty())
                        .map(|cs| {
                            if let Some(csyms) = curr_syms
                                && !csyms.all_only
                            {
                                let mut words = vec![0u64; csyms.word_count];
                                for s in cs {
                                    if let Some(&sid) = csyms.sym_to_id.get(s.as_str()) {
                                        words[(sid as usize) >> 6] |= 1u64 << (sid & 63);
                                    }
                                }
                                words
                            } else {
                                Vec::new()
                            }
                        });
                    let next_syms = node_syms[nid].as_ref();
                    let unrestricted_filter = match next_syms {
                        Some(ns) => ns.encode_filter(imp_symbols),
                        None => match imp_symbols {
                            SymbolFilter::PreambleOnly => FastFilterOwned::PreambleOnly,
                            _ => FastFilterOwned::All,
                        },
                    };
                    let narrow_pairs = if let (
                        Some(curr_p),
                        Some(csyms),
                        Some(next_p),
                        Some(nsyms),
                        SymbolFilter::Named(imported_names),
                    ) =
                        (curr_parsed, curr_syms, node_py[nid], next_syms, imp_symbols)
                        && !csyms.all_only
                        && !nsyms.all_only
                        && !nsyms.unresolved_ns
                        && edge.non_fixture_caller_symbols.is_none()
                        && !imported_names.is_empty()
                        && edge.taint_pure_import_kinds
                        && next_meta.is_py
                        && !next_meta.parse_fallback
                        && imported_names
                            .iter()
                            .all(|nm| next_p.symbols.contains_key(nm))
                        && imported_names.iter().all(|nm| {
                            edge.local_names_for(nm).iter().all(|ln| {
                                matches!(
                                    curr_p.symbols.get(*ln).map(|d| d.kind),
                                    Some(SymbolKind::ImportedName)
                                )
                            })
                        }) {
                        let mut pairs = Vec::with_capacity(imported_names.len());
                        for nm in imported_names {
                            let tgt_sid = nsyms.sym_to_id[nm.as_str()];
                            for ln in edge.local_names_for(nm) {
                                let loc_sid = csyms.sym_to_id[ln];
                                pairs.push((tgt_sid, loc_sid));
                            }
                        }
                        Some(pairs)
                    } else {
                        None
                    };
                    FastNonFixtureEdge {
                        caller_sym_mask,
                        narrow_pairs,
                        unrestricted_filter,
                    }
                });
                if edge.has_conftest_or_plugin_kind || non_fixture.is_some() {
                    edges_out.push(FastTaintEdge {
                        next_id: edge.next_id,
                        allows_restricted: edge.allows_restricted,
                        only_settings: edge.only_settings,
                        want_expand,
                        has_conftest_or_plugin_kind: edge.has_conftest_or_plugin_kind,
                        non_fixture,
                    });
                }
            }
            fast_adj[cid] = edges_out;
        }

        let exact_all = (0..num_pure_states)
            .map(|_| std::sync::OnceLock::new())
            .collect();
        let exact_preamble = (0..num_pure_states)
            .map(|_| std::sync::OnceLock::new())
            .collect();
        let memo = StaticTaintMemo {
            vocab,
            num_bits,
            node_py,
            node_syms,
            fast_adj,
            can_affect_taint,
            node_mod_taints,
            node_all_sym_taints,
            node_preamble_taints,
            upper_bits,
            pure_index,
            can_cross_restricted,
            exact_all,
            exact_preamble,
            state_to_scc,
        };

        // 5. Deduplicate tests with identical taint inputs within each candidate test file,
        //    collapsing distinct `root_sym` names whose exact 1-hop local taints and filtered
        //    outgoing edges into taint-capable nodes are identical (exact because intra-file
        //    reachability distributes over set union even across cycles), evaluate unique
        //    signatures in parallel with reusable scratch state, and scatter back.
        #[derive(Hash, PartialEq, Eq)]
        enum RootSig<'a> {
            Collapsed,
            Projected {
                local_words: Vec<u64>,
                out_edges: Vec<(u32, FastFilterOwned)>,
            },
            Named(&'a str),
        }

        #[derive(Hash, PartialEq, Eq)]
        struct TestTaintSig<'a> {
            file_id: u32,
            class_name: Option<&'a str>,
            root: RootSig<'a>,
            active_fx: &'a BTreeSet<String>,
            prov_files: &'a BTreeSet<String>,
            fx_targets: &'a [(String, SymbolFilter)],
        }

        let mut unique_reps: Vec<usize> = Vec::new();
        let mut test_to_rep: Vec<u32> = vec![u32::MAX; self.tests.len()];
        let mut sig_map: HashMap<TestTaintSig<'_>, u32> = HashMap::new();
        let mut dedup_seed: Vec<u64> = Vec::new();
        let mut dedup_reach: Vec<u64> = Vec::new();
        let mut dedup_stack: Vec<u32> = Vec::new();
        for (idx, test) in self.tests.iter().enumerate() {
            let Some(&file_id) = self.node_index.get(&test.file_path) else {
                continue;
            };
            if !candidate_test_flags[file_id as usize] {
                continue;
            }
            let fid = file_id as usize;
            let root = match memo.node_syms[fid].as_ref() {
                Some(csyms) if !csyms.all_only && !csyms.unresolved_ns => {
                    let rsym = test.class_name.as_deref().unwrap_or(&test.symbol_name);
                    if let Some(&root_sid) = csyms.sym_to_id.get(rsym) {
                        dedup_seed.clear();
                        dedup_seed.resize(csyms.word_count, 0);
                        dedup_seed[(root_sid as usize) >> 6] |= 1u64 << (root_sid & 63);
                        csyms.close_bits(&dedup_seed, false, &mut dedup_reach, &mut dedup_stack);
                        let mut local_bits = DenseBitSet::new(memo.num_bits);
                        for (wi, &word) in dedup_reach.iter().enumerate() {
                            let mut w = word;
                            let base = wi << 6;
                            while w != 0 {
                                let tz = w.trailing_zeros() as usize;
                                if let Some(ref sb) = csyms.sym_taints[base + tz] {
                                    local_bits.or_assign(sb);
                                }
                                w &= w - 1;
                            }
                        }
                        let mut out_edges: Vec<(u32, FastFilterOwned)> = Vec::new();
                        for edge in &memo.fast_adj[fid] {
                            let Some(ref nf_edge) = edge.non_fixture else {
                                continue;
                            };
                            if let Some(ref mask) = nf_edge.caller_sym_mask
                                && dedup_reach
                                    .iter()
                                    .zip(mask.iter())
                                    .all(|(&a, &b)| (a & b) == 0)
                            {
                                continue;
                            }
                            let nf = if let Some(ref pairs) = nf_edge.narrow_pairs {
                                let nwords = memo.node_syms[edge.next_id as usize]
                                    .as_ref()
                                    .map_or(0, |ns| ns.word_count);
                                let mut used = vec![0u64; nwords];
                                let mut any = false;
                                for &(tgt_s, loc_s) in pairs {
                                    if (dedup_reach[(loc_s as usize) >> 6] & (1u64 << (loc_s & 63)))
                                        != 0
                                    {
                                        used[(tgt_s as usize) >> 6] |= 1u64 << (tgt_s & 63);
                                        any = true;
                                    }
                                }
                                if any {
                                    FastFilterOwned::Named(used)
                                } else {
                                    FastFilterOwned::PreambleOnly
                                }
                            } else {
                                nf_edge.unrestricted_filter.clone()
                            };
                            out_edges.push((edge.next_id, nf));
                        }
                        RootSig::Projected {
                            local_words: local_bits.words,
                            out_edges,
                        }
                    } else {
                        RootSig::Named(rsym)
                    }
                }
                _ => RootSig::Collapsed,
            };
            let sig = TestTaintSig {
                file_id,
                class_name: test.class_name.as_deref(),
                root,
                active_fx: &per_test_active_fixtures[idx],
                prov_files: &per_test_provider_files[idx],
                fx_targets: &per_test_fixture_targets[idx],
            };
            let rep_slot = *sig_map.entry(sig).or_insert_with(|| {
                let slot = unique_reps.len() as u32;
                unique_reps.push(idx);
                slot
            });
            test_to_rep[idx] = rep_slot;
        }

        struct WorkerTaintScratch {
            caller: FastTaintScratch,
            eval: FastTaintScratch,
            stack: Vec<(u32, bool, bool)>,
            missing: Vec<(u32, bool, bool)>,
        }

        let rep_results: Vec<Option<DenseBitSet>> = unique_reps
            .par_iter()
            .map_init(
                || WorkerTaintScratch {
                    caller: FastTaintScratch::new(num_nodes),
                    eval: FastTaintScratch::new(num_nodes),
                    stack: Vec::new(),
                    missing: Vec::new(),
                },
                |ws, &rep_idx| {
                    let test = &self.tests[rep_idx];
                    let bits = self.compute_test_dep_taints_memoized(
                        test,
                        &per_test_active_fixtures[rep_idx],
                        &per_test_provider_files[rep_idx],
                        &per_test_fixture_targets[rep_idx],
                        &memo,
                        &mut ws.caller,
                        &mut ws.eval,
                        &mut ws.stack,
                        &mut ws.missing,
                    );
                    (!bits.is_empty()).then_some(bits)
                },
            )
            .collect();

        let mut per_test: Vec<Option<DenseBitSet>> = vec![None; self.tests.len()];
        for (idx, &rep_slot) in test_to_rep.iter().enumerate() {
            if rep_slot != u32::MAX
                && let Some(ref bits) = rep_results[rep_slot as usize]
            {
                per_test[idx] = Some(bits.clone());
            }
        }
        (per_test, memo.vocab)
    }

    fn add_node_filter_taints(
        &self,
        nid: usize,
        curr_kind: u8,
        active_words: &[u64],
        memo: &StaticTaintMemo<'_>,
        out: &mut DenseBitSet,
    ) {
        if self.node_meta[nid].is_hub || !self.node_meta[nid].is_py {
            return;
        }
        let Some(ref all_bits) = memo.node_all_sym_taints[nid] else {
            return;
        };
        if all_bits.is_subset_of(out) {
            return;
        }
        match curr_kind {
            FAST_FILTER_ALL => out.or_assign(all_bits),
            FAST_FILTER_PREAMBLE => {
                if let Some(ref pre) = memo.node_preamble_taints[nid] {
                    out.or_assign(pre);
                }
            }
            _ => {
                if let Some(ref mod_bits) = memo.node_mod_taints[nid] {
                    out.or_assign(mod_bits);
                }
                if let Some(ref syms) = memo.node_syms[nid] {
                    if syms.all_only || syms.unresolved_ns {
                        out.or_assign(all_bits);
                    } else {
                        for (wi, &word) in active_words.iter().enumerate() {
                            let mut w = word;
                            let base = wi << 6;
                            while w != 0 {
                                let tz = w.trailing_zeros() as usize;
                                if let Some(ref sb) = syms.sym_taints[base + tz] {
                                    out.or_assign(sb);
                                }
                                w &= w - 1;
                            }
                        }
                    }
                } else {
                    out.or_assign(all_bits);
                }
            }
        }
    }

    /// Try to resolve an expanded node `(nid, restricted, slot_kind)` in O(1) via its sound
    /// `upper_bits` bound or lazy deadlock-free `OnceLock` SCC memo. Returns `true` when resolved
    /// (or deferred onto `missing` during iterative bottom-up memo evaluation) without queueing `nid`.
    #[allow(clippy::too_many_arguments)]
    fn try_shortcut_node(
        &self,
        nid: u32,
        restricted: bool,
        merged_kind: u8,
        caller_scc: Option<u32>,
        memo: &StaticTaintMemo<'_>,
        eval_scratch: Option<&mut FastTaintScratch>,
        stack: Option<&mut Vec<(u32, bool, bool)>>,
        missing: &mut Vec<(u32, bool, bool)>,
        out: &mut DenseBitSet,
    ) -> bool {
        let i = nid as usize;
        let eff_restricted = restricted && !memo.can_cross_restricted[i];
        if memo.upper_bits[(i << 1) | usize::from(eff_restricted)].is_subset_of(out) {
            return true;
        }
        let pidx = memo.pure_index[i];
        if pidx == u32::MAX {
            return false;
        }
        let state = ((pidx as usize) << 1) | usize::from(restricted);
        let target_scc = memo.state_to_scc[state];

        let resolve_slot = |slot: &std::sync::OnceLock<DenseBitSet>,
                            is_preamble: bool,
                            out: &mut DenseBitSet|
         -> bool {
            if let Some(bits) = slot.get() {
                out.or_assign(bits);
                return true;
            }
            match caller_scc {
                None => {
                    let es = eval_scratch.expect("top-level shortcut provides eval_scratch");
                    let st = stack.expect("top-level shortcut provides explicit stack");
                    let bits = self.eval_pure_state_taints_iterative(
                        nid,
                        restricted,
                        is_preamble,
                        memo,
                        es,
                        st,
                        missing,
                    );
                    out.or_assign(bits);
                    true
                }
                Some(cs) if target_scc < cs => {
                    missing.push((nid, restricted, is_preamble));
                    true
                }
                Some(_) => false,
            }
        };

        match merged_kind {
            FAST_FILTER_ALL => resolve_slot(&memo.exact_all[state], false, out),
            FAST_FILTER_PREAMBLE => resolve_slot(&memo.exact_preamble[state], true, out),
            _ => {
                if let Some(all_bits) = memo.exact_all[state].get() {
                    if all_bits.is_subset_of(out) {
                        return true;
                    }
                    if let Some(pre_bits) = memo.exact_preamble[state].get()
                        && all_bits == pre_bits
                    {
                        out.or_assign(pre_bits);
                        return true;
                    }
                }
                false
            }
        }
    }

    /// Evaluate and cache a pure SCC state (and only the strictly-lower-SCC pure states it
    /// demands) iteratively using an explicit stack and a single reusable `O(V)` scratch buffer
    /// (zero recursion, zero nested `OnceLock` initialization, and zero per-depth scratch cloning).
    #[allow(clippy::too_many_arguments)]
    fn eval_pure_state_taints_iterative<'m>(
        &self,
        root_id: u32,
        root_restricted: bool,
        root_is_preamble: bool,
        memo: &'m StaticTaintMemo<'_>,
        eval_scratch: &mut FastTaintScratch,
        stack: &mut Vec<(u32, bool, bool)>,
        missing: &mut Vec<(u32, bool, bool)>,
    ) -> &'m DenseBitSet {
        stack.clear();
        stack.push((root_id, root_restricted, root_is_preamble));
        while let Some(&(nid, restricted, is_preamble)) = stack.last() {
            let pidx = memo.pure_index[nid as usize];
            let state = ((pidx as usize) << 1) | usize::from(restricted);
            let slot = if is_preamble {
                &memo.exact_preamble[state]
            } else {
                &memo.exact_all[state]
            };
            if slot.get().is_some() {
                stack.pop();
                continue;
            }
            let upper = &memo.upper_bits[((nid as usize) << 1) | usize::from(restricted)];
            if upper.is_empty() {
                let _ = slot.set(DenseBitSet::new(memo.num_bits));
                stack.pop();
                continue;
            }
            let own_scc = memo.state_to_scc[state];
            let start_kind = if is_preamble {
                FAST_FILTER_PREAMBLE
            } else {
                FAST_FILTER_ALL
            };
            eval_scratch.reset();
            eval_scratch.merge_slot_raw(nid, restricted, true, start_kind, &[]);
            eval_scratch.push_unique(nid);
            let mut out = DenseBitSet::new(memo.num_bits);
            missing.clear();
            self.drain_taint_queue(
                None,
                None,
                Some(own_scc),
                Some(upper),
                memo,
                eval_scratch,
                None,
                None,
                missing,
                &mut out,
            );
            if missing.is_empty() || upper.is_subset_of(&out) {
                let _ = slot.set(out);
                stack.pop();
            } else {
                missing.sort_unstable();
                missing.dedup();
                stack.extend(missing.iter().copied());
            }
        }
        let root_pidx = memo.pure_index[root_id as usize];
        let root_state = ((root_pidx as usize) << 1) | usize::from(root_restricted);
        let root_slot = if root_is_preamble {
            &memo.exact_preamble[root_state]
        } else {
            &memo.exact_all[root_state]
        };
        root_slot.get().expect("root pure state initialized")
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_test_dep_taints_memoized(
        &self,
        test: &TestNode,
        active_fx: &BTreeSet<String>,
        prov_files: &BTreeSet<String>,
        fx_targets: &[(String, SymbolFilter)],
        memo: &StaticTaintMemo<'_>,
        scratch: &mut FastTaintScratch,
        eval_scratch: &mut FastTaintScratch,
        stack: &mut Vec<(u32, bool, bool)>,
        missing: &mut Vec<(u32, bool, bool)>,
    ) -> DenseBitSet {
        let mut out = DenseBitSet::new(memo.num_bits);
        let Some(&start_id) = self.node_index.get(&test.file_path) else {
            return out;
        };
        scratch.reset();

        let mut seed_upper = memo.upper_bits[(start_id as usize) << 1].clone();
        for prov_path in prov_files {
            if let Some(&pid) = self.node_index.get(prov_path) {
                seed_upper.or_assign(&memo.upper_bits[(pid as usize) << 1]);
            }
        }
        for (target_path, _) in fx_targets {
            if let Some(&tid) = self.node_index.get(target_path) {
                seed_upper.or_assign(&memo.upper_bits[(tid as usize) << 1]);
            }
        }
        if seed_upper.is_empty() {
            return out;
        }

        let encode_for = |nid: u32, filt: &SymbolFilter| -> FastFilterOwned {
            match memo.node_syms[nid as usize].as_ref() {
                Some(ns) => ns.encode_filter(filt),
                None => match filt {
                    SymbolFilter::PreambleOnly => FastFilterOwned::PreambleOnly,
                    _ => FastFilterOwned::All,
                },
            }
        };

        let mut enqueue = |scratch: &mut FastTaintScratch,
                           out: &mut DenseBitSet,
                           nid: u32,
                           next_restricted: bool,
                           want_expand: bool,
                           next_filter: &FastFilterOwned| {
            let i = nid as usize;
            if !memo.can_affect_taint[i]
                || memo.upper_bits[(i << 1) | usize::from(next_restricted)].is_subset_of(out)
            {
                return;
            }
            if scratch.merge_slot_owned(nid, next_restricted, want_expand, next_filter) {
                let r = scratch.slot_restricted[i];
                let k = scratch.slot_kind[i];
                if self.try_shortcut_node(
                    nid,
                    r,
                    k,
                    None,
                    memo,
                    Some(&mut *eval_scratch),
                    Some(&mut *stack),
                    missing,
                    out,
                ) {
                    scratch.mark_resolved(nid);
                } else {
                    scratch.push_unique(nid);
                }
            }
        };

        let start_filter = match memo.node_py[start_id as usize] {
            Some(tf_parsed) if !tf_parsed.parse_fallback && !tf_parsed.defines_module_getattr => {
                match self.plugin_active_symbol_filter(tf_parsed, &test.file_path, active_fx, test)
                {
                    SymbolFilter::Named(mut seeds) => {
                        let root_sym = test.class_name.as_deref().unwrap_or(&test.symbol_name);
                        if tf_parsed.symbols.contains_key(root_sym) {
                            seeds.insert(root_sym.to_owned());
                        }
                        SymbolFilter::Named(seeds)
                    }
                    other => other,
                }
            }
            _ => SymbolFilter::All,
        };
        let encoded_start = encode_for(start_id, &start_filter);
        enqueue(scratch, &mut out, start_id, false, true, &encoded_start);

        for prov_path in prov_files {
            if let Some(&pid) = self.node_index.get(prov_path) {
                let filt = match memo.node_py[pid as usize] {
                    Some(prov_p) => {
                        self.plugin_active_symbol_filter(prov_p, prov_path, active_fx, test)
                    }
                    None => SymbolFilter::All,
                };
                let encoded = encode_for(pid, &filt);
                enqueue(scratch, &mut out, pid, false, true, &encoded);
            }
        }

        for (target_path, filt) in fx_targets {
            if let Some(&tid) = self.node_index.get(target_path) {
                let encoded = encode_for(tid, filt);
                enqueue(scratch, &mut out, tid, false, true, &encoded);
            }
        }

        drop(enqueue);
        if !seed_upper.is_subset_of(&out) {
            self.drain_taint_queue(
                Some(test),
                Some(active_fx),
                None,
                Some(&seed_upper),
                memo,
                scratch,
                Some(eval_scratch),
                Some(stack),
                missing,
                &mut out,
            );
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn drain_taint_queue(
        &self,
        test_ctx: Option<&TestNode>,
        active_fx_ctx: Option<&BTreeSet<String>>,
        caller_scc: Option<u32>,
        goal_upper: Option<&DenseBitSet>,
        memo: &StaticTaintMemo<'_>,
        scratch: &mut FastTaintScratch,
        mut eval_scratch: Option<&mut FastTaintScratch>,
        mut stack: Option<&mut Vec<(u32, bool, bool)>>,
        missing: &mut Vec<(u32, bool, bool)>,
        out: &mut DenseBitSet,
    ) {
        while let Some(curr_id) = scratch.queue.pop_front() {
            let cid = curr_id as usize;
            scratch.in_queue[cid] = 0;
            if scratch.resolved[cid] == scratch.epoch {
                continue;
            }
            let restricted = scratch.slot_restricted[cid];
            let curr_kind = scratch.slot_kind[cid];
            let eff_restricted = restricted && !memo.can_cross_restricted[cid];
            if memo.upper_bits[(cid << 1) | usize::from(eff_restricted)].is_subset_of(out) {
                continue;
            }
            let meta = &self.node_meta[cid];
            let edges = &memo.fast_adj[cid];
            let need_taints = memo.node_all_sym_taints[cid]
                .as_ref()
                .is_some_and(|all_bits| !all_bits.is_subset_of(out));
            if !need_taints && edges.is_empty() {
                continue;
            }
            let curr_syms = memo.node_syms[cid].as_ref();
            let is_restricted_syms = match (curr_kind, curr_syms) {
                (FAST_FILTER_NAMED, Some(syms)) if !syms.all_only => {
                    if syms.unresolved_ns {
                        if !edges.is_empty() {
                            syms.fill_all_defined(&mut scratch.active_words);
                        }
                    } else {
                        syms.close_bits(
                            &scratch.slot_words[cid],
                            true,
                            &mut scratch.active_words,
                            &mut scratch.sym_stack,
                        );
                    }
                    true
                }
                (FAST_FILTER_PREAMBLE, Some(syms)) if !syms.all_only => {
                    if !edges.is_empty() {
                        if syms.unresolved_ns {
                            syms.fill_all_defined(&mut scratch.active_words);
                        } else if !syms.eager_closed_words.is_empty() {
                            scratch.active_words.clear();
                            scratch
                                .active_words
                                .extend_from_slice(&syms.eager_closed_words);
                        } else {
                            scratch.active_words.clear();
                        }
                    }
                    true
                }
                _ => false,
            };
            if need_taints {
                self.add_node_filter_taints(cid, curr_kind, &scratch.active_words, memo, out);
                if goal_upper.is_some_and(|u| u.is_subset_of(out)) {
                    break;
                }
            }
            if edges.is_empty() {
                continue;
            }

            for edge in edges {
                if restricted && !meta.is_hub && !edge.allows_restricted {
                    continue;
                }
                let nid = edge.next_id as usize;
                let next_restricted = restricted || (!meta.is_hub && edge.only_settings);

                if edge.has_conftest_or_plugin_kind
                    && !next_restricted
                    && !memo.upper_bits[nid << 1].is_subset_of(out)
                    && let (Some(test), Some(active_fx)) = (test_ctx, active_fx_ctx)
                {
                    let next_name = &self.node_names[nid];
                    let cf_filter = match memo.node_py[nid] {
                        Some(next_p) => {
                            self.plugin_active_symbol_filter(next_p, next_name, active_fx, test)
                        }
                        None => SymbolFilter::All,
                    };
                    let encoded = match memo.node_syms[nid].as_ref() {
                        Some(ns) => ns.encode_filter(&cf_filter),
                        None => match cf_filter {
                            SymbolFilter::PreambleOnly => FastFilterOwned::PreambleOnly,
                            _ => FastFilterOwned::All,
                        },
                    };
                    if scratch.merge_slot_owned(edge.next_id, false, true, &encoded) {
                        let r = scratch.slot_restricted[nid];
                        let k = scratch.slot_kind[nid];
                        if self.try_shortcut_node(
                            edge.next_id,
                            r,
                            k,
                            caller_scc,
                            memo,
                            eval_scratch.as_deref_mut(),
                            stack.as_deref_mut(),
                            missing,
                            out,
                        ) {
                            scratch.mark_resolved(edge.next_id);
                            if goal_upper.is_some_and(|u| u.is_subset_of(out)) {
                                return;
                            }
                        } else {
                            scratch.push_unique(edge.next_id);
                        }
                    }
                }

                if let Some(ref nf_edge) = edge.non_fixture {
                    let eff_next_r = next_restricted && !memo.can_cross_restricted[nid];
                    if memo.upper_bits[(nid << 1) | usize::from(eff_next_r)].is_subset_of(out) {
                        continue;
                    }
                    if is_restricted_syms
                        && let Some(ref mask) = nf_edge.caller_sym_mask
                        && (scratch.active_words.is_empty()
                            || scratch
                                .active_words
                                .iter()
                                .zip(mask.iter())
                                .all(|(&a, &b)| (a & b) == 0))
                    {
                        continue;
                    }
                    let merged = if is_restricted_syms && let Some(ref pairs) = nf_edge.narrow_pairs
                    {
                        if scratch.active_words.is_empty() {
                            scratch.merge_slot_raw(
                                edge.next_id,
                                next_restricted,
                                edge.want_expand,
                                FAST_FILTER_PREAMBLE,
                                &[],
                            )
                        } else {
                            let nwords = memo.node_syms[nid].as_ref().map_or(0, |ns| ns.word_count);
                            scratch.tmp_next_words.clear();
                            scratch.tmp_next_words.resize(nwords, 0);
                            let mut any = false;
                            for &(tgt_s, loc_s) in pairs {
                                if (scratch.active_words[(loc_s as usize) >> 6]
                                    & (1u64 << (loc_s & 63)))
                                    != 0
                                {
                                    scratch.tmp_next_words[(tgt_s as usize) >> 6] |=
                                        1u64 << (tgt_s & 63);
                                    any = true;
                                }
                            }
                            if any {
                                let tmp = std::mem::take(&mut scratch.tmp_next_words);
                                let ch = scratch.merge_slot_raw(
                                    edge.next_id,
                                    next_restricted,
                                    edge.want_expand,
                                    FAST_FILTER_NAMED,
                                    &tmp,
                                );
                                scratch.tmp_next_words = tmp;
                                ch
                            } else {
                                scratch.merge_slot_raw(
                                    edge.next_id,
                                    next_restricted,
                                    edge.want_expand,
                                    FAST_FILTER_PREAMBLE,
                                    &[],
                                )
                            }
                        }
                    } else {
                        scratch.merge_slot_owned(
                            edge.next_id,
                            next_restricted,
                            edge.want_expand,
                            &nf_edge.unrestricted_filter,
                        )
                    };
                    if merged {
                        let r = scratch.slot_restricted[nid];
                        let k = scratch.slot_kind[nid];
                        if self.try_shortcut_node(
                            edge.next_id,
                            r,
                            k,
                            caller_scc,
                            memo,
                            eval_scratch.as_deref_mut(),
                            stack.as_deref_mut(),
                            missing,
                            out,
                        ) {
                            scratch.mark_resolved(edge.next_id);
                            if goal_upper.is_some_and(|u| u.is_subset_of(out)) {
                                return;
                            }
                        } else {
                            scratch.push_unique(edge.next_id);
                        }
                    }
                }
            }
        }
    }

    /// Convenience set of all reachable transitive dependency paths (file-level).
    #[must_use]
    pub fn transitive_deps(&self, start_file: &str) -> BTreeSet<String> {
        self.transitive_deps_detailed(start_file, false)
            .into_keys()
            .collect()
    }

    /// File-level convenience wrapper around `compute_impact_with_symbols`.
    #[must_use]
    pub fn compute_impact(
        &self,
        changed_files: &[String],
        comment_only_files: &BTreeSet<String>,
        requested_tier: ConfidenceTier,
    ) -> ImpactResult {
        let specs: Vec<ChangedFileSpec> = changed_files
            .iter()
            .map(|p| {
                let norm = normalize_rel_path(p);
                let syms = if comment_only_files.contains(&norm) {
                    ChangedSymbols::None
                } else {
                    ChangedSymbols::All
                };
                ChangedFileSpec::with_symbols(norm, syms)
            })
            .collect();
        self.compute_impact_with_symbols(&specs, requested_tier)
    }

    /// Compute impacted tests given changed files with optional symbol-level granularity.
    #[must_use]
    pub fn compute_impact_with_symbols(
        &self,
        changed_specs: &[ChangedFileSpec],
        requested_tier: ConfidenceTier,
    ) -> ImpactResult {
        self.compute_impact_with_base(changed_specs, requested_tier, None)
    }

    /// A complete base snapshot can establish that an isolated group of static
    /// imports disappeared together with all tests consuming it. A changed path
    /// list alone never establishes the former consumers.
    #[must_use]
    pub fn compute_impact_with_base(
        &self,
        changed_specs: &[ChangedFileSpec],
        requested_tier: ConfidenceTier,
        base: Option<&dyn TreeSource>,
    ) -> ImpactResult {
        self.compute_impact_impl(changed_specs, requested_tier, base, false)
    }

    /// Include traced inputs outside the source diff when planning an actual run.
    /// File-only queries and history replay still measure the given changes alone.
    #[must_use]
    pub fn compute_run_impact(
        &self,
        changed_specs: &[ChangedFileSpec],
        requested_tier: ConfidenceTier,
        base: Option<&dyn TreeSource>,
    ) -> ImpactResult {
        self.compute_impact_impl(changed_specs, requested_tier, base, true)
    }

    fn compute_impact_impl(
        &self,
        changed_specs: &[ChangedFileSpec],
        requested_tier: ConfidenceTier,
        base: Option<&dyn TreeSource>,
        include_runtime: bool,
    ) -> ImpactResult {
        let start = Instant::now();
        let use_symbol_tia =
            requested_tier == ConfidenceTier::StrictImpacted && self.config.symbol_level_tia;

        let normalized_changed: Vec<String> = changed_specs
            .iter()
            .map(|s| normalize_rel_path(&s.path))
            .collect();

        let mut semantic_specs: Vec<(String, ChangedSymbols, bool)> = Vec::new();
        let mut comment_or_format_only = Vec::new();
        let mut comment_content_only: HashSet<String> = HashSet::new();
        let mut excluded_changed_files: Vec<String> = Vec::new();

        for spec in changed_specs {
            let norm = normalize_rel_path(&spec.path);
            let content_only = spec.is_content_only_regular_edit
                && !matches!(spec.symbols, ChangedSymbols::Deleted);
            let is_global = !matches!(spec.symbols, ChangedSymbols::NonGlobalAssetOnly)
                && self.is_global_trigger(&norm);
            if !is_global && self.config.project.is_tia_excluded(&norm) {
                excluded_changed_files.push(norm);
                continue;
            }
            if requested_tier == ConfidenceTier::StrictImpacted
                && spec.symbols == ChangedSymbols::None
            {
                if content_only {
                    comment_content_only.insert(norm.clone());
                }
                comment_or_format_only.push(norm);
            } else {
                let eff_syms = match &spec.symbols {
                    ChangedSymbols::Deleted => ChangedSymbols::Deleted,
                    ChangedSymbols::NonGlobalAssetOnly => ChangedSymbols::NonGlobalAssetOnly,
                    _ if use_symbol_tia => spec.symbols.clone(),
                    _ => ChangedSymbols::All,
                };
                semantic_specs.push((norm, eff_syms, content_only));
            }
        }

        let semantic_changed: Vec<String> =
            semantic_specs.iter().map(|(p, _, _)| p.clone()).collect();
        let mut full_fallback_reasons = Vec::new();
        let mut effective_tier = requested_tier;
        let mut symbol_pruned_edges = 0usize;

        if requested_tier == ConfidenceTier::FullVerified {
            full_fallback_reasons.push("explicitly requested full_verified tier".to_string());
        }

        let mut impacted_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if include_runtime {
            for file in &self.unversioned_input_files {
                impacted_map
                    .entry(file.clone())
                    .or_default()
                    .insert("dynamic:unversioned_input".to_owned());
            }
        }
        // A plugin or indirect call can start a process with no statically visible
        // executor. Its arguments do not establish which files the child read.
        // Even a comment-only change can affect a child reading source as data.
        if !semantic_specs.is_empty() || !comment_or_format_only.is_empty() {
            // Examples can import helpers, request fixtures and read data. A
            // previous execution cannot establish the full set of dependencies.
            for file in self.tests_by_file.keys().filter(|p| !p.ends_with(".py")) {
                impacted_map
                    .entry(file.clone())
                    .or_default()
                    .insert("doctest:unparsed_examples".to_owned());
            }
            for file in &self.subprocess_test_files {
                impacted_map
                    .entry(file.clone())
                    .or_default()
                    .insert("dynamic:subprocess.Popen".to_owned());
            }
            for file in &self.call_monitoring_skipped_files {
                impacted_map
                    .entry(file.clone())
                    .or_default()
                    .insert("dynamic:call_monitoring_skipped".to_owned());
            }
        }
        let dyn_mask_info = if use_symbol_tia {
            self.strict_dynamic_mask_analysis()
        } else {
            &self.dynamic_mask_analysis
        };
        let mut triggered_sources: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let removed_consumers =
            base.and_then(|tree| self.removed_consumers(tree, changed_specs, requested_tier));
        let workspace_change = self.workspace.as_ref().and_then(|current| {
            if requested_tier != ConfidenceTier::StrictImpacted
                || !semantic_specs
                    .iter()
                    .any(|(path, _, _)| crate::workspace::is_manifest(path))
            {
                return None;
            }
            let mut old = current.previous(base?, &self.config.project)?;
            old.index_consumers(self);
            Some((current, old))
        });
        let mut effective_helm_roots = self.helm_chart_roots.clone();
        if self.config.trusted_helm_chart_roots.is_none() {
            for (changed, changed_syms, _) in &semantic_specs {
                if is_helm_chart_marker_path(changed) {
                    if matches!(changed_syms, ChangedSymbols::Deleted) {
                        effective_helm_roots.insert(parent_dir(changed));
                    } else {
                        effective_helm_roots.remove(&parent_dir(changed));
                    }
                }
            }
        }

        for (changed, changed_syms, content_only) in &semantic_specs {
            let content_only = *content_only;
            let exist_bit = if content_only {
                0
            } else {
                DYN_MASK_EXISTENCE_IO
            };
            if !matches!(changed_syms, ChangedSymbols::NonGlobalAssetOnly)
                && self.is_global_trigger(changed)
            {
                if crate::workspace::is_manifest(changed)
                    && !matches!(changed_syms, ChangedSymbols::Deleted)
                    && let Some((current, old)) = &workspace_change
                {
                    for file in self.tests_by_file.keys() {
                        if current.fingerprint(file) != old.fingerprint(file) {
                            impacted_map
                                .entry(file.clone())
                                .or_default()
                                .insert(format!("workspace:{changed}"));
                        }
                    }
                    continue;
                }
                effective_tier = ConfidenceTier::FullVerified;
                full_fallback_reasons.push(format!("global trigger modified: {changed}"));
                continue;
            }
            if self.is_django_project
                && self.config.trusted_helm_chart_roots.is_none()
                && is_helm_chart_marker_path(changed)
            {
                effective_tier = ConfidenceTier::FullVerified;
                full_fallback_reasons.push(format!(
                    "Helm chart marker modified in Django project without trusted base roots: {changed}"
                ));
                continue;
            }
            if is_conftest_path(changed) {
                let cf_dir = parent_dir(changed);
                for tf in self.tests_by_file.keys() {
                    if cf_dir.is_empty()
                        || tf.starts_with(&format!("{cf_dir}/"))
                        || parent_dir(tf) == cf_dir
                    {
                        impacted_map
                            .entry(tf.clone())
                            .or_default()
                            .insert(format!("conftest:{changed}"));
                    }
                }
                // Also propagate through `reverse_deps` (and deleted referencers) so a conftest
                // registered outside its own directory via `pytest_plugins` or imports (e.g.
                // root `conftest.py` with `pytest_plugins = ["support.conftest"]`) selects all
                // tests that depend on it.
                let mut seen_cf: BTreeSet<String> = BTreeSet::new();
                let mut q_cf: VecDeque<String> = VecDeque::new();
                if matches!(changed_syms, ChangedSymbols::Deleted) {
                    for r in self.find_deleted_file_referencers(changed) {
                        if seen_cf.insert(r.clone()) {
                            q_cf.push_back(r);
                        }
                    }
                } else if seen_cf.insert(changed.clone()) {
                    q_cf.push_back(changed.clone());
                }
                while let Some(curr_cf) = q_cf.pop_front() {
                    if self.tests_by_file.contains_key(&curr_cf) {
                        impacted_map
                            .entry(curr_cf.clone())
                            .or_default()
                            .insert(format!("conftest:{changed}"));
                    }
                    if let Some(deps) = self.reverse_deps.get(&curr_cf) {
                        for d in deps {
                            if !self.is_non_transitive_asset_edge(d, &curr_cf)
                                && seen_cf.insert(d.clone())
                            {
                                q_cf.push_back(d.clone());
                            }
                        }
                    }
                }
                if !self.config.project.is_ignored(changed) {
                    let prefix = if matches!(changed_syms, ChangedSymbols::Deleted) {
                        "deleted_dynamic_asset_exec_suspect"
                    } else {
                        "dynamic_asset_exec_suspect"
                    };
                    add_dynamic_mask_tests(
                        changed,
                        prefix,
                        DYN_MASK_ASSET_IO_NO_EXIST | exist_bit,
                        dyn_mask_info,
                        &mut impacted_map,
                        &mut triggered_sources,
                        None,
                    );
                }
                continue;
            }

            // Deleted (or renamed-away) files no longer exist in `candidate_tree`, so
            // `self.reverse_deps.get(changed)` is ALWAYS `None` even when remaining files still
            // import or open them. Scan all remaining files' static imports, string/explicit
            // module refs, `pytest_plugins`, asset path refs, dynamic traces, and dir watchers.
            if matches!(changed_syms, ChangedSymbols::Deleted) {
                let fname = changed.rsplit('/').next().unwrap_or(changed);
                let catchall_python_files = self
                    .config
                    .project
                    .python_files
                    .iter()
                    .any(|pat| pat == "*.py" || pat == "*");
                let in_testpaths = self.config.project.testpaths.is_empty()
                    || self.config.project.testpaths.iter().any(|tp| {
                        let norm_tp = crate::normalize_rel_path(tp);
                        let p = norm_tp.trim_end_matches('/');
                        p.is_empty()
                            || p == "."
                            || changed == p
                            || changed.starts_with(&format!("{p}/"))
                    });
                let is_deleted_test_file = in_testpaths
                    && !catchall_python_files
                    && !is_conftest_path(changed)
                    && fname != "__init__.py"
                    && !self
                        .config
                        .project
                        .is_collection_ignored_below(changed, &self.config.project.testpaths)
                    && !self
                        .config
                        .project
                        .has_norecursedir_ancestor_below(changed, &self.config.project.testpaths)
                    && self.config.project.matches_test_filename(changed);
                let is_deleted_py = changed.ends_with(".py") || changed.ends_with(".pyi");

                let referencers = self.find_deleted_file_referencers(changed);
                let surviving_lookup = !referencers.is_empty();
                let mut del_matched_any = false;
                if surviving_lookup {
                    let mut seen_del: BTreeSet<String> = BTreeSet::new();
                    let mut q_del: VecDeque<String> = VecDeque::new();
                    for r in referencers {
                        if seen_del.insert(r.clone()) {
                            q_del.push_back(r);
                        }
                    }
                    while let Some(curr_ref) = q_del.pop_front() {
                        if self.tests_by_file.contains_key(&curr_ref) {
                            del_matched_any = true;
                            impacted_map
                                .entry(curr_ref.clone())
                                .or_default()
                                .insert(format!("deleted_ref:{changed}"));
                        }
                        if let Some(deps) = self.reverse_deps.get(&curr_ref) {
                            for d in deps {
                                if !self.is_non_transitive_asset_edge(d, &curr_ref)
                                    && seen_del.insert(d.clone())
                                {
                                    q_del.push_back(d.clone());
                                }
                            }
                        }
                    }
                }
                for (tf, reason) in self.find_deleted_django_dependents(changed) {
                    del_matched_any = true;
                    impacted_map.entry(tf).or_default().insert(reason);
                }
                let del_py_mask = DYN_MASK_ALL_PY_NO_EXIST | DYN_MASK_EXISTENCE_IO;
                let del_asset_mask = DYN_MASK_EXEC_NO_EXIST | DYN_MASK_EXISTENCE_IO;
                if is_deleted_py && !self.config.project.is_ignored(changed) {
                    // Always union test-reachable unresolved dynamic/parse-fallback importers on
                    // Python deletions (excluding modules explicitly exempted via
                    // `exempt_dynamic_imports`, though `parse_fallback` is never exemptible),
                    // without marking `del_matched_any` so unmapped deletions still fail closed
                    // under `unknown_path_policy=full`.
                    add_dynamic_mask_tests(
                        changed,
                        "deleted_dynamic_import_suspect",
                        del_py_mask,
                        dyn_mask_info,
                        &mut impacted_map,
                        &mut triggered_sources,
                        None,
                    );
                } else if !is_deleted_py && !self.config.project.is_ignored(changed) {
                    // Non-Python asset deletions must also select test-reachable subprocess /
                    // dynamic-file-exec callers and `parse_fallback` modules (which cannot extract
                    // static `asset_path_refs`), even when another static reader or safe-doc rule
                    // prevents `FullVerified`.
                    add_dynamic_mask_tests(
                        changed,
                        "deleted_dynamic_asset_exec_suspect",
                        del_asset_mask,
                        dyn_mask_info,
                        &mut impacted_map,
                        &mut triggered_sources,
                        None,
                    );
                }
                // The base graph cannot see candidate-only lookups, including
                // directory watchers and previously recorded dynamic reads.
                if removed_consumers.is_some() && (surviving_lookup || del_matched_any) {
                    effective_tier = ConfidenceTier::FullVerified;
                    full_fallback_reasons.push(format!(
                        "surviving consumer in mixed source and test deletion: {changed}"
                    ));
                } else if !del_matched_any {
                    let has_dyn_tests = is_deleted_py && dyn_mask_info.has_any(del_py_mask);
                    // Exempt unreferenced deleted TEST files (when all remaining Python files
                    // parsed cleanly and no unexempted test-reachable dynamic importers exist),
                    // unreferenced ignored files, and known unreferenced safe non-code/Helm files.
                    let is_safe_deleted = removed_consumers == Some(true)
                        || (is_deleted_test_file
                            && self.timings.py_parse_fallbacks == 0
                            && !has_dyn_tests)
                        || self.config.project.is_ignored(changed)
                        || is_known_unreferenced_safe_file(changed, &effective_helm_roots);
                    if !is_safe_deleted
                        && self.config.unknown_path_policy == UnknownPathPolicy::Full
                    {
                        effective_tier = ConfidenceTier::FullVerified;
                        full_fallback_reasons.push(format!(
                            "unmapped deleted file under fail-closed unknown_path_policy=full: {changed}"
                        ));
                    }
                }
                continue;
            }

            let mut matched_any = false;
            let mut file_symbol_pruned = 0usize;
            if self.tests_by_file.contains_key(changed) {
                matched_any = true;
                impacted_map
                    .entry(changed.clone())
                    .or_default()
                    .insert("direct_test_edit".to_string());
            }

            // Compute initial affected export set for `changed` (None means full-file `All`)
            let initial_affected: Option<BTreeSet<String>> = match (use_symbol_tia, changed_syms) {
                (true, ChangedSymbols::Some { names }) => self
                    .py_files
                    .get(changed)
                    .and_then(|p| p.affected_exports(names)),
                _ => None,
            };

            // Symbol-aware reverse BFS!
            // State per node: (best_only_static_or_init, Option<affected_exports_set> where None = All)
            #[derive(Clone, PartialEq, Eq)]
            struct VisitState {
                only_static_or_init: bool,
                affected_exports: Option<BTreeSet<String>>,
            }

            let mut visited: BTreeMap<String, VisitState> = BTreeMap::new();
            // `(curr_node, logical_depth, last_real_file, state)` so internal virtual Django hubs
            // act as zero-hop edge compressors preserving exact `direct_dep:` / `transitive_dep:` reasons.
            let mut queue: VecDeque<(String, usize, String, VisitState)> = VecDeque::new();
            let root_state = VisitState {
                only_static_or_init: true,
                affected_exports: initial_affected,
            };
            visited.insert(changed.clone(), root_state.clone());
            queue.push_back((changed.clone(), 0, changed.clone(), root_state));

            // Directory / Git submodule gitlink expansion: when `changed` names an indexed
            // directory prefix (e.g. a Git submodule gitlink `"vendor_sub"`), seed the BFS
            // with every indexed path under `<changed>/` so dependents are found under both
            // `UnknownPathPolicy::MappedOnly` and `UnknownPathPolicy::Full`.
            if !self.raw_hashes.contains_key(changed) && !self.py_files.contains_key(changed) {
                let dir_prefix = format!("{changed}/");
                let sub_paths: Vec<String> = self
                    .raw_hashes
                    .range(dir_prefix.clone()..)
                    .take_while(|(k, _)| k.starts_with(&dir_prefix))
                    .map(|(k, _)| k.clone())
                    .collect();
                for sub_path in sub_paths {
                    if self.tests_by_file.contains_key(&sub_path) {
                        matched_any = true;
                        impacted_map
                            .entry(sub_path.clone())
                            .or_default()
                            .insert(format!("submodule_dir_edit:{changed}"));
                    }
                    let sub_state = VisitState {
                        only_static_or_init: true,
                        affected_exports: None,
                    };
                    if visited
                        .insert(sub_path.clone(), sub_state.clone())
                        .is_none()
                    {
                        queue.push_back((sub_path.clone(), 0, sub_path, sub_state));
                    }
                }
            }

            while let Some((curr, depth, last_real, state)) = queue.pop_front() {
                let Some(dependents) = self.reverse_deps.get(&curr) else {
                    continue;
                };
                let curr_is_hub = is_virtual_hub_node(&curr);
                let curr_parsed = if curr_is_hub {
                    None
                } else {
                    self.py_files.get(&curr)
                };

                for dep in dependents {
                    if curr_is_hub && dep == changed {
                        continue;
                    }
                    let Some(detail) = self.forward_deps.get(dep).and_then(|m| m.get(&curr)) else {
                        continue;
                    };

                    // 0. Non-executing callers referencing a Python file `curr` solely via string
                    // path literals (`RepoAssetLiteral`/`RepoAssetDirPrefix`) observe direct edits
                    // to `curr` (`depth == 0`), never transitive Python imports of `curr` (`depth > 0`).
                    // Non-Python template assets (e.g. `base.html -> child.html -> app.py`) still
                    // propagate transitively.
                    if depth > 0
                        && !curr_is_hub
                        && edge_is_only_repo_asset(detail)
                        && curr_parsed.is_some()
                    {
                        let dep_can_exec_assets = self
                            .py_files
                            .get(dep)
                            .map(|p| p.parse_fallback || p.uses_dynamic_file_exec)
                            .unwrap_or(true);
                        if !dep_can_exec_assets {
                            continue;
                        }
                    }

                    // 1. Symmetric DjangoSettings check (enforced on entering the settings edge/hub;
                    //    stepping out of a hub completes that single logical edge).
                    let only_synthetic_settings =
                        detail.kinds.len() == 1 && detail.kinds.contains(&EdgeKind::DjangoSettings);
                    if !curr_is_hub && only_synthetic_settings && !state.only_static_or_init {
                        continue;
                    }

                    let dep_is_hub = is_virtual_hub_node(dep);
                    let only_import_edges = !curr_is_hub
                        && !dep_is_hub
                        && detail.kinds.iter().all(|k| {
                            matches!(
                                k,
                                EdgeKind::StaticImport
                                    | EdgeKind::LazyImport
                                    | EdgeKind::PackageInit
                                    | EdgeKind::StringModuleRef
                            )
                        });

                    // 2. Sound symbol-level edge check (when `state.affected_exports` is `Some(aff)`)
                    let mut next_affected: Option<BTreeSet<String>> = None;
                    if let Some(ref aff) = state.affected_exports {
                        match detail.symbols {
                            SymbolFilter::PreambleOnly => {
                                if depth > 0 {
                                    if self.has_reachable_test(dep) {
                                        file_symbol_pruned += 1;
                                    }
                                    symbol_pruned_edges += 1;
                                    continue;
                                }
                            }
                            SymbolFilter::Named(ref imported_names)
                                if !imported_names.is_empty() =>
                            {
                                let all_known_in_curr = curr_parsed
                                    .map(|p| {
                                        !p.parse_fallback
                                            && imported_names
                                                .iter()
                                                .all(|n| p.symbols.contains_key(n))
                                    })
                                    .unwrap_or(false);
                                if all_known_in_curr && imported_names.is_disjoint(aff) {
                                    if self.has_reachable_test(dep) {
                                        file_symbol_pruned += 1;
                                    }
                                    symbol_pruned_edges += 1;
                                    continue;
                                }
                                if all_known_in_curr
                                    && only_import_edges
                                    && let Some(dep_parsed) = self.py_files.get(dep)
                                    && !dep_parsed.parse_fallback
                                {
                                    if let Some(ref caller_syms) = detail.caller_symbols
                                        && !caller_syms.is_empty()
                                    {
                                        next_affected = dep_parsed.affected_exports(caller_syms);
                                    } else if detail.caller_symbols.is_none() {
                                        let mut local_overlap: BTreeSet<String> = BTreeSet::new();
                                        for orig_n in imported_names.intersection(aff) {
                                            for local_n in detail.local_names_for(orig_n) {
                                                local_overlap.insert(local_n.to_string());
                                            }
                                        }
                                        if !local_overlap.is_empty()
                                            && local_overlap.iter().all(|n| {
                                                matches!(
                                                    dep_parsed.symbols.get(n).map(|d| d.kind),
                                                    Some(SymbolKind::ImportedName)
                                                )
                                            })
                                        {
                                            next_affected =
                                                dep_parsed.affected_exports(&local_overlap);
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }

                    if use_symbol_tia
                        && next_affected.is_none()
                        && only_import_edges
                        && let Some(ref caller_syms) = detail.caller_symbols
                        && !caller_syms.is_empty()
                        && let Some(dep_parsed) = self.py_files.get(dep)
                        && !dep_parsed.parse_fallback
                    {
                        next_affected = dep_parsed.affected_exports(caller_syms);
                    }

                    let next_only_static = if curr_is_hub {
                        state.only_static_or_init
                    } else {
                        state.only_static_or_init
                            && (detail.kinds.contains(&EdgeKind::StaticImport)
                                || detail.kinds.contains(&EdgeKind::PackageInit))
                    };

                    let candidate = VisitState {
                        only_static_or_init: next_only_static,
                        affected_exports: next_affected,
                    };

                    let should_push = match visited.get_mut(dep) {
                        None => {
                            visited.insert(dep.clone(), candidate.clone());
                            true
                        }
                        Some(prev) => {
                            let mut broadened = false;
                            if !prev.only_static_or_init && candidate.only_static_or_init {
                                prev.only_static_or_init = true;
                                broadened = true;
                            }
                            match (&mut prev.affected_exports, &candidate.affected_exports) {
                                (None, _) => {}
                                (Some(_), None) => {
                                    prev.affected_exports = None;
                                    broadened = true;
                                }
                                (Some(prev_set), Some(cand_set)) => {
                                    let before_len = prev_set.len();
                                    prev_set.extend(cand_set.iter().cloned());
                                    if prev_set.len() > before_len {
                                        broadened = true;
                                    }
                                }
                            }
                            broadened
                        }
                    };

                    if should_push {
                        if !dep_is_hub && self.tests_by_file.contains_key(dep) {
                            matched_any = true;
                            let via_curr = if curr_is_hub { &last_real } else { &curr };
                            let via = if depth == 0 {
                                format!("direct_dep:{changed}")
                            } else {
                                format!("transitive_dep:{changed}->..->{via_curr}")
                            };
                            impacted_map.entry(dep.clone()).or_default().insert(via);
                        }
                        let merged = visited[dep].clone();
                        if dep_is_hub {
                            let next_real = if curr_is_hub {
                                last_real.clone()
                            } else {
                                curr.clone()
                            };
                            queue.push_back((dep.clone(), depth, next_real, merged));
                        } else {
                            queue.push_back((dep.clone(), depth + 1, dep.clone(), merged));
                        }
                    }
                }
            }

            // Directory watches select inputs even when a newly added entry has no graph node.
            let metadata_path = is_root_metadata_candidate_path(changed);
            let mut watch_dirs = ancestor_dirs(changed);
            if !changed.contains('/') || metadata_path {
                watch_dirs.push(".".to_owned());
            }
            for dir in watch_dirs {
                let watchers = self.dir_watchers.get(&dir).into_iter().flatten();
                let metadata_watchers = (metadata_path && dir == ".")
                    .then(|| self.metadata_root_files.keys())
                    .into_iter()
                    .flatten();
                let mut seen_w: BTreeSet<String> = BTreeSet::new();
                let mut q_w: VecDeque<String> = VecDeque::new();
                for w in watchers.chain(metadata_watchers) {
                    if seen_w.insert(w.clone()) {
                        q_w.push_back(w.clone());
                    }
                }
                while let Some(curr_w) = q_w.pop_front() {
                    if self.tests_by_file.contains_key(&curr_w) {
                        matched_any = true;
                        impacted_map
                            .entry(curr_w.clone())
                            .or_default()
                            .insert(format!("dir_watch:{dir}<-{changed}"));
                    }
                    if let Some(deps) = self.reverse_deps.get(&curr_w) {
                        for d in deps {
                            if !self.is_non_transitive_asset_edge(d, &curr_w)
                                && seen_w.insert(d.clone())
                            {
                                q_w.push_back(d.clone());
                            }
                        }
                    }
                }
            }

            if self.is_django_project
                && changed.contains("/migrations/")
                && changed.ends_with(".py")
            {
                for tf in &self.django_db_test_files {
                    matched_any = true;
                    impacted_map
                        .entry(tf.clone())
                        .or_default()
                        .insert(format!("django_migration:{changed}"));
                }
            }

            // If `changed` is absent from `candidate_tree` (e.g. a deleted asset such as `README.md`
            // or a deleted dynamically traced file), scan remaining files' static `asset_path_refs`
            // and retained `dynamic_file_refs` BEFORE consulting `is_known_unreferenced_safe_file`.
            if !self.raw_hashes.contains_key(changed) {
                let mut missing_asset_refs: BTreeSet<String> = BTreeSet::new();
                for (importer, parsed) in &self.py_files {
                    for asset in &parsed.asset_path_refs {
                        let norm = normalize_rel_path(asset).trim_matches('/').to_string();
                        if norm.is_empty() {
                            continue;
                        }
                        if asset_literal_matches_path(importer, &norm, changed) {
                            missing_asset_refs.insert(importer.clone());
                            break;
                        }
                    }
                }
                if let Some(dyn_tfs) = self.dynamic_file_refs.get(changed) {
                    for tf in dyn_tfs {
                        if self.py_files.contains_key(tf) {
                            missing_asset_refs.insert(tf.clone());
                        }
                    }
                }
                if !missing_asset_refs.is_empty() {
                    let mut seen_missing: BTreeSet<String> = BTreeSet::new();
                    let mut q_missing: VecDeque<String> = VecDeque::new();
                    for r in missing_asset_refs {
                        if seen_missing.insert(r.clone()) {
                            q_missing.push_back(r);
                        }
                    }
                    while let Some(curr_ref) = q_missing.pop_front() {
                        if self.tests_by_file.contains_key(&curr_ref) {
                            matched_any = true;
                            impacted_map
                                .entry(curr_ref.clone())
                                .or_default()
                                .insert(format!("deleted_asset_ref:{changed}"));
                        }
                        if let Some(deps) = self.reverse_deps.get(&curr_ref) {
                            for d in deps {
                                if !self.is_non_transitive_asset_edge(d, &curr_ref)
                                    && seen_missing.insert(d.clone())
                                {
                                    q_missing.push_back(d.clone());
                                }
                            }
                        }
                    }
                }
            }

            // Any test reaching an unexempted unresolved dynamic importer (`import_module(var)`,
            // `runpy`, `exec`/`eval`, or parse fallback) can load any modified non-test Python
            // module at runtime even when other tests already statically import `changed`.
            // Attach those dynamic-importer tests without mutating `matched_any` so unmapped
            // modules still fail closed under `unknown_path_policy=full`.
            let py_mask = DYN_MASK_ALL_PY_NO_EXIST | exist_bit;
            let exec_mask = DYN_MASK_EXEC_NO_EXIST | exist_bit;
            let asset_io_mask = DYN_MASK_ASSET_IO_NO_EXIST | exist_bit;
            if self.py_files.contains_key(changed)
                && !self.tests_by_file.contains_key(changed)
                && !self.config.project.is_ignored(changed)
                && !matches!(changed_syms, ChangedSymbols::NonGlobalAssetOnly)
            {
                add_dynamic_mask_tests(
                    changed,
                    "dynamic_import_suspect",
                    py_mask,
                    dyn_mask_info,
                    &mut impacted_map,
                    &mut triggered_sources,
                    None,
                );
            } else if self.py_files.contains_key(changed)
                && self.tests_by_file.contains_key(changed)
                && !self.config.project.is_ignored(changed)
                && !matches!(changed_syms, ChangedSymbols::NonGlobalAssetOnly)
            {
                add_dynamic_mask_tests(
                    changed,
                    "dynamic_asset_exec_suspect",
                    asset_io_mask,
                    dyn_mask_info,
                    &mut impacted_map,
                    &mut triggered_sources,
                    None,
                );
            } else if !self.py_files.contains_key(changed)
                && !self.config.project.is_ignored(changed)
                && !matches!(changed_syms, ChangedSymbols::NonGlobalAssetOnly)
            {
                add_dynamic_mask_tests(
                    changed,
                    "dynamic_asset_exec_suspect",
                    exec_mask,
                    dyn_mask_info,
                    &mut impacted_map,
                    &mut triggered_sources,
                    None,
                );
            }

            // Reflective in-closure namespace consumers (`getattr` with dynamic names, `__dict__`,
            // `globals()`, literal `sys.modules["pkg.mod"]`, etc.) cannot reach unrelated
            // off-closure modules (`importlib`, `eval`/`exec`, annotation evaluators, and
            // computed/escaped `sys.modules` are classified as `uses_unresolvable_dynamic_import`
            // above), so scope selection to tests whose *unpruned* file-level executable closure
            // contains `changed` (disabling symbol pruning without globally fanning out onto
            // unrelated `.py` or doc edits).
            if use_symbol_tia
                && !self.unresolved_namespace_test_files.is_empty()
                && !matches!(changed_syms, ChangedSymbols::NonGlobalAssetOnly)
                && self.add_closure_scoped_unresolved_namespace_tests(changed, &mut impacted_map)
            {
                matched_any = true;
            }

            // Fail closed on unmapped files (unless a known non-impacting/Helm file, an
            // unreferenced ignored file, a non-global linter config edit, a `TYPE_CHECKING`-only
            // module with no test-reachable unresolved dynamic importers, or THIS file itself
            // pruned at least one test-reachable symbol edge!)
            if !matched_any {
                let is_known_py = self.py_files.contains_key(changed);
                let is_tc_only = self.type_checking_only_files.contains(changed);
                let has_dyn_tests = is_known_py && dyn_mask_info.has_any(py_mask);
                let is_safe = is_known_unreferenced_safe_file(changed, &effective_helm_roots)
                    || self.config.project.is_ignored(changed)
                    || matches!(changed_syms, ChangedSymbols::NonGlobalAssetOnly)
                    || (is_known_py && file_symbol_pruned > 0)
                    || (is_tc_only && !has_dyn_tests);
                if !is_safe {
                    if self.config.unknown_path_policy == UnknownPathPolicy::Full {
                        effective_tier = ConfidenceTier::FullVerified;
                        full_fallback_reasons.push(format!(
                            "unmapped file under fail-closed unknown_path_policy=full: {changed}"
                        ));
                    } else if has_dyn_tests {
                        add_dynamic_mask_tests(
                            changed,
                            "dynamic_import_suspect",
                            py_mask,
                            dyn_mask_info,
                            &mut impacted_map,
                            &mut triggered_sources,
                            None,
                        );
                    }
                }
            }
        }

        // Source bytes can change even when AST/symbol filtering reports no impact. Use
        // the same forward proof as cache keys for comments AND semantic edits outside
        // an imported symbol slice. Only tests that either (a) can reach a `uses_source_introspection`
        // module or (b) reverse-reach a changed file with incoming asset-read edges can ever
        // record `closure.raw_sources.contains(changed)`!
        if requested_tier == ConfidenceTier::StrictImpacted
            && effective_tier != ConfidenceTier::FullVerified
        {
            let excluded_set: BTreeSet<&str> =
                excluded_changed_files.iter().map(String::as_str).collect();
            let raw_changed: Vec<&String> = normalized_changed
                .iter()
                .filter(|p| !excluded_set.contains(p.as_str()))
                .collect();
            let has_any_si_tests = !self.potential_source_introspection_test_files.is_empty();
            let asset_changed: Vec<&String> = raw_changed
                .iter()
                .copied()
                .filter(|p| self.has_asset_incoming.contains(*p))
                .collect();

            if !raw_changed.is_empty() && (has_any_si_tests || !asset_changed.is_empty()) {
                let mut raw_candidates: BTreeSet<String> = BTreeSet::new();
                if has_any_si_tests {
                    let mut visited: BTreeSet<String> =
                        raw_changed.iter().map(|s| (*s).clone()).collect();
                    let mut queue: VecDeque<String> = visited.iter().cloned().collect();
                    while let Some(curr) = queue.pop_front() {
                        if self
                            .potential_source_introspection_test_files
                            .contains(&curr)
                            && !impacted_map.contains_key(&curr)
                        {
                            raw_candidates.insert(curr.clone());
                        }
                        if let Some(dependents) = self.reverse_deps.get(&curr) {
                            for dep in dependents {
                                if visited.insert(dep.clone()) {
                                    queue.push_back(dep.clone());
                                }
                            }
                        }
                    }
                }
                if !asset_changed.is_empty() {
                    let mut visited: BTreeSet<String> =
                        asset_changed.iter().map(|s| (*s).clone()).collect();
                    let mut queue: VecDeque<String> = visited.iter().cloned().collect();
                    while let Some(curr) = queue.pop_front() {
                        if self.tests_by_file.contains_key(&curr)
                            && !impacted_map.contains_key(&curr)
                        {
                            raw_candidates.insert(curr.clone());
                        }
                        if let Some(dependents) = self.reverse_deps.get(&curr) {
                            for dep in dependents {
                                if visited.insert(dep.clone()) {
                                    queue.push_back(dep.clone());
                                }
                            }
                        }
                    }
                }
                if !raw_candidates.is_empty() {
                    let raw_changed_ids: Vec<(u32, &str)> = raw_changed
                        .iter()
                        .filter_map(|p| self.node_index.get(*p).map(|&id| (id, p.as_str())))
                        .collect();
                    let cand_vec: Vec<String> = raw_candidates.into_iter().collect();
                    let hits: Vec<(String, Vec<String>)> = cand_vec
                        .into_par_iter()
                        .filter_map(|tf| {
                            let use_symbols = use_symbol_tia
                                && self.py_files.get(&tf).is_some_and(|p| !p.parse_fallback);
                            let indexed = self.dependency_closure_indexed(&tf, use_symbols)?;
                            let mut matched_reasons = Vec::new();
                            for &(cid, cname) in &raw_changed_ids {
                                if indexed.raw_source_flags[cid as usize] {
                                    matched_reasons.push(format!("raw_source_dependency:{cname}"));
                                }
                            }
                            (!matched_reasons.is_empty()).then_some((tf, matched_reasons))
                        })
                        .collect();
                    for (tf, reasons) in hits {
                        impacted_map.entry(tf).or_default().extend(reasons);
                    }
                }
            }
            for changed in &comment_or_format_only {
                let c_exist = if comment_content_only.contains(changed) {
                    0
                } else {
                    DYN_MASK_EXISTENCE_IO
                };
                if !self.unresolved_namespace_test_files.is_empty() {
                    self.add_closure_scoped_unresolved_namespace_tests(changed, &mut impacted_map);
                }
                if !self.config.project.is_ignored(changed) {
                    if self.tests_by_file.contains_key(changed) || is_conftest_path(changed) {
                        add_dynamic_mask_tests(
                            changed,
                            "dynamic_asset_exec_suspect",
                            DYN_MASK_ASSET_IO_NO_EXIST | c_exist,
                            dyn_mask_info,
                            &mut impacted_map,
                            &mut triggered_sources,
                            None,
                        );
                    } else {
                        add_dynamic_mask_tests(
                            changed,
                            "dynamic_asset_exec_suspect",
                            DYN_MASK_EXEC_NO_EXIST | c_exist,
                            dyn_mask_info,
                            &mut impacted_map,
                            &mut triggered_sources,
                            None,
                        );
                        if self.py_files.contains_key(changed)
                            && (!self.potential_source_introspection_test_files.is_empty()
                                || !self.unresolved_namespace_test_files.is_empty())
                        {
                            add_dynamic_mask_tests(
                                changed,
                                "dynamic_import_suspect",
                                DYN_MASK_ALL_PY_NO_EXIST | c_exist,
                                dyn_mask_info,
                                &mut impacted_map,
                                &mut triggered_sources,
                                Some(&|tf: &str| {
                                    self.potential_source_introspection_test_files.contains(tf)
                                        || self.unresolved_namespace_test_files.contains_key(tf)
                                }),
                            );
                        }
                    }
                }
            }
        }

        if effective_tier == ConfidenceTier::FullVerified {
            let reason = full_fallback_reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "full_verified".to_string());
            for tf in self.tests_by_file.keys() {
                impacted_map
                    .entry(tf.clone())
                    .or_default()
                    .insert(format!("full_fallback:{reason}"));
            }
        }

        let mut impacted = Vec::new();
        let mut impacted_test_nodes = 0usize;
        let mut tainted_test_nodes = 0usize;

        let can_filter_fixtures = effective_tier == ConfidenceTier::StrictImpacted
            && use_symbol_tia
            && !semantic_changed.is_empty()
            && comment_or_format_only.is_empty()
            && !self.case_leaf_exclusions.is_empty()
            && changed_specs
                .iter()
                .all(|spec| self.fixture_edit_is_isolated(spec));
        let mut selected_nodeids_by_file = BTreeMap::new();
        for (tf, reasons) in impacted_map {
            let mut idxs = self
                .tests_by_file
                .get(&tf)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let selected;
            // Every changed input must be isolated for the same case. A
            // concurrent guard, hook, unknown or shared edit keeps the file.
            if can_filter_fixtures
                && !(include_runtime && self.unversioned_input_files.contains(&tf))
                && !self.call_monitoring_skipped_files.contains(&tf)
                && let Some(providers) = self.case_leaf_exclusions.get(&tf)
                && semantic_changed
                    .iter()
                    .all(|p| self.py_files.contains_key(p) && providers.contains_key(p))
            {
                selected = idxs
                    .iter()
                    .copied()
                    .filter(|idx| {
                        semantic_changed
                            .iter()
                            .any(|path| !providers[path].contains(idx))
                    })
                    .collect::<Vec<_>>();
                if selected.is_empty() {
                    continue;
                }
                if selected.len() < idxs.len() {
                    selected_nodeids_by_file.insert(
                        tf.clone(),
                        selected
                            .iter()
                            .map(|&idx| self.tests[idx].nodeid.clone())
                            .collect(),
                    );
                    idxs = &selected;
                }
            }
            let has_tainted = idxs.iter().any(|&i| self.test_safety[i].is_tainted());
            tainted_test_nodes += idxs
                .iter()
                .filter(|&&i| self.test_safety[i].is_tainted())
                .count();
            impacted_test_nodes += idxs.len();
            impacted.push(ImpactedTestFile {
                test_file: tf,
                test_count: idxs.len(),
                reasons: reasons.into_iter().collect(),
                has_tainted_tests: has_tainted,
            });
        }

        let total_test_files = self.tests_by_file.len();
        let total_test_nodes = self.tests.len();
        let reduction_pct = if total_test_nodes > 0 {
            (1.0 - (impacted_test_nodes as f64 / total_test_nodes as f64)) * 100.0
        } else {
            0.0
        };

        let dynamic_import_sources = {
            let mut list: Vec<DynamicImportSource> = triggered_sources
                .into_iter()
                .map(|(module, affected_tfs)| {
                    let reasons = dyn_mask_info
                        .source_reasons
                        .get(&module)
                        .cloned()
                        .unwrap_or_default();
                    DynamicImportSource {
                        module,
                        reasons,
                        affected_test_count: affected_tfs.len(),
                    }
                })
                .collect();
            list.sort_by(|a, b| {
                b.affected_test_count
                    .cmp(&a.affected_test_count)
                    .then_with(|| a.module.cmp(&b.module))
            });
            list
        };

        ImpactResult {
            requested_tier,
            effective_tier,
            full_fallback_reasons,
            changed_files: normalized_changed,
            semantic_changed_files: semantic_changed,
            comment_or_format_only_files: comment_or_format_only,
            excluded_changed_files,
            dynamic_import_sources,
            symbol_pruned_edges,
            total_test_files,
            impacted_test_files: impacted.len(),
            total_test_nodes,
            impacted_test_nodes,
            tainted_test_nodes,
            reduction_pct,
            impacted,
            selected_nodeids_by_file,
            eval_ms: start.elapsed().as_secs_f64() * 1000.0,
        }
    }

    /// Compute the collection-time import closure for `file_path` (walking ONLY top-level runtime
    /// imports and ancestor `PackageInit` modules, NOT `conftest.py` or function-local imports)
    /// and prove whether the entire collection surface is purely static and side-effect-free.
    #[must_use]
    pub fn collection_import_closure(&self, file_path: &str) -> (bool, BTreeSet<String>) {
        let mut closure = BTreeSet::new();
        let Some(root_parsed) = self.py_files.get(file_path) else {
            return (false, closure);
        };
        closure.insert(file_path.to_owned());
        let mut pure =
            !root_parsed.parse_fallback && root_parsed.has_pure_static_collection_surface;

        let mut queue = VecDeque::new();
        queue.push_back((file_path.to_owned(), true));

        // Seed own-package ancestor `__init__.py` modules executed before `file_path` itself loads.
        for init_path in package_init_ancestors(file_path, &self.py_files) {
            if closure.insert(init_path.clone()) {
                queue.push_back((init_path, false));
            }
        }

        while let Some((curr_path, is_root)) = queue.pop_front() {
            let Some(parsed) = self.py_files.get(&curr_path) else {
                pure = false;
                continue;
            };
            if parsed.parse_fallback || (!is_root && !parsed.has_pure_static_import_surface) {
                pure = false;
            }

            let curr_mod = self
                .path_to_module
                .get(&curr_path)
                .map(String::as_str)
                .unwrap_or("");
            let is_pkg_init = curr_path.ends_with("/__init__.py") || curr_path == "__init__.py";

            for imp in &parsed.top_level_runtime_imports {
                if imp.is_wildcard {
                    pure = false;
                    continue;
                }
                if imp.level == 0
                    && import_has_shadowed_or_prepended_root(
                        imp,
                        file_path,
                        &curr_path,
                        &self.source_roots,
                        &self.module_to_path,
                        &self.py_files,
                    )
                {
                    pure = false;
                }
                if imp.is_whole_module {
                    for name in &imp.names {
                        if self
                            .module_to_all_paths
                            .get(name)
                            .is_some_and(|v| v.len() > 1)
                        {
                            pure = false;
                        }
                        if let Some(target_path) = self.module_to_path.get(name) {
                            enqueue_collection_dep(
                                target_path,
                                &mut closure,
                                &mut queue,
                                &self.py_files,
                            );
                        } else if dotted_targets_indexed_repo_prefix(name, &self.module_to_path)
                            || unresolved_root_exists_in_repo_roots(
                                name,
                                &self.source_roots,
                                &self.py_files,
                            )
                        {
                            pure = false;
                        }
                    }
                    continue;
                }

                let base_mod = if imp.level > 0 {
                    let Some(resolved) = resolve_relative_module(
                        curr_mod,
                        is_pkg_init,
                        imp.level,
                        imp.module.as_deref(),
                    ) else {
                        pure = false;
                        continue;
                    };
                    resolved
                } else if let Some(ref m) = imp.module {
                    m.clone()
                } else {
                    pure = false;
                    continue;
                };

                if self
                    .module_to_all_paths
                    .get(&base_mod)
                    .is_some_and(|v| v.len() > 1)
                {
                    pure = false;
                }
                let base_target = self.module_to_path.get(&base_mod).cloned();
                if let Some(ref base_path) = base_target {
                    enqueue_collection_dep(base_path, &mut closure, &mut queue, &self.py_files);
                    // CPython's `importlib._bootstrap._handle_fromlist` always probes
                    // `hasattr(module, "__path__")` first; for a non-package module defining
                    // `__getattr__`, `__path__` is absent and `from helper import X` invokes
                    // `helper.__getattr__("__path__")` even when `X` is statically bound.
                    let base_is_pkg_init =
                        base_path.ends_with("/__init__.py") || base_path == "__init__.py";
                    if !base_is_pkg_init
                        && self
                            .py_files
                            .get(base_path)
                            .is_none_or(|bp| bp.defines_module_getattr)
                    {
                        pure = false;
                    }
                }

                for name in &imp.names {
                    let sub_mod = format!("{base_mod}.{name}");
                    if self
                        .module_to_all_paths
                        .get(&sub_mod)
                        .is_some_and(|v| v.len() > 1)
                    {
                        pure = false;
                    }
                    if let Some(sub_path) = self.module_to_path.get(&sub_mod) {
                        // `from pkg import submod` calls `hasattr(pkg, submod)` before loading
                        // the submodule, which invokes `pkg.__getattr__(submod)` when `__getattr__`
                        // is defined and `submod` is not statically bound in `pkg/__init__.py`.
                        if let Some(ref base_path) = base_target
                            && let Some(base_parsed) = self.py_files.get(base_path)
                            && base_parsed.defines_module_getattr
                            && !base_parsed.top_level_runtime_bound_names.contains(name)
                        {
                            pure = false;
                        }
                        enqueue_collection_dep(sub_path, &mut closure, &mut queue, &self.py_files);
                    } else if let Some(ref base_path) = base_target {
                        let Some(base_parsed) = self.py_files.get(base_path) else {
                            pure = false;
                            continue;
                        };
                        // Unbound symbol on an indexed repo module may invoke `__getattr__` or
                        // load an unindexed submodule (e.g. `.so`/`.pyd` or gitignored `.py`).
                        if !base_parsed.top_level_runtime_bound_names.contains(name) {
                            pure = false;
                        }
                    } else if imp.level > 0
                        || dotted_targets_indexed_repo_prefix(&base_mod, &self.module_to_path)
                        || dotted_targets_indexed_repo_prefix(&sub_mod, &self.module_to_path)
                        || unresolved_root_exists_in_repo_roots(
                            &base_mod,
                            &self.source_roots,
                            &self.py_files,
                        )
                    {
                        pure = false;
                    }
                }
            }
        }

        (pure, closure)
    }

    /// Return `true` iff `file_path` and its entire transitive collection-time import closure
    /// (including ancestor `__init__.py` packages) are provably pure-static.
    #[must_use]
    pub fn has_pure_static_import_closure(&self, file_path: &str) -> bool {
        self.collection_import_closure(file_path).0
    }

    /// True when `norm` is a global fail-closed TIA trigger (either registered in
    /// `global_trigger_files` or matching a root-level Python dependency manifest/lockfile
    /// pattern, including newly added or deleted files absent from `raw_hashes`).
    fn is_global_trigger(&self, norm: &str) -> bool {
        self.global_trigger_files.contains(norm) || is_root_dependency_manifest_trigger(norm)
    }

    /// Select any test file in `unresolved_namespace_test_files` whose unpruned file-level
    /// executable closure contains `changed` (mirroring `walk_unpruned_dependency_closure`
    /// — ignoring symbol filters and `caller_symbols` while keeping non-transitive `.py` asset
    /// edges and symmetric `DjangoSettings` static-only restrictions intact).
    fn add_closure_scoped_unresolved_namespace_tests(
        &self,
        changed: &str,
        impacted_map: &mut BTreeMap<String, BTreeSet<String>>,
    ) -> bool {
        let mut matched = false;
        if let Some(ns_files) = self.unresolved_namespace_test_files.get(changed) {
            matched = true;
            let entry = impacted_map.entry(changed.to_owned()).or_default();
            if entry.is_empty() {
                entry.extend(
                    ns_files
                        .iter()
                        .map(|file| format!("unresolved_namespace:{file}")),
                );
            }
        }
        let mut visited: HashMap<String, bool> = HashMap::new();
        let mut queue: VecDeque<(String, usize, bool)> = VecDeque::new();
        visited.insert(changed.to_owned(), true);
        queue.push_back((changed.to_owned(), 0, true));

        if !self.raw_hashes.contains_key(changed) && !self.py_files.contains_key(changed) {
            let dir_prefix = format!("{changed}/");
            for (sub_path, _) in self
                .raw_hashes
                .range(dir_prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&dir_prefix))
            {
                if let Some(ns_files) = self.unresolved_namespace_test_files.get(sub_path) {
                    matched = true;
                    let entry = impacted_map.entry(sub_path.clone()).or_default();
                    if entry.is_empty() {
                        entry.extend(
                            ns_files
                                .iter()
                                .map(|file| format!("unresolved_namespace:{file}")),
                        );
                    }
                }
                if visited.insert(sub_path.clone(), true).is_none() {
                    queue.push_back((sub_path.clone(), 0, true));
                }
            }
        }

        while let Some((curr, depth, only_static_or_init)) = queue.pop_front() {
            let Some(dependents) = self.reverse_deps.get(&curr) else {
                continue;
            };
            let curr_is_hub = is_virtual_hub_node(&curr);
            let curr_is_py = !curr_is_hub && self.py_files.contains_key(&curr);
            for dep in dependents {
                if curr_is_hub && dep == changed {
                    continue;
                }
                let Some(detail) = self.forward_deps.get(dep).and_then(|m| m.get(&curr)) else {
                    continue;
                };
                if depth > 0 && curr_is_py && edge_is_only_repo_asset(detail) {
                    let dep_can_exec_assets = self
                        .py_files
                        .get(dep)
                        .map(|p| p.parse_fallback || p.uses_dynamic_file_exec)
                        .unwrap_or(true);
                    if !dep_can_exec_assets {
                        continue;
                    }
                }
                let only_synthetic_settings =
                    detail.kinds.len() == 1 && detail.kinds.contains(&EdgeKind::DjangoSettings);
                if !curr_is_hub && only_synthetic_settings && !only_static_or_init {
                    continue;
                }
                let next_only_static = if curr_is_hub {
                    only_static_or_init
                } else {
                    only_static_or_init
                        && (detail.kinds.contains(&EdgeKind::StaticImport)
                            || detail.kinds.contains(&EdgeKind::PackageInit))
                };
                let should_push = match visited.get_mut(dep) {
                    None => {
                        visited.insert(dep.clone(), next_only_static);
                        true
                    }
                    Some(prev) => {
                        if !*prev && next_only_static {
                            *prev = true;
                            true
                        } else {
                            false
                        }
                    }
                };
                if should_push {
                    let dep_is_hub = is_virtual_hub_node(dep);
                    if !dep_is_hub
                        && let Some(ns_files) = self.unresolved_namespace_test_files.get(dep)
                    {
                        matched = true;
                        let entry = impacted_map.entry(dep.clone()).or_default();
                        if entry.is_empty() {
                            entry.extend(
                                ns_files
                                    .iter()
                                    .map(|file| format!("unresolved_namespace:{file}")),
                            );
                        }
                    }
                    let next_depth = if dep_is_hub { depth } else { depth + 1 };
                    let merged_static = visited[dep];
                    queue.push_back((dep.clone(), next_depth, merged_static));
                }
            }
        }
        matched
    }

    /// Return `true` iff `dep -> target` is strictly a non-executing repo-asset edge to a Python
    /// file (so transitive edits to `target`'s own Python dependencies should not propagate into
    /// `dep`, while template-to-template chains on non-Python assets continue propagating).
    fn is_non_transitive_asset_edge(&self, dep: &str, target: &str) -> bool {
        let Some(detail) = self.forward_deps.get(dep).and_then(|m| m.get(target)) else {
            return false;
        };
        if !edge_is_only_repo_asset(detail) || !self.py_files.contains_key(target) {
            return false;
        }
        let dep_can_exec_assets = self
            .py_files
            .get(dep)
            .map(|p| p.parse_fallback || p.uses_dynamic_file_exec)
            .unwrap_or(true);
        !dep_can_exec_assets
    }

    /// Analyze all unexempted Python files performing unresolvable dynamic imports, dynamic file
    /// execution (`subprocess`, `runpy`, `exec`, `eval`, etc.), non-lexical asset I/O, or parse
    /// fallbacks in a single parallel dense-integer pass over `rev_exec_adj`. When a complete
    /// verified PEP 669 + PEP 578 trace is provided (`--trace-in`), soundly discharge individual
    /// `(test_file, importer)` category bits that were either PEP 578-audited with zero opaque
    /// runtime taints or strictly lazy and provably unexecuted. `parse_fallback` is never
    /// discharged.
    #[allow(clippy::too_many_arguments)]
    fn compute_unresolved_dynamic_mask_analysis(
        &self,
        rev_exec_adj: &[Vec<(u32, bool)>],
        is_test_node: &[bool],
        node_py: &[Option<&ParsedPyFile>],
        dynamic: Option<&DynamicTraceIndex>,
        verified_trace_flags: &[(bool, bool, bool, bool, bool)],
        per_test_deferred_non_fn_teardown: &[bool],
        test_has_untraced_non_fn_fixture: &[bool],
        bare_os_only_test_ids: &HashSet<u32>,
        file_reaches_mod_bare_os_escape: &[bool],
        file_reaches_mod_escaped_dyn_reflect: &[bool],
    ) -> DynamicMaskAnalysis {
        let num_nodes = self.node_names.len();
        let mut qualifying: Vec<(u32, EffectiveDynamicFlags)> = Vec::new();
        for (nid, parsed_opt) in node_py.iter().enumerate() {
            let Some(parsed) = parsed_opt else {
                continue;
            };
            let eff = effective_dynamic_flags(parsed);
            if eff.mask == 0 {
                continue;
            }
            let importer = &self.node_names[nid];
            let mod_name = self.path_to_module.get(importer).map(String::as_str);
            // Never allow `exempt_dynamic_imports` to suppress `parse_fallback` safety!
            if !parsed.parse_fallback
                && self
                    .config
                    .project
                    .is_dynamic_import_exempt(importer, mod_name)
            {
                continue;
            }
            if !self.test_reachable[nid] {
                continue;
            }
            qualifying.push((nid as u32, eff));
        }

        if qualifying.is_empty() {
            return DynamicMaskAnalysis::default();
        }

        let per_source: Vec<(u32, EffectiveDynamicFlags, Vec<u32>)> = qualifying
            .par_iter()
            .map_init(
                || (vec![0u32; num_nodes], 0u32, VecDeque::<u32>::new()),
                |(epochs, epoch, q), &(imp_id, eff)| {
                    *epoch = epoch.wrapping_add(1);
                    if *epoch == 0 {
                        epochs.fill(0);
                        *epoch = 1;
                    }
                    let cur_epoch = *epoch;
                    q.clear();
                    epochs[imp_id as usize] = cur_epoch;
                    q.push_back(imp_id);
                    let mut reached_tests = Vec::new();
                    while let Some(curr_id) = q.pop_front() {
                        let cid = curr_id as usize;
                        if is_test_node[cid] {
                            reached_tests.push(curr_id);
                        }
                        for &(caller_id, non_trans_asset) in &rev_exec_adj[cid] {
                            if !non_trans_asset && epochs[caller_id as usize] != cur_epoch {
                                epochs[caller_id as usize] = cur_epoch;
                                q.push_back(caller_id);
                            }
                        }
                    }
                    (imp_id, eff, reached_tests)
                },
            )
            .filter(|(_, _, reached)| !reached.is_empty())
            .collect();

        if per_source.is_empty() {
            return DynamicMaskAnalysis::default();
        }

        // Precompute verified per-test-file trace eligibility (only when dynamic traces exist).
        struct VerifiedFileTrace<'a> {
            has_all_symbols: bool,
            executed_py: HashSet<String>,
            executed_syms_by_file: HashMap<String, HashSet<&'a str>>,
            bare_os_ran: bool,
            esc_dyn_ran: bool,
        }

        let mut verified_files: HashMap<u32, VerifiedFileTrace<'_>> = HashMap::new();
        let mut eager_import_all = vec![false; num_nodes];
        let mut eager_import_syms: HashMap<u32, HashSet<String>> = HashMap::new();
        let mut any_file_without_symbols = false;

        if let Some(dyn_idx) = dynamic {
            for (tf_id, &is_tf) in is_test_node.iter().enumerate() {
                if !is_tf {
                    continue;
                }
                let tf_name = &self.node_names[tf_id];
                if node_py[tf_id].is_none_or(|p| p.parse_fallback) {
                    continue;
                }
                let Some(test_idxs) = self.tests_by_file.get(tf_name) else {
                    continue;
                };
                if test_idxs.is_empty() {
                    continue;
                }
                let Some(file_agg) = dyn_idx.by_test_file.get(tf_name) else {
                    continue;
                };
                if !file_agg.verified_pep669_audit
                    || file_agg.passed_count == 0
                    || file_agg.failed_count > 0
                    || file_agg.skipped_count > 0
                    || file_agg.other_outcome_count > 0
                {
                    continue;
                }
                if file_agg
                    .taint_reasons
                    .iter()
                    .any(|r| !is_non_repo_file_runtime_taint(r))
                {
                    continue;
                }
                let all_static_ok = test_idxs.iter().all(|&idx| {
                    if !verified_trace_flags[idx].0 || per_test_deferred_non_fn_teardown[idx] {
                        return false;
                    }
                    let base = base_nodeid(&self.tests[idx].nodeid);
                    dyn_idx.by_base_nodeid.get(&base).is_some_and(|b| {
                        b.verified_pep669_audit
                            && b.passed_count > 0
                            && b.failed_count == 0
                            && b.skipped_count == 0
                            && b.other_outcome_count == 0
                    })
                });
                if !all_static_ok {
                    continue;
                }
                let mut executed_py: HashSet<String> =
                    HashSet::with_capacity(file_agg.executed_py_files.len());
                let mut has_unindexed = false;
                for py_dep in &file_agg.executed_py_files {
                    let norm = normalize_rel_path(py_dep);
                    if norm.is_empty() {
                        continue;
                    }
                    if !self.py_files.contains_key(&norm) && !self.raw_hashes.contains_key(&norm) {
                        has_unindexed = true;
                        break;
                    }
                    executed_py.insert(norm);
                }
                if !has_unindexed {
                    for asset_dep in &file_agg.read_assets {
                        let norm = normalize_rel_path(asset_dep);
                        if !norm.is_empty() && !self.raw_hashes.contains_key(&norm) {
                            has_unindexed = true;
                            break;
                        }
                    }
                }
                if has_unindexed {
                    continue;
                }
                let has_all_symbols = file_agg.verified_symbols
                    && test_idxs.iter().all(|&idx| {
                        verified_trace_flags[idx].1 && !test_has_untraced_non_fn_fixture[idx]
                    });
                let mut executed_syms_by_file: HashMap<String, HashSet<&str>> = HashMap::new();
                if has_all_symbols {
                    for sym_entry in &file_agg.executed_symbols {
                        let Some((raw_rel, qn)) = sym_entry.split_once("::") else {
                            continue;
                        };
                        let norm = normalize_rel_path(raw_rel);
                        if norm.is_empty() {
                            continue;
                        }
                        executed_py.insert(norm.clone());
                        executed_syms_by_file.entry(norm).or_default().insert(qn);
                    }
                } else {
                    any_file_without_symbols = true;
                }
                let mod_bare_os = file_reaches_mod_bare_os_escape
                    .get(tf_id)
                    .copied()
                    .unwrap_or(false);
                let mod_esc_dyn = file_reaches_mod_escaped_dyn_reflect
                    .get(tf_id)
                    .copied()
                    .unwrap_or(false);
                let (bare_os_ran, esc_dyn_ran) = if has_all_symbols {
                    let b_ran = mod_bare_os
                        || executed_py.iter().any(|rel| {
                            self.py_files
                                .get(rel)
                                .is_some_and(|p| p.module_bare_os_escape)
                        })
                        || executed_syms_by_file.iter().any(|(rel, qns)| {
                            self.py_files.get(rel).is_some_and(|p| {
                                let use_function_scopes = !p.top_level_bare_os_escape
                                    && (rel == tf_name || !self.tests_by_file.contains_key(rel));
                                qns.iter().any(|qn| {
                                    executed_symbol_has_escape(
                                        qn,
                                        p.module_bare_os_escape,
                                        &p.symbol_bare_os_escape,
                                        use_function_scopes.then_some(&p.fn_bare_os_escape),
                                    )
                                })
                            })
                        });
                    let e_ran = mod_esc_dyn
                        || executed_py.iter().any(|rel| {
                            self.py_files.get(rel).is_some_and(|p| {
                                if p.has_top_level_reflective_escape()
                                    || !p.fn_escaped_dyn_reflect.is_empty()
                                {
                                    p.has_top_level_reflective_escape()
                                } else {
                                    p.has_module_reflective_escape()
                                }
                            })
                        })
                        || executed_syms_by_file.iter().any(|(rel, qns)| {
                            self.py_files.get(rel).is_some_and(|p| {
                                let use_fn_esc = (p.has_top_level_reflective_escape()
                                    || !p.fn_escaped_dyn_reflect.is_empty())
                                    && (rel == tf_name || !self.tests_by_file.contains_key(rel));
                                if use_fn_esc {
                                    p.has_top_level_reflective_escape()
                                        || p.fn_escaped_dyn_reflect
                                            .iter()
                                            .any(|q| qual_matches_executed(q, qns))
                                } else {
                                    qns.iter().any(|qn| {
                                        let top = top_sym_of_qual(qn);
                                        if top.is_empty() || top.starts_with('<') {
                                            p.has_module_reflective_escape()
                                        } else {
                                            p.symbol_escaped_dyn_reflect.contains(top)
                                        }
                                    })
                                }
                            })
                        });
                    (b_ran, e_ran)
                } else {
                    let b_ran = mod_bare_os
                        || executed_py.iter().any(|rel| {
                            self.py_files.get(rel).is_some_and(|p| p.has_bare_os_escape)
                        });
                    let e_ran = mod_esc_dyn
                        || executed_py.iter().any(|rel| {
                            self.py_files.get(rel).is_some_and(|p| {
                                p.has_module_reflective_escape()
                                    || !p.symbol_escaped_dyn_reflect.is_empty()
                            })
                        });
                    (b_ran, e_ran)
                };
                verified_files.insert(
                    tf_id as u32,
                    VerifiedFileTrace {
                        has_all_symbols,
                        executed_py,
                        executed_syms_by_file,
                        bare_os_ran,
                        esc_dyn_ran,
                    },
                );
            }

            // Without `+symbols`, collection-time cross-module calls (`a.py` -> `b.boot()` ->
            // `c.dyn()`) run before any active test capture and are NOT merged into
            // `executed_py_files`. Run a transitive fixed-point worklist across all test-reachable
            // Python nodes seeded from each module's `preamble_referenced_names ∪
            // eager_taint_referenced_names` so multi-hop eager calls (including local imports
            // inside eagerly invoked helpers) are never discharged without `+symbols`.
            if any_file_without_symbols {
                let mut eager_names: Vec<HashSet<String>> = vec![HashSet::new(); num_nodes];
                let mut in_worklist = vec![false; num_nodes];
                let mut worklist: VecDeque<usize> = VecDeque::new();
                for (cid, p_opt) in node_py.iter().enumerate() {
                    if !self.test_reachable[cid] {
                        continue;
                    }
                    let cmeta = &self.node_meta[cid];
                    if cmeta.is_hub || !cmeta.is_py {
                        continue;
                    }
                    let Some(cp) = p_opt else {
                        continue;
                    };
                    if cp.parse_fallback || cp.uses_unresolved_namespace {
                        in_worklist[cid] = true;
                        worklist.push_back(cid);
                        continue;
                    }
                    let seeds = &mut eager_names[cid];
                    let mut intra_seeds: BTreeSet<String> = BTreeSet::new();
                    for name in cp
                        .preamble_referenced_names
                        .iter()
                        .chain(cp.eager_taint_referenced_names.iter())
                    {
                        seeds.insert(name.clone());
                        if cp.symbols.contains_key(name) {
                            intra_seeds.insert(name.clone());
                        }
                    }
                    if !intra_seeds.is_empty() {
                        for s in cp.intra_symbol_deps(&intra_seeds) {
                            if let Some(sd) = cp.symbols.get(&s) {
                                for r in &sd.referenced_names {
                                    seeds.insert(r.clone());
                                }
                            }
                            seeds.insert(s);
                        }
                    }
                    if !seeds.is_empty()
                        || cp
                            .imports
                            .iter()
                            .any(|imp| !imp.is_local && imp.is_wildcard)
                    {
                        in_worklist[cid] = true;
                        worklist.push_back(cid);
                    }
                }
                while let Some(cid) = worklist.pop_front() {
                    in_worklist[cid] = false;
                    let Some(cp) = node_py[cid] else {
                        continue;
                    };
                    let caller_all =
                        eager_import_all[cid] || cp.parse_fallback || cp.uses_unresolved_namespace;
                    for edge in &self.fwd_adj[cid] {
                        let tid = edge.next_id as usize;
                        if edge.only_repo_asset || edge.only_settings || !self.test_reachable[tid] {
                            continue;
                        }
                        let tmeta = &self.node_meta[tid];
                        if tmeta.is_hub || !tmeta.is_py {
                            continue;
                        }
                        if !edge.allows_restricted && !edge.taint_pure_import_kinds {
                            continue;
                        }
                        if caller_all {
                            if !eager_import_all[tid] {
                                eager_import_all[tid] = true;
                                if !in_worklist[tid] {
                                    in_worklist[tid] = true;
                                    worklist.push_back(tid);
                                }
                            }
                            continue;
                        }
                        let is_eager_local_edge = if let Some(ref csyms) = edge.caller_symbols
                            && !csyms.is_empty()
                        {
                            if csyms.iter().any(|cs| eager_names[cid].contains(cs)) {
                                true
                            } else {
                                continue;
                            }
                        } else {
                            if !edge.allows_restricted {
                                continue;
                            }
                            false
                        };
                        match &edge.symbols {
                            SymbolFilter::PreambleOnly => {}
                            SymbolFilter::Named(names) if edge.pure_import_kinds => {
                                let Some(tp) = node_py[tid] else {
                                    if !eager_import_all[tid] {
                                        eager_import_all[tid] = true;
                                        if !in_worklist[tid] {
                                            in_worklist[tid] = true;
                                            worklist.push_back(tid);
                                        }
                                    }
                                    continue;
                                };
                                let mut hit_seeds: BTreeSet<String> = BTreeSet::new();
                                for nm in names {
                                    let locals = edge.local_names_for(nm);
                                    if is_eager_local_edge
                                        || locals.is_empty()
                                        || locals.iter().any(|ln| eager_names[cid].contains(*ln))
                                    {
                                        hit_seeds.insert(nm.clone());
                                    }
                                }
                                if !hit_seeds.is_empty() {
                                    let known: BTreeSet<String> = hit_seeds
                                        .iter()
                                        .filter(|n| tp.symbols.contains_key(*n))
                                        .cloned()
                                        .collect();
                                    if known.len() < hit_seeds.len() {
                                        if !eager_import_all[tid] {
                                            eager_import_all[tid] = true;
                                            if !in_worklist[tid] {
                                                in_worklist[tid] = true;
                                                worklist.push_back(tid);
                                            }
                                        }
                                    } else {
                                        let expanded = tp.intra_symbol_deps(&known);
                                        let entry =
                                            eager_import_syms.entry(edge.next_id).or_default();
                                        let mut changed = false;
                                        for s in expanded {
                                            if entry.insert(s.clone()) {
                                                changed = true;
                                            }
                                            if let Some(sd) = tp.symbols.get(&s) {
                                                for r in &sd.referenced_names {
                                                    if eager_names[tid].insert(r.clone()) {
                                                        changed = true;
                                                    }
                                                }
                                            }
                                            if eager_names[tid].insert(s) {
                                                changed = true;
                                            }
                                        }
                                        if changed && !in_worklist[tid] {
                                            in_worklist[tid] = true;
                                            worklist.push_back(tid);
                                        }
                                    }
                                }
                            }
                            _ => {
                                let caller_uses_whole_mod_eagerly = is_eager_local_edge
                                    || if !edge.local_bindings.is_empty() {
                                        edge.local_bindings
                                            .values()
                                            .flat_map(|v| v.iter())
                                            .any(|ln| eager_names[cid].contains(ln))
                                    } else {
                                        !edge.pure_import_kinds
                                            || cp.imports.iter().any(|imp| {
                                                if imp.is_local {
                                                    return imp
                                                        .enclosing_symbol
                                                        .as_deref()
                                                        .is_none_or(|cs| {
                                                            eager_names[cid].contains(cs)
                                                        });
                                                }
                                                if imp.is_wildcard {
                                                    return true;
                                                }
                                                imp.names.iter().any(|nm| {
                                                    if let Some(alias_names) = imp.aliases.get(nm) {
                                                        alias_names
                                                            .iter()
                                                            .any(|a| eager_names[cid].contains(a))
                                                    } else if imp.is_whole_module {
                                                        let root =
                                                            nm.split('.').next().unwrap_or("");
                                                        eager_names[cid].contains(root)
                                                    } else {
                                                        eager_names[cid].contains(nm)
                                                    }
                                                })
                                            })
                                    };
                                if caller_uses_whole_mod_eagerly && !eager_import_all[tid] {
                                    eager_import_all[tid] = true;
                                    if !in_worklist[tid] {
                                        in_worklist[tid] = true;
                                        worklist.push_back(tid);
                                    }
                                }
                            }
                        }
                    }
                }
                // If any cross-module import-time eager edge reaches a lazy bare_os or
                // escaped_dyn_reflect symbol, conservatively treat it as having run for
                // trace-verified files lacking `+symbols`.
                let any_eager_bare_os = node_py.iter().enumerate().any(|(nid, po)| {
                    po.is_some_and(|p| {
                        (eager_import_all[nid] && p.has_bare_os_escape)
                            || eager_import_syms.get(&(nid as u32)).is_some_and(|es| {
                                p.symbol_bare_os_escape.iter().any(|s| es.contains(s))
                            })
                    })
                });
                let any_eager_esc_dyn = node_py.iter().enumerate().any(|(nid, po)| {
                    po.is_some_and(|p| {
                        (eager_import_all[nid]
                            && (p.has_module_reflective_escape()
                                || !p.symbol_escaped_dyn_reflect.is_empty()))
                            || eager_import_syms.get(&(nid as u32)).is_some_and(|es| {
                                p.symbol_escaped_dyn_reflect.iter().any(|s| es.contains(s))
                            })
                    })
                });
                if any_eager_bare_os || any_eager_esc_dyn {
                    for vt in verified_files.values_mut() {
                        if !vt.has_all_symbols {
                            vt.bare_os_ran |= any_eager_bare_os;
                            vt.esc_dyn_ran |= any_eager_esc_dyn;
                        }
                    }
                }
            }
        }

        let mut test_to_importers: BTreeMap<String, Vec<(String, u8)>> = BTreeMap::new();
        let mut source_reasons: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut any_mask = 0u8;

        for (imp_id, eff, reached_tests) in per_source {
            let importer = &self.node_names[imp_id as usize];
            let parsed = node_py[imp_id as usize].expect("qualifying node is Python");
            let pure_proc_exec = is_pure_pep578_process_exec(parsed);
            let imp_eager_all = eager_import_all[imp_id as usize];
            let imp_eager_syms = eager_import_syms.get(&imp_id);
            let sym_set_eager_cross = |syms: &BTreeSet<String>| -> bool {
                imp_eager_all
                    || imp_eager_syms
                        .is_some_and(|es| syms.iter().any(|q| es.contains(top_sym_of_qual(q))))
            };
            let mut kept_any = false;
            for tf_id in reached_tests {
                let mut kept_mask = eff.mask;
                if !parsed.parse_fallback
                    && let Some(vt) = verified_files.get(&tf_id)
                {
                    if imp_id == tf_id && bare_os_only_test_ids.contains(&tf_id) {
                        if !vt.bare_os_ran || !vt.esc_dyn_ran {
                            kept_mask &= !DYN_MASK_CONTENT_IO;
                        }
                    } else {
                        let imp_executed = imp_id == tf_id || vt.executed_py.contains(importer);
                        let exec_quals = vt.executed_syms_by_file.get(importer);
                        let has_fn_site_table = parsed.top_level_dynamic_mask != 0
                            || !parsed.fn_dynamic_sites.is_empty();
                        // PEP 669 `+symbols` merges `_import_syms_by_file` across every non-test
                        // repo module and `self.file_path`, so every `def`/`async def` body
                        // (including decorated functions and subclass methods) fires `PY_START`
                        // even if invoked during module import. Sibling test modules fall back to
                        // `eff.mod_*` because their import-time symbols are only merged if executed.
                        let use_fn_sites = vt.has_all_symbols
                            && has_fn_site_table
                            && (imp_id == tf_id || !is_test_node[imp_id as usize]);
                        let can_discharge_bit =
                            |bit: u8, is_mod: bool, syms: &BTreeSet<String>| -> bool {
                                if use_fn_sites {
                                    if (parsed.top_level_dynamic_mask & bit) != 0 {
                                        return false;
                                    }
                                    return exec_quals.is_none_or(|eqs| {
                                        !parsed.fn_dynamic_sites.iter().any(|(q, &qm)| {
                                            (qm & bit) != 0 && qual_matches_executed(q, eqs)
                                        })
                                    });
                                }
                                if is_mod {
                                    return false;
                                }
                                if vt.has_all_symbols {
                                    !imp_executed
                                        || exec_quals.is_none_or(|eqs| {
                                            !syms.iter().any(|q| qual_matches_executed(q, eqs))
                                        })
                                } else {
                                    !imp_executed && !sym_set_eager_cross(syms)
                                }
                            };
                        // PEP 578 audited asset/FFI sites (`glob`, `ctypes` loaders) are always
                        // discharged when verified traces hold zero opaque runtime taints.
                        kept_mask &= !DYN_MASK_AUDITED_IO;
                        if (kept_mask & DYN_MASK_CONTENT_IO) != 0
                            && can_discharge_bit(
                                DYN_MASK_CONTENT_IO,
                                eff.mod_content_io,
                                &parsed.symbol_content_asset_io,
                            )
                        {
                            kept_mask &= !DYN_MASK_CONTENT_IO;
                        }
                        if (kept_mask & DYN_MASK_EXISTENCE_IO) != 0
                            && can_discharge_bit(
                                DYN_MASK_EXISTENCE_IO,
                                eff.mod_existence_io,
                                &parsed.symbol_existence_asset_io,
                            )
                        {
                            kept_mask &= !DYN_MASK_EXISTENCE_IO;
                        }
                        if (kept_mask & DYN_MASK_EXEC) != 0
                            && (pure_proc_exec
                                || can_discharge_bit(
                                    DYN_MASK_EXEC,
                                    eff.mod_exec,
                                    &parsed.symbol_dynamic_file_exec,
                                ))
                        {
                            kept_mask &= !DYN_MASK_EXEC;
                        }
                        if (kept_mask & DYN_MASK_IMPORT) != 0
                            && can_discharge_bit(
                                DYN_MASK_IMPORT,
                                eff.mod_import,
                                &parsed.symbol_dynamic_import,
                            )
                        {
                            kept_mask &= !DYN_MASK_IMPORT;
                        }
                    }
                }
                if kept_mask != 0 {
                    kept_any = true;
                    any_mask |= kept_mask;
                    test_to_importers
                        .entry(self.node_names[tf_id as usize].clone())
                        .or_default()
                        .push((importer.clone(), kept_mask));
                }
            }
            if kept_any {
                source_reasons.insert(importer.clone(), dynamic_source_reasons(parsed));
            }
        }

        for list in test_to_importers.values_mut() {
            list.sort_by(|a, b| a.0.cmp(&b.0));
        }

        DynamicMaskAnalysis {
            test_to_importers,
            source_reasons,
            any_mask,
        }
    }

    /// Return the lazily cached `StrictImpacted` symbol-scoped refinement of
    /// `self.dynamic_mask_analysis` (computed at most once per `DependencyGraph`, adding zero
    /// latency to `DependencyGraph::build()`).
    fn strict_dynamic_mask_analysis(&self) -> &DynamicMaskAnalysis {
        self.strict_dynamic_mask_analysis.get_or_init(|| {
            let base = &self.dynamic_mask_analysis;
            if base.test_to_importers.is_empty() {
                return DynamicMaskAnalysis::default();
            }
            let has_narrowable_bit = |imp: &str, mask: u8| -> bool {
                let Some(p) = self.py_files.get(imp) else {
                    return false;
                };
                if p.parse_fallback {
                    return false;
                }
                let eff = effective_dynamic_flags(p);
                ((mask & DYN_MASK_IMPORT) != 0 && !eff.mod_import)
                    || ((mask & DYN_MASK_EXEC) != 0 && !eff.mod_exec)
                    || ((mask & DYN_MASK_CONTENT_IO) != 0 && !eff.mod_content_io)
                    || ((mask & DYN_MASK_AUDITED_IO) != 0 && !eff.mod_audited_io)
                    || ((mask & DYN_MASK_EXISTENCE_IO) != 0 && !eff.mod_existence_io)
            };
            let any_narrowable = base.test_to_importers.values().any(|entries| {
                entries
                    .iter()
                    .any(|(imp, mask)| has_narrowable_bit(imp, *mask))
            });
            if !any_narrowable {
                return base.clone();
            }
            let pairs: Vec<(&String, &Vec<(String, u8)>)> = base.test_to_importers.iter().collect();
            let refined: Vec<(String, Vec<(String, u8)>)> = pairs
                .into_par_iter()
                .filter_map(|(tf, entries)| {
                    let needs_walk = self.py_files.get(tf).is_some_and(|p| !p.parse_fallback)
                        && entries
                            .iter()
                            .any(|(imp, mask)| has_narrowable_bit(imp, *mask));
                    if !needs_walk {
                        return Some((tf.clone(), entries.clone()));
                    }
                    // Widen to file-level only on `has_unresolved_ns` (reflective lookup that may
                    // fetch unimported symbols). Pure source readers (`inspect.getsource`,
                    // `inspect.getinnerframes`, `__doc__`) are still hashed via `raw_source_flags`
                    // without executing unimported lazy symbols like `FileResponse.__call__`.
                    let Some(&tf_id) = self.node_index.get(tf) else {
                        return Some((tf.clone(), entries.clone()));
                    };
                    let closure = self
                        .try_walk_dependency_closure_indexed(
                            tf_id,
                            ClosureWalk::FallbackOnNamespace,
                            None,
                            None,
                        )
                        .unwrap_or_else(|| self.walk_unpruned_dependency_closure(tf_id, None));
                    let mut out = Vec::with_capacity(entries.len());
                    for (imp, mask) in entries {
                        let mask = *mask;
                        if !has_narrowable_bit(imp, mask) {
                            out.push((imp.clone(), mask));
                            continue;
                        }
                        let Some(&imp_id) = self.node_index.get(imp) else {
                            out.push((imp.clone(), mask));
                            continue;
                        };
                        let Some(p) = self.py_files.get(imp) else {
                            out.push((imp.clone(), mask));
                            continue;
                        };
                        let eff = effective_dynamic_flags(p);
                        let narrowed = match closure.visited[imp_id as usize].as_ref() {
                            None => 0u8,
                            Some((_, _, SymbolFilter::All)) => mask,
                            Some((_, _, SymbolFilter::PreambleOnly)) => {
                                let mut m = mask & DYN_MASK_PARSE_FALLBACK;
                                if (mask & DYN_MASK_IMPORT) != 0 && eff.mod_import {
                                    m |= DYN_MASK_IMPORT;
                                }
                                if (mask & DYN_MASK_EXEC) != 0 && eff.mod_exec {
                                    m |= DYN_MASK_EXEC;
                                }
                                if (mask & DYN_MASK_CONTENT_IO) != 0 && eff.mod_content_io {
                                    m |= DYN_MASK_CONTENT_IO;
                                }
                                if (mask & DYN_MASK_AUDITED_IO) != 0 && eff.mod_audited_io {
                                    m |= DYN_MASK_AUDITED_IO;
                                }
                                if (mask & DYN_MASK_EXISTENCE_IO) != 0 && eff.mod_existence_io {
                                    m |= DYN_MASK_EXISTENCE_IO;
                                }
                                m
                            }
                            Some((_, _, SymbolFilter::Named(named))) => {
                                if !named.iter().all(|n| p.symbols.contains_key(n)) {
                                    mask
                                } else {
                                    let mut seeds = named.clone();
                                    for pref in p
                                        .preamble_referenced_names
                                        .iter()
                                        .chain(p.eager_taint_referenced_names.iter())
                                    {
                                        if p.symbols.contains_key(pref) {
                                            seeds.insert(pref.clone());
                                        }
                                    }
                                    let active = p.intra_symbol_deps(&seeds);
                                    let bit_hit = |is_mod: bool, syms: &BTreeSet<String>| -> bool {
                                        is_mod
                                            || syms
                                                .iter()
                                                .any(|q| active.contains(top_sym_of_qual(q)))
                                    };
                                    let mut m = mask & DYN_MASK_PARSE_FALLBACK;
                                    if (mask & DYN_MASK_IMPORT) != 0
                                        && bit_hit(eff.mod_import, &p.symbol_dynamic_import)
                                    {
                                        m |= DYN_MASK_IMPORT;
                                    }
                                    if (mask & DYN_MASK_EXEC) != 0
                                        && bit_hit(eff.mod_exec, &p.symbol_dynamic_file_exec)
                                    {
                                        m |= DYN_MASK_EXEC;
                                    }
                                    if (mask & DYN_MASK_CONTENT_IO) != 0
                                        && bit_hit(eff.mod_content_io, &p.symbol_content_asset_io)
                                    {
                                        m |= DYN_MASK_CONTENT_IO;
                                    }
                                    if (mask & DYN_MASK_AUDITED_IO) != 0
                                        && bit_hit(eff.mod_audited_io, &p.symbol_audited_asset_io)
                                    {
                                        m |= DYN_MASK_AUDITED_IO;
                                    }
                                    if (mask & DYN_MASK_EXISTENCE_IO) != 0
                                        && bit_hit(
                                            eff.mod_existence_io,
                                            &p.symbol_existence_asset_io,
                                        )
                                    {
                                        m |= DYN_MASK_EXISTENCE_IO;
                                    }
                                    m
                                }
                            }
                        };
                        if narrowed != 0 {
                            out.push((imp.clone(), narrowed));
                        }
                    }
                    (!out.is_empty()).then_some((tf.clone(), out))
                })
                .collect();
            let mut test_to_importers = BTreeMap::new();
            let mut any_mask = 0u8;
            for (tf, entries) in refined {
                for &(_, m) in &entries {
                    any_mask |= m;
                }
                test_to_importers.insert(tf, entries);
            }
            DynamicMaskAnalysis {
                test_to_importers,
                source_reasons: base.source_reasons.clone(),
                any_mask,
            }
        })
    }

    /// O(1) precomputed test-reachability lookup (`true` iff `start` is a test file or can reach
    /// at least one test file via `reverse_deps`).
    fn has_reachable_test(&self, start: &str) -> bool {
        self.tests_by_file.contains_key(start)
            || self
                .node_index
                .get(start)
                .is_some_and(|&id| self.test_reachable[id as usize])
    }

    /// Find tests that depend synthetically on a deleted Django file (models, apps, migrations,
    /// admin, conf, backends, urls/views/api, templates/static, or management commands) even when
    /// no test explicitly imports the deleted file and it was the sole file of its category in the
    /// repository. Returns empty when Django is not detected in this repository.
    fn find_deleted_django_dependents(&self, deleted: &str) -> Vec<(String, String)> {
        if !self.is_django_project {
            return Vec::new();
        }
        let mut out = Vec::new();
        let is_py = deleted.ends_with(".py");
        let is_model = deleted == "models.py"
            || deleted.ends_with("/models.py")
            || (deleted.contains("/models/") && is_py)
            || deleted == "apps.py"
            || deleted.ends_with("/apps.py");
        let is_migration = deleted.contains("/migrations/") && is_py;
        let is_admin = deleted == "admin.py"
            || deleted.ends_with("/admin.py")
            || (deleted.contains("/admin/") && is_py);
        let is_conf = is_django_settings_layout_path(deleted)
            || self.deleted_matches_django_settings_module(deleted);
        let is_backend = deleted == "backends.py" || deleted.ends_with("/backends.py");
        let is_url_view = deleted == "urls.py"
            || deleted.ends_with("/urls.py")
            || deleted == "views.py"
            || deleted.ends_with("/views.py")
            || deleted == "api.py"
            || deleted.ends_with("/api.py");
        let is_template_or_static = (deleted.contains("/templates/")
            || deleted.starts_with("templates/")
            || deleted.contains("/static/")
            || deleted.starts_with("static/"))
            && !is_helm_template_path(deleted, &self.helm_chart_roots);
        let deleted_cmd = deleted.find("/management/commands/").and_then(|idx| {
            let tail = &deleted[idx + "/management/commands/".len()..];
            tail.strip_suffix(".py")
                .filter(|stem| !stem.starts_with('_') && !stem.contains('/'))
        });

        let mut conf_notified: BTreeSet<String> = BTreeSet::new();

        for tf in self.tests_by_file.keys() {
            let Some(parsed) = self.py_files.get(tf) else {
                continue;
            };
            let uses_db = self.django_db_test_files.contains(tf)
                || parsed.uses_migration_executor
                || parsed.uses_django_db_module
                || parsed.tests.iter().any(|t| t.uses_django_db);
            let uses_admin = self.django_admin_test_files.contains(tf)
                || parsed.uses_django_admin
                || parsed.tests.iter().any(|t| t.uses_django_admin);
            let uses_urls = self.django_urls_test_files.contains(tf)
                || parsed.uses_django_client_or_url
                || parsed.tests.iter().any(|t| t.uses_django_client_or_url);
            let uses_settings = self.django_settings_test_files.contains(tf)
                || parsed.uses_django_settings
                || parsed
                    .tests
                    .iter()
                    .any(|t| t.fixture_params.iter().any(|fx| fx == "settings"));

            if is_model && uses_db {
                out.push((tf.clone(), format!("django_models_deleted:{deleted}")));
            }
            if is_migration && uses_db {
                out.push((tf.clone(), format!("django_migration:{deleted}")));
            }
            if is_admin && uses_admin {
                out.push((tf.clone(), format!("django_admin_deleted:{deleted}")));
            }
            if is_conf && (uses_db || uses_settings || uses_urls) {
                conf_notified.insert(tf.clone());
                out.push((tf.clone(), format!("django_conf_deleted:{deleted}")));
            }
            if is_backend && parsed.uses_django_tasks {
                out.push((tf.clone(), format!("django_backend_deleted:{deleted}")));
            }
            if is_url_view && uses_urls {
                out.push((tf.clone(), format!("django_urls_deleted:{deleted}")));
            }
            if is_template_or_static && (uses_urls || (deleted.contains("admin") && uses_admin)) {
                out.push((tf.clone(), format!("django_template_deleted:{deleted}")));
            }
        }

        if is_conf {
            let mut seen: BTreeSet<String> = BTreeSet::new();
            let mut queue: VecDeque<String> = VecDeque::new();
            for (path, parsed) in &self.py_files {
                let fx_uses_settings = parsed
                    .fixtures
                    .iter()
                    .any(|f| f.params.iter().any(|p| p == "settings"));
                if (parsed.uses_django_settings || fx_uses_settings) && seen.insert(path.clone()) {
                    queue.push_back(path.clone());
                }
            }
            while let Some(curr) = queue.pop_front() {
                if self.tests_by_file.contains_key(&curr) && conf_notified.insert(curr.clone()) {
                    out.push((curr.clone(), format!("django_conf_deleted:{deleted}")));
                }
                if let Some(deps) = self.reverse_deps.get(&curr) {
                    for d in deps {
                        if !self.is_non_transitive_asset_edge(d, &curr) && seen.insert(d.clone()) {
                            queue.push_back(d.clone());
                        }
                    }
                }
            }
        }

        if let Some(cmd) = deleted_cmd {
            let mut seen: BTreeSet<String> = BTreeSet::new();
            let mut queue: VecDeque<String> = VecDeque::new();
            for (importer, parsed) in &self.py_files {
                if parsed.django_call_commands.iter().any(|c| c == cmd)
                    && seen.insert(importer.clone())
                {
                    queue.push_back(importer.clone());
                }
            }
            while let Some(curr) = queue.pop_front() {
                if self.tests_by_file.contains_key(&curr) {
                    out.push((curr.clone(), format!("django_command_deleted:{deleted}")));
                }
                if let Some(deps) = self.reverse_deps.get(&curr) {
                    for d in deps {
                        if !self.is_non_transitive_asset_edge(d, &curr) && seen.insert(d.clone()) {
                            queue.push_back(d.clone());
                        }
                    }
                }
            }
        }

        out
    }

    fn deleted_matches_django_settings_module(&self, deleted: &str) -> bool {
        if !deleted.ends_with(".py") {
            return false;
        }
        let candidates = rel_path_to_module_candidates(
            deleted,
            &self.source_roots,
            &self.config.project.package_dir_aliases,
            &self.py_files,
        );
        let is_pkg_init = deleted == "__init__.py" || deleted.ends_with("/__init__.py");
        for raw_dsm in [
            Some(self.config.django_settings_module.as_str()),
            self.config.project.django_settings_module.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let dsm = raw_dsm.trim().split(':').next().unwrap_or("").trim();
            if dsm.is_empty() || dsm == "default" {
                continue;
            }
            for cand in &candidates {
                if cand == dsm
                    || cand.starts_with(&format!("{dsm}."))
                    || (is_pkg_init && dsm.starts_with(&format!("{cand}.")))
                    || (dsm.starts_with(&format!("{cand}."))
                        && !dsm[cand.len() + 1..].contains('.'))
                {
                    return true;
                }
            }
            let dsm_slash = dsm.replace('.', "/");
            if deleted == format!("{dsm_slash}.py")
                || deleted.ends_with(&format!("/{dsm_slash}.py"))
                || deleted == format!("{dsm_slash}/__init__.py")
                || deleted.ends_with(&format!("/{dsm_slash}/__init__.py"))
            {
                return true;
            }
        }
        false
    }

    /// Scan every remaining file in `candidate_tree`, plus retained dynamic traces and directory
    /// watchers, to find all files that still reference a deleted path `deleted`.
    ///
    /// Crucial for soundness: because `candidate_tree` no longer contains `deleted`,
    /// `self.reverse_deps.get(deleted)` is always `None` even when remaining tests still import or
    /// open `deleted`.
    fn find_deleted_file_referencers(&self, deleted: &str) -> BTreeSet<String> {
        let mut refs = BTreeSet::new();

        // 1. Dynamic traces retained from prior run (`executed_py_files` & `read_assets`).
        if let Some(dyn_tfs) = self.dynamic_file_refs.get(deleted) {
            for tf in dyn_tfs {
                if self.py_files.contains_key(tf) {
                    refs.insert(tf.clone());
                }
            }
        }

        // 2. Directory watchers watching any ancestor directory of `deleted`.
        let mut watch_dirs = ancestor_dirs(deleted);
        let metadata_path = is_root_metadata_candidate_path(deleted);
        if !deleted.contains('/') || metadata_path {
            watch_dirs.push(".".to_owned());
        }
        if metadata_path {
            refs.extend(self.metadata_root_files.keys().cloned());
        }
        for dir in watch_dirs {
            if let Some(watchers) = self.dir_watchers.get(&dir) {
                for w in watchers {
                    if self.py_files.contains_key(w) {
                        refs.insert(w.clone());
                    }
                }
            }
        }

        // 3. Candidate Python module names for a deleted `.py`/`.pyi` file.
        let is_deleted_py = deleted.ends_with(".py") || deleted.ends_with(".pyi");
        let py_equiv = deleted
            .strip_suffix(".pyi")
            .map(|s| format!("{s}.py"))
            .unwrap_or_else(|| deleted.to_string());
        let cand_mods: BTreeSet<String> = if is_deleted_py {
            rel_path_to_module_candidates(
                &py_equiv,
                &self.source_roots,
                &self.config.project.package_dir_aliases,
                &self.py_files,
            )
            .into_iter()
            .collect()
        } else {
            BTreeSet::new()
        };
        let deleted_is_init = py_equiv == "__init__.py" || py_equiv.ends_with("/__init__.py");
        let deleted_dir = parent_dir(&py_equiv);
        let deleted_stem = if !is_deleted_py || deleted_is_init {
            ""
        } else {
            py_equiv
                .rsplit('/')
                .next()
                .unwrap_or("")
                .strip_suffix(".py")
                .unwrap_or("")
        };

        let mod_matches_deleted = |target_mod: &str, can_bare_sibling: bool| -> bool {
            if cand_mods.contains(target_mod) {
                return true;
            }
            if deleted_is_init
                && cand_mods
                    .iter()
                    .any(|cm| target_mod.starts_with(&format!("{cm}.")))
            {
                return true;
            }
            if can_bare_sibling
                && !deleted_stem.is_empty()
                && (target_mod == deleted_stem
                    || target_mod.starts_with(&format!("{deleted_stem}.")))
            {
                return true;
            }
            false
        };

        let ref_matches_deleted = |raw_ref: &str,
                                   importer_mod: &str,
                                   importer_is_init: bool,
                                   can_bare_sibling: bool|
         -> bool {
            let mod_part = raw_ref.split(':').next().unwrap_or(raw_ref).trim();
            let resolved = if mod_part.starts_with('.') {
                let level = mod_part.bytes().take_while(|&b| b == b'.').count();
                let rest = &mod_part[level..];
                let sub = if rest.is_empty() { None } else { Some(rest) };
                match resolve_relative_module(importer_mod, importer_is_init, level, sub) {
                    Some(r) => r,
                    None => return false,
                }
            } else {
                mod_part.to_string()
            };
            if mod_matches_deleted(&resolved, can_bare_sibling) {
                return true;
            }
            // Handle `<deleted_mod>.<attr>` in explicit refs (`mock.patch("pkg.deleted.fn")`).
            cand_mods
                .iter()
                .any(|cm| resolved.starts_with(&format!("{cm}.")))
        };

        for (importer, parsed) in &self.py_files {
            // 4. Static asset path literals (covers deleted `README.md`, `schema.sql`, fixtures, etc.).
            let mut hit = false;
            for asset in &parsed.asset_path_refs {
                let norm = normalize_rel_path(asset).trim_matches('/').to_string();
                if !norm.is_empty() && asset_literal_matches_path(importer, &norm, deleted) {
                    hit = true;
                    break;
                }
            }
            if hit {
                refs.insert(importer.clone());
                continue;
            }

            if !is_deleted_py {
                continue;
            }

            let importer_mod = self
                .path_to_module
                .get(importer)
                .map(String::as_str)
                .unwrap_or("");
            let importer_is_init = importer == "__init__.py" || importer.ends_with("/__init__.py");
            let importer_dir = parent_dir(importer);
            let can_bare_sibling = !deleted_dir.is_empty()
                && (importer_dir == deleted_dir
                    || (importer_dir.starts_with(&format!("{deleted_dir}/"))
                        && !self
                            .py_files
                            .contains_key(&format!("{deleted_dir}/__init__.py"))));

            // 5a. Static & lazy Python imports
            for imp in &parsed.imports {
                let base_mod = if imp.level > 0 {
                    resolve_relative_module(
                        importer_mod,
                        importer_is_init,
                        imp.level,
                        imp.module.as_deref(),
                    )
                } else {
                    imp.module.clone()
                };
                if let Some(ref base) = base_mod {
                    if mod_matches_deleted(base, imp.level == 0 && can_bare_sibling) {
                        hit = true;
                        break;
                    }
                    for n in &imp.names {
                        if n == "*" {
                            // `from pkg import *` (or `from . import *`) executes submodules listed
                            // in `pkg/__all__`, so deleting `pkg/sub.py` can trigger `ImportError`.
                            let base_prefix = format!("{base}.");
                            if cand_mods.iter().any(|cm| cm.starts_with(&base_prefix))
                                || (imp.level == 0
                                    && can_bare_sibling
                                    && !deleted_stem.is_empty()
                                    && !deleted_dir.is_empty()
                                    && (deleted_dir == *base
                                        || deleted_dir.ends_with(&format!("/{base}"))))
                            {
                                hit = true;
                                break;
                            }
                        } else {
                            let sub = format!("{base}.{n}");
                            if mod_matches_deleted(&sub, imp.level == 0 && can_bare_sibling) {
                                hit = true;
                                break;
                            }
                        }
                    }
                } else if imp.level == 0 {
                    for n in &imp.names {
                        if mod_matches_deleted(n, can_bare_sibling) {
                            hit = true;
                            break;
                        }
                    }
                }
                if hit {
                    break;
                }
            }

            // 5b. `pytest_plugins`
            if !hit {
                for plugin_mod in &parsed.pytest_plugins {
                    if mod_matches_deleted(plugin_mod, can_bare_sibling) {
                        hit = true;
                        break;
                    }
                }
            }

            // 5c. Bare & explicit string module references
            if !hit {
                for sref in &parsed.string_module_refs {
                    if ref_matches_deleted(sref, importer_mod, importer_is_init, can_bare_sibling) {
                        hit = true;
                        break;
                    }
                }
            }
            if !hit {
                for (sref, _) in &parsed.explicit_module_refs {
                    if ref_matches_deleted(sref, importer_mod, importer_is_init, can_bare_sibling) {
                        hit = true;
                        break;
                    }
                }
            }

            // 5d. `pkgutil.iter_modules` / `walk_packages`
            if !hit {
                for raw_pkg in &parsed.pkgutil_package_refs {
                    let pkg = resolve_pkgutil_package_name(raw_pkg, parsed, &self.module_to_path)
                        .unwrap_or_else(|| raw_pkg.clone());
                    if cand_mods
                        .iter()
                        .any(|cm| cm == &pkg || cm.starts_with(&format!("{pkg}.")))
                    {
                        hit = true;
                        break;
                    }
                }
            }

            if hit {
                refs.insert(importer.clone());
            }
        }

        refs
    }
}

fn enqueue_collection_dep(
    target_path: &str,
    closure: &mut BTreeSet<String>,
    queue: &mut VecDeque<(String, bool)>,
    py_files: &BTreeMap<String, ParsedPyFile>,
) {
    if closure.insert(target_path.to_owned()) {
        queue.push_back((target_path.to_owned(), false));
    }
    for init_path in package_init_ancestors(target_path, py_files) {
        if closure.insert(init_path.clone()) {
            queue.push_back((init_path, false));
        }
    }
}

fn dotted_targets_indexed_repo_prefix(
    dotted: &str,
    module_to_path: &BTreeMap<String, String>,
) -> bool {
    let mut cur = dotted;
    loop {
        if module_to_path.contains_key(cur) {
            return true;
        }
        // Also detect PEP 420 namespace packages whose submodules are indexed in `module_to_path`
        // (e.g. `ns_pkg.real_sub` exists without `ns_pkg/__init__.py`).
        let prefix = format!("{cur}.");
        if let Some((first_key, _)) = module_to_path.range(prefix.clone()..).next()
            && first_key.starts_with(&prefix)
        {
            return true;
        }
        let Some((parent, _)) = cur.rsplit_once('.') else {
            return false;
        };
        cur = parent;
    }
}

/// External standard-library and framework root module names whose implementations are trusted
/// by the static collection-surface prover (`parser.rs`). If any indexed repository module or
/// non-package directory on pytest's `sys.path` shadows one of these roots, we must fail closed.
const TRUSTED_STATIC_EXTERNAL_ROOTS: &[&str] = &[
    "abc",
    "contextlib",
    "dataclasses",
    "django",
    "enum",
    "functools",
    "pytest",
    "re",
    "typing",
    "typing_extensions",
    "unittest",
];

fn import_has_shadowed_or_prepended_root(
    imp: &crate::parser::ImportRef,
    root_test_path: &str,
    curr_path: &str,
    source_roots: &[String],
    module_to_path: &BTreeMap<String, String>,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> bool {
    let check_root = |root: &str| -> bool {
        // Pytest's default `--import-mode=prepend` prepends non-package ancestor directories
        // of the test module onto `sys.path`, so any sibling/ancestor module matching `root`
        // can satisfy or shadow `import <root>` outside `module_to_path`.
        if non_package_ancestors_shadow_root(root_test_path, root, py_files)
            || non_package_ancestors_shadow_root(curr_path, root, py_files)
        {
            return true;
        }
        if TRUSTED_STATIC_EXTERNAL_ROOTS.contains(&root) {
            return dotted_targets_indexed_repo_prefix(root, module_to_path)
                || source_roots
                    .iter()
                    .any(|sr| dir_shadows_module_root(sr, root, py_files))
                || dir_shadows_module_root("", root, py_files)
                || dir_shadows_module_root("src", root, py_files);
        }
        false
    };

    if let Some(ref m) = imp.module {
        let root = m.split('.').next().unwrap_or(m);
        return check_root(root);
    }
    imp.names.iter().any(|n| {
        let root = n.split('.').next().unwrap_or(n);
        check_root(root)
    })
}

fn unresolved_root_exists_in_repo_roots(
    dotted: &str,
    source_roots: &[String],
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> bool {
    let root = dotted.split('.').next().unwrap_or(dotted);
    source_roots
        .iter()
        .any(|sr| dir_shadows_module_root(sr, root, py_files))
        || dir_shadows_module_root("", root, py_files)
        || dir_shadows_module_root("src", root, py_files)
}

fn non_package_ancestors_shadow_root(
    rel_path: &str,
    root: &str,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> bool {
    let mut cur = parent_dir(rel_path);
    while !cur.is_empty() {
        let has_init = py_files.contains_key(&format!("{cur}/__init__.py"));
        if !has_init && dir_shadows_module_root(&cur, root, py_files) {
            return true;
        }
        cur = parent_dir(&cur);
    }
    false
}

fn dir_shadows_module_root(
    dir: &str,
    root: &str,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> bool {
    let (file_cand, init_cand, ns_prefix) = if dir.is_empty() {
        (
            format!("{root}.py"),
            format!("{root}/__init__.py"),
            format!("{root}/"),
        )
    } else {
        (
            format!("{dir}/{root}.py"),
            format!("{dir}/{root}/__init__.py"),
            format!("{dir}/{root}/"),
        )
    };
    if py_files.contains_key(&file_cand) || py_files.contains_key(&init_cand) {
        return true;
    }
    py_files
        .range(ns_prefix.clone()..)
        .next()
        .is_some_and(|(k, _)| k.starts_with(&ns_prefix))
}

fn detect_source_roots(
    project: &PyrnConfig,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> Vec<String> {
    let mut roots = project.source_roots.clone();
    // Auto-detect standard `src/` container layout even for PEP 420 namespace packages
    // (no `__init__.py` inside `src/<ns>/`), while respecting repos whose package itself is `src/`.
    if !py_files.contains_key("src/__init__.py")
        && py_files.keys().any(|p| p.starts_with("src/"))
        && !roots.iter().any(|r| r == "src")
    {
        roots.push("src".to_string());
    }
    if !roots.iter().any(String::is_empty) {
        roots.push(String::new());
    }
    roots
}

fn stripped_path_to_module(stripped: &str) -> Option<String> {
    let without_ext = stripped.strip_suffix(".py")?;
    let mod_path = if let Some(pkg) = without_ext.strip_suffix("/__init__") {
        pkg
    } else if without_ext == "__init__" {
        return None;
    } else {
        without_ext
    };
    Some(mod_path.replace('/', "."))
}

/// Return ranked `(priority_tier, dotted_module)` candidates for `rel` across
/// `package_dir_aliases`, `source_roots` (in configured precedence order), and repo root.
/// Lower `priority_tier` wins in `module_to_path` across the entire repository regardless of
/// alphabetical file path order.
fn rel_path_to_ranked_module_candidates(
    rel: &str,
    source_roots: &[String],
    package_dir_aliases: &BTreeMap<String, String>,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> Vec<(usize, String)> {
    if !rel.ends_with(".py") {
        return Vec::new();
    }
    let mut pkg_dir_mods = Vec::new();
    for (pkg_alias, dir_prefix) in package_dir_aliases {
        if rel == format!("{dir_prefix}/__init__.py") {
            if !pkg_dir_mods.iter().any(|(_, m)| m == pkg_alias) {
                pkg_dir_mods.push((0usize, pkg_alias.clone()));
            }
        } else if let Some(rest) = rel.strip_prefix(&format!("{dir_prefix}/"))
            && let Some(sub_mod) = stripped_path_to_module(rest)
        {
            let full = format!("{pkg_alias}.{sub_mod}");
            if !pkg_dir_mods.iter().any(|(_, m)| m == &full) {
                pkg_dir_mods.push((0usize, full));
            }
        }
    }

    let mut container_mods = Vec::new();
    let mut package_root_stripped = Vec::new();
    let mut repo_root_mod: Option<(usize, String)> = None;

    for (root_idx, root) in source_roots.iter().enumerate() {
        let tier = 1 + root_idx;
        if root.is_empty() {
            if repo_root_mod.is_none()
                && let Some(m) = stripped_path_to_module(rel)
            {
                repo_root_mod = Some((tier, m));
            }
            continue;
        }
        let Some(stripped) = rel.strip_prefix(&format!("{root}/")) else {
            continue;
        };
        let Some(mod_name) = stripped_path_to_module(stripped) else {
            continue;
        };
        let root_is_package = py_files.contains_key(&format!("{root}/__init__.py"));
        if root_is_package {
            let pkg_tier = 2 + source_roots.len() + root_idx;
            if !package_root_stripped.iter().any(|(_, m)| m == &mod_name) {
                package_root_stripped.push((pkg_tier, mod_name));
            }
        } else if !container_mods.iter().any(|(_, m)| m == &mod_name) {
            container_mods.push((tier, mod_name));
        }
    }

    // Prefer setuptools `[tool.setuptools.package-dir]` aliases and pure container-root stripped
    // names (e.g. `src/pkg/mod.py` -> `pkg.mod`) as primary, then repo-root names (preserving
    // relative imports when a configured source root itself has `__init__.py`), then stripped
    // aliases under package source roots.
    let mut out: Vec<(usize, String)> = Vec::new();
    for (tier, m) in pkg_dir_mods
        .into_iter()
        .chain(container_mods)
        .chain(repo_root_mod)
        .chain(package_root_stripped)
    {
        if let Some(existing) = out.iter_mut().find(|(_, em)| em == &m) {
            existing.0 = existing.0.min(tier);
        } else {
            out.push((tier, m));
        }
    }
    out
}

/// Return all candidate dotted Python module names for `rel` across `package_dir_aliases`,
/// `source_roots`, and repo root (primary module name first for relative-import resolution,
/// followed by aliases).
fn rel_path_to_module_candidates(
    rel: &str,
    source_roots: &[String],
    package_dir_aliases: &BTreeMap<String, String>,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> Vec<String> {
    rel_path_to_ranked_module_candidates(rel, source_roots, package_dir_aliases, py_files)
        .into_iter()
        .map(|(_, m)| m)
        .collect()
}

/// Propagate `unittest.TestCase`, Django `TestCase`, class `markers`, and class `usefixtures`
/// across repository base-class chains (`from tests.base import ApiSuiteBase`, qualified `base.Cls`,
/// relative imports, and multi-hop inheritance), promoting candidate `test_*` methods on classes
/// whose names do not match `Test*` iff transitive inheritance proves `is_unittest_subclass`.
fn propagate_indirect_testcase_traits(
    py_files: &mut BTreeMap<String, ParsedPyFile>,
    path_to_module: &BTreeMap<String, String>,
    module_to_all_paths: &BTreeMap<String, Vec<String>>,
    project: &PyrnConfig,
) -> ClassAncestorMap {
    #[derive(Clone, PartialEq, Eq)]
    struct ResolvedClassTraits {
        is_unittest: bool,
        is_django_testcase: bool,
        enables_django_databases: bool,
        is_bare_simple_testcase: bool,
        markers: BTreeSet<String>,
        usefixtures: BTreeSet<String>,
        ancestors: BTreeSet<(String, String)>,
    }

    let mut state: BTreeMap<(String, String), ResolvedClassTraits> = BTreeMap::new();
    for (rel, parsed) in py_files.iter() {
        for cls in &parsed.classes {
            let self_key = (rel.clone(), cls.name.clone());
            state.insert(
                self_key.clone(),
                ResolvedClassTraits {
                    is_unittest: cls.direct_is_unittest,
                    is_django_testcase: cls.direct_is_django_testcase,
                    enables_django_databases: cls.enables_django_databases,
                    is_bare_simple_testcase: cls.is_bare_simple_testcase,
                    markers: cls.markers.iter().cloned().collect(),
                    usefixtures: cls.usefixtures.iter().cloned().collect(),
                    ancestors: BTreeSet::from([self_key]),
                },
            );
        }
    }
    if state.is_empty() {
        return ClassAncestorMap::new();
    }

    // Precompute resolved base `(target_file, target_class_name)` edges for every class with bases.
    let mut base_edges: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
    for (rel, parsed) in py_files.iter() {
        let current_mod = path_to_module.get(rel).map(String::as_str).unwrap_or("");
        let is_pkg_init = rel == "__init__.py" || rel.ends_with("/__init__.py");
        for cls in &parsed.classes {
            if cls.bases.is_empty() {
                continue;
            }
            let mut resolved_bases = Vec::new();
            for base_expr in &cls.bases {
                // 1. Same-file class
                if state.contains_key(&(rel.clone(), base_expr.clone())) {
                    resolved_bases.push((rel.clone(), base_expr.clone()));
                }
                // 2. Top-level imports (`from mod import Base [as Alias]`, `from pkg import sub`,
                //    `import pkg.mod [as m]`)
                for imp in &parsed.imports {
                    if imp.is_local {
                        continue;
                    }
                    if imp.is_whole_module {
                        // `import pkg.base` -> `pkg.base.Cls` or `import pkg.base as b` -> `b.Cls`
                        for mod_name in &imp.names {
                            let head = mod_name.split('.').next().unwrap_or(mod_name);
                            if let Some(cls_tail) = base_expr.strip_prefix(&format!("{mod_name}."))
                                && !cls_tail.contains('.')
                            {
                                if let Some(paths) = module_to_all_paths.get(mod_name) {
                                    for p in paths {
                                        if state.contains_key(&(p.clone(), cls_tail.to_owned())) {
                                            resolved_bases.push((p.clone(), cls_tail.to_owned()));
                                        }
                                    }
                                }
                                if let Some(sib) =
                                    resolve_sibling_bare_module(rel, mod_name, py_files)
                                    && state.contains_key(&(sib.clone(), cls_tail.to_owned()))
                                {
                                    resolved_bases.push((sib, cls_tail.to_owned()));
                                }
                            } else if let Some(rest) = base_expr.strip_prefix(&format!("{head}."))
                                && let Some((sub_part, cls_tail)) = rest.rsplit_once('.')
                            {
                                let full_mod = format!("{head}.{sub_part}");
                                if let Some(paths) = module_to_all_paths.get(&full_mod) {
                                    for p in paths {
                                        if state.contains_key(&(p.clone(), cls_tail.to_owned())) {
                                            resolved_bases.push((p.clone(), cls_tail.to_owned()));
                                        }
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    let base_mod = if imp.level > 0 {
                        resolve_relative_module(
                            current_mod,
                            is_pkg_init,
                            imp.level,
                            imp.module.as_deref(),
                        )
                    } else {
                        imp.module.clone()
                    };
                    let Some(base_mod) = base_mod else {
                        continue;
                    };

                    if imp.is_wildcard {
                        if !base_expr.contains('.') {
                            if let Some(paths) = module_to_all_paths.get(&base_mod) {
                                for p in paths {
                                    if state.contains_key(&(p.clone(), base_expr.clone())) {
                                        resolved_bases.push((p.clone(), base_expr.clone()));
                                    }
                                }
                            }
                            if imp.level == 0
                                && let Some(sib) =
                                    resolve_sibling_bare_module(rel, &base_mod, py_files)
                                && state.contains_key(&(sib.clone(), base_expr.clone()))
                            {
                                resolved_bases.push((sib, base_expr.clone()));
                            }
                        }
                        continue;
                    }

                    for orig_name in &imp.names {
                        let local_bounds: Vec<&str> = match imp.aliases.get(orig_name) {
                            Some(bounds) => bounds.iter().map(String::as_str).collect(),
                            None => vec![orig_name.as_str()],
                        };
                        for local_bound in local_bounds {
                            if base_expr == local_bound {
                                if let Some(paths) = module_to_all_paths.get(&base_mod) {
                                    for p in paths {
                                        if state.contains_key(&(p.clone(), orig_name.clone())) {
                                            resolved_bases.push((p.clone(), orig_name.clone()));
                                        }
                                    }
                                }
                                if imp.level == 0
                                    && let Some(sib) =
                                        resolve_sibling_bare_module(rel, &base_mod, py_files)
                                    && state.contains_key(&(sib.clone(), orig_name.clone()))
                                {
                                    resolved_bases.push((sib, orig_name.clone()));
                                }
                            } else if let Some(cls_tail) =
                                base_expr.strip_prefix(&format!("{local_bound}."))
                                && !cls_tail.contains('.')
                            {
                                let sub_mod = format!("{base_mod}.{orig_name}");
                                if let Some(paths) = module_to_all_paths.get(&sub_mod) {
                                    for p in paths {
                                        if state.contains_key(&(p.clone(), cls_tail.to_owned())) {
                                            resolved_bases.push((p.clone(), cls_tail.to_owned()));
                                        }
                                    }
                                }
                                if imp.level == 0
                                    && let Some(sib) =
                                        resolve_sibling_bare_module(rel, &sub_mod, py_files)
                                    && state.contains_key(&(sib.clone(), cls_tail.to_owned()))
                                {
                                    resolved_bases.push((sib, cls_tail.to_owned()));
                                }
                            }
                        }
                    }
                }
                // Also support TopLevelProvenance-recorded module aliases (`import tests.base as tb`)
                // when `base_expr` is `<alias>.<ClassName>`: check `parsed.top_level_runtime_imports`
                // and `module_to_all_paths` directly when `base_expr` matches `<mod>.<ClassName>`.
                if let Some((mod_prefix, cls_tail)) = base_expr.rsplit_once('.')
                    && let Some(paths) = module_to_all_paths.get(mod_prefix)
                {
                    for p in paths {
                        if state.contains_key(&(p.clone(), cls_tail.to_owned())) {
                            resolved_bases.push((p.clone(), cls_tail.to_owned()));
                        }
                    }
                }
            }
            resolved_bases.sort();
            resolved_bases.dedup();
            if !resolved_bases.is_empty() {
                base_edges.insert((rel.clone(), cls.name.clone()), resolved_bases);
            }
        }
    }

    if base_edges.is_empty() {
        return state.into_iter().map(|(k, v)| (k, v.ancestors)).collect();
    }

    loop {
        let mut changed_any = false;
        let keys: Vec<(String, String)> = base_edges.keys().cloned().collect();
        for key in keys {
            let Some(parents) = base_edges.get(&key) else {
                continue;
            };
            let mut updated = state[&key].clone();
            for parent_key in parents {
                let Some(parent_traits) = state.get(parent_key) else {
                    continue;
                };
                updated.is_unittest |= parent_traits.is_unittest;
                updated.is_bare_simple_testcase |= parent_traits.is_bare_simple_testcase;
                updated.is_django_testcase |= parent_traits.is_django_testcase
                    || (parent_traits.is_bare_simple_testcase && updated.enables_django_databases);
                updated
                    .markers
                    .extend(parent_traits.markers.iter().cloned());
                updated
                    .usefixtures
                    .extend(parent_traits.usefixtures.iter().cloned());
                updated
                    .ancestors
                    .extend(parent_traits.ancestors.iter().cloned());
            }
            if updated != state[&key] {
                state.insert(key, updated);
                changed_any = true;
            }
        }
        if !changed_any {
            break;
        }
    }

    for (rel, parsed) in py_files.iter_mut() {
        if parsed.classes.is_empty() {
            continue;
        }
        let mut promoted_any = false;
        for cls in &mut parsed.classes {
            let Some(resolved) = state.get(&(rel.clone(), cls.name.clone())) else {
                continue;
            };
            if resolved.is_django_testcase {
                parsed.uses_django_db_module = true;
            }
            if resolved.is_unittest && !cls.candidate_tests.is_empty() {
                let existing_nodeids: BTreeSet<String> =
                    parsed.tests.iter().map(|t| t.nodeid.clone()).collect();
                for cand in &cls.candidate_tests {
                    if !existing_nodeids.contains(&cand.nodeid) {
                        parsed.tests.push(cand.clone());
                        promoted_any = true;
                    }
                }
            }
        }
        if promoted_any {
            parsed.tests.sort_by(|a, b| a.nodeid.cmp(&b.nodeid));
        }

        for t in &mut parsed.tests {
            let Some(ref cls_name) = t.class_name else {
                continue;
            };
            let Some(resolved) = state.get(&(rel.clone(), cls_name.clone())) else {
                continue;
            };
            t.is_unittest_subclass |= resolved.is_unittest;
            for m in &resolved.markers {
                if !t.markers.contains(m) {
                    t.markers.push(m.clone());
                }
                if project.is_tainted_marker(m) {
                    let tag = format!("marker:{m}");
                    if !t.taint_reasons.contains(&tag) {
                        t.taint_reasons.push(tag);
                    }
                }
            }
            for uf in &resolved.usefixtures {
                if !t.fixture_params.contains(uf) {
                    t.fixture_params.push(uf.clone());
                }
                if project.tainted_fixtures.iter().any(|tf| tf == uf) {
                    let tag = format!("fixture:{uf}");
                    if !t.taint_reasons.contains(&tag) {
                        t.taint_reasons.push(tag);
                    }
                }
            }
            if resolved.is_django_testcase
                || t.markers.iter().any(|m| m == "django_db")
                || t.fixture_params
                    .iter()
                    .any(|p| DB_FIXTURES.contains(&p.as_str()))
            {
                t.uses_django_db = true;
                parsed.uses_django_db_module = true;
            }
            if t.fixture_params
                .iter()
                .any(|p| matches!(p.as_str(), "client" | "admin_client" | "rf" | "live_server"))
            {
                t.uses_django_client_or_url = true;
            }
            if t.fixture_params
                .iter()
                .any(|p| matches!(p.as_str(), "admin_client" | "admin_user"))
            {
                t.uses_django_admin = true;
            }
            t.markers.sort();
            t.taint_reasons.sort();
        }
    }

    state.into_iter().map(|(k, v)| (k, v.ancestors)).collect()
}

/// Fallback resolver for bare sibling/ancestor imports inside non-package directories
/// (e.g. `tests/test_a.py` executing `import helper` or `from helper import x` when `tests/`
/// has no `__init__.py`, which pytest puts on `sys.path` under `--import-mode=prepend`).
fn resolve_sibling_bare_module(
    rel: &str,
    dotted: &str,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> Option<String> {
    if dotted.is_empty() || dotted.starts_with('.') {
        return None;
    }
    let mod_rel = dotted.replace('.', "/");
    let mut cur = parent_dir(rel);
    while !cur.is_empty() {
        if !py_files.contains_key(&format!("{cur}/__init__.py")) {
            let file_cand = format!("{cur}/{mod_rel}.py");
            if py_files.contains_key(&file_cand) {
                return Some(file_cand);
            }
            let init_cand = format!("{cur}/{mod_rel}/__init__.py");
            if py_files.contains_key(&init_cand) {
                return Some(init_cand);
            }
        }
        cur = parent_dir(&cur);
    }
    None
}

/// Resolve an import into `(target_file, SymbolFilter)` pairs across all candidate paths
/// Propagate exported `reflective_returning_symbols` (e.g. `def get_reader(m, k): return getattr(m, k)`)
/// across cross-module imports, re-exports, and forwarding helpers, marking callers that invoke or
/// escape the returned attribute lookup with `uses_unresolvable_asset_io` and `call:reflect.dynamic_call`
/// (with exact per-symbol line spans for PEP 669 targeted `LINE` tracing).
fn propagate_cross_module_reflective_returning(
    py_files: &mut BTreeMap<String, ParsedPyFile>,
    module_to_all_paths: &BTreeMap<String, Vec<String>>,
    path_to_module: &BTreeMap<String, String>,
) {
    if !py_files
        .values()
        .any(|p| !p.reflective_returning_symbols.is_empty())
    {
        return;
    }

    struct ReflFromEdge {
        orig: String,
        base_fids: Vec<usize>,
        sub_fids: Vec<usize>,
    }

    #[derive(Default)]
    struct FileReflIndex {
        whole_top: HashMap<String, Vec<(String, Vec<usize>)>>,
        whole_all: HashMap<String, Vec<(String, Vec<usize>)>>,
        from_top: HashMap<String, Vec<ReflFromEdge>>,
        from_all: HashMap<String, Vec<ReflFromEdge>>,
        wc_top: Vec<usize>,
        wc_all: Vec<usize>,
    }

    type CallerHit = (String, Option<String>, u32, u32);
    type CallerHitsList = Vec<(String, Vec<CallerHit>)>;
    type GatedHitsList = Vec<(String, Vec<Option<String>>)>;
    type GuardedHitsList = Vec<(String, BTreeMap<u32, GuardedReflectiveReexport>)>;
    type NamedReexportMap = HashMap<String, Vec<(usize, Vec<String>)>>;
    type DottedReexportRule = (String, String, usize, Vec<String>);

    let num_files = py_files.len();
    let (caller_hits, gated_hits, guarded_hits): (CallerHitsList, GatedHitsList, GuardedHitsList) = {
        let rels: Vec<&str> = py_files.keys().map(String::as_str).collect();
        let files_vec: Vec<&ParsedPyFile> = py_files.values().collect();
        let rel_to_id: HashMap<&str, usize> =
            rels.iter().enumerate().map(|(i, &r)| (r, i)).collect();

        // Necessary condition for `resolve_sibling_bare_module` hits so dotted callees whose
        // leading segment never appears inside a non-package directory skip all filesystem path
        // formatting during callee resolution.
        let mut non_pkg_dir_cache: HashMap<String, bool> = HashMap::new();
        let mut non_pkg_bare_heads: HashSet<String> = HashSet::new();
        for &rel in &rels {
            let mut cur = parent_dir(rel);
            while !cur.is_empty() {
                let is_non_pkg = *non_pkg_dir_cache
                    .entry(cur.clone())
                    .or_insert_with(|| !py_files.contains_key(&format!("{cur}/__init__.py")));
                if is_non_pkg
                    && let Some(rest) = rel.strip_prefix(&cur).and_then(|s| s.strip_prefix('/'))
                {
                    let child = rest.split('/').next().unwrap_or("");
                    let head = child.strip_suffix(".py").unwrap_or(child);
                    if !head.is_empty() {
                        non_pkg_bare_heads.insert(head.to_owned());
                    }
                }
                cur = parent_dir(&cur);
            }
        }
        let mut has_submodule_prefix: HashSet<&str> = HashSet::new();
        for mod_name in module_to_all_paths.keys() {
            for (dot, _) in mod_name.match_indices('.') {
                has_submodule_prefix.insert(&mod_name[..dot]);
            }
        }

        let resolve_mod_ids = |caller_rel: &str, level: usize, mod_name: &str| -> Vec<usize> {
            if let Some(paths) = module_to_all_paths.get(mod_name) {
                return paths
                    .iter()
                    .filter_map(|p| rel_to_id.get(p.as_str()).copied())
                    .collect();
            }
            if level == 0 {
                let first_seg = mod_name.split('.').next().unwrap_or("");
                if non_pkg_bare_heads.contains(first_seg)
                    && let Some(sib) = resolve_sibling_bare_module(caller_rel, mod_name, py_files)
                    && let Some(&id) = rel_to_id.get(sib.as_str())
                {
                    return vec![id];
                }
            }
            Vec::new()
        };

        let mut indices: Vec<FileReflIndex> =
            (0..num_files).map(|_| FileReflIndex::default()).collect();
        let mut rev_reexports_wc: Vec<Vec<usize>> = vec![Vec::new(); num_files];
        let mut rev_reexports_named: Vec<NamedReexportMap> =
            (0..num_files).map(|_| HashMap::new()).collect();
        let mut rev_reexports_dotted: Vec<Vec<DottedReexportRule>> = vec![Vec::new(); num_files];
        let mut rev_top_adj: Vec<Vec<usize>> = vec![Vec::new(); num_files];

        for (fid, (&rel, &p)) in rels.iter().zip(files_vec.iter()).enumerate() {
            let current_mod = path_to_module.get(rel).map(String::as_str).unwrap_or("");
            let is_pkg_init = rel.ends_with("/__init__.py") || rel == "__init__.py";
            let idx = &mut indices[fid];
            for imp in &p.imports {
                if imp.is_whole_module {
                    for mod_name in &imp.names {
                        let target_ids = resolve_mod_ids(rel, 0, mod_name);
                        if target_ids.is_empty() {
                            continue;
                        }
                        if !imp.is_local {
                            for &tf in &target_ids {
                                rev_top_adj[tf].push(fid);
                            }
                        }
                        let bound_names: Vec<&str> = match imp.aliases.get(mod_name) {
                            Some(alias_list) if !alias_list.is_empty() => {
                                alias_list.iter().map(String::as_str).collect()
                            }
                            _ => vec![mod_name.as_str()],
                        };
                        for bound in bound_names {
                            let head = bound.split('.').next().unwrap_or(bound).to_owned();
                            if !imp.is_local {
                                idx.whole_top
                                    .entry(head.clone())
                                    .or_default()
                                    .push((bound.to_owned(), target_ids.clone()));
                            }
                            idx.whole_all
                                .entry(head)
                                .or_default()
                                .push((bound.to_owned(), target_ids.clone()));
                        }
                    }
                    continue;
                }
                let base_mod = if imp.level > 0 {
                    resolve_relative_module(
                        current_mod,
                        is_pkg_init,
                        imp.level,
                        imp.module.as_deref(),
                    )
                } else {
                    imp.module.clone()
                };
                let Some(ref base) = base_mod else {
                    continue;
                };
                let base_fids = resolve_mod_ids(rel, imp.level, base);
                if !imp.is_local && !base_fids.is_empty() {
                    for orig in &imp.names {
                        if orig == "*" {
                            for &tf in &base_fids {
                                rev_reexports_wc[tf].push(fid);
                            }
                        } else {
                            let bounds: Vec<String> = match imp.aliases.get(orig) {
                                Some(alias_list) if !alias_list.is_empty() => alias_list.clone(),
                                _ => vec![orig.clone()],
                            };
                            if orig.contains('.') {
                                let pref = format!("{orig}.");
                                for &tf in &base_fids {
                                    rev_reexports_dotted[tf].push((
                                        orig.clone(),
                                        pref.clone(),
                                        fid,
                                        bounds.clone(),
                                    ));
                                }
                            } else {
                                for &tf in &base_fids {
                                    rev_reexports_named[tf]
                                        .entry(orig.clone())
                                        .or_default()
                                        .push((fid, bounds.clone()));
                                }
                            }
                        }
                    }
                }
                for orig in &imp.names {
                    if orig == "*" {
                        if !base_fids.is_empty() {
                            if !imp.is_local {
                                for &tf in &base_fids {
                                    idx.wc_top.push(tf);
                                    rev_top_adj[tf].push(fid);
                                }
                            }
                            idx.wc_all.extend_from_slice(&base_fids);
                        }
                        continue;
                    }
                    let step_bounds: &[String] = match imp.aliases.get(orig) {
                        Some(alias_list) => alias_list.as_slice(),
                        None => std::slice::from_ref(orig),
                    };
                    if step_bounds.is_empty() {
                        continue;
                    }
                    let base_can_have_sub = has_submodule_prefix.contains(base.as_str())
                        || (imp.level == 0
                            && non_pkg_bare_heads.contains(base.split('.').next().unwrap_or("")));
                    let sub_fids = if base_can_have_sub {
                        let sub_mod = format!("{base}.{orig}");
                        resolve_mod_ids(rel, imp.level, &sub_mod)
                    } else {
                        Vec::new()
                    };
                    if base_fids.is_empty() && sub_fids.is_empty() {
                        continue;
                    }
                    if !imp.is_local {
                        for &tf in base_fids.iter().chain(sub_fids.iter()) {
                            rev_top_adj[tf].push(fid);
                        }
                    }
                    for b in step_bounds {
                        if !imp.is_local {
                            idx.from_top
                                .entry(b.clone())
                                .or_default()
                                .push(ReflFromEdge {
                                    orig: orig.clone(),
                                    base_fids: base_fids.clone(),
                                    sub_fids: sub_fids.clone(),
                                });
                        }
                        idx.from_all
                            .entry(b.clone())
                            .or_default()
                            .push(ReflFromEdge {
                                orig: orig.clone(),
                                base_fids: base_fids.clone(),
                                sub_fids: sub_fids.clone(),
                            });
                    }
                }
            }
            idx.wc_top.sort_unstable();
            idx.wc_top.dedup();
            idx.wc_all.sort_unstable();
            idx.wc_all.dedup();
        }
        for adj in &mut rev_top_adj {
            adj.sort_unstable();
            adj.dedup();
        }
        for wcs in &mut rev_reexports_wc {
            wcs.sort_unstable();
            wcs.dedup();
        }

        // Precompute reflexive-transitive top-level wildcard closure (`from mod import *`)
        // per file that actually contains a top-level wildcard import.
        let mut wc_closure_top: Vec<Vec<usize>> = vec![Vec::new(); num_files];
        let mut wc_seen_epoch = vec![0u32; num_files];
        let mut wc_epoch = 0u32;
        let mut wc_stack: Vec<usize> = Vec::new();
        for fid in 0..num_files {
            if indices[fid].wc_top.is_empty() {
                continue;
            }
            wc_epoch = wc_epoch.wrapping_add(1);
            wc_seen_epoch[fid] = wc_epoch;
            wc_stack.clear();
            wc_stack.push(fid);
            let mut closure = vec![fid];
            while let Some(u) = wc_stack.pop() {
                for &w in &indices[u].wc_top {
                    if wc_seen_epoch[w] != wc_epoch {
                        wc_seen_epoch[w] = wc_epoch;
                        closure.push(w);
                        wc_stack.push(w);
                    }
                }
            }
            wc_closure_top[fid] = closure;
        }

        let mut refl_exports: Vec<HashSet<String>> =
            (0..num_files).map(|_| HashSet::new()).collect();
        let mut reexport_q: Vec<(usize, String)> = Vec::new();
        for (fid, &p) in files_vec.iter().enumerate() {
            for sym in &p.reflective_returning_symbols {
                if refl_exports[fid].insert(sym.clone()) {
                    reexport_q.push((fid, sym.clone()));
                }
            }
        }

        let mut pending_fwds: Vec<(usize, &str, &BTreeSet<String>)> = Vec::new();
        for (fid, &p) in files_vec.iter().enumerate() {
            for (sym, fwds) in &p.forwarded_return_callees {
                if !fwds.is_empty() && !refl_exports[fid].contains(sym.as_str()) {
                    pending_fwds.push((fid, sym.as_str(), fwds));
                }
            }
        }

        let mut can_reach_refl = vec![false; num_files];
        let mut rev_q: Vec<usize> = Vec::new();
        let mut bfs_visited: HashSet<(usize, String)> = HashSet::new();
        let mut bfs_worklist: Vec<(usize, String)> = Vec::new();

        let callee_hits_refl = |caller_fid: usize,
                                callee: &str,
                                refl_exports: &[HashSet<String>],
                                can_reach_refl: &[bool],
                                visited: &mut HashSet<(usize, String)>,
                                worklist: &mut Vec<(usize, String)>|
         -> bool {
            visited.clear();
            worklist.clear();
            let (head, tail) = match callee.split_once('.') {
                Some((h, t)) => (h, Some(t)),
                None => (callee, None),
            };
            let caller_rel = rels[caller_fid];
            let caller_idx = &indices[caller_fid];

            let mut push_cand = |tf: usize, sym: &str| -> bool {
                if !can_reach_refl[tf] {
                    return false;
                }
                if refl_exports[tf].contains(sym) {
                    return true;
                }
                let owned = sym.to_owned();
                if visited.insert((tf, owned.clone())) {
                    worklist.push((tf, owned));
                }
                false
            };

            if tail.is_some() {
                // Direct dotted module prefix (`helpers.get_reader`, `pkg.helpers.Cls.get_reader`).
                let allow_sib = non_pkg_bare_heads.contains(head);
                for (dot, _) in callee.rmatch_indices('.') {
                    let mod_cand = &callee[..dot];
                    let sym_cand = &callee[dot + 1..];
                    if let Some(paths) = module_to_all_paths.get(mod_cand) {
                        for p in paths {
                            if let Some(&tf) = rel_to_id.get(p.as_str())
                                && push_cand(tf, sym_cand)
                            {
                                return true;
                            }
                        }
                    } else if allow_sib
                        && let Some(sib) =
                            resolve_sibling_bare_module(caller_rel, mod_cand, py_files)
                        && let Some(&tf) = rel_to_id.get(sib.as_str())
                        && push_cand(tf, sym_cand)
                    {
                        return true;
                    }
                }
                if let Some(wlist) = caller_idx.whole_all.get(head) {
                    for (bound, tfs) in wlist {
                        if let Some(rest) = callee
                            .strip_prefix(bound.as_str())
                            .and_then(|s| s.strip_prefix('.'))
                        {
                            for &tf in tfs {
                                if push_cand(tf, rest) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
            if let Some(flist) = caller_idx.from_all.get(head) {
                for edge in flist {
                    if let Some(t) = tail {
                        for &tf in &edge.sub_fids {
                            if push_cand(tf, t) {
                                return true;
                            }
                        }
                    }
                    if edge.base_fids.iter().any(|&tf| can_reach_refl[tf]) {
                        match tail {
                            Some(t) => {
                                let sym_name = format!("{}.{t}", edge.orig);
                                for &tf in &edge.base_fids {
                                    if push_cand(tf, &sym_name) {
                                        return true;
                                    }
                                }
                            }
                            None => {
                                for &tf in &edge.base_fids {
                                    if push_cand(tf, &edge.orig) {
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for &wf in &caller_idx.wc_all {
                if push_cand(wf, callee) {
                    return true;
                }
            }

            while let Some((cur_fid, cur_sym)) = worklist.pop() {
                let (cur_head, cur_tail) = match cur_sym.split_once('.') {
                    Some((h, t)) => (h, Some(t)),
                    None => (cur_sym.as_str(), None),
                };
                let single = [cur_fid];
                let expanded = if wc_closure_top[cur_fid].is_empty() {
                    &single[..]
                } else {
                    wc_closure_top[cur_fid].as_slice()
                };
                for &w in expanded {
                    if !can_reach_refl[w] {
                        continue;
                    }
                    if refl_exports[w].contains(cur_sym.as_str()) {
                        return true;
                    }
                    let w_idx = &indices[w];
                    let w_whole = cur_tail.and_then(|_| w_idx.whole_top.get(cur_head));
                    let w_from = w_idx.from_top.get(cur_head);
                    if w_whole.is_none() && w_from.is_none() {
                        continue;
                    }
                    if w != cur_fid && !visited.insert((w, cur_sym.clone())) {
                        continue;
                    }
                    if let Some(wlist) = w_whole {
                        for (bound, tfs) in wlist {
                            if let Some(rest) = cur_sym
                                .strip_prefix(bound.as_str())
                                .and_then(|s| s.strip_prefix('.'))
                            {
                                for &tf in tfs {
                                    if !can_reach_refl[tf] {
                                        continue;
                                    }
                                    if refl_exports[tf].contains(rest) {
                                        return true;
                                    }
                                    let owned = rest.to_owned();
                                    if visited.insert((tf, owned.clone())) {
                                        worklist.push((tf, owned));
                                    }
                                }
                            }
                        }
                    }
                    if let Some(flist) = w_from {
                        for edge in flist {
                            if let Some(t) = cur_tail {
                                for &tf in &edge.sub_fids {
                                    if !can_reach_refl[tf] {
                                        continue;
                                    }
                                    if refl_exports[tf].contains(t) {
                                        return true;
                                    }
                                    let owned = t.to_owned();
                                    if visited.insert((tf, owned.clone())) {
                                        worklist.push((tf, owned));
                                    }
                                }
                            }
                            if edge.base_fids.iter().any(|&tf| can_reach_refl[tf]) {
                                match cur_tail {
                                    Some(t) => {
                                        let sym_name = format!("{}.{t}", edge.orig);
                                        for &tf in &edge.base_fids {
                                            if !can_reach_refl[tf] {
                                                continue;
                                            }
                                            if refl_exports[tf].contains(sym_name.as_str()) {
                                                return true;
                                            }
                                            if visited.insert((tf, sym_name.clone())) {
                                                worklist.push((tf, sym_name.clone()));
                                            }
                                        }
                                    }
                                    None => {
                                        for &tf in &edge.base_fids {
                                            if !can_reach_refl[tf] {
                                                continue;
                                            }
                                            if refl_exports[tf].contains(edge.orig.as_str()) {
                                                return true;
                                            }
                                            if visited.insert((tf, edge.orig.clone())) {
                                                worklist.push((tf, edge.orig.clone()));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            false
        };

        // Fixed-point over direct re-exports (`from helpers import get_reader [as gr]`) via
        // reverse worklist and forwarding helpers (`def wrap(m, k): return get_reader(m, k)`).
        let mut round_cache: HashMap<(usize, &str), bool> = HashMap::new();
        loop {
            while let Some((tgt_fid, sym)) = reexport_q.pop() {
                for &caller_fid in &rev_reexports_wc[tgt_fid] {
                    if refl_exports[caller_fid].insert(sym.clone()) {
                        reexport_q.push((caller_fid, sym.clone()));
                    }
                }
                let (sym_head, sym_rest) = match sym.split_once('.') {
                    Some((h, r)) => (h, Some(r)),
                    None => (sym.as_str(), None),
                };
                if let Some(rules) = rev_reexports_named[tgt_fid].get(sym_head) {
                    for (caller_fid, bounds) in rules {
                        for b in bounds {
                            let exported = match sym_rest {
                                Some(r) => format!("{b}.{r}"),
                                None => b.clone(),
                            };
                            if refl_exports[*caller_fid].insert(exported.clone()) {
                                reexport_q.push((*caller_fid, exported));
                            }
                        }
                    }
                }
                for (orig, pref, caller_fid, bounds) in &rev_reexports_dotted[tgt_fid] {
                    let rem = if &sym == orig {
                        Some("")
                    } else {
                        sym.strip_prefix(pref.as_str())
                    };
                    if let Some(rest) = rem {
                        for b in bounds {
                            let exported = if rest.is_empty() {
                                b.clone()
                            } else {
                                format!("{b}.{rest}")
                            };
                            if refl_exports[*caller_fid].insert(exported.clone()) {
                                reexport_q.push((*caller_fid, exported));
                            }
                        }
                    }
                }
            }

            can_reach_refl.fill(false);
            rev_q.clear();
            for (fid, exps) in refl_exports.iter().enumerate() {
                if !exps.is_empty() {
                    can_reach_refl[fid] = true;
                    rev_q.push(fid);
                }
            }
            while let Some(u) = rev_q.pop() {
                for &caller_fid in &rev_top_adj[u] {
                    if !can_reach_refl[caller_fid] {
                        can_reach_refl[caller_fid] = true;
                        rev_q.push(caller_fid);
                    }
                }
            }

            if pending_fwds.is_empty() {
                break;
            }
            round_cache.clear();
            let mut new_fwds: Vec<(usize, String)> = Vec::new();
            pending_fwds.retain(|&(fid, sym, fwds)| {
                if refl_exports[fid].contains(sym) {
                    return false;
                }
                let hits = fwds.iter().any(|callee| {
                    *round_cache
                        .entry((fid, callee.as_str()))
                        .or_insert_with(|| {
                            callee_hits_refl(
                                fid,
                                callee.as_str(),
                                &refl_exports,
                                &can_reach_refl,
                                &mut bfs_visited,
                                &mut bfs_worklist,
                            )
                        })
                });
                if hits {
                    new_fwds.push((fid, sym.to_owned()));
                    false
                } else {
                    true
                }
            });
            if new_fwds.is_empty() {
                break;
            }
            for (fid, sym) in new_fwds {
                if refl_exports[fid].insert(sym.clone()) {
                    reexport_q.push((fid, sym));
                }
            }
        }

        let any_bare_os_in_repo = files_vec.iter().any(|p| p.has_bare_os_escape);
        let guarded_reexport = |fid: usize, line: u32, callee: &str| {
            let assignment = files_vec[fid].module_attribute_bindings.get(&line)?;
            let idx = &indices[fid];
            let receiver = assignment.module.as_str();
            let provider = match (idx.whole_top.get(receiver), idx.from_top.get(receiver)) {
                (Some(whole), None) => {
                    let [(bound, targets)] = whole.as_slice() else {
                        return None;
                    };
                    let [provider] = targets.as_slice() else {
                        return None;
                    };
                    if bound != receiver {
                        return None;
                    }
                    *provider
                }
                (None, Some(from)) => {
                    let [edge] = from.as_slice() else {
                        return None;
                    };
                    let [provider] = edge.sub_fids.as_slice() else {
                        return None;
                    };
                    *provider
                }
                _ => return None,
            };
            // The worker can attest a local function's exact code identity. A
            // forwarded return or an unresolved external callable has no such
            // runtime identity in this plan.
            if !files_vec[provider]
                .reflective_returning_symbols
                .contains(&assignment.member)
            {
                return None;
            }
            let provider_file = rels[provider].to_owned();
            let provider_module = path_to_module.get(&provider_file)?.clone();
            if callee != format!("{receiver}.{}", assignment.member)
                && callee != format!("{provider_module}.{}", assignment.member)
            {
                return None;
            }
            Some(GuardedReflectiveReexport {
                assignment: assignment.clone(),
                owner_module: path_to_module.get(rels[fid])?.clone(),
                provider_file,
                provider_module,
            })
        };
        let mut caller_hits: Vec<(String, Vec<CallerHit>)> = Vec::new();
        let mut gated_hits: Vec<(String, Vec<Option<String>>)> = Vec::new();
        let mut guarded_hits = Vec::new();
        let mut file_callee_cache: HashMap<&str, bool> = HashMap::new();
        for (fid, (&rel, &p)) in rels.iter().zip(files_vec.iter()).enumerate() {
            if p.invoked_return_callees.is_empty() {
                continue;
            }
            file_callee_cache.clear();
            let mut hits = Vec::new();
            let mut ghits = Vec::new();
            let mut guards = BTreeMap::new();
            for (callee, sym, sline, eline, requires_bare_os) in &p.invoked_return_callees {
                if *requires_bare_os && !any_bare_os_in_repo {
                    continue;
                }
                let matched = *file_callee_cache.entry(callee.as_str()).or_insert_with(|| {
                    callee_hits_refl(
                        fid,
                        callee.as_str(),
                        &refl_exports,
                        &can_reach_refl,
                        &mut bfs_visited,
                        &mut bfs_worklist,
                    )
                });
                if matched {
                    if *requires_bare_os && !p.has_bare_os_escape {
                        if sym.is_none()
                            && sline == eline
                            && let Some(guard) = guarded_reexport(fid, *sline, callee)
                        {
                            guards.insert(*sline, guard);
                        } else {
                            ghits.push(sym.clone());
                        }
                    } else {
                        hits.push((callee.clone(), sym.clone(), *sline, *eline));
                    }
                }
            }
            if !hits.is_empty() {
                caller_hits.push((rel.to_owned(), hits));
            }
            if !ghits.is_empty() {
                gated_hits.push((rel.to_owned(), ghits));
            }
            if !guards.is_empty() {
                guarded_hits.push((rel.to_owned(), guards));
            }
        }
        (caller_hits, gated_hits, guarded_hits)
    };
    for (rel, syms) in gated_hits {
        if let Some(p) = py_files.get_mut(&rel) {
            for sym_opt in syms {
                if let Some(sym) = sym_opt {
                    p.fn_escaped_dyn_reflect.insert(sym.clone());
                    p.dataclass_field_read_lines.remove(&sym);
                    p.symbol_escaped_dyn_reflect.insert(sym);
                } else {
                    p.top_level_escaped_dyn_reflect = true;
                    p.module_escaped_dyn_reflect = true;
                }
            }
        }
    }
    for (rel, guards) in guarded_hits {
        if let Some(p) = py_files.get_mut(&rel) {
            p.guarded_reflective_reexports = guards;
        }
    }

    let dyn_tag = "call:reflect.dynamic_call";
    for (rel, hits) in caller_hits {
        let Some(p) = py_files.get_mut(&rel) else {
            continue;
        };
        p.uses_unresolvable_asset_io = true;
        p.uses_unresolvable_content_asset_io = true;
        let mut mod_tainted = false;
        let mut tainted_syms: BTreeSet<String> = BTreeSet::new();
        for (callee, sym_opt, sline, eline) in hits {
            let reason = format!("reflected_io:cross_module_helper({callee})");
            if !p.dynamic_import_reasons.contains(&reason) {
                p.dynamic_import_reasons.push(reason);
            }
            if let Some(sym) = sym_opt {
                p.fn_dynamic_sites
                    .entry(sym.clone())
                    .and_modify(|m| *m |= DYN_MASK_CONTENT_IO)
                    .or_insert(DYN_MASK_CONTENT_IO);
                // Keep static/untraced reachability fail-closed at module level because this pass
                // runs after `promote_eager_dynamic` and `sym` may be eager, non-lazy decorated,
                // a hook, or an eager class (`+symbols` verified traces still discharge via
                // `fn_dynamic_sites` above).
                p.module_content_asset_io = true;
                tainted_syms.insert(sym.clone());
                if let Some(sdef) = p.symbols.get_mut(&sym) {
                    if !sdef.taint_reasons.iter().any(|r| r == dyn_tag) {
                        sdef.taint_reasons.push(dyn_tag.to_owned());
                        sdef.taint_reasons.sort();
                    }
                } else {
                    let entry = p
                        .conditional_symbol_taint_reasons
                        .entry(sym.clone())
                        .or_default();
                    if !entry.iter().any(|r| r == dyn_tag) {
                        entry.push(dyn_tag.to_owned());
                        entry.sort();
                    }
                }
                // The parser's method attribution predates this extra site.
                p.class_reflect_methods.remove(&sym);
                if !p.symbol_reflect_lines_incomplete.contains(&sym) {
                    let spans = p.symbol_reflect_lines.entry(sym).or_default();
                    spans.push((sline, eline));
                    let merged = crate::parser::merge_line_spans(std::mem::take(spans));
                    *spans = merged;
                }
            } else {
                mod_tainted = true;
                p.module_content_asset_io = true;
                p.top_level_dynamic_mask |= DYN_MASK_CONTENT_IO;
                if !p.module_taint_reasons.iter().any(|r| r == dyn_tag) {
                    p.module_taint_reasons.push(dyn_tag.to_owned());
                    p.module_taint_reasons.sort();
                }
            }
        }
        p.dynamic_import_reasons.sort();
        // Propagate into TestNodes & FixtureDefs in the same file matching the tainted symbols
        // (or all of them when tainted at module top level).
        let reaches_tainted = |seeds: &BTreeSet<String>,
                               p_syms: &BTreeMap<String, crate::parser::SymbolDef>|
         -> bool {
            let mut seen = seeds.clone();
            let mut q: VecDeque<String> = seeds.iter().cloned().collect();
            while let Some(cur) = q.pop_front() {
                if tainted_syms.contains(&cur) {
                    return true;
                }
                if let Some(sd) = p_syms.get(&cur) {
                    for next in &sd.taint_referenced_names {
                        if seen.insert(next.clone()) {
                            q.push_back(next.clone());
                        }
                    }
                }
            }
            false
        };
        let syms_snap = &p.symbols;
        for t in &mut p.tests {
            let root = t.class_name.as_deref().unwrap_or(&t.symbol_name).to_owned();
            if (mod_tainted || reaches_tainted(&BTreeSet::from([root]), syms_snap))
                && !t.taint_reasons.iter().any(|r| r == dyn_tag)
            {
                t.taint_reasons.push(dyn_tag.to_owned());
                t.taint_reasons.sort();
            }
        }
        for cls in &mut p.classes {
            for t in &mut cls.candidate_tests {
                let root = t.class_name.as_deref().unwrap_or(&t.symbol_name).to_owned();
                if (mod_tainted || reaches_tainted(&BTreeSet::from([root]), syms_snap))
                    && !t.taint_reasons.iter().any(|r| r == dyn_tag)
                {
                    t.taint_reasons.push(dyn_tag.to_owned());
                    t.taint_reasons.sort();
                }
            }
        }
        for fx in &mut p.fixtures {
            let mut seeds = fx.referenced_names.clone();
            seeds.insert(fx.def_symbol_name().to_owned());
            if (mod_tainted || reaches_tainted(&seeds, syms_snap))
                && !fx.taint_reasons.iter().any(|r| r == dyn_tag)
            {
                fx.taint_reasons.push(dyn_tag.to_owned());
                fx.taint_reasons.sort();
            }
        }
    }
}

/// (preserving primary source-root resolution while wiring colliding shadowed paths fail-closed).
fn resolve_import_targets_with_symbols(
    imp: &crate::parser::ImportRef,
    rel: &str,
    current_mod: &str,
    is_pkg_init: bool,
    module_to_all_paths: &BTreeMap<String, Vec<String>>,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> Vec<(String, SymbolFilter)> {
    let mut map: BTreeMap<String, SymbolFilter> = BTreeMap::new();
    let mut record = |path: String, filter: SymbolFilter| {
        map.entry(path)
            .and_modify(|e| e.merge(filter.clone()))
            .or_insert(filter);
    };
    let resolve_mod = |m: &str| -> Vec<String> {
        if let Some(paths) = module_to_all_paths.get(m) {
            return paths.clone();
        }
        if imp.level == 0
            && let Some(sib) = resolve_sibling_bare_module(rel, m, py_files)
        {
            return vec![sib];
        }
        Vec::new()
    };

    let base_mod = if imp.level > 0 {
        resolve_relative_module(current_mod, is_pkg_init, imp.level, imp.module.as_deref())
    } else {
        imp.module.clone()
    };

    if let Some(ref base) = base_mod {
        // `from base import name1, name2`
        let mut non_submodule_names = BTreeSet::new();
        for name in &imp.names {
            if name == "*" {
                for p in resolve_mod(base) {
                    if let Some(pkg_dir) = p.strip_suffix("/__init__.py") {
                        let dir_prefix = format!("{pkg_dir}/");
                        for child in py_files.keys() {
                            if let Some(rest) = child.strip_prefix(&dir_prefix)
                                && (!rest.contains('/') || rest.ends_with("/__init__.py"))
                                && rest.matches('/').count() <= 1
                            {
                                record(child.clone(), SymbolFilter::All);
                            }
                        }
                    }
                    record(p, SymbolFilter::All);
                }
                let prefix = format!("{base}.");
                for (m, paths) in module_to_all_paths {
                    if m.starts_with(&prefix) && !m[prefix.len()..].contains('.') {
                        for p in paths {
                            record(p.clone(), SymbolFilter::All);
                        }
                    }
                }
            } else {
                let candidate = format!("{base}.{name}");
                let sub_paths = resolve_mod(&candidate);
                if !sub_paths.is_empty() {
                    // Importing a submodule (`from pkg import submod`): whole submodule imported
                    for sub_path in sub_paths {
                        record(sub_path, SymbolFilter::All);
                    }
                } else {
                    non_submodule_names.insert(name.clone());
                }
            }
        }
        for p in resolve_mod(base) {
            if imp.is_whole_module || imp.is_wildcard {
                record(p, SymbolFilter::All);
            } else if !non_submodule_names.is_empty() {
                record(p, SymbolFilter::Named(non_submodule_names.clone()));
            } else {
                // Only submodules imported from package `base`: only executes `base/__init__.py` preamble.
                record(p, SymbolFilter::PreambleOnly);
            }
        }
    } else if imp.level == 0 {
        for name in &imp.names {
            for p in resolve_mod(name) {
                record(p, SymbolFilter::All);
            }
        }
    }

    map.into_iter().collect()
}

fn resolve_relative_module(
    current_mod: &str,
    is_pkg_init: bool,
    level: usize,
    sub_module: Option<&str>,
) -> Option<String> {
    if current_mod.is_empty() {
        return sub_module.map(ToOwned::to_owned);
    }
    let mut parts: Vec<&str> = current_mod.split('.').collect();
    let pops = if is_pkg_init {
        level.saturating_sub(1)
    } else {
        level
    };
    if pops > parts.len() {
        return None;
    }
    parts.truncate(parts.len() - pops);
    if let Some(sub) = sub_module
        && !sub.is_empty()
    {
        parts.extend(sub.split('.'));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    }
}

fn resolve_all_dotted_modules(
    dotted: &str,
    rel: &str,
    module_to_all_paths: &BTreeMap<String, Vec<String>>,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> Vec<String> {
    if let Some(paths) = module_to_all_paths.get(dotted) {
        return paths.clone();
    }
    resolve_sibling_bare_module(rel, dotted, py_files)
        .into_iter()
        .collect()
}

/// Strict full-path resolver for bare dotted string literals:
/// ONLY matches when the ENTIRE dotted string resolves to:
/// 1. An exact module in `module_to_all_paths` (`SymbolFilter::All`), OR
/// 2. `<exact_module>.<existing_defined_symbol>` (`SymbolFilter::Named({sym})`), OR
/// 3. `<exact_module>.<runtime_bound_module_attr>` (`SymbolFilter::All`, e.g. `app = Flask(__name__)`), OR
/// 4. `<exact_module>.<existing_Class_or_runtime_obj>.<attr>`.
///
/// Never strips unknown suffixes to match a parent package!
fn is_valid_attr_ident(seg: &str) -> bool {
    let mut chars = seg.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn resolve_bare_dotted_module_strict(
    dotted: &str,
    module_to_all_paths: &BTreeMap<String, Vec<String>>,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> Vec<(String, SymbolFilter)> {
    let s = dotted.trim();
    if let Some(paths) = module_to_all_paths.get(s) {
        return paths
            .iter()
            .map(|p| (p.clone(), SymbolFilter::All))
            .collect();
    }
    let mut out = Vec::new();
    if let Some((mod_part, sym_part)) = s.rsplit_once('.') {
        if let Some(paths) = module_to_all_paths.get(mod_part) {
            for p in paths {
                if let Some(parsed) = py_files.get(p) {
                    if parsed.parse_fallback {
                        if is_valid_attr_ident(sym_part) {
                            out.push((p.clone(), SymbolFilter::All));
                        }
                    } else if parsed.symbols.contains_key(sym_part) {
                        out.push((
                            p.clone(),
                            SymbolFilter::Named(BTreeSet::from([sym_part.to_string()])),
                        ));
                    } else if parsed.module_bound_names.contains(sym_part)
                        || (is_valid_attr_ident(sym_part)
                            && parsed.imports.iter().any(|imp| imp.is_wildcard))
                    {
                        out.push((p.clone(), SymbolFilter::All));
                    }
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
        // Check `<exact_module>.<existing_Class_or_runtime_obj>.<method_or_attr>`
        if let Some((mod2, cls_part)) = mod_part.rsplit_once('.')
            && let Some(paths) = module_to_all_paths.get(mod2)
        {
            for p in paths {
                if let Some(parsed) = py_files.get(p) {
                    if parsed.parse_fallback {
                        if is_valid_attr_ident(cls_part) && is_valid_attr_ident(sym_part) {
                            out.push((p.clone(), SymbolFilter::All));
                        }
                    } else if parsed
                        .symbols
                        .get(cls_part)
                        .is_some_and(|d| d.kind == SymbolKind::Class)
                    {
                        out.push((
                            p.clone(),
                            SymbolFilter::Named(BTreeSet::from([cls_part.to_string()])),
                        ));
                    } else if (!parsed.symbols.contains_key(cls_part)
                        && parsed.module_bound_names.contains(cls_part))
                        || (is_valid_attr_ident(cls_part)
                            && is_valid_attr_ident(sym_part)
                            && parsed.imports.iter().any(|imp| imp.is_wildcard))
                    {
                        out.push((p.clone(), SymbolFilter::All));
                    }
                }
            }
        }
    }
    out
}

/// Resolver for explicit dynamic import, mock/patch, and config call sites
/// (`importlib.import_module`, `unittest.mock.patch`, `monkeypatch.setattr`,
/// `werkzeug.utils.import_string`, Flask `app.config.from_object`, `__import__`).
///
/// Supports:
/// - Relative `import_module(".ext")` (resolved against `current_mod` / `is_pkg_init`)
/// - Colon syntax (`"app.views:index"`, `"app.views:MyCls.method"`)
/// - 1-segment modules (`"wsgi"`, `"flatmod"`) and sibling bare test helpers (`"helper.fetch"`)
/// - Dotted `<module>.<attr>` with `SymbolFilter::Named` when the top attribute is a known symbol
fn resolve_explicit_module_ref(
    raw: &str,
    rel: &str,
    current_mod: &str,
    is_pkg_init: bool,
    module_to_all_paths: &BTreeMap<String, Vec<String>>,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> Vec<(String, SymbolFilter)> {
    let s = raw.trim();
    if s.is_empty() {
        return Vec::new();
    }
    let filter_for_attr = |p: &str, top_attr: &str| -> SymbolFilter {
        if !top_attr.is_empty()
            && py_files.get(p).is_some_and(|parsed| {
                !parsed.parse_fallback && parsed.symbols.contains_key(top_attr)
            })
        {
            SymbolFilter::Named(BTreeSet::from([top_attr.to_string()]))
        } else {
            SymbolFilter::All
        }
    };

    // Relative spec (from `import_module(".ext")` without literal `package=`)
    if s.starts_with('.') {
        let level = s.bytes().take_while(|&b| b == b'.').count();
        let rest = &s[level..];
        let sub = if rest.is_empty() { None } else { Some(rest) };
        let Some(resolved) = resolve_relative_module(current_mod, is_pkg_init, level, sub) else {
            return Vec::new();
        };
        return module_to_all_paths
            .get(&resolved)
            .map(|paths| {
                paths
                    .iter()
                    .map(|p| (p.clone(), SymbolFilter::All))
                    .collect()
            })
            .unwrap_or_default();
    }

    // Colon syntax: `pkg.mod:attr` or `pkg.mod:Cls.meth` (also resolves nested submodules
    // such as `sys.modules["pkg"].submod.calc()` -> `pkg:submod.calc` -> `pkg/submod.py`).
    if let Some((mod_part, attr_part)) = s.split_once(':') {
        let mod_trimmed = mod_part.trim();
        let attr_trimmed = attr_part.trim();
        let segs: Vec<&str> = attr_trimmed
            .split('.')
            .filter(|seg| !seg.is_empty())
            .collect();
        let top_attr = segs.first().copied().unwrap_or("");
        let mut out = Vec::new();
        if let Some(paths) = module_to_all_paths.get(mod_trimmed) {
            out.extend(
                paths
                    .iter()
                    .map(|p| (p.clone(), filter_for_attr(p, top_attr))),
            );
        } else if let Some(sib) = resolve_sibling_bare_module(rel, mod_trimmed, py_files) {
            let f = filter_for_attr(&sib, top_attr);
            out.push((sib, f));
        }
        let mut sub_mod = mod_trimmed.to_owned();
        for (idx, seg) in segs.iter().enumerate() {
            sub_mod.push('.');
            sub_mod.push_str(seg);
            if let Some(sub_paths) = module_to_all_paths.get(&sub_mod) {
                let next_attr = segs.get(idx + 1).copied().unwrap_or("");
                for p in sub_paths {
                    let filter = if next_attr.is_empty() {
                        SymbolFilter::All
                    } else {
                        filter_for_attr(p, next_attr)
                    };
                    out.push((p.clone(), filter));
                }
            }
        }
        return out;
    }

    // Exact full module match (handles 1-segment `"wsgi"` and dotted `"app.ext"`).
    if let Some(paths) = module_to_all_paths.get(s) {
        return paths
            .iter()
            .map(|p| (p.clone(), SymbolFilter::All))
            .collect();
    }
    if let Some(sib) = resolve_sibling_bare_module(rel, s, py_files) {
        return vec![(sib, SymbolFilter::All)];
    }

    // Right-to-left split to separate `<module>` from `<attr(.subattr)*>` in explicit call sites
    // (e.g. `mock.patch("app.services.billing.charge")` or `mock.patch("helper.fetch")`).
    let mut split_at = s.len();
    while let Some(idx) = s[..split_at].rfind('.') {
        let mod_prefix = &s[..idx];
        let attr_tail = &s[idx + 1..];
        let top_attr = attr_tail.split('.').next().unwrap_or("");
        if let Some(paths) = module_to_all_paths.get(mod_prefix) {
            return paths
                .iter()
                .map(|p| (p.clone(), filter_for_attr(p, top_attr)))
                .collect();
        }
        if let Some(sib) = resolve_sibling_bare_module(rel, mod_prefix, py_files) {
            let f = filter_for_attr(&sib, top_attr);
            return vec![(sib, f)];
        }
        split_at = idx;
    }
    Vec::new()
}

/// Resolve a package identifier referenced by `pkgutil.iter_modules(pkg.__path__)` against
/// `module_to_path` directly or via the file's imports (e.g. `from mypkg import plugins`).
fn resolve_pkgutil_package_name(
    raw_pkg: &str,
    parsed: &ParsedPyFile,
    module_to_path: &BTreeMap<String, String>,
) -> Option<String> {
    let has_pkg = |name: &str| -> bool {
        if module_to_path.contains_key(name) {
            return true;
        }
        let pref = format!("{name}.");
        module_to_path
            .range(pref.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&pref))
    };
    if has_pkg(raw_pkg) {
        return Some(raw_pkg.to_string());
    }
    for imp in &parsed.imports {
        if let Some(ref base) = imp.module
            && imp.names.iter().any(|n| n == raw_pkg)
        {
            let candidate = format!("{base}.{raw_pkg}");
            if has_pkg(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Resolve a local import or explicit module reference recorded inside a `conftest.py` fixture
/// body (`from . import helper`, `from app import submod`, `import sibling_mod`, or
/// `importlib.import_module("app.ext")` / `"app.views:index"`).
fn fixture_local_target_filter(
    raw: &str,
    target_path: &str,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> SymbolFilter {
    if let Some((_, attr_part)) = raw.trim().split_once(':') {
        let top_attr = attr_part.trim().split('.').next().unwrap_or("");
        if !top_attr.is_empty()
            && py_files.get(target_path).is_some_and(|p| {
                !p.parse_fallback
                    && !p.defines_module_getattr
                    && !p.uses_unresolved_namespace
                    && p.symbols.contains_key(top_attr)
            })
        {
            return SymbolFilter::Named(BTreeSet::from([top_attr.to_string()]));
        }
    }
    SymbolFilter::All
}

fn resolve_fixture_local_target(
    raw: &str,
    cf_path: &str,
    cf_mod: &str,
    module_to_all_paths: &BTreeMap<String, Vec<String>>,
    py_files: &BTreeMap<String, ParsedPyFile>,
) -> Vec<String> {
    let s = raw.trim();
    if s.is_empty() {
        return Vec::new();
    }
    let mod_part = s.split(':').next().unwrap_or(s).trim();
    if mod_part.is_empty() {
        return Vec::new();
    }

    // Relative import inside `conftest.py` fixture (e.g. `.db_helper`, `..shared.util`).
    if mod_part.starts_with('.') {
        let level = mod_part.bytes().take_while(|&b| b == b'.').count();
        let rest = &mod_part[level..];
        let sub = if rest.is_empty() { None } else { Some(rest) };
        let Some(resolved) = resolve_relative_module(cf_mod, false, level, sub) else {
            return Vec::new();
        };
        let mut cur = resolved.as_str();
        loop {
            if let Some(paths) = module_to_all_paths.get(cur) {
                return paths.clone();
            }
            let Some(idx) = cur.rfind('.') else {
                return Vec::new();
            };
            cur = &cur[..idx];
        }
    }

    let mut cur = mod_part;
    loop {
        if let Some(paths) = module_to_all_paths.get(cur) {
            return paths.clone();
        }
        if let Some(p) = resolve_sibling_bare_module(cf_path, cur, py_files) {
            return vec![p];
        }
        let Some(idx) = cur.rfind('.') else {
            return Vec::new();
        };
        cur = &cur[..idx];
    }
}

fn package_init_ancestors(target: &str, py_files: &BTreeMap<String, ParsedPyFile>) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = parent_dir(target);
    while !cur.is_empty() {
        let candidate = format!("{cur}/__init__.py");
        if candidate != target && py_files.contains_key(&candidate) {
            out.push(candidate);
        }
        cur = parent_dir(&cur);
    }
    out
}

pub(crate) fn is_conftest_path(rel: &str) -> bool {
    rel == "conftest.py" || rel.ends_with("/conftest.py")
}

pub(crate) fn is_broad_code_root(dir: &str) -> bool {
    if matches!(
        dir,
        "src" | "tests" | "tests/unit" | "tests/integration" | "scripts"
    ) {
        return true;
    }
    if let Some(rest) = dir.strip_prefix("src/")
        && !rest.contains('/')
    {
        return true;
    }
    false
}

pub(crate) fn is_helm_chart_marker_path(rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    base.eq_ignore_ascii_case("chart.yaml") || base.eq_ignore_ascii_case("chart.yml")
}

pub(crate) fn collect_helm_chart_roots(all_paths: &[String]) -> BTreeSet<String> {
    let mut roots = BTreeSet::new();
    for rel in all_paths {
        if is_helm_chart_marker_path(rel) {
            roots.insert(parent_dir(rel));
        }
    }
    roots
}

fn is_helm_template_path(rel: &str, helm_chart_roots: &BTreeSet<String>) -> bool {
    let lower = rel.to_ascii_lowercase();
    for chart_root in helm_chart_roots {
        if chart_root.is_empty() {
            if lower.starts_with("templates/") {
                return true;
            }
        } else {
            let prefix = format!("{}/templates/", chart_root.to_ascii_lowercase());
            if lower.starts_with(&prefix) {
                return true;
            }
        }
    }
    if let Some((before_templates, after_templates)) = lower.split_once("/templates/")
        && before_templates.split('/').any(|seg| {
            matches!(
                seg,
                "helm"
                    | "charts"
                    | "chart"
                    | "helm-chart"
                    | "helm-charts"
                    | "helmchart"
                    | "helmcharts"
            )
        })
        && (after_templates.ends_with(".yaml")
            || after_templates.ends_with(".yml")
            || after_templates.ends_with(".tpl")
            || after_templates == "notes.txt"
            || after_templates.ends_with("/notes.txt"))
    {
        return true;
    }
    false
}

pub(crate) fn is_django_marker_candidate_path(rel: &str) -> bool {
    rel == "manage.py"
        || rel.ends_with("/manage.py")
        || matches!(
            rel,
            "pyproject.toml"
                | "pytest.toml"
                | ".pytest.toml"
                | "pytest.ini"
                | ".pytest.ini"
                | "setup.cfg"
                | "tox.ini"
                | ".pyrn.toml"
                | "pyrn.toml"
        )
}

pub(crate) fn path_blob_indicates_django_marker(rel: &str, bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    if rel == "manage.py" || rel.ends_with("/manage.py") {
        return text.contains("DJANGO_SETTINGS_MODULE") || text.contains("django");
    }
    if matches!(
        rel,
        "pyproject.toml"
            | "pytest.toml"
            | ".pytest.toml"
            | "pytest.ini"
            | ".pytest.ini"
            | "setup.cfg"
            | "tox.ini"
            | ".pyrn.toml"
            | "pyrn.toml"
    ) {
        return text.lines().any(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with('#')
                && !trimmed.starts_with(';')
                && (trimmed.contains("DJANGO_SETTINGS_MODULE")
                    || trimmed.contains("django_settings_module")
                    || trimmed.contains("--ds=")
                    || trimmed.contains("--ds "))
        });
    }
    false
}

/// Return `true` when `rel` matches a standard Django settings layout (`settings.py`,
/// `*/settings.py`, `*_settings.py`, `settings/*.py`, `*/settings/*.py`, `conf/*.py`, or
/// `*/conf/*.py`).
#[must_use]
pub fn is_django_settings_layout_path(rel: &str) -> bool {
    if !rel.ends_with(".py") {
        return false;
    }
    rel == "settings.py"
        || rel.ends_with("/settings.py")
        || rel.ends_with("_settings.py")
        || rel.starts_with("settings/")
        || rel.contains("/settings/")
        || rel.starts_with("conf/")
        || rel.contains("/conf/")
}

fn resolve_django_settings_module_files(
    raw_dsm: &str,
    module_to_path: &BTreeMap<String, String>,
    source_roots: &[String],
    package_dir_aliases: &BTreeMap<String, String>,
    py_files: &BTreeMap<String, ParsedPyFile>,
    django_conf_files: &mut BTreeSet<String>,
) {
    let trimmed = raw_dsm.trim();
    let dsm = trimmed.split(':').next().unwrap_or(trimmed).trim();
    if dsm.is_empty() || dsm == "default" {
        return;
    }

    let mut matched_targets: BTreeSet<String> = BTreeSet::new();
    if let Some(p) = module_to_path.get(dsm) {
        matched_targets.insert(p.clone());
    }
    for rel in py_files.keys() {
        let cands = rel_path_to_module_candidates(rel, source_roots, package_dir_aliases, py_files);
        if cands.iter().any(|c| c == dsm) {
            matched_targets.insert(rel.clone());
        }
    }
    let dsm_slash = dsm.replace('.', "/");
    if matched_targets.is_empty() {
        let file_exact = format!("{dsm_slash}.py");
        let file_suffix = format!("/{dsm_slash}.py");
        let init_exact = format!("{dsm_slash}/__init__.py");
        let init_suffix = format!("/{dsm_slash}/__init__.py");
        for rel in py_files.keys() {
            if rel == &file_exact
                || rel.ends_with(&file_suffix)
                || rel == &init_exact
                || rel.ends_with(&init_suffix)
            {
                matched_targets.insert(rel.clone());
            }
        }
    }
    let exact_package_match = !matched_targets.is_empty();
    if matched_targets.is_empty()
        && let Some((parent, attr)) = dsm.rsplit_once('.')
        && is_valid_attr_ident(attr)
        && let Some(p) = module_to_path.get(parent)
    {
        matched_targets.insert(p.clone());
    }

    for target in &matched_targets {
        django_conf_files.insert(target.clone());
        for init_path in package_init_ancestors(target, py_files) {
            django_conf_files.insert(init_path);
        }
        if exact_package_match
            && let Some(pkg_dir) = target.strip_suffix("/__init__.py")
            && !pkg_dir.is_empty()
            && !is_broad_code_root(pkg_dir)
        {
            let prefix = format!("{pkg_dir}/");
            for (rel, parsed) in py_files {
                if rel.starts_with(&prefix) && parsed.tests.is_empty() {
                    django_conf_files.insert(rel.clone());
                }
            }
        }
    }

    // Support PEP 420 namespace settings packages (`custom_settings/base.py` without `__init__.py`).
    for sr in source_roots {
        let pkg_dir = if sr.is_empty() {
            dsm_slash.clone()
        } else {
            format!("{sr}/{dsm_slash}")
        };
        if !pkg_dir.is_empty() && !is_broad_code_root(&pkg_dir) {
            let prefix = format!("{pkg_dir}/");
            for (rel, parsed) in py_files {
                if rel.starts_with(&prefix) && parsed.tests.is_empty() {
                    django_conf_files.insert(rel.clone());
                    for init_path in package_init_ancestors(rel, py_files) {
                        django_conf_files.insert(init_path);
                    }
                }
            }
        }
    }
}

/// Return `true` when `deleted` matches a Django semantic file category (models, migrations,
/// admin, settings/conf, backends, urls/views/api, management commands, or `manage.py`).
#[must_use]
pub fn is_django_synthetic_deleted_path(deleted: &str) -> bool {
    let is_py = deleted.ends_with(".py");
    deleted == "manage.py"
        || deleted.ends_with("/manage.py")
        || deleted == "models.py"
        || deleted.ends_with("/models.py")
        || (deleted.contains("/models/") && is_py)
        || deleted == "apps.py"
        || deleted.ends_with("/apps.py")
        || (deleted.contains("/migrations/") && is_py)
        || deleted == "admin.py"
        || deleted.ends_with("/admin.py")
        || (deleted.contains("/admin/") && is_py)
        || is_django_settings_layout_path(deleted)
        || deleted == "backends.py"
        || deleted.ends_with("/backends.py")
        || deleted == "urls.py"
        || deleted.ends_with("/urls.py")
        || deleted == "views.py"
        || deleted.ends_with("/views.py")
        || deleted == "api.py"
        || deleted.ends_with("/api.py")
        || (deleted.contains("/management/commands/") && is_py)
}

/// True when `path` is a Django synthetic semantic path (including non-Helm `templates/` and
/// `static/` assets relative to `tree_paths`) whose edit or deletion requires Django project
/// classification to remain intact when no trusted base ref can be verified.
#[must_use]
pub fn is_django_synthetic_path_for_tree(path: &str, tree_paths: &[String]) -> bool {
    if is_django_synthetic_deleted_path(path) {
        return true;
    }
    let is_tpl_or_static = path.starts_with("templates/")
        || path.contains("/templates/")
        || path.starts_with("static/")
        || path.contains("/static/");
    if !is_tpl_or_static {
        return false;
    }
    let helm_roots = collect_helm_chart_roots(tree_paths);
    !is_helm_template_path(path, &helm_roots)
}

pub(crate) fn tree_has_django_marker_files(tree: &dyn TreeSource) -> bool {
    for rel in tree.paths() {
        if is_django_marker_candidate_path(rel)
            && let Some(bytes) = tree.get(rel)
            && path_blob_indicates_django_marker(rel, bytes)
        {
            return true;
        }
    }
    false
}

pub(crate) fn parsed_file_indicates_django(parsed: &ParsedPyFile) -> bool {
    // Generic fixture names such as `db`, `live_server`, and `admin_user` still wire
    // Django dependencies via DB_FIXTURES once we have independent project evidence.
    let is_unambiguous_django_fixture = |fx: &str| {
        matches!(
            fx,
            "transactional_db"
                | "django_db_reset_sequences"
                | "django_db_serialized_rollback"
                | "admin_client"
                | "django_user_model"
                | "django_assert_num_queries"
                | "django_assert_max_num_queries"
                | "django_capture_on_commit_callbacks"
                | "django_db_blocker"
                | "django_db_setup"
        )
    };
    parsed.imports_django
        || parsed.uses_migration_executor
        || parsed.uses_django_admin
        || parsed.uses_django_tasks
        || parsed.tests.iter().any(|t| {
            t.markers.iter().any(|m| m == "django_db")
                || t.fixture_params
                    .iter()
                    .any(|fx| is_unambiguous_django_fixture(fx.as_str()))
        })
        || parsed.fixtures.iter().any(|f| {
            f.markers.iter().any(|m| m == "django_db")
                || f.params
                    .iter()
                    .any(|fx| is_unambiguous_django_fixture(fx.as_str()))
        })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let max_start = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= max_start {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

/// Fast zero-allocation ASCII byte pre-filter covering 100% of signals checked by
/// [`parsed_file_indicates_django`] (identical across UTF-8, Latin-1, and Windows-1252).
fn bytes_may_indicate_django(bytes: &[u8]) -> bool {
    find_subslice(bytes, b"django")
        || find_subslice(bytes, b"rest_framework")
        || find_subslice(bytes, b"MigrationExecutor")
        || find_subslice(bytes, b"transactional_db")
        || find_subslice(bytes, b"admin_client")
        || find_subslice(bytes, b"task_backends")
}

pub(crate) fn tree_is_django_project(
    tree: &dyn TreeSource,
    project: &PyrnConfig,
    django_settings_module: &str,
) -> bool {
    let dsm = django_settings_module.trim();
    if !dsm.is_empty() && dsm != "default" {
        return true;
    }
    if project
        .django_settings_module
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty() && s.trim() != "default")
    {
        return true;
    }
    if tree_has_django_marker_files(tree) {
        return true;
    }
    tree.paths().par_iter().any(|rel| {
        if !rel.ends_with(".py") || project.is_ignored(rel) {
            return false;
        }
        let Some(bytes) = tree.get(rel) else {
            return false;
        };
        if !bytes_may_indicate_django(bytes) {
            return false;
        }
        let parsed = parse_python_file(rel, bytes, "", project);
        parsed_file_indicates_django(&parsed)
    })
}

fn detect_django_project(
    tree: &dyn TreeSource,
    _all_paths: &[String],
    py_files: &BTreeMap<String, ParsedPyFile>,
    config: &GraphConfig,
) -> bool {
    if config.trusted_is_django_project {
        return true;
    }
    let dsm = config.django_settings_module.trim();
    if !dsm.is_empty() && dsm != "default" {
        return true;
    }
    if config
        .project
        .django_settings_module
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty() && s.trim() != "default")
    {
        return true;
    }

    if py_files.values().any(parsed_file_indicates_django) {
        return true;
    }

    tree_has_django_marker_files(tree)
}

fn parent_dir(rel: &str) -> String {
    match rel.rfind('/') {
        Some(idx) => rel[..idx].to_string(),
        None => String::new(),
    }
}

fn ancestor_dirs(rel: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    let mut cur = parent_dir(rel);
    while !cur.is_empty() {
        dirs.push(cur.clone());
        cur = parent_dir(&cur);
    }
    dirs
}

/// Whether a checkout-relative path is a metadata candidate or contained in one.
#[must_use]
pub fn is_root_metadata_candidate_path(path: &str) -> bool {
    let name = path.split('/').next().unwrap_or(path);
    name.eq_ignore_ascii_case("egg-info")
        || name.rsplit_once('.').is_some_and(|(_, suffix)| {
            suffix.eq_ignore_ascii_case("dist-info") || suffix.eq_ignore_ascii_case("egg-info")
        })
}

fn format_dynamic_import_reason(
    prefix: &str,
    changed: &str,
    importers: &BTreeSet<String>,
) -> String {
    if importers.is_empty() {
        return format!("{prefix}:{changed}");
    }
    let mut it = importers.iter();
    let first = it.next().expect("non-empty");
    match (it.next(), importers.len()) {
        (None, _) => format!("{prefix}:{changed} via {first}"),
        (Some(second), 2) => format!("{prefix}:{changed} via {first}, {second}"),
        (Some(second), n) => {
            format!("{prefix}:{changed} via {first}, {second} (+{} more)", n - 2)
        }
    }
}

fn add_dynamic_mask_tests(
    changed: &str,
    reason_prefix: &str,
    required_mask: u8,
    analysis: &DynamicMaskAnalysis,
    impacted_map: &mut BTreeMap<String, BTreeSet<String>>,
    triggered_sources: &mut BTreeMap<String, BTreeSet<String>>,
    tf_filter: Option<&dyn Fn(&str) -> bool>,
) -> bool {
    if !analysis.has_any(required_mask) {
        return false;
    }
    let mut added = false;
    for (tf, entries) in &analysis.test_to_importers {
        if tf_filter.is_some_and(|pred| !pred(tf)) {
            continue;
        }
        let matching: BTreeSet<String> = entries
            .iter()
            .filter(|(_, m)| (*m & required_mask) != 0)
            .map(|(imp, _)| imp.clone())
            .collect();
        if !matching.is_empty() {
            added = true;
            for imp in &matching {
                triggered_sources
                    .entry(imp.clone())
                    .or_default()
                    .insert(tf.clone());
            }
            impacted_map
                .entry(tf.clone())
                .or_default()
                .insert(format_dynamic_import_reason(
                    reason_prefix,
                    changed,
                    &matching,
                ));
        }
    }
    added
}

fn is_helm_chart_file(rel: &str, helm_chart_roots: &BTreeSet<String>) -> bool {
    if helm_chart_roots.is_empty() {
        return false;
    }
    let lower = rel.to_ascii_lowercase();
    for chart_root in helm_chart_roots {
        if chart_root.is_empty() {
            if lower.starts_with("templates/") {
                return true;
            }
        } else {
            let prefix = format!("{}/templates/", chart_root.to_ascii_lowercase());
            if lower.starts_with(&prefix) {
                return true;
            }
        }
    }
    let dir = parent_dir(rel);
    if !helm_chart_roots.contains(&dir) {
        return false;
    }
    let fname = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    matches!(
        fname.as_str(),
        "chart.yaml" | "chart.yml" | "chart.lock" | "values.yaml" | "values.yml" | ".helmignore"
    ) || ((fname.starts_with("values.") || fname.starts_with("values-"))
        && (fname.ends_with(".yaml") || fname.ends_with(".yml")))
}

/// True iff `reason` is a static process-spawning taint unconditionally observed by the active
/// PEP 578 `subprocess.Popen` audit hook before any external side effect can occur.
///
/// Unaudited process calls (`os.system`, `os.exec*`, `os.spawn*`, `pty.spawn`, `getattr.*`) and
/// general static `network:*` calls stay fail-closed tainted (even though current tracers audit
/// `socket.getaddrinfo` et al., native C-extension clients can bypass CPython's `socket` hooks).
/// Narrow `getattr(self, "request", <lit>)` context-dict methods (`network:getattr.request.ctx`)
/// are instead discharged only under verified `+getattr_ctx` traces that inspect every call's
/// descriptors and returned `'request'` value via PEP 669 `PY_START` + `PY_RETURN`.
fn is_getattr_ctx_audited_static_taint(reason: &str) -> bool {
    reason == crate::parser::GETATTR_REQUEST_CTX_TAINT
}

fn is_pep578_audited_static_taint(reason: &str) -> bool {
    let Some(callee) = reason.strip_prefix("call:") else {
        return false;
    };
    matches!(
        callee,
        "subprocess.run"
            | "subprocess.Popen"
            | "subprocess.call"
            | "subprocess.check_output"
            | "subprocess.check_call"
            | "Popen"
            | "os.popen"
            | "create_subprocess_exec"
            | "create_subprocess_shell"
    ) || callee.ends_with(".Popen")
        || callee.ends_with(".create_subprocess_exec")
        || callee.ends_with(".create_subprocess_shell")
}

fn is_requirements_filename_lower(fname: &str) -> bool {
    fname.starts_with("requirements") && (fname.ends_with(".txt") || fname.ends_with(".in"))
}

fn is_root_dependency_manifest_trigger_lower(lower: &str) -> bool {
    if matches!(
        lower,
        "uv.lock"
            | "poetry.lock"
            | "pdm.lock"
            | "pipfile"
            | "pipfile.lock"
            | "pylock.toml"
            | "requirements.txt"
    ) {
        return true;
    }
    if !lower.contains('/') {
        if is_requirements_filename_lower(lower) {
            return true;
        }
        if let Some(stem) = lower
            .strip_prefix("pylock.")
            .and_then(|rest| rest.strip_suffix(".toml"))
            && !stem.is_empty()
            && !stem.starts_with('.')
            && !stem.ends_with('.')
        {
            return true;
        }
        return false;
    }
    lower.starts_with("requirements/") && (lower.ends_with(".txt") || lower.ends_with(".in"))
}

fn is_root_dependency_manifest_trigger(rel: &str) -> bool {
    is_root_dependency_manifest_trigger_lower(&rel.to_ascii_lowercase())
}

fn is_dependency_manifest_path_lower(lower: &str) -> bool {
    if is_root_dependency_manifest_trigger_lower(lower) {
        return true;
    }
    let fname = lower.rsplit('/').next().unwrap_or(lower);
    if is_requirements_filename_lower(fname) {
        return true;
    }
    lower.contains("/requirements/") && (lower.ends_with(".txt") || lower.ends_with(".in"))
}

fn is_known_unreferenced_safe_file(rel: &str, helm_chart_roots: &BTreeSet<String>) -> bool {
    let lower = rel.to_ascii_lowercase();
    // Never classify Python source/stub/extension files as safe non-code metadata.
    if lower.ends_with(".py")
        || lower.ends_with(".pyi")
        || lower.ends_with(".pyx")
        || lower.ends_with(".pxd")
    {
        return false;
    }
    // Never classify Python dependency manifests or lockfiles (such as `requirements*.txt` or
    // `requirements/*.txt`) as safe documentation despite sharing the `.txt` extension.
    if is_dependency_manifest_path_lower(&lower) {
        return false;
    }
    // Never treat files inside test/fixture directories as unconditionally safe doc/image noise.
    if lower.starts_with("src/")
        || lower.contains("/src/")
        || lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.starts_with("fixtures/")
        || lower.contains("/fixtures/")
        || lower.starts_with("testdata/")
        || lower.contains("/testdata/")
    {
        return false;
    }
    if is_helm_chart_file(rel, helm_chart_roots) {
        return true;
    }
    if lower.starts_with(".github/issue_template/")
        || lower.starts_with(".github/pull_request_template/")
        || matches!(
            lower.as_str(),
            ".github/codeowners"
                | ".github/dependabot.yml"
                | ".github/dependabot.yaml"
                | ".github/funding.yml"
                | ".github/pull_request_template.md"
                | "mkdocs.yml"
                | "mkdocs.yaml"
                | "renovate.json"
                | ".renovaterc"
                | ".renovaterc.json"
        )
    {
        return true;
    }
    if lower.ends_with(".md")
        || lower.ends_with(".markdown")
        || lower.ends_with(".mdx")
        || lower.ends_with(".txt")
        || lower.ends_with(".rst")
        || lower.ends_with(".adoc")
        || lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".gif")
        || lower.ends_with(".webp")
        || lower.ends_with(".ico")
        || lower.ends_with(".svg")
        || lower.ends_with(".pdf")
    {
        return true;
    }
    let fname = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let in_root_or_docs =
        !lower.contains('/') || lower.starts_with("docs/") || lower.starts_with(".github/");
    if in_root_or_docs
        && matches!(
            fname,
            "license"
                | "copying"
                | "notice"
                | "authors"
                | "contributors"
                | "changelog"
                | "changes"
                | "contributing"
                | "code_of_conduct"
                | "security"
                | "codeowners"
        )
    {
        return true;
    }
    if !lower.contains('/')
        && let Some((stem, ext)) = fname.split_once('.')
        && matches!(stem, "license" | "copying" | "notice")
        && matches!(
            ext,
            "mit"
                | "apache"
                | "apache2"
                | "apache-2.0"
                | "bsd"
                | "gpl"
                | "lgpl"
                | "isc"
                | "mpl"
                | "unlicense"
        )
    {
        return true;
    }
    matches!(
        fname,
        ".gitignore"
            | ".gitattributes"
            | ".gitmessage"
            | ".dockerignore"
            | ".helmignore"
            | ".editorconfig"
            | ".mailmap"
            | ".browserslistrc"
            | ".prettierignore"
            | ".eslintignore"
            | ".markdownlintrc"
            | ".markdownlint.json"
            | ".markdownlint.yaml"
            | ".markdownlint.yml"
            | ".yamllint"
            | ".yamllint.yml"
            | ".yamllint.yaml"
            | ".prettierrc"
            | ".prettierrc.json"
            | ".prettierrc.yml"
            | ".prettierrc.yaml"
            | ".eslintrc"
            | ".eslintrc.json"
            | ".eslintrc.yml"
            | ".eslintrc.yaml"
    )
}

fn is_jinja_template_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.ends_with(".html")
        || lower.ends_with(".htm")
        || lower.ends_with(".j2")
        || lower.ends_with(".jinja")
        || lower.ends_with(".jinja2")
}

/// Extract quoted template path references from Jinja2 / Django template directives
/// (`{% extends 'base.html' %}`, `{% include "part.html" %}`, `{% import 'macros.html' as m %}`,
/// `{% from 'macros.html' import btn %}`).
fn extract_jinja_template_refs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find("{%") {
        rest = &rest[open + 2..];
        let Some(close) = rest.find("%}") else {
            break;
        };
        let tag = rest[..close].trim_matches(|c: char| c.is_whitespace() || c == '-' || c == '+');
        rest = &rest[close + 2..];

        let Some(first_word) = tag.split_whitespace().next() else {
            continue;
        };
        if !matches!(first_word, "extends" | "include" | "import" | "from") {
            continue;
        }
        let after_kw = tag[first_word.len()..].trim_start();
        let bytes = after_kw.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\'' || b == b'"' {
                let quote = b;
                let start = i + 1;
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if i < bytes.len() && i > start {
                    let cand = after_kw[start..i].trim();
                    if !cand.is_empty()
                        && !cand.contains("{{")
                        && !cand.contains("{%")
                        && !cand.starts_with("http://")
                        && !cand.starts_with("https://")
                    {
                        out.push(cand.to_owned());
                    }
                }
                i = (i + 1).min(bytes.len());
                // For `from 'macros.html' import ...` or `extends 'base.html'`, only the leading
                // template string (or bracketed list of strings) specifies template files.
                if matches!(first_word, "extends" | "import" | "from") {
                    break;
                }
            } else {
                i += 1;
            }
        }
    }
    out
}

fn is_suffix_matchable_asset(norm: &str) -> bool {
    let lower = norm.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(lower.as_str());
    if let Some((_, ext)) = base.rsplit_once('.') {
        return matches!(
            ext,
            "yml"
                | "yaml"
                | "json"
                | "toml"
                | "ini"
                | "cfg"
                | "conf"
                | "sql"
                | "html"
                | "htm"
                | "j2"
                | "jinja"
                | "jinja2"
                | "txt"
                | "md"
                | "rst"
                | "csv"
                | "tsv"
                | "xml"
                | "svg"
                | "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "css"
                | "js"
                | "mjs"
                | "dat"
                | "bin"
                | "pdf"
        );
    }
    // Allow extensionless multi-segment resource paths (e.g. `respkg/sub/VERSION_TAG` from
    // `importlib.resources.files("respkg.sub") / "VERSION_TAG"` or `pkgutil.get_data`), while
    // keeping single bare extensionless words (`"VERSION"`) excluded from broad suffix matching.
    norm.contains('/') && !base.is_empty() && base != "." && base != ".."
}

/// Join a repo-relative directory `base_dir` and a relative asset path `rel_asset`, collapsing
/// `.` and `..` segments cleanly. Returns `None` if `..` escapes above repo root or result is empty.
fn join_and_collapse_posix(base_dir: &str, rel_asset: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    for seg in base_dir.split('/') {
        if !seg.is_empty() && seg != "." {
            stack.push(seg);
        }
    }
    for seg in rel_asset.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop()?;
        } else {
            stack.push(seg);
        }
    }
    if stack.is_empty() {
        None
    } else {
        Some(stack.join("/"))
    }
}

fn asset_literal_matches_path(importer: &str, norm_asset: &str, target: &str) -> bool {
    if norm_asset == target {
        return true;
    }
    let mut cur_dir = parent_dir(importer);
    while !cur_dir.is_empty() {
        if let Some(candidate) = join_and_collapse_posix(&cur_dir, norm_asset)
            && (candidate == target
                || (!is_broad_code_root(&candidate)
                    && target.starts_with(&format!("{candidate}/"))))
        {
            return true;
        }
        cur_dir = parent_dir(&cur_dir);
    }
    if !is_broad_code_root(norm_asset) && target.starts_with(&format!("{norm_asset}/")) {
        return true;
    }
    is_suffix_matchable_asset(norm_asset) && target.ends_with(&format!("/{norm_asset}"))
}

pub(crate) fn edge_is_only_repo_asset(detail: &EdgeDetail) -> bool {
    !detail.kinds.is_empty()
        && detail.kinds.iter().all(|k| {
            matches!(
                k,
                EdgeKind::RepoAssetLiteral
                    | EdgeKind::RepoAssetDirPrefix
                    | EdgeKind::DynamicTraceAsset
            )
        })
}

impl DependencyGraph {
    /// Restrict the ambient configuration key when pytest's own startup read
    /// is verified by the runner. All actual file dependencies keep raw hashes.
    pub fn apply_cold_config_projection(&mut self, tree: &dyn TreeSource) {
        if let Some(project) = crate::workspace::cold_project_hash(tree, &self.config.project) {
            self.env_fingerprint =
                compute_env_fingerprint(&self.config, &self.raw_hashes, None, Some(&project));
            self.project_fingerprint =
                compute_project_fingerprint(&self.source_roots, &self.raw_hashes, Some(&project));
        }
    }
}

fn compute_env_fingerprint(
    config: &GraphConfig,
    raw_hashes: &BTreeMap<String, String>,
    workspace: Option<&crate::workspace::Workspace>,
    cold_project: Option<&String>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_ENV_FP.as_bytes());
    hasher.update(b"\0");
    hasher.update(config.platform_tag.as_bytes());
    hasher.update(b"\0");
    hasher.update(config.python_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(config.django_settings_module.as_bytes());
    hasher.update(b"\0");
    const FIXED_ENV_FILES: &[&str] = &[
        "uv.lock",
        "pyproject.toml",
        ".python-version",
        "pytest.toml",
        ".pytest.toml",
        "pytest.ini",
        ".pytest.ini",
        "tox.ini",
        "setup.cfg",
        ".pyrn.toml",
        "pyrn.toml",
        "tests/conftest.py",
    ];
    for key_file in FIXED_ENV_FILES {
        if let Some(h) = raw_hashes.get(*key_file) {
            let h = match (workspace, *key_file) {
                (Some(w), "uv.lock") => &w.shared,
                (Some(w), "pyproject.toml") => &w.project,
                (None, "pyproject.toml") => cold_project.unwrap_or(h),
                _ => h,
            };
            hasher.update(key_file.as_bytes());
            hasher.update(b"=");
            hasher.update(h.as_bytes());
            hasher.update(b"\n");
        }
    }
    for (path, h) in raw_hashes {
        if is_root_dependency_manifest_trigger(path) && !FIXED_ENV_FILES.contains(&path.as_str()) {
            hasher.update(path.as_bytes());
            hasher.update(b"=");
            hasher.update(h.as_bytes());
            hasher.update(b"\n");
        }
    }
    hasher.finalize().to_hex().to_string()
}

fn compute_project_fingerprint(
    source_roots: &[String],
    raw_hashes: &BTreeMap<String, String>,
    workspace_project: Option<&String>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_PROJECT_FP.as_bytes());
    hasher.update(b"\0");
    for r in source_roots {
        hasher.update(r.as_bytes());
        hasher.update(b";");
    }
    for cfg_file in [
        "pyproject.toml",
        "pytest.toml",
        ".pytest.toml",
        "pytest.ini",
        ".pytest.ini",
        "tox.ini",
        "setup.cfg",
    ] {
        if let Some(h) = raw_hashes.get(cfg_file) {
            let h = match (workspace_project, cfg_file) {
                (Some(project), "pyproject.toml") => project,
                _ => h,
            };
            hasher.update(cfg_file.as_bytes());
            hasher.update(b"=");
            hasher.update(h.as_bytes());
            hasher.update(b"\n");
        }
    }
    hasher.finalize().to_hex().to_string()
}
