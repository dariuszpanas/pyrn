#![forbid(unsafe_code)]

//! `pyrn-core` — Pure-Rust Test Impact Analysis (TIA), symbol-level dependency graph,
//! content-addressed test caching, and structured verification contracts.
//!
//! ## Feature architecture
//! - **Default features (`[]`)**: 100% pure in-memory Rust — zero subprocesses, zero C/SQLite FFI,
//!   zero filesystem walking. Embeddable directly over any in-memory or virtual tree backend
//!   via [`tree::TreeSource`] and [`policy::plan_python_tests`].
//! - **`fs`**: Parallel filesystem snapshot loader (`InMemoryTree::load_from_fs` / `FsTreeSource`)
//!   and on-disk config/trace loading.
//! - **`cache`**: Multi-process ACID SQLite WAL CAS test cache (`cache::CasTestCache`) with
//!   `(SlotRole::{Agent, Verify}, project_fp, env_fingerprint, cache_key)` isolation.
//! - **`process`**: Read-only Git symbol-diffing and commit-history replay (`git_replay`).

pub mod config;
pub mod dynamic;
pub mod graph;
pub mod key;
pub mod parser;
pub mod policy;
pub mod receipt;
pub mod tree;
pub mod workspace;

#[cfg(feature = "cache")]
pub mod cache;

#[cfg(feature = "process")]
pub mod git_replay;

// Ergonomic top-level re-exports for downstream crates (`pyrn-runner`, `pyrn-cli`, and embedders)
pub use config::{
    BackendMode, ConftestPolicy, DEFAULT_NORECURSEDIRS, PyrnConfig, PyrnDiscoveryOverrides,
    UnknownPathPolicy,
};
pub use dynamic::{
    AggregatedDynamicDeps, DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex, SharedFileTrace,
    TRACE_SCHEMA_VERSION_V2, base_nodeid, is_verified_cwd_abspath_backend,
    is_verified_getattr_ctx_backend, is_verified_pep669_audit_backend,
    is_verified_reflect_lines_backend, is_verified_symbol_backend,
};
pub use graph::{
    BuildTimings, CacheSafety, ChangedFileSpec, DJANGO_HUB_PREFIX, DependencyGraph,
    DynamicImportSource, EdgeDetail, EdgeKind, GraphConfig, ImpactResult, ImpactedTestFile,
    SymbolFilter, is_django_synthetic_deleted_path, is_django_synthetic_path_for_tree,
    is_virtual_hub_node,
};
pub use key::{FileCollectionKeyRecord, TestCacheKeyRecord};
pub use parser::{
    ChangedSymbols, FixtureDef, ImportRef, ParsedPyFile, SymbolDef, SymbolKind, TestNode,
    diff_python_symbols, parse_python_file,
};
pub use policy::{PlanOptions, TestPlan, diff_trees_with_symbols, plan_python_tests};
pub use receipt::{
    CompactReceipt, ConfidenceTier, CrashCapsule, DEFAULT_METRICS_PREFIX, ExecVerdict,
    MAX_CRASH_CAPSULE_BYTES, MAX_RECEIPT_BYTES, ResourceLane, RunFinishedDetailed, RunMetrics,
    SlotRole, StreamEvent, TestOutcome, first_useful_line, truncate_utf8_bytes,
};
pub use tree::{
    DOMAIN_AST_BLOB, DOMAIN_AST_PREAMBLE, DOMAIN_AST_SYMBOL, DOMAIN_COLLECTION_KEY, DOMAIN_ENV_FP,
    DOMAIN_PROJECT_FP, DOMAIN_RAW_BLOB, DOMAIN_TEST_KEY, InMemoryTree, TreeSource,
    blake3_domain_hex, normalize_rel_path,
};

#[cfg(feature = "fs")]
pub use tree::{FsTreeSource, normalize_changed_path_for_repo, resolve_changed_file_spec_for_repo};

#[cfg(feature = "cache")]
pub use cache::{CacheStats, CachedEmptyCollectionEntry, CachedTestEntry, CasTestCache};

#[cfg(feature = "process")]
pub use git_replay::{
    AUTHORITATIVE_CONFIG_PATHS, CommitReplayRow, GitBaseConfigSnapshot, ReplaySummary,
    git_changed_specs_against_base, git_common_dir, git_content_only_regular_paths,
    git_shared_repo_identity, load_git_base_config_snapshot, replay_git_history,
};
