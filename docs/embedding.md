# Embedding `pyrn-core` and `pyrn-runner`

`pyrn-core` is designed from the ground up to embed inside Rust CI services, merge gates, code-review orchestrators, and custom test planners. With default features (`default-features = false` or `default = []`), it compiles with `#![forbid(unsafe_code)]` (Rust edition `2024`) as **100% pure in-memory Rust**:

- **Zero C or SQLite FFI** (no `rusqlite` or `libsqlite3-sys`)
- **Zero filesystem walking** (no `ignore` or directory I/O)
- **Zero subprocesses** (no `git` or Python execution)

All AST parsing, symbol-level diffing, dependency graph construction, BLAKE3 cache-key generation, and bounded receipt creation run strictly over in-memory byte slices exposed via the `TreeSource` trait.

## Cargo feature matrix

| Feature | Cargo definition | Extra dependencies | Unlocked APIs |
| --- | --- | --- | --- |
| `default` | `[]` | Pure Rust only (`anyhow`, `blake3`, `rayon`, `ruff_python_ast`, `ruff_python_parser`, `ruff_text_size`, `serde`, `serde_json`, `toml`) | `TreeSource`, `InMemoryTree`, `BackendMode`, `PyrnDiscoveryOverrides`, `PyrnConfig::from_tree`, `PyrnConfig::try_from_tree`, `parse_python_file`, `diff_python_symbols`, `diff_trees_with_symbols`, `DependencyGraph` (`compute_all_cache_keys`, `compute_cache_keys_for_files`), `DynamicImportSource`, `PlanOptions`, `TestPlan`, `plan_python_tests`, `DynamicTraceFile`, `DynamicTraceIndex::from_json_str`, `SharedFileTrace`, `TRACE_SCHEMA_VERSION_V2`, `TestCacheKeyRecord`, `FileCollectionKeyRecord`, `CompactReceipt`, `CrashCapsule`, `RunMetrics`, `StreamEvent`, `RunFinishedDetailed`, `DOMAIN_*`, `blake3_domain_hex` |
| `fs` | `["dep:ignore"]` | `ignore` | `InMemoryTree::load_from_fs` (queries `git ls-files --cached -z` read-only when `.git` exists to retain force-tracked files), `FsTreeSource` alias, `PyrnConfig::load_from_dir`, `PyrnConfig::try_load_from_dir`, `DynamicTraceIndex::load_json` |
| `cache` | `["dep:rusqlite"]` | `rusqlite` (bundled SQLite) | `cache` module: `CasTestCache`, `CachedTestEntry`, `CachedEmptyCollectionEntry`, `CacheStats` |
| `process` | `[]` | None (`std::process::Command`) | `git_replay` module: `git_changed_specs_against_base`, `replay_git_history`, `git_common_dir`, `git_shared_repo_identity`, `CommitReplayRow`, `ReplaySummary` |
| `full` | `["fs", "cache", "process"]` | All of the above | Full host feature set used by `pyrn-cli` |

Add the pure in-memory core to your `Cargo.toml`:

```toml
[dependencies]
pyrn-core = { version = "0.8.0", default-features = false }
```

Verify a zero-FFI build at any time with:

```sh
cargo check -p pyrn-core --no-default-features
```

## Upgrading from 0.7

Prefer `..PyrnConfig::default()`, `..UnifiedRunOptions::default()`, and the new
[`pyrn_runner::facade`](#embedding-pyrn-runner) API so future field additions do not break struct
literals:

- **`PyrnConfig` (`pyrn-core`):** adds `backend: BackendMode` (default `BackendMode::Auto`),
  `pytest_files: Vec<String>`, `doctest_globs: Vec<String>`, and
  `pyrn_discovery_overrides: PyrnDiscoveryOverrides`.
- **`RunReport` (`pyrn-runner`):** adds `hybrid_lane: Option<HybridLaneSummary>`,
  `warnings: Vec<WarningRecord>`, `warnings_dropped: usize`, `warnings_suppressed: bool`,
  `collection_skips: BTreeMap<String, String>`, and `daemon_queue_ms: Option<u64>`.
- **`UnifiedRunOptions` & `UnifiedRunOutcome` (`pyrn-runner`):** `UnifiedRunOptions` adds
  `backend: Option<BackendMode>`, `pytest_files: Vec<String>`, and `disable_hybrid_lane: bool`;
  `UnifiedRunOutcome` adds `backend: BackendMode` reporting the concrete backend executed.
- **High-level execution embedding (`pyrn_runner::facade`):** new value-typed `ExecutionRequest`,
  `ExecutionEvent`, `EventSink`, `ExecutionSummary`, and async/blocking `execute`,
  `execute_with_events`, and `qualify` entry points replace direct `RunConfig` assembly for
  external Rust tools.
- **Windows FFI boundary (`pyrn-win32`):** Windows-only NTFS metadata and worker Job Object FFI
  now live inside `pyrn-win32` while `pyrn-core`, `pyrn-runner`, and `pyrn-cli` keep
  `#![forbid(unsafe_code)]`.

## Upgrading from 0.6

Use `PyrnConfig::default()` and the constructors on `ChangedFileSpec` to pick up
the new fields. Existing Rust struct literals need updating.

- `PyrnConfig.xdist_worker_id` and `WorkerSpawnSpec.xdist_worker_id` default to
  off in the CLI. Enable both when building custom workers that rely on xdist names.
- Leave `PyrnConfig.workspace` unset unless the project can guarantee
  [workspace isolation](configuration.md#isolated-uv-workspaces). Provide both
  the base and candidate trees for [dependency comparisons](tia.md#workspace-dependency-changes).
- Set `PyrnConfig.follow_python_children` and `WorkerSpawnSpec.follow_python_children`
  together to opt into [Python child tracing](tia.md#isolated-python-children).
  Preserve the worker's `DynamicTestTrace.verified_python_child` evidence and
  the original process observations. Set the field to `None` for older traces.
- Set `PyrnConfig.implicit_fixture_requests` when plugins or options can add
  fixture requests, call test helpers or import modules outside the indexed
  Python files. Pure in-memory plans have no installed plugin inventory.
  `pyrn_runner::verified_empty_pytest_plugins` can check an isolated environment
  using the worker's interpreter, environment and extra Python paths. Explicit
  plugin and option checks still apply.
- Leave `DynamicTestTrace.verified_fixture_imports` empty unless the worker
  verified that a module was observed only through import at startup. Preserve
  the original `read_assets`, `executed_py_files` and `executed_symbols` fields.
- Leave `ChangedFileSpec.same_fixture_exports` false for caller-supplied changes.
  `diff_trees_with_symbols` compares both revisions for you. Serializing a
  change list drops this evidence, so replay may select more tests.
- `ImpactResult.selected_nodeids_by_file` lists selectors for partially selected
  files. An impacted file missing from the map remains selected in full.
  The JSON field is omitted when the map is empty.

## Implementing `TreeSource`

`TreeSource` is the single read-only abstraction connecting your storage backend (Git object database, virtual overlay, S3/CAS snapshot, or in-memory Merkle tree) to `pyrn-core`:

```rust
pub trait TreeSource: Sync {
    /// Sorted repository-relative POSIX paths (e.g. `src/myapp/admin.py`).
    fn paths(&self) -> &[String];

    /// Return raw bytes for a repository-relative POSIX path, if present.
    fn get(&self, rel_path: &str) -> Option<&[u8]>;

    /// Whether a repository-relative POSIX path exists in this tree.
    fn contains(&self, rel_path: &str) -> bool {
        self.get(rel_path).is_some()
    }

    /// Return the domain-separated raw content BLAKE3 digest (`DOMAIN_RAW_BLOB`) for `rel_path`,
    /// including oversized or binary non-Python assets hashed via streaming I/O.
    fn raw_blob_hash(&self, rel_path: &str) -> Option<String> {
        self.get(rel_path)
            .map(|bytes| blake3_domain_hex(DOMAIN_RAW_BLOB, bytes))
    }
}
```

Implementation invariants:

- **Thread safety (`Sync`)**: `DependencyGraph::build` hashes and parses files in parallel across Rayon worker threads.
- **Normalized POSIX paths**: every entry returned by `paths()` and accepted by `get()` must use forward slashes (`/`) with no leading `./` (call `pyrn_core::normalize_rel_path` when indexing).
- **Deterministic ordering**: keep `paths()` sorted so fingerprints and outputs are deterministic.

### Custom `TreeSource` adapter example

```rust
use pyrn_core::{TreeSource, normalize_rel_path};
use std::collections::BTreeMap;

pub struct SnapshotTree {
    paths: Vec<String>,
    blobs: BTreeMap<String, Vec<u8>>,
}

impl SnapshotTree {
    pub fn new(entries: impl IntoIterator<Item = (String, Vec<u8>)>) -> Self {
        let mut blobs = BTreeMap::new();
        for (path, bytes) in entries {
            blobs.insert(normalize_rel_path(&path), bytes);
        }
        let paths = blobs.keys().cloned().collect();
        Self { paths, blobs }
    }
}

impl TreeSource for SnapshotTree {
    fn paths(&self) -> &[String] {
        &self.paths
    }

    fn get(&self, rel_path: &str) -> Option<&[u8]> {
        self.blobs.get(rel_path).map(Vec::as_slice)
    }
}
```

## Using `InMemoryTree`

For quick integration, testing, or small-to-medium snapshots, `pyrn-core` ships `InMemoryTree` (which implements `TreeSource` out of the box):

| Method | Signature | Behavior |
| --- | --- | --- |
| `InMemoryTree::default()` | `() -> Self` | Empty tree. |
| `InMemoryTree::from_map` | `(BTreeMap<String, Vec<u8>>) -> Self` | Normalizes keys to POSIX paths and builds sorted path index. |
| `insert` | `(&mut self, impl Into<String>, Vec<u8>)` | Inserts or replaces a file blob and keeps `paths` sorted. |
| `insert_streamed_hash` | `(&mut self, impl Into<String>, String)` | Records a precomputed `DOMAIN_RAW_BLOB` digest for an oversized or binary non-Python asset without retaining its bytes in RAM. |
| `remove` | `(&mut self, &str) -> Option<Vec<u8>>` | Removes a file blob or streamed hash and updates `paths`. |
| `len` / `is_empty` | `(&self) -> usize` / `bool` | Number of indexed files. |
| `InMemoryTree::load_from_fs` | `(&Path) -> anyhow::Result<Self>` (`fs` feature) | Parallel `.gitignore`-aware repository loader indexing Python, config, and non-ignored data files (querying `git ls-files --cached -z` read-only when `.git` exists to retain `git add -f` force-tracked files, keeping nested `target`/`build`/`dist` packages, and stream-hashing `> 4 MiB` and native/binary/archive assets via 64 KiB BLAKE3 without loading raw binary bytes into RAM) while skipping `.git` directories and linked-worktree `.git` gitlink files, `.venv`, `node_modules`, caches, `.pyc`/`.pyo`, and OS metadata. |

## Authoritative `base` vs `candidate` trees

`plan_python_tests` is the primary high-level planning entry point:

```rust
pub fn plan_python_tests(
    base_tree: Option<&dyn TreeSource>,
    candidate_tree: &dyn TreeSource,
    dynamic: Option<&DynamicTraceIndex>,
    opts: &PlanOptions,
) -> TestPlan
```

Key soundness invariants:

1. **Policy authority**: `plan_python_tests` reads `PyrnConfig` (`pyproject.toml`, `.pyrn.toml`, `pyrn.toml`) from `base_tree` whenever `base_tree` is `Some` and non-empty (falling back to `candidate_tree` only when `base_tree` is `None` or empty, such as an initial empty-repo commit). A candidate patch cannot edit `.pyrn.toml` to disable `unknown_path_policy = "full"` or remove `extra_full_triggers` on its own PR.
2. **Zero-checkout parallel symbol diffing**: When `opts.explicit_changed` is `None` and `base_tree` is `Some(bt)`, `plan_python_tests` diffs `bt` against `candidate_tree` in parallel across Rayon worker threads (reusing `candidate_tree` ASTs already parsed by `DependencyGraph::build`) to compute exact `ChangedSymbols::{None, Some, All, Deleted, NonGlobalAssetOnly}` specs purely in memory.
3. **Fail-closed default**: When both `base_tree` and `opts.explicit_changed` are `None`, `plan_python_tests` conservatively selects the entire suite (`ConfidenceTier::FullVerified`).

### `PlanOptions` fields

| Field | Type | Default |
| --- | --- | --- |
| `tier` | `ConfidenceTier` | `ConfidenceTier::StrictImpacted` |
| `role` | `SlotRole` | `SlotRole::Agent` |
| `platform_tag` | `String` | `"<os>-<arch>"` |
| `python_version` | `String` | `"3.12"` |
| `django_settings_module` | `String` | `"default"` |
| `env_values` | `BTreeMap<String, String>` | Empty |
| `explicit_changed` | `Option<Vec<ChangedFileSpec>>` | `None` (diff `base_tree` vs `candidate_tree`) |
| `extra_ignore` | `Vec<String>` | Empty |
| `extra_ignore_globs` | `Vec<String>` | Empty |
| `trusted_is_django_project` | `bool` | `false` (also auto-detected from `base_tree`) |
| `extra_tia_exclude` | `Vec<String>` | Empty |
| `extra_exempt_dynamic_imports` | `Vec<String>` | Empty |
| `include_cache_keys` | `bool` | `true` (`false` skips full-suite `cache_keys` hashing when only selection/receipts are needed) |
| `authoritative_config` | `Option<PyrnConfig>` | `None` (loads `PyrnConfig` from `base_tree`, or `candidate_tree` when `base_tree` is empty) |

For incremental execution harnesses that build `DependencyGraph` directly and only need `pyrn.test-key.v3` digests for selected files, call `graph.compute_cache_keys_for_files(&selected_files, &env_values, tier)` instead of `graph.compute_all_cache_keys(&env_values, tier)`.

### `TestPlan` fields

| Field | Type | Description |
| --- | --- | --- |
| `env_fingerprint` | `String` | 64-hex `pyrn.env-fp.v1` BLAKE3 digest. |
| `project_fingerprint` | `String` | 64-hex `pyrn.project-fp.v1` BLAKE3 digest. |
| `impact` | `ImpactResult` | Effective tier, fallback reasons, `symbol_pruned_edges`, `reduction_pct`, and per-file `impacted` reasons. |
| `selected_files` | `Vec<String>` | Sorted repo-relative test file paths to execute. |
| `selected_nodeids` | `Vec<String>` | Static test nodeids belonging to `selected_files`. |
| `cache_keys` | `Vec<TestCacheKeyRecord>` | 64-hex `pyrn.test-key.v3` cache keys and `CacheSafety` per discovered test node (empty when `opts.include_cache_keys == false`). |
| `metrics` | `RunMetrics` | Ready for `.to_kv_line(prefix)` / `.to_kv_lines(prefix)`. |
| `receipt` | `CompactReceipt` | Bounded `pyrn.receipt.v1` receipt (`receipt.to_bounded_json().len() <= MAX_RECEIPT_BYTES`). |
| `parse_and_hash_ms` | `f64` | Parallel Rust AST parse + BLAKE3 time (ms). |
| `graph_build_ms` | `f64` | Dependency graph build time (ms). |

## Complete copy-paste Rust example

Every imported symbol below is re-exported directly from the `pyrn_core` crate root and compiles cleanly with `default-features = false`:

```rust
use pyrn_core::{
    ConfidenceTier, DEFAULT_METRICS_PREFIX, DynamicTraceIndex, ExecVerdict, InMemoryTree,
    MAX_RECEIPT_BYTES, PlanOptions, SlotRole, plan_python_tests,
};
use std::collections::BTreeMap;

fn main() {
    // 1. Construct the authoritative base repository snapshot (e.g. target branch HEAD)
    let mut base = InMemoryTree::default();
    base.insert(
        ".pyrn.toml",
        br#"
testpaths = ["tests"]
[tia]
symbol_level_tia = true
unknown_path_policy = "full"
"#
        .to_vec(),
    );
    base.insert(
        "src/math_utils.py",
        b"def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n".to_vec(),
    );
    base.insert(
        "tests/test_add.py",
        b"from src.math_utils import add\n\ndef test_add():\n    assert add(2, 3) == 5\n".to_vec(),
    );
    base.insert(
        "tests/test_mul.py",
        b"from src.math_utils import mul\n\ndef test_mul():\n    assert mul(2, 3) == 6\n".to_vec(),
    );

    // 2. Construct the candidate snapshot with a symbol-only edit to `add`
    let mut candidate = base.clone();
    candidate.insert(
        "src/math_utils.py",
        b"def add(a, b):\n    return a + b + 0\n\ndef mul(a, b):\n    return a * b\n".to_vec(),
    );

    // Optional: parse dynamic traces purely in memory (no filesystem needed)
    let dynamic: Option<DynamicTraceIndex> = None;

    // 3. Plan impacted tests and BLAKE3 cache keys with zero checkout & zero subprocesses
    let opts = PlanOptions {
        tier: ConfidenceTier::StrictImpacted,
        role: SlotRole::Verify,
        platform_tag: "linux-x86_64".to_owned(),
        python_version: "3.12".to_owned(),
        django_settings_module: "default".to_owned(),
        env_values: BTreeMap::new(),
        explicit_changed: None,
        ..PlanOptions::default()
    };

    let plan = plan_python_tests(Some(&base), &candidate, dynamic.as_ref(), &opts);

    // Symbol-level TIA prunes the unaffected `tests/test_mul.py` edge
    assert_eq!(plan.selected_files, vec!["tests/test_add.py".to_owned()]);
    assert_eq!(plan.impact.symbol_pruned_edges, 1);
    assert_eq!(plan.receipt.verdict, ExecVerdict::Pass);

    let receipt_bytes = plan.receipt.to_bounded_json();
    assert!(receipt_bytes.len() <= MAX_RECEIPT_BYTES);

    println!("Selected files: {:?}", plan.selected_files);
    println!("Cache keys computed: {}", plan.cache_keys.len());
    println!("{}", plan.metrics.to_kv_line(DEFAULT_METRICS_PREFIX));
}
```

## Exported BLAKE3 domain constants

Embedders implementing custom cache stores or verification ledgers can reuse `pyrn_core::blake3_domain_hex(domain, data)` with the exact domain separators used internally:

| Constant | Value | Used for |
| --- | --- | --- |
| `DOMAIN_RAW_BLOB` | `"pyrn.blob.raw.v1"` | Raw file content bytes |
| `DOMAIN_AST_BLOB` | `"pyrn.blob.ast.v3"` | Canonical comment/whitespace-invariant module AST |
| `DOMAIN_AST_SYMBOL` | `"pyrn.symbol.ast.v3"` | Canonical top-level symbol / test function AST |
| `DOMAIN_AST_PREAMBLE` | `"pyrn.preamble.ast.v3"` | Executable module-level preamble statements |
| `DOMAIN_TEST_KEY` | `"pyrn.test-key.v3"` | Per-test content-addressed cache key |
| `DOMAIN_COLLECTION_KEY` | `"pyrn.collection-key.v3"` | Per-file empty-collection cache key |
| `DOMAIN_ENV_FP` | `"pyrn.env-fp.v1"` | Environment fingerprint |
| `DOMAIN_PROJECT_FP` | `"pyrn.project-fp.v1"` | Project identity fingerprint |

## Embedding `pyrn-runner`

When a Rust host application (CI orchestrator, merge gate, IDE plugin, or custom test harness) also needs to execute tests or run differential parity qualification directly—without shelling out to `pyrn-cli` or coupling to internal `RunConfig` structs—use the thin value-typed facade exposed by `pyrn_runner::facade`.

Add `pyrn-runner` alongside `pyrn-core` (leaving `pyrn-core` with `default-features = false` 100% pure Rust when you only need planning in other crates):

```toml
[dependencies]
pyrn-runner = "0.8.0"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

### Public facade surface (`pyrn_runner::facade`)

| Item | Role |
| --- | --- |
| `ExecutionRequest` | Fluent value-typed builder (`ExecutionRequest::new(repo_root)`) for targets, `invocation_dir`, `backend(BackendMode)`, `pytest_files`, `workers`, `python`, `coverage*`, `junitxml`, `tia`, `cache`, `daemon`, `extra_pytest_args`, `test_timeout_secs`, and environment overrides. |
| `ExecutionEvent` & `EventSink` | Streaming lifecycle events (`RunStarted`, `BackendSelected`, `TestFinished`, `WorkerFault`, `RunFinished`) delivered to any `EventSink` or `FnMut(ExecutionEvent)` closure without writing NDJSON to `stdout`. |
| `ExecutionSummary` | Normalized `Serialize`/`Deserialize` run outcome carrying `ok`, `verdict`, `exit_code`, active `backend`, `lanes` (`ExecutionLaneSummary`), full per-outcome counts, `failures` (`Vec<ExecutionFailure>`, including collection and coverage threshold errors), `coverage_file`, and `junitxml`. |
| `execute` / `execute_blocking` | Async and sync entry points delegating to PyRN's unified execution pipeline and optional JUnit XML writer. |
| `execute_with_events` / `execute_with_events_blocking` | Async and sync entry points streaming ordered `ExecutionEvent` notifications to an `EventSink`. |
| `qualify` / `qualify_blocking` | Async and sync differential parity entry points returning `QualifyReport` (automatically bypassing hybrid `pytest_files` lanes and isolating temporary caches per leg). |

### Copy-paste `pyrn-runner` facade example

```rust
use pyrn_runner::facade::{
    BackendMode, ExecutionEvent, ExecutionRequest, execute_with_events, qualify,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let request = ExecutionRequest::new(".")
        .backend(BackendMode::Auto)
        .pytest_files(["tests/legacy/*.py"])
        .workers(2)
        .junitxml("target/junit.xml");

    let summary = execute_with_events(&request, &mut |event: ExecutionEvent| match event {
        ExecutionEvent::BackendSelected { backend, reason, .. } => {
            println!("selected backend={backend:?} ({reason})");
        }
        ExecutionEvent::TestFinished { nodeid, outcome, duration_ms, .. } => {
            println!("{nodeid}: {} ({duration_ms:.1}ms)", outcome.as_str());
        }
        ExecutionEvent::RunFinished { verdict, exit_code, passed, failed, .. } => {
            println!("finished verdict={} exit={exit_code} passed={passed} failed={failed}", verdict.as_str());
        }
        _ => {}
    })
    .await?;

    println!("ok={} failures={}", summary.ok, summary.failures.len());

    // Differential qualification compares pure native pytest vs pure PyRN workers
    // while automatically bypassing hybrid `pytest_files` lanes.
    let parity = qualify(&request).await?;
    println!("qualify ok={} matched_nodes={}", parity.ok, parity.matched_nodes);
    Ok(())
}
```

For non-async callers, invoke `execute_blocking`, `execute_with_events_blocking`, or `qualify_blocking` directly outside a Tokio runtime.

## Related guides

- [Test Impact Analysis](tia.md) — symbol pruning rules, Django semantic edges, and soundness limits.
- [Content-addressed caching](caching.md) — `CasTestCache` schema and `SlotRole` segregation when enabling the `cache` feature.
- [Receipts and telemetry](receipts-and-telemetry.md) — `CompactReceipt`, `CrashCapsule`, and `RunMetrics` contracts.
- [Security](security.md) — `#![forbid(unsafe_code)]`, zero-checkout threat model, and policy authority.
