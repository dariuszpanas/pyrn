use pyrn_core::{
    CompactReceipt, ConfidenceTier, CrashCapsule, DEFAULT_METRICS_PREFIX, DOMAIN_AST_BLOB,
    DOMAIN_AST_PREAMBLE, DOMAIN_AST_SYMBOL, DOMAIN_COLLECTION_KEY, DOMAIN_ENV_FP,
    DOMAIN_PROJECT_FP, DOMAIN_RAW_BLOB, DOMAIN_TEST_KEY, DependencyGraph, DynamicImportSource,
    DynamicTraceFile, DynamicTraceIndex, ExecVerdict, FileCollectionKeyRecord, InMemoryTree,
    MAX_RECEIPT_BYTES, PlanOptions, PyrnConfig, RunFinishedDetailed, RunMetrics, SharedFileTrace,
    SlotRole, StreamEvent, TRACE_SCHEMA_VERSION_V2, TestCacheKeyRecord, TestPlan, TreeSource,
    blake3_domain_hex, diff_python_symbols, diff_trees_with_symbols, normalize_rel_path,
    parse_python_file, plan_python_tests,
};
use std::collections::BTreeMap;

/// Compile- and behavior-test the exact "Complete copy-paste Rust example" and `SnapshotTree`
/// adapter documented in `docs/embedding.md`, plus verify every symbol listed in the `default`
/// feature matrix is re-exported directly from the `pyrn_core` crate root (including under
/// `cargo test -p pyrn-core --no-default-features`).
#[test]
fn embedding_docs_example_and_root_reexports_compile_and_execute() {
    struct SnapshotTree {
        paths: Vec<String>,
        blobs: BTreeMap<String, Vec<u8>>,
    }

    impl SnapshotTree {
        fn new(entries: impl IntoIterator<Item = (String, Vec<u8>)>) -> Self {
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

    let snap = SnapshotTree::new([("src\\pkg\\m.py".to_owned(), b"X = 1\n".to_vec())]);
    assert_eq!(snap.paths(), &["src/pkg/m.py".to_owned()]);
    assert!(snap.contains("src/pkg/m.py"));
    assert!(snap.raw_blob_hash("src/pkg/m.py").is_some());

    // Execute the exact "Complete copy-paste Rust example" from `docs/embedding.md`.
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

    let mut candidate = base.clone();
    candidate.insert(
        "src/math_utils.py",
        b"def add(a, b):\n    return a + b + 0\n\ndef mul(a, b):\n    return a * b\n".to_vec(),
    );

    let dynamic: Option<DynamicTraceIndex> = None;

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

    let plan: TestPlan = plan_python_tests(Some(&base), &candidate, dynamic.as_ref(), &opts);
    assert_eq!(plan.selected_files, vec!["tests/test_add.py".to_owned()]);
    assert_eq!(plan.impact.symbol_pruned_edges, 1);
    assert_eq!(plan.receipt.verdict, ExecVerdict::Pass);

    let receipt_bytes = plan.receipt.to_bounded_json();
    assert!(receipt_bytes.len() <= MAX_RECEIPT_BYTES);
    assert!(
        plan.metrics
            .to_kv_line(DEFAULT_METRICS_PREFIX)
            .starts_with("PYRN_METRIC ")
    );

    // Exercise all remaining crate-root `default`-feature re-exports documented in `docs/embedding.md`.
    let cfg = PyrnConfig::try_from_tree(&base).expect("valid .pyrn.toml");
    assert_eq!(cfg.testpaths, PyrnConfig::from_tree(&base).testpaths);
    let raw_before = base.raw_blob_hash("src/math_utils.py").unwrap();
    let raw_after = candidate.raw_blob_hash("src/math_utils.py").unwrap();
    let parsed_before = parse_python_file(
        "src/math_utils.py",
        base.get("src/math_utils.py").unwrap(),
        &raw_before,
        &cfg,
    );
    let parsed_after = parse_python_file(
        "src/math_utils.py",
        candidate.get("src/math_utils.py").unwrap(),
        &raw_after,
        &cfg,
    );
    let _ = diff_python_symbols(&parsed_before, &parsed_after);
    let _ = diff_trees_with_symbols(&base, &candidate, &cfg);

    let graph = DependencyGraph::build(&candidate, None, pyrn_core::GraphConfig::default());
    let _: Vec<TestCacheKeyRecord> =
        graph.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
    let selected_set = plan.selected_files.iter().cloned().collect();
    let _ = graph.compute_cache_keys_for_files(
        &selected_set,
        &BTreeMap::new(),
        ConfidenceTier::StrictImpacted,
    );
    let _: FileCollectionKeyRecord = graph.compute_file_collection_key_for_path(
        "tests/test_add.py",
        &BTreeMap::new(),
        ConfidenceTier::StrictImpacted,
    );

    let finished = RunFinishedDetailed::new(ExecVerdict::Pass, 0, 12, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    assert_eq!(finished.event_type, "run_finished");
    let trace_bundle = DynamicTraceFile {
        schema_version: TRACE_SCHEMA_VERSION_V2,
        python_version: "3.12".to_owned(),
        monitoring_backend: "sys.monitoring".to_owned(),
        total_wall_ms: 0.0,
        file_shared: BTreeMap::<String, SharedFileTrace>::new(),
        tests: Vec::new(),
    };
    let trace_json = serde_json::to_string(&trace_bundle).unwrap();
    let _ = (
        CompactReceipt::SCHEMA_V1,
        CrashCapsule::from_failure("pyrn", "tests/test_add.py::test_add", "AssertionError"),
        RunMetrics::default(),
        StreamEvent::TestFinished {
            nodeid: "tests/test_add.py::test_add".to_owned(),
            outcome: pyrn_core::TestOutcome::Passed,
            duration_ms: 1.0,
            worker_id: "w0".to_owned(),
            fast_path: false,
        },
        DynamicTraceIndex::from_json_str(&trace_json).expect("empty v2 trace"),
        Option::<DynamicImportSource>::None,
        blake3_domain_hex(DOMAIN_RAW_BLOB, b"abc"),
        DOMAIN_AST_BLOB,
        DOMAIN_AST_SYMBOL,
        DOMAIN_AST_PREAMBLE,
        DOMAIN_TEST_KEY,
        DOMAIN_COLLECTION_KEY,
        DOMAIN_ENV_FP,
        DOMAIN_PROJECT_FP,
    );

    // Ensure `docs/embedding.md` keeps `..PlanOptions::default()` and documents all `PlanOptions` fields.
    let embedding_doc = include_str!("../../../../docs/embedding.md");
    assert!(
        embedding_doc.contains("..PlanOptions::default()"),
        "docs/embedding.md PlanOptions example must include ..PlanOptions::default()"
    );
    for field in [
        "`tier`",
        "`role`",
        "`platform_tag`",
        "`python_version`",
        "`django_settings_module`",
        "`env_values`",
        "`explicit_changed`",
        "`extra_ignore`",
        "`extra_ignore_globs`",
        "`trusted_is_django_project`",
        "`extra_tia_exclude`",
        "`extra_exempt_dynamic_imports`",
        "`include_cache_keys`",
        "`authoritative_config`",
    ] {
        assert!(
            embedding_doc.contains(field),
            "docs/embedding.md PlanOptions table missing field {field}"
        );
    }
}

#[cfg(feature = "cache")]
#[test]
fn embedding_docs_cache_feature_reexports_exist() {
    let _ = (
        Option::<pyrn_core::CasTestCache>::None,
        Option::<pyrn_core::CachedTestEntry>::None,
        Option::<pyrn_core::CachedEmptyCollectionEntry>::None,
        Option::<pyrn_core::CacheStats>::None,
    );
}
