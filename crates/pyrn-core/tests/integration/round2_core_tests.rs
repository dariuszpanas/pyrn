//! Round 2 performance and soundness regression tests for `pyrn-core`.

use pyrn_core::{ChangedFileSpec, ConfidenceTier, DependencyGraph, GraphConfig, InMemoryTree};

#[test]
fn indexed_asset_prefix_and_suffix_lookup_matches_exact_targets() {
    let mut tree = InMemoryTree::default();
    tree.insert("src/pkg/app.py", b"X = 1\n".to_vec());
    tree.insert("data/fixtures/nested/config.yaml", b"k: 1\n".to_vec());
    tree.insert("other/fixtures/nested/config.yaml", b"k: 2\n".to_vec());
    tree.insert("data/dir_watch/item_a.json", b"{\"a\": 1}\n".to_vec());
    tree.insert("data/dir_watch/sub/item_b.json", b"{\"b\": 2}\n".to_vec());
    tree.insert(
        "tests/test_assets.py",
        br#"
from pathlib import Path

def test_suffix_and_dir():
    _ = Path("nested/config.yaml").read_text()
    _ = Path("data/dir_watch").iterdir()
"#
        .to_vec(),
    );
    tree.insert(
        "tests/test_unrelated.py",
        b"def test_ok():\n    assert True\n".to_vec(),
    );

    let graph = DependencyGraph::build(&tree, None, GraphConfig::default());

    for asset in [
        "data/fixtures/nested/config.yaml",
        "other/fixtures/nested/config.yaml",
        "data/dir_watch/item_a.json",
        "data/dir_watch/sub/item_b.json",
    ] {
        let impact = graph.compute_impact_with_symbols(
            &[ChangedFileSpec::all(asset)],
            ConfidenceTier::StrictImpacted,
        );
        let impacted: Vec<&str> = impact
            .impacted
            .iter()
            .map(|f| f.test_file.as_str())
            .collect();
        assert_eq!(
            impacted,
            vec!["tests/test_assets.py"],
            "expected indexed asset lookup to connect {asset} exclusively to tests/test_assets.py"
        );
    }
}

#[cfg(feature = "cache")]
#[test]
fn cas_lookup_passing_hits_is_lock_free_and_recovers_corrupt_sqlite_db() {
    use pyrn_core::{CachedTestEntry, CasTestCache, SlotRole};

    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("cas_cache.sqlite3");

    // Seed a corrupt non-SQLite database file plus stale WAL/SHM sidecars.
    std::fs::write(&db_path, b"not a valid sqlite database payload at all!").unwrap();
    let wal_path = tmp.path().join("cas_cache.sqlite3-wal");
    let shm_path = tmp.path().join("cas_cache.sqlite3-shm");
    std::fs::write(&wal_path, b"corrupt wal").unwrap();
    std::fs::write(&shm_path, b"corrupt shm").unwrap();

    // `CasTestCache::open` must quarantine the corrupt DB and recreate a clean healthy DB.
    let mut cache = CasTestCache::open(&db_path).expect("recover corrupt sqlite db");
    assert_eq!(cache.stats().unwrap().total_entries, 0);
    let quarantined_exists = std::fs::read_dir(tmp.path()).unwrap().flatten().any(|e| {
        e.file_name()
            .to_string_lossy()
            .starts_with("cas_cache.sqlite3.corrupt.")
    });
    assert!(
        quarantined_exists,
        "corrupt database must be quarantined aside"
    );

    // Insert > 600 passing rows to exercise chunked IN(...) read-only lookups without write tx.
    let entries: Vec<CachedTestEntry> = (0..620)
        .map(|i| CachedTestEntry {
            cache_key: format!("k_{i:04}"),
            role: SlotRole::Agent,
            project_fp: "proj".to_owned(),
            env_fingerprint: "env".to_owned(),
            nodeid: format!("tests/test_{i:04}.py::test_fn"),
            outcome: "passed".to_owned(),
            duration_ms: 1.5,
            commit_sha: "deadbeef".to_owned(),
            witness_128b: "pass".to_owned(),
            confidence_tier: "strict_impacted".to_owned(),
            created_at_epoch_s: 1_700_000_000,
            hit_count: 0,
        })
        .collect();
    assert_eq!(cache.put_passing_batch(&entries).unwrap(), 620);

    let keys: Vec<String> = (0..620).map(|i| format!("k_{i:04}")).collect();
    let hits = cache
        .lookup_passing_hits(SlotRole::Agent, "proj", "env", &keys, true)
        .unwrap();
    assert_eq!(hits.len(), 620);
    // Read-only lookup must not perform synchronous UPDATE hit_count writes.
    let stats = cache.stats().unwrap();
    assert_eq!(stats.total_hits, 0);
    assert!(!stats.hits_tracked);

    // Legacy CacheStats JSON without `hits_tracked` deserializes cleanly (`hits_tracked = false`).
    let mut val = serde_json::to_value(&stats).unwrap();
    val.as_object_mut().unwrap().remove("hits_tracked");
    let legacy: pyrn_core::CacheStats = serde_json::from_value(val).unwrap();
    assert_eq!(legacy.total_hits, 0);
    assert!(!legacy.hits_tracked);
}

#[cfg(feature = "process")]
#[test]
fn git_cat_file_batch_handles_many_modified_python_files_and_comment_only_edits() {
    use std::collections::BTreeMap;
    use std::process::Command;

    use pyrn_core::{ChangedSymbols, PyrnConfig, git_changed_specs_against_base};

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/__init__.py"), "").unwrap();
    for i in 0..40 {
        std::fs::write(
            root.join(format!("src/mod_{i:02}.py")),
            format!("def fn_a():\n    return {i}\n\ndef fn_b():\n    return {i} + 1\n"),
        )
        .unwrap();
    }
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);

    // Modify 20 files with symbol edits (only `fn_a`) and 20 files with comment-only edits.
    for i in 0..20 {
        std::fs::write(
            root.join(format!("src/mod_{i:02}.py")),
            format!(
                "def fn_a():\n    return {}\n\ndef fn_b():\n    return {i} + 1\n",
                i + 100
            ),
        )
        .unwrap();
    }
    for i in 20..40 {
        std::fs::write(
            root.join(format!("src/mod_{i:02}.py")),
            format!(
                "# comment edit\ndef fn_a():\n    return {i}\n\ndef fn_b():\n    return {i} + 1\n"
            ),
        )
        .unwrap();
    }

    let cfg = PyrnConfig::default();
    let specs = git_changed_specs_against_base(root, "HEAD", &cfg).expect("git diff specs");
    assert_eq!(specs.len(), 40);

    let by_path: BTreeMap<String, ChangedSymbols> =
        specs.into_iter().map(|s| (s.path, s.symbols)).collect();
    for i in 0..20 {
        let p = format!("src/mod_{i:02}.py");
        match by_path.get(&p) {
            Some(ChangedSymbols::Some { names }) => {
                assert_eq!(names.len(), 1);
                assert!(names.contains("fn_a"));
            }
            other => panic!("expected ChangedSymbols::Some({{fn_a}}) for {p}, got {other:?}"),
        }
    }
    for i in 20..40 {
        let p = format!("src/mod_{i:02}.py");
        assert_eq!(
            by_path.get(&p),
            Some(&ChangedSymbols::None),
            "expected comment-only edit for {p}"
        );
    }
}

#[cfg(feature = "fs")]
#[test]
fn r2_05_git_add_force_tracked_files_are_indexed_by_load_from_fs() {
    use std::process::Command;

    use pyrn_core::TreeSource;

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    std::fs::create_dir_all(root.join("generated")).unwrap();
    std::fs::create_dir_all(root.join("tests/gen")).unwrap();
    std::fs::write(root.join(".gitignore"), "generated/\ntests/gen/\n").unwrap();
    std::fs::write(root.join("generated/__init__.py"), "").unwrap();
    std::fs::write(root.join("generated/gen_mod.py"), "VAL = 1\n").unwrap();
    std::fs::write(
        root.join("generated/ignored_untracked.py"),
        "UNTRACKED = 1\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/gen/test_gen.py"),
        "from generated.gen_mod import VAL\n\ndef test_val():\n    assert VAL == 1\n",
    )
    .unwrap();

    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", ".gitignore"]);
    git(&[
        "add",
        "-f",
        "generated/__init__.py",
        "generated/gen_mod.py",
        "tests/gen/test_gen.py",
    ]);
    git(&["commit", "-q", "-m", "force add ignored generated files"]);

    let tree = InMemoryTree::load_from_fs(root).expect("load_from_fs");
    assert!(
        tree.get("generated/gen_mod.py").is_some(),
        "force-added tracked module must be indexed"
    );
    assert!(
        tree.get("tests/gen/test_gen.py").is_some(),
        "force-added tracked test must be indexed"
    );
    assert!(
        tree.get("generated/ignored_untracked.py").is_none(),
        "untracked gitignored file must remain excluded"
    );

    let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
    let impact = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("generated/gen_mod.py")],
        ConfidenceTier::StrictImpacted,
    );
    let impacted: Vec<&str> = impact
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert_eq!(impacted, vec!["tests/gen/test_gen.py"]);
}

#[test]
fn r2_05_unindexed_executed_py_files_taint_tests_against_stale_cas() {
    use pyrn_core::{CacheSafety, DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex};

    let mut tree = InMemoryTree::default();
    tree.insert("src/clean.py", b"X = 1\n".to_vec());
    tree.insert(
        "tests/test_codegen.py",
        b"def test_pb2():\n    assert True\n".to_vec(),
    );
    tree.insert(
        "tests/test_junction.py",
        b"def test_junc():\n    assert True\n".to_vec(),
    );
    tree.insert(
        "tests/test_clean.py",
        b"from src.clean import X\n\ndef test_ok():\n    assert X == 1\n".to_vec(),
    );

    let trace_file = DynamicTraceFile {
        tests: vec![
            DynamicTestTrace {
                nodeid: "tests/test_codegen.py::test_pb2".to_owned(),
                file_path: "tests/test_codegen.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec![
                    "generated/messages_pb2.py".to_owned(),
                    "tests/test_codegen.py".to_owned(),
                ],
                ..Default::default()
            },
            // Different nodeid in same file exercises the `by_test_file` fallback path (e.g.
            // import/collection-time execution before test_junc runs).
            DynamicTestTrace {
                nodeid: "tests/test_junction.py::test_sibling".to_owned(),
                file_path: "tests/test_junction.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec![
                    "linked_pkg/helper.py".to_owned(),
                    "tests/test_junction.py".to_owned(),
                ],
                ..Default::default()
            },
            DynamicTestTrace {
                nodeid: "tests/test_clean.py::test_ok".to_owned(),
                file_path: "tests/test_clean.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec![
                    "src/clean.py".to_owned(),
                    "tests/test_clean.py".to_owned(),
                ],
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let dyn_idx = DynamicTraceIndex::from_trace_file(trace_file);
    let graph = DependencyGraph::build(&tree, Some(&dyn_idx), GraphConfig::default());

    let safety_for = |nodeid: &str| -> &CacheSafety {
        let idx = graph
            .tests
            .iter()
            .position(|t| t.nodeid == nodeid)
            .unwrap_or_else(|| panic!("missing test {nodeid}"));
        &graph.test_safety[idx]
    };

    match safety_for("tests/test_codegen.py::test_pb2") {
        CacheSafety::TaintedAlwaysRun { reasons } => {
            assert!(
                reasons
                    .contains(&"unindexed_executed_py_file:generated/messages_pb2.py".to_owned()),
                "expected unindexed_executed_py_file taint for gitignored codegen, got {reasons:?}"
            );
        }
        other => panic!("expected TaintedAlwaysRun for test_pb2, got {other:?}"),
    }

    match safety_for("tests/test_junction.py::test_junc") {
        CacheSafety::TaintedAlwaysRun { reasons } => {
            assert!(
                reasons.contains(&"unindexed_executed_py_file:linked_pkg/helper.py".to_owned()),
                "expected unindexed_executed_py_file taint for junction package, got {reasons:?}"
            );
        }
        other => panic!("expected TaintedAlwaysRun for test_junc, got {other:?}"),
    }

    assert!(
        !safety_for("tests/test_clean.py::test_ok").is_tainted(),
        "clean test executing only indexed .py files must remain cacheable"
    );
}

#[test]
fn r2_10_autouse_conftest_fixture_tracks_transitive_non_autouse_local_imports() {
    use std::collections::BTreeMap;

    use pyrn_core::ConftestPolicy;

    let mut tree = InMemoryTree::default();
    tree.insert("src/__init__.py", Vec::new());
    tree.insert("src/secret.py", b"def get_val():\n    return 1\n".to_vec());
    tree.insert("src/db_only.py", b"def db_val():\n    return 2\n".to_vec());
    tree.insert(
        "tests/conftest.py",
        br#"
import pytest

@pytest.fixture
def helper_fixture():
    from src.secret import get_val
    return get_val()

@pytest.fixture(autouse=True)
def auto_wire(helper_fixture):
    return helper_fixture

@pytest.fixture(autouse=True)
def db_guard(request):
    markers = {"django_db", "transactional_db"}
    if not any(m in request.keywords for m in markers):
        return
    from src.db_only import db_val
    return db_val()
"#
        .to_vec(),
    );
    tree.insert(
        "tests/sub/test_consumer.py",
        b"def test_plain():\n    assert True\n".to_vec(),
    );
    tree.insert(
        "tests/sub/test_db.py",
        b"import pytest\n\n@pytest.mark.django_db\ndef test_with_db(db):\n    assert db is not None\n"
            .to_vec(),
    );

    let cfg = GraphConfig {
        conftest_policy: ConftestPolicy::SmartFixtureScoped,
        ..GraphConfig::default()
    };
    let graph = DependencyGraph::build(&tree, None, cfg.clone());

    let impact_secret = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("src/secret.py")],
        ConfidenceTier::StrictImpacted,
    );
    let impacted_secret: Vec<&str> = impact_secret
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert_eq!(
        impacted_secret,
        vec!["tests/sub/test_consumer.py", "tests/sub/test_db.py"]
    );

    // Verify CAS key invalidation duality on `src/secret.py` edit.
    let keys_before: BTreeMap<String, String> = graph
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    tree.insert("src/secret.py", b"def get_val():\n    return 99\n".to_vec());
    let graph_after = DependencyGraph::build(&tree, None, cfg);
    let keys_after: BTreeMap<String, String> = graph_after
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    assert_ne!(
        keys_before["tests/sub/test_consumer.py::test_plain"],
        keys_after["tests/sub/test_consumer.py::test_plain"],
        "CAS key must invalidate when autouse->non-autouse transitive dep changes"
    );

    // DB-conditional autouse fixture must not spuriously fan out to non-DB test_consumer.py.
    let impact_db = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("src/db_only.py")],
        ConfidenceTier::StrictImpacted,
    );
    let impacted_db: Vec<&str> = impact_db
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert_eq!(impacted_db, vec!["tests/sub/test_db.py"]);
}

#[test]
fn r2_11_later_or_conditional_reassignment_does_not_erase_top_level_loader_alias() {
    let mut tree = InMemoryTree::default();
    tree.insert("src/__init__.py", Vec::new());
    tree.insert("src/target.py", b"VAL = 1\n".to_vec());
    tree.insert(
        "src/loader.py",
        br#"
from importlib import import_module as load_mod

def get_target_val(mod_name):
    return load_mod(mod_name).VAL

if False:
    load_mod = None
"#
        .to_vec(),
    );
    tree.insert(
        "tests/test_loader.py",
        br#"
from src.loader import get_target_val

def test_dynamic():
    assert get_target_val("src." + "target") == 1
"#
        .to_vec(),
    );
    tree.insert(
        "tests/test_other.py",
        b"from src.target import VAL\n\ndef test_other():\n    assert VAL >= 1\n".to_vec(),
    );
    tree.insert(
        "tests/test_unrelated.py",
        b"def test_ok():\n    assert True\n".to_vec(),
    );

    let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
    assert!(
        graph.py_files["src/loader.py"].uses_unresolvable_dynamic_import,
        "conditional reassignment must not erase earlier top-level loader alias"
    );

    let impact = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("src/target.py")],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(impact.effective_tier, ConfidenceTier::StrictImpacted);
    let impacted: Vec<&str> = impact
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert_eq!(
        impacted,
        vec!["tests/test_loader.py", "tests/test_other.py"],
        "dynamic importer must be selected alongside static importer without full fallback"
    );
}

#[test]
fn r2_12_dynamic_listed_dirs_dot_watches_repo_root_files() {
    use std::collections::BTreeMap;

    use pyrn_core::{DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex, UnknownPathPolicy};

    let mut tree = InMemoryTree::default();
    tree.insert("existing.txt", b"ok\n".to_vec());
    tree.insert("sub/nested.txt", b"nested\n".to_vec());
    tree.insert(
        "tests/test_root_ls.py",
        b"def test_ls():\n    assert True\n".to_vec(),
    );
    tree.insert(
        "tests/test_other.py",
        b"def test_other():\n    assert True\n".to_vec(),
    );

    let trace_file = DynamicTraceFile {
        tests: vec![DynamicTestTrace {
            nodeid: "tests/test_root_ls.py::test_ls".to_owned(),
            file_path: "tests/test_root_ls.py".to_owned(),
            outcome: "passed".to_owned(),
            listed_dirs: vec![".".to_owned()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let dyn_idx = DynamicTraceIndex::from_trace_file(trace_file);

    let cfg = GraphConfig {
        unknown_path_policy: UnknownPathPolicy::MappedOnly,
        ..GraphConfig::default()
    };
    let graph = DependencyGraph::build(&tree, Some(&dyn_idx), cfg.clone());

    // Newly added root file `evil.txt` triggers `dir_watch:.<-evil.txt`.
    let impact_new = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("evil.txt")],
        ConfidenceTier::StrictImpacted,
    );
    let impacted_new: Vec<&str> = impact_new
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert_eq!(impacted_new, vec!["tests/test_root_ls.py"]);

    // Existing root file edit impacts `test_root_ls.py` AND invalidates its CAS key.
    let keys_before: BTreeMap<String, String> = graph
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    tree.insert("existing.txt", b"changed\n".to_vec());
    let graph_after = DependencyGraph::build(&tree, Some(&dyn_idx), cfg);
    let keys_after: BTreeMap<String, String> = graph_after
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    assert_ne!(
        keys_before["tests/test_root_ls.py::test_ls"],
        keys_after["tests/test_root_ls.py::test_ls"]
    );
    assert_eq!(
        keys_before["tests/test_other.py::test_other"],
        keys_after["tests/test_other.py::test_other"]
    );

    // Nested subdirectory edits do not fire shallow root `.` watcher.
    let impact_nested = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("sub/nested.txt")],
        ConfidenceTier::StrictImpacted,
    );
    assert!(impact_nested.impacted.is_empty());
}

#[test]
fn r2_13_bare_dotted_string_resolves_through_wildcard_reexport_and_parse_fallback() {
    use std::collections::BTreeMap;

    use pyrn_core::UnknownPathPolicy;

    let mut tree = InMemoryTree::default();
    tree.insert("src/__init__.py", Vec::new());
    tree.insert("src/impl.py", b"def target_fn():\n    return 1\n".to_vec());
    tree.insert("src/facade.py", b"from .impl import *\n".to_vec());
    tree.insert(
        "tests/test_star.py",
        b"TARGET = \"src.facade.target_fn\"\n\ndef test_star():\n    assert TARGET\n".to_vec(),
    );
    tree.insert(
        "tests/test_unrelated.py",
        b"def test_ok():\n    assert True\n".to_vec(),
    );

    let cfg = GraphConfig {
        unknown_path_policy: UnknownPathPolicy::MappedOnly,
        ..GraphConfig::default()
    };
    let graph = DependencyGraph::build(&tree, None, cfg.clone());

    let impact_star = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("src/impl.py")],
        ConfidenceTier::StrictImpacted,
    );
    let impacted_star: Vec<&str> = impact_star
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert_eq!(impacted_star, vec!["tests/test_star.py"]);

    // Verify parse_fallback module also resolves bare dotted strings fail-closed.
    let mut fb_tree = InMemoryTree::default();
    fb_tree.insert("src/__init__.py", Vec::new());
    fb_tree.insert("src/broken.py", b"def (\n".to_vec());
    fb_tree.insert(
        "tests/test_fallback.py",
        b"TARGET = \"src.broken.anything\"\n\ndef test_fb():\n    assert TARGET\n".to_vec(),
    );
    fb_tree.insert(
        "tests/test_unrelated.py",
        b"def test_ok():\n    assert True\n".to_vec(),
    );
    let fb_graph = DependencyGraph::build(&fb_tree, None, cfg.clone());
    let impact_fb = fb_graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("src/broken.py")],
        ConfidenceTier::StrictImpacted,
    );
    let impacted_fb: Vec<&str> = impact_fb
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert_eq!(impacted_fb, vec!["tests/test_fallback.py"]);

    // Verify CAS key invalidation duality for wildcard re-export edit.
    let keys_before: BTreeMap<String, String> = graph
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    tree.insert("src/impl.py", b"def target_fn():\n    return 2\n".to_vec());
    let graph_after = DependencyGraph::build(&tree, None, cfg);
    let keys_after: BTreeMap<String, String> = graph_after
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    assert_ne!(
        keys_before["tests/test_star.py::test_star"],
        keys_after["tests/test_star.py::test_star"]
    );
}

#[cfg(feature = "process")]
#[test]
fn r2_14_case_only_git_mv_emits_deleted_for_old_case_path_and_impacts_old_importer() {
    use std::collections::BTreeMap;
    use std::process::Command;

    use pyrn_core::{ChangedSymbols, PyrnConfig, git_changed_specs_against_base};

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::write(root.join("src/__init__.py"), "").unwrap();
    std::fs::write(root.join("src/helper.py"), "X = 1\n").unwrap();
    std::fs::write(
        root.join("tests/test_old.py"),
        "from src.helper import X\n\ndef test_old():\n    assert X == 1\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/test_other.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);

    git(&["mv", "src/helper.py", "src/Helper.py"]);

    let cfg = PyrnConfig::default();
    let specs = git_changed_specs_against_base(root, "HEAD", &cfg).expect("git specs");
    let by_path: BTreeMap<String, ChangedSymbols> = specs
        .iter()
        .map(|s| (s.path.clone(), s.symbols.clone()))
        .collect();
    assert_eq!(
        by_path.get("src/helper.py"),
        Some(&ChangedSymbols::Deleted),
        "case-only git mv must mark old-case path Deleted even on case-insensitive FS"
    );
    assert_eq!(by_path.get("src/Helper.py"), Some(&ChangedSymbols::All));

    let tree = InMemoryTree::load_from_fs(root).expect("load candidate tree");
    let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
    let impact = graph.compute_impact_with_symbols(&specs, ConfidenceTier::StrictImpacted);
    let impacted: Vec<&str> = impact
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert!(
        impacted.contains(&"tests/test_old.py"),
        "importer of deleted old-case module must be impacted, got {impacted:?}"
    );
}

#[cfg(feature = "process")]
#[test]
fn r2_20_and_r2_47_filter_untracked_bytecode_noise_and_expand_dirty_submodule() {
    use std::process::Command;

    use pyrn_core::{PyrnConfig, UnknownPathPolicy, git_changed_specs_against_base};

    let tmp = tempfile::tempdir().expect("tempdir");
    let sub_origin = tmp.path().join("vendor_origin");
    let root = tmp.path().join("super_repo");
    std::fs::create_dir_all(&sub_origin).unwrap();
    std::fs::create_dir_all(&root).unwrap();

    let git_in = |dir: &std::path::Path, args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git -C {} {args:?} failed: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // Create local submodule origin repository.
    std::fs::write(sub_origin.join("__init__.py"), "").unwrap();
    std::fs::write(sub_origin.join("lib.py"), "def sub_val():\n    return 1\n").unwrap();
    git_in(&sub_origin, &["init", "-q"]);
    git_in(&sub_origin, &["config", "user.email", "test@example.com"]);
    git_in(&sub_origin, &["config", "user.name", "Test"]);
    git_in(&sub_origin, &["add", "."]);
    git_in(&sub_origin, &["commit", "-q", "-m", "sub init"]);

    // Create superproject WITHOUT `.gitignore` (exercises R2-20 untracked cache noise too).
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::write(root.join("src/__init__.py"), "").unwrap();
    std::fs::write(root.join("src/a.py"), "A = 1\n").unwrap();
    std::fs::write(
        root.join("tests/test_a.py"),
        "from src.a import A\n\ndef test_a():\n    assert A == 1\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/test_sub.py"),
        "from vendor_sub.lib import sub_val\n\ndef test_sub():\n    assert sub_val() == 1\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/test_other.py"),
        "def test_other():\n    assert True\n",
    )
    .unwrap();

    git_in(&root, &["init", "-q"]);
    git_in(&root, &["config", "user.email", "test@example.com"]);
    git_in(&root, &["config", "user.name", "Test"]);
    git_in(
        &root,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            sub_origin.to_str().unwrap(),
            "vendor_sub",
        ],
    );
    git_in(&root, &["add", "."]);
    git_in(&root, &["commit", "-q", "-m", "super init"]);

    // R2-20: Create untracked `__pycache__/*.pyc`, `.pytest_cache/`, and `.pyrn-cache/` noise
    // + edit `src/a.py`. Unindexed bytecode/cache files are filtered by `git_replay.rs`, so
    // TIA stays `StrictImpacted` without false `full_verified` fallback.
    std::fs::create_dir_all(root.join("tests/__pycache__")).unwrap();
    std::fs::write(
        root.join("tests/__pycache__/test_a.cpython-312.pyc"),
        b"fake pyc",
    )
    .unwrap();
    std::fs::create_dir_all(root.join(".pytest_cache/v/cache")).unwrap();
    std::fs::write(root.join(".pytest_cache/v/cache/nodeids"), "[]\n").unwrap();
    std::fs::create_dir_all(root.join(".pyrn-cache/agent")).unwrap();
    std::fs::write(root.join(".pyrn-cache/agent/traces.json"), "{}\n").unwrap();
    std::fs::write(root.join("src/a.py"), "A = 2\n").unwrap();

    let cfg = PyrnConfig::default();
    let specs_noise = git_changed_specs_against_base(&root, "HEAD", &cfg).expect("git specs");
    let paths_noise: Vec<&str> = specs_noise.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(
        paths_noise,
        vec!["src/a.py"],
        "unindexed bytecode/cache noise must be filtered out"
    );

    let tree = InMemoryTree::load_from_fs(&root).expect("load_from_fs");
    let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
    let impact_noise =
        graph.compute_impact_with_symbols(&specs_noise, ConfidenceTier::StrictImpacted);
    assert_eq!(impact_noise.effective_tier, ConfidenceTier::StrictImpacted);
    let impacted_noise: Vec<&str> = impact_noise
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert_eq!(impacted_noise, vec!["tests/test_a.py"]);

    // R2-47: Revert `src/a.py` and edit file inside the git submodule `vendor_sub/lib.py`.
    std::fs::write(root.join("src/a.py"), "A = 1\n").unwrap();
    std::fs::write(
        root.join("vendor_sub/lib.py"),
        "def sub_val():\n    return 999\n",
    )
    .unwrap();

    let specs_sub = git_changed_specs_against_base(&root, "HEAD", &cfg).expect("submodule specs");
    let paths_sub: Vec<&str> = specs_sub.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(paths_sub, vec!["vendor_sub/lib.py"]);

    let tree_sub = InMemoryTree::load_from_fs(&root).expect("load_from_fs");
    for policy in [UnknownPathPolicy::MappedOnly, UnknownPathPolicy::Full] {
        let gcfg = GraphConfig {
            unknown_path_policy: policy,
            ..GraphConfig::default()
        };
        let g = DependencyGraph::build(&tree_sub, None, gcfg);
        let impact_sub = g.compute_impact_with_symbols(&specs_sub, ConfidenceTier::StrictImpacted);
        assert_eq!(impact_sub.effective_tier, ConfidenceTier::StrictImpacted);
        let impacted: Vec<&str> = impact_sub
            .impacted
            .iter()
            .map(|f| f.test_file.as_str())
            .collect();
        assert_eq!(impacted, vec!["tests/test_sub.py"]);

        // Bare gitlink dir spec (`vendor_sub`) must also expand soundly to `vendor_sub/*`.
        let impact_bare = g.compute_impact_with_symbols(
            &[ChangedFileSpec::all("vendor_sub")],
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(impact_bare.effective_tier, ConfidenceTier::StrictImpacted);
        let impacted_bare: Vec<&str> = impact_bare
            .impacted
            .iter()
            .map(|f| f.test_file.as_str())
            .collect();
        assert_eq!(impacted_bare, vec!["tests/test_sub.py"]);
    }
}

#[test]
fn r2_29_malformed_pyrn_toml_reports_errors_and_dot_pyrn_toml_wins_precedence() {
    use pyrn_core::PyrnConfig;

    let mut bad_type_tree = InMemoryTree::default();
    bad_type_tree.insert(
        ".pyrn.toml",
        b"[runner]\nworker_mem_mb = \"not_an_int\"\n".to_vec(),
    );
    let cfg_bad = PyrnConfig::from_tree(&bad_type_tree);
    assert!(
        !cfg_bad.config_errors.is_empty(),
        "malformed .pyrn.toml must record config_errors instead of silent discard"
    );
    assert!(
        PyrnConfig::try_from_tree(&bad_type_tree).is_err(),
        "try_from_tree must return Err on malformed .pyrn.toml"
    );

    let mut unknown_key_tree = InMemoryTree::default();
    unknown_key_tree.insert(".pyrn.toml", b"unknown_typo_flag = true\n".to_vec());
    assert!(
        PyrnConfig::try_from_tree(&unknown_key_tree).is_err(),
        "unknown keys in .pyrn.toml must be rejected loudly"
    );

    let mut prec_tree = InMemoryTree::default();
    prec_tree.insert("pyrn.toml", b"source_roots = [\"alt\"]\n".to_vec());
    prec_tree.insert(".pyrn.toml", b"source_roots = [\"src\"]\n".to_vec());
    let cfg_prec = PyrnConfig::try_from_tree(&prec_tree).expect("valid config");
    assert_eq!(
        cfg_prec.source_roots,
        vec!["src".to_owned()],
        ".pyrn.toml must deterministically take precedence over pyrn.toml"
    );
}

#[test]
fn r2_38_sandbox_managed_env_keys_do_not_invalidate_cas_keys() {
    use std::collections::BTreeMap;

    use pyrn_core::{CacheSafety, DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex};

    let mut tree = InMemoryTree::default();
    tree.insert(
        "tests/test_pycache_env.py",
        br#"
import os

def test_reads_pycache_and_flag():
    _ = os.environ.get("PYTHONPYCACHEPREFIX")
    _ = os.environ.get("TMPDIR")
    _ = os.environ.get("PYRN_WORKER_ID")
    _ = os.environ.get("PYRN_PORT_START")
    _ = os.environ.get("DJANGO_LIVE_TEST_SERVER_ADDRESS")
    _ = os.environ.get("PYRN_LANE")
    assert os.environ.get("MY_APP_FLAG", "on") == "on"
"#
        .to_vec(),
    );

    // Also include dynamically traced inherited `PYRN_ROLE` to verify `key.rs` preserves it.
    let mut dyn_env = std::collections::BTreeSet::new();
    dyn_env.insert("PYRN_ROLE".to_owned());
    dyn_env.insert("PYTHONPYCACHEPREFIX".to_owned());
    let dyn_idx = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        tests: vec![DynamicTestTrace {
            nodeid: "tests/test_pycache_env.py::test_reads_pycache_and_flag".to_owned(),
            file_path: "tests/test_pycache_env.py".to_owned(),
            outcome: "passed".to_owned(),
            env_vars_read: dyn_env,
            ..Default::default()
        }],
        ..Default::default()
    });

    let graph = DependencyGraph::build(&tree, Some(&dyn_idx), GraphConfig::default());
    match &graph.test_safety[0] {
        CacheSafety::EnvDependentCacheable { env_keys } => {
            for sandbox_key in [
                "TMPDIR",
                "PYRN_WORKER_ID",
                "PYRN_PORT_START",
                "DJANGO_LIVE_TEST_SERVER_ADDRESS",
            ] {
                assert!(
                    !env_keys.contains(&sandbox_key.to_owned()),
                    "sandbox-managed {sandbox_key} must not be statically tracked"
                );
            }
            assert!(
                env_keys.contains(&"PYRN_LANE".to_owned()),
                "inherited PYRN_LANE must stay tracked in static env_keys"
            );
            assert!(
                env_keys.contains(&"PYRN_ROLE".to_owned()),
                "inherited PYRN_ROLE must stay tracked in dynamic env_keys"
            );
            assert!(env_keys.contains(&"MY_APP_FLAG".to_owned()));
        }
        other => panic!("expected EnvDependentCacheable, got {other:?}"),
    }

    let mut env_a = BTreeMap::new();
    env_a.insert("PYTHONPYCACHEPREFIX".to_owned(), "/tmp/cache_a".to_owned());
    env_a.insert("TMPDIR".to_owned(), "/tmp/a".to_owned());
    env_a.insert("PYRN_WORKER_ID".to_owned(), "w0".to_owned());
    env_a.insert("PYRN_PORT_START".to_owned(), "20000".to_owned());
    env_a.insert(
        "DJANGO_LIVE_TEST_SERVER_ADDRESS".to_owned(),
        "127.0.0.1:20000-20099".to_owned(),
    );
    env_a.insert("PYRN_LANE".to_owned(), "hermetic".to_owned());
    env_a.insert("PYRN_ROLE".to_owned(), "agent".to_owned());
    env_a.insert("MY_APP_FLAG".to_owned(), "on".to_owned());

    let mut env_b = env_a.clone();
    env_b.insert("PYTHONPYCACHEPREFIX".to_owned(), "/tmp/cache_b".to_owned());
    env_b.insert("TMPDIR".to_owned(), "/tmp/b".to_owned());
    env_b.insert("PYRN_WORKER_ID".to_owned(), "w1".to_owned());
    env_b.insert("PYRN_PORT_START".to_owned(), "20100".to_owned());
    env_b.insert(
        "DJANGO_LIVE_TEST_SERVER_ADDRESS".to_owned(),
        "127.0.0.1:20100-20199".to_owned(),
    );

    let mut env_lane = env_b.clone();
    env_lane.insert("PYRN_LANE".to_owned(), "serial".to_owned());

    let mut env_role = env_b.clone();
    env_role.insert("PYRN_ROLE".to_owned(), "ci".to_owned());

    let mut env_flag = env_b.clone();
    env_flag.insert("MY_APP_FLAG".to_owned(), "off".to_owned());

    let key_a = &graph.compute_all_cache_keys(&env_a, ConfidenceTier::StrictImpacted)[0].cache_key;
    let key_b = &graph.compute_all_cache_keys(&env_b, ConfidenceTier::StrictImpacted)[0].cache_key;
    let key_lane =
        &graph.compute_all_cache_keys(&env_lane, ConfidenceTier::StrictImpacted)[0].cache_key;
    let key_role =
        &graph.compute_all_cache_keys(&env_role, ConfidenceTier::StrictImpacted)[0].cache_key;
    let key_flag =
        &graph.compute_all_cache_keys(&env_flag, ConfidenceTier::StrictImpacted)[0].cache_key;

    assert_eq!(
        key_a, key_b,
        "changing sandbox-managed env vars must not cause spurious CAS misses"
    );
    assert_ne!(
        key_b, key_lane,
        "changing inherited static env var PYRN_LANE must invalidate CAS key"
    );
    assert_ne!(
        key_b, key_role,
        "changing inherited dynamic env var PYRN_ROLE must invalidate CAS key"
    );
    assert_ne!(
        key_b, key_flag,
        "changing non-sandbox env var MY_APP_FLAG must invalidate CAS key"
    );
}

#[test]
fn r2_48_setuptools_package_dir_flask_jinja_templates_and_extensionless_resources() {
    use std::collections::BTreeMap;

    use pyrn_core::UnknownPathPolicy;

    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        br#"
[tool.setuptools.package-dir]
"" = "src"
myalias = "custom_code"

[tool.pyrn]
unknown_path_policy = "mapped_only"
"#
        .to_vec(),
    );
    // (a) Named setuptools package-dir alias
    tree.insert("custom_code/__init__.py", b"ROOT_VAL = 1\n".to_vec());
    tree.insert(
        "custom_code/mod.py",
        b"def val():\n    return 42\n".to_vec(),
    );
    tree.insert(
        "tests/test_alias.py",
        b"from myalias.mod import val\n\ndef test_alias():\n    assert val() == 42\n".to_vec(),
    );
    // (b) Flask custom template_folder + Jinja2 extends/include + top-level templates/
    tree.insert("webapp/__init__.py", Vec::new());
    tree.insert(
        "webapp/app.py",
        br#"
from flask import Flask, render_template

def create_app():
    app = Flask(__name__, template_folder="views")
    @app.route("/")
    def index():
        return render_template("child.html")
    return app
"#
        .to_vec(),
    );
    tree.insert(
        "webapp/views/base.html",
        b"<html>{% block body %}{% endblock %}</html>\n".to_vec(),
    );
    tree.insert("webapp/views/part.html", b"<span>partial</span>\n".to_vec());
    tree.insert(
        "webapp/views/child.html",
        b"{% extends 'base.html' %}{% block body %}{% include 'part.html' %}{% endblock %}\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_views.py",
        b"from webapp.app import create_app\n\ndef test_home():\n    assert create_app()\n"
            .to_vec(),
    );
    // (c) Extensionless importlib.resources & pkgutil.get_data assets
    tree.insert("src/respkg/__init__.py", Vec::new());
    tree.insert("src/respkg/sub/__init__.py", Vec::new());
    tree.insert("src/respkg/sub/VERSION_TAG", b"v1\n".to_vec());
    tree.insert("src/respkg/sub/MANIFEST_ID", b"m1\n".to_vec());
    tree.insert(
        "tests/test_ir.py",
        br#"
import importlib.resources as ir

def test_version():
    data = (ir.files("respkg.sub") / "VERSION_TAG").read_text()
    assert data.strip() == "v1"
"#
        .to_vec(),
    );
    tree.insert(
        "tests/test_pkgutil.py",
        br#"
import pkgutil

def test_manifest():
    raw = pkgutil.get_data("respkg.sub", "MANIFEST_ID")
    assert raw.strip() == b"m1"
"#
        .to_vec(),
    );
    tree.insert(
        "tests/test_unrelated.py",
        b"def test_ok():\n    assert True\n".to_vec(),
    );

    let cfg = GraphConfig {
        unknown_path_policy: UnknownPathPolicy::MappedOnly,
        ..GraphConfig::default()
    };
    let graph = DependencyGraph::build(&tree, None, cfg.clone());

    let cases = [
        ("custom_code/__init__.py", vec!["tests/test_alias.py"]),
        ("custom_code/mod.py", vec!["tests/test_alias.py"]),
        ("webapp/views/base.html", vec!["tests/test_views.py"]),
        ("webapp/views/part.html", vec!["tests/test_views.py"]),
        ("src/respkg/sub/VERSION_TAG", vec!["tests/test_ir.py"]),
        ("src/respkg/sub/MANIFEST_ID", vec!["tests/test_pkgutil.py"]),
    ];

    for (changed, expected) in cases {
        let impact = graph.compute_impact_with_symbols(
            &[ChangedFileSpec::all(changed)],
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(
            impact.effective_tier,
            ConfidenceTier::StrictImpacted,
            "expected StrictImpacted (no full fallback) for {changed}"
        );
        let impacted: Vec<&str> = impact
            .impacted
            .iter()
            .map(|f| f.test_file.as_str())
            .collect();
        assert_eq!(
            impacted, expected,
            "wrong impacted tests for changed file {changed}"
        );
    }

    // Verify CAS key invalidation duality for transitive Jinja2 `base.html` and extensionless resource.
    let keys_before: BTreeMap<String, String> = graph
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    tree.insert(
        "webapp/views/base.html",
        b"<html>CHANGED{% block body %}{% endblock %}</html>\n".to_vec(),
    );
    tree.insert("src/respkg/sub/VERSION_TAG", b"v2\n".to_vec());
    let graph_after = DependencyGraph::build(&tree, None, cfg);
    let keys_after: BTreeMap<String, String> = graph_after
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    assert_ne!(
        keys_before["tests/test_views.py::test_home"], keys_after["tests/test_views.py::test_home"],
        "editing base.html extended by child.html must invalidate test_views CAS key"
    );
    assert_ne!(
        keys_before["tests/test_ir.py::test_version"], keys_after["tests/test_ir.py::test_version"],
        "editing extensionless VERSION_TAG must invalidate test_ir CAS key"
    );
    assert_eq!(
        keys_before["tests/test_unrelated.py::test_ok"],
        keys_after["tests/test_unrelated.py::test_ok"]
    );
}

#[test]
fn r2_05_compiled_template_in_executed_py_files_stays_cacheable_and_invalidates_cas() {
    use std::collections::BTreeMap;

    use pyrn_core::{DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex, UnknownPathPolicy};

    let mut tree = InMemoryTree::default();
    tree.insert(
        "webapp/templates/base.html",
        b"<html><body>v1</body></html>\n".to_vec(),
    );
    tree.insert(
        "tests/test_flask_tpl.py",
        b"def test_render():\n    assert True\n".to_vec(),
    );
    tree.insert(
        "tests/test_unindexed_tpl.py",
        b"def test_missing():\n    assert True\n".to_vec(),
    );
    tree.insert(
        "tests/test_other.py",
        b"def test_other():\n    assert True\n".to_vec(),
    );

    let trace_file = DynamicTraceFile {
        tests: vec![
            DynamicTestTrace {
                nodeid: "tests/test_flask_tpl.py::test_render".to_owned(),
                file_path: "tests/test_flask_tpl.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec![
                    "tests/test_flask_tpl.py".to_owned(),
                    "webapp/templates/base.html".to_owned(),
                ],
                ..Default::default()
            },
            DynamicTestTrace {
                nodeid: "tests/test_unindexed_tpl.py::test_missing".to_owned(),
                file_path: "tests/test_unindexed_tpl.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec![
                    "tests/test_unindexed_tpl.py".to_owned(),
                    "ignored/secret.html".to_owned(),
                ],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let dyn_idx = DynamicTraceIndex::from_trace_file(trace_file);
    let cfg = GraphConfig {
        unknown_path_policy: UnknownPathPolicy::MappedOnly,
        ..GraphConfig::default()
    };
    let graph = DependencyGraph::build(&tree, Some(&dyn_idx), cfg.clone());

    let idx_render = graph
        .tests
        .iter()
        .position(|t| t.nodeid == "tests/test_flask_tpl.py::test_render")
        .unwrap();
    assert!(
        !graph.test_safety[idx_render].is_tainted(),
        "indexed compiled template in executed_py_files must remain cacheable, got {:?}",
        graph.test_safety[idx_render]
    );

    let idx_missing = graph
        .tests
        .iter()
        .position(|t| t.nodeid == "tests/test_unindexed_tpl.py::test_missing")
        .unwrap();
    assert!(
        graph.test_safety[idx_missing].is_tainted(),
        "unindexed template in executed_py_files must still be tainted"
    );

    // TIA must select `tests/test_flask_tpl.py` when `webapp/templates/base.html` changes.
    let impact = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("webapp/templates/base.html")],
        ConfidenceTier::StrictImpacted,
    );
    let impacted: Vec<&str> = impact
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert_eq!(impacted, vec!["tests/test_flask_tpl.py"]);

    // CAS key must invalidate when `webapp/templates/base.html` content changes.
    let keys_before: BTreeMap<String, String> = graph
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    tree.insert(
        "webapp/templates/base.html",
        b"<html><body>v2</body></html>\n".to_vec(),
    );
    let graph_after = DependencyGraph::build(&tree, Some(&dyn_idx), cfg);
    let keys_after: BTreeMap<String, String> = graph_after
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    assert_ne!(
        keys_before["tests/test_flask_tpl.py::test_render"],
        keys_after["tests/test_flask_tpl.py::test_render"],
        "editing indexed compiled template must invalidate test CAS key"
    );
    assert_eq!(
        keys_before["tests/test_other.py::test_other"],
        keys_after["tests/test_other.py::test_other"]
    );
}

#[test]
fn r2_48_importlib_resources_files_div_preserves_package_and_ancestor_init_deps() {
    use std::collections::BTreeMap;

    use pyrn_core::UnknownPathPolicy;

    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        b"[tool.setuptools.package-dir]\n\"\" = \"src\"\n".to_vec(),
    );
    tree.insert("src/respkg/__init__.py", b"INIT_VER = 1\n".to_vec());
    tree.insert("src/respkg/sub/__init__.py", b"SUB_VER = 1\n".to_vec());
    tree.insert("src/respkg/ROOT_TAG", b"r1\n".to_vec());
    tree.insert("src/respkg/sub/VERSION_TAG", b"v1\n".to_vec());
    tree.insert(
        "tests/test_sub_res.py",
        br#"
import importlib.resources as ir

def test_sub_tag():
    assert (ir.files("respkg.sub") / "VERSION_TAG").read_text().strip() == "v1"
"#
        .to_vec(),
    );
    tree.insert(
        "tests/test_root_res.py",
        br#"
import importlib.resources as ir

def test_root_tag():
    assert (ir.files("respkg") / "ROOT_TAG").read_text().strip() == "r1"
"#
        .to_vec(),
    );
    tree.insert(
        "tests/test_other.py",
        b"def test_other():\n    assert True\n".to_vec(),
    );

    let cfg = GraphConfig {
        unknown_path_policy: UnknownPathPolicy::MappedOnly,
        ..GraphConfig::default()
    };
    let graph = DependencyGraph::build(&tree, None, cfg.clone());

    // Editing subpackage initializer must impact `test_sub_res.py` under `mapped_only`.
    let impact_sub_init = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("src/respkg/sub/__init__.py")],
        ConfidenceTier::StrictImpacted,
    );
    let impacted_sub_init: Vec<&str> = impact_sub_init
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert_eq!(impacted_sub_init, vec!["tests/test_sub_res.py"]);

    // Editing ancestor/root package initializer must impact BOTH `test_root_res.py` and `test_sub_res.py`.
    let impact_root_init = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("src/respkg/__init__.py")],
        ConfidenceTier::StrictImpacted,
    );
    let impacted_root_init: Vec<&str> = impact_root_init
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert_eq!(
        impacted_root_init,
        vec!["tests/test_root_res.py", "tests/test_sub_res.py"]
    );

    // CAS keys must invalidate when either package initializer changes.
    let keys_before: BTreeMap<String, String> = graph
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();

    let mut tree_sub_edit = tree.clone();
    tree_sub_edit.insert("src/respkg/sub/__init__.py", b"SUB_VER = 2\n".to_vec());
    let keys_after_sub: BTreeMap<String, String> =
        DependencyGraph::build(&tree_sub_edit, None, cfg.clone())
            .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
            .into_iter()
            .map(|r| (r.nodeid, r.cache_key))
            .collect();
    assert_ne!(
        keys_before["tests/test_sub_res.py::test_sub_tag"],
        keys_after_sub["tests/test_sub_res.py::test_sub_tag"],
        "editing respkg.sub.__init__ must invalidate test_sub_tag CAS key"
    );
    assert_eq!(
        keys_before["tests/test_other.py::test_other"],
        keys_after_sub["tests/test_other.py::test_other"]
    );

    let mut tree_root_edit = tree;
    tree_root_edit.insert("src/respkg/__init__.py", b"INIT_VER = 2\n".to_vec());
    let keys_after_root: BTreeMap<String, String> =
        DependencyGraph::build(&tree_root_edit, None, cfg)
            .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
            .into_iter()
            .map(|r| (r.nodeid, r.cache_key))
            .collect();
    assert_ne!(
        keys_before["tests/test_sub_res.py::test_sub_tag"],
        keys_after_root["tests/test_sub_res.py::test_sub_tag"],
        "editing ancestor respkg.__init__ must invalidate test_sub_tag CAS key"
    );
    assert_ne!(
        keys_before["tests/test_root_res.py::test_root_tag"],
        keys_after_root["tests/test_root_res.py::test_root_tag"],
        "editing respkg.__init__ must invalidate test_root_tag CAS key"
    );
    assert_eq!(
        keys_before["tests/test_other.py::test_other"],
        keys_after_root["tests/test_other.py::test_other"]
    );
}

#[cfg(feature = "process")]
#[test]
fn r2_20_indexed_egg_info_metadata_read_by_test_is_selected_by_git_tia() {
    use std::collections::BTreeMap;
    use std::process::Command;

    use pyrn_core::{PyrnConfig, git_changed_specs_against_base};

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::write(
        root.join("tests/test_meta.py"),
        "def test_pkg_info():\n    assert 'demo' in open('my_pkg.egg-info/PKG-INFO').read()\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/test_other.py"),
        "def test_other():\n    assert True\n",
    )
    .unwrap();

    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);

    // Untracked `my_pkg.egg-info/PKG-INFO` is indexed by `InMemoryTree` AND consumed by `test_meta.py`.
    std::fs::create_dir_all(root.join("my_pkg.egg-info")).unwrap();
    std::fs::write(
        root.join("my_pkg.egg-info/PKG-INFO"),
        "Name: demo\nVersion: 1.0\n",
    )
    .unwrap();

    let cfg = PyrnConfig::default();
    let specs = git_changed_specs_against_base(root, "HEAD", &cfg).expect("git specs");
    let paths: Vec<&str> = specs.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(paths, vec!["my_pkg.egg-info/PKG-INFO"]);

    let tree_v1 = InMemoryTree::load_from_fs(root).expect("load_from_fs v1");
    let graph_v1 = DependencyGraph::build(&tree_v1, None, GraphConfig::default());
    let impact = graph_v1.compute_impact_with_symbols(&specs, ConfidenceTier::StrictImpacted);
    assert_eq!(impact.effective_tier, ConfidenceTier::StrictImpacted);
    let impacted: Vec<&str> = impact
        .impacted
        .iter()
        .map(|f| f.test_file.as_str())
        .collect();
    assert_eq!(
        impacted,
        vec!["tests/test_meta.py"],
        "test reading indexed egg-info metadata must be selected by Git TIA"
    );

    // Editing `my_pkg.egg-info/PKG-INFO` must also invalidate `test_meta`'s CAS key.
    let keys_v1: BTreeMap<String, String> = graph_v1
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    std::fs::write(
        root.join("my_pkg.egg-info/PKG-INFO"),
        "Name: demo\nVersion: 2.0\n",
    )
    .unwrap();
    let tree_v2 = InMemoryTree::load_from_fs(root).expect("load_from_fs v2");
    let graph_v2 = DependencyGraph::build(&tree_v2, None, GraphConfig::default());
    let keys_v2: BTreeMap<String, String> = graph_v2
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    assert_ne!(
        keys_v1["tests/test_meta.py::test_pkg_info"],
        keys_v2["tests/test_meta.py::test_pkg_info"]
    );
    assert_eq!(
        keys_v1["tests/test_other.py::test_other"],
        keys_v2["tests/test_other.py::test_other"]
    );

    // Unreferenced repo-local `.dist-info/METADATA` or `.egg-info/PKG-INFO` must fail closed
    // under `unknown_path_policy=full` so static-only TIA never skips `importlib.metadata` readers.
    std::fs::create_dir_all(root.join("demo.dist-info")).unwrap();
    std::fs::write(
        root.join("demo.dist-info/METADATA"),
        "Name: demo\nVersion: 1.0\n",
    )
    .unwrap();
    let tree_v3 = InMemoryTree::load_from_fs(root).expect("load_from_fs v3");
    let graph_v3 = DependencyGraph::build(&tree_v3, None, GraphConfig::default());
    let impact_unreferenced = graph_v3.compute_impact_with_symbols(
        &[ChangedFileSpec::all("demo.dist-info/METADATA")],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(
        impact_unreferenced.effective_tier,
        ConfidenceTier::FullVerified,
        "unreferenced repo-local .dist-info/METADATA must fail closed under unknown_path_policy=full"
    );
}

#[test]
fn dynamic_trace_v2_strips_raw_env_values_deduplicates_and_reads_legacy_v1() {
    use pyrn_core::{
        DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex, TRACE_SCHEMA_VERSION_V2,
    };
    use std::collections::{BTreeMap, BTreeSet};

    // 1. Legacy schema v1 JSON containing raw secret values in `env_vars_read` MUST still parse,
    //    preserving only variable names and discarding all raw values.
    let legacy_v1_json = r#"{
        "schema_version": 1,
        "python_version": "3.12.9",
        "monitoring_backend": "pyrn-worker.sys.monitoring+audit+environ",
        "total_wall_ms": 12.5,
        "tests": [
            {
                "nodeid": "tests/test_auth.py::test_login",
                "file_path": "tests/test_auth.py",
                "outcome": "passed",
                "duration_ms": 4.2,
                "executed_py_files": ["src/auth.py", "tests/test_auth.py"],
                "executed_symbols": [],
                "read_assets": [],
                "listed_dirs": [],
                "env_vars_read": {
                    "API_SECRET_TOKEN": "super-secret-do-not-store",
                    "ABSENT_FLAG": null
                },
                "fixtures": [],
                "markers": [],
                "taint_reasons": []
            }
        ]
    }"#;
    let legacy_idx = DynamicTraceIndex::from_json_str(legacy_v1_json)
        .expect("legacy v1 trace JSON must remain readable");
    let legacy_tr = legacy_idx
        .by_nodeid
        .get("tests/test_auth.py::test_login")
        .expect("legacy trace record");
    assert_eq!(
        legacy_tr.env_vars_read,
        BTreeSet::from(["ABSENT_FLAG".to_owned(), "API_SECRET_TOKEN".to_owned()]),
        "v1 reader must preserve all observed env var names"
    );

    // 2. Schema v2 compaction deduplicates shared file-level dependencies across parametrized
    //    tests, omits empty fields, never stores raw env values, and round-trips losslessly.
    let shared_py: Vec<String> = (0..25)
        .map(|i| format!("src/service/module_{i:02}.py"))
        .collect();
    let shared_env: BTreeSet<String> = (0..12).map(|i| format!("APP_CONFIG_VAR_{i:02}")).collect();
    let mut raw_traces = Vec::new();
    for case in 0..20 {
        let mut py = shared_py.clone();
        py.push("tests/test_param.py".to_owned());
        let mut assets = vec!["config/defaults.yaml".to_owned()];
        if case == 7 {
            assets.push("config/special_case_7.yaml".to_owned());
        }
        let mut env = shared_env.clone();
        if case == 3 {
            env.insert("CASE_3_ONLY_VAR".to_owned());
        }
        raw_traces.push(DynamicTestTrace {
            nodeid: format!("tests/test_param.py::test_case[{case}]"),
            file_path: "tests/test_param.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 1.5,
            executed_py_files: py,
            read_assets: assets,
            env_vars_read: env,
            fixtures: vec!["tmp_path".to_owned()],
            markers: vec!["parametrize".to_owned()],
            ..Default::default()
        });
    }

    let uncompacted_v1_like = DynamicTraceFile {
        schema_version: 1,
        python_version: "3.12.9".to_owned(),
        monitoring_backend: "pyrn-worker".to_owned(),
        total_wall_ms: 30.0,
        file_shared: BTreeMap::new(),
        tests: raw_traces.clone(),
    };
    let compacted_v2 = DynamicTraceFile::compact_v2(
        &raw_traces,
        30.0,
        "3.12.9".to_owned(),
        "pyrn-worker".to_owned(),
    );
    assert_eq!(compacted_v2.schema_version, TRACE_SCHEMA_VERSION_V2);
    assert!(
        compacted_v2.file_shared.contains_key("tests/test_param.py"),
        "multi-test file must factor shared dependencies into file_shared"
    );

    let uncompacted_bytes = serde_json::to_vec(&uncompacted_v1_like).unwrap();
    let compacted_bytes = serde_json::to_vec(&compacted_v2).unwrap();
    assert!(
        compacted_bytes.len() * 3 < uncompacted_bytes.len(),
        "schema v2 file_shared deduplication must shrink trace by >3x for 20-case file: v2={}B vs uncompacted={}B",
        compacted_bytes.len(),
        uncompacted_bytes.len()
    );

    let json_text = String::from_utf8(compacted_bytes).unwrap();
    assert!(
        !json_text.contains("\"executed_symbols\":[]")
            && !json_text.contains("\"listed_dirs\":[]")
            && !json_text.contains("\"taint_reasons\":[]"),
        "empty collections must be omitted from serialized JSON: {json_text}"
    );

    // Round-trip through `DynamicTraceIndex::from_json_str` must restore 100% of every test's deps!
    let expanded_idx = DynamicTraceIndex::from_json_str(&json_text).unwrap();
    assert_eq!(expanded_idx.trace_count, 20);
    let c3 = expanded_idx
        .by_nodeid
        .get("tests/test_param.py::test_case[3]")
        .unwrap();
    assert!(c3.env_vars_read.contains("CASE_3_ONLY_VAR"));
    assert!(c3.env_vars_read.contains("APP_CONFIG_VAR_00"));
    assert_eq!(c3.executed_py_files.len(), 26);
    assert_eq!(c3.read_assets, vec!["config/defaults.yaml".to_owned()]);

    let c7 = expanded_idx
        .by_nodeid
        .get("tests/test_param.py::test_case[7]")
        .unwrap();
    assert!(!c7.env_vars_read.contains("CASE_3_ONLY_VAR"));
    assert_eq!(
        c7.read_assets,
        vec![
            "config/defaults.yaml".to_owned(),
            "config/special_case_7.yaml".to_owned()
        ]
    );
}
