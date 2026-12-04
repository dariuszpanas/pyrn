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
    assert_eq!(cache.stats().unwrap().total_hits, 0);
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
