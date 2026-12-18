//! Regression tests for issue #154 in `pyrn-core`:
//! - Platform-aware Windows case-insensitive environment key & allowlist-prefix folding across
//!   `DependencyGraph`, `compute_all_cache_keys`, `compute_cache_keys_for_files`,
//!   `compute_file_collection_keys`, and `plan_python_tests` (while keeping POSIX case-sensitive).
//! - Preservation of `SymbolKind::Constant`, `SymbolKind::Class`, and re-exported `ImportedName`
//!   invalidation on `DynamicTracePy` edges under `--trace-symbols` while keeping uncalled
//!   `SymbolKind::Function` pruning intact.

use std::collections::{BTreeMap, BTreeSet};

use pyrn_core::{
    CacheSafety, ChangedFileSpec, ChangedSymbols, ConfidenceTier, DependencyGraph,
    DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex, EdgeKind, GraphConfig, InMemoryTree,
    PlanOptions, TRACE_SCHEMA_VERSION_V2, UnknownPathPolicy, plan_python_tests,
};

#[test]
fn run_module_finder_requires_every_call_and_preserves_observed_dependencies() {
    const FILE: &str = "tests/test_run.py";
    const BACKEND: &str = "sys.monitoring+audit+environ+symbols+reflect_lines";
    const SIBLING: &str = "examples/unused.py";
    let mut tree = InMemoryTree::default();
    tree.insert(FILE, b"import runpy\nimport pytest\n@pytest.mark.parametrize('target', ['one', 'two'])\ndef test_run(target):\n    runpy.run_module(f'examples.{target}', run_name='__main__')\n".to_vec());
    tree.insert("examples/__init__.py", Vec::new());
    tree.insert(
        "examples/one.py",
        b"from helper import value\nprint(value)\n".to_vec(),
    );
    tree.insert("examples/two.py", b"print(2)\n".to_vec());
    tree.insert("helper.py", b"value = 1\n".to_vec());
    tree.insert(SIBLING, b"from other import value\n".to_vec());
    tree.insert("other.py", b"value = 2\n".to_vec());
    let rows = ["one", "two"].map(|name| {
        let path = format!("examples/{name}.py");
        DynamicTestTrace {
            nodeid: format!("{FILE}::test_run[{name}]"),
            file_path: FILE.to_owned(),
            outcome: "passed".to_owned(),
            executed_py_files: vec![FILE.to_owned(), path.clone()],
            executed_symbols: vec![format!("{FILE}::test_run"), format!("{path}::<module>")],
            read_assets: vec![path.clone()],
            boot_absent_assets: vec![format!("examples/{name}")],
            verified_run_module: Some(path),
            listed_dirs: vec!["examples".to_owned()],
            finder_dirs: vec!["examples".to_owned()],
            ..DynamicTestTrace::default()
        }
    });
    let key = |tree: &InMemoryTree, traces: &[DynamicTestTrace], backend: &str| {
        let index = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
            traces,
            0.0,
            "3.12.15".to_owned(),
            backend.to_owned(),
        ));
        let graph = DependencyGraph::build_with_verified_boot_absence(
            tree,
            Some(&index),
            GraphConfig::default(),
            &BTreeSet::from(["examples/one".to_owned(), "examples/two".to_owned()]),
        );
        assert!(graph.py_files[FILE].uses_dynamic_file_exec);
        graph
            .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|r| r.file_path == FILE)
            .unwrap()
    };
    let mut warm = rows.clone();
    for row in &mut warm {
        row.listed_dirs.clear();
        row.finder_dirs.clear();
    }
    assert!(!key(&tree, &warm, BACKEND).safety.is_tainted());
    warm[1].read_assets.clear();
    warm[1].executed_py_files.truncate(1);
    assert!(key(&tree, &warm, BACKEND).safety.is_tainted());
    warm[1].verified_run_module = None;
    assert!(key(&tree, &warm, BACKEND).safety.is_tainted());

    let before = key(&tree, &rows, BACKEND);
    assert!(!before.safety.is_tainted(), "{before:?}");
    let mut unrelated = tree.clone();
    unrelated.insert("other.py", b"value = 3\n".to_vec());
    assert_eq!(before.cache_key, key(&unrelated, &rows, BACKEND).cache_key);
    // Even bytes of unexecuted siblings remain covered. Only their imports
    // are out of scope. A transitive import of the target stays covered too.
    for path in ["helper.py", "examples/one.py", "examples/two.py", SIBLING] {
        let mut edited = tree.clone();
        edited.insert(path, b"value = 4\n".to_vec());
        assert_ne!(
            before.cache_key,
            key(&edited, &rows, BACKEND).cache_key,
            "{path}"
        );
    }
    for mode in [
        "incomplete",
        "unverified",
        "read",
        "import",
        "scan",
        "unobserved",
        "partial",
    ] {
        let mut altered = rows.clone();
        let mut backend = BACKEND;
        match mode {
            "incomplete" => altered[1].verified_run_module = None,
            "unverified" => backend = "sys.monitoring+audit+environ+symbols",
            "read" => altered[1].read_assets.push(SIBLING.to_owned()),
            "import" => altered[1]
                .executed_symbols
                .push(format!("{SIBLING}::<module>")),
            "scan" => altered[1].finder_dirs.clear(),
            "unobserved" => altered[1].executed_py_files.truncate(1),
            "partial" => altered[1].executed_symbols.truncate(1),
            _ => unreachable!(),
        }
        let initial = key(&tree, &altered, backend);
        assert!(
            initial.safety.is_tainted()
                || initial.cache_key != key(&unrelated, &altered, backend).cache_key,
            "{mode}"
        );
    }
}

#[test]
fn finder_listing_tracks_contents_without_executing_unrelated_functions() {
    const FILE: &str = "tests/test_lookup.py";
    const PATH: &str = "pkg/other.py";
    let mut tree = InMemoryTree::default();
    // An ordinary scan widens the named import to all exports. The finder
    // listing alone must not make send() part of the executable dependency.
    tree.insert(
        FILE,
        b"from pkg.other import safe\ndef test_lookup(): assert safe() == 7\n".to_vec(),
    );
    tree.insert("pkg/__init__.py", Vec::new());
    tree.insert(
        PATH,
        b"import requests\ndef safe(): return 7\ndef send(): requests.put('url')\n".to_vec(),
    );
    let mut changed = tree.clone();
    changed.insert(
        PATH,
        b"import requests\ndef safe(): return 7\ndef send(): requests.put('new')\n".to_vec(),
    );
    let trace = DynamicTestTrace {
        nodeid: format!("{FILE}::test_lookup"),
        file_path: FILE.to_owned(),
        outcome: "passed".to_owned(),
        listed_dirs: vec!["pkg".to_owned()],
        finder_dirs: vec!["pkg".to_owned()],
        executed_py_files: vec![FILE.to_owned()],
        executed_symbols: vec![format!("{FILE}::test_lookup"), format!("{PATH}::safe")],
        ..DynamicTestTrace::default()
    };
    let keys = |tree: &InMemoryTree, observations: &[DynamicTestTrace], backend: &str| {
        let index = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
            observations,
            0.0,
            "3.12.15".to_owned(),
            backend.to_owned(),
        ));
        let graph = DependencyGraph::build(tree, Some(&index), GraphConfig::default());
        assert!(
            graph.forward_deps[FILE][PATH]
                .kinds
                .contains(&EdgeKind::DynamicTraceAsset)
        );
        assert!(!graph.py_files[FILE].uses_dynamic_file_exec);
        assert!(graph.dir_watchers["pkg"].contains(FILE));
        graph
            .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|r| r.file_path == FILE)
            .unwrap()
    };
    let backend = "sys.monitoring+audit+environ+symbols+reflect_lines";
    let before = keys(&tree, std::slice::from_ref(&trace), backend);
    assert!(!before.safety.is_tainted(), "{before:?}");
    let after = keys(&changed, std::slice::from_ref(&trace), backend);
    assert_ne!(before.cache_key, after.cache_key);
    let mut malformed = trace.clone();
    malformed.finder_dirs = vec!["pkg/.".to_owned()];
    assert!(keys(&tree, &[malformed], backend).safety.is_tainted());
    let mut overlap = trace.clone();
    overlap.metadata_inventory_dirs = overlap.finder_dirs.clone();
    assert!(keys(&tree, &[overlap], backend).safety.is_tainted());
    let mut ignored = trace.clone();
    ignored
        .executed_symbols
        .push("pkg/ignored.py::<module>".to_owned());
    assert!(keys(&tree, &[ignored], backend).safety.is_tainted());
    let mut ordinary = trace.clone();
    ordinary.finder_dirs.clear();
    ordinary.nodeid.push_str("[ordinary]");
    for pair in [[ordinary.clone(), trace.clone()], [trace.clone(), ordinary]] {
        assert!(keys(&tree, &pair, backend).safety.is_tainted());
    }
    for symbols in [
        vec![],
        vec!["pkg/other.py".to_owned()],
        vec!["pkg/./other.py::send".to_owned()],
    ] {
        let mut incomplete = trace.clone();
        incomplete.executed_symbols = symbols;
        assert!(keys(&tree, &[incomplete], backend).safety.is_tainted());
    }
    let mut read = trace.clone();
    read.read_assets.push(PATH.to_owned());
    assert!(keys(&tree, &[read], backend).safety.is_tainted());
    let mut executed = trace.clone();
    executed.executed_symbols.push(format!("{PATH}::send"));
    assert!(keys(&tree, &[executed], backend).safety.is_tainted());
    assert!(
        keys(&tree, &[trace], "sys.monitoring+audit+environ")
            .safety
            .is_tainted()
    );
}

#[test]
fn case_asset_ownership_preserves_only_verified_independent_siblings() {
    const FILE: &str = "tests/test_config.py";
    const CONF: &str = "tests/conftest.py";
    const APP: &str = "tests/apps/admin/__init__.py";
    const JSON: &str = "tests/static/config.json";
    const TOML: &str = "tests/static/config.toml";
    const SOURCE: &str = r#"
def test_json():
    assert open("tests/static/config.json").read() == "{}"

def test_toml():
    assert open("tests/static/config.toml").read() == "x=1"
"#;
    let mut tree = InMemoryTree::default();
    tree.insert(FILE, SOURCE.as_bytes().to_vec());
    tree.insert(JSON, b"{}".to_vec());
    tree.insert(TOML, b"x=1".to_vec());
    // The subprocess import makes the directory edge to Python code transitive.
    tree.insert(
        CONF,
        br#"import os, pytest, subprocess

@pytest.fixture
def apps(monkeypatch):
    monkeypatch.syspath_prepend(os.path.join(os.path.dirname(__file__), "apps"))
"#
        .to_vec(),
    );
    tree.insert(
        APP,
        b"from flask import Blueprint\nadmin = Blueprint('admin', __name__, static_folder='static')\n"
            .to_vec(),
    );
    let traces = [("test_json", JSON), ("test_toml", TOML)].map(|(name, path)| DynamicTestTrace {
        nodeid: format!("{FILE}::{name}"),
        file_path: FILE.to_owned(),
        outcome: "passed".to_owned(),
        executed_py_files: vec![FILE.to_owned(), CONF.to_owned()],
        executed_symbols: vec![format!("{FILE}::{name}"), format!("{CONF}::<module>")],
        read_assets: vec![path.to_owned()],
        ..DynamicTestTrace::default()
    });
    let check = |label: &str, tree: &InMemoryTree, records: &[DynamicTestTrace], retain: bool| {
        let index = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
            records,
            0.0,
            "3.12".to_owned(),
            "sys.monitoring+audit+environ+symbols+reflect_lines".to_owned(),
        ));
        let keys = |tree: &InMemoryTree| {
            let graph = DependencyGraph::build(tree, Some(&index), GraphConfig::default());
            for (from, to, kind) in [
                (FILE, JSON, EdgeKind::RepoAssetLiteral),
                (FILE, JSON, EdgeKind::DynamicTraceAsset),
                (CONF, APP, EdgeKind::RepoAssetDirPrefix),
                (APP, JSON, EdgeKind::RepoAssetDirPrefix),
            ] {
                assert!(
                    graph.forward_deps[from][to].kinds.contains(&kind),
                    "{label}"
                );
            }
            graph
                .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
                .into_iter()
                .map(|record| {
                    if retain {
                        assert!(!record.safety.is_tainted(), "{record:?}");
                    }
                    (record.nodeid, record.cache_key)
                })
                .collect::<BTreeMap<_, _>>()
        };
        let before = keys(tree);
        let mut edited = tree.clone();
        edited.insert(JSON, b"{\"changed\":true}".to_vec());
        let after = keys(&edited);
        let json = format!("{FILE}::test_json");
        let toml = format!("{FILE}::test_toml");
        assert_ne!(before[&json], after[&json], "{label}");
        assert_eq!(before[&toml] == after[&toml], retain, "{label}");
    };

    check("independent readers", &tree, &traces, true);
    check("missing case", &tree, &traces[..1], false);
    let mut partial = traces.clone();
    partial[1].executed_symbols.remove(0);
    check("missing test entry", &tree, &partial, false);
    let mut shared = traces.clone();
    shared[1].read_assets.push(JSON.to_owned());
    check("collection or shared fixture read", &tree, &shared, false);
    let mut listing = traces.clone();
    listing[1].listed_dirs.push("tests/static".to_owned());
    check("directory consumer", &tree, &listing, false);
    let mut active = traces.clone();
    active[1].fixtures.push("apps".to_owned());
    active[1].executed_symbols.push(format!("{CONF}::apps"));
    check("active fixture", &tree, &active, false);
    let mut imported = traces.clone();
    imported[1].executed_py_files.push(APP.to_owned());
    imported[1]
        .executed_symbols
        .push(format!("{APP}::<module>"));
    check("independent import path", &tree, &imported, false);
    tree.insert(FILE, format!("{SOURCE}\nSHARED = '{JSON}'\n").into_bytes());
    check("module and body share a literal", &tree, &traces, false);
}

#[test]
fn metadata_inventory_proof_preserves_other_routes_and_binds_all_siblings() {
    const FILE: &str = "tests/test_listing.py";
    const LISTED: &str = "tests/static/config.json";
    let strict = ConfidenceTier::StrictImpacted;
    let mut tree = InMemoryTree::default();
    tree.insert(
        FILE,
        b"from reader import load\n\ndef test_listing(): pass\n\ndef test_sibling():\n    assert open('tests/static/literal.txt').read() and load()\n".to_vec(),
    );
    tree.insert(
        "reader.py",
        b"def load(): return open('tests/static/indirect.txt').read()\n".to_vec(),
    );
    let contents = [
        "tests/static/literal.txt",
        "tests/static/indirect.txt",
        "tests/static/read.txt",
        "tests/static/template.html",
        "tests/static/bootstrap.py",
        "tests/child/imported.html",
        "tests/ordinary/nested.txt",
        "root.txt",
    ];
    for path in contents.into_iter().chain([LISTED, "tests/child/item.txt"]) {
        tree.insert(path, b"original".to_vec());
    }
    tree.insert(
        "tests/static/bootstrap.py",
        b"def build():\n    return 1\n".to_vec(),
    );
    let traces = [
        DynamicTestTrace {
            nodeid: format!("{FILE}::test_listing"),
            file_path: FILE.to_owned(),
            outcome: "passed".to_owned(),
            listed_dirs: ["tests", "tests/child", "tests/ordinary", "."]
                .map(str::to_owned)
                .to_vec(),
            metadata_inventory_dirs: vec!["tests".to_owned(), "tests/child".to_owned()],
            ..Default::default()
        },
        DynamicTestTrace {
            nodeid: format!("{FILE}::test_sibling"),
            file_path: FILE.to_owned(),
            outcome: "passed".to_owned(),
            read_assets: vec!["tests/static/read.txt".to_owned()],
            executed_py_files: vec!["tests/static/template.html".to_owned()],
            // The import collector records only symbols when no test is active.
            executed_symbols: vec![
                "tests/static/bootstrap.py::build".to_owned(),
                "tests/child/imported.html::<module>".to_owned(),
            ],
            ..Default::default()
        },
    ];
    let index = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
        &traces,
        0.0,
        "3.12".to_owned(),
        "sys.monitoring+audit+environ+symbols".to_owned(),
    ));
    let build = |tree: &InMemoryTree, symbol_level_tia: bool| {
        DependencyGraph::build(
            tree,
            Some(&index),
            GraphConfig {
                symbol_level_tia,
                ..Default::default()
            },
        )
    };
    let files = BTreeSet::from([FILE.to_owned()]);
    let keys = |graph: &DependencyGraph, dirs: &[(&str, &str)], tier: ConfidenceTier| {
        let proofs = BTreeMap::from([(
            FILE.to_owned(),
            dirs.iter()
                .map(|&(dir, digest)| (dir.to_owned(), digest.to_owned()))
                .collect(),
        )]);
        graph
            .compute_cache_keys_with_metadata_inventories(
                &files,
                &BTreeMap::new(),
                tier,
                None,
                false,
                &proofs,
            )
            .into_iter()
            .map(|key| {
                assert!(!key.safety.is_tainted(), "{key:?}");
                key.cache_key
            })
            .collect::<Vec<_>>()
    };
    let first = [("tests", "inventory-1")];
    let both = [("tests", "inventory-1"), ("tests/child", "inventory-2")];
    let mut edited = tree.clone();
    edited.insert(LISTED, b"changed".to_vec());
    for symbols in [true, false] {
        let original = build(&tree, symbols);
        let changed = build(&edited, symbols);
        let before = keys(&original, &first, strict);
        assert_eq!(before.len(), 2);
        assert_eq!(before, keys(&changed, &first, strict));
        let different = keys(&original, &[("tests", "different membership")], strict);
        assert!(before.iter().zip(different).all(|(a, b)| *a != b));
        assert_ne!(keys(&original, &[], strict), keys(&changed, &[], strict));
        assert_eq!(
            keys(&original, &[("tests", "")], strict),
            keys(&original, &[], strict)
        );
        assert_eq!(
            keys(&original, &[(".", "invalid")], strict),
            keys(&original, &[], strict)
        );
        assert_eq!(
            keys(&original, &first, ConfidenceTier::FullVerified),
            keys(&original, &[], ConfidenceTier::FullVerified)
        );
        // Planning and ordinary callers never drop the directory's descendant edges.
        let impact = changed.compute_impact_with_symbols(&[ChangedFileSpec::all(LISTED)], strict);
        assert!(impact.impacted.iter().any(|entry| entry.test_file == FILE));
        let all_proven = keys(&original, &both, strict);
        for path in contents {
            let mut changed = tree.clone();
            let bytes = if path.ends_with(".py") {
                b"def build():\n    return 2\n".to_vec()
            } else {
                b"changed".to_vec()
            };
            changed.insert(path, bytes);
            let graph = build(&changed, symbols);
            assert_ne!(before, keys(&graph, &first, strict), "{path}");
            let after = keys(&graph, &both, strict);
            assert!(all_proven.iter().zip(after).all(|(a, b)| *a != b), "{path}");
        }
        let mut child = tree.clone();
        child.insert("tests/child/item.txt", b"changed".to_vec());
        let child = build(&child, symbols);
        assert_ne!(before, keys(&child, &first, strict));
        assert_eq!(keys(&original, &both, strict), keys(&child, &both, strict));
    }
}

#[test]
fn metadata_inventory_preserves_clean_key_beside_a_verified_reflection_taint() {
    const FILE: &str = "tests/test_inventory.py";
    const JSON: &str = "tests/static/config.json";
    const BACKEND: &str = "sys.monitoring+audit+environ+symbols+reflect_lines";
    const REASON: &str = "dynamic:reflect_line:reader.py::resolve";
    let mut tree = InMemoryTree::default();
    tree.insert(
        FILE,
        b"from reader import resolve\n\ndef test_clean(): pass\n\ndef test_reflect(): assert resolve()\n".to_vec(),
    );
    tree.insert(
        "reader.py",
        b"import inspect\n\ndef handler(x: 'int'): pass\n\ndef resolve():\n    return inspect.signature(handler, eval_str=True)\n".to_vec(),
    );
    tree.insert(JSON, b"{}".to_vec());
    let mut edited = tree.clone();
    edited.insert(JSON, b"[]".to_vec());
    let [clean, mut sibling] = ["test_clean", "test_reflect"].map(|name| DynamicTestTrace {
        nodeid: format!("{FILE}::{name}"),
        file_path: FILE.to_owned(),
        outcome: "passed".to_owned(),
        executed_py_files: vec![FILE.to_owned()],
        executed_symbols: vec![format!("{FILE}::{name}")],
        listed_dirs: vec!["tests".to_owned()],
        metadata_inventory_dirs: vec!["tests".to_owned()],
        ..Default::default()
    });
    sibling.executed_py_files.push("reader.py".to_owned());
    sibling
        .executed_symbols
        .push("reader.py::resolve".to_owned());
    sibling.taint_reasons.push(REASON.to_owned());
    let build = |tree: &InMemoryTree, records: &[DynamicTestTrace], backend: &str| {
        // Shared listings are compacted, but the receipt belongs to each observation.
        let index = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
            records,
            0.0,
            "3.12".to_owned(),
            backend.to_owned(),
        ));
        DependencyGraph::build(tree, Some(&index), GraphConfig::default())
    };
    let clean_key = |tree: &InMemoryTree, other: &DynamicTestTrace, inventory: &str| {
        let graph = build(tree, &[clean.clone(), other.clone()], BACKEND);
        assert!(
            graph.py_files["reader.py"]
                .symbol_reflect_lines
                .contains_key("resolve")
        );
        let keys = graph.compute_cache_keys_with_metadata_inventories(
            &BTreeSet::from([FILE.to_owned()]),
            &BTreeMap::new(),
            ConfidenceTier::StrictImpacted,
            None,
            false,
            &BTreeMap::from([(
                FILE.to_owned(),
                BTreeMap::from([("tests".to_owned(), inventory.to_owned())]),
            )]),
        );
        let reflected = keys.iter().find(|k| k.nodeid == other.nodeid).unwrap();
        assert!(
            matches!(&reflected.safety, CacheSafety::TaintedAlwaysRun { reasons }
            if reasons.iter().any(|r| r == REASON)),
            "{reflected:?}"
        );
        let independent = keys.into_iter().find(|k| k.nodeid == clean.nodeid).unwrap();
        assert!(!independent.safety.is_tainted(), "{independent:?}");
        independent.cache_key
    };
    let original = clean_key(&tree, &sibling, "membership");
    assert_eq!(original, clean_key(&edited, &sibling, "membership"));
    assert_ne!(original, clean_key(&tree, &sibling, "changed membership"));
    let mut reader = sibling.clone();
    reader.read_assets.push(JSON.to_owned());
    assert_ne!(
        clean_key(&tree, &reader, "membership"),
        clean_key(&edited, &reader, "membership")
    );

    let eligible = |other: &DynamicTestTrace, backend: &str| {
        build(&tree, &[other.clone(), clean.clone()], backend)
            .metadata_inventory_dirs(FILE)
            .is_some_and(|dirs| dirs.contains("tests"))
    };
    assert!(eligible(&sibling, BACKEND));
    assert!(!eligible(&sibling, "sys.monitoring+audit+environ+symbols"));
    assert!(!eligible(&sibling, "sys.monitoring"));
    let mut ordinary = sibling.clone();
    ordinary.metadata_inventory_dirs.clear();
    assert!(!eligible(&ordinary, BACKEND));
    let mut unobserved = sibling.clone();
    unobserved.executed_symbols.pop();
    assert!(!eligible(&unobserved, BACKEND));

    // Neither the warning's missing receipt nor its missing executed symbol
    // can be supplied by another parameter variant of the same function.
    let mut warned = sibling.clone();
    warned.nodeid.push_str("[warned]");
    let mut other = sibling.clone();
    other.nodeid.push_str("[other]");
    other.taint_reasons.clear();
    for pair in [
        [warned.clone(), other.clone()],
        [other.clone(), warned.clone()],
    ] {
        let mut records = [clean.clone(), pair[0].clone(), pair[1].clone()];
        assert!(
            build(&tree, &records, BACKEND)
                .metadata_inventory_dirs(FILE)
                .is_some()
        );
        let idx = if pair[0].taint_reasons.is_empty() {
            2
        } else {
            1
        };
        let mut missing = records.clone();
        missing[idx].executed_symbols.pop();
        assert!(
            build(&tree, &missing, BACKEND)
                .metadata_inventory_dirs(FILE)
                .is_none()
        );
        records[idx].metadata_inventory_dirs.clear();
        records[idx].listed_dirs.clear();
        assert!(
            build(&tree, &records, BACKEND)
                .metadata_inventory_dirs(FILE)
                .is_none()
        );
    }
    let mut no_clean_lookup = clean.clone();
    no_clean_lookup.listed_dirs.clear();
    no_clean_lookup.metadata_inventory_dirs.clear();
    assert!(
        build(&tree, &[no_clean_lookup, sibling.clone()], BACKEND)
            .metadata_inventory_dirs(FILE)
            .is_none()
    );
    let mut metadata_reader = tree.clone();
    metadata_reader.insert(
        "reader.py",
        b"import os\ndef resolve(path):\n    return os.stat(path)\n".to_vec(),
    );
    let stat_graph = build(&metadata_reader, &[clean.clone(), sibling.clone()], BACKEND);
    assert!(
        stat_graph.py_files["reader.py"]
            .symbol_reflect_lines
            .contains_key("resolve")
    );
    assert!(stat_graph.metadata_inventory_dirs(FILE).is_none());
    for symbol in [
        "reader.py::missing",
        "reader.py::handler",
        "reader.py::",
        "./reader.py::resolve",
    ] {
        let mut invalid = sibling.clone();
        invalid.executed_symbols[1] = symbol.to_owned();
        invalid.taint_reasons[0] = format!("dynamic:reflect_line:{symbol}");
        assert!(!eligible(&invalid, BACKEND), "{symbol}");
    }
    for reason in [
        "dynamic:unknown",
        "dynamic:external_file_read",
        "dynamic:unverified_audit_callback",
    ] {
        let mut tainted = sibling.clone();
        tainted.taint_reasons = vec![reason.to_owned()];
        assert!(!eligible(&tainted, BACKEND), "{reason}");
        tainted.taint_reasons.push(REASON.to_owned());
        assert!(!eligible(&tainted, BACKEND), "mixed with {reason}");
    }
}

#[test]
fn startup_veto_records_a_gap_only_for_unobserved_cases() {
    let observed = DynamicTestTrace {
        nodeid: "test_one.py::test_observed".to_owned(),
        file_path: "test_one.py".to_owned(),
        outcome: "passed".to_owned(),
        ..Default::default()
    };
    let omitted = DynamicTestTrace {
        nodeid: "test_one.py::test_omitted".to_owned(),
        taint_reasons: vec![
            "dynamic:environ_iter".into(),
            "dynamic:seed_trace_omitted".into(),
        ],
        ..observed.clone()
    };
    let file = DynamicTraceFile::compact_v2(
        &[observed, omitted],
        0.0,
        "3.12".to_owned(),
        "sys.monitoring+audit+environ+symbols".to_owned(),
    );
    let index = DynamicTraceIndex::from_trace_file(file);
    assert!(index.has_verified_base_trace("test_one.py::test_observed"));
    assert!(!index.has_verified_base_trace("test_one.py::test_omitted"));
    assert!(!index.has_verified_symbols_base_trace("test_one.py::test_omitted"));
    assert!(!index.by_test_file["test_one.py"].verified_pep669_audit);
}

#[test]
fn metadata_inventory_requires_consistent_listings_and_complete_audited_traces() {
    const FILE: &str = "tests/test_metadata.py";
    const BACKEND: &str = "sys.monitoring+audit+environ+symbols";
    let mut tree = InMemoryTree::default();
    tree.insert(
        FILE,
        b"def test_lookup(): pass\ndef test_other(): pass\n".to_vec(),
    );
    let make = |case: &str| DynamicTestTrace {
        nodeid: format!("{FILE}::{case}"),
        file_path: FILE.to_owned(),
        outcome: "passed".to_owned(),
        listed_dirs: vec!["tests".to_owned()],
        metadata_inventory_dirs: vec!["tests".to_owned()],
        ..Default::default()
    };
    let lookup = make("test_lookup[a]");
    let sibling = make("test_other");
    let build = |records: &[DynamicTestTrace], backend: &str| {
        let compact =
            DynamicTraceFile::compact_v2(records, 0.0, "3.12".to_owned(), backend.to_owned());
        let index =
            DynamicTraceIndex::from_json_str(&serde_json::to_string(&compact).unwrap()).unwrap();
        let graph = DependencyGraph::build(&tree, Some(&index), GraphConfig::default());
        (index, graph)
    };
    let verified = [lookup.clone(), sibling.clone()];
    let (index, graph) = build(&verified, BACKEND);
    assert!(
        graph
            .metadata_inventory_dirs(FILE)
            .unwrap()
            .contains("tests")
    );
    assert!(index.by_test_file[FILE].listed_dirs.contains("tests"));
    assert!(
        build(&verified[..1], BACKEND)
            .1
            .metadata_inventory_dirs(FILE)
            .is_none()
    );
    assert!(
        build(&verified, "sys.monitoring")
            .1
            .metadata_inventory_dirs(FILE)
            .is_none()
    );
    let audit_only = "sys.monitoring+audit+environ";
    assert!(
        build(&verified, audit_only)
            .1
            .metadata_inventory_dirs(FILE)
            .is_none()
    );
    // A sibling without a listing still shares the same closure. Its collection
    // could have executed code in the listed directory without recording symbols.
    let mut no_listing = sibling.clone();
    no_listing.listed_dirs.clear();
    no_listing.metadata_inventory_dirs.clear();
    let mut mixed = build(&verified[..1], BACKEND).0;
    mixed.merge(DynamicTraceFile::compact_v2(
        &[no_listing],
        0.0,
        "3.12".to_owned(),
        audit_only.to_owned(),
    ));
    let mixed = DependencyGraph::build(&tree, Some(&mixed), GraphConfig::default());
    assert!(mixed.metadata_inventory_dirs(FILE).is_none());

    for entry in [
        "tests/bootstrap.py",
        "tests/../bootstrap.py::load",
        "tests/module::other::load",
    ] {
        let mut ambiguous = verified.clone();
        ambiguous[1].executed_symbols.push(entry.to_owned());
        assert!(
            build(&ambiguous, BACKEND)
                .1
                .metadata_inventory_dirs(FILE)
                .is_none(),
            "{entry}"
        );
    }

    let mut ordinary = make("test_lookup[b]");
    ordinary.metadata_inventory_dirs.clear();
    for records in [
        [lookup.clone(), ordinary.clone(), sibling.clone()],
        [ordinary, sibling.clone(), lookup.clone()],
    ] {
        let (index, graph) = build(&records, BACKEND);
        assert!(index.by_test_file[FILE].metadata_inventory_dirs.is_empty());
        let base = &index.by_base_nodeid[&format!("{FILE}::test_lookup")];
        assert!(base.metadata_inventory_dirs.is_empty());
        assert!(base.listed_dirs.contains("tests"));
        assert!(graph.metadata_inventory_dirs(FILE).is_none());
    }
    let mut aliased = verified.clone();
    aliased[1].metadata_inventory_dirs.clear();
    aliased[1].listed_dirs = vec!["other/../tests".to_owned()];
    assert!(
        build(&aliased, BACKEND)
            .1
            .metadata_inventory_dirs(FILE)
            .is_none()
    );
    for reason in [
        "dynamic:audit_hook_unavailable",
        "dynamic:unverified_metadata_lookup",
        "dynamic:unknown",
    ] {
        let mut records = verified.clone();
        records[1].taint_reasons.push(reason.to_owned());
        assert!(
            build(&records, BACKEND)
                .1
                .metadata_inventory_dirs(FILE)
                .is_none(),
            "{reason}"
        );
    }
    for path in [
        ".",
        "",
        "tests/",
        "/tests",
        "./tests",
        "tests/../tests",
        "C:/tests",
        "tests\\sub",
        "unlisted",
    ] {
        let mut records = verified.clone();
        records[0].metadata_inventory_dirs = vec![path.to_owned()];
        if path != "unlisted" {
            records[0].listed_dirs = vec![path.to_owned()];
        }
        let (index, graph) = build(&records, BACKEND);
        assert!(
            index.by_test_file[FILE].metadata_inventory_dirs.is_empty(),
            "{path}"
        );
        assert!(graph.metadata_inventory_dirs(FILE).is_none(), "{path}");
    }
}

#[test]
fn verified_direct_params_only_discharge_unimported_metadata_collisions() {
    const FILE: &str = "tests/test_release.py";
    const TEST: &str = "tests/test_release.py::test_bump";
    const BACKEND: &str = "sys.monitoring+audit+environ+symbols+reflect_lines";
    let variant = |id| DynamicTestTrace {
        nodeid: format!("{TEST}[{id}]"),
        file_path: FILE.to_owned(),
        fixtures: vec!["version".to_owned()],
        outcome: "passed".to_owned(),
        verified_direct_params: BTreeSet::from(["version".to_owned()]),
        metadata_root_absent: true,
        ..DynamicTestTrace::default()
    };
    let build = |extra: &str, traces: &[DynamicTestTrace], backend: &str| {
        let mut tree = InMemoryTree::default();
        tree.insert(
            "commands.py",
            b"def version(): return 1\ndef bump(n): return n + 1\n".to_vec(),
        );
        tree.insert(FILE, format!(
            "import pytest\nfrom commands import bump\n{extra}\n@pytest.mark.parametrize('version', [1, 2])\ndef test_bump(version): assert bump(version) > version\n"
        ).into_bytes());
        let index = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
            traces,
            0.0,
            "3.12".to_owned(),
            backend.to_owned(),
        ));
        DependencyGraph::build(&tree, Some(&index), GraphConfig::default())
    };
    let verified = [variant(1), variant(2)];
    let graph = build("", &verified, BACKEND);
    assert!(graph.has_verified_metadata_root_absence(FILE));
    assert_eq!(
        graph
            .deferred_fixture_teardown_consumers(FILE)
            .collect::<Vec<_>>(),
        [TEST]
    );
    assert!(graph.forward_deps[FILE].contains_key("commands.py"));
    for (live, expected_taint) in [(false, true), (true, false)] {
        let keys = graph.compute_cache_keys_with_metadata_root_absence(
            &BTreeSet::from([FILE.to_owned()]),
            &BTreeMap::new(),
            ConfidenceTier::StrictImpacted,
            None,
            live,
        );
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].safety.is_tainted(), expected_taint, "{keys:?}");
    }

    let mut incomplete = verified.clone();
    incomplete[1].verified_direct_params.clear();
    assert!(!build("", &incomplete, BACKEND).has_verified_metadata_root_absence(FILE));
    assert!(
        !build("", &verified, "sys.monitoring+audit+environ")
            .has_verified_metadata_root_absence(FILE)
    );
    let mut failed = verified.clone();
    failed[0].outcome = "failed".to_owned();
    assert!(!build("", &failed, BACKEND).has_verified_metadata_root_absence(FILE));
    for extra in [
        "from commands import version",
        "def teardown_module(): pass",
        "def version(): return 2",
        "@pytest.fixture(scope='module', autouse=True)\ndef cleanup(): yield",
    ] {
        assert!(
            !build(extra, &verified, BACKEND).has_verified_metadata_root_absence(FILE),
            "{extra}"
        );
    }
    let mut tainted = verified.clone();
    tainted[0]
        .taint_reasons
        .push("dynamic:reflect_line:commands.py::version".to_owned());
    assert!(!build("", &tainted, BACKEND).has_verified_metadata_root_absence(FILE));
}

#[test]
fn metadata_root_absence_requires_live_proof_and_keeps_broad_and_direct_dependencies() {
    let file = "tests/test_metadata.py";
    let files = BTreeSet::from([file.to_owned()]);
    let mut tree = InMemoryTree::default();
    tree.insert(
        file,
        b"def test_metadata(): pass\ndef test_other(): pass\n".to_vec(),
    );
    tree.insert("log.txt", b"initial".to_vec());
    tree.insert("direct.json", b"{}\n".to_vec());
    let mut traces = [
        DynamicTestTrace {
            nodeid: format!("{file}::test_metadata"),
            file_path: file.to_owned(),
            outcome: "passed".to_owned(),
            metadata_root_absent: true,
            read_assets: vec!["direct.json".to_owned()],
            ..DynamicTestTrace::default()
        },
        DynamicTestTrace {
            nodeid: format!("{file}::test_other"),
            file_path: file.to_owned(),
            outcome: "passed".to_owned(),
            ..DynamicTestTrace::default()
        },
    ];
    let build = |tree: &InMemoryTree, traces: &[DynamicTestTrace]| {
        let index = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
            traces,
            0.0,
            "3.12".to_owned(),
            "sys.monitoring+audit+environ+symbols+reflect_lines".to_owned(),
        ));
        DependencyGraph::build(
            tree,
            Some(&index),
            GraphConfig {
                unknown_path_policy: UnknownPathPolicy::MappedOnly,
                ..GraphConfig::default()
            },
        )
    };
    let keys = |graph: &DependencyGraph| {
        graph
            .compute_cache_keys_with_metadata_root_absence(
                &files,
                &BTreeMap::new(),
                ConfidenceTier::StrictImpacted,
                None,
                true,
            )
            .into_iter()
            .map(|record| {
                assert!(!record.safety.is_tainted(), "{record:?}");
                record.cache_key
            })
            .collect::<Vec<_>>()
    };
    let graph = build(&tree, &traces);
    assert!(graph.has_verified_metadata_root_absence(file));
    let unverified = graph.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
    assert_eq!(unverified.len(), 2);
    assert!(unverified.iter().all(|key| key.safety.is_tainted()));
    assert!(
        !graph
            .compute_file_collection_key_for_path(
                file,
                &BTreeMap::new(),
                ConfidenceTier::StrictImpacted
            )
            .pure_static_collection_surface
    );
    let original = keys(&graph);
    tree.insert("log.txt", b"regenerated".to_vec());
    assert_eq!(keys(&build(&tree, &traces)), original);
    tree.insert("direct.json", b"{\"new\": true}\n".to_vec());
    assert_ne!(keys(&build(&tree, &traces)), original);

    for changed in [
        ChangedFileSpec::all("Example-1.0.DIST-INFO/METADATA"),
        ChangedFileSpec::deleted("example-1.0.egg-info/PKG-INFO"),
    ] {
        let impact = graph.compute_impact_with_symbols(&[changed], ConfidenceTier::StrictImpacted);
        assert!(impact.impacted.iter().any(|test| test.test_file == file));
    }
    let incomplete = build(&tree, &traces[..1]);
    assert!(!incomplete.has_verified_metadata_root_absence(file));

    traces[1].listed_dirs.push("./".to_owned());
    let broad = build(&tree, &traces);
    assert!(broad.requires_broad_root_inventory(file));
    assert!(!broad.has_verified_metadata_root_absence(file));
    assert!(broad.forward_deps[file].contains_key("log.txt"));
}

#[test]
fn type_export_needs_the_current_definition_in_every_case() {
    let source = r#"import sys
from typing import get_type_hints
if sys.version_info < (3, 9):
    get_all_type_hints = get_type_hints
else:
    def get_all_type_hints(obj):
        return get_type_hints(obj)
def resolved():
    return int
"#;
    let mut tree = InMemoryTree::default();
    tree.insert("annotations.py", source.as_bytes().to_vec());
    tree.insert(
        "test_values.py",
        b"from annotations import resolved\n\ndef test_value(): assert resolved() is int\n"
            .to_vec(),
    );
    let spec =
        DependencyGraph::build(&tree, None, GraphConfig::default()).collect_reflect_symbol_lines();
    let (witness, lines) = spec
        .iter()
        .find(|(k, _)| k.starts_with("\0type-export:annotations.py\0get_all_type_hints\0"))
        .expect("guarded assignment");
    assert_eq!(lines, &[(4, 4), (6, 6)]);
    let clean = DynamicTestTrace {
        nodeid: "test_values.py::test_value".to_owned(),
        file_path: "test_values.py".to_owned(),
        outcome: "passed".to_owned(),
        executed_py_files: vec!["annotations.py".to_owned(), "test_values.py".to_owned()],
        executed_symbols: vec![
            "annotations.py::<module>".to_owned(),
            "annotations.py::resolved".to_owned(),
            "test_values.py::test_value".to_owned(),
        ],
        verified_reexport_bindings: BTreeSet::from([witness.clone()]),
        ..DynamicTestTrace::default()
    };
    let tainted = |tree: &InMemoryTree, records: Vec<DynamicTestTrace>, backend: &str| {
        let index = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
            &records,
            0.0,
            "3.12".to_owned(),
            backend.to_owned(),
        ));
        let graph = DependencyGraph::build(tree, Some(&index), GraphConfig::default());
        let records =
            graph.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
        assert_eq!(records.len(), 1);
        records[0].safety.is_tainted()
    };
    let backend = "sys.monitoring+audit+environ+symbols+reflect_lines";
    assert!(!tainted(&tree, vec![clean.clone()], backend));
    assert!(tainted(
        &tree,
        vec![clean.clone()],
        "sys.monitoring+audit+environ+symbols"
    ));
    let mut absent = clean.clone();
    absent.verified_reexport_bindings.clear();
    assert!(tainted(&tree, vec![absent.clone()], backend));
    absent.nodeid.push_str("[unobserved]");
    assert!(tainted(&tree, vec![clean.clone(), absent], backend));
    let mut called = clean.clone();
    called
        .executed_symbols
        .push("annotations.py::get_all_type_hints".to_owned());
    assert!(tainted(&tree, vec![called], backend));
    let mut incomplete = clean.clone();
    incomplete.executed_symbols.remove(0);
    assert!(tainted(&tree, vec![incomplete], backend));
    tree.insert(
        "annotations.py",
        format!("# New line locations\n{source}").into_bytes(),
    );
    assert!(tainted(&tree, vec![clean], backend));
}

#[test]
fn type_registry_plans_require_confined_source_uses() {
    let mut tree = InMemoryTree::default();
    tree.insert("package/__init__.py", Vec::new());
    tree.insert(
        "package/registry.py",
        br#"from types import FunctionType

_passive_types = (FunctionType, str)

def accepts(value):
    return isinstance(value, _passive_types)
"#
        .to_vec(),
    );
    let exports = br#"import package

def test_exports():
    assert hasattr(package, '__name__')
    for member in dir(package):
        getattr(package, member)
"#;
    tree.insert("test_exports.py", exports.to_vec());
    let has_registry_plan = |tree: &InMemoryTree| {
        DependencyGraph::build(tree, None, GraphConfig::default())
            .collect_reflect_symbol_lines()
            .keys()
            .any(|key| key.starts_with("\0type-registry:"))
    };
    assert!(has_registry_plan(&tree));

    for (label, source) in [
        ("escaped spelling", r#"member = '\x5fpassive_types'"#),
        (
            "normalized attribute",
            "import package\nalias = package.registry._ｐassive_types",
        ),
        (
            "owner dictionary",
            "import package\nalias = package.registry.__dict__",
        ),
        ("package value", "import package\nalias = package"),
        (
            "retained attribute",
            "import package\nalias = getattr(package, 'registry')",
        ),
        ("wildcard", "from package.registry import *"),
        (
            "late destructor",
            "class Finalizer:\n    def __del__(self):\n        pass\n",
        ),
    ] {
        let mut exposed = tree.clone();
        exposed.insert("other.py", source.as_bytes().to_vec());
        assert!(!has_registry_plan(&exposed), "{label}");
    }
}

#[test]
fn verified_direct_params_require_every_variant_including_legacy_traces() {
    const BASE: &str = "tests/test_encoder.py::test_value";
    let variant = |case: &str, names: &[&str]| DynamicTestTrace {
        nodeid: format!("{BASE}[{case}]"),
        file_path: "tests/test_encoder.py".to_owned(),
        outcome: "passed".to_owned(),
        verified_direct_params: names.iter().map(|name| (*name).to_owned()).collect(),
        ..DynamicTestTrace::default()
    };
    let first = variant("first", &["value", "encoder"]);
    let second = variant("second", &["value", "client"]);
    let legacy = variant("legacy", &[]);
    let replay = |records: &[DynamicTestTrace]| {
        let file = DynamicTraceFile::compact_v2(
            records,
            0.0,
            "3.12".to_owned(),
            "sys.monitoring+audit+environ+symbols".to_owned(),
        );
        let json = serde_json::to_string(&file).expect("serialize compact trace");
        DynamicTraceIndex::from_json_str(&json).expect("load compact trace")
    };
    let mixed = replay(&[first.clone(), second]);
    assert_eq!(
        mixed.by_base_nodeid[BASE].verified_direct_params,
        BTreeSet::from(["value".to_owned()])
    );
    assert_eq!(
        mixed.by_nodeid[&first.nodeid].verified_direct_params,
        first.verified_direct_params
    );

    // A missing field in an older trace supplies no evidence, in either order.
    let old = serde_json::to_value(&legacy).expect("legacy record");
    assert!(old.get("verified_direct_params").is_none());
    for records in [[first.clone(), legacy.clone()], [legacy, first]] {
        let index = replay(&records);
        assert!(index.by_base_nodeid[BASE].verified_direct_params.is_empty());
    }
}

#[test]
fn large_trace_index_preserves_family_evidence_across_normalized_and_legacy_paths() {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .expect("two-thread trace index pool");
    let mut traces = Vec::new();
    for case in 0..256 {
        let (node_file, recorded_file, asset) = if case % 2 == 0 {
            ("tests\\test_main.py", "tests/test_main.py", "data/main.txt")
        } else {
            ("tests/test_aux.py", "tests\\test_aux.py", "data/aux.txt")
        };
        let mut trace = DynamicTestTrace {
            nodeid: format!("{node_file}::test_value[{case}]"),
            file_path: recorded_file.to_owned(),
            read_assets: vec![asset.to_owned()],
            duration_ms: f64::from(case),
            outcome: "passed".to_owned(),
            verified_reexport_bindings: BTreeSet::from(["binding".to_owned()]),
            verified_type_registries: BTreeSet::from(["registry".to_owned()]),
            verified_dataclass_field_reads: BTreeSet::from(["field".to_owned()]),
            ..DynamicTestTrace::default()
        };
        if case == 1 {
            trace.outcome = "failed".to_owned();
            trace.taint_reasons = vec!["dynamic:daemon_untraced_imports".to_owned()];
            trace.verified_reexport_bindings.clear();
            trace.verified_type_registries.clear();
            trace.verified_dataclass_field_reads.clear();
        }
        traces.push(trace);
    }
    let build = |tests| {
        pool.install(|| {
            DynamicTraceIndex::from_trace_file(DynamicTraceFile {
                schema_version: TRACE_SCHEMA_VERSION_V2,
                python_version: "3.12".to_owned(),
                monitoring_backend: "sys.monitoring+audit+environ+symbols+reflect_lines".to_owned(),
                total_wall_ms: 0.0,
                file_shared: BTreeMap::new(),
                tests,
            })
        })
    };
    let index = build(traces.clone());
    let main = &index.by_base_nodeid["tests/test_main.py::test_value"];
    let aux = &index.by_base_nodeid["tests/test_aux.py::test_value"];
    assert_eq!(index.trace_count, 256);
    assert_eq!(index.by_test_file.len(), 2);
    assert_eq!(index.by_nodeid.len(), 256);
    assert_eq!(main.passed_count, 128);
    assert_eq!(
        main.read_assets,
        BTreeSet::from(["data/main.txt".to_owned()])
    );
    assert!(main.verified_reflect_lines);
    assert!(main.verified_reexport_bindings.contains("binding"));
    assert!(main.verified_type_registries.contains("registry"));
    assert!(main.verified_dataclass_field_reads.contains("field"));
    assert_eq!(aux.failed_count, 1);
    assert!(!aux.verified_reflect_lines);
    assert!(aux.verified_reexport_bindings.is_empty());
    assert!(aux.verified_type_registries.is_empty());
    assert!(aux.verified_dataclass_field_reads.is_empty());

    traces.push(DynamicTestTrace {
        nodeid: "tests/test_main.py::test_value[legacy]".to_owned(),
        file_path: "tests/collected_as_a_different_file.py".to_owned(),
        read_assets: vec!["data/legacy.txt".to_owned()],
        outcome: "passed".to_owned(),
        ..DynamicTestTrace::default()
    });
    let index = build(traces);
    let main = &index.by_base_nodeid["tests/test_main.py::test_value"];
    assert_eq!(main.passed_count, 129);
    assert_eq!(
        main.read_assets,
        BTreeSet::from(["data/main.txt".to_owned(), "data/legacy.txt".to_owned()])
    );
    assert!(main.verified_reexport_bindings.is_empty());
    assert!(main.verified_type_registries.is_empty());
    assert!(main.verified_dataclass_field_reads.is_empty());
    assert_eq!(index.by_test_file.len(), 3);
}

#[test]
fn windows_env_folding_normalizes_reads_allowlist_prefixes_and_sandbox_keys_without_perturbing_posix()
 {
    let mut tree = InMemoryTree::default();
    tree.insert(
        ".pyrn.toml",
        br#"
testpaths = ["tests"]
[tia]
env_allowlist_prefixes = ["myapp_"]
"#
        .to_vec(),
    );
    tree.insert(
        "src/__init__.py",
        b"import os\nPKG_ENV = os.getenv('pkg_init_flag')\n".to_vec(),
    );
    tree.insert(
        "src/cfg.py",
        b"import os\nVAL = os.getenv('my_var')\nSANDBOX_TMP = os.getenv('tmp')\n".to_vec(),
    );
    tree.insert(
        "tests/test_cfg.py",
        b"from src.cfg import VAL\n\ndef test_val():\n    assert VAL is None or isinstance(VAL, str)\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_empty.py",
        b"from src.cfg import VAL\n\nHELPER = VAL\n".to_vec(),
    );

    // 1. Windows target (`platform_tag = "windows-x86_64"`):
    let win_cfg = GraphConfig {
        platform_tag: "windows-x86_64".to_owned(),
        ..GraphConfig::default()
    };
    let g_win = DependencyGraph::build(&tree, None, win_cfg);

    let mut env_upper = BTreeMap::new();
    env_upper.insert("MY_VAR".to_owned(), "alpha".to_owned());
    env_upper.insert("MYAPP_FEATURE".to_owned(), "enabled".to_owned());
    env_upper.insert("TMP".to_owned(), "C:/Temp/sandbox_1".to_owned());

    let mut env_mixed = BTreeMap::new();
    env_mixed.insert("My_Var".to_owned(), "alpha".to_owned());
    env_mixed.insert("MyApp_Feature".to_owned(), "enabled".to_owned());
    env_mixed.insert("tmp".to_owned(), "C:/Temp/sandbox_2".to_owned());

    let keys_upper = g_win.compute_all_cache_keys(&env_upper, ConfidenceTier::StrictImpacted);
    let keys_mixed = g_win.compute_all_cache_keys(&env_mixed, ConfidenceTier::StrictImpacted);
    assert_eq!(keys_upper.len(), 1);
    assert_eq!(
        keys_upper[0].cache_key, keys_mixed[0].cache_key,
        "Windows mixed-case and uppercase env maps + different TMP sandbox dirs must produce identical test cache keys"
    );
    assert!(
        matches!(
            &keys_upper[0].safety,
            CacheSafety::EnvDependentCacheable { env_keys }
                if env_keys == &vec!["MY_VAR".to_owned(), "PKG_INIT_FLAG".to_owned()]
        ),
        "Windows safety must canonicalize env_keys to uppercase and strip lowercase 'tmp': {:?}",
        keys_upper[0].safety
    );

    // Changing `MY_VAR` (read via lowercase `os.getenv('my_var')`) MUST invalidate test & collection keys!
    let mut env_changed_var = env_upper.clone();
    env_changed_var.insert("MY_VAR".to_owned(), "beta".to_owned());
    let keys_changed_var =
        g_win.compute_all_cache_keys(&env_changed_var, ConfidenceTier::StrictImpacted);
    assert_ne!(
        keys_upper[0].cache_key, keys_changed_var[0].cache_key,
        "changing MY_VAR on Windows must invalidate os.getenv('my_var') test cache key"
    );

    // Changing `MYAPP_FEATURE` (matched against lowercase `env_allowlist_prefixes = ["myapp_"]`) MUST invalidate!
    let mut env_changed_allow = env_upper.clone();
    env_changed_allow.insert("MYAPP_FEATURE".to_owned(), "disabled".to_owned());
    let keys_changed_allow =
        g_win.compute_all_cache_keys(&env_changed_allow, ConfidenceTier::StrictImpacted);
    assert_ne!(
        keys_upper[0].cache_key, keys_changed_allow[0].cache_key,
        "changing MYAPP_FEATURE on Windows must match lowercase allowlist prefix 'myapp_'"
    );

    // Verify `compute_file_collection_key_for_path` has identical Windows case-folding guarantees!
    let col_upper = g_win.compute_file_collection_key_for_path(
        "tests/test_empty.py",
        &env_upper,
        ConfidenceTier::StrictImpacted,
    );
    let col_mixed = g_win.compute_file_collection_key_for_path(
        "tests/test_empty.py",
        &env_mixed,
        ConfidenceTier::StrictImpacted,
    );
    let col_changed_var = g_win.compute_file_collection_key_for_path(
        "tests/test_empty.py",
        &env_changed_var,
        ConfidenceTier::StrictImpacted,
    );
    let col_changed_allow = g_win.compute_file_collection_key_for_path(
        "tests/test_empty.py",
        &env_changed_allow,
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(col_upper.cache_key, col_mixed.cache_key);
    assert_ne!(col_upper.cache_key, col_changed_var.cache_key);
    assert_ne!(col_upper.cache_key, col_changed_allow.cache_key);

    // Verify `plan_python_tests` (used by `cmd_plan` with raw `std::env::vars()`) matches too!
    let plan_upper = plan_python_tests(
        Some(&tree),
        &tree,
        None,
        &PlanOptions {
            platform_tag: "windows-x86_64".to_owned(),
            env_values: env_upper.clone(),
            ..PlanOptions::default()
        },
    );
    let plan_mixed = plan_python_tests(
        Some(&tree),
        &tree,
        None,
        &PlanOptions {
            platform_tag: "windows-x86_64".to_owned(),
            env_values: env_mixed,
            ..PlanOptions::default()
        },
    );
    assert_eq!(
        plan_upper.cache_keys[0].cache_key,
        plan_mixed.cache_keys[0].cache_key
    );

    // 2. POSIX target (`platform_tag = "linux-x86_64"`): exact case sensitivity MUST be preserved!
    let linux_cfg = GraphConfig {
        platform_tag: "linux-x86_64".to_owned(),
        ..GraphConfig::default()
    };
    let g_linux = DependencyGraph::build(&tree, None, linux_cfg);
    let k_linux_upper = g_linux.compute_all_cache_keys(&env_upper, ConfidenceTier::StrictImpacted);
    let mut env_linux_upper2 = env_upper.clone();
    env_linux_upper2.insert("MY_VAR".to_owned(), "different".to_owned());
    let k_linux_upper2 =
        g_linux.compute_all_cache_keys(&env_linux_upper2, ConfidenceTier::StrictImpacted);
    assert_eq!(
        k_linux_upper[0].cache_key, k_linux_upper2[0].cache_key,
        "on POSIX, uppercase MY_VAR must NOT collide with lowercase os.getenv('my_var')"
    );
    let mut env_linux_exact = env_upper.clone();
    env_linux_exact.insert("my_var".to_owned(), "set_lowercase".to_owned());
    let k_linux_exact =
        g_linux.compute_all_cache_keys(&env_linux_exact, ConfidenceTier::StrictImpacted);
    assert_ne!(
        k_linux_upper[0].cache_key, k_linux_exact[0].cache_key,
        "on POSIX, exact lowercase 'my_var' must invalidate os.getenv('my_var')"
    );
}

#[test]
fn dynamic_trace_py_preserves_constants_class_attrs_and_reexports_under_symbol_traces() {
    let make_tree = |tax_src: &[u8], sub_src: &[u8]| -> InMemoryTree {
        let mut t = InMemoryTree::default();
        t.insert(
            ".pyrn.toml",
            br#"
testpaths = ["tests"]
[tia]
exempt_dynamic_imports = ["tests/test_tax.py"]
"#
            .to_vec(),
        );
        t.insert("plugins/__init__.py", Vec::new());
        t.insert("plugins/sub.py", sub_src.to_vec());
        t.insert("plugins/tax.py", tax_src.to_vec());
        t.insert(
            "tests/test_tax.py",
            b"import importlib\n\ndef test_tax():\n    m = importlib.import_module('plugins.' + 'tax')\n    assert m.helper() > 0\n"
                .to_vec(),
        );
        t
    };

    let base_sub = b"BONUS = 10\n";
    let base_tax = b"from plugins.sub import BONUS\n\nTAX_RATE = 20\n\nclass Limits:\n    MAX = 3\n\ndef helper():\n    return 1\n\ndef unused_fn():\n    return 0\n";
    let base_tree = make_tree(base_tax, base_sub);

    // PEP 669 `PY_START` under `--trace-symbols` records ONLY `plugins/tax.py::helper` (and
    // `<module>`, which starts with `<`); it never fires on reading `TAX_RATE`, `Limits.MAX`, or `BONUS`.
    let dyn_idx = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        schema_version: TRACE_SCHEMA_VERSION_V2,
        python_version: "3.12.8".to_owned(),
        monitoring_backend: "sys.monitoring".to_owned(),
        total_wall_ms: 5.0,
        file_shared: BTreeMap::new(),
        tests: vec![DynamicTestTrace {
            nodeid: "tests/test_tax.py::test_tax".to_owned(),
            file_path: "tests/test_tax.py".to_owned(),
            executed_py_files: vec![
                "tests/test_tax.py".to_owned(),
                "plugins/tax.py".to_owned(),
                "plugins/sub.py".to_owned(),
            ],
            executed_symbols: vec![
                "tests/test_tax.py::test_tax".to_owned(),
                "plugins/tax.py::helper".to_owned(),
            ],
            read_assets: Vec::new(),
            boot_absent_assets: Vec::new(),
            listed_dirs: Vec::new(),
            metadata_inventory_dirs: Vec::new(),
            finder_dirs: Vec::new(),
            verified_run_module: None,
            verified_python_child: None,
            verified_item_inputs: None,
            metadata_root_absent: false,
            env_vars_read: BTreeSet::new(),
            taint_reasons: Vec::new(),
            verified_fixture_imports: BTreeSet::new(),
            verified_reexport_bindings: BTreeSet::new(),
            verified_type_registries: BTreeSet::new(),
            verified_dataclass_field_reads: BTreeSet::new(),
            verified_direct_params: BTreeSet::new(),
            fixtures: Vec::new(),
            markers: Vec::new(),
            duration_ms: 1.0,
            outcome: "passed".to_owned(),
            call_monitoring_skipped: false,
        }],
    });

    let g_base = DependencyGraph::build(&base_tree, Some(&dyn_idx), GraphConfig::default());
    let k_base = g_base.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);

    // 1. Editing uncalled `unused_fn` (`SymbolKind::Function`) MUST still be pruned!
    let unused_edit_tax = b"from plugins.sub import BONUS\n\nTAX_RATE = 20\n\nclass Limits:\n    MAX = 3\n\ndef helper():\n    return 1\n\ndef unused_fn():\n    return 999\n";
    let tree_unused = make_tree(unused_edit_tax, base_sub);
    let g_unused = DependencyGraph::build(&tree_unused, Some(&dyn_idx), GraphConfig::default());
    let imp_unused = g_unused.compute_impact_with_symbols(
        &[ChangedFileSpec::with_symbols(
            "plugins/tax.py",
            ChangedSymbols::Some {
                names: ["unused_fn".to_owned()].into_iter().collect(),
            },
        )],
        ConfidenceTier::StrictImpacted,
    );
    assert!(
        imp_unused.impacted.is_empty(),
        "uncalled Function symbol on DynamicTracePy edge should still be pruned, got {:?}",
        imp_unused.impacted
    );
    let k_unused =
        g_unused.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
    assert_eq!(
        k_base[0].cache_key, k_unused[0].cache_key,
        "uncalled Function edit must preserve CAS cache key under --trace-symbols"
    );

    // 2. Editing `TAX_RATE` (`SymbolKind::Constant`) MUST select `test_tax.py` and invalidate CAS!
    let const_edit_tax = b"from plugins.sub import BONUS\n\nTAX_RATE = 25\n\nclass Limits:\n    MAX = 3\n\ndef helper():\n    return 1\n\ndef unused_fn():\n    return 0\n";
    let tree_const = make_tree(const_edit_tax, base_sub);
    let g_const = DependencyGraph::build(&tree_const, Some(&dyn_idx), GraphConfig::default());
    let imp_const = g_const.compute_impact_with_symbols(
        &[ChangedFileSpec::with_symbols(
            "plugins/tax.py",
            ChangedSymbols::Some {
                names: ["TAX_RATE".to_owned()].into_iter().collect(),
            },
        )],
        ConfidenceTier::StrictImpacted,
    );
    let const_selected: BTreeSet<&str> = imp_const
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert!(
        const_selected.contains("tests/test_tax.py"),
        "SymbolKind::Constant edit on DynamicTracePy target must select test_tax.py"
    );
    let k_const = g_const.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
    assert_ne!(
        k_base[0].cache_key, k_const[0].cache_key,
        "SymbolKind::Constant edit on DynamicTracePy target must invalidate CAS cache key"
    );

    // 3. Editing `Limits.MAX` (`SymbolKind::Class`) MUST select `test_tax.py` and invalidate CAS!
    let cls_edit_tax = b"from plugins.sub import BONUS\n\nTAX_RATE = 20\n\nclass Limits:\n    MAX = 99\n\ndef helper():\n    return 1\n\ndef unused_fn():\n    return 0\n";
    let tree_cls = make_tree(cls_edit_tax, base_sub);
    let g_cls = DependencyGraph::build(&tree_cls, Some(&dyn_idx), GraphConfig::default());
    let imp_cls = g_cls.compute_impact_with_symbols(
        &[ChangedFileSpec::with_symbols(
            "plugins/tax.py",
            ChangedSymbols::Some {
                names: ["Limits".to_owned()].into_iter().collect(),
            },
        )],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(imp_cls.impacted.len(), 1);
    assert_eq!(imp_cls.impacted[0].test_file, "tests/test_tax.py");
    let k_cls = g_cls.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
    assert_ne!(
        k_base[0].cache_key, k_cls[0].cache_key,
        "SymbolKind::Class edit on DynamicTracePy target must invalidate CAS cache key"
    );

    // 4. Editing `BONUS` in `plugins/sub.py` (re-exported via `ImportedName` in `plugins/tax.py`)
    //    MUST select `test_tax.py` and invalidate CAS!
    let tree_reexport = make_tree(base_tax, b"BONUS = 999\n");
    let g_reexport = DependencyGraph::build(&tree_reexport, Some(&dyn_idx), GraphConfig::default());
    let imp_reexport = g_reexport.compute_impact_with_symbols(
        &[ChangedFileSpec::with_symbols(
            "plugins/sub.py",
            ChangedSymbols::Some {
                names: ["BONUS".to_owned()].into_iter().collect(),
            },
        )],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(imp_reexport.impacted.len(), 1);
    assert_eq!(imp_reexport.impacted[0].test_file, "tests/test_tax.py");
    let k_reexport =
        g_reexport.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
    assert_ne!(
        k_base[0].cache_key, k_reexport[0].cache_key,
        "re-exported ImportedName edit on DynamicTracePy target must invalidate CAS cache key"
    );
}
