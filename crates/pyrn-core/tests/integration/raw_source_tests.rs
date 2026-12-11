//! Raw-source observability must agree between public planning and cache-key APIs.

use std::collections::BTreeMap;

use pyrn_core::{
    CacheSafety, ConfidenceTier, DependencyGraph, DynamicTestTrace, DynamicTraceFile,
    DynamicTraceIndex, GraphConfig, InMemoryTree, PlanOptions, TestPlan, plan_python_tests,
};

const TEST: &str = "tests/test_reader.py";
const BEFORE: &str = "def value():\n    #good\n    return 1\n";
const AFTER: &str = "def value():\n    #bad\n    return 1\n";

fn tree(files: &[(&str, &str)]) -> InMemoryTree {
    let mut tree = InMemoryTree::default();
    for (path, source) in files {
        tree.insert(*path, source.as_bytes().to_vec());
    }
    tree
}

fn key<'a>(plan: &'a TestPlan, file: &str) -> &'a str {
    &plan
        .cache_keys
        .iter()
        .find(|k| k.file_path == file)
        .unwrap()
        .cache_key
}

/// Check real source diffing, selection, and keys together, including the stronger
/// tiers that seed strict-tier results and both symbol-level configuration modes.
fn assert_observed(
    base: &InMemoryTree,
    changed: &str,
    replacement: &str,
    dynamic: Option<&DynamicTraceIndex>,
) {
    assert_observed_with_namespace_policy(base, changed, replacement, dynamic, false);
}

fn assert_observed_with_namespace_policy(
    base: &InMemoryTree,
    changed: &str,
    replacement: &str,
    dynamic: Option<&DynamicTraceIndex>,
    unresolved_helper: bool,
) {
    for symbols in [true, false] {
        let mut base = base.clone();
        base.insert(
            ".pyrn.toml",
            format!("symbol_level_tia = {symbols}\n").into_bytes(),
        );
        let mut candidate = base.clone();
        candidate.insert(changed, replacement.as_bytes().to_vec());
        for tier in [
            ConfidenceTier::StrictImpacted,
            ConfidenceTier::TransitiveImpacted,
            ConfidenceTier::FullVerified,
        ] {
            let opts = PlanOptions {
                tier,
                ..PlanOptions::default()
            };
            let before = plan_python_tests(Some(&base), &base, dynamic, &opts);
            let after = plan_python_tests(Some(&base), &candidate, dynamic, &opts);
            assert!(
                after.selected_files.iter().any(|f| f == TEST),
                "{tier:?}, symbols={symbols}, {changed}: {:?}",
                after.impact
            );
            assert_ne!(
                key(&before, TEST),
                key(&after, TEST),
                "{tier:?}, symbols={symbols}"
            );
            if unresolved_helper {
                assert!(matches!(
                    &after.cache_keys[0].safety,
                    CacheSafety::TaintedAlwaysRun { reasons }
                        if reasons.iter().any(|reason| reason == "unresolved_namespace:helper.py")
                ));
            } else {
                assert!(matches!(
                    after.cache_keys[0].safety,
                    CacheSafety::DeterministicCacheable
                ));
            }
        }
    }
}

#[test]
fn python_data_reads_invalidate_at_every_depth() {
    let cases: &[&[(&str, &str)]] = &[
        &[(
            TEST,
            "def test_read():\n    assert '#good' in open('payload.py').read()\n",
        )],
        &[
            (
                TEST,
                "from helper import source\ndef test_read():\n    assert '#good' in source()\n",
            ),
            (
                "helper.py",
                "def source():\n    return open('payload.py').read()\n",
            ),
        ],
        &[
            (
                TEST,
                "from facade import source\ndef test_read():\n    assert '#good' in source()\n",
            ),
            ("facade.py", "from helper import source\n"),
            (
                "helper.py",
                "from pathlib import Path\ndef source():\n    return Path('payload.py').read_text()\n",
            ),
        ],
    ];
    for files in cases {
        let mut base = tree(files);
        base.insert("payload.py", BEFORE.as_bytes().to_vec());
        assert_observed(&base, "payload.py", AFTER, None);
    }
}

#[test]
fn mixed_import_and_asset_edges_preserve_raw_observation() {
    let base = tree(&[
        (
            TEST,
            "from helper import source\ndef test_read():\n    assert '#good' in source()\n",
        ),
        (
            "helper.py",
            "from payload import value\ndef source():\n    assert value() == 1\n    return open('payload.py').read()\n",
        ),
        ("payload.py", BEFORE),
    ]);
    assert_observed(&base, "payload.py", AFTER, None);
}

#[test]
fn helper_source_introspection_invalidates_imported_source() {
    let base = tree(&[
        (
            TEST,
            "from helper import source\ndef test_read():\n    assert '#good' in source()\n",
        ),
        (
            "helper.py",
            "import inspect\nfrom payload import value\ndef source():\n    return inspect.getsource(value)\n",
        ),
        ("payload.py", BEFORE),
    ]);
    assert_observed(&base, "payload.py", AFTER, None);
}

#[test]
fn aliased_source_readers_observe_comments_through_helper_closures() {
    for reader in ["getsource", "getsourcelines", "findsource", "getcomments"] {
        let (before, after) = if reader == "getcomments" {
            (
                "#good\ndef value():\n    return 1\n",
                "#bad\ndef value():\n    return 1\n",
            )
        } else {
            (BEFORE, AFTER)
        };
        let helpers = [
            format!("import inspect as i\ndef source(obj):\n    return i.{reader}(obj)\n"),
            format!("from inspect import {reader} as gs\ndef source(obj):\n    return gs(obj)\n"),
            format!(
                "def source(obj):\n    from inspect import {reader} as gs\n    return gs(obj)\n"
            ),
            format!("import inspect as i\nsource = i.{reader}\n"),
            format!("from inspect import {reader} as source\n"),
            format!("def source(obj):\n    return gs(obj)\nfrom inspect import {reader} as gs\n"),
            format!("import inspect as i\nsource = getattr(i, '{reader}')\n"),
            format!(
                "import builtins\nimport inspect as i\nsource = builtins.getattr(i, '{reader}')\n"
            ),
        ];
        for helper in helpers {
            let base = tree(&[
                (
                    TEST,
                    "from facade import source\nfrom payload import value\ndef test_read():\n    assert '#good' in repr(source(value))\n",
                ),
                ("facade.py", "from helper import source\n"),
                ("helper.py", &helper),
                ("payload.py", before),
            ]);
            // Unshadowed literal `getattr(i, '<reader>')` matches `i.<reader>`: raw bytes are
            // still observed via `uses_source_introspection`, without spurious namespace taint.
            let unresolved_helper = false;
            assert_observed_with_namespace_policy(
                &base,
                "payload.py",
                after,
                None,
                unresolved_helper,
            );
            assert_observed_with_namespace_policy(
                &base,
                "helper.py",
                &format!("{helper}#changed\n"),
                None,
                unresolved_helper,
            );
            let graph = DependencyGraph::build(&base, None, GraphConfig::default());
            let parsed = &graph.py_files["helper.py"];
            assert!(parsed.uses_source_introspection, "{helper}");
            assert!(!parsed.uses_unresolvable_dynamic_import, "{helper}");
        }
    }
}

#[test]
fn introspecting_helper_observes_objects_supplied_by_its_caller() {
    let base = tree(&[
        (
            TEST,
            "from helper import source\nfrom payload import value\ndef test_read():\n    assert '#good' in source(value)\n",
        ),
        (
            "helper.py",
            "import inspect\ndef source(obj):\n    return inspect.getsource(obj)\n",
        ),
        ("payload.py", BEFORE),
    ]);
    assert_observed(&base, "payload.py", AFTER, None);
    // A raw source reader must also be selected when symbol diffing would otherwise
    // prune changes outside the imported name. Whole-module raw hashing is conservative.
    let mut base = base.clone();
    base.insert(
        "payload.py",
        format!("{BEFORE}\ndef other():\n    return 2\n").into_bytes(),
    );
    assert_observed(
        &base,
        "payload.py",
        &format!("{BEFORE}\ndef other():\n    return 3\n"),
        None,
    );
}

#[test]
fn namespace_fallback_keeps_source_reads_on_other_branches() {
    let base = tree(&[
        (
            TEST,
            "from helper import enabled\nfrom source_reader import source\nfrom payload import value\n\
             def test_read():\n    assert enabled() and '#good' in source(value)\n",
        ),
        (
            "helper.py",
            "class Options:\n    enabled = True\n\
             def enabled():\n    return Options.__dict__['enabled']\n",
        ),
        (
            "source_reader.py",
            "import inspect\ndef source(obj):\n    return inspect.getsource(obj)\n",
        ),
        ("payload.py", BEFORE),
    ]);
    // The namespace helper comes first in the graph. The unpruned result must
    // still find the source reader on the sibling branch and hash raw bytes.
    assert_observed_with_namespace_policy(&base, "payload.py", AFTER, None, true);
}

#[test]
fn introspection_in_leaf_helper_observes_its_own_source() {
    let base = tree(&[
        (
            TEST,
            "from helper import source\ndef test_read():\n    assert '#good' in source()\n",
        ),
        (
            "helper.py",
            "import inspect\ndef source():\n    #good\n    return inspect.getsource(source)\n",
        ),
    ]);
    // A leaf has no repository neighbors; its introspection flag still activates raw mode.
    assert_observed(
        &base,
        "helper.py",
        "import inspect\ndef source():\n    #bad\n    return inspect.getsource(source)\n",
        None,
    );
}

#[test]
fn fixtures_and_directory_asset_edges_observe_python_bytes() {
    let base = tree(&[
        (
            TEST,
            "def test_read(source):\n    assert '#good' in source\n",
        ),
        (
            "tests/conftest.py",
            "import pytest\nfrom helper import source_text\n@pytest.fixture\ndef source():\n    return source_text()\n",
        ),
        (
            "helper.py",
            "from pathlib import Path\ndef source_text():\n    return ''.join(p.read_text() for p in Path('data').glob('*.py'))\n",
        ),
        ("data/payload.py", BEFORE),
    ]);
    assert_observed(&base, "data/payload.py", AFTER, None);
}

#[test]
fn traced_python_data_reads_invalidate_even_when_also_executed() {
    for executed in [false, true] {
        let base = tree(&[
            (TEST, "def test_read():\n    assert True\n"),
            ("payload.py", BEFORE),
        ]);
        let dynamic = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            tests: vec![DynamicTestTrace {
                nodeid: format!("{TEST}::test_read"),
                file_path: TEST.to_owned(),
                outcome: "passed".to_owned(),
                read_assets: vec!["payload.py".to_owned()],
                executed_py_files: if executed {
                    vec!["payload.py".to_owned()]
                } else {
                    vec![]
                },
                executed_symbols: if executed {
                    vec!["payload.py::value".to_owned()]
                } else {
                    vec![]
                },
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        });
        assert_observed(&base, "payload.py", AFTER, Some(&dynamic));
    }
}

#[test]
fn deleting_observed_source_or_its_helper_cannot_reuse_a_passing_result() {
    for helper in [
        "def source():\n    return open('payload.py').read()\n",
        "import inspect\nfrom payload import value\ndef source():\n    return inspect.getsource(value)\n",
    ] {
        let base = tree(&[
            (
                TEST,
                "from helper import source\ndef test_read():\n    assert '#good' in source()\n",
            ),
            ("helper.py", helper),
            ("payload.py", BEFORE),
        ]);
        for deleted in ["payload.py", "helper.py"] {
            let mut candidate = base.clone();
            candidate.remove(deleted);
            for tier in [
                ConfidenceTier::StrictImpacted,
                ConfidenceTier::TransitiveImpacted,
                ConfidenceTier::FullVerified,
            ] {
                let opts = PlanOptions {
                    tier,
                    ..PlanOptions::default()
                };
                let before = plan_python_tests(Some(&base), &base, None, &opts);
                let after = plan_python_tests(Some(&base), &candidate, None, &opts);
                // The candidate graph may have lost its edge. Existing deleted-reference
                // handling or FullVerified fallback must still select the affected test.
                assert!(
                    after.selected_files.iter().any(|f| f == TEST),
                    "{tier:?}, {deleted}: {:?}",
                    after.impact
                );
                assert_ne!(key(&before, TEST), key(&after, TEST), "{tier:?}, {deleted}");
            }
        }
    }
}

#[test]
fn semantic_only_consumers_keep_comment_pruning() {
    let base = tree(&[
        (
            TEST,
            "from helper import source\ndef test_read():\n    assert '#good' in source()\n",
        ),
        (
            "helper.py",
            "def source():\n    return open('payload.py').read()\n",
        ),
        (
            "tests/test_value.py",
            "from payload import value\ndef test_value():\n    assert value() == 1\n",
        ),
        ("payload.py", BEFORE),
    ]);
    let mut candidate = base.clone();
    candidate.insert("payload.py", AFTER.as_bytes().to_vec());
    let opts = PlanOptions::default();
    let before = plan_python_tests(Some(&base), &base, None, &opts);
    let after = plan_python_tests(Some(&base), &candidate, None, &opts);
    assert_eq!(after.selected_files, [TEST]);
    assert_ne!(key(&before, TEST), key(&after, TEST));
    assert_eq!(
        key(&before, "tests/test_value.py"),
        key(&after, "tests/test_value.py")
    );
}

#[test]
fn python_read_as_data_does_not_execute_its_imports_or_introspection() {
    let base = tree(&[
        // Isolate dependency traversal from the independent unmapped-file fallback.
        (".pyrn.toml", "unknown_path_policy = \"mapped_only\"\n"),
        (
            TEST,
            "from helper import source\ndef test_read():\n    assert source()\n",
        ),
        (
            "helper.py",
            "from normal import value\ndef source():\n    assert value() == 1\n    return open('payload.py').read()\n",
        ),
        (
            "payload.py",
            "from unused import value\nimport inspect\nsource = inspect.getsource(value)\n",
        ),
        ("normal.py", BEFORE),
        ("unused.py", BEFORE),
    ]);
    for (changed, replacement) in [
        ("normal.py", AFTER),
        ("unused.py", "def value():\n    return 99\n"),
    ] {
        let mut candidate = base.clone();
        candidate.insert(changed, replacement.as_bytes().to_vec());
        let opts = PlanOptions::default();
        let before = plan_python_tests(Some(&base), &base, None, &opts);
        let after = plan_python_tests(Some(&base), &candidate, None, &opts);
        assert!(
            after.selected_files.is_empty(),
            "{changed}: {:?}",
            after.impact
        );
        assert_eq!(key(&before, TEST), key(&after, TEST), "{changed}");
    }
}

#[test]
fn source_reader_aliases_in_terminal_assets_do_not_promote_execution_dependencies() {
    for reader in ["getsource", "getsourcelines", "findsource", "getcomments"] {
        for payload in [
            format!("import inspect as i\nfrom unused import value\nsource = i.{reader}(value)\n"),
            format!(
                "from inspect import {reader} as gs\nfrom unused import value\nsource = gs(value)\n"
            ),
        ] {
            let base = tree(&[
                (".pyrn.toml", "unknown_path_policy = \"mapped_only\"\n"),
                (
                    TEST,
                    "from helper import source\ndef test_read():\n    assert source()\n",
                ),
                (
                    "helper.py",
                    "from normal import value\ndef source():\n    assert value() == 1\n    return open('payload.py').read()\n",
                ),
                ("payload.py", &payload),
                ("normal.py", BEFORE),
                ("unused.py", BEFORE),
            ]);
            for (changed, replacement) in [
                ("normal.py", AFTER),
                ("unused.py", "def value():\n    return 99\n"),
            ] {
                let mut candidate = base.clone();
                candidate.insert(changed, replacement.as_bytes().to_vec());
                let opts = PlanOptions::default();
                let before = plan_python_tests(Some(&base), &base, None, &opts);
                let after = plan_python_tests(Some(&base), &candidate, None, &opts);
                assert!(
                    after.selected_files.is_empty(),
                    "{changed}: {:?}",
                    after.impact
                );
                assert_eq!(key(&before, TEST), key(&after, TEST), "{changed}");
            }
        }
    }
}

#[test]
fn unused_lazy_source_readers_do_not_broaden_active_symbol_closures() {
    let base = tree(&[
        (
            TEST,
            "from facade import value\ndef test_read():\n    assert value() == 1\n",
        ),
        (
            "facade.py",
            "def value():\n    return 1\ndef unused():\n    from helper import source\n    return source()\n",
        ),
        (
            "helper.py",
            "import inspect\nfrom payload import value\ndef source():\n    return inspect.getsource(value)\n",
        ),
        ("payload.py", BEFORE),
    ]);
    let mut candidate = base.clone();
    candidate.insert("payload.py", AFTER.as_bytes().to_vec());
    let opts = PlanOptions::default();
    let before = plan_python_tests(Some(&base), &base, None, &opts);
    let after = plan_python_tests(Some(&base), &candidate, None, &opts);
    assert!(after.selected_files.is_empty());
    assert_eq!(key(&before, TEST), key(&after, TEST));
}

#[test]
fn execution_path_reopens_a_previously_terminal_asset_in_a_cycle() {
    for (reader, importer) in [("a_reader", "z_importer"), ("z_reader", "a_importer")] {
        let test_source = format!(
            "from {reader} import source\nfrom {importer} import value\ndef test_read():\n    assert source() and value()\n"
        );
        let payload = format!(
            "from {importer} import value\nimport inspect\nfrom observed import target\ndef reveal():\n    return inspect.getsource(target)\n"
        );
        let base = tree(&[
            (TEST, &test_source),
            (
                &format!("{reader}.py"),
                "def source():\n    return open('payload.py').read()\n",
            ),
            (
                &format!("{importer}.py"),
                "from payload import reveal\ndef value():\n    return reveal()\n",
            ),
            ("payload.py", &payload),
            ("observed.py", "def target():\n    #good\n    return 1\n"),
        ]);
        assert_observed(
            &base,
            "observed.py",
            "def target():\n    #bad\n    return 1\n",
            None,
        );
        let graph = DependencyGraph::build(&base, None, GraphConfig::default());
        let keys = graph.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
        assert!(keys[0].uses_raw_hash);
        assert!(!keys[0].uses_symbol_hashing);
    }
}
