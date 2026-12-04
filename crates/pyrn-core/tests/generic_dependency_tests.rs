use pyrn_core::{
    CacheSafety, ConfidenceTier, DependencyGraph, GraphConfig, InMemoryTree, PlanOptions,
    plan_python_tests,
};
use std::collections::BTreeMap;

fn tree(module: &str) -> InMemoryTree {
    let mut tree = InMemoryTree::default();
    tree.insert("mod.py", module.as_bytes().to_vec());
    tree.insert(
        "tests/test_value.py",
        b"from mod import value\ndef test_value():\n    assert value() == 1\n".to_vec(),
    );
    tree
}

#[test]
fn generic_bounds_participate_in_local_and_transitive_symbol_closures() {
    for declaration in [
        "def value[T: Bound]():\n    return value.__type_params__[0].__bound__.VALUE\n",
        "async def generic[T: Bound]():\n    return 1\ndef value():\n    return generic.__type_params__[0].__bound__.VALUE\n",
        "class Generic[T: Bound]:\n    pass\ndef value():\n    return Generic.__type_params__[0].__bound__.VALUE\n",
        "type Generic[T: Bound] = T\ndef value():\n    return Generic.__type_params__[0].__bound__.VALUE\n",
        "def generic[T: (Bound, int)]():\n    return 1\ndef value():\n    return generic.__type_params__[0].__constraints__[0].VALUE\n",
    ] {
        for imported in [false, true] {
            let prefix = if imported {
                "from payload import Bound\n"
            } else {
                "class Bound:\n    VALUE = 1\n"
            };
            let mut base = tree(&format!("{prefix}{declaration}"));
            if imported {
                base.insert("payload.py", b"class Bound:\n    VALUE = 1\n".to_vec());
            }
            let mut candidate = base.clone();
            if imported {
                candidate.insert("payload.py", b"class Bound:\n    VALUE = 2\n".to_vec());
            } else {
                candidate.insert(
                    "mod.py",
                    format!("class Bound:\n    VALUE = 2\n{declaration}").into_bytes(),
                );
            }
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
                assert_eq!(
                    after.selected_files,
                    ["tests/test_value.py"],
                    "{declaration}, imported={imported}, {tier:?}"
                );
                assert_ne!(
                    before.cache_keys[0].cache_key, after.cache_keys[0].cache_key,
                    "{declaration}, imported={imported}, {tier:?}"
                );
                assert!(!after.cache_keys[0].safety.is_tainted());
            }
        }
    }
}

#[test]
fn generic_bound_expressions_record_environment_and_asset_observation() {
    for declaration in [
        "def value[T: os.getenv('BOUND_KIND')]():\n    return value.__type_params__[0].__bound__\n",
        "class Generic[T: os.getenv('BOUND_KIND')]:\n    pass\ndef value():\n    return Generic.__type_params__[0].__bound__\n",
        "type Generic[T: os.getenv('BOUND_KIND')] = T\ndef value():\n    return Generic.__type_params__[0].__bound__\n",
    ] {
        let base = tree(&format!("import os\n{declaration}"));
        let graph = DependencyGraph::build(&base, None, GraphConfig::default());
        let before = graph.compute_all_cache_keys(
            &BTreeMap::from([("BOUND_KIND".to_owned(), "old".to_owned())]),
            ConfidenceTier::StrictImpacted,
        );
        let after = graph.compute_all_cache_keys(
            &BTreeMap::from([("BOUND_KIND".to_owned(), "new".to_owned())]),
            ConfidenceTier::StrictImpacted,
        );
        assert_ne!(before[0].cache_key, after[0].cache_key, "{declaration}");
        assert!(
            matches!(&after[0].safety, CacheSafety::EnvDependentCacheable { env_keys } if env_keys.iter().any(|key| key == "BOUND_KIND"))
        );
    }
    let mut base = tree(
        "def value[T: open('payload.py').read()]():\n    return value.__type_params__[0].__bound__\n",
    );
    base.insert("payload.py", b"#good\nx = 1\n".to_vec());
    let mut candidate = base.clone();
    candidate.insert("payload.py", b"#bad\nx = 1\n".to_vec());
    let before = plan_python_tests(Some(&base), &base, None, &PlanOptions::default());
    let after = plan_python_tests(Some(&base), &candidate, None, &PlanOptions::default());
    assert_eq!(after.selected_files, ["tests/test_value.py"]);
    assert_ne!(
        before.cache_keys[0].cache_key,
        after.cache_keys[0].cache_key
    );
}
