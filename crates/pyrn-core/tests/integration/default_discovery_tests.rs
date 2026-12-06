use pyrn_core::{
    ConfidenceTier, DependencyGraph, GraphConfig, InMemoryTree, PlanOptions, PyrnConfig,
    plan_python_tests,
};
use std::collections::BTreeMap;

fn fixture() -> InMemoryTree {
    let mut tree = InMemoryTree::default();
    for path in [
        "test_root.py",
        "tests/test_inside.py",
        "pkg/tests/test_nested.py",
    ] {
        tree.insert(path, b"def test_value():\n    assert True\n".to_vec());
    }
    tree
}

#[test]
fn implicit_discovery_keeps_root_and_nested_tests_when_tests_directory_exists() {
    for config in [
        None,
        Some(("pytest.ini", "[pytest]\n")),
        Some(("pyproject.toml", "[tool.pytest.ini_options]\n")),
    ] {
        let mut tree = fixture();
        if let Some((path, source)) = config {
            tree.insert(path, source.as_bytes().to_vec());
        }
        assert_eq!(PyrnConfig::from_tree(&tree).testpaths, ["."]);
        let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
        assert_eq!(graph.tests_by_file.len(), 3, "{config:?}");
        assert_eq!(
            graph
                .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
                .len(),
            3
        );
        let plan = plan_python_tests(None, &tree, None, &PlanOptions::default());
        assert_eq!(plan.selected_files.len(), 3, "{config:?}: {plan:?}");
    }
}

#[test]
fn configured_testpaths_still_limit_selection_and_empty_paths_search_root() {
    for (path, config, expected) in [
        ("pytest.ini", "[pytest]\ntestpaths = tests\n", 1),
        (
            "pyproject.toml",
            "[tool.pytest.ini_options]\ntestpaths = ['tests']\n",
            1,
        ),
        (".pyrn.toml", "testpaths = ['tests']\n", 1),
        ("pytest.ini", "[pytest]\ntestpaths =\n", 3),
        (
            "pyproject.toml",
            "[tool.pytest.ini_options]\ntestpaths = []\n",
            3,
        ),
    ] {
        let mut tree = fixture();
        tree.insert(path, config.as_bytes().to_vec());
        let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
        assert_eq!(graph.tests_by_file.len(), expected, "{config}");
        let plan = plan_python_tests(None, &tree, None, &PlanOptions::default());
        assert_eq!(plan.selected_files.len(), expected, "{config}: {plan:?}");
    }
}
