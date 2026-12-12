use super::*;

fn cold_start_project() -> DependencyGraph {
    use pyrn_core::{graph::GraphConfig, tree::InMemoryTree};
    let tree = InMemoryTree::from_map(
        [
            ("pkg/__init__.py", ""),
            ("release.py", "def version(): return '1.0'\n"),
            (
                "pkg/test_release.py",
                "from release import version as current\ndef test_version(): assert current()\n",
            ),
            ("chain.py", "from pkg.helper import other\n"),
            (
                "pkg/test_chain.py",
                "from chain import other\ndef test_chain(): assert other\n",
            ),
            ("shared.py", "def shared(): return 1\n"),
            ("pkg/test_one.py", "from shared import shared\n"),
            ("pkg/test_two.py", "from shared import shared\n"),
            (
                "pkg/helper.py",
                "import subprocess\nfrom functools import wraps\ndef launch(fn):\n    @wraps(fn)\n    def wrapper():\n        return subprocess.run(['python', fn.__name__])\n    return wrapper\ndef other(fn): return fn\n",
            ),
            (
                "pkg/test_child.py",
                "from .helper import launch as child\n@child\ndef test_a(): pass\n@child\ndef test_b(): pass\n",
            ),
            (
                "pkg/test_second.py",
                "from .helper import launch\n@launch\ndef test_first(): pass\n@launch\ndef test_last(): pass\n",
            ),
            ("pkg/test_middle.py", "def test_middle(): pass\n"),
            (
                "pkg/test_once.py",
                "from .helper import launch\n@launch\ndef test_a(): pass\ndef test_b(): pass\n",
            ),
            (
                "pkg/test_plain.py",
                "from .helper import other\n@other\ndef test_a(): pass\n@other\ndef test_b(): pass\n",
            ),
        ]
        .into_iter()
        .map(|(path, source)| (path.to_owned(), source.as_bytes().to_vec()))
        .collect(),
    );
    DependencyGraph::build(&tree, None, GraphConfig::default())
}

#[test]
fn cold_starts_keep_a_private_import_separate_from_heavy_work() {
    let graph = cold_start_project();
    let history = TimingHistory::default();
    let cli = "pkg/test_release.py";
    assert!(imports_private_leaf(&graph, cli));
    for other in ["pkg/test_chain.py", "pkg/test_one.py", "pkg/test_middle.py"] {
        assert!(!imports_private_leaf(&graph, other), "{other}");
    }
    let files = [
        "pkg/test_plain.py",
        "pkg/test_once.py",
        "pkg/test_child.py",
        cli,
    ]
    .map(|path| DiscoveredFile {
        rel_path: path.to_owned(),
        abs_path: PathBuf::from("/repo").join(path),
        lane: ResourceLane::Hermetic,
        estimated_tests: 2,
        line_count: match path {
            "pkg/test_plain.py" => 1000,
            "pkg/test_once.py" => 800,
            "pkg/test_child.py" => 600,
            _ => 30,
        },
        has_module_fixture: false,
        package_fixture_roots: Vec::new(),
        speculative_custom_file: false,
    });
    let build = || AffinityWorkQueue::build(&files, &history, 2, false, None, None).0;
    let hints = BTreeSet::new();
    let mut queue = build();
    assert_eq!(queue.hermetic[3].paths[0], cli);
    queue.prefer_cold_starts(&graph, &history, 2, &hints, &[]);
    let order: Vec<_> = queue.hermetic.iter().map(|u| u.paths[0].as_str()).collect();
    assert_eq!(
        order,
        [
            cli,
            "pkg/test_child.py",
            "pkg/test_plain.py",
            "pkg/test_once.py"
        ]
    );
    let mut queue = build();
    queue.hermetic[0].priority = true;
    queue.prefer_cold_starts(&graph, &history, 2, &hints, &[]);
    assert_eq!(queue.hermetic[0].paths[0], "pkg/test_plain.py");
    assert_eq!(queue.hermetic[3].paths[0], cli);
    let mut queue = build();
    queue.package_fixture_files.insert(cli.to_owned());
    queue.prefer_cold_starts(&graph, &history, 2, &hints, &[]);
    assert_eq!(queue.hermetic[3].paths[0], cli);
}

#[test]
fn cold_subprocess_helpers_require_repeated_use_of_the_imported_function() {
    let graph = cold_start_project();
    assert!(uses_repeated_subprocess_helper(&graph, "pkg/test_child.py"));
    assert!(!uses_repeated_subprocess_helper(&graph, "pkg/test_once.py"));
    assert!(!uses_repeated_subprocess_helper(
        &graph,
        "pkg/test_plain.py"
    ));
}

#[test]
fn cold_subprocess_helpers_fill_only_one_missing_first_wave_slot() {
    let graph = cold_start_project();
    assert!(uses_repeated_subprocess_helper(
        &graph,
        "pkg/test_second.py"
    ));
    let history = TimingHistory::default();
    let files = [
        ("plain", 1000),
        ("once", 800),
        ("child", 600),
        ("middle", 500),
        ("second", 400),
    ]
    .map(|(name, line_count)| DiscoveredFile {
        rel_path: format!("pkg/test_{name}.py"),
        abs_path: PathBuf::from(format!("/repo/pkg/test_{name}.py")),
        lane: ResourceLane::Hermetic,
        estimated_tests: 2,
        line_count,
        has_module_fixture: false,
        package_fixture_roots: Vec::new(),
        speculative_custom_file: false,
    });
    let [plain, once, child, middle, second] = files.each_ref().map(|f| f.rel_path.as_str());
    for (workers, expected) in [
        (2, [plain, child, once, middle, second]),
        (4, [plain, once, child, middle, second]),
    ] {
        let (mut queue, _, _) =
            AffinityWorkQueue::build(&files, &history, workers, false, None, None);
        queue.prefer_cold_starts(&graph, &history, workers, &BTreeSet::new(), &[]);
        let order: Vec<_> = queue.hermetic.iter().map(|u| u.paths[0].as_str()).collect();
        assert_eq!(order, expected, "{workers} workers");
    }
}

#[test]
fn cold_subprocess_helpers_preserve_priority_affinity_and_measured_order() {
    let graph = cold_start_project();
    let files = ["plain", "once", "child"].map(|name| DiscoveredFile {
        rel_path: format!("pkg/test_{name}.py"),
        abs_path: PathBuf::from(format!("/repo/pkg/test_{name}.py")),
        lane: ResourceLane::Hermetic,
        estimated_tests: 2,
        line_count: if name == "once" { 1000 } else { 10 },
        has_module_fixture: name == "child",
        package_fixture_roots: Vec::new(),
        speculative_custom_file: false,
    });
    let [failed, large, child] = files.each_ref().map(|f| f.rel_path.clone());
    let mut history = TimingHistory::default();
    let build = || {
        AffinityWorkQueue::build_with_nodeid_filters_and_priority(
            &files,
            &TimingHistory::default(),
            2,
            false,
            &BTreeMap::new(),
            None,
            Some(&BTreeSet::from([failed.clone()])),
        )
        .0
    };
    let mut queue = build();
    let hints = BTreeSet::new();
    assert_eq!(queue.hermetic[1].paths[0], large);
    queue.prefer_cold_starts(&graph, &history, 2, &hints, &[]);
    assert_eq!(queue.hermetic[0].paths[0], failed);
    assert_eq!(queue.hermetic[1].paths[0], child);
    assert!(!queue.hermetic[1].priority);
    let warm = HashSet::from([large.clone()]);
    for path in [&failed, &large, &child] {
        let unit = queue.pop_for_sticky(ResourceLane::Hermetic, &warm).unwrap();
        assert_eq!(&unit.paths[0], path);
    }

    let mut queue = build();
    queue.hermetic[0].priority = false;
    queue.prefer_cold_starts(&graph, &history, 1, &hints, &[]);
    assert_eq!(queue.hermetic[0].paths[0], failed);
    let mut queue = build();
    queue.prefer_cold_starts(&graph, &history, 2, &hints, &["-k".into()]);
    assert_eq!(queue.hermetic[1].paths[0], large);
    let deferred = BTreeSet::from([child.clone()]);
    queue.prefer_cold_starts(&graph, &history, 2, &deferred, &[]);
    assert_eq!(queue.hermetic[1].paths[0], large);
    queue.worker_group_files.insert(child.clone());
    queue.prefer_cold_starts(&graph, &history, 2, &hints, &[]);
    assert_eq!(queue.hermetic[1].paths[0], large);
    let mut queue = build();
    history.file_ms.insert(large.clone(), 5000.0);
    queue.prefer_cold_starts(&graph, &history, 2, &hints, &[]);
    assert_eq!(queue.hermetic[1].paths[0], large);
}
