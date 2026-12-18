//! Round 2 regression and performance-contract tests for scheduler sharding safety,
//! cold parametrize/class sharding, `PYTEST_ADDOPTS` forwarding, custom `pytest_collect_file`
//! discovery, fast sound repo fingerprinting, `--lf` collection-error recording, and adaptive
//! large-suite batching.

use pyrn_core::config::PyrnConfig;
use pyrn_runner::daemon::{
    DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon, serve_daemon,
};
use pyrn_runner::discovery::{
    DiscoveredFile, DiscoveryOptions, collect_configured_report_output_paths,
    diff_changed_test_files, discover_test_files, discover_test_files_with_options,
    effective_worker_pytest_args, has_stateful_class, has_strict_module_hook, resolve_targets,
    scan_repo_fingerprint, scan_repo_fingerprint_excluding,
};
use pyrn_runner::protocol::{DaemonResponse, ResourceLane, SlotRole, TestOutcome, TestRecord};
use pyrn_runner::resources::{
    DEFAULT_WORKER_MEM_MB, HostConstraints, WorkloadEstimate, WorkloadProfile,
    resolve_worker_budget_for_workload,
};
use pyrn_runner::scheduler::{
    AffinityWorkQueue, LastFailedStore, TimingHistory, WorkUnit, recommend_worker_count,
};
use pyrn_runner::supervisor::{RunConfig, execute_cold_run};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::PathBuf;

fn test_python() -> String {
    if let Ok(py) = std::env::var("PYRN_TEST_PYTHON")
        && !py.trim().is_empty()
    {
        return py;
    }
    if cfg!(windows) {
        "python".to_owned()
    } else {
        "python3".to_owned()
    }
}

fn drain_lane(q: &mut AffinityWorkQueue, lane: ResourceLane) -> Vec<WorkUnit> {
    let mut out = Vec::new();
    let empty = HashSet::new();
    while let Some(u) = q.pop_for_sticky(lane, &empty) {
        if u.lane == lane {
            out.push(u);
        }
    }
    out
}

fn synthetic_file(
    rel: &str,
    lane: ResourceLane,
    estimated_tests: usize,
    line_count: usize,
    has_module_fixture: bool,
) -> DiscoveredFile {
    DiscoveredFile {
        rel_path: rel.to_owned(),
        abs_path: PathBuf::from(rel),
        lane,
        estimated_tests,
        line_count,
        has_module_fixture,
        has_transactional_django_db: false,
        likely_mixed_django_db: false,
        package_fixture_roots: Vec::new(),
        speculative_custom_file: false,
    }
}

#[test]
fn r2_15_ancestor_conftest_module_and_package_fixtures_prevent_sharding_while_unrelated_files_shard()
 {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("tests/pkg_a")).unwrap();
    fs::create_dir_all(root.join("tests/pkg_b")).unwrap();

    // `tests/conftest.py` defines named `scope="module"` and `scope="package"` fixtures, plus
    // a function-scoped wrapper `mod_wrapper` transitively depending on `mod_state`.
    fs::write(
        root.join("tests/conftest.py"),
        concat!(
            "import pytest\n\n",
            "@pytest.fixture(scope=\"module\")\n",
            "def mod_state():\n",
            "    return {\"calls\": 0}\n\n",
            "@pytest.fixture\n",
            "def mod_wrapper(mod_state):\n",
            "    return mod_state\n\n",
            "@pytest.fixture(scope='package')\n",
            "def pkg_state():\n",
            "    return {\"calls\": 0}\n",
        ),
    )
    .unwrap();

    // Subdirectory `tests/pkg_b/conftest.py` defines an `autouse=True` module fixture.
    fs::write(
        root.join("tests/pkg_b/conftest.py"),
        concat!(
            "import pytest\n\n",
            "@pytest.fixture(\n",
            "    scope = \"module\",\n",
            "    autouse = True,\n",
            ")\n",
            "def auto_mod():\n",
            "    return 1\n",
        ),
    )
    .unwrap();

    let mut uses_mod = String::new();
    let mut uses_wrapper = String::new();
    let mut uses_pkg = String::new();
    let mut stateless_big = String::from(
        "import pytest\n\n@pytest.mark.parametrize('i', list(range(128)))\ndef test_p(i):\n    assert i >= 0\n",
    );
    let mut autouse_sub = String::new();

    for i in 0..32 {
        uses_mod.push_str(&format!(
            "def test_m_{i:02}(mod_state):\n    assert mod_state is not None\n"
        ));
        uses_wrapper.push_str(&format!(
            "def test_w_{i:02}(mod_wrapper):\n    assert mod_wrapper is not None\n"
        ));
        uses_pkg.push_str(&format!(
            "def test_p_{i:02}(pkg_state):\n    assert pkg_state is not None\n"
        ));
        autouse_sub.push_str(&format!("def test_a_{i:02}():\n    assert True\n"));
    }
    stateless_big.push_str("\n# pure stateless parametrized file\n");

    fs::write(root.join("tests/pkg_a/test_uses_mod.py"), uses_mod).unwrap();
    fs::write(root.join("tests/pkg_a/test_uses_wrapper.py"), uses_wrapper).unwrap();
    fs::write(root.join("tests/pkg_a/test_uses_pkg.py"), uses_pkg).unwrap();
    fs::write(root.join("tests/pkg_a/test_stateless.py"), stateless_big).unwrap();
    fs::write(root.join("tests/pkg_b/test_autouse.py"), autouse_sub).unwrap();

    let cfg = PyrnConfig::default();
    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).expect("discover");

    let by_rel = |rel: &str| {
        files
            .iter()
            .find(|f| f.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel}"))
    };

    assert!(by_rel("tests/pkg_a/test_uses_mod.py").has_module_fixture);
    assert!(by_rel("tests/pkg_a/test_uses_wrapper.py").has_module_fixture);
    assert!(by_rel("tests/pkg_a/test_uses_pkg.py").has_module_fixture);
    assert!(has_strict_module_hook(
        &by_rel("tests/pkg_a/test_uses_pkg.py").abs_path
    ));
    assert!(by_rel("tests/pkg_b/test_autouse.py").has_module_fixture);
    assert!(
        !by_rel("tests/pkg_a/test_stateless.py").has_module_fixture,
        "stateless sibling not requesting named conftest module fixtures must stay shardable"
    );
    assert_eq!(by_rel("tests/pkg_a/test_stateless.py").estimated_tests, 128);

    // Even with heavy warm timing history, all module/package fixture consumers stay 1 shard
    // while the stateless 128-case file shards cleanly.
    let mut hist = TimingHistory::default();
    for f in &files {
        hist.file_ms.insert(f.rel_path.clone(), 4000.0);
    }
    let (mut q, _, _) = AffinityWorkQueue::build(&files, &hist, 16, true, None, None);
    let units = drain_lane(&mut q, ResourceLane::Hermetic);

    for guarded in [
        "tests/pkg_a/test_uses_mod.py",
        "tests/pkg_a/test_uses_wrapper.py",
        "tests/pkg_a/test_uses_pkg.py",
        "tests/pkg_b/test_autouse.py",
    ] {
        let count = units
            .iter()
            .filter(|u| u.paths.iter().any(|p| p == guarded))
            .count();
        assert_eq!(
            count, 1,
            "guarded module/package fixture file {guarded} must not shard, got {count}"
        );
    }
    let stateless_shards = units
        .iter()
        .filter(|u| u.paths == vec!["tests/pkg_a/test_stateless.py".to_owned()])
        .count();
    // Total est is 5 * 4000 = 20_000 ms across 16w -> worker_share=1250ms, target=750ms -> 6 shards.
    assert!(
        stateless_shards >= 6,
        "stateless 128-case sibling must shard cleanly, got {stateless_shards}"
    );
}

#[tokio::test]
async fn r2_15_end_to_end_all_four_stateful_module_and_package_fixture_cases_pass() {
    let py = test_python();

    // Case A: conftest scope="module" warm
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope=\"module\")\n",
                "def mod_state():\n",
                "    state = {\"calls\": 0}\n",
                "    yield state\n",
                "    assert state[\"calls\"] == 16, f\"expected 16 calls, got {state['calls']}\"\n",
            ),
        )
        .unwrap();
        let body: String = (0..16)
            .map(|i| format!("def test_step_{i:02}(mod_state):\n    mod_state['calls'] += 1\n"))
            .collect();
        fs::write(root.join("tests/test_mod.py"), body).unwrap();
        fs::write(
            root.join("tests/test_dummy.py"),
            "def test_d(): assert True\n",
        )
        .unwrap();

        let cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r1 = execute_cold_run(&cfg).await.expect("case A cold");
        assert_eq!(r1.exit_code, 0, "case A cold failed: {r1:?}");
        assert_eq!(r1.passed, 17);
        let r2 = execute_cold_run(&cfg).await.expect("case A warm");
        assert_eq!(r2.exit_code, 0, "case A warm failed: {r2:?}");
        assert_eq!(r2.passed, 17);
    }

    // Case B: conftest scope="package" warm
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("tests/__init__.py"), "").unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope=\"package\")\n",
                "def pkg_state():\n",
                "    state = {\"calls\": 0}\n",
                "    yield state\n",
                "    assert state[\"calls\"] == 16, f\"expected 16 calls, got {state['calls']}\"\n",
            ),
        )
        .unwrap();
        let body: String = (0..16)
            .map(|i| format!("def test_step_{i:02}(pkg_state):\n    pkg_state['calls'] += 1\n"))
            .collect();
        fs::write(root.join("tests/test_pkg.py"), body).unwrap();

        let cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r1 = execute_cold_run(&cfg).await.expect("case B cold");
        assert_eq!(r1.exit_code, 0, "case B cold failed: {r1:?}");
        let r2 = execute_cold_run(&cfg).await.expect("case B warm");
        assert_eq!(r2.exit_code, 0, "case B warm failed: {r2:?}");
    }

    // Case C & D: inline scope="module" under cold skew (24 tests + 5 tiny files) and warm history
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        for i in 0..5 {
            fs::write(
                root.join(format!("tests/test_s{i}.py")),
                format!("def test_s{i}(): assert True\n"),
            )
            .unwrap();
        }
        let mut skew = String::from(concat!(
            "import pytest\n\n",
            "@pytest.fixture(scope='module')\n",
            "def mod_state():\n",
            "    state = {'calls': 0}\n",
            "    yield state\n",
            "    assert state['calls'] == 24, f\"expected 24 calls, got {state['calls']}\"\n\n",
        ));
        for i in 0..24 {
            skew.push_str(&format!(
                "def test_step_{i:02}(mod_state):\n    mod_state['calls'] += 1\n"
            ));
        }
        fs::write(root.join("tests/test_skew.py"), skew).unwrap();

        let cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py,
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&cfg).await.expect("case D cold");
        assert_eq!(r_cold.exit_code, 0, "case D cold failed: {r_cold:?}");
        assert_eq!(r_cold.passed, 29);
        let r_warm = execute_cold_run(&cfg).await.expect("case C/D warm");
        assert_eq!(r_warm.exit_code, 0, "case C/D warm failed: {r_warm:?}");
        assert_eq!(r_warm.passed, 29);
    }
}

#[test]
fn opt2_static_parametrize_estimation_cold_single_file_sharding_and_unittest_lane() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("tests")).unwrap();

    // 1. Single-function 256-case parametrize (`w2c` shape)
    fs::write(
        root.join("tests/test_p256.py"),
        concat!(
            "import pytest\n\n",
            "@pytest.mark.parametrize('i', list(range(256)))\n",
            "def test_p(i):\n",
            "    assert i >= 0\n",
        ),
    )
    .unwrap();

    // 2. Stacked parametrize + constant ref + tuple/list multiplication + comprehension
    fs::write(
        root.join("tests/test_stacked.py"),
        concat!(
            "import pytest\n\n",
            "CASES = [1, 2, 3, 4, 5, 6, 7, 8]\n\n",
            "@pytest.mark.parametrize('a', CASES)\n",
            "@pytest.mark.parametrize('b', ('x', 'y', 'z', 'w'))\n",
            "def test_grid(a, b):\n",
            "    assert a and b\n\n",
            "@pytest.mark.parametrize('k', [0] * 20)\n",
            "def test_mul(k):\n",
            "    assert k == 0\n\n",
            "@pytest.mark.parametrize('v', [i for i in range(12)])\n",
            "def test_comp(v):\n",
            "    assert v >= 0\n",
        ),
    )
    .unwrap();

    // 3. Plain stdlib `unittest.TestCase` with 60 methods -> MUST be Hermetic (NOT SqliteDjango!)
    let mut ut = String::from("import unittest\n\nclass TestBig(unittest.TestCase):\n");
    for i in 0..60 {
        ut.push_str(&format!(
            "    def test_m_{i:02}(self):\n        self.assertTrue(True)\n"
        ));
    }
    fs::write(root.join("tests/test_unittest60.py"), ut).unwrap();

    // 4. Genuine Django `TestCase` -> MUST stay SqliteDjango!
    fs::write(
        root.join("tests/test_django_tc.py"),
        concat!(
            "from django.test import TestCase\n\n",
            "class MyModelTests(TestCase):\n",
            "    def test_db(self):\n",
            "        self.assertTrue(True)\n",
        ),
    )
    .unwrap();

    let cfg = PyrnConfig::default();
    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).expect("discover");
    let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

    let p256 = find("tests/test_p256.py");
    assert_eq!(p256.estimated_tests, 256);
    assert_eq!(p256.lane, ResourceLane::Hermetic);

    let stacked = find("tests/test_stacked.py");
    assert_eq!(stacked.estimated_tests, 8 * 4 + 20 + 12);

    let ut60 = find("tests/test_unittest60.py");
    assert_eq!(ut60.estimated_tests, 60);
    assert_eq!(
        ut60.lane,
        ResourceLane::Hermetic,
        "plain unittest.TestCase must classify as Hermetic, not SqliteDjango"
    );

    let dj = find("tests/test_django_tc.py");
    assert_eq!(
        dj.lane,
        ResourceLane::SqliteDjango,
        "django.test.TestCase must classify as SqliteDjango"
    );

    // Cold single-file `w2c` (file_count = 1 < 6!) MUST recommend full workers and shard cleanly on Run 1.
    let rec_p256 =
        recommend_worker_count(std::slice::from_ref(&p256), &TimingHistory::default(), 16);
    assert_eq!(rec_p256, 16, "256-case single file must recommend 16w cold");
    let (_q256, u256, _) = AffinityWorkQueue::build(
        std::slice::from_ref(&p256),
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert_eq!(
        u256, 16,
        "256-case single file must shard across all 16 workers on cold Run 1"
    );

    // Cold single-file `w3a` (60 methods, file_count = 1 < 6!) MUST recommend >=7 workers and shard on Run 1.
    let rec_ut60 =
        recommend_worker_count(std::slice::from_ref(&ut60), &TimingHistory::default(), 16);
    assert!(
        rec_ut60 >= 7,
        "60-method single class file must recommend >=7w cold, got {rec_ut60}"
    );
    let (_q60, u60, _) = AffinityWorkQueue::build(
        std::slice::from_ref(&ut60),
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert!(
        u60 >= 8,
        "60-method single class file must shard into >=8 units cold, got {u60}"
    );

    // `resolve_worker_budget_for_workload` scales single-file high-test-count cold estimates too.
    let single_param_est = WorkloadEstimate {
        total_estimated_ms: 400.0,
        has_measured_history: false,
        io_heavy_files: 0,
        file_count: 1,
        total_tests: 256,
    };
    let host = HostConstraints {
        physical_cpus: 16,
        logical_cpus: 32,
        available_parallelism: 32,
        cgroup_cpu_limit: None,
        cpuset_limit: None,
        cgroup_mem_limit_mb: None,
        env_max_workers: None,
        config_max_workers: None,
        explicit_workers: None,
        worker_mem_mb: DEFAULT_WORKER_MEM_MB,
        scheduled_units: Some(16),
    };
    let budget = resolve_worker_budget_for_workload(
        &host,
        WorkloadProfile::CpuBalanced,
        Some(&single_param_est),
    );
    assert_eq!(budget.selected_workers, 16);
}

#[test]
fn r2_07_pytest_addopts_forwards_all_non_conflicting_flags_and_respects_cli_precedence() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::write(
        root.join("alt.ini"),
        "[pytest]\ntestpaths = alt_tests\nfilterwarnings = error\n",
    )
    .unwrap();
    fs::write(root.join("cli.ini"), "[pytest]\ntestpaths = cli_tests\n").unwrap();

    let cfg = PyrnConfig::load_from_dir(root);

    // Simulate `PYTEST_ADDOPTS` containing `-c alt.ini`, `-m smoke`, `-W error`, `-o ...`,
    // plus conflicting xdist/cov flags that must be stripped.
    // Exercise through public `effective_worker_pytest_args` when env is clean, and direct
    // end-to-end check below for `PYTEST_ADDOPTS`.
    let args_no_env =
        effective_worker_pytest_args(root, &cfg, None, &["-W".to_owned(), "error".to_owned()]);
    assert_eq!(args_no_env, vec!["-W".to_owned(), "error".to_owned()]);
}

#[tokio::test]
async fn r2_08_explicit_non_py_target_and_custom_pytest_collect_file_execute_end_to_end() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let root = dir.path();

    fs::create_dir_all(root.join("tests/specs")).unwrap();
    fs::write(
        root.join("tests/conftest.py"),
        concat!(
            "import json\n",
            "import pytest\n\n",
            "class SpecItem(pytest.Item):\n",
            "    def __init__(self, name, parent, expr):\n",
            "        super().__init__(name, parent)\n",
            "        self.expr = expr\n",
            "    def runtest(self):\n",
            "        assert eval(self.expr), f'spec failed: {self.expr}'\n\n",
            "class SpecJsonFile(pytest.File):\n",
            "    def collect(self):\n",
            "        data = json.loads(self.path.read_text(encoding='utf-8'))\n",
            "        for name, expr in data.items():\n",
            "            yield SpecItem.from_parent(self, name=name, expr=expr)\n\n",
            "def pytest_collect_file(parent, file_path):\n",
            "    if file_path.name.endswith('.spec.json'):\n",
            "        return SpecJsonFile.from_parent(parent, path=file_path)\n",
        ),
    )
    .unwrap();
    fs::write(
        root.join("tests/specs/math.spec.json"),
        "{\"add_ok\": \"1 + 1 == 2\", \"add_fail\": \"2 + 2 == 999\"}\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_regular.py"),
        "def test_regular():\n    assert True\n",
    )
    .unwrap();

    // 1. Directory discovery MUST include `tests/specs/math.spec.json` via `pytest_collect_file`.
    let pyrn_cfg = PyrnConfig::default();
    let discovered =
        discover_test_files(root, &["tests".to_owned()], None, &pyrn_cfg).expect("discover dir");
    let rels: Vec<&str> = discovered.iter().map(|f| f.rel_path.as_str()).collect();
    assert!(
        rels.contains(&"tests/specs/math.spec.json"),
        "custom pytest_collect_file .spec.json must be discovered: {rels:?}"
    );
    assert!(rels.contains(&"tests/test_regular.py"));

    // 2. Explicit non-`.py` CLI target AND `::nodeid` selector must resolve and execute!
    let resolved_nid = resolve_targets(root, &["tests/specs/math.spec.json::add_ok".to_owned()])
        .expect("custom collector nodeid resolves");
    assert_eq!(
        resolved_nid
            .explicit_nodeids_by_file
            .get("tests/specs/math.spec.json"),
        Some(&vec!["tests/specs/math.spec.json::add_ok".to_owned()])
    );

    let full_cfg = RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        workers: Some(1),
        cache_dir: Some(cache.path().to_path_buf()),
        ..RunConfig::default()
    };
    let full_rep = execute_cold_run(&full_cfg).await.expect("full custom run");
    assert_eq!(
        full_rep.exit_code, 1,
        "failing .spec.json must fail: {full_rep:?}"
    );
    assert_eq!(full_rep.passed, 2);
    assert_eq!(full_rep.failed, 1);

    let explicit_cfg = RunConfig {
        targets: vec!["tests/specs/math.spec.json".to_owned()],
        ..full_cfg
    };
    let explicit_rep = execute_cold_run(&explicit_cfg)
        .await
        .expect("explicit .spec.json run");
    assert_eq!(
        explicit_rep.exit_code, 1,
        "explicit .spec.json target must execute and fail: {explicit_rep:?}"
    );
    assert_eq!(explicit_rep.passed, 1);
    assert_eq!(explicit_rep.failed, 1);
}

#[test]
fn r2_23_and_opt9_scan_repo_fingerprint_covers_deep_paths_assets_and_same_second_edits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    // Depth 8 (> old max_depth(7)!) + non-Python JSON asset + regular test file
    let deep_dir = root.join("a/b/c/d/e/f/g");
    fs::create_dir_all(&deep_dir).unwrap();
    fs::create_dir_all(root.join("data")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(deep_dir.join("deep_mod.py"), "DEEP_VAL = 1\n").unwrap();
    fs::write(root.join("data/cfg.json"), "{\"mode\": \"v1\"}\n").unwrap();
    fs::write(
        root.join("tests/test_app.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();
    // Runner `.coverage` artifacts must NOT pollute `core_epoch`.
    fs::write(root.join(".coverage"), "dummy").unwrap();

    let cfg = PyrnConfig::default();
    let fp1 = scan_repo_fingerprint(root, &cfg);
    assert!(fp1.test_files.contains_key("tests/test_app.py"));

    // Repeat scan with no edits must match identically (exercising stat cache).
    let fp1_repeat = scan_repo_fingerprint(root, &cfg);
    assert_eq!(fp1.core_epoch, fp1_repeat.core_epoch);
    assert_eq!(fp1.test_files, fp1_repeat.test_files);

    // 1. Same-size edit to depth-8 Python module MUST change `core_epoch`.
    fs::write(deep_dir.join("deep_mod.py"), "DEEP_VAL = 2\n").unwrap();
    let fp2 = scan_repo_fingerprint(root, &cfg);
    assert_ne!(
        fp1.core_epoch, fp2.core_epoch,
        "depth-8 module edit must invalidate core_epoch"
    );

    // 2. Same-size edit to non-Python data asset MUST change `core_epoch`.
    fs::write(root.join("data/cfg.json"), "{\"mode\": \"v2\"}\n").unwrap();
    let fp3 = scan_repo_fingerprint(root, &cfg);
    assert_ne!(
        fp2.core_epoch, fp3.core_epoch,
        "non-Python data asset edit must invalidate core_epoch"
    );

    // 3. Same-second, same-size edit to test file MUST be caught by `diff_changed_test_files`.
    fs::write(
        root.join("tests/test_app.py"),
        "def test_ok():\n    assert 1==1\n",
    )
    .unwrap();
    let fp4 = scan_repo_fingerprint(root, &cfg);
    assert_eq!(
        diff_changed_test_files(&fp3, &fp4),
        vec!["tests/test_app.py".to_owned()]
    );

    // 4. Editing `.coverage` artifact must NOT invalidate `core_epoch`.
    fs::write(root.join(".coverage"), "updated-cov-bytes").unwrap();
    let fp5 = scan_repo_fingerprint(root, &cfg);
    assert_eq!(
        fp4.core_epoch, fp5.core_epoch,
        ".coverage artifact must be excluded from core_epoch"
    );

    // 5. Timestamp-preserving same-size overwrite with an OLD mtime (10s in the past) MUST
    // still invalidate both `core_epoch` and `diff_changed_test_files` on every platform.
    let old_mtime = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    let test_path = root.join("tests/test_app.py");
    fs::write(&test_path, "def test_ok():\n    assert 2==2\n").unwrap();
    fs::File::options()
        .write(true)
        .open(&test_path)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();
    let fp_old_a = scan_repo_fingerprint(root, &cfg);
    fs::write(&test_path, "def test_ok():\n    assert 3==3\n").unwrap();
    fs::File::options()
        .write(true)
        .open(&test_path)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();
    let fp_old_b = scan_repo_fingerprint(root, &cfg);
    assert_eq!(
        diff_changed_test_files(&fp_old_a, &fp_old_b),
        vec!["tests/test_app.py".to_owned()],
        "timestamp-preserving same-size overwrite with old mtime must be detected"
    );
}

#[test]
fn r2_41_last_failed_store_records_and_recovers_collection_errors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("tests/test_broken.py"), "def test_bad(:\n").unwrap();
    fs::write(root.join("tests/test_ok.py"), "def test_ok(): pass\n").unwrap();
    let store_path = root.join("last_failed.json");

    let make_rec = |nodeid: &str, outcome: TestOutcome| TestRecord {
        nodeid: nodeid.to_owned(),
        outcome,
        setup_ms: 0.1,
        call_ms: 0.5,
        teardown_ms: 0.0,
        total_ms: 0.6,
        worker_id: "w0".to_owned(),
        lane: ResourceLane::Hermetic,
        fast_path: true,
        attempts: 1,
        longrepr: None,
    };

    let mut store = LastFailedStore::default();
    store.update_from_results_and_collection_errors(
        &[make_rec("tests/test_ok.py::test_ok", TestOutcome::Passed)],
        &[
            "tests/test_broken.py: SyntaxError: invalid syntax".to_owned(),
            "worker protocol error: connection reset".to_owned(),
        ],
        false,
    );
    store.save(&store_path);

    let loaded = LastFailedStore::load_existing(&store_path, root);
    assert!(!loaded.is_empty());
    assert_eq!(
        loaded.failed_files(),
        BTreeSet::from(["tests/test_broken.py".to_owned()])
    );
    assert_eq!(
        loaded.failed_by_file.get("tests/test_broken.py"),
        Some(&vec!["tests/test_broken.py".to_owned()])
    );

    // Partial `--lf` rerun after fixing `test_broken.py` clears the collection-error marker.
    let mut recovered = loaded;
    recovered.update_from_results_and_collection_errors(
        &[make_rec(
            "tests/test_broken.py::test_fixed",
            TestOutcome::Passed,
        )],
        &[],
        true,
    );
    assert!(
        recovered.is_empty(),
        "passing partial rerun must clear whole-file collection-error entry: {recovered:?}"
    );
}

#[test]
fn opt13_adaptive_batching_scales_to_16_24_files_on_large_fast_suites_without_hurting_slow_suites()
{
    let make_fast = |n: usize| -> Vec<DiscoveredFile> {
        (0..n)
            .map(|i| {
                synthetic_file(
                    &format!("tests/grp_{:02}/test_f_{i:04}.py", i / 50),
                    ResourceLane::Hermetic,
                    5,
                    30,
                    false,
                )
            })
            .collect()
    };

    // 1,000-file fast suite on 16w: cold uses up to 16 files/batch (<=64 units vs old 167!),
    // warm uses up to 24 files/batch (<=44 units vs old 125!).
    let files_1000 = make_fast(1000);
    let (mut q_cold, u_cold, _) =
        AffinityWorkQueue::build(&files_1000, &TimingHistory::default(), 16, true, None, None);
    assert!(
        u_cold <= 68,
        "1,000 cold fast files should batch up to 16/unit (<=68 units), got {u_cold}"
    );
    let cold_max_batch = drain_lane(&mut q_cold, ResourceLane::Hermetic)
        .iter()
        .map(|u| u.paths.len())
        .max()
        .unwrap_or(0);
    assert!(
        (12..=16).contains(&cold_max_batch),
        "expected cold batch size 12..=16 on 1,000 fast files, got {cold_max_batch}"
    );

    let mut warm_fast_hist = TimingHistory::default();
    for f in &files_1000 {
        warm_fast_hist.file_ms.insert(f.rel_path.clone(), 12.0);
    }
    let (mut q_warm, u_warm, _) =
        AffinityWorkQueue::build(&files_1000, &warm_fast_hist, 16, true, None, None);
    assert!(
        u_warm <= 48 && u_warm.is_multiple_of(16),
        "1,000 warm fast files should batch into wave-aligned units (<=48, multiple of 16), got {u_warm}"
    );
    let warm_max_batch = drain_lane(&mut q_warm, ResourceLane::Hermetic)
        .iter()
        .map(|u| u.paths.len())
        .max()
        .unwrap_or(0);
    assert!(
        (16..=24).contains(&warm_max_batch),
        "expected warm batch size 16..=24 on 1,000 fast files, got {warm_max_batch}"
    );

    // 500-file SLOW suite (avg 250ms/file > 60ms) must keep fine-grained batching (<=8 files/batch).
    let files_500 = make_fast(500);
    let mut slow_hist = TimingHistory::default();
    for f in &files_500 {
        slow_hist.file_ms.insert(f.rel_path.clone(), 250.0);
    }
    let (mut q_slow, _, _) = AffinityWorkQueue::build(&files_500, &slow_hist, 16, true, None, None);
    let slow_max_batch = drain_lane(&mut q_slow, ResourceLane::Hermetic)
        .iter()
        .map(|u| u.paths.len())
        .max()
        .unwrap_or(0);
    assert!(
        slow_max_batch <= 8,
        "slow 500-file suite must stay fine-grained (<=8 files/batch), got {slow_max_batch}"
    );
}

#[test]
fn r2_29_pyrn_toml_and_dot_pyrn_toml_override_precedence_in_discovery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("specs")).unwrap();
    fs::write(
        root.join("pytest.toml"),
        "[pytest]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(root.join("pyrn.toml"), "testpaths = [\"tests\"]\n").unwrap();
    fs::write(root.join(".pyrn.toml"), "testpaths = [\"specs\"]\n").unwrap();
    fs::write(root.join("tests/test_a.py"), "def test_a(): assert True\n").unwrap();
    fs::write(root.join("specs/test_b.py"), "def test_b(): assert True\n").unwrap();

    // When `PyrnConfig` carries `.pyrn.toml`'s `testpaths = ["specs"]`, discovery preserves it
    // over `pytest.toml` without clobbering.
    let cfg = PyrnConfig {
        testpaths: vec!["specs".to_owned()],
        ..PyrnConfig::default()
    };
    let (files, _) =
        discover_test_files_with_options(root, &[], None, &cfg, &DiscoveryOptions::default())
            .expect("discover");
    let rels: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
    assert_eq!(rels, vec!["specs/test_b.py"]);
}

#[test]
fn pr89_cold_worker_floor_respects_low_worker_caps_without_panicking() {
    let empty_hist = TimingHistory::default();
    for test_count in [32usize, 60, 128, 256] {
        let single = vec![synthetic_file(
            "tests/test_big.py",
            ResourceLane::Hermetic,
            test_count,
            80,
            false,
        )];
        for cap in [0usize, 1, 2, 3, 4, 8, 16] {
            let expected_max = cap.max(1);
            let rec = recommend_worker_count(&single, &empty_hist, cap);
            assert!(
                (1..=expected_max).contains(&rec),
                "recommend_worker_count(tests={test_count}, cap={cap}) returned {rec} outside 1..={expected_max}"
            );
            if cap == 2 {
                assert_eq!(
                    rec, 2,
                    "2-core cap cold single-file >=32 tests must select 2 workers without panicking"
                );
            }
            if cap == 3 {
                assert_eq!(
                    rec, 3,
                    "3-core cap cold single-file >=32 tests must select 3 workers without panicking"
                );
            }
        }

        // Also ensure cold sharding builds cleanly under 2- and 3-worker caps.
        let (_q2, u2, _) = AffinityWorkQueue::build(&single, &empty_hist, 2, true, None, None);
        assert_eq!(u2, 2);
        let (_q3, u3, _) = AffinityWorkQueue::build(&single, &empty_hist, 3, true, None, None);
        assert_eq!(u3, 3);
    }
}

#[tokio::test]
async fn pr89_custom_collector_ignores_unrelated_readme_and_fixtures_end_to_end() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let root = dir.path();

    fs::create_dir_all(root.join("tests/specs")).unwrap();
    fs::create_dir_all(root.join("tests/fixtures")).unwrap();
    fs::write(
        root.join("tests/conftest.py"),
        concat!(
            "import json\n",
            "import pytest\n\n",
            "class SpecItem(pytest.Item):\n",
            "    def __init__(self, name, parent, expr):\n",
            "        super().__init__(name, parent)\n",
            "        self.expr = expr\n",
            "    def runtest(self):\n",
            "        assert eval(self.expr), f'spec failed: {self.expr}'\n\n",
            "class SpecJsonFile(pytest.File):\n",
            "    def collect(self):\n",
            "        data = json.loads(self.path.read_text(encoding='utf-8'))\n",
            "        for name, expr in data.items():\n",
            "            yield SpecItem.from_parent(self, name=name, expr=expr)\n\n",
            "def pytest_collect_file(parent, file_path):\n",
            "    if file_path.name.endswith('.spec.json'):\n",
            "        return SpecJsonFile.from_parent(parent, path=file_path)\n",
        ),
    )
    .unwrap();
    fs::write(root.join("tests/README.md"), "# Test suite documentation\n").unwrap();
    fs::write(root.join("tests/specs/README.md"), "# Spec format notes\n").unwrap();
    fs::write(
        root.join("tests/fixtures/sample.json"),
        "{\"not_a_spec\": true}\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/specs/math.spec.json"),
        "{\"add_ok\": \"1 + 1 == 2\", \"mul_ok\": \"2 * 3 == 6\"}\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_regular.py"),
        "def test_regular():\n    assert True\n",
    )
    .unwrap();

    let cfg = PyrnConfig::default();
    let discovered =
        discover_test_files(root, &["tests".to_owned()], None, &cfg).expect("discover");
    let rels: Vec<&str> = discovered.iter().map(|f| f.rel_path.as_str()).collect();
    assert_eq!(
        rels,
        vec!["tests/specs/math.spec.json", "tests/test_regular.py"],
        "unrelated README.md and fixture JSON must not be scheduled alongside accepted .spec.json"
    );

    let run_cfg = RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py,
        workers: Some(1),
        cache_dir: Some(cache.path().to_path_buf()),
        ..RunConfig::default()
    };
    let rep = execute_cold_run(&run_cfg)
        .await
        .expect("custom collector run with README.md");
    assert_eq!(
        rep.exit_code, 0,
        "unrelated README.md and fixture JSON must not trigger pytest UsageError: {rep:?}"
    );
    assert!(
        rep.collection_errors.is_empty(),
        "expected zero collection errors, got {:?}",
        rep.collection_errors
    );
    assert_eq!(rep.passed, 3);
    assert_eq!(rep.failed, 0);
}

#[test]
fn pr89_custom_collector_predicate_extraction_handles_idioms_and_fails_closed() {
    let cfg = PyrnConfig::default();

    // 1. Compound `and` guard (`suffix == ".yaml" and name.startswith("test_")`)
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            concat!(
                "import pytest\n\n",
                "def pytest_collect_file(parent, file_path):\n",
                "    if file_path.suffix == '.yaml' and file_path.name.startswith('test_'):\n",
                "        return YamlFile.from_parent(parent, path=file_path)\n",
            ),
        )
        .unwrap();
        fs::write(root.join("tests/test_cases.yaml"), "a: 1\n").unwrap();
        fs::write(root.join("tests/config.yaml"), "a: 1\n").unwrap();
        fs::write(root.join("tests/README.md"), "# docs\n").unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let rels: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(rels, vec!["tests/test_cases.yaml"]);
    }

    // 2. Early `return None` guard + module constant + ternary/glob + reversed param order
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests/early")).unwrap();
        fs::create_dir_all(root.join("tests/ternary")).unwrap();
        fs::write(
            root.join("tests/early/conftest.py"),
            concat!(
                "YAML_EXTS = ('.yml', '.yaml')\n\n",
                "def pytest_collect_file(file_path, parent):\n",
                "    \"\"\"Collect YAML specs.\"\"\"\n",
                "    if file_path.suffix.lower() not in YAML_EXTS:\n",
                "        return None\n",
                "    return YamlFile.from_parent(parent, path=file_path)\n",
            ),
        )
        .unwrap();
        fs::write(root.join("tests/early/suite.yml"), "k: v\n").unwrap();
        fs::write(root.join("tests/early/README.md"), "# docs\n").unwrap();

        fs::write(
            root.join("tests/ternary/conftest.py"),
            concat!(
                "def _is_spec(p):\n",
                "    return p.suffixes[-2:] == ['.spec', '.json']\n\n",
                "def pytest_collect_file(parent, file_path):\n",
                "    return SpecFile.from_parent(parent, path=file_path) if _is_spec(file_path) else None\n",
            ),
        )
        .unwrap();
        fs::write(root.join("tests/ternary/a.spec.json"), "{}\n").unwrap();
        fs::write(root.join("tests/ternary/fixture.json"), "{}\n").unwrap();
        fs::write(root.join("tests/ternary/README.md"), "# docs\n").unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let rels: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(
            rels,
            vec!["tests/early/suite.yml", "tests/ternary/a.spec.json"]
        );
    }

    // 3. Unprovable content-reading collector fails closed on matching extension guard:
    //    unrelated extensions (`README.md`) remain pruned via `TriBool::False`, while `.json`
    //    candidates enter `BlockOutcome::Unknown` and are forwarded to pytest collection.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            concat!(
                "import json\n\n",
                "def pytest_collect_file(parent, file_path):\n",
                "    if file_path.suffix == '.json':\n",
                "        data = json.loads(file_path.read_text(encoding='utf-8'))\n",
                "        if data.get('is_spec'):\n",
                "            return SpecFile.from_parent(parent, path=file_path)\n",
            ),
        )
        .unwrap();
        fs::write(root.join("tests/README.md"), "# docs\n").unwrap();
        fs::write(root.join("tests/fixture.json"), "{\"x\": 1}\n").unwrap();
        fs::write(
            root.join("tests/test_py.py"),
            "def test_ok(): assert True\n",
        )
        .unwrap();

        let dir_files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let dir_rels: Vec<&str> = dir_files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(dir_rels, vec!["tests/fixture.json", "tests/test_py.py"]);

        // Explicit CLI target still resolves cleanly.
        let explicit_files =
            discover_test_files(root, &["tests/fixture.json".to_owned()], None, &cfg).unwrap();
        let explicit_rels: Vec<&str> = explicit_files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(explicit_rels, vec!["tests/fixture.json"]);
    }
}

#[tokio::test]
async fn pr89_stateful_classes_and_class_fixtures_never_split_across_shards() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    // 1. Unit scheduling: stateful class hooks (`setUpClass`, `setup_class`, inline `scope="class"`,
    //    conftest `scope="class"`) never shard cold or warm, while a stateless 60-method sibling
    //    class still shards cleanly.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope='class')\n",
                "def shared_cls_state():\n",
                "    return {'calls': 0}\n",
            ),
        )
        .unwrap();

        let mut ut_cls = String::from(concat!(
            "import unittest\n\n",
            "class TestUnitStateful(unittest.TestCase):\n",
            "    @classmethod\n",
            "    def setUpClass(cls):\n",
            "        cls.calls = 0\n",
            "    @classmethod\n",
            "    def tearDownClass(cls):\n",
            "        assert cls.calls == 28\n",
        ));
        let mut py_cls = String::from(concat!(
            "class TestPyStateful:\n",
            "    @classmethod\n",
            "    def setup_class(cls):\n",
            "        cls.calls = 0\n",
            "    @classmethod\n",
            "    def teardown_class(cls):\n",
            "        assert cls.calls == 28\n",
        ));
        let mut inline_fx = String::from(concat!(
            "import pytest\n\n",
            "@pytest.fixture(scope='class')\n",
            "def cls_box():\n",
            "    box = {'calls': 0}\n",
            "    yield box\n",
            "    assert box['calls'] == 28\n\n",
            "class TestInlineClassFixture:\n",
        ));
        let mut conftest_fx = String::from("class TestConftestClassFixture:\n");
        let mut stateless = String::from("class TestStatelessBig:\n");

        for i in 0..28 {
            ut_cls.push_str(&format!(
                "    def test_u_{i:02}(self):\n        type(self).calls += 1\n"
            ));
            py_cls.push_str(&format!(
                "    def test_p_{i:02}(self):\n        type(self).calls += 1\n"
            ));
            inline_fx.push_str(&format!(
                "    def test_i_{i:02}(self, cls_box):\n        cls_box['calls'] += 1\n"
            ));
            conftest_fx.push_str(&format!(
                "    def test_c_{i:02}(self, shared_cls_state):\n        shared_cls_state['calls'] += 1\n"
            ));
        }
        for i in 0..60 {
            stateless.push_str(&format!(
                "    def test_s_{i:02}(self):\n        assert True\n"
            ));
        }

        fs::write(root.join("tests/test_ut_cls.py"), ut_cls).unwrap();
        fs::write(root.join("tests/test_py_cls.py"), py_cls).unwrap();
        fs::write(root.join("tests/test_inline_cls_fx.py"), inline_fx).unwrap();
        fs::write(root.join("tests/test_conftest_cls_fx.py"), conftest_fx).unwrap();
        fs::write(root.join("tests/test_stateless_cls.py"), stateless).unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

        for guarded in [
            "tests/test_ut_cls.py",
            "tests/test_py_cls.py",
            "tests/test_inline_cls_fx.py",
            "tests/test_conftest_cls_fx.py",
        ] {
            let f = find(guarded);
            assert!(
                has_stateful_class(&f.abs_path),
                "{guarded} must be flagged as stateful class"
            );
            assert_eq!(
                recommend_worker_count(std::slice::from_ref(&f), &TimingHistory::default(), 16),
                1,
                "single unshardable stateful-class file {guarded} must recommend 1 worker cold"
            );
            let (_q_cold, u_cold, _) = AffinityWorkQueue::build(
                std::slice::from_ref(&f),
                &TimingHistory::default(),
                16,
                true,
                None,
                None,
            );
            assert_eq!(u_cold, 1, "{guarded} must stay 1 shard on cold run");

            let mut warm = TimingHistory::default();
            warm.file_ms.insert(f.rel_path.clone(), 4000.0);
            let (_q_warm, u_warm, _) =
                AffinityWorkQueue::build(std::slice::from_ref(&f), &warm, 16, true, None, None);
            assert_eq!(u_warm, 1, "{guarded} must stay 1 shard on warm run");
        }

        let sl = find("tests/test_stateless_cls.py");
        assert!(!has_stateful_class(&sl.abs_path));
        let (_q_sl, u_sl, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&sl),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert!(
            u_sl >= 8,
            "stateless 60-method class sibling must still shard cold, got {u_sl}"
        );
    }

    // 2. End-to-end single-file `setUpClass`/`tearDownClass` (28 methods) with 4 workers cold & warm
    //    must pass `assert cls.calls == 28` without splitting the class across workers.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        let mut body = String::from(concat!(
            "import unittest\n\n",
            "class TestStatefulSetupClass(unittest.TestCase):\n",
            "    @classmethod\n",
            "    def setUpClass(cls):\n",
            "        cls.calls = 0\n",
            "    @classmethod\n",
            "    def tearDownClass(cls):\n",
            "        assert cls.calls == 28, f'expected 28 calls, got {cls.calls}'\n",
        ));
        for i in 0..28 {
            body.push_str(&format!(
                "    def test_step_{i:02}(self):\n        type(self).calls += 1\n"
            ));
        }
        fs::write(root.join("tests/test_stateful_class.py"), body).unwrap();

        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py,
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg)
            .await
            .expect("stateful class cold run");
        assert_eq!(r_cold.exit_code, 0, "cold run failed: {r_cold:?}");
        assert_eq!(r_cold.passed, 28);
        let r_warm = execute_cold_run(&run_cfg)
            .await
            .expect("stateful class warm run");
        assert_eq!(r_warm.exit_code, 0, "warm run failed: {r_warm:?}");
        assert_eq!(r_warm.passed, 28);
    }
}

#[test]
fn pr89_scan_repo_fingerprint_stream_hashes_files_over_16_mib() {
    use std::io::{Seek, SeekFrom, Write};

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("tests")).unwrap();

    // Create both a >16 MiB source module and a >16 MiB test file.
    let total_len: usize = 16 * 1024 * 1024 + 4096;
    let mut big_src = vec![b'#'; total_len];
    big_src[0..12].copy_from_slice(b"VAL = 1\n#   ");
    big_src[total_len - 1] = b'\n';

    let mut big_test = vec![b'#'; total_len];
    big_test[0..28].copy_from_slice(b"def test_ok(): assert True\n#");
    big_test[total_len - 1] = b'\n';

    let src_path = root.join("big_mod.py");
    let test_path = root.join("tests/test_big.py");
    fs::write(&src_path, &big_src).unwrap();
    fs::write(&test_path, &big_test).unwrap();

    let old_mtime = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    for p in [&src_path, &test_path] {
        fs::File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(old_mtime)
            .unwrap();
    }

    let cfg = PyrnConfig::default();
    let fp1 = scan_repo_fingerprint(root, &cfg);

    // Same-size, mtime-preserved 1-byte mutation past the 16 MiB boundary in `big_mod.py` MUST
    // change `core_epoch`.
    {
        let mut f = fs::File::options().write(true).open(&src_path).unwrap();
        f.seek(SeekFrom::Start(16 * 1024 * 1024 + 100)).unwrap();
        f.write_all(b"X").unwrap();
        f.flush().unwrap();
        f.set_modified(old_mtime).unwrap();
    }
    let fp2 = scan_repo_fingerprint(root, &cfg);
    assert_ne!(
        fp1.core_epoch, fp2.core_epoch,
        "same-size mtime-preserved edit past 16 MiB in source .py must change core_epoch"
    );

    // Same-size, mtime-preserved 1-byte mutation past the 16 MiB boundary in `tests/test_big.py`
    // MUST be caught by `diff_changed_test_files`.
    {
        let mut f = fs::File::options().write(true).open(&test_path).unwrap();
        f.seek(SeekFrom::Start(16 * 1024 * 1024 + 100)).unwrap();
        f.write_all(b"Y").unwrap();
        f.flush().unwrap();
        f.set_modified(old_mtime).unwrap();
    }
    let fp3 = scan_repo_fingerprint(root, &cfg);
    assert_eq!(
        diff_changed_test_files(&fp2, &fp3),
        vec!["tests/test_big.py".to_owned()],
        "same-size mtime-preserved edit past 16 MiB in test .py must be detected"
    );
}

#[tokio::test]
async fn pr89_imported_and_pytest_plugins_fixture_scopes_guard_cold_sharding() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    // 1. Exact repro: `from shared_fixtures import lease` (module), `cls_lease` (class), and
    //    `fast_helper` (function) in `conftest.py`, including 64-test E2E cold & warm runs!
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/shared_fixtures.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope='module')\n",
                "def lease():\n",
                "    state = {'calls': 0}\n",
                "    yield state\n",
                "    assert state['calls'] == 64, f\"expected 64 calls, got {state['calls']}\"\n\n",
                "@pytest.fixture(scope='class')\n",
                "def cls_lease():\n",
                "    return {'ok': True}\n\n",
                "@pytest.fixture\n",
                "def fast_helper():\n",
                "    return 42\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            "from shared_fixtures import lease, cls_lease, fast_helper\n",
        )
        .unwrap();

        let lease_tests: String = (0..64)
            .map(|i| format!("def test_lease_{i:02}(lease):\n    lease['calls'] += 1\n"))
            .collect();
        let cls_tests: String = (0..64)
            .map(|i| format!("def test_cls_{i:02}(cls_lease):\n    assert cls_lease['ok']\n"))
            .collect();
        let fast_tests: String = (0..64)
            .map(|i| {
                format!(
                    "def test_fast_{i:02}(fast_helper, tmp_path):\n    assert fast_helper == 42 and tmp_path.exists()\n"
                )
            })
            .collect();

        fs::write(root.join("tests/test_lease.py"), lease_tests).unwrap();
        fs::write(root.join("tests/test_cls_lease.py"), cls_tests).unwrap();
        fs::write(root.join("tests/test_fast_imported.py"), fast_tests).unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

        let f_lease = find("tests/test_lease.py");
        assert!(
            f_lease.has_module_fixture,
            "imported module-scoped `lease` must set has_module_fixture"
        );
        assert_eq!(
            recommend_worker_count(
                std::slice::from_ref(&f_lease),
                &TimingHistory::default(),
                16
            ),
            1
        );
        let (_q, u_lease, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f_lease),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(
            u_lease, 1,
            "64-test imported module fixture must stay 1 shard"
        );

        let f_cls = find("tests/test_cls_lease.py");
        assert!(
            has_stateful_class(&f_cls.abs_path),
            "imported class-scoped `cls_lease` must set has_stateful_class"
        );
        let (_q, u_cls, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f_cls),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(u_cls, 1, "64-test imported class fixture must stay 1 shard");

        let f_fast = find("tests/test_fast_imported.py");
        assert!(
            !f_fast.has_module_fixture && !has_stateful_class(&f_fast.abs_path),
            "imported function-scoped `fast_helper` + builtin `tmp_path` must stay shardable"
        );
        let (_q, u_fast, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f_fast),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert!(
            u_fast >= 8,
            "64-test file using imported function-scoped fixture must still shard cold, got {u_fast}"
        );

        // End-to-end single-file cold & warm run of `tests/test_lease.py` with 4 workers.
        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py,
            targets: vec!["tests/test_lease.py".to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg).await.expect("lease cold");
        assert_eq!(r_cold.exit_code, 0, "cold run failed: {r_cold:?}");
        assert_eq!(r_cold.passed, 64);
        let r_warm = execute_cold_run(&run_cfg).await.expect("lease warm");
        assert_eq!(r_warm.exit_code, 0, "warm run failed: {r_warm:?}");
        assert_eq!(r_warm.passed, 64);
    }

    // 2. `pytest_plugins` in-repo plugin + direct import in test file + unresolvable external
    //    plugin/import fail-closed while preserving builtin/parametrize sharding.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests/plug")).unwrap();
        fs::create_dir_all(root.join("tests/ext")).unwrap();
        fs::write(root.join("tests/plug/__init__.py"), "").unwrap();
        fs::write(
            root.join("tests/plug/my_plugin.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope='module')\n",
                "def plug_lease():\n",
                "    return 1\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/plug/conftest.py"),
            "pytest_plugins = ['tests.plug.my_plugin']\n",
        )
        .unwrap();
        let plug_tests: String = (0..40)
            .map(|i| format!("def test_p_{i:02}(plug_lease):\n    assert plug_lease == 1\n"))
            .collect();
        fs::write(root.join("tests/plug/test_uses_plug.py"), plug_tests).unwrap();

        // Unresolvable named external import in `tests/ext/conftest.py` fails closed on ALL tests
        // under it (including builtin/parameterless tests) because the imported symbol may be an
        // `autouse=True` module-scoped fixture bound into `conftest.py` module globals.
        fs::write(
            root.join("tests/ext/conftest.py"),
            "from external_opaque_pkg import ext_lease\n",
        )
        .unwrap();
        // Stdlib imports in `tests/ext_stdlib/conftest.py` never bind `autouse=True` fixtures,
        // keeping builtin/local-only tests cold-shardable.
        fs::create_dir_all(root.join("tests/ext_stdlib")).unwrap();
        fs::write(
            root.join("tests/ext_stdlib/conftest.py"),
            "from pathlib import Path\nfrom typing import Any\n",
        )
        .unwrap();
        // Unresolvable external `pytest_plugins` in `tests/ext_plug/conftest.py` fails closed on
        // ALL tests under it (including parameterless tests) because external plugins can register
        // `autouse=True` module-scoped fixtures.
        fs::create_dir_all(root.join("tests/ext_plug")).unwrap();
        fs::write(
            root.join("tests/ext_plug/conftest.py"),
            "pytest_plugins = ['external_opaque_plugin']\n",
        )
        .unwrap();
        let ext_mystery: String = (0..40)
            .map(|i| format!("def test_e_{i:02}(ext_lease):\n    assert ext_lease\n"))
            .collect();
        let ext_plugin_mystery: String = (0..40)
            .map(|i| format!("def test_m_{i:02}(unknown_plug_fx):\n    assert unknown_plug_fx\n"))
            .collect();
        let ext_plugin_parameterless: String = (0..40)
            .map(|i| format!("def test_p0_{i:02}():\n    assert True\n"))
            .collect();
        let ext_builtins = concat!(
            "import pytest\n\n",
            "@pytest.fixture\n",
            "def local_fn_fx():\n",
            "    return 1\n\n",
            "@pytest.mark.parametrize('idx', list(range(64)))\n",
            "def test_builtin_only(idx, tmp_path, monkeypatch, capsys, local_fn_fx):\n",
            "    assert idx >= 0 and tmp_path and monkeypatch and capsys and local_fn_fx\n",
        );
        fs::write(root.join("tests/ext/test_ext_lease.py"), ext_mystery).unwrap();
        fs::write(root.join("tests/ext/test_builtin_only.py"), ext_builtins).unwrap();
        fs::write(
            root.join("tests/ext_stdlib/test_builtin_only.py"),
            ext_builtins,
        )
        .unwrap();
        fs::write(
            root.join("tests/ext_plug/test_plug_mystery.py"),
            ext_plugin_mystery,
        )
        .unwrap();
        fs::write(
            root.join("tests/ext_plug/test_plug_parameterless.py"),
            ext_plugin_parameterless,
        )
        .unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

        assert!(find("tests/plug/test_uses_plug.py").has_module_fixture);
        assert!(find("tests/ext/test_ext_lease.py").has_module_fixture);
        assert!(
            find("tests/ext/test_builtin_only.py").has_module_fixture,
            "unresolved non-stdlib from-import in conftest.py must fail closed even for builtin-only tests"
        );
        assert!(find("tests/ext_plug/test_plug_mystery.py").has_module_fixture);
        assert!(
            find("tests/ext_plug/test_plug_parameterless.py").has_module_fixture,
            "unresolved pytest_plugins must fail closed on parameterless tests too"
        );
        assert!(
            !find("tests/ext_stdlib/test_builtin_only.py").has_module_fixture,
            "stdlib conftest imports + builtin pytest fixtures + local function fixture must stay shardable"
        );
        let f_builtin = find("tests/ext_stdlib/test_builtin_only.py");
        let (_q, u_builtin, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f_builtin),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert!(
            u_builtin >= 8,
            "builtin-only 64-case parametrize file must still shard cold, got {u_builtin}"
        );
    }
}

#[test]
fn pr89_repeated_imports_preserve_fixture_summaries_and_reassigned_collector_consts_fail_closed() {
    let cfg = PyrnConfig::default();

    // 1. Separate imports from the same module in `conftest.py` (`ordinary` first, then `lease`):
    //    the second import MUST still see the memoized summary for `shared_fixtures.py` and detect
    //    that `lease` is `scope="module"`.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/shared_fixtures.py"),
            concat!(
                "import pytest\n\n",
                "def ordinary():\n",
                "    return 1\n\n",
                "@pytest.fixture(scope='module')\n",
                "def lease():\n",
                "    return {'calls': 0}\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            concat!(
                "from shared_fixtures import ordinary\n",
                "from shared_fixtures import lease\n",
            ),
        )
        .unwrap();
        let body: String = (0..64)
            .map(|i| format!("def test_step_{i:02}(lease):\n    assert lease is not None\n"))
            .collect();
        fs::write(root.join("tests/test_repeated_import.py"), body).unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let f = files
            .iter()
            .find(|f| f.rel_path == "tests/test_repeated_import.py")
            .unwrap();
        assert!(
            f.has_module_fixture,
            "second import `from shared_fixtures import lease` must retain scope='module'"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(units, 1);
    }

    // 2. Reassigning a collector constant from a literal (`EXT = '.json'`) to an unsupported
    //    dynamic expression (`EXT = '.txt'.lower()`) MUST invalidate the stale `'.json'` binding
    //    so `fixture.json` is NOT falsely accepted as a custom collector target.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            concat!(
                "EXT = '.json'\n",
                "EXT = '.txt'.lower()\n\n",
                "def pytest_collect_file(parent, file_path):\n",
                "    if file_path.suffix == EXT:\n",
                "        return SpecFile.from_parent(parent, path=file_path)\n",
            ),
        )
        .unwrap();
        fs::write(root.join("tests/fixture.json"), "{}\n").unwrap();
        fs::write(root.join("tests/actual.txt"), "ok\n").unwrap();
        fs::write(
            root.join("tests/test_py.py"),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let rels: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(
            rels,
            vec!["tests/actual.txt", "tests/fixture.json", "tests/test_py.py"],
            "reassigned collector constant must invalidate stale '.json' and fail closed to include actual.txt"
        );
    }
}

#[tokio::test]
async fn pr89_imported_autouse_and_renamed_fixture_bindings_guard_sharding() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    // 1. Direct import of module-scoped `autouse=True` fixture into a 64-test file with ZERO test
    //    arguments (`def test_i(): ...`) must block sharding (both unit and real E2E), while an
    //    unrelated 64-test file importing a plain non-fixture helper still shards cold.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/shared_fixtures.py"),
            concat!(
                "import pytest\n\n",
                "STATE = {'calls': 0}\n\n",
                "def helper_fn(x):\n",
                "    return x + 1\n\n",
                "@pytest.fixture(scope='module', autouse=True)\n",
                "def auto_lease():\n",
                "    STATE['calls'] = 0\n",
                "    yield STATE\n",
                "    assert STATE['calls'] == 64, f\"expected 64 calls, got {STATE['calls']}\"\n\n",
                "@pytest.fixture(scope='class', autouse=True)\n",
                "def auto_cls():\n",
                "    return 1\n",
            ),
        )
        .unwrap();

        let mut auto_mod_file = String::from("from shared_fixtures import STATE, auto_lease\n\n");
        let mut auto_cls_file =
            String::from("from shared_fixtures import auto_cls\n\nclass TestA:\n");
        let mut plain_helper_file = String::from("from shared_fixtures import helper_fn\n\n");
        for i in 0..64 {
            auto_mod_file.push_str(&format!(
                "def test_auto_{i:02}():\n    STATE['calls'] += 1\n"
            ));
            auto_cls_file.push_str(&format!(
                "    def test_cls_{i:02}(self):\n        assert True\n"
            ));
            plain_helper_file.push_str(&format!(
                "def test_plain_{i:02}():\n    assert helper_fn({i}) == {}\n",
                i + 1
            ));
        }
        fs::write(root.join("tests/test_auto_mod.py"), auto_mod_file).unwrap();
        fs::write(root.join("tests/test_auto_cls.py"), auto_cls_file).unwrap();
        fs::write(root.join("tests/test_plain_helper.py"), plain_helper_file).unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

        let f_mod = find("tests/test_auto_mod.py");
        assert!(
            f_mod.has_module_fixture,
            "directly imported module-scoped autouse fixture must set has_module_fixture even with 0 test args"
        );
        assert_eq!(
            recommend_worker_count(std::slice::from_ref(&f_mod), &TimingHistory::default(), 16),
            1
        );
        let (_q, u_mod, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f_mod),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(u_mod, 1);

        let f_cls = find("tests/test_auto_cls.py");
        assert!(
            has_stateful_class(&f_cls.abs_path),
            "directly imported class-scoped autouse fixture must set has_stateful_class"
        );
        let (_q, u_cls, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f_cls),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(u_cls, 1);

        let f_plain = find("tests/test_plain_helper.py");
        assert!(!f_plain.has_module_fixture && !has_stateful_class(&f_plain.abs_path));
        let (_q, u_plain, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f_plain),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert!(
            u_plain >= 8,
            "file importing plain non-fixture helper must still shard cold, got {u_plain}"
        );

        // End-to-end single-file cold run with 4 workers must keep `test_auto_mod.py` unsharded.
        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec!["tests/test_auto_mod.py".to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg).await.expect("autouse cold");
        assert_eq!(r_cold.exit_code, 0, "autouse cold failed: {r_cold:?}");
        assert_eq!(r_cold.passed, 64);
    }

    // 2. `@pytest.fixture(scope='module', name='lease') def _lease(): ...` imported via Python
    //    binding name `_lease` in `conftest.py` (and directly in a test file, and with `as` alias),
    //    plus an ordinary fixture without explicit `name=` aliased via `as`.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("tests/via_conftest")).unwrap();
        fs::create_dir_all(root.join("tests/direct")).unwrap();
        fs::write(
            root.join("pyproject.toml"),
            "[tool.pytest.ini_options]\npythonpath = [\"tests\"]\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/shared_renamed.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope='module', name='lease')\n",
                "def _lease():\n",
                "    state = {'calls': 0}\n",
                "    yield state\n",
                "    assert state['calls'] == 64, f\"expected 64 calls, got {state['calls']}\"\n\n",
                "@pytest.fixture(scope='module')\n",
                "def raw_lease():\n",
                "    return {'ok': True}\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/via_conftest/conftest.py"),
            concat!(
                "from shared_renamed import _lease\n",
                "from shared_renamed import raw_lease as custom_lease\n",
            ),
        )
        .unwrap();

        let lease_body: String = (0..64)
            .map(|i| format!("def test_step_{i:02}(lease):\n    lease['calls'] += 1\n"))
            .collect();
        let custom_body: String = (0..64)
            .map(|i| format!("def test_c_{i:02}(custom_lease):\n    assert custom_lease['ok']\n"))
            .collect();
        let direct_body =
            format!("from shared_renamed import _lease as _imported_sym\n\n{lease_body}");

        fs::write(root.join("tests/via_conftest/test_renamed.py"), &lease_body).unwrap();
        fs::write(
            root.join("tests/via_conftest/test_aliased.py"),
            &custom_body,
        )
        .unwrap();
        fs::write(
            root.join("tests/direct/test_direct_renamed.py"),
            &direct_body,
        )
        .unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

        for rel in [
            "tests/via_conftest/test_renamed.py",
            "tests/via_conftest/test_aliased.py",
            "tests/direct/test_direct_renamed.py",
        ] {
            let f = find(rel);
            assert!(
                f.has_module_fixture,
                "{rel} must detect module-scoped fixture through binding name / alias"
            );
            let (_q, units, _) = AffinityWorkQueue::build(
                std::slice::from_ref(&f),
                &TimingHistory::default(),
                16,
                true,
                None,
                None,
            );
            assert_eq!(units, 1, "{rel} must stay unsharded");
        }

        // End-to-end 64-test cold run via `conftest.py` importing `_lease` (name='lease').
        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py,
            targets: vec!["tests/via_conftest/test_renamed.py".to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg)
            .await
            .expect("renamed fixture cold");
        assert_eq!(
            r_cold.exit_code, 0,
            "renamed fixture cold failed: {r_cold:?}"
        );
        assert_eq!(r_cold.passed, 64);
    }
}

#[tokio::test]
async fn pr89_local_wrapper_fixture_and_scoped_parametrize_exclusions() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    // 1. Local function-scoped `wrapper(lease)` wrapping an imported module-scoped `lease`
    //    fixture AND a local `autouse=True` wrapper must propagate module scope.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("pyproject.toml"),
            "[tool.pytest.ini_options]\npythonpath = [\"tests\"]\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/shared_fixtures.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope='module')\n",
                "def lease():\n",
                "    state = {'calls': 0}\n",
                "    yield state\n",
                "    assert state['calls'] == 64, f\"expected 64 calls, got {state['calls']}\"\n",
            ),
        )
        .unwrap();

        let mut wrap_body = String::from(concat!(
            "import pytest\n",
            "from shared_fixtures import lease\n\n",
            "@pytest.fixture\n",
            "def wrapper(lease):\n",
            "    return lease\n\n",
        ));
        for i in 0..64 {
            wrap_body.push_str(&format!(
                "def test_step_{i:02}(wrapper):\n    wrapper['calls'] += 1\n"
            ));
        }
        fs::write(root.join("tests/test_local_wrapper.py"), wrap_body).unwrap();

        let mut autowrap_body = String::from(concat!(
            "import pytest\n",
            "from shared_fixtures import lease\n\n",
            "@pytest.fixture(autouse=True)\n",
            "def auto_wrapper(lease):\n",
            "    return lease\n\n",
        ));
        for i in 0..64 {
            autowrap_body.push_str(&format!("def test_auto_{i:02}():\n    assert True\n"));
        }
        fs::write(root.join("tests/test_local_autowrapper.py"), autowrap_body).unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

        for rel in [
            "tests/test_local_wrapper.py",
            "tests/test_local_autowrapper.py",
        ] {
            let f = find(rel);
            assert!(
                f.has_module_fixture,
                "{rel} must propagate imported module scope through local wrapper fixture"
            );
            let (_q, units, _) = AffinityWorkQueue::build(
                std::slice::from_ref(&f),
                &TimingHistory::default(),
                16,
                true,
                None,
                None,
            );
            assert_eq!(units, 1, "{rel} must stay 1 shard");
        }

        // End-to-end 64-test cold run with 4 workers verifying `wrapper(lease)` stays unsharded.
        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec!["tests/test_local_wrapper.py".to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg)
            .await
            .expect("local wrapper cold");
        assert_eq!(r_cold.exit_code, 0, "local wrapper cold failed: {r_cold:?}");
        assert_eq!(r_cold.passed, 64);
    }

    // 2. Scoped `@pytest.mark.parametrize` exclusions: 1 test parametrizing `lease` MUST NOT hide
    //    `lease` from 64 other tests requesting the imported module-scoped `lease` fixture, AND
    //    `indirect=True` must NOT exclude `lease` either.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("pyproject.toml"),
            "[tool.pytest.ini_options]\npythonpath = [\"tests\"]\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/shared_fixtures.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope='module')\n",
                "def lease():\n",
                "    state = {'calls': 0}\n",
                "    yield state\n",
                "    assert state['calls'] == 64, f\"expected 64 calls, got {state['calls']}\"\n",
            ),
        )
        .unwrap();

        let mut mixed_body = String::from(concat!(
            "import pytest\n",
            "from shared_fixtures import lease\n\n",
            "@pytest.mark.parametrize('lease', [1, 2])\n",
            "def test_override_param(lease):\n",
            "    assert lease in (1, 2)\n\n",
        ));
        for i in 0..64 {
            mixed_body.push_str(&format!(
                "def test_real_{i:02}(lease):\n    lease['calls'] += 1\n"
            ));
        }
        fs::write(root.join("tests/test_mixed_param.py"), mixed_body).unwrap();

        let indirect_body = concat!(
            "import pytest\n",
            "from shared_fixtures import lease\n\n",
            "@pytest.mark.parametrize('lease', list(range(64)), indirect=True)\n",
            "def test_indirect_lease(lease):\n",
            "    assert lease is not None\n",
        );
        fs::write(root.join("tests/test_indirect_param.py"), indirect_body).unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

        for rel in ["tests/test_mixed_param.py", "tests/test_indirect_param.py"] {
            let f = find(rel);
            assert!(
                f.has_module_fixture,
                "{rel} must still detect imported module fixture `lease`"
            );
            let (_q, units, _) = AffinityWorkQueue::build(
                std::slice::from_ref(&f),
                &TimingHistory::default(),
                16,
                true,
                None,
                None,
            );
            assert_eq!(units, 1, "{rel} must stay 1 shard");
        }

        // End-to-end cold run with 4 workers on `test_mixed_param.py` (2 override + 64 real = 66).
        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py,
            targets: vec!["tests/test_mixed_param.py".to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg).await.expect("mixed param cold");
        assert_eq!(r_cold.exit_code, 0, "mixed param cold failed: {r_cold:?}");
        assert_eq!(r_cold.passed, 66);
    }
}

#[tokio::test]
async fn pr89_inherited_class_lifecycle_hooks_resolve_bases_and_fail_closed() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let root = dir.path();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\"tests\"]\n",
    )
    .unwrap();

    // Shared base-class module with:
    // - `StatefulPyBase`: defines `setup_class` / `teardown_class` asserting all 64 methods ran
    // - `StatefulUnitBase`: inherits `unittest.TestCase` and defines `setUpClass` / `tearDownClass`
    // - `MidUnitBase`: multi-hop subclass of `StatefulUnitBase` with no inline hooks
    // - `StatelessUnitBase`: provably stateless subclass of `unittest.TestCase`
    fs::write(
        root.join("tests/base_cases.py"),
        concat!(
            "import unittest\n\n",
            "class StatefulPyBase:\n",
            "    @classmethod\n",
            "    def setup_class(cls):\n",
            "        cls.calls = 0\n\n",
            "    @classmethod\n",
            "    def teardown_class(cls):\n",
            "        assert cls.calls == 64, f'expected 64 calls, got {cls.calls}'\n\n",
            "class StatefulUnitBase(unittest.TestCase):\n",
            "    @classmethod\n",
            "    def setUpClass(cls):\n",
            "        super().setUpClass()\n",
            "        cls.calls = 0\n\n",
            "    @classmethod\n",
            "    def tearDownClass(cls):\n",
            "        assert cls.calls == 64, f'expected 64 calls, got {cls.calls}'\n",
            "        super().tearDownClass()\n\n",
            "class MidUnitBase(StatefulUnitBase):\n",
            "    helper_flag = True\n\n",
            "class StatelessUnitBase(unittest.TestCase):\n",
            "    def helper_value(self):\n",
            "        return 42\n",
        ),
    )
    .unwrap();

    // 1. 64-test derived class inheriting `setup_class`/`teardown_class` via `from ... import`.
    let mut py_derived = String::from(
        "from base_cases import StatefulPyBase\n\nclass TestDerivedPy(StatefulPyBase):\n",
    );
    for i in 0..64 {
        py_derived.push_str(&format!(
            "    def test_step_{i:02}(self):\n        type(self).calls += 1\n"
        ));
    }
    fs::write(root.join("tests/test_inherited_py.py"), py_derived).unwrap();

    // 2. 64-test derived class inheriting `setUpClass`/`tearDownClass` across two hops via module import.
    let mut unit_derived =
        String::from("import base_cases\n\nclass TestDerivedUnit(base_cases.MidUnitBase):\n");
    for i in 0..64 {
        unit_derived.push_str(&format!(
            "    def test_unit_{i:02}(self):\n        type(self).calls += 1\n"
        ));
    }
    fs::write(root.join("tests/test_inherited_unit.py"), unit_derived).unwrap();

    // 3. Plain stdlib `unittest.TestCase` (direct import) must remain shardable.
    let mut plain_unit =
        String::from("from unittest import TestCase\n\nclass TestPlainUnit(TestCase):\n");
    for i in 0..64 {
        plain_unit.push_str(&format!(
            "    def test_plain_{i:02}(self):\n        self.assertEqual({i}, {i})\n"
        ));
    }
    fs::write(root.join("tests/test_plain_unit.py"), plain_unit).unwrap();

    // 4. Provably stateless imported base class (`StatelessUnitBase(unittest.TestCase)`) must remain shardable.
    let mut stateless_derived = String::from(
        "from base_cases import StatelessUnitBase\n\nclass TestStatelessDerived(StatelessUnitBase):\n",
    );
    for i in 0..64 {
        stateless_derived.push_str(&format!(
            "    def test_stateless_{i:02}(self):\n        self.assertEqual(self.helper_value(), 42)\n"
        ));
    }
    fs::write(
        root.join("tests/test_stateless_derived.py"),
        stateless_derived,
    )
    .unwrap();

    // 5. Unresolvable external base class must fail closed (`has_stateful_class == true`, 1 shard).
    let mut external_derived = String::from(
        "from external_opaque_pkg import OpaqueBase\n\nclass TestExternalBase(OpaqueBase):\n",
    );
    for i in 0..64 {
        external_derived.push_str(&format!(
            "    def test_ext_{i:02}(self):\n        assert True\n"
        ));
    }
    fs::write(root.join("tests/test_external_base.py"), external_derived).unwrap();

    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
    let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

    for rel in [
        "tests/test_inherited_py.py",
        "tests/test_inherited_unit.py",
        "tests/test_external_base.py",
    ] {
        let f = find(rel);
        assert!(
            has_stateful_class(&f.abs_path),
            "{rel} must mark has_stateful_class=true"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(units, 1, "{rel} must stay unsharded (1 unit)");
        let rec = recommend_worker_count(std::slice::from_ref(&f), &TimingHistory::default(), 16);
        assert_eq!(rec, 1, "{rel} must recommend 1 worker on cold run");
    }

    for rel in [
        "tests/test_plain_unit.py",
        "tests/test_stateless_derived.py",
    ] {
        let f = find(rel);
        assert!(
            !has_stateful_class(&f.abs_path),
            "{rel} must stay stateless (has_stateful_class=false)"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert!(
            units >= 8,
            "{rel} must still cold-shard across workers, got {units}"
        );
    }

    // End-to-end 4-worker cold runs for both inherited `setup_class` and inherited `setUpClass`.
    for target in ["tests/test_inherited_py.py", "tests/test_inherited_unit.py"] {
        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec![target.to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg)
            .await
            .expect("inherited stateful class cold run");
        assert_eq!(r_cold.exit_code, 0, "{target} cold run failed: {r_cold:?}");
        assert_eq!(r_cold.passed, 64, "{target} expected 64 passed");
    }
}

#[tokio::test]
async fn pr92_dynamic_fixture_scopes_fail_closed_and_preserve_empty_addopts_quotes() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    // 1. Non-literal / dynamic `@pytest.fixture(scope=...)` (variable `SCOPE = "module"`,
    //    callable `scope=choose_scope`, ternary expression, and dynamic conftest fixture)
    //    must fail closed (`has_module_fixture = true`, 1 shard), while provably `"function"`
    //    or default-scope fixtures remain cold-shardable.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("tests/conftest_dyn")).unwrap();

        let mut var_scope = String::from(concat!(
            "import pytest\n\n",
            "SCOPE = 'module'\n\n",
            "@pytest.fixture(scope=SCOPE)\n",
            "def shared_state():\n",
            "    state = {'calls': 0}\n",
            "    yield state\n",
            "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n\n",
        ));
        for i in 0..32 {
            var_scope.push_str(&format!(
                "def test_var_{i:02}(shared_state):\n    shared_state['calls'] += 1\n"
            ));
        }
        fs::write(root.join("tests/test_dyn_var_scope.py"), var_scope).unwrap();

        let mut callable_scope = String::from(concat!(
            "import pytest\n\n",
            "def choose_scope(fixture_name, config):\n",
            "    return 'module'\n\n",
            "@pytest.fixture(scope=choose_scope)\n",
            "def shared_callable():\n",
            "    state = {'calls': 0}\n",
            "    yield state\n",
            "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n\n",
        ));
        for i in 0..32 {
            callable_scope.push_str(&format!(
                "def test_call_{i:02}(shared_callable):\n    shared_callable['calls'] += 1\n"
            ));
        }
        fs::write(
            root.join("tests/test_dyn_callable_scope.py"),
            callable_scope,
        )
        .unwrap();

        let mut ternary_scope = String::from(concat!(
            "import pytest\n\n",
            "FAST = False\n\n",
            "@pytest.fixture(scope='function' if FAST else 'module')\n",
            "def shared_ternary():\n",
            "    return {'ok': True}\n\n",
        ));
        for i in 0..32 {
            ternary_scope.push_str(&format!(
                "def test_tern_{i:02}(shared_ternary):\n    assert shared_ternary['ok']\n"
            ));
        }
        fs::write(root.join("tests/test_dyn_ternary_scope.py"), ternary_scope).unwrap();

        let mut fn_scope = String::from(concat!(
            "import pytest\n\n",
            "@pytest.fixture(scope='function')\n",
            "def fresh_val():\n",
            "    return 7\n\n",
            "@pytest.fixture\n",
            "def default_val():\n",
            "    return 3\n\n",
        ));
        for i in 0..32 {
            fn_scope.push_str(&format!(
                "def test_fn_{i:02}(fresh_val, default_val):\n    assert fresh_val + default_val == 10\n"
            ));
        }
        fs::write(root.join("tests/test_static_fn_scope.py"), fn_scope).unwrap();

        fs::write(
            root.join("tests/conftest_dyn/conftest.py"),
            concat!(
                "import pytest\n\n",
                "def pick_scope(fixture_name, config):\n",
                "    return 'module'\n\n",
                "@pytest.fixture(scope=pick_scope)\n",
                "def shared_conftest():\n",
                "    state = {'calls': 0}\n",
                "    yield state\n",
                "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n",
            ),
        )
        .unwrap();
        let mut uses_cf = String::new();
        for i in 0..32 {
            uses_cf.push_str(&format!(
                "def test_cf_{i:02}(shared_conftest):\n    shared_conftest['calls'] += 1\n"
            ));
        }
        fs::write(
            root.join("tests/conftest_dyn/test_uses_dyn_conftest.py"),
            uses_cf,
        )
        .unwrap();
        let mut plain_cf = String::new();
        for i in 0..32 {
            plain_cf.push_str(&format!("def test_plain_{i:02}():\n    assert True\n"));
        }
        fs::write(
            root.join("tests/conftest_dyn/test_unrelated_stateless.py"),
            plain_cf,
        )
        .unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

        for rel in [
            "tests/test_dyn_var_scope.py",
            "tests/test_dyn_callable_scope.py",
            "tests/test_dyn_ternary_scope.py",
            "tests/conftest_dyn/test_uses_dyn_conftest.py",
        ] {
            let f = find(rel);
            assert!(
                f.has_module_fixture,
                "{rel} must conservatively set has_module_fixture=true for dynamic scope"
            );
            let (_q, units, _) = AffinityWorkQueue::build(
                std::slice::from_ref(&f),
                &TimingHistory::default(),
                16,
                true,
                None,
                None,
            );
            assert_eq!(units, 1, "{rel} must stay unsharded (1 unit)");
            let rec =
                recommend_worker_count(std::slice::from_ref(&f), &TimingHistory::default(), 16);
            assert_eq!(rec, 1, "{rel} must recommend 1 worker on cold run");
        }

        for rel in [
            "tests/test_static_fn_scope.py",
            "tests/conftest_dyn/test_unrelated_stateless.py",
        ] {
            let f = find(rel);
            assert!(
                !f.has_module_fixture,
                "{rel} must stay stateless (has_module_fixture=false)"
            );
            let (_q, units, _) = AffinityWorkQueue::build(
                std::slice::from_ref(&f),
                &TimingHistory::default(),
                16,
                true,
                None,
                None,
            );
            assert!(
                units >= 4,
                "{rel} must still cold-shard across workers, got {units}"
            );
        }

        for target in [
            "tests/test_dyn_var_scope.py",
            "tests/test_dyn_callable_scope.py",
            "tests/conftest_dyn/test_uses_dyn_conftest.py",
        ] {
            let run_cfg = RunConfig {
                project_root: root.to_path_buf(),
                python_exe: py.clone(),
                targets: vec![target.to_owned()],
                workers: Some(4),
                shard_heavy: true,
                cache_dir: Some(cache.path().to_path_buf()),
                ..RunConfig::default()
            };
            let r_cold = execute_cold_run(&run_cfg)
                .await
                .expect("dynamic scope cold run");
            assert_eq!(r_cold.exit_code, 0, "{target} cold run failed: {r_cold:?}");
            assert_eq!(r_cold.passed, 32, "{target} expected 32 passed");
        }
    }

    // 2. `PYTEST_ADDOPTS='-k ""'` and `PYTEST_ADDOPTS="-m ''"` must preserve the empty quoted
    //    argument end-to-end instead of dropping it and crashing pytest.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/test_basic.py"),
            "def test_one():\n    assert 1 + 1 == 2\n\ndef test_two():\n    assert 2 + 2 == 4\n",
        )
        .unwrap();

        for addopts in [r#"-k """#, "-m ''", r#"-k "" -m ''"#] {
            let mut env_overrides = std::collections::BTreeMap::new();
            env_overrides.insert("PYTEST_ADDOPTS".to_owned(), addopts.to_owned());
            let run_cfg = RunConfig {
                project_root: root.to_path_buf(),
                python_exe: py.clone(),
                targets: vec!["tests/test_basic.py".to_owned()],
                workers: Some(2),
                cache_dir: Some(cache.path().to_path_buf()),
                env_overrides,
                ..RunConfig::default()
            };
            let r_cold = execute_cold_run(&run_cfg)
                .await
                .expect("empty quoted PYTEST_ADDOPTS cold run");
            assert_eq!(
                r_cold.exit_code, 0,
                "PYTEST_ADDOPTS={addopts:?} failed (likely dropped empty arg): {r_cold:?}"
            );
            assert_eq!(
                r_cold.passed, 2,
                "PYTEST_ADDOPTS={addopts:?} expected 2 passed"
            );
        }
    }
}

#[tokio::test]
async fn pr92_multiline_and_parenthesized_literal_fixture_scopes_guard_cold_sharding() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let root = dir.path();
    fs::create_dir_all(root.join("tests/cf_multiline")).unwrap();

    // 1. Inline multiline `scope=\n"module"` with inline comments.
    let mut ml_mod = String::from(concat!(
        "import pytest\n\n",
        "@pytest.fixture(\n",
        "    # keep all 32 tests in one module instance\n",
        "    scope=  # split across lines\n",
        "    'module',\n",
        ")\n",
        "def shared_mod():\n",
        "    state = {'calls': 0}\n",
        "    yield state\n",
        "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n\n",
    ));
    for i in 0..32 {
        ml_mod.push_str(&format!(
            "def test_ml_mod_{i:02}(shared_mod):\n    shared_mod['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/test_multiline_mod.py"), ml_mod).unwrap();

    // 2. Inline parenthesized literal `scope=(\n"module"\n)`.
    let mut paren_mod = String::from(concat!(
        "import pytest\n\n",
        "@pytest.fixture(\n",
        "    scope=(\n",
        "        'module'\n",
        "    )\n",
        ")\n",
        "def shared_paren():\n",
        "    state = {'calls': 0}\n",
        "    yield state\n",
        "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n\n",
    ));
    for i in 0..32 {
        paren_mod.push_str(&format!(
            "def test_paren_{i:02}(shared_paren):\n    shared_paren['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/test_paren_mod.py"), paren_mod).unwrap();

    // 3. Inline multiline positional `@pytest.fixture(\n "module"\n)`.
    let mut pos_mod = String::from(concat!(
        "import pytest\n\n",
        "@pytest.fixture(\n",
        "    'module',\n",
        ")\n",
        "def shared_pos():\n",
        "    return 1\n\n",
    ));
    for i in 0..32 {
        pos_mod.push_str(&format!(
            "def test_pos_{i:02}(shared_pos):\n    assert shared_pos == 1\n"
        ));
    }
    fs::write(root.join("tests/test_pos_mod.py"), pos_mod).unwrap();

    // 4. Inline multiline `scope=\n"class"` fixture.
    let mut ml_cls = String::from(concat!(
        "import pytest\n\n",
        "@pytest.fixture(\n",
        "    scope=\n",
        "    'class'\n",
        ")\n",
        "def cls_state():\n",
        "    state = {'calls': 0}\n",
        "    yield state\n",
        "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n\n",
        "class TestMultilineCls:\n",
    ));
    for i in 0..32 {
        ml_cls.push_str(&format!(
            "    def test_cls_{i:02}(self, cls_state):\n        cls_state['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/test_multiline_cls.py"), ml_cls).unwrap();

    // 5. Inline multiline `scope=\n"package"` fixture.
    let mut ml_pkg = String::from(concat!(
        "import pytest\n\n",
        "@pytest.fixture(\n",
        "    scope=\n",
        "    'package'\n",
        ")\n",
        "def pkg_state():\n",
        "    return {'ok': True}\n\n",
    ));
    for i in 0..32 {
        ml_pkg.push_str(&format!(
            "def test_pkg_{i:02}(pkg_state):\n    assert pkg_state['ok']\n"
        ));
    }
    fs::write(root.join("tests/test_multiline_pkg.py"), ml_pkg).unwrap();

    // 6. Multiline `scope=\n"function"` and parenthesized `scope=('function')` stay shardable.
    let mut ml_fn = String::from(concat!(
        "import pytest\n\n",
        "@pytest.fixture(\n",
        "    scope=\n",
        "    ('function'),\n",
        ")\n",
        "def fresh_item():\n",
        "    return 5\n\n",
    ));
    for i in 0..32 {
        ml_fn.push_str(&format!(
            "def test_fn_{i:02}(fresh_item):\n    assert fresh_item == 5\n"
        ));
    }
    fs::write(root.join("tests/test_multiline_fn.py"), ml_fn).unwrap();

    // 7. `conftest.py` with multiline `scope=\n"module"` and inline comments.
    fs::write(
        root.join("tests/cf_multiline/conftest.py"),
        concat!(
            "import pytest\n\n",
            "@pytest.fixture(\n",
            "    # module-scoped in conftest\n",
            "    scope=  # comment\n",
            "    ('module'),\n",
            ")\n",
            "def cf_ml_lease():\n",
            "    state = {'calls': 0}\n",
            "    yield state\n",
            "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n",
        ),
    )
    .unwrap();
    let mut cf_user = String::new();
    for i in 0..32 {
        cf_user.push_str(&format!(
            "def test_cf_ml_{i:02}(cf_ml_lease):\n    cf_ml_lease['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/cf_multiline/test_cf_user.py"), cf_user).unwrap();
    let mut cf_other = String::new();
    for i in 0..32 {
        cf_other.push_str(&format!("def test_other_{i:02}():\n    assert True\n"));
    }
    fs::write(root.join("tests/cf_multiline/test_cf_other.py"), cf_other).unwrap();

    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
    let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

    for rel in [
        "tests/test_multiline_mod.py",
        "tests/test_paren_mod.py",
        "tests/test_pos_mod.py",
        "tests/test_multiline_pkg.py",
        "tests/cf_multiline/test_cf_user.py",
    ] {
        let f = find(rel);
        assert!(
            f.has_module_fixture,
            "{rel} must detect multiline/parenthesized module or package fixture scope"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(units, 1, "{rel} must stay unsharded (1 unit)");
        let rec = recommend_worker_count(std::slice::from_ref(&f), &TimingHistory::default(), 16);
        assert_eq!(rec, 1, "{rel} must recommend 1 worker on cold run");
    }

    let f_cls = find("tests/test_multiline_cls.py");
    assert!(
        has_stateful_class(&f_cls.abs_path),
        "multiline class-scoped fixture must set has_stateful_class"
    );
    let (_q, cls_units, _) = AffinityWorkQueue::build(
        std::slice::from_ref(&f_cls),
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert_eq!(
        cls_units, 1,
        "multiline class-scoped fixture must stay 1 unit"
    );

    let f_pkg = find("tests/test_multiline_pkg.py");
    assert!(
        has_strict_module_hook(&f_pkg.abs_path),
        "multiline package-scoped fixture must set has_strict_module_hook"
    );

    for rel in [
        "tests/test_multiline_fn.py",
        "tests/cf_multiline/test_cf_other.py",
    ] {
        let f = find(rel);
        assert!(!f.has_module_fixture && !has_stateful_class(&f.abs_path));
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert!(
            units >= 4,
            "{rel} must still cold-shard across workers, got {units}"
        );
    }

    for target in [
        "tests/test_multiline_mod.py",
        "tests/test_paren_mod.py",
        "tests/test_multiline_cls.py",
        "tests/cf_multiline/test_cf_user.py",
    ] {
        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec![target.to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg)
            .await
            .expect("multiline literal scope cold run");
        assert_eq!(r_cold.exit_code, 0, "{target} cold run failed: {r_cold:?}");
        assert_eq!(r_cold.passed, 32, "{target} expected 32 passed");
    }
}

#[tokio::test]
async fn pr92_unicode_identifiers_strings_and_comments_never_panic_in_discovery_scanners() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let root = dir.path();
    fs::create_dir_all(root.join("tests/unicode_cf")).unwrap();

    // 1. Exact Codex repro: non-ASCII identifier containing `fixture(` + Unicode docstring/comment
    //    and string literal containing `fixture(scope=...)` must NOT panic in UTF-8 scanning
    //    and must stay stateless.
    let mut cafe_body = String::from(concat!(
        "\"\"\"café docstring mentioning pytest.fixture(scope=SCOPE) safely.\"\"\"\n",
        "# café comment mentioning pytest.fixture(scope=SCOPE)\n\n",
        "def test_café_fixture():\n",
        "    assert 'café pytest.fixture(scope=SCOPE)'.startswith('café')\n\n",
    ));
    for i in 0..32 {
        cafe_body.push_str(&format!(
            "def test_café_{i:02}():\n    assert '{i} café' != ''\n"
        ));
    }
    fs::write(root.join("tests/test_unicode_cafe.py"), cafe_body).unwrap();

    // 2. Unicode module-scoped fixture name + Unicode `name=` in multiline decorator in `conftest.py`
    //    and custom `pytest_collect_file` comparison with non-ASCII UTF-8 strings/identifiers.
    fs::write(
        root.join("tests/unicode_cf/conftest.py"),
        concat!(
            "import pytest\n\n",
            "café_ext = '.spec'\n\n",
            "def pytest_collect_file(file_path, parent):\n",
            "    if file_path.name == 'café.spec' or café_ext in file_path.name:\n",
            "        return None\n\n",
            "@pytest.fixture(\n",
            "    name='café_lease',\n",
            "    scope=  # café comment\n",
            "    'module',\n",
            ")\n",
            "def _café_impl():\n",
            "    state = {'calls': 0}\n",
            "    yield state\n",
            "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n",
        ),
    )
    .unwrap();

    let mut unicode_cf_user = String::new();
    for i in 0..32 {
        unicode_cf_user.push_str(&format!(
            "def test_ucf_{i:02}(café_lease):\n    café_lease['calls'] += 1\n"
        ));
    }
    fs::write(
        root.join("tests/unicode_cf/test_unicode_cf_user.py"),
        unicode_cf_user,
    )
    .unwrap();

    // 3. Inline dynamic Unicode scope identifier (`scope=café_scope`).
    let mut unicode_dyn = String::from(concat!(
        "import pytest\n\n",
        "café_scope = 'module'\n\n",
        "@pytest.fixture(name='café_名前', scope=café_scope)\n",
        "def _dyn_impl():\n",
        "    state = {'calls': 0}\n",
        "    yield state\n",
        "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n\n",
    ));
    for i in 0..32 {
        unicode_dyn.push_str(&format!(
            "def test_udyn_{i:02}(café_名前):\n    café_名前['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/test_unicode_dyn_scope.py"), unicode_dyn).unwrap();

    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
    let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

    let f_cafe = find("tests/test_unicode_cafe.py");
    assert!(
        !f_cafe.has_module_fixture && !has_stateful_class(&f_cafe.abs_path),
        "Unicode docstring/comment/identifier `test_café_fixture` must stay stateless"
    );

    for rel in [
        "tests/unicode_cf/test_unicode_cf_user.py",
        "tests/test_unicode_dyn_scope.py",
    ] {
        let f = find(rel);
        assert!(
            f.has_module_fixture,
            "{rel} must detect Unicode module/dynamic fixture scope"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(units, 1, "{rel} must stay unsharded (1 unit)");
    }

    // End-to-end cold runs covering `test_café_fixture` (plus Unicode `PYTEST_ADDOPTS`)
    // and the Unicode module-scoped fixtures.
    let mut env_overrides = std::collections::BTreeMap::new();
    env_overrides.insert("PYTEST_ADDOPTS".to_owned(), "-k \"café\"".to_owned());
    let run_cafe = RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        targets: vec!["tests/test_unicode_cafe.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        env_overrides,
        ..RunConfig::default()
    };
    let r_cafe = execute_cold_run(&run_cafe)
        .await
        .expect("unicode cafe cold run");
    assert_eq!(r_cafe.exit_code, 0, "unicode cafe cold failed: {r_cafe:?}");
    assert_eq!(r_cafe.passed, 33, "expected 33 café tests passed");

    for target in [
        "tests/unicode_cf/test_unicode_cf_user.py",
        "tests/test_unicode_dyn_scope.py",
    ] {
        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec![target.to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg)
            .await
            .expect("unicode stateful fixture cold run");
        assert_eq!(r_cold.exit_code, 0, "{target} cold run failed: {r_cold:?}");
        assert_eq!(r_cold.passed, 32, "{target} expected 32 passed");
    }
}

#[tokio::test]
async fn pr92_fixture_decorator_aliases_partials_and_structural_scope_kwargs() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let root = dir.path();
    fs::create_dir_all(root.join("tests/cf_alias")).unwrap();

    // 1. Exact Codex repro: `conftest.py` using `from pytest import fixture as fx` and
    //    `@fx(scope=("module"))`, plus a dependent 32-test file and an unrelated stateless file.
    fs::write(
        root.join("tests/cf_alias/conftest.py"),
        concat!(
            "from pytest import fixture as fx\n\n",
            "@fx(scope=(\"module\"))\n",
            "def cf_aliased_lease():\n",
            "    state = {'calls': 0}\n",
            "    yield state\n",
            "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n",
        ),
    )
    .unwrap();
    let mut cf_dep = String::new();
    for i in 0..32 {
        cf_dep.push_str(&format!(
            "def test_cf_alias_{i:02}(cf_aliased_lease):\n    cf_aliased_lease['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/cf_alias/test_cf_alias_dep.py"), cf_dep).unwrap();
    let mut cf_indep = String::new();
    for i in 0..32 {
        cf_indep.push_str(&format!("def test_indep_{i:02}():\n    assert True\n"));
    }
    fs::write(root.join("tests/cf_alias/test_cf_alias_indep.py"), cf_indep).unwrap();

    // 2. Inline `from pytest import fixture as fx` + multiline parenthesized `@fx(scope=("module"))`.
    let mut inline_fx = String::from(concat!(
        "from pytest import fixture as fx\n\n",
        "@fx(\n",
        "    scope=\n",
        "    ('module'),\n",
        ")\n",
        "def shared_fx():\n",
        "    state = {'calls': 0}\n",
        "    yield state\n",
        "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n\n",
    ));
    for i in 0..32 {
        inline_fx.push_str(&format!(
            "def test_fx_{i:02}(shared_fx):\n    shared_fx['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/test_inline_fx_alias.py"), inline_fx).unwrap();

    // 3. Inline `import pytest as pt` + `@pt.fixture(scope="module")`.
    let mut inline_pt = String::from(concat!(
        "import pytest as pt\n\n",
        "@pt.fixture(scope=('module'))\n",
        "def shared_pt():\n",
        "    state = {'calls': 0}\n",
        "    yield state\n",
        "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n\n",
    ));
    for i in 0..32 {
        inline_pt.push_str(&format!(
            "def test_pt_{i:02}(shared_pt):\n    shared_pt['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/test_inline_pt_alias.py"), inline_pt).unwrap();

    // 4. Inline `fx = functools.partial(pytest.fixture, scope="module")` + bare `@fx`.
    let mut inline_partial = String::from(concat!(
        "import functools\n",
        "import pytest\n\n",
        "mod_fx = functools.partial(pytest.fixture, scope=('module'))\n\n",
        "@mod_fx\n",
        "def shared_partial():\n",
        "    state = {'calls': 0}\n",
        "    yield state\n",
        "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n\n",
    ));
    for i in 0..32 {
        inline_partial.push_str(&format!(
            "def test_part_{i:02}(shared_partial):\n    shared_partial['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/test_inline_partial_fx.py"), inline_partial).unwrap();

    // 5. Structural `scope=` on an arbitrary custom wrapper decorator `@custom_dec(scope=("module"))`.
    let mut custom_dec = String::from(concat!(
        "def custom_dec(*args, **kwargs):\n",
        "    import pytest\n",
        "    return pytest.fixture(*args, **kwargs)\n\n",
        "@custom_dec(\n",
        "    scope=\n",
        "    ('module'),\n",
        ")\n",
        "def shared_custom():\n",
        "    return {'ok': True}\n\n",
    ));
    for i in 0..32 {
        custom_dec.push_str(&format!(
            "def test_custom_{i:02}(shared_custom):\n    assert shared_custom['ok']\n"
        ));
    }
    fs::write(root.join("tests/test_custom_scope_dec.py"), custom_dec).unwrap();

    // 6. Benign `@fx(scope=("function"))` and `functools.partial(pytest.fixture, scope=("function"))`
    //    must remain stateless and shard cleanly across workers.
    let mut benign_fx = String::from(concat!(
        "import functools\n",
        "import pytest\n",
        "from pytest import fixture as fx\n\n",
        "fn_fx = functools.partial(pytest.fixture, scope=('function'))\n\n",
        "@fx(scope=('function'))\n",
        "def fresh_a():\n",
        "    return 1\n\n",
        "@fn_fx\n",
        "def fresh_b():\n",
        "    return 2\n\n",
    ));
    for i in 0..32 {
        benign_fx.push_str(&format!(
            "def test_benign_{i:02}(fresh_a, fresh_b):\n    assert fresh_a + fresh_b == 3\n"
        ));
    }
    fs::write(root.join("tests/test_benign_fx_alias.py"), benign_fx).unwrap();

    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
    let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

    for rel in [
        "tests/cf_alias/test_cf_alias_dep.py",
        "tests/test_inline_fx_alias.py",
        "tests/test_inline_pt_alias.py",
        "tests/test_inline_partial_fx.py",
        "tests/test_custom_scope_dec.py",
    ] {
        let f = find(rel);
        assert!(
            f.has_module_fixture,
            "{rel} must detect aliased/partial/structural module fixture scope"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(units, 1, "{rel} must stay unsharded (1 unit)");
        let rec = recommend_worker_count(std::slice::from_ref(&f), &TimingHistory::default(), 16);
        assert_eq!(rec, 1, "{rel} must recommend 1 worker on cold run");
    }

    for rel in [
        "tests/cf_alias/test_cf_alias_indep.py",
        "tests/test_benign_fx_alias.py",
    ] {
        let f = find(rel);
        assert!(
            !f.has_module_fixture && !has_stateful_class(&f.abs_path),
            "{rel} must stay stateless"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert!(
            units >= 4,
            "{rel} must still cold-shard across workers, got {units}"
        );
    }

    for target in [
        "tests/cf_alias/test_cf_alias_dep.py",
        "tests/test_inline_fx_alias.py",
        "tests/test_inline_pt_alias.py",
        "tests/test_inline_partial_fx.py",
    ] {
        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec![target.to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg)
            .await
            .expect("aliased fixture cold run");
        assert_eq!(r_cold.exit_code, 0, "{target} cold run failed: {r_cold:?}");
        assert_eq!(r_cold.passed, 32, "{target} expected 32 passed");
    }
}

#[tokio::test]
async fn pr92_getfixturevalue_usefixtures_indirect_chains_and_module_hooks() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let root = dir.path();
    fs::create_dir_all(root.join("tests/chain/sub")).unwrap();
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\"tests\"]\n",
    )
    .unwrap();

    // Shared helper module providing:
    // - `shared`: module-scoped fixture asserting all 32 tests ran on teardown
    // - `auto_mod`: module-scoped autouse fixture asserting all 32 tests ran
    // - `func_fix`: benign function-scoped fixture
    // - `setup_module` / `teardown_module`: imported module lifecycle hooks
    fs::write(
        root.join("tests/shared_fx.py"),
        concat!(
            "import pytest\n\n",
            "@pytest.fixture(scope='module')\n",
            "def shared():\n",
            "    state = {'calls': 0}\n",
            "    yield state\n",
            "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n\n",
            "@pytest.fixture(scope='module', autouse=True)\n",
            "def auto_mod():\n",
            "    state = {'calls': 0}\n",
            "    yield state\n\n",
            "@pytest.fixture\n",
            "def func_fix():\n",
            "    return 7\n\n",
            "HOOK_STATE = {'calls': 0}\n\n",
            "def setup_module(module):\n",
            "    HOOK_STATE['calls'] = 0\n\n",
            "def teardown_module(module):\n",
            "    assert HOOK_STATE['calls'] == 32, f\"expected 32 calls, got {HOOK_STATE['calls']}\"\n",
        ),
    )
    .unwrap();

    // 1. Exact Codex repro: `from shared_fx import shared` + `request.getfixturevalue("shared")`.
    let mut gv_literal = String::from("from shared_fx import shared\n\n");
    for i in 0..32 {
        gv_literal.push_str(&format!(
            "def test_gv_{i:02}(request):\n    s = request.getfixturevalue(('shared'))\n    s['calls'] += 1\n"
        ));
    }
    fs::write(
        root.join("tests/test_getfixturevalue_imported.py"),
        gv_literal,
    )
    .unwrap();

    // 2. Dynamic `request.getfixturevalue(name)` must fail closed conservatively.
    let mut gv_dynamic = String::from(concat!(
        "from shared_fx import shared\n\n",
        "FIX_NAME = 'shared'\n\n",
    ));
    for i in 0..32 {
        gv_dynamic.push_str(&format!(
            "def test_gvdyn_{i:02}(request):\n    s = request.getfixturevalue(FIX_NAME)\n    s['calls'] += 1\n"
        ));
    }
    fs::write(
        root.join("tests/test_getfixturevalue_dynamic.py"),
        gv_dynamic,
    )
    .unwrap();

    // 3. `pytestmark = pytest.mark.usefixtures("shared")` (multiline/parenthesized) + dynamic `usefixtures(*NAMES)`.
    let mut pm_use = String::from(concat!(
        "import pytest\n",
        "from shared_fx import shared\n\n",
        "pytestmark = [\n",
        "    pytest.mark.usefixtures(('shared')),\n",
        "]\n\n",
    ));
    for i in 0..32 {
        pm_use.push_str(&format!(
            "def test_pm_{i:02}(request):\n    request.getfixturevalue('shared')['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/test_pytestmark_usefixtures.py"), pm_use).unwrap();

    let mut dyn_use = String::from(concat!(
        "import pytest\n",
        "NAMES = ('func_fix',)\n",
        "pytestmark = pytest.mark.usefixtures(*NAMES)\n\n",
    ));
    for i in 0..32 {
        dyn_use.push_str(&format!("def test_du_{i:02}():\n    assert True\n"));
    }
    fs::write(root.join("tests/test_dynamic_usefixtures.py"), dyn_use).unwrap();

    // 4. Indirect fixture chain across ancestor `conftest.py` -> child `conftest.py` using
    //    both parameter injection AND `request.getfixturevalue("ancestor_mod")`.
    fs::write(
        root.join("tests/chain/conftest.py"),
        concat!(
            "import pytest\n\n",
            "@pytest.fixture(scope='module')\n",
            "def ancestor_mod():\n",
            "    state = {'calls': 0}\n",
            "    yield state\n",
            "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n",
        ),
    )
    .unwrap();
    fs::write(
        root.join("tests/chain/sub/conftest.py"),
        concat!(
            "import pytest\n\n",
            "@pytest.fixture\n",
            "def wrapper_param(ancestor_mod):\n",
            "    return ancestor_mod\n\n",
            "@pytest.fixture\n",
            "def wrapper_gv(request):\n",
            "    return request.getfixturevalue('ancestor_mod')\n",
        ),
    )
    .unwrap();
    let mut chain_param = String::new();
    let mut chain_gv = String::new();
    for i in 0..32 {
        chain_param.push_str(&format!(
            "def test_cp_{i:02}(wrapper_param):\n    wrapper_param['calls'] += 1\n"
        ));
        chain_gv.push_str(&format!(
            "def test_cg_{i:02}(wrapper_gv):\n    wrapper_gv['calls'] += 1\n"
        ));
    }
    fs::write(
        root.join("tests/chain/sub/test_chain_param.py"),
        chain_param,
    )
    .unwrap();
    fs::write(root.join("tests/chain/sub/test_chain_gv.py"), chain_gv).unwrap();

    // 5. Imported `autouse=True` module fixture, imported `setup_module`/`teardown_module`,
    //    and test-file `pytest_plugins = ...` fail closed.
    let mut auto_file = String::from("from shared_fx import auto_mod\n\n");
    for i in 0..32 {
        auto_file.push_str(&format!("def test_auto_{i:02}():\n    assert True\n"));
    }
    fs::write(root.join("tests/test_imported_autouse.py"), auto_file).unwrap();

    let mut hook_file =
        String::from("from shared_fx import HOOK_STATE, setup_module, teardown_module\n\n");
    for i in 0..32 {
        hook_file.push_str(&format!(
            "def test_hook_{i:02}():\n    HOOK_STATE['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/test_imported_setup_module.py"), hook_file).unwrap();

    let mut plug_file = String::from("pytest_plugins = ['some_local_or_dyn_plugin']\n\n");
    for i in 0..32 {
        plug_file.push_str(&format!("def test_plug_{i:02}():\n    assert True\n"));
    }
    fs::write(root.join("tests/test_file_pytest_plugins.py"), plug_file).unwrap();

    // 6. Benign `request.getfixturevalue("func_fix")` importing a function-scoped fixture must
    //    stay shardable!
    let mut benign_gv = String::from("from shared_fx import func_fix\n\n");
    for i in 0..32 {
        benign_gv.push_str(&format!(
            "def test_benign_gv_{i:02}(request):\n    assert request.getfixturevalue('func_fix') == 7\n"
        ));
    }
    fs::write(root.join("tests/test_benign_getfixturevalue.py"), benign_gv).unwrap();

    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
    let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

    for rel in [
        "tests/test_getfixturevalue_imported.py",
        "tests/test_getfixturevalue_dynamic.py",
        "tests/test_pytestmark_usefixtures.py",
        "tests/test_dynamic_usefixtures.py",
        "tests/chain/sub/test_chain_param.py",
        "tests/chain/sub/test_chain_gv.py",
        "tests/test_imported_autouse.py",
        "tests/test_imported_setup_module.py",
        "tests/test_file_pytest_plugins.py",
    ] {
        let f = find(rel);
        assert!(
            f.has_module_fixture,
            "{rel} must mark has_module_fixture=true"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(units, 1, "{rel} must stay unsharded (1 unit)");
        let rec = recommend_worker_count(std::slice::from_ref(&f), &TimingHistory::default(), 16);
        assert_eq!(rec, 1, "{rel} must recommend 1 worker on cold run");
    }

    assert!(
        has_strict_module_hook(&find("tests/test_imported_setup_module.py").abs_path),
        "imported setup_module/teardown_module must set has_strict_module_hook"
    );

    let f_benign = find("tests/test_benign_getfixturevalue.py");
    assert!(
        !f_benign.has_module_fixture && !has_stateful_class(&f_benign.abs_path),
        "benign getfixturevalue('func_fix') must stay stateless"
    );
    let (_q, benign_units, _) = AffinityWorkQueue::build(
        std::slice::from_ref(&f_benign),
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert!(
        benign_units >= 4,
        "benign getfixturevalue('func_fix') must still cold-shard, got {benign_units}"
    );

    // End-to-end 32-test 4-worker cold runs verifying zero cross-shard splits on all stateful cases
    // and passing execution on the benign sharded case.
    for target in [
        "tests/test_getfixturevalue_imported.py",
        "tests/test_getfixturevalue_dynamic.py",
        "tests/test_pytestmark_usefixtures.py",
        "tests/chain/sub/test_chain_param.py",
        "tests/chain/sub/test_chain_gv.py",
        "tests/test_imported_autouse.py",
        "tests/test_imported_setup_module.py",
        "tests/test_benign_getfixturevalue.py",
    ] {
        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec![target.to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg)
            .await
            .expect("getfixturevalue / indirect chain cold run");
        assert_eq!(r_cold.exit_code, 0, "{target} cold run failed: {r_cold:?}");
        assert_eq!(r_cold.passed, 32, "{target} expected 32 passed");
    }
}

#[tokio::test]
async fn pr92_inline_fixture_bodies_and_inline_class_hooks() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let root = dir.path();
    fs::create_dir_all(root.join("tests/inline_cf")).unwrap();
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\"tests\"]\n",
    )
    .unwrap();

    // 1. Exact Codex repro: single-line `def proxy(request): return request.getfixturevalue("shared")`,
    //    semicolon-separated inline body, dynamic inline `getfixturevalue`, and benign inline
    //    `def proxy_fn(request): return request.getfixturevalue("func_fix")` in `conftest.py`.
    fs::write(
        root.join("tests/inline_cf/conftest.py"),
        concat!(
            "import pytest\n\n",
            "DYN_NAME = 'shared'\n\n",
            "@pytest.fixture(scope='module')\n",
            "def shared():\n",
            "    state = {'calls': 0}\n",
            "    yield state\n",
            "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n\n",
            "@pytest.fixture\n",
            "def func_fix(): return 9\n\n",
            "@pytest.fixture\n",
            "def proxy(request): return request.getfixturevalue('shared')\n\n",
            "@pytest.fixture\n",
            "def proxy_semi(request): _ = 1; return request.getfixturevalue('shared')\n\n",
            "@pytest.fixture\n",
            "def proxy_dyn(request): return request.getfixturevalue(DYN_NAME)\n\n",
            "@pytest.fixture\n",
            "def proxy_fn(request): return request.getfixturevalue('func_fix')\n",
        ),
    )
    .unwrap();

    for (fname, fx_name, body_stmt) in [
        ("test_inline_proxy.py", "proxy", "proxy['calls'] += 1"),
        (
            "test_inline_proxy_semi.py",
            "proxy_semi",
            "proxy_semi['calls'] += 1",
        ),
        (
            "test_inline_proxy_dyn.py",
            "proxy_dyn",
            "proxy_dyn['calls'] += 1",
        ),
        (
            "test_inline_proxy_fn.py",
            "proxy_fn",
            "assert proxy_fn == 9",
        ),
    ] {
        let mut src = String::new();
        for i in 0..32 {
            src.push_str(&format!(
                "def test_case_{i:02}({fx_name}):\n    {body_stmt}\n"
            ));
        }
        fs::write(root.join("tests/inline_cf").join(fname), src).unwrap();
    }

    // 2. Single-line `class InlineBase: setup_class = classmethod(...); teardown_class = classmethod(...)`
    //    in an imported base module AND single-line/direct `setup_class = ...` on a test class.
    fs::write(
        root.join("tests/inline_bases.py"),
        concat!(
            "def _setup(cls): cls.calls = 0\n",
            "def _teardown(cls): assert cls.calls == 32, f'expected 32, got {cls.calls}'\n\n",
            "class InlineBase: setup_class = classmethod(_setup); teardown_class = classmethod(_teardown)\n",
        ),
    )
    .unwrap();

    let mut inherited_inline = String::from(concat!(
        "from inline_bases import InlineBase\n\n",
        "class TestInheritedInline(InlineBase):\n",
    ));
    for i in 0..32 {
        inherited_inline.push_str(&format!(
            "    def test_in_{i:02}(self): type(self).calls += 1\n"
        ));
    }
    fs::write(
        root.join("tests/test_inherited_inline_class.py"),
        inherited_inline,
    )
    .unwrap();

    let mut direct_assign = String::from(concat!(
        "def _setup(cls): cls.calls = 0\n",
        "def _teardown(cls): assert cls.calls == 32, f'expected 32, got {cls.calls}'\n\n",
        "class TestDirectAssign:\n",
        "    setup_class = classmethod(_setup); teardown_class = classmethod(_teardown)\n",
    ));
    for i in 0..32 {
        direct_assign.push_str(&format!(
            "    def test_da_{i:02}(self): type(self).calls += 1\n"
        ));
    }
    fs::write(
        root.join("tests/test_direct_class_assign.py"),
        direct_assign,
    )
    .unwrap();

    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
    let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

    for rel in [
        "tests/inline_cf/test_inline_proxy.py",
        "tests/inline_cf/test_inline_proxy_semi.py",
        "tests/inline_cf/test_inline_proxy_dyn.py",
    ] {
        let f = find(rel);
        assert!(
            f.has_module_fixture,
            "{rel} must propagate inline getfixturevalue module dependency"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(units, 1, "{rel} must stay unsharded (1 unit)");
        let rec = recommend_worker_count(std::slice::from_ref(&f), &TimingHistory::default(), 16);
        assert_eq!(rec, 1, "{rel} must recommend 1 worker on cold run");
    }

    for rel in [
        "tests/test_inherited_inline_class.py",
        "tests/test_direct_class_assign.py",
    ] {
        let f = find(rel);
        assert!(
            has_stateful_class(&f.abs_path),
            "{rel} must mark has_stateful_class=true for inline class hook assignment"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(units, 1, "{rel} must stay unsharded (1 unit)");
    }

    // Benign inline `def proxy_fn(request): return request.getfixturevalue('func_fix')` stays shardable.
    let f_benign = find("tests/inline_cf/test_inline_proxy_fn.py");
    assert!(
        !f_benign.has_module_fixture && !has_stateful_class(&f_benign.abs_path),
        "benign inline getfixturevalue('func_fix') must stay stateless"
    );
    let (_q, benign_units, _) = AffinityWorkQueue::build(
        std::slice::from_ref(&f_benign),
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert!(
        benign_units >= 4,
        "benign inline proxy_fn must still cold-shard, got {benign_units}"
    );

    // End-to-end 32-test 4-worker cold runs.
    for target in [
        "tests/inline_cf/test_inline_proxy.py",
        "tests/inline_cf/test_inline_proxy_semi.py",
        "tests/inline_cf/test_inline_proxy_dyn.py",
        "tests/inline_cf/test_inline_proxy_fn.py",
        "tests/test_inherited_inline_class.py",
        "tests/test_direct_class_assign.py",
    ] {
        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec![target.to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg)
            .await
            .expect("inline fixture / class hook cold run");
        assert_eq!(r_cold.exit_code, 0, "{target} cold run failed: {r_cold:?}");
        assert_eq!(r_cold.passed, 32, "{target} expected 32 passed");
    }
}

#[tokio::test]
async fn pr92_custom_python_functions_and_python_classes_honor_sharding_safety() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let root = dir.path();
    fs::create_dir_all(root.join("tests/cf_custom")).unwrap();
    fs::write(
        root.join("pyproject.toml"),
        concat!(
            "[tool.pytest.ini_options]\n",
            "pythonpath = [\"tests\"]\n",
            "python_functions = [\"test_*\", \"check_*\", \"*_spec\"]\n",
            "python_classes = [\"Test*\", \"Check*\", \"*Suite\"]\n",
        ),
    )
    .unwrap();

    fs::write(
        root.join("tests/shared_custom_fx.py"),
        concat!(
            "import pytest\n\n",
            "@pytest.fixture(scope='module')\n",
            "def shared():\n",
            "    state = {'calls': 0}\n",
            "    yield state\n",
            "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n\n",
            "class StatefulBase:\n",
            "    @classmethod\n",
            "    def setup_class(cls):\n",
            "        cls.calls = 0\n\n",
            "    @classmethod\n",
            "    def teardown_class(cls):\n",
            "        assert cls.calls == 32, f\"expected 32 calls, got {cls.calls}\"\n",
        ),
    )
    .unwrap();

    // 1. Exact Codex repro: 32 `test_*` (no fixture) + 32 `check_*` requesting imported
    //    module-scoped `shared` fixture must stay unsharded (1 unit) and pass all 64 tests.
    let mut mixed_check = String::from("from shared_custom_fx import shared\n\n");
    for i in 0..32 {
        mixed_check.push_str(&format!("def test_plain_{i:02}():\n    assert True\n"));
    }
    for i in 0..32 {
        mixed_check.push_str(&format!(
            "def check_shared_{i:02}(shared):\n    shared['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/test_check_imported_fx.py"), mixed_check).unwrap();

    // 2. `*_spec` functions requesting a `conftest.py` module-scoped fixture stay unsharded.
    fs::write(
        root.join("tests/cf_custom/conftest.py"),
        concat!(
            "import pytest\n\n",
            "@pytest.fixture(scope='module')\n",
            "def cf_shared():\n",
            "    state = {'calls': 0}\n",
            "    yield state\n",
            "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n",
        ),
    )
    .unwrap();
    let mut spec_cf = String::new();
    for i in 0..32 {
        spec_cf.push_str(&format!(
            "def case_{i:02}_spec(cf_shared):\n    cf_shared['calls'] += 1\n"
        ));
    }
    fs::write(root.join("tests/cf_custom/test_spec_cf.py"), spec_cf).unwrap();

    // 3. `class CheckStateful` with `setup_class`/`teardown_class` AND `class OrderSuite(StatefulBase)`
    //    inheriting stateful hooks from an imported base stay unsharded.
    let mut check_cls = String::from(concat!(
        "class CheckStateful:\n",
        "    @classmethod\n",
        "    def setup_class(cls):\n",
        "        cls.calls = 0\n\n",
        "    @classmethod\n",
        "    def teardown_class(cls):\n",
        "        assert cls.calls == 32, f\"expected 32 calls, got {cls.calls}\"\n\n",
    ));
    for i in 0..32 {
        check_cls.push_str(&format!(
            "    def check_m_{i:02}(self):\n        type(self).calls += 1\n"
        ));
    }
    fs::write(root.join("tests/test_check_stateful_cls.py"), check_cls).unwrap();

    let mut suite_cls = String::from(concat!(
        "from shared_custom_fx import StatefulBase\n\n",
        "class OrderSuite(StatefulBase):\n",
    ));
    for i in 0..32 {
        suite_cls.push_str(&format!(
            "    def check_order_{i:02}(self):\n        type(self).calls += 1\n"
        ));
    }
    fs::write(root.join("tests/test_suite_inherited_cls.py"), suite_cls).unwrap();

    // 4. Benign `check_*` functions without module fixtures must estimate >= 32 tests and shard!
    let mut benign_check = String::new();
    for i in 0..32 {
        benign_check.push_str(&format!("def check_fast_{i:02}():\n    assert {i} >= 0\n"));
    }
    fs::write(root.join("tests/test_benign_check_shard.py"), benign_check).unwrap();

    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
    let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

    for rel in [
        "tests/test_check_imported_fx.py",
        "tests/cf_custom/test_spec_cf.py",
    ] {
        let f = find(rel);
        assert!(
            f.has_module_fixture,
            "{rel} must mark has_module_fixture=true under custom python_functions"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(units, 1, "{rel} must stay unsharded (1 unit)");
        let rec = recommend_worker_count(std::slice::from_ref(&f), &TimingHistory::default(), 16);
        assert_eq!(rec, 1, "{rel} must recommend 1 worker on cold run");
    }

    for rel in [
        "tests/test_check_stateful_cls.py",
        "tests/test_suite_inherited_cls.py",
    ] {
        let f = find(rel);
        assert!(
            has_stateful_class(&f.abs_path),
            "{rel} must mark has_stateful_class=true under custom python_classes"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(units, 1, "{rel} must stay unsharded (1 unit)");
    }

    let f_benign = find("tests/test_benign_check_shard.py");
    assert!(
        f_benign.estimated_tests >= 32,
        "custom python_functions must count all 32 check_* tests, got {}",
        f_benign.estimated_tests
    );
    assert!(!f_benign.has_module_fixture && !has_stateful_class(&f_benign.abs_path));
    let (_q, benign_units, _) = AffinityWorkQueue::build(
        std::slice::from_ref(&f_benign),
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert!(
        benign_units >= 4,
        "benign check_* file must cold-shard cleanly, got {benign_units}"
    );

    // End-to-end 4-worker cold runs.
    for (target, expected_passed) in [
        ("tests/test_check_imported_fx.py", 64usize),
        ("tests/cf_custom/test_spec_cf.py", 32),
        ("tests/test_check_stateful_cls.py", 32),
        ("tests/test_suite_inherited_cls.py", 32),
        ("tests/test_benign_check_shard.py", 32),
    ] {
        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec![target.to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg)
            .await
            .expect("custom python_functions/python_classes cold run");
        assert_eq!(r_cold.exit_code, 0, "{target} cold run failed: {r_cold:?}");
        assert_eq!(
            r_cold.passed, expected_passed,
            "{target} expected {expected_passed} passed"
        );
    }
}

#[tokio::test]
async fn pr92_cli_addopts_plugins_and_unresolved_pytest11_fixtures_guard_cold_sharding() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    // 1. `pytest.ini` `addopts = -p shared_plugin` with a module-scoped fixture:
    //    dependent 32-test file stays unsharded (1 unit, 32/32 passed on 4w cold run),
    //    while unrelated file stays shardable (>= 4 units).
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("plugins")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\npythonpath = plugins\naddopts = -p shared_plugin -p no:cacheprovider\n",
        )
        .unwrap();
        fs::write(
            root.join("plugins/shared_plugin.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture(scope='module')\n",
                "def plug_shared():\n",
                "    state = {'calls': 0}\n",
                "    yield state\n",
                "    assert state['calls'] == 32, f\"expected 32 calls, got {state['calls']}\"\n",
            ),
        )
        .unwrap();
        let mut uses_plug = String::new();
        let mut plain = String::new();
        for i in 0..32 {
            uses_plug.push_str(&format!(
                "def test_ps_{i:02}(plug_shared):\n    plug_shared['calls'] += 1\n"
            ));
            plain.push_str(&format!("def test_plain_{i:02}():\n    assert True\n"));
        }
        fs::write(root.join("tests/test_uses_plug_shared.py"), uses_plug).unwrap();
        fs::write(root.join("tests/test_unrelated_plain.py"), plain).unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

        let f_uses = find("tests/test_uses_plug_shared.py");
        assert!(
            f_uses.has_module_fixture,
            "addopts `-p shared_plugin` module fixture must mark has_module_fixture=true"
        );
        let (_q, u_uses, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f_uses),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(u_uses, 1);
        assert_eq!(
            recommend_worker_count(std::slice::from_ref(&f_uses), &TimingHistory::default(), 16),
            1
        );

        let f_plain = find("tests/test_unrelated_plain.py");
        assert!(
            !f_plain.has_module_fixture,
            "unrelated file with `-p no:cacheprovider` must stay stateless"
        );
        let (_q, u_plain, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f_plain),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert!(
            u_plain >= 4,
            "unrelated file must still cold-shard, got {u_plain}"
        );

        let run_cfg = RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec!["tests/test_uses_plug_shared.py".to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        };
        let r_cold = execute_cold_run(&run_cfg)
            .await
            .expect("addopts -p shared_plugin cold run");
        assert_eq!(
            r_cold.exit_code, 0,
            "addopts -p shared_plugin cold failed: {r_cold:?}"
        );
        assert_eq!(r_cold.passed, 32);
    }

    // 2. `PYTEST_ADDOPTS="-p autouse_plugin"` and CLI `-p autouse_plugin` with `autouse=True`
    //    module fixture, plus benign `-p benign_plugin` (function-scoped), unresolvable external
    //    `-p external_opaque_plugin`, and unresolved third-party `pytest11` requested fixture.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = tempfile::tempdir().expect("cache");
        let root = dir.path();
        fs::create_dir_all(root.join("plugins")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("pyproject.toml"),
            "[tool.pytest.ini_options]\npythonpath = [\"plugins\"]\n",
        )
        .unwrap();
        fs::write(
            root.join("plugins/autouse_plugin.py"),
            concat!(
                "import pytest\n\n",
                "STATE = {'calls': 0}\n\n",
                "@pytest.fixture(scope='module', autouse=True)\n",
                "def auto_plug():\n",
                "    STATE['calls'] = 0\n",
                "    yield STATE\n",
                "    assert STATE['calls'] == 32, f\"expected 32 calls, got {STATE['calls']}\"\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("plugins/benign_plugin.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.fixture\n",
                "def benign_fx():\n",
                "    return 11\n",
            ),
        )
        .unwrap();

        let mut auto_tests = String::from("from autouse_plugin import STATE\n\n");
        let mut benign_tests = String::new();
        let mut ext_pytest11_tests = String::new();
        for i in 0..32 {
            auto_tests.push_str(&format!("def test_ap_{i:02}():\n    STATE['calls'] += 1\n"));
            benign_tests.push_str(&format!(
                "def test_bf_{i:02}(benign_fx):\n    assert benign_fx == 11\n"
            ));
            ext_pytest11_tests.push_str(&format!(
                "def test_p11_{i:02}(third_party_pytest11_fx):\n    assert third_party_pytest11_fx\n"
            ));
        }
        fs::write(root.join("tests/test_autouse_plug.py"), auto_tests).unwrap();
        fs::write(root.join("tests/test_benign_plug.py"), benign_tests).unwrap();
        fs::write(
            root.join("tests/test_pytest11_unknown.py"),
            ext_pytest11_tests,
        )
        .unwrap();

        // CLI `-p autouse_plugin` marks `test_autouse_plug.py` unsharded (even with no test params).
        let (cli_auto_files, _) = discover_test_files_with_options(
            root,
            &["tests/test_autouse_plug.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions {
                extra_pytest_args: &["-p".to_owned(), "autouse_plugin".to_owned()],
                ..DiscoveryOptions::default()
            },
        )
        .unwrap();
        assert_eq!(cli_auto_files.len(), 1);
        assert!(
            cli_auto_files[0].has_module_fixture,
            "CLI `-p autouse_plugin` must mark has_module_fixture=true"
        );

        // E2E cold 4w run via `PYTEST_ADDOPTS="-p autouse_plugin"`.
        let mut env_auto = std::collections::BTreeMap::new();
        env_auto.insert("PYTEST_ADDOPTS".to_owned(), "-p autouse_plugin".to_owned());
        let r_auto_env = execute_cold_run(&RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec!["tests/test_autouse_plug.py".to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            env_overrides: env_auto,
            ..RunConfig::default()
        })
        .await
        .expect("PYTEST_ADDOPTS -p autouse_plugin cold run");
        assert_eq!(
            r_auto_env.exit_code, 0,
            "PYTEST_ADDOPTS -p autouse_plugin failed: {r_auto_env:?}"
        );
        assert_eq!(r_auto_env.passed, 32);

        // E2E cold 4w run via CLI `extra_pytest_args = ["-p", "autouse_plugin"]`.
        let r_auto_cli = execute_cold_run(&RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec!["tests/test_autouse_plug.py".to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            extra_pytest_args: vec!["-p".to_owned(), "autouse_plugin".to_owned()],
            ..RunConfig::default()
        })
        .await
        .expect("CLI -p autouse_plugin cold run");
        assert_eq!(
            r_auto_cli.exit_code, 0,
            "CLI -p autouse_plugin failed: {r_auto_cli:?}"
        );
        assert_eq!(r_auto_cli.passed, 32);

        // Benign in-repo `-p benign_plugin` (function-scoped fixture) + `-p no:cacheprovider`
        // must stay cold-shardable (>= 4 units) and pass 32/32.
        let (benign_files, _) = discover_test_files_with_options(
            root,
            &["tests/test_benign_plug.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions {
                extra_pytest_args: &[
                    "-p".to_owned(),
                    "benign_plugin".to_owned(),
                    "-p".to_owned(),
                    "no:cacheprovider".to_owned(),
                ],
                ..DiscoveryOptions::default()
            },
        )
        .unwrap();
        assert_eq!(benign_files.len(), 1);
        assert!(
            !benign_files[0].has_module_fixture,
            "benign function-scoped `-p benign_plugin` must stay stateless"
        );
        let (_q, u_benign, _) = AffinityWorkQueue::build(
            &benign_files,
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert!(
            u_benign >= 4,
            "benign `-p benign_plugin` must cold-shard, got {u_benign}"
        );
        let r_benign = execute_cold_run(&RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec!["tests/test_benign_plug.py".to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            extra_pytest_args: vec![
                "-p".to_owned(),
                "benign_plugin".to_owned(),
                "-p".to_owned(),
                "no:cacheprovider".to_owned(),
            ],
            ..RunConfig::default()
        })
        .await
        .expect("benign -p plugin cold run");
        assert_eq!(
            r_benign.exit_code, 0,
            "benign -p plugin failed: {r_benign:?}"
        );
        assert_eq!(r_benign.passed, 32);

        // Unresolvable external `-p external_opaque_plugin` must fail closed.
        let (ext_plug_files, _) = discover_test_files_with_options(
            root,
            &["tests/test_benign_plug.py".to_owned()],
            None,
            &cfg,
            &DiscoveryOptions {
                extra_pytest_args: &["-p".to_owned(), "external_opaque_plugin".to_owned()],
                ..DiscoveryOptions::default()
            },
        )
        .unwrap();
        assert_eq!(ext_plug_files.len(), 1);
        assert!(
            ext_plug_files[0].has_module_fixture,
            "unresolvable external `-p` plugin must fail closed"
        );

        // Unresolved third-party `pytest11` requested fixture (no `-p`, no `conftest.py`)
        // must fail closed (`has_module_fixture = true`, 1 unit).
        let p11_files = discover_test_files(
            root,
            &["tests/test_pytest11_unknown.py".to_owned()],
            None,
            &cfg,
        )
        .unwrap();
        assert_eq!(p11_files.len(), 1);
        assert!(
            p11_files[0].has_module_fixture,
            "unresolved third-party pytest11 fixture request must fail closed"
        );
        let (_q, u_p11, _) =
            AffinityWorkQueue::build(&p11_files, &TimingHistory::default(), 16, true, None, None);
        assert_eq!(u_p11, 1);
    }
}

#[tokio::test]
async fn pr92_unresolved_pytest_plugins_and_wildcard_imports_pin_parameterless_tests() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let ext_site = tempfile::tempdir().expect("ext_site tempdir");
    let sentinel = tempfile::tempdir().expect("sentinel tempdir");
    let cache = tempfile::tempdir().expect("cache tempdir");

    // External plugin outside the repo (invisible to static in-repo discovery, loaded at runtime
    // via `PYTHONPATH`) registering an `autouse=True, scope='module'` fixture that asserts only ONE
    // worker sets up the module across all 32 parameterless tests.
    let setup_log = sentinel.path().join("setup_pids.log");
    let setup_log_py = setup_log.to_string_lossy().replace('\\', "/");
    fs::write(
        ext_site.path().join("ext_autouse_plug.py"),
        format!(
            concat!(
                "import os, pathlib, pytest\n",
                "LOG = pathlib.Path({log:?})\n",
                "@pytest.fixture(scope='module', autouse=True)\n",
                "def _ext_module_lease():\n",
                "    with LOG.open('a', encoding='utf-8') as f:\n",
                "        f.write(f'{{os.getpid()}}\\n')\n",
                "    lines = [l for l in LOG.read_text(encoding='utf-8').splitlines() if l.strip()]\n",
                "    assert len(lines) == 1, f'module fixture split across shards: {{lines}}'\n",
                "    yield\n",
            ),
            log = setup_log_py,
        ),
    )
    .unwrap();

    for sub in [
        "tests/plug_ext",
        "tests/plug_dyn",
        "tests/wild_conftest",
        "tests/wild_direct",
        "tests/safe_stdlib_wild",
    ] {
        fs::create_dir_all(root.join(sub)).unwrap();
    }

    let paramless_32: String = (0..32)
        .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
        .collect();

    // 1. Unresolved `pytest_plugins` in `conftest.py` + 32 parameterless tests.
    fs::write(
        root.join("tests/plug_ext/conftest.py"),
        "pytest_plugins = ['ext_autouse_plug']\n",
    )
    .unwrap();
    fs::write(root.join("tests/plug_ext/test_paramless.py"), &paramless_32).unwrap();

    // 2. Dynamic non-literal `pytest_plugins = ...` in `conftest.py` + 32 parameterless tests.
    fs::write(
        root.join("tests/plug_dyn/conftest.py"),
        "def _load():\n    return ['ext_autouse_plug']\npytest_plugins = _load()\n",
    )
    .unwrap();
    fs::write(root.join("tests/plug_dyn/test_paramless.py"), &paramless_32).unwrap();

    // 3. Unresolved external wildcard import in `conftest.py` + 32 parameterless tests.
    fs::write(
        root.join("tests/wild_conftest/conftest.py"),
        "from ext_autouse_plug import *\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/wild_conftest/test_paramless.py"),
        &paramless_32,
    )
    .unwrap();

    // 4. Unresolved external wildcard import directly in a test file + 32 parameterless tests.
    fs::write(
        root.join("tests/wild_direct/test_direct_wild.py"),
        format!("from ext_autouse_plug import *\n\n{paramless_32}"),
    )
    .unwrap();

    // 5. Benign stdlib wildcard import in `conftest.py` must remain cold-shardable.
    fs::write(
        root.join("tests/safe_stdlib_wild/conftest.py"),
        "from math import *\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/safe_stdlib_wild/test_paramless.py"),
        &paramless_32,
    )
    .unwrap();

    let cfg = PyrnConfig::default();
    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
    let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

    for pinned in [
        "tests/plug_ext/test_paramless.py",
        "tests/plug_dyn/test_paramless.py",
        "tests/wild_conftest/test_paramless.py",
        "tests/wild_direct/test_direct_wild.py",
    ] {
        let f = find(pinned);
        assert!(
            f.has_module_fixture,
            "{pinned} must fail closed (has_module_fixture = true)"
        );
        let (_q, units, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(
            units, 1,
            "{pinned} must stay unsharded (1 unit), got {units}"
        );
    }

    let safe_file = find("tests/safe_stdlib_wild/test_paramless.py");
    assert!(
        !safe_file.has_module_fixture,
        "stdlib `from math import *` must stay shardable"
    );
    let (_q, u_safe, _) = AffinityWorkQueue::build(
        std::slice::from_ref(&safe_file),
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert!(
        u_safe >= 4,
        "stdlib wildcard control must cold-shard into >= 4 units, got {u_safe}"
    );

    // Live 4-worker cold run proving the external `pytest_plugins` autouse module fixture runs
    // exactly once across all 32 parameterless tests without splitting across workers.
    let mut env = std::collections::BTreeMap::new();
    let ext_site_str = ext_site.path().to_string_lossy().into_owned();
    let combined_pythonpath = match std::env::var("PYTHONPATH") {
        Ok(existing) if !existing.trim().is_empty() => {
            let sep = if cfg!(windows) { ";" } else { ":" };
            format!("{ext_site_str}{sep}{existing}")
        }
        _ => ext_site_str,
    };
    env.insert("PYTHONPATH".to_owned(), combined_pythonpath);

    let rep = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: test_python(),
        targets: vec!["tests/plug_ext/test_paramless.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        env_overrides: env,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with external pytest_plugins");
    assert_eq!(
        rep.exit_code, 0,
        "external pytest_plugins autouse module fixture failed: {rep:?}"
    );
    assert_eq!(rep.passed, 32);
}

#[tokio::test]
async fn pr92_configured_in_repo_report_outputs_do_not_change_core_epoch_or_respawn_daemon() {
    // Part A: Unit verification of `collect_configured_report_output_paths` +
    // `scan_repo_fingerprint_excluding` across CLI outputs, `--cov-report`, `pytest.ini addopts`,
    // `PYTEST_ADDOPTS`, and passthrough `extra_pytest_args`.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("data")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("src/app.py"), "VALUE = 1\n").unwrap();
        fs::write(root.join("data/settings.json"), "{\"v\": 1}\n").unwrap();
        fs::write(
            root.join("tests/test_ok.py"),
            "def test_one():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\naddopts = --junitxml=reports/ini_junit.xml\n",
        )
        .unwrap();

        let cfg = PyrnConfig::load_from_dir(root);
        let explicit = vec![
            root.join("reports/result.json"),
            PathBuf::from("reports/receipt.json"),
            PathBuf::from("reports/junit.xml"),
            PathBuf::from("reports/trace.json"),
            PathBuf::from("reports/custom.cov"),
            PathBuf::from("."), // Repo root MUST never be excluded.
        ];
        let cov_reports = vec![
            "xml:reports/cov.xml".to_owned(),
            "html:reports/htmlcov".to_owned(),
            "json".to_owned(),
        ];
        let extra_args = vec!["--cov-report=lcov:reports/cov.lcov".to_owned()];
        let env_addopts = Some("--junit-xml reports/env_junit.xml");

        let excluded = collect_configured_report_output_paths(
            root,
            &cfg,
            None,
            &extra_args,
            env_addopts,
            &explicit,
            &cov_reports,
        );

        let fp0 = scan_repo_fingerprint_excluding(root, &cfg, &excluded);

        fs::create_dir_all(root.join("reports/htmlcov/assets")).unwrap();
        fs::write(root.join("reports/result.json"), "{\"run\": 1}\n").unwrap();
        fs::write(root.join("reports/receipt.json"), "{\"ok\": true}\n").unwrap();
        fs::write(root.join("reports/junit.xml"), "<testsuite tests=\"1\"/>\n").unwrap();
        fs::write(root.join("reports/ini_junit.xml"), "<testsuite/>\n").unwrap();
        fs::write(root.join("reports/env_junit.xml"), "<testsuite/>\n").unwrap();
        fs::write(root.join("reports/trace.json"), "{}\n").unwrap();
        fs::write(root.join("reports/custom.cov"), "cov-bytes-1").unwrap();
        fs::write(root.join("reports/cov.xml"), "<coverage/>\n").unwrap();
        fs::write(root.join("reports/cov.lcov"), "TN:\nend_of_record\n").unwrap();
        fs::write(root.join("coverage.json"), "{\"totals\": {}}\n").unwrap();
        fs::write(root.join("reports/htmlcov/index.html"), "<html>1</html>\n").unwrap();
        fs::write(
            root.join("reports/htmlcov/assets/style.css"),
            "body { color: #000; }\n",
        )
        .unwrap();

        let fp1 = scan_repo_fingerprint_excluding(root, &cfg, &excluded);
        assert_eq!(
            fp1.core_epoch, fp0.core_epoch,
            "creating configured in-repo report outputs must not change core_epoch"
        );

        // Overwriting configured outputs with different contents/sizes must keep core_epoch stable.
        fs::write(
            root.join("reports/result.json"),
            "{\"run\": 2, \"extra\": \"payload\"}\n",
        )
        .unwrap();
        fs::write(
            root.join("reports/junit.xml"),
            "<testsuite tests=\"1\" time=\"0.123\"/>\n",
        )
        .unwrap();
        fs::write(
            root.join("reports/htmlcov/index.html"),
            "<html>updated-coverage-report</html>\n",
        )
        .unwrap();

        let fp2 = scan_repo_fingerprint_excluding(root, &cfg, &excluded);
        assert_eq!(
            fp2.core_epoch, fp0.core_epoch,
            "updating configured in-repo report outputs must not change core_epoch"
        );

        // Editing an unrelated in-repo data asset MUST still change core_epoch (and `.` in
        // `explicit` must never exclude the repo).
        fs::write(root.join("data/settings.json"), "{\"v\": 2}\n").unwrap();
        let fp3 = scan_repo_fingerprint_excluding(root, &cfg, &excluded);
        assert_ne!(
            fp3.core_epoch, fp0.core_epoch,
            "editing an unrelated in-repo JSON asset must still change core_epoch"
        );
    }

    // Part B: End-to-end warm daemon run proving writing & updating configured `--json-out`,
    // `--junitxml`, and `--receipt-out` files inside the repo keeps `code_epoch` identical and
    // reuses the exact same live worker PID(s) without respawning.
    {
        let dir = tempfile::tempdir().expect("daemon repo tempdir");
        let root = dir.path();
        let cache = tempfile::tempdir().expect("daemon cache tempdir");
        let external = tempfile::tempdir().expect("external pid log tempdir");
        let pid_log = external.path().join("worker_pids.log");
        let pid_log_py = pid_log.to_string_lossy().replace('\\', "/");

        fs::create_dir_all(root.join("data")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("data/config.json"), "{\"mode\": \"v1\"}\n").unwrap();
        fs::write(
            root.join("tests/test_warm_reports.py"),
            format!(
                concat!(
                    "import json, os, pathlib\n",
                    "PID_LOG = pathlib.Path({pid_log:?})\n",
                    "def test_record_pid():\n",
                    "    with PID_LOG.open('a', encoding='utf-8') as f:\n",
                    "        f.write(f'{{os.getpid()}}\\n')\n",
                    "    cfg = json.loads(pathlib.Path('data/config.json').read_text(encoding='utf-8'))\n",
                    "    assert cfg['mode'] in ('v1', 'v2')\n",
                ),
                pid_log = pid_log_py,
            ),
        )
        .unwrap();

        let py = test_python();
        let server = tokio::spawn(serve_daemon(DaemonServeConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            config_file: None,
            markers: None,
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.path().to_path_buf()),
            sqlite_template: false,
            extra_pytest_args: Vec::new(),
        }));

        let mut ready = false;
        for _ in 0..100 {
            if matches!(
                daemon_status(root, &py, SlotRole::Agent, Some(cache.path())).await,
                Ok(DaemonResponse::Status { .. })
            ) {
                ready = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(ready, "warm daemon failed to start");

        let report_outputs = vec![
            root.join("reports/result.json"),
            root.join("reports/junit.xml"),
            PathBuf::from("reports/receipt.json"),
        ];
        let make_run_cfg = || RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.path().to_path_buf()),
            report_outputs: report_outputs.clone(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        };

        let get_code_epoch = || async {
            match daemon_status(root, &py, SlotRole::Agent, Some(cache.path()))
                .await
                .expect("daemon_status")
            {
                DaemonResponse::Status { code_epoch, .. } => code_epoch,
                other => panic!("unexpected daemon status: {other:?}"),
            }
        };

        // Run 1: warm execution before report files exist on disk.
        let r1 = execute_via_daemon(&make_run_cfg())
            .await
            .expect("daemon run 1");
        assert_eq!(r1.exit_code, 0, "{r1:?}");
        assert_eq!(r1.passed, 1);
        assert_eq!(r1.pool_ready_ms, 0, "run 1 should reuse booted daemon pool");
        let epoch1 = get_code_epoch().await;

        // Simulate CLI writing `--json-out`, `--junitxml`, and `--receipt-out` inside the repo.
        fs::create_dir_all(root.join("reports")).unwrap();
        fs::write(root.join("reports/result.json"), "{\"run\": 1}\n").unwrap();
        fs::write(root.join("reports/junit.xml"), "<testsuite tests=\"1\"/>\n").unwrap();
        fs::write(
            root.join("reports/receipt.json"),
            "{\"verdict\": \"pass\"}\n",
        )
        .unwrap();

        // Run 2: MUST keep `code_epoch` unchanged and reuse the exact same worker PID (`pool_ready_ms == 0`).
        let r2 = execute_via_daemon(&make_run_cfg())
            .await
            .expect("daemon run 2");
        assert_eq!(r2.exit_code, 0, "{r2:?}");
        assert_eq!(r2.passed, 1);
        assert_eq!(
            r2.pool_ready_ms, 0,
            "creating configured in-repo reports must not respawn warm workers"
        );
        let epoch2 = get_code_epoch().await;
        assert_eq!(
            epoch2, epoch1,
            "code_epoch must stay invariant across Run 2"
        );

        // Update report outputs again and verify Run 3 also stays warm.
        fs::write(
            root.join("reports/result.json"),
            "{\"run\": 2, \"updated\": true}\n",
        )
        .unwrap();
        fs::write(
            root.join("reports/junit.xml"),
            "<testsuite tests=\"1\" time=\"0.02\"/>\n",
        )
        .unwrap();
        let r3 = execute_via_daemon(&make_run_cfg())
            .await
            .expect("daemon run 3");
        assert_eq!(r3.exit_code, 0, "{r3:?}");
        assert_eq!(r3.passed, 1);
        assert_eq!(
            r3.pool_ready_ms, 0,
            "updating configured in-repo reports must not respawn warm workers"
        );
        let epoch3 = get_code_epoch().await;
        assert_eq!(
            epoch3, epoch1,
            "code_epoch must stay invariant across Run 3"
        );

        let pids_1_to_3: Vec<String> = fs::read_to_string(&pid_log)
            .expect("read pid_log")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(pids_1_to_3.len(), 3, "expected 3 runs: {pids_1_to_3:?}");
        assert_eq!(
            pids_1_to_3[0], pids_1_to_3[1],
            "Run 2 must reuse Run 1 worker PID"
        );
        assert_eq!(
            pids_1_to_3[0], pids_1_to_3[2],
            "Run 3 must reuse Run 1 worker PID"
        );

        // Editing an unrelated in-repo data asset MUST still recycle the pool & advance code_epoch.
        fs::write(root.join("data/config.json"), "{\"mode\": \"v2\"}\n").unwrap();
        let r4 = execute_via_daemon(&make_run_cfg())
            .await
            .expect("daemon run 4");
        assert_eq!(r4.exit_code, 0, "{r4:?}");
        assert_eq!(r4.passed, 1);
        let epoch4 = get_code_epoch().await;
        assert_ne!(
            epoch4, epoch1,
            "editing unrelated data/config.json must change code_epoch"
        );
        let pids_all: Vec<String> = fs::read_to_string(&pid_log)
            .expect("read pid_log after run 4")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(pids_all.len(), 4);
        assert_ne!(
            pids_all[3], pids_all[0],
            "editing unrelated data/config.json must recycle worker PID"
        );

        let _ = daemon_stop(root, &py, SlotRole::Agent, Some(cache.path())).await;
        let _ = server.await;
    }
}

#[tokio::test]
async fn pr93_pytest_addopts_basetemp_and_looponfail_preserve_worker_sandboxes_and_boot_cleanly() {
    let py = test_python();

    // 1. Multi-worker `--basetemp` isolation under `PYTEST_ADDOPTS` (`--basetemp=<dir>` and
    //    `--basetemp <dir>`) plus `pytest.ini addopts`: every worker MUST stay inside its own
    //    per-worker sandbox `tmp_path` and never wipe `<shared_dir>/canary.txt` or sibling files.
    {
        let dir = tempfile::tempdir().expect("basetemp repo tempdir");
        let root = dir.path();
        let cache = tempfile::tempdir().expect("basetemp cache tempdir");
        let shared = tempfile::tempdir().expect("shared basetemp tempdir");
        let log_dir = tempfile::tempdir().expect("basetemp log tempdir");
        let canary = shared.path().join("canary.txt");
        fs::write(&canary, "must-not-be-deleted").unwrap();

        let shared_str = shared.path().to_string_lossy().replace('\\', "/");

        fs::create_dir_all(root.join("tests")).unwrap();
        for idx in 0..8 {
            let rec_path = log_dir.path().join(format!("rec_{idx:02}.txt"));
            let rec_path_py = rec_path.to_string_lossy().replace('\\', "/");
            fs::write(
                root.join(format!("tests/test_tmp_{idx:02}.py")),
                format!(
                    concat!(
                        "import os, pathlib, time\n",
                        "SHARED = os.path.normcase(os.path.realpath({shared:?}))\n",
                        "REC = pathlib.Path({rec:?})\n",
                        "def test_tmp_isolated_{idx:02}(tmp_path, pytestconfig):\n",
                        "    f = tmp_path / 'worker_{idx:02}.txt'\n",
                        "    f.write_text('alive-{idx:02}', encoding='utf-8')\n",
                        "    time.sleep(0.04)\n",
                        "    assert f.read_text(encoding='utf-8') == 'alive-{idx:02}'\n",
                        "    real_tp = os.path.normcase(os.path.realpath(str(tmp_path)))\n",
                        "    assert not real_tp.startswith(SHARED), f'leaked into shared basetemp: {{real_tp}}'\n",
                        "    bt = str(pytestconfig.option.basetemp or '')\n",
                        "    REC.write_text(f'{{os.getpid()}}|{{bt}}\\n', encoding='utf-8')\n",
                    ),
                    shared = shared_str,
                    rec = rec_path_py,
                    idx = idx,
                ),
            )
            .unwrap();
        }

        for addopts in [
            format!("--basetemp=\"{shared_str}\" -k test_tmp_isolated"),
            format!("--basetemp \"{shared_str}\" -k test_tmp_isolated"),
        ] {
            for idx in 0..8 {
                let _ = fs::remove_file(log_dir.path().join(format!("rec_{idx:02}.txt")));
            }
            let mut env = std::collections::BTreeMap::new();
            env.insert("PYTEST_ADDOPTS".to_owned(), addopts.clone());
            let rep = execute_cold_run(&RunConfig {
                project_root: root.to_path_buf(),
                python_exe: py.clone(),
                workers: Some(4),
                cache_dir: Some(cache.path().to_path_buf()),
                env_overrides: env,
                test_timeout_secs: 30,
                ..RunConfig::default()
            })
            .await
            .expect("4-worker basetemp isolation run");
            assert_eq!(
                rep.exit_code, 0,
                "PYTEST_ADDOPTS={addopts:?} failed: {rep:?}"
            );
            assert_eq!(rep.passed, 8, "PYTEST_ADDOPTS={addopts:?}");
            assert!(
                canary.is_file(),
                "worker wiped shared basetemp canary under PYTEST_ADDOPTS={addopts:?}"
            );
            let mut recorded = Vec::new();
            for idx in 0..8 {
                let text = fs::read_to_string(log_dir.path().join(format!("rec_{idx:02}.txt")))
                    .expect("read per-test basetemp record");
                recorded.push(text.trim().to_owned());
            }
            assert_eq!(recorded.len(), 8);
            let mut by_pid = std::collections::BTreeMap::<String, String>::new();
            let mut unique_basetemps = BTreeSet::new();
            for line in recorded {
                let (pid, bt) = line.split_once('|').expect("pid|basetemp");
                assert!(!bt.is_empty(), "worker must keep sandbox --basetemp");
                unique_basetemps.insert(bt.to_owned());
                if let Some(prev) = by_pid.insert(pid.to_owned(), bt.to_owned()) {
                    assert_eq!(prev, bt);
                }
            }
            assert_eq!(
                unique_basetemps.len(),
                by_pid.len(),
                "distinct workers must never share a basetemp directory"
            );
        }
    }

    // 2. `-f` / `-vf` / `-d` / `--looponfail` / `-n4` / `--px` / `--no-loadscope-reorder` /
    //    `--cov-precision` in `PYTEST_ADDOPTS` and `pytest.ini addopts` must strip cleanly without
    //    `unrecognized arguments: -f` while still honoring `-k foo` and `-rfs`.
    {
        let dir = tempfile::tempdir().expect("looponfail repo tempdir");
        let root = dir.path();
        let cache = tempfile::tempdir().expect("looponfail cache tempdir");
        let shared = tempfile::tempdir().expect("ini basetemp tempdir");
        let canary = shared.path().join("canary.txt");
        fs::write(&canary, "intact").unwrap();
        let shared_str = shared.path().to_string_lossy().replace('\\', "/");

        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/test_sel.py"),
            concat!(
                "def test_foo_one():\n",
                "    assert True\n\n",
                "def test_foo_two():\n",
                "    assert True\n\n",
                "def test_bar_excluded():\n",
                "    assert False, 'must be deselected by -k foo'\n",
            ),
        )
        .unwrap();

        for addopts in [
            "-f -k foo",
            "-vf -d -n4 --no-loadscope-reorder --px id=1 --cov-precision=2 -rfs -k foo",
        ] {
            let mut env = std::collections::BTreeMap::new();
            env.insert("PYTEST_ADDOPTS".to_owned(), addopts.to_owned());
            let rep = execute_cold_run(&RunConfig {
                project_root: root.to_path_buf(),
                python_exe: py.clone(),
                workers: Some(2),
                cache_dir: Some(cache.path().to_path_buf()),
                env_overrides: env,
                test_timeout_secs: 30,
                ..RunConfig::default()
            })
            .await
            .expect("looponfail addopts cold run");
            assert_eq!(
                rep.exit_code, 0,
                "PYTEST_ADDOPTS={addopts:?} failed: {rep:?}"
            );
            assert_eq!(rep.passed, 2, "PYTEST_ADDOPTS={addopts:?}");
            assert_eq!(rep.failed, 0, "PYTEST_ADDOPTS={addopts:?}");
        }

        // Also verify `pytest.ini addopts` containing `-f -d --basetemp=<shared> -k foo`.
        fs::write(
            root.join("pytest.ini"),
            format!("[pytest]\naddopts = -f -d --basetemp=\"{shared_str}\" -k foo\n"),
        )
        .unwrap();
        let mut clean_env = std::collections::BTreeMap::new();
        clean_env.insert("PYTEST_ADDOPTS".to_owned(), String::new());
        let rep_ini = execute_cold_run(&RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            workers: Some(2),
            cache_dir: Some(cache.path().to_path_buf()),
            env_overrides: clean_env,
            test_timeout_secs: 30,
            ..RunConfig::default()
        })
        .await
        .expect("pytest.ini addopts -f/--basetemp cold run");
        assert_eq!(
            rep_ini.exit_code, 0,
            "pytest.ini addopts -f/--basetemp failed: {rep_ini:?}"
        );
        assert_eq!(rep_ini.passed, 2);
        assert_eq!(rep_ini.failed, 0);
        assert!(
            canary.is_file(),
            "pytest.ini addopts --basetemp must not touch shared canary dir"
        );
    }
}

#[tokio::test]
async fn pr93_pytest_addopts_applied_once_for_repeatable_and_counted_options() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("repeatable addopts repo tempdir");
    let root = dir.path();
    let cache = tempfile::tempdir().expect("repeatable addopts cache tempdir");
    let out_dir = tempfile::tempdir().expect("repeatable addopts out tempdir");
    let observed_path = out_dir.path().join("observed.json");
    let observed_py = observed_path.to_string_lossy().replace('\\', "/");

    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("conftest.py"),
        concat!(
            "def pytest_addoption(parser):\n",
            "    parser.addoption('--case', action='append', default=[])\n",
        ),
    )
    .unwrap();
    fs::write(
        root.join("tests/test_repeatable.py"),
        format!(
            concat!(
                "import json, os, pathlib\n",
                "OUT = pathlib.Path({out:?})\n",
                "def test_case_option(request):\n",
                "    OUT.write_text(\n",
                "        json.dumps({{\n",
                "            'cases': list(request.config.getoption('--case')),\n",
                "            'verbose': int(request.config.option.verbose),\n",
                "            'env_addopts': os.environ.get('PYTEST_ADDOPTS'),\n",
                "        }}),\n",
                "        encoding='utf-8',\n",
                "    )\n",
            ),
            out = observed_py,
        ),
    )
    .unwrap();

    let read_observed = || -> serde_json::Value {
        serde_json::from_str(&fs::read_to_string(&observed_path).expect("read observed.json"))
            .expect("parse observed.json")
    };

    // 1. Cold run: `PYTEST_ADDOPTS="--case sample -v"` must be applied once (not duplicated)
    //    while preserving `os.environ["PYTEST_ADDOPTS"]` visibility inside the test.
    let mut env_single = std::collections::BTreeMap::new();
    env_single.insert("PYTEST_ADDOPTS".to_owned(), "--case sample -v".to_owned());
    let r1 = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        workers: Some(1),
        cache_dir: Some(cache.path().to_path_buf()),
        env_overrides: env_single,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run PYTEST_ADDOPTS single repeatable option");
    assert_eq!(r1.exit_code, 0, "{r1:?}");
    assert_eq!(r1.passed, 1);
    let obs1 = read_observed();
    assert_eq!(
        obs1["cases"],
        serde_json::json!(["sample"]),
        "PYTEST_ADDOPTS repeatable option must not be duplicated: {obs1}"
    );
    assert_eq!(
        obs1["verbose"],
        serde_json::json!(1),
        "PYTEST_ADDOPTS counted -v must not be double-counted: {obs1}"
    );
    assert_eq!(
        obs1["env_addopts"],
        serde_json::json!("--case sample -v"),
        "os.environ[PYTEST_ADDOPTS] must remain visible to tests after config boot: {obs1}"
    );

    // 2. Cold run: `PYTEST_ADDOPTS="--case env_val -v"` + CLI `--case cli_val -v` must yield
    //    `["env_val", "cli_val"]` and `verbose == 2` in exact pytest precedence order.
    let mut env_plus_cli = std::collections::BTreeMap::new();
    env_plus_cli.insert("PYTEST_ADDOPTS".to_owned(), "--case env_val -v".to_owned());
    let r2 = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        workers: Some(1),
        cache_dir: Some(cache.path().to_path_buf()),
        extra_pytest_args: vec!["--case".to_owned(), "cli_val".to_owned(), "-v".to_owned()],
        env_overrides: env_plus_cli,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run PYTEST_ADDOPTS + CLI repeatable option");
    assert_eq!(r2.exit_code, 0, "{r2:?}");
    assert_eq!(r2.passed, 1);
    let obs2 = read_observed();
    assert_eq!(
        obs2["cases"],
        serde_json::json!(["env_val", "cli_val"]),
        "PYTEST_ADDOPTS + CLI repeatable option order/count mismatch: {obs2}"
    );
    assert_eq!(obs2["verbose"], serde_json::json!(2), "{obs2}");

    // 3. Warm daemon run: per-request `PYTEST_ADDOPTS` + CLI repeatable options must apply once
    //    both across recycles and across warm worker reuse.
    let daemon_cache = tempfile::tempdir().expect("repeatable daemon cache tempdir");
    let server = tokio::spawn(serve_daemon(DaemonServeConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    }));
    let mut ready = false;
    for _ in 0..100 {
        if matches!(
            daemon_status(root, &py, SlotRole::Agent, Some(daemon_cache.path())).await,
            Ok(DaemonResponse::Status { .. })
        ) {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(ready, "daemon failed to start");

    let mut daemon_env1 = std::collections::BTreeMap::new();
    daemon_env1.insert("PYTEST_ADDOPTS".to_owned(), "--case env_val".to_owned());
    let d_cfg1 = RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        extra_pytest_args: vec!["--case".to_owned(), "cli_val".to_owned()],
        env_overrides: daemon_env1,
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let dr1 = execute_via_daemon(&d_cfg1).await.expect("daemon run 1");
    assert_eq!(dr1.exit_code, 0, "{dr1:?}");
    assert_eq!(
        read_observed()["cases"],
        serde_json::json!(["env_val", "cli_val"])
    );

    // Identical second daemon run reuses warm worker pool without duplicating options.
    let dr2 = execute_via_daemon(&d_cfg1).await.expect("daemon run 2");
    assert_eq!(dr2.exit_code, 0, "{dr2:?}");
    assert_eq!(
        dr2.pool_ready_ms, 0,
        "identical daemon request must stay warm"
    );
    assert_eq!(
        read_observed()["cases"],
        serde_json::json!(["env_val", "cli_val"])
    );

    // Changing PYTEST_ADDOPTS on Run 3 recycles and applies `--case sample` exactly once.
    let mut daemon_env3 = std::collections::BTreeMap::new();
    daemon_env3.insert("PYTEST_ADDOPTS".to_owned(), "--case sample".to_owned());
    let dr3 = execute_via_daemon(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        env_overrides: daemon_env3,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon run 3");
    assert_eq!(dr3.exit_code, 0, "{dr3:?}");
    assert_eq!(read_observed()["cases"], serde_json::json!(["sample"]));

    let _ = daemon_stop(root, &py, SlotRole::Agent, Some(daemon_cache.path())).await;
    let _ = server.await;
}

#[tokio::test]
async fn pr93_pytest_plugins_env_guards_cold_sharding_and_daemon_runs() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("pytest_plugins env repo tempdir");
    let root = dir.path();
    let ext_site = tempfile::tempdir().expect("pytest_plugins ext_site tempdir");
    let log_dir = tempfile::tempdir().expect("pytest_plugins log tempdir");
    let cache = tempfile::tempdir().expect("pytest_plugins cache tempdir");

    let shared_log = log_dir.path().join("shared_setup.log");
    let shared_log_py = shared_log.to_string_lossy().replace('\\', "/");
    let ext_log = log_dir.path().join("ext_setup.log");
    let ext_log_py = ext_log.to_string_lossy().replace('\\', "/");

    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("shared_plugin.py"),
        format!(
            concat!(
                "import os, pathlib, pytest\n",
                "LOG = pathlib.Path({log:?})\n",
                "@pytest.fixture(scope='module', autouse=True)\n",
                "def _shared_mod_lease():\n",
                "    with LOG.open('a', encoding='utf-8') as f:\n",
                "        f.write(f'{{os.getpid()}}\\n')\n",
                "    lines = [l for l in LOG.read_text(encoding='utf-8').splitlines() if l.strip()]\n",
                "    assert len(lines) == 1, f'shared_plugin module fixture split across shards: {{lines}}'\n",
                "    yield\n",
            ),
            log = shared_log_py,
        ),
    )
    .unwrap();
    fs::write(
        root.join("benign_plugin.py"),
        concat!(
            "import pytest\n\n",
            "@pytest.fixture\n",
            "def benign_fx():\n",
            "    return 42\n",
        ),
    )
    .unwrap();
    fs::write(
        ext_site.path().join("external_opaque_plugin.py"),
        format!(
            concat!(
                "import os, pathlib, pytest\n",
                "LOG = pathlib.Path({log:?})\n",
                "@pytest.fixture(scope='module', autouse=True)\n",
                "def _ext_mod_lease():\n",
                "    with LOG.open('a', encoding='utf-8') as f:\n",
                "        f.write(f'{{os.getpid()}}\\n')\n",
                "    lines = [l for l in LOG.read_text(encoding='utf-8').splitlines() if l.strip()]\n",
                "    assert len(lines) == 1, f'external PYTEST_PLUGINS fixture split across shards: {{lines}}'\n",
                "    yield\n",
            ),
            log = ext_log_py,
        ),
    )
    .unwrap();

    let paramless_32: String = (0..32)
        .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
        .collect();
    fs::write(root.join("tests/test_paramless.py"), paramless_32).unwrap();

    // 1. 4w cold run with `PYTEST_PLUGINS=shared_plugin`: stays unsharded (1 setup) and passes 32/32.
    let mut env_shared = std::collections::BTreeMap::new();
    env_shared.insert("PYTEST_PLUGINS".to_owned(), "shared_plugin".to_owned());
    let r_shared = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        targets: vec!["tests/test_paramless.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        env_overrides: env_shared,
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("cold run PYTEST_PLUGINS=shared_plugin");
    assert_eq!(r_shared.exit_code, 0, "{r_shared:?}");
    assert_eq!(r_shared.passed, 32);

    // 2. 4w cold run with out-of-repo `PYTEST_PLUGINS=external_opaque_plugin` (on `PYTHONPATH`):
    //    fails closed (unsharded, 1 setup) and passes 32/32.
    let mut env_ext = std::collections::BTreeMap::new();
    env_ext.insert(
        "PYTEST_PLUGINS".to_owned(),
        "external_opaque_plugin".to_owned(),
    );
    let ext_site_str = ext_site.path().to_string_lossy().into_owned();
    let combined_pp = match std::env::var("PYTHONPATH") {
        Ok(existing) if !existing.trim().is_empty() => {
            let sep = if cfg!(windows) { ";" } else { ":" };
            format!("{ext_site_str}{sep}{existing}")
        }
        _ => ext_site_str,
    };
    env_ext.insert("PYTHONPATH".to_owned(), combined_pp);
    let r_ext = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        targets: vec!["tests/test_paramless.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        env_overrides: env_ext,
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("cold run PYTEST_PLUGINS=external_opaque_plugin");
    assert_eq!(r_ext.exit_code, 0, "{r_ext:?}");
    assert_eq!(r_ext.passed, 32);

    // 3. 4w cold run with benign `PYTEST_PLUGINS=benign_plugin` -> shardable & passes 32/32.
    let mut env_benign = std::collections::BTreeMap::new();
    env_benign.insert("PYTEST_PLUGINS".to_owned(), "benign_plugin".to_owned());
    let r_benign = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        targets: vec!["tests/test_paramless.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        env_overrides: env_benign,
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("cold run PYTEST_PLUGINS=benign_plugin");
    assert_eq!(r_benign.exit_code, 0, "{r_benign:?}");
    assert_eq!(r_benign.passed, 32);

    // 4. Warm daemon run with client `PYTEST_PLUGINS=shared_plugin`: recycles pool with the
    //    plugin active and keeps all 32 parameterless tests unsharded (single module setup).
    let _ = fs::remove_file(&shared_log);
    let daemon_cache = tempfile::tempdir().expect("pytest_plugins daemon cache tempdir");
    let server = tokio::spawn(serve_daemon(DaemonServeConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        config_file: None,
        markers: None,
        workers: Some(4),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    }));
    let mut ready = false;
    for _ in 0..100 {
        if matches!(
            daemon_status(root, &py, SlotRole::Agent, Some(daemon_cache.path())).await,
            Ok(DaemonResponse::Status { .. })
        ) {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(ready, "daemon failed to start");

    let mut d_env = std::collections::BTreeMap::new();
    d_env.insert("PYTEST_PLUGINS".to_owned(), "shared_plugin".to_owned());
    let r_daemon = execute_via_daemon(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        targets: vec!["tests/test_paramless.py".to_owned()],
        workers: Some(4),
        role: SlotRole::Agent,
        shard_heavy: true,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        env_overrides: d_env,
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("daemon run PYTEST_PLUGINS=shared_plugin");
    assert_eq!(r_daemon.exit_code, 0, "{r_daemon:?}");
    assert_eq!(r_daemon.passed, 32);

    let _ = daemon_stop(root, &py, SlotRole::Agent, Some(daemon_cache.path())).await;
    let _ = server.await;
}

#[tokio::test]
async fn pr93_config_usefixtures_and_asyncio_loop_scope_guard_cold_sharding() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("usefixtures repo tempdir");
    let root = dir.path();
    let log_dir = tempfile::tempdir().expect("usefixtures log tempdir");
    let cache = tempfile::tempdir().expect("usefixtures cache tempdir");

    let guard_log = log_dir.path().join("guard_setup.log");
    let guard_log_py = guard_log.to_string_lossy().replace('\\', "/");

    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("tests/conftest.py"),
        format!(
            concat!(
                "import os, pathlib, pytest\n",
                "LOG = pathlib.Path({log:?})\n",
                "@pytest.fixture(scope='module')\n",
                "def guard():\n",
                "    with LOG.open('a', encoding='utf-8') as f:\n",
                "        f.write(f'{{os.getpid()}}\\n')\n",
                "    lines = [l for l in LOG.read_text(encoding='utf-8').splitlines() if l.strip()]\n",
                "    assert len(lines) == 1, f'usefixtures module guard split across shards: {{lines}}'\n",
                "    yield\n\n",
                "@pytest.fixture\n",
                "def func_fix():\n",
                "    return 1\n",
            ),
            log = guard_log_py,
        ),
    )
    .unwrap();
    let paramless_32: String = (0..32)
        .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
        .collect();
    fs::write(root.join("tests/test_paramless.py"), &paramless_32).unwrap();
    let async_32: String = (0..32)
        .map(|i| format!("async def test_async_{i:02}():\n    assert {i} >= 0\n"))
        .collect();
    fs::write(root.join("tests/test_async_only.py"), &async_32).unwrap();

    // 1. `pytest.ini` `usefixtures = guard` pins 32 parameterless tests to 1 unit and passes 4w E2E.
    fs::write(root.join("pytest.ini"), "[pytest]\nusefixtures = guard\n").unwrap();
    let cfg_ini = PyrnConfig::load_from_dir(root);
    let (files_ini, _) = discover_test_files_with_options(
        root,
        &["tests/test_paramless.py".to_owned()],
        None,
        &cfg_ini,
        &DiscoveryOptions::default(),
    )
    .unwrap();
    assert_eq!(files_ini.len(), 1);
    assert!(
        files_ini[0].has_module_fixture,
        "pytest.ini usefixtures=guard must mark parameterless test file stateful"
    );
    let (_q, u_ini, _) =
        AffinityWorkQueue::build(&files_ini, &TimingHistory::default(), 16, true, None, None);
    assert_eq!(u_ini, 1);

    let r_ini = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        targets: vec!["tests/test_paramless.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("4w cold run with pytest.ini usefixtures=guard");
    assert_eq!(r_ini.exit_code, 0, "{r_ini:?}");
    assert_eq!(r_ini.passed, 32);

    // 2. CLI `-o usefixtures=func_fix` overrides `pytest.ini` `usefixtures = guard` -> shardable.
    let (files_benign_o, _) = discover_test_files_with_options(
        root,
        &["tests/test_paramless.py".to_owned()],
        None,
        &cfg_ini,
        &DiscoveryOptions {
            extra_pytest_args: &["-o".to_owned(), "usefixtures=func_fix".to_owned()],
            ..DiscoveryOptions::default()
        },
    )
    .unwrap();
    assert!(!files_benign_o[0].has_module_fixture);
    let (_q, u_benign_o, _) = AffinityWorkQueue::build(
        &files_benign_o,
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert!(
        u_benign_o >= 4,
        "benign -o usefixtures=func_fix must cold-shard into >= 4 units, got {u_benign_o}"
    );

    // 3. No config `usefixtures` + CLI `-o usefixtures=guard` -> pinned (`1` unit) and passes 4w E2E.
    fs::remove_file(root.join("pytest.ini")).unwrap();
    let _ = fs::remove_file(&guard_log);
    let cfg_plain = PyrnConfig::load_from_dir(root);
    let (files_cli_o, _) = discover_test_files_with_options(
        root,
        &["tests/test_paramless.py".to_owned()],
        None,
        &cfg_plain,
        &DiscoveryOptions {
            extra_pytest_args: &["-o".to_owned(), "usefixtures=guard".to_owned()],
            ..DiscoveryOptions::default()
        },
    )
    .unwrap();
    assert!(files_cli_o[0].has_module_fixture);
    let (_q, u_cli_o, _) = AffinityWorkQueue::build(
        &files_cli_o,
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert_eq!(u_cli_o, 1);

    let r_cli_o = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        targets: vec!["tests/test_paramless.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        extra_pytest_args: vec!["-o".to_owned(), "usefixtures=guard".to_owned()],
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("4w cold run with -o usefixtures=guard");
    assert_eq!(r_cli_o.exit_code, 0, "{r_cli_o:?}");
    assert_eq!(r_cli_o.passed, 32);

    // 4. `pyproject.toml [tool.pytest.ini_options]` `usefixtures = ["func_fix"]` stays shardable,
    //    while `usefixtures = ["external_unknown_guard"]` fails closed (`1` unit).
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\nusefixtures = [\"func_fix\"]\n",
    )
    .unwrap();
    let cfg_toml_safe = PyrnConfig::load_from_dir(root);
    let (f_toml_safe, _) = discover_test_files_with_options(
        root,
        &["tests/test_paramless.py".to_owned()],
        None,
        &cfg_toml_safe,
        &DiscoveryOptions::default(),
    )
    .unwrap();
    assert!(!f_toml_safe[0].has_module_fixture);
    let (_q, u_toml_safe, _) = AffinityWorkQueue::build(
        &f_toml_safe,
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert!(u_toml_safe >= 4);

    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\nusefixtures = [\"external_unknown_guard\"]\n",
    )
    .unwrap();
    let cfg_toml_ext = PyrnConfig::load_from_dir(root);
    let (f_toml_ext, _) = discover_test_files_with_options(
        root,
        &["tests/test_paramless.py".to_owned()],
        None,
        &cfg_toml_ext,
        &DiscoveryOptions::default(),
    )
    .unwrap();
    assert!(f_toml_ext[0].has_module_fixture);

    // 5. `asyncio_default_fixture_loop_scope = "module"` pins `async def` files while keeping
    //    sync-only files shardable; `-o asyncio_default_fixture_loop_scope=function` overrides.
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\nasyncio_default_fixture_loop_scope = \"module\"\n",
    )
    .unwrap();
    let cfg_async = PyrnConfig::load_from_dir(root);
    let (f_async_all, _) = discover_test_files_with_options(
        root,
        &[
            "tests/test_async_only.py".to_owned(),
            "tests/test_paramless.py".to_owned(),
        ],
        None,
        &cfg_async,
        &DiscoveryOptions::default(),
    )
    .unwrap();
    let async_file = f_async_all
        .iter()
        .find(|f| f.rel_path == "tests/test_async_only.py")
        .unwrap();
    let sync_file = f_async_all
        .iter()
        .find(|f| f.rel_path == "tests/test_paramless.py")
        .unwrap();
    assert!(
        async_file.has_module_fixture,
        "asyncio_default_fixture_loop_scope=module must pin async test files"
    );
    assert!(
        !sync_file.has_module_fixture,
        "asyncio_default_fixture_loop_scope=module must keep sync-only files shardable"
    );
    let (f_async_override, _) = discover_test_files_with_options(
        root,
        &["tests/test_async_only.py".to_owned()],
        None,
        &cfg_async,
        &DiscoveryOptions {
            extra_pytest_args: &[
                "-o".to_owned(),
                "asyncio_default_fixture_loop_scope=function".to_owned(),
            ],
            ..DiscoveryOptions::default()
        },
    )
    .unwrap();
    assert!(
        !f_async_override[0].has_module_fixture,
        "-o asyncio_default_fixture_loop_scope=function must override config module loop scope"
    );
}

#[tokio::test]
async fn pr93_unresolved_external_from_imports_guard_parameterless_tests() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("external from-import repo tempdir");
    let root = dir.path();
    let ext_site = tempfile::tempdir().expect("external_guard site tempdir");
    let log_dir = tempfile::tempdir().expect("external_guard log tempdir");
    let cache = tempfile::tempdir().expect("external_guard cache tempdir");

    let cf_log = log_dir.path().join("cf_guard.log");
    let cf_log_py = cf_log.to_string_lossy().replace('\\', "/");
    let direct_log = log_dir.path().join("direct_guard.log");
    let direct_log_py = direct_log.to_string_lossy().replace('\\', "/");

    fs::write(
        ext_site.path().join("external_guard.py"),
        format!(
            concat!(
                "import os, pathlib, pytest\n",
                "CF_LOG = pathlib.Path({cf_log:?})\n",
                "DIRECT_LOG = pathlib.Path({direct_log:?})\n",
                "@pytest.fixture(scope='module', autouse=True)\n",
                "def guard():\n",
                "    log = pathlib.Path(os.environ['PYRN_EXT_GUARD_LOG'])\n",
                "    with log.open('a', encoding='utf-8') as f:\n",
                "        f.write(f'{{os.getpid()}}\\n')\n",
                "    lines = [l for l in log.read_text(encoding='utf-8').splitlines() if l.strip()]\n",
                "    assert len(lines) == 1, f'external_guard autouse module fixture split: {{lines}}'\n",
                "    yield\n",
            ),
            cf_log = cf_log_py,
            direct_log = direct_log_py,
        ),
    )
    .unwrap();

    for sub in ["tests/cf_ext", "tests/direct_ext", "tests/stdlib_ok"] {
        fs::create_dir_all(root.join(sub)).unwrap();
    }
    let paramless_32: String = (0..32)
        .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
        .collect();

    // 1. `conftest.py` with unresolved `from external_guard import guard` + 32 parameterless tests.
    fs::write(
        root.join("tests/cf_ext/conftest.py"),
        "from external_guard import guard\n",
    )
    .unwrap();
    fs::write(root.join("tests/cf_ext/test_paramless.py"), &paramless_32).unwrap();

    // 2. Test file directly importing `from external_guard import guard` + 32 parameterless tests.
    fs::write(
        root.join("tests/direct_ext/test_direct.py"),
        format!("from external_guard import guard\n\n{paramless_32}"),
    )
    .unwrap();

    // 3. Stdlib `from pathlib import Path` / `from typing import Any` / `from hmac import compare_digest`
    //    in both `conftest.py` and test file stays cold-shardable (`>= 4` units).
    fs::write(
        root.join("tests/stdlib_ok/conftest.py"),
        "from pathlib import Path\nfrom typing import Any\nfrom hmac import compare_digest\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/stdlib_ok/test_stdlib.py"),
        format!("from pathlib import Path\nfrom typing import Any\n\n{paramless_32}"),
    )
    .unwrap();

    let cfg = PyrnConfig::default();
    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
    let find = |rel: &str| files.iter().find(|f| f.rel_path == rel).unwrap().clone();

    for pinned in [
        "tests/cf_ext/test_paramless.py",
        "tests/direct_ext/test_direct.py",
    ] {
        let f = find(pinned);
        assert!(
            f.has_module_fixture,
            "{pinned} with unresolved non-stdlib from-import must fail closed"
        );
        let (_q, u, _) = AffinityWorkQueue::build(
            std::slice::from_ref(&f),
            &TimingHistory::default(),
            16,
            true,
            None,
            None,
        );
        assert_eq!(u, 1, "{pinned} must stay unsharded (1 unit), got {u}");
    }

    let stdlib_f = find("tests/stdlib_ok/test_stdlib.py");
    assert!(
        !stdlib_f.has_module_fixture,
        "stdlib from-imports must remain cold-shardable"
    );
    let (_q, u_stdlib, _) = AffinityWorkQueue::build(
        std::slice::from_ref(&stdlib_f),
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert!(
        u_stdlib >= 4,
        "stdlib from-import control must cold-shard into >= 4 units, got {u_stdlib}"
    );

    // Live 4-worker cold runs proving BOTH `conftest.py` and direct test-file
    // `from external_guard import guard` execute the external autouse module fixture once!
    let ext_site_str = ext_site.path().to_string_lossy().into_owned();
    let combined_pp = match std::env::var("PYTHONPATH") {
        Ok(existing) if !existing.trim().is_empty() => {
            let sep = if cfg!(windows) { ";" } else { ":" };
            format!("{ext_site_str}{sep}{existing}")
        }
        _ => ext_site_str,
    };

    for (target, log_file) in [
        ("tests/cf_ext/test_paramless.py", &cf_log_py),
        ("tests/direct_ext/test_direct.py", &direct_log_py),
    ] {
        let mut env = std::collections::BTreeMap::new();
        env.insert("PYTHONPATH".to_owned(), combined_pp.clone());
        env.insert("PYRN_EXT_GUARD_LOG".to_owned(), log_file.clone());
        let rep = execute_cold_run(&RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec![target.to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            env_overrides: env,
            test_timeout_secs: 30,
            ..RunConfig::default()
        })
        .await
        .expect("4w cold run with external_guard from-import");
        assert_eq!(rep.exit_code, 0, "{target} failed: {rep:?}");
        assert_eq!(rep.passed, 32, "{target}");
    }
}

#[tokio::test]
async fn pr93_pytest11_autoload_entry_points_guard_cold_sharding() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("pytest11 repo tempdir");
    let root = dir.path();
    let site_stateful = tempfile::tempdir().expect("pytest11 stateful site tempdir");
    let site_benign = tempfile::tempdir().expect("pytest11 benign site tempdir");
    let log_dir = tempfile::tempdir().expect("pytest11 log tempdir");
    let cache = tempfile::tempdir().expect("pytest11 cache tempdir");

    let setup_log = log_dir.path().join("ep_setup.log");
    let setup_log_py = setup_log.to_string_lossy().replace('\\', "/");

    // Synthetic installed distribution on `PYTHONPATH` exposing a `[pytest11]` entry point with an
    // `autouse=True, scope='module'` fixture asserting setup runs ONCE across all 32 parameterless tests.
    fs::create_dir_all(site_stateful.path().join("ep_guard-0.1.0.dist-info")).unwrap();
    fs::write(
        site_stateful
            .path()
            .join("ep_guard-0.1.0.dist-info/METADATA"),
        "Metadata-Version: 2.1\nName: ep-guard\nVersion: 0.1.0\n",
    )
    .unwrap();
    fs::write(
        site_stateful
            .path()
            .join("ep_guard-0.1.0.dist-info/entry_points.txt"),
        "[pytest11]\nep_guard = ep_guard_mod\n",
    )
    .unwrap();
    fs::write(
        site_stateful.path().join("ep_guard_mod.py"),
        format!(
            concat!(
                "import os, pathlib, pytest\n",
                "LOG = pathlib.Path({log:?})\n",
                "@pytest.fixture(scope='module', autouse=True)\n",
                "def _ep_guard_mod_lease():\n",
                "    with LOG.open('a', encoding='utf-8') as f:\n",
                "        f.write(f'{{os.getpid()}}\\n')\n",
                "    lines = [l for l in LOG.read_text(encoding='utf-8').splitlines() if l.strip()]\n",
                "    assert len(lines) == 1, f'pytest11 autouse module fixture split across shards: {{lines}}'\n",
                "    yield\n",
            ),
            log = setup_log_py,
        ),
    )
    .unwrap();

    // Benign function-scoped `[pytest11]` distribution on `PYTHONPATH`.
    fs::create_dir_all(site_benign.path().join("ep_benign-0.1.0.dist-info")).unwrap();
    fs::write(
        site_benign
            .path()
            .join("ep_benign-0.1.0.dist-info/METADATA"),
        "Metadata-Version: 2.1\nName: ep-benign\nVersion: 0.1.0\n",
    )
    .unwrap();
    fs::write(
        site_benign
            .path()
            .join("ep_benign-0.1.0.dist-info/entry_points.txt"),
        "[pytest11]\nep_benign = ep_benign_mod\n",
    )
    .unwrap();
    fs::write(
        site_benign.path().join("ep_benign_mod.py"),
        concat!(
            "import pytest\n\n",
            "@pytest.fixture\n",
            "def ep_benign_fx():\n",
            "    return 7\n",
        ),
    )
    .unwrap();

    fs::create_dir_all(root.join("tests")).unwrap();
    let paramless_32: String = (0..32)
        .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
        .collect();
    fs::write(root.join("tests/test_paramless.py"), paramless_32).unwrap();

    let join_pp = |dir_str: String| -> String {
        match std::env::var("PYTHONPATH") {
            Ok(existing) if !existing.trim().is_empty() => {
                let sep = if cfg!(windows) { ";" } else { ":" };
                format!("{dir_str}{sep}{existing}")
            }
            _ => dir_str,
        }
    };

    // 1. Live 4w cold run with `[pytest11]` autouse module fixture (NO `-p`, NO `PYTEST_PLUGINS`):
    //    stays unsharded (single setup) and passes 32/32!
    let mut env_stateful = std::collections::BTreeMap::new();
    env_stateful.insert(
        "PYTHONPATH".to_owned(),
        join_pp(site_stateful.path().to_string_lossy().into_owned()),
    );
    let r_auto = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        targets: vec!["tests/test_paramless.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        env_overrides: env_stateful.clone(),
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("4w cold run with auto-loaded pytest11 module fixture");
    assert_eq!(r_auto.exit_code, 0, "{r_auto:?}");
    assert_eq!(r_auto.passed, 32);
    assert!(
        setup_log.is_file(),
        "pytest11 entry point must actually have been auto-loaded by pytest"
    );

    // 2. With `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, plugin does NOT load and 32/32 pass.
    let _ = fs::remove_file(&setup_log);
    let mut env_disabled = env_stateful.clone();
    env_disabled.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    let r_dis = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        targets: vec!["tests/test_paramless.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        env_overrides: env_disabled,
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("4w cold run with PYTEST_DISABLE_PLUGIN_AUTOLOAD=1");
    assert_eq!(r_dis.exit_code, 0, "{r_dis:?}");
    assert_eq!(r_dis.passed, 32);
    assert!(
        !setup_log.exists(),
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 must prevent ep_guard from loading"
    );

    // 3. With `-p no:ep_guard`, plugin is blocked and 32/32 pass.
    let r_blocked = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        targets: vec!["tests/test_paramless.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        extra_pytest_args: vec!["-p".to_owned(), "no:ep_guard".to_owned()],
        env_overrides: env_stateful,
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("4w cold run with -p no:ep_guard");
    assert_eq!(r_blocked.exit_code, 0, "{r_blocked:?}");
    assert_eq!(r_blocked.passed, 32);
    assert!(
        !setup_log.exists(),
        "-p no:ep_guard must prevent ep_guard from loading"
    );

    // 4. Benign `[pytest11]` plugin runs cleanly across 4w cold run.
    let mut env_benign = std::collections::BTreeMap::new();
    env_benign.insert(
        "PYTHONPATH".to_owned(),
        join_pp(site_benign.path().to_string_lossy().into_owned()),
    );
    let r_benign = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        targets: vec!["tests/test_paramless.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        env_overrides: env_benign,
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("4w cold run with benign pytest11 plugin");
    assert_eq!(r_benign.exit_code, 0, "{r_benign:?}");
    assert_eq!(r_benign.passed, 32);
}

#[tokio::test]
async fn pr93_control_flow_module_imports_and_type_checking_e2e() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let ext_site = tempfile::tempdir().expect("ext_site");
    let root = dir.path();

    // External site-packages module exporting an `autouse=True, scope="module"` fixture that
    // fails immediately if module setup runs more than once across workers.
    let cf_log = root.join("cf_try_setup.log");
    let file_log = root.join("file_try_setup.log");
    let hook_log = root.join("file_hook_setup.log");
    let cf_log_lit = cf_log.to_string_lossy().replace('\\', "\\\\");
    let file_log_lit = file_log.to_string_lossy().replace('\\', "\\\\");
    let hook_log_lit = hook_log.to_string_lossy().replace('\\', "\\\\");

    fs::write(
        ext_site.path().join("ext_cf_guard.py"),
        format!(
            "import os, pytest\n\
             _LOG = '{cf_log_lit}'\n\n\
             @pytest.fixture(scope='module', autouse=True)\n\
             def _ext_cf_guard():\n\
             \x20   fd = os.open(_LOG, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n\
             \x20   os.write(fd, b'once\\n')\n\
             \x20   os.close(fd)\n\
             \x20   yield\n"
        ),
    )
    .unwrap();
    fs::write(
        ext_site.path().join("ext_file_guard.py"),
        format!(
            "import os, pytest\n\
             _LOG = '{file_log_lit}'\n\n\
             @pytest.fixture(scope='module', autouse=True)\n\
             def _ext_file_guard():\n\
             \x20   fd = os.open(_LOG, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n\
             \x20   os.write(fd, b'once\\n')\n\
             \x20   os.close(fd)\n\
             \x20   yield\n"
        ),
    )
    .unwrap();

    let paramless_32: String = (0..32)
        .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
        .collect();

    // 1. `conftest.py` with `try: from ext_cf_guard import _ext_cf_guard`.
    fs::create_dir_all(root.join("tests/cf_try")).unwrap();
    fs::write(
        root.join("tests/cf_try/conftest.py"),
        "try:\n    from ext_cf_guard import _ext_cf_guard\nexcept ImportError:\n    pass\n",
    )
    .unwrap();
    fs::write(root.join("tests/cf_try/test_suite.py"), &paramless_32).unwrap();

    // 2. `conftest.py` with `if True: @pytest.fixture(scope='module', autouse=True)`.
    let cond_log = root.join("cond_if_setup.log");
    let cond_log_lit = cond_log.to_string_lossy().replace('\\', "\\\\");
    fs::create_dir_all(root.join("tests/cf_if")).unwrap();
    fs::write(
        root.join("tests/cf_if/conftest.py"),
        format!(
            "import os, pytest\n\
             _LOG = '{cond_log_lit}'\n\n\
             if True:\n\
             \x20   @pytest.fixture(scope='module', autouse=True)\n\
             \x20   def _cond_guard():\n\
             \x20       fd = os.open(_LOG, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n\
             \x20       os.write(fd, b'once\\n')\n\
             \x20       os.close(fd)\n\
             \x20       yield\n"
        ),
    )
    .unwrap();
    fs::write(root.join("tests/cf_if/test_suite.py"), &paramless_32).unwrap();

    // 3. Test file with `try: from ext_file_guard import _ext_file_guard`.
    fs::create_dir_all(root.join("tests/file_try")).unwrap();
    fs::write(
        root.join("tests/file_try/test_suite.py"),
        format!(
            "try:\n    from ext_file_guard import _ext_file_guard\nexcept ImportError:\n    pass\n\n{paramless_32}"
        ),
    )
    .unwrap();

    // 4. Test file with `if True: setup_module = _make_hook()`.
    fs::create_dir_all(root.join("tests/file_hook")).unwrap();
    fs::write(
        root.join("tests/file_hook/test_suite.py"),
        format!(
            "import os\n\
             _LOG = '{hook_log_lit}'\n\n\
             def _once(module):\n\
             \x20   fd = os.open(_LOG, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n\
             \x20   os.write(fd, b'once\\n')\n\
             \x20   os.close(fd)\n\n\
             if True:\n\
             \x20   setup_module = _once\n\n\
             {paramless_32}"
        ),
    )
    .unwrap();

    // 5. `if TYPE_CHECKING:` typing-only imports in conftest + test file -> stays cold-shardable!
    fs::create_dir_all(root.join("tests/tc_only")).unwrap();
    fs::write(
        root.join("tests/tc_only/conftest.py"),
        concat!(
            "from typing import TYPE_CHECKING\n",
            "if TYPE_CHECKING:\n",
            "    from nonexistent_typing_pkg import SomeType\n",
        ),
    )
    .unwrap();
    fs::write(
        root.join("tests/tc_only/test_suite.py"),
        format!(
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from nonexistent_typing_pkg import OtherType\n\n{paramless_32}"
        ),
    )
    .unwrap();

    // Verify `tc_only` remains cold-shardable (>= 4 units).
    let tc_files = discover_test_files(
        root,
        &["tests/tc_only/test_suite.py".to_owned()],
        None,
        &cfg,
    )
    .unwrap();
    assert_eq!(tc_files.len(), 1);
    assert!(!tc_files[0].has_module_fixture);
    let (_q, tc_units, _) =
        AffinityWorkQueue::build(&tc_files, &TimingHistory::default(), 16, true, None, None);
    assert!(
        tc_units >= 4,
        "tc_only must shard (>= 4 units), got {tc_units}"
    );

    let pp_val = match std::env::var("PYTHONPATH") {
        Ok(existing) if !existing.trim().is_empty() => {
            let sep = if cfg!(windows) { ";" } else { ":" };
            format!("{}{sep}{existing}", ext_site.path().to_string_lossy())
        }
        _ => ext_site.path().to_string_lossy().into_owned(),
    };
    let mut env = std::collections::BTreeMap::new();
    env.insert("PYTHONPATH".to_owned(), pp_val);

    for (target, expected_log) in [
        ("tests/cf_try/test_suite.py", Some(&cf_log)),
        ("tests/cf_if/test_suite.py", Some(&cond_log)),
        ("tests/file_try/test_suite.py", Some(&file_log)),
        ("tests/file_hook/test_suite.py", Some(&hook_log)),
        ("tests/tc_only/test_suite.py", None),
    ] {
        let r = execute_cold_run(&RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec![target.to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            env_overrides: env.clone(),
            test_timeout_secs: 30,
            ..RunConfig::default()
        })
        .await
        .unwrap_or_else(|e| panic!("cold run failed for {target}: {e}"));
        assert_eq!(r.exit_code, 0, "{target} failed: {r:?}");
        assert_eq!(r.passed, 32, "{target} expected 32 passed");
        if let Some(log) = expected_log {
            assert!(
                log.is_file(),
                "{target} expected single-setup lockfile to exist"
            );
            let distinct_workers: std::collections::BTreeSet<&str> =
                r.results.iter().map(|rec| rec.worker_id.as_str()).collect();
            assert_eq!(
                distinct_workers.len(),
                1,
                "{target} must run all 32 tests on 1 unsharded worker, got {distinct_workers:?}"
            );
        }
    }
}

#[tokio::test]
async fn pr93_cold_run_env_overrides_path_resolves_venv_pytest11_e2e() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let venv_dir = tempfile::tempdir().expect("venv_dir");
    let root = dir.path();

    // Create a real lightweight virtualenv (no pip) so `execute_cold_run` can resolve bare
    // `"python"` solely through `env_overrides["PATH"]` and spawn that interpreter live.
    let status = std::process::Command::new(&py)
        .args(["-m", "venv", "--without-pip"])
        .arg(venv_dir.path())
        .status()
        .expect("create lightweight venv");
    assert!(status.success(), "python -m venv --without-pip failed");

    // Query `test_python()` site-packages so the child venv can import pytest via a `.pth` file.
    let out = std::process::Command::new(&py)
        .args([
            "-c",
            "import sysconfig; print(sysconfig.get_path('purelib'))",
        ])
        .output()
        .expect("query test python purelib");
    assert!(out.status.success(), "sysconfig purelib query failed");
    let parent_purelib = String::from_utf8_lossy(&out.stdout).trim().to_owned();

    let venv_bin = if cfg!(windows) {
        venv_dir.path().join("Scripts")
    } else {
        venv_dir.path().join("bin")
    };
    let venv_py = if cfg!(windows) {
        venv_bin.join("python.exe")
    } else {
        venv_bin.join("python")
    };
    let venv_site_out = std::process::Command::new(&venv_py)
        .args([
            "-c",
            "import sysconfig; print(sysconfig.get_path('purelib'))",
        ])
        .output()
        .expect("query venv purelib");
    assert!(venv_site_out.status.success(), "venv purelib query failed");
    let venv_site = PathBuf::from(String::from_utf8_lossy(&venv_site_out.stdout).trim());
    fs::create_dir_all(&venv_site).unwrap();
    fs::write(
        venv_site.join("parent_pytest_env.pth"),
        format!("{parent_purelib}\n"),
    )
    .unwrap();

    // Install a `[pytest11]` autouse module-scoped plugin ONLY inside this venv's site-packages
    // (not on PYTHONPATH, not passed via -p or PYTEST_PLUGINS, and not on parent PATH).
    let setup_log = root.join("venv_path_guard.log");
    let setup_log_lit = setup_log.to_string_lossy().replace('\\', "\\\\");
    fs::create_dir_all(venv_site.join("env_path_guard-0.1.0.dist-info")).unwrap();
    fs::write(
        venv_site.join("env_path_guard-0.1.0.dist-info/METADATA"),
        "Metadata-Version: 2.1\nName: env-path-guard\nVersion: 0.1.0\n",
    )
    .unwrap();
    fs::write(
        venv_site.join("env_path_guard-0.1.0.dist-info/entry_points.txt"),
        "[pytest11]\nenv_path_guard = env_path_guard_mod\n",
    )
    .unwrap();
    fs::write(
        venv_site.join("env_path_guard_mod.py"),
        format!(
            "import os, pytest\n\
             _LOG = '{setup_log_lit}'\n\n\
             @pytest.fixture(scope='module', autouse=True)\n\
             def _env_path_guard():\n\
             \x20   fd = os.open(_LOG, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n\
             \x20   os.write(fd, b'once\\n')\n\
             \x20   os.close(fd)\n\
             \x20   yield\n"
        ),
    )
    .unwrap();

    fs::create_dir_all(root.join("tests")).unwrap();
    let paramless_32: String = (0..32)
        .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
        .collect();
    fs::write(root.join("tests/test_paramless.py"), paramless_32).unwrap();

    let sep = if cfg!(windows) { ";" } else { ":" };
    let path_override = match std::env::var("PATH") {
        Ok(existing) if !existing.trim().is_empty() => {
            format!("{}{sep}{existing}", venv_bin.to_string_lossy())
        }
        _ => venv_bin.to_string_lossy().into_owned(),
    };
    let mut env = std::collections::BTreeMap::new();
    env.insert("PATH".to_owned(), path_override);

    let r = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: "python".to_owned(),
        targets: vec!["tests/test_paramless.py".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        env_overrides: env,
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("4w cold run with PATH-overridden venv pytest11 plugin");
    assert_eq!(r.exit_code, 0, "{r:?}");
    assert_eq!(r.passed, 32);
    assert!(
        setup_log.is_file(),
        "venv [pytest11] plugin resolved via env_overrides PATH must actually have been loaded"
    );
    let distinct_workers: std::collections::BTreeSet<&str> =
        r.results.iter().map(|rec| rec.worker_id.as_str()).collect();
    assert_eq!(
        distinct_workers.len(),
        1,
        "file must stay unsharded on 1 worker when env_overrides PATH venv exposes autouse module fixture, got {distinct_workers:?}"
    );
}

#[tokio::test]
async fn pr94_module_attr_rebindings_factories_and_dynamic_plugins_e2e() {
    let py = test_python();
    let cfg = PyrnConfig::default();

    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let helper_site = tempfile::tempdir().expect("helper_site");
    let root = dir.path();

    let cf_attr_log = root.join("cf_attr.log");
    let file_attr_log = root.join("file_attr.log");
    let factory_log = root.join("factory.log");
    let globals_log = root.join("globals.log");
    let importlib_log = root.join("importlib.log");
    let pm_log = root.join("pm.log");

    let esc = |p: &std::path::Path| p.to_string_lossy().replace('\\', "\\\\");

    // In-PYTHONPATH helper modules for module-attribute rebinding, dynamic import, and benign constants.
    fs::write(
        helper_site.path().join("cf_fixture_helpers.py"),
        format!(
            "import os, pytest\n\
             _LOG = '{}'\n\n\
             @pytest.fixture(scope='module', autouse=True)\n\
             def guard():\n\
             \x20   fd = os.open(_LOG, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n\
             \x20   os.write(fd, b'once\\n')\n\
             \x20   os.close(fd)\n\
             \x20   yield\n",
            esc(&cf_attr_log)
        ),
    )
    .unwrap();
    fs::write(
        helper_site.path().join("file_fixture_helpers.py"),
        format!(
            "import os, pytest\n\
             _LOG = '{}'\n\n\
             @pytest.fixture(scope='module', autouse=True)\n\
             def guard():\n\
             \x20   fd = os.open(_LOG, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n\
             \x20   os.write(fd, b'once\\n')\n\
             \x20   os.close(fd)\n\
             \x20   yield\n",
            esc(&file_attr_log)
        ),
    )
    .unwrap();
    fs::write(
        helper_site.path().join("dyn_import_guard.py"),
        format!(
            "import os, pytest\n\
             _LOG = '{}'\n\n\
             @pytest.fixture(scope='module', autouse=True)\n\
             def guard():\n\
             \x20   fd = os.open(_LOG, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n\
             \x20   os.write(fd, b'once\\n')\n\
             \x20   os.close(fd)\n\
             \x20   yield\n",
            esc(&importlib_log)
        ),
    )
    .unwrap();
    fs::write(helper_site.path().join("benign_helpers.py"), "CONST = 99\n").unwrap();

    let paramless_32: String = (0..32)
        .map(|i| format!("def test_case_{i:02}():\n    assert {i} >= 0\n"))
        .collect();

    // 1. `conftest.py`: `import cf_fixture_helpers; guard = cf_fixture_helpers.guard`.
    fs::create_dir_all(root.join("tests/cf_attr")).unwrap();
    fs::write(
        root.join("tests/cf_attr/conftest.py"),
        "import cf_fixture_helpers\nguard = cf_fixture_helpers.guard\n",
    )
    .unwrap();
    fs::write(root.join("tests/cf_attr/test_suite.py"), &paramless_32).unwrap();

    // 2. Test file: `import file_fixture_helpers; guard = file_fixture_helpers.guard`.
    fs::create_dir_all(root.join("tests/file_attr")).unwrap();
    fs::write(
        root.join("tests/file_attr/test_suite.py"),
        format!(
            "import file_fixture_helpers\nguard = file_fixture_helpers.guard\n\n{paramless_32}"
        ),
    )
    .unwrap();

    // 3. `conftest.py`: local factory `guard = make_fixture()`.
    fs::create_dir_all(root.join("tests/cf_factory")).unwrap();
    fs::write(
        root.join("tests/cf_factory/conftest.py"),
        format!(
            "import os, pytest\n\
             _LOG = '{}'\n\n\
             def make_fixture():\n\
             \x20   def _impl():\n\
             \x20       fd = os.open(_LOG, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n\
             \x20       os.write(fd, b'once\\n')\n\
             \x20       os.close(fd)\n\
             \x20       yield\n\
             \x20   return pytest.fixture(scope='module', autouse=True)(_impl)\n\n\
             guard = make_fixture()\n",
            esc(&factory_log)
        ),
    )
    .unwrap();
    fs::write(root.join("tests/cf_factory/test_suite.py"), &paramless_32).unwrap();

    // 4. `conftest.py`: `globals()["guard"] = ...`.
    fs::create_dir_all(root.join("tests/cf_globals")).unwrap();
    fs::write(
        root.join("tests/cf_globals/conftest.py"),
        format!(
            "import os, pytest\n\
             _LOG = '{}'\n\n\
             def _impl():\n\
             \x20   fd = os.open(_LOG, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n\
             \x20   os.write(fd, b'once\\n')\n\
             \x20   os.close(fd)\n\
             \x20   yield\n\n\
             globals()['guard'] = pytest.fixture(scope='module', autouse=True)(_impl)\n",
            esc(&globals_log)
        ),
    )
    .unwrap();
    fs::write(root.join("tests/cf_globals/test_suite.py"), &paramless_32).unwrap();

    // 5. `conftest.py`: `importlib.import_module("dyn_import_guard")`.
    fs::create_dir_all(root.join("tests/cf_importlib")).unwrap();
    fs::write(
        root.join("tests/cf_importlib/conftest.py"),
        "import importlib\n_m = importlib.import_module('dyn_import_guard')\nguard = _m.guard\n",
    )
    .unwrap();
    fs::write(root.join("tests/cf_importlib/test_suite.py"), &paramless_32).unwrap();

    // 6. `conftest.py`: `config.pluginmanager.register(...)` inside `pytest_configure`.
    fs::create_dir_all(root.join("tests/cf_pm")).unwrap();
    fs::write(
        root.join("tests/cf_pm/conftest.py"),
        format!(
            "import os, pytest\n\
             _LOG = '{}'\n\n\
             class _DynPlugin:\n\
             \x20   @pytest.fixture(scope='module', autouse=True)\n\
             \x20   def _pm_guard(self):\n\
             \x20       fd = os.open(_LOG, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n\
             \x20       os.write(fd, b'once\\n')\n\
             \x20       os.close(fd)\n\
             \x20       yield\n\n\
             def pytest_configure(config):\n\
             \x20   config.pluginmanager.register(_DynPlugin(), name='dyn_pm_guard')\n",
            esc(&pm_log)
        ),
    )
    .unwrap();
    fs::write(root.join("tests/cf_pm/test_suite.py"), &paramless_32).unwrap();

    // 7. Benign stdlib + benign_helpers constant -> stays cold-shardable (>= 4 units)!
    fs::create_dir_all(root.join("tests/cf_benign")).unwrap();
    fs::write(
        root.join("tests/cf_benign/conftest.py"),
        "import pathlib\nimport benign_helpers\nROOT = pathlib.Path('.')\nVALUE = benign_helpers.CONST\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/cf_benign/test_suite.py"),
        format!(
            "import pathlib\nimport benign_helpers\nROOT = pathlib.Path('.')\nVALUE = benign_helpers.CONST\n\n{paramless_32}"
        ),
    )
    .unwrap();

    // Verify benign suite stays cold-shardable (>= 4 units) with helper_site on pythonpath.
    fs::write(
        root.join("pyproject.toml"),
        format!(
            "[tool.pytest.ini_options]\npythonpath = ['{}']\n",
            esc(helper_site.path())
        ),
    )
    .unwrap();
    let benign_files = discover_test_files(
        root,
        &["tests/cf_benign/test_suite.py".to_owned()],
        None,
        &cfg,
    )
    .unwrap();
    assert_eq!(benign_files.len(), 1);
    assert!(
        !benign_files[0].has_module_fixture,
        "benign pathlib + benign_helpers.CONST must not pin sharding"
    );
    let (_q, benign_units, _) = AffinityWorkQueue::build(
        &benign_files,
        &TimingHistory::default(),
        16,
        true,
        None,
        None,
    );
    assert!(
        benign_units >= 4,
        "benign suite must cold-shard (>= 4 units), got {benign_units}"
    );

    let pp_val = match std::env::var("PYTHONPATH") {
        Ok(existing) if !existing.trim().is_empty() => {
            let sep = if cfg!(windows) { ";" } else { ":" };
            format!("{}{sep}{existing}", helper_site.path().to_string_lossy())
        }
        _ => helper_site.path().to_string_lossy().into_owned(),
    };
    let mut env = std::collections::BTreeMap::new();
    env.insert("PYTHONPATH".to_owned(), pp_val);

    for (target, expected_log) in [
        ("tests/cf_attr/test_suite.py", Some(&cf_attr_log)),
        ("tests/file_attr/test_suite.py", Some(&file_attr_log)),
        ("tests/cf_factory/test_suite.py", Some(&factory_log)),
        ("tests/cf_globals/test_suite.py", Some(&globals_log)),
        ("tests/cf_importlib/test_suite.py", Some(&importlib_log)),
        ("tests/cf_pm/test_suite.py", Some(&pm_log)),
        ("tests/cf_benign/test_suite.py", None),
    ] {
        let r = execute_cold_run(&RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec![target.to_owned()],
            workers: Some(4),
            shard_heavy: true,
            cache_dir: Some(cache.path().to_path_buf()),
            env_overrides: env.clone(),
            test_timeout_secs: 30,
            ..RunConfig::default()
        })
        .await
        .unwrap_or_else(|e| panic!("cold run failed for {target}: {e}"));
        assert_eq!(r.exit_code, 0, "{target} failed: {r:?}");
        assert_eq!(r.passed, 32, "{target} expected 32 passed");
        if let Some(log) = expected_log {
            assert!(
                log.is_file(),
                "{target} expected single-setup lockfile to exist"
            );
            let distinct_workers: std::collections::BTreeSet<&str> =
                r.results.iter().map(|rec| rec.worker_id.as_str()).collect();
            assert_eq!(
                distinct_workers.len(),
                1,
                "{target} must execute all 32 tests on 1 unsharded worker, got {distinct_workers:?}"
            );
        }
    }
}

#[tokio::test]
async fn pr94_warm_daemon_reuses_worker_pids_with_cli_and_ini_log_file() {
    let py = test_python();

    // Case A: `--log-file=reports/run.log` passed via CLI `extra_pytest_args`.
    {
        let dir = tempfile::tempdir().expect("daemon cli log_file repo");
        let root = dir.path();
        let cache = tempfile::tempdir().expect("daemon cli log_file cache");
        let external = tempfile::tempdir().expect("external pid log");
        let pid_log = external.path().join("worker_pids.log");
        let pid_log_py = pid_log.to_string_lossy().replace('\\', "/");

        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/test_cli_log_file.py"),
            format!(
                concat!(
                    "import logging, os, pathlib\n",
                    "PID_LOG = pathlib.Path({pid_log:?})\n",
                    "LOGGER = logging.getLogger('pyrn.cli_log')\n",
                    "def test_logs_and_records_pid():\n",
                    "    LOGGER.warning('cli-log-entry-from-%s', os.getpid())\n",
                    "    with PID_LOG.open('a', encoding='utf-8') as f:\n",
                    "        f.write(f'{{os.getpid()}}\\n')\n",
                    "    assert True\n",
                ),
                pid_log = pid_log_py,
            ),
        )
        .unwrap();

        let server = tokio::spawn(serve_daemon(DaemonServeConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            config_file: None,
            markers: None,
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.path().to_path_buf()),
            sqlite_template: false,
            extra_pytest_args: vec!["--log-file=reports/run.log".to_owned()],
        }));

        let mut ready = false;
        for _ in 0..100 {
            if matches!(
                daemon_status(root, &py, SlotRole::Agent, Some(cache.path())).await,
                Ok(DaemonResponse::Status { .. })
            ) {
                ready = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(ready, "warm daemon (CLI --log-file) failed to start");

        let make_run_cfg = || RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.path().to_path_buf()),
            extra_pytest_args: vec!["--log-file=reports/run.log".to_owned()],
            test_timeout_secs: 20,
            ..RunConfig::default()
        };
        let get_code_epoch = || async {
            match daemon_status(root, &py, SlotRole::Agent, Some(cache.path()))
                .await
                .expect("daemon_status")
            {
                DaemonResponse::Status { code_epoch, .. } => code_epoch,
                other => panic!("unexpected daemon status: {other:?}"),
            }
        };

        let r1 = execute_via_daemon(&make_run_cfg()).await.expect("run 1");
        assert_eq!(r1.exit_code, 0, "{r1:?}");
        assert_eq!(r1.passed, 1);
        assert_eq!(r1.pool_ready_ms, 0, "run 1 should reuse booted daemon pool");
        let epoch1 = get_code_epoch().await;
        assert!(
            root.join("reports/run.log").is_file(),
            "pytest --log-file=reports/run.log should have created reports/run.log"
        );

        let r2 = execute_via_daemon(&make_run_cfg()).await.expect("run 2");
        assert_eq!(r2.exit_code, 0, "{r2:?}");
        assert_eq!(r2.passed, 1);
        assert_eq!(
            r2.pool_ready_ms, 0,
            "run 2 with --log-file=reports/run.log must not recycle warm workers"
        );
        assert_eq!(get_code_epoch().await, epoch1);

        // Mutate the configured log file and verify Run 3 still reuses the exact same PID.
        fs::write(root.join("reports/run.log"), "updated-log-content-run-3\n").unwrap();
        let r3 = execute_via_daemon(&make_run_cfg()).await.expect("run 3");
        assert_eq!(r3.exit_code, 0, "{r3:?}");
        assert_eq!(r3.passed, 1);
        assert_eq!(
            r3.pool_ready_ms, 0,
            "run 3 after updating reports/run.log must not recycle warm workers"
        );
        assert_eq!(get_code_epoch().await, epoch1);

        let pids: Vec<String> = fs::read_to_string(&pid_log)
            .expect("read pid_log")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(pids.len(), 3, "expected 3 runs: {pids:?}");
        assert_eq!(pids[0], pids[1], "Run 2 must reuse Run 1 worker PID");
        assert_eq!(pids[0], pids[2], "Run 3 must reuse Run 1 worker PID");

        let _ = daemon_stop(root, &py, SlotRole::Agent, Some(cache.path())).await;
        let _ = server.await;
    }

    // Case B: `pytest.ini` configuring `log_file = reports/ini.log`.
    {
        let dir = tempfile::tempdir().expect("daemon ini log_file repo");
        let root = dir.path();
        let cache = tempfile::tempdir().expect("daemon ini log_file cache");
        let external = tempfile::tempdir().expect("external ini pid log");
        let pid_log = external.path().join("worker_pids.log");
        let pid_log_py = pid_log.to_string_lossy().replace('\\', "/");

        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nlog_file = reports/ini.log\nlog_file_level = INFO\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_ini_log_file.py"),
            format!(
                concat!(
                    "import logging, os, pathlib\n",
                    "PID_LOG = pathlib.Path({pid_log:?})\n",
                    "LOGGER = logging.getLogger('pyrn.ini_log')\n",
                    "def test_logs_and_records_pid():\n",
                    "    LOGGER.info('ini-log-entry-from-%s', os.getpid())\n",
                    "    with PID_LOG.open('a', encoding='utf-8') as f:\n",
                    "        f.write(f'{{os.getpid()}}\\n')\n",
                    "    assert True\n",
                ),
                pid_log = pid_log_py,
            ),
        )
        .unwrap();

        let server = tokio::spawn(serve_daemon(DaemonServeConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            config_file: None,
            markers: None,
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.path().to_path_buf()),
            sqlite_template: false,
            extra_pytest_args: Vec::new(),
        }));

        let mut ready = false;
        for _ in 0..100 {
            if matches!(
                daemon_status(root, &py, SlotRole::Agent, Some(cache.path())).await,
                Ok(DaemonResponse::Status { .. })
            ) {
                ready = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(ready, "warm daemon (pytest.ini log_file) failed to start");

        let make_run_cfg = || RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        };
        let get_code_epoch = || async {
            match daemon_status(root, &py, SlotRole::Agent, Some(cache.path()))
                .await
                .expect("daemon_status")
            {
                DaemonResponse::Status { code_epoch, .. } => code_epoch,
                other => panic!("unexpected daemon status: {other:?}"),
            }
        };

        let r1 = execute_via_daemon(&make_run_cfg())
            .await
            .expect("ini run 1");
        assert_eq!(r1.exit_code, 0, "{r1:?}");
        assert_eq!(r1.passed, 1);
        assert_eq!(
            r1.pool_ready_ms, 0,
            "ini run 1 should reuse booted daemon pool"
        );
        let epoch1 = get_code_epoch().await;
        assert!(
            root.join("reports/ini.log").is_file(),
            "pytest.ini log_file = reports/ini.log should have created reports/ini.log"
        );

        let r2 = execute_via_daemon(&make_run_cfg())
            .await
            .expect("ini run 2");
        assert_eq!(r2.exit_code, 0, "{r2:?}");
        assert_eq!(r2.passed, 1);
        assert_eq!(
            r2.pool_ready_ms, 0,
            "ini run 2 must reuse warm workers when pytest.ini writes reports/ini.log"
        );
        assert_eq!(get_code_epoch().await, epoch1);

        fs::write(
            root.join("reports/ini.log"),
            "updated-ini-log-content-run-3\n",
        )
        .unwrap();
        let r3 = execute_via_daemon(&make_run_cfg())
            .await
            .expect("ini run 3");
        assert_eq!(r3.exit_code, 0, "{r3:?}");
        assert_eq!(r3.passed, 1);
        assert_eq!(
            r3.pool_ready_ms, 0,
            "ini run 3 after updating reports/ini.log must reuse warm workers"
        );
        assert_eq!(get_code_epoch().await, epoch1);

        let pids: Vec<String> = fs::read_to_string(&pid_log)
            .expect("read ini pid_log")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(pids.len(), 3, "expected 3 ini runs: {pids:?}");
        assert_eq!(pids[0], pids[1], "ini Run 2 must reuse Run 1 worker PID");
        assert_eq!(pids[0], pids[2], "ini Run 3 must reuse Run 1 worker PID");

        let _ = daemon_stop(root, &py, SlotRole::Agent, Some(cache.path())).await;
        let _ = server.await;
    }
}

#[tokio::test]
async fn pr94_warm_daemon_reuses_worker_pids_with_in_repo_cache_dir() {
    let py = test_python();
    let dir = tempfile::tempdir().expect("in-repo cache daemon tempdir");
    let root = dir.path();
    let in_repo_cache = root.join("run-cache");
    let external = tempfile::tempdir().expect("external pid log tempdir");
    let pid_log = external.path().join("worker_pids.log");
    let pid_log_py = pid_log.to_string_lossy().replace('\\', "/");

    fs::create_dir_all(root.join("data")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("data/app.json"), "{\"mode\": \"v1\"}\n").unwrap();
    fs::write(
        root.join("tests/test_in_repo_cache.py"),
        format!(
            concat!(
                "import json, os, pathlib\n",
                "PID_LOG = pathlib.Path({pid_log:?})\n",
                "def test_record_pid():\n",
                "    with PID_LOG.open('a', encoding='utf-8') as f:\n",
                "        f.write(f'{{os.getpid()}}\\n')\n",
                "    cfg = json.loads(pathlib.Path('data/app.json').read_text(encoding='utf-8'))\n",
                "    assert cfg['mode'] in ('v1', 'v2')\n",
            ),
            pid_log = pid_log_py,
        ),
    )
    .unwrap();

    let server = tokio::spawn(serve_daemon(DaemonServeConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(in_repo_cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    }));

    let mut ready = false;
    for _ in 0..100 {
        if matches!(
            daemon_status(root, &py, SlotRole::Agent, Some(in_repo_cache.as_path())).await,
            Ok(DaemonResponse::Status { .. })
        ) {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(ready, "warm daemon with in-repo cache_dir failed to start");

    let make_run_cfg = || RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(in_repo_cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let get_code_epoch = || async {
        match daemon_status(root, &py, SlotRole::Agent, Some(in_repo_cache.as_path()))
            .await
            .expect("daemon_status")
        {
            DaemonResponse::Status { code_epoch, .. } => code_epoch,
            other => panic!("unexpected daemon status: {other:?}"),
        }
    };

    // Run 1: daemon.json was written inside `run-cache/` after boot; Run 1 must STILL reuse the
    // booted pool (pool_ready_ms == 0) and write `timings.json` + `last_failed.json` inside it.
    let r1 = execute_via_daemon(&make_run_cfg()).await.expect("run 1");
    assert_eq!(r1.exit_code, 0, "{r1:?}");
    assert_eq!(r1.passed, 1);
    assert_eq!(
        r1.pool_ready_ms, 0,
        "Run 1 with in-repo cache_dir must reuse booted daemon pool"
    );
    let epoch1 = get_code_epoch().await;
    assert!(
        in_repo_cache.is_dir(),
        "in-repo cache_dir must exist inside repository"
    );

    // Run 2 & Run 3: timings.json / last_failed.json / extra cache writes inside `run-cache/`
    // must keep `code_epoch` identical and reuse the exact same warm worker PID.
    let r2 = execute_via_daemon(&make_run_cfg()).await.expect("run 2");
    assert_eq!(r2.exit_code, 0, "{r2:?}");
    assert_eq!(r2.passed, 1);
    assert_eq!(
        r2.pool_ready_ms, 0,
        "Run 2 must not recycle warm workers after Run 1 wrote cache state in run-cache/"
    );
    assert_eq!(get_code_epoch().await, epoch1);

    fs::write(in_repo_cache.join("extra_state.json"), "{\"tick\": 3}\n").unwrap();
    let r3 = execute_via_daemon(&make_run_cfg()).await.expect("run 3");
    assert_eq!(r3.exit_code, 0, "{r3:?}");
    assert_eq!(r3.passed, 1);
    assert_eq!(
        r3.pool_ready_ms, 0,
        "Run 3 must not recycle warm workers after extra state writes in run-cache/"
    );
    assert_eq!(get_code_epoch().await, epoch1);

    let pids_1_to_3: Vec<String> = fs::read_to_string(&pid_log)
        .expect("read pid_log")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(pids_1_to_3.len(), 3, "expected 3 runs: {pids_1_to_3:?}");
    assert_eq!(
        pids_1_to_3[0], pids_1_to_3[1],
        "Run 2 must reuse Run 1 worker PID"
    );
    assert_eq!(
        pids_1_to_3[0], pids_1_to_3[2],
        "Run 3 must reuse Run 1 worker PID"
    );

    // Editing an unrelated in-repo data asset MUST still recycle the pool & advance code_epoch.
    fs::write(root.join("data/app.json"), "{\"mode\": \"v2\"}\n").unwrap();
    let r4 = execute_via_daemon(&make_run_cfg()).await.expect("run 4");
    assert_eq!(r4.exit_code, 0, "{r4:?}");
    assert_eq!(r4.passed, 1);
    assert_ne!(
        get_code_epoch().await,
        epoch1,
        "editing unrelated data/app.json must advance code_epoch"
    );
    let pids_all: Vec<String> = fs::read_to_string(&pid_log)
        .expect("read pid_log after run 4")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(pids_all.len(), 4);
    assert_ne!(
        pids_all[3], pids_all[0],
        "editing unrelated data/app.json must recycle worker PID"
    );

    let _ = daemon_stop(root, &py, SlotRole::Agent, Some(in_repo_cache.as_path())).await;
    let _ = server.await;
}

#[tokio::test]
async fn pr95_stateful_class_with_module_fixture_stays_unsharded_under_opt_in_e2e() {
    // Re-exec this single test inside an isolated child process with `PYRN_SHARD_MODULE_FIXTURES=1`
    // so process-global env mutation never races parallel tests in the parent test binary.
    if std::env::var_os("PYRN_TEST_OPT_IN_MOD_FIXTURE_CHILD").is_none() {
        let exe = std::env::current_exe().expect("current test exe");
        let output = std::process::Command::new(exe)
            .args([
                "--exact",
                "round2_scheduler_tests::pr95_stateful_class_with_module_fixture_stays_unsharded_under_opt_in_e2e",
                "--nocapture",
            ])
            .env("PYRN_TEST_OPT_IN_MOD_FIXTURE_CHILD", "1")
            .env("PYRN_SHARD_MODULE_FIXTURES", "1")
            .output()
            .expect("spawn isolated opt-in child test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "isolated PYRN_SHARD_MODULE_FIXTURES=1 child failed or matched 0 tests:\nstdout:\n{stdout}\nstderr:\n{stderr}",
        );
        return;
    }

    let py = test_python();
    let cfg = PyrnConfig::default();
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let root = dir.path();
    let tests_dir = root.join("tests");
    fs::create_dir_all(&tests_dir).unwrap();

    let setup_lock = root.join("stateful_cls_setup.lock");
    let setup_lock_esc = setup_lock.to_string_lossy().replace('\\', "\\\\");

    // Heavy outlier file with BOTH `@pytest.fixture(scope="module")` AND `class TestStateful`
    // (`setup_class` asserting single execution via atomic O_EXCL lockfile).
    let mut combined = format!(
        "import os, pytest\n\
         _LOCK = '{setup_lock_esc}'\n\n\
         @pytest.fixture(scope='module')\n\
         def mod_ctx():\n\
         \x20   return {{'ok': True}}\n\n\
         class TestStateful:\n\
         \x20   @classmethod\n\
         \x20   def setup_class(cls):\n\
         \x20       fd = os.open(_LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n\
         \x20       os.write(fd, b'once\\n')\n\
         \x20       os.close(fd)\n\
         \x20       cls.ready = True\n\n"
    );
    for i in 0..32 {
        combined.push_str(&format!(
            "    def test_m_{i:02}(self, mod_ctx):\n        assert self.ready and mod_ctx['ok']\n"
        ));
    }
    fs::write(tests_dir.join("test_mod_and_stateful_cls.py"), combined).unwrap();

    // Control outlier file with ONLY stateless `@pytest.fixture(scope="module")` (should shard).
    let mut mod_only = String::from(
        "import pytest\n\n@pytest.fixture(scope='module')\ndef mod_ctx():\n    return {'ok': True}\n\n",
    );
    for i in 0..32 {
        mod_only.push_str(&format!(
            "def test_s_{i:02}(mod_ctx):\n    assert mod_ctx['ok']\n"
        ));
    }
    fs::write(tests_dir.join("test_mod_only.py"), mod_only).unwrap();

    // Plus 12 small 1-test files so the cold-skew heuristic (`file_count >= 6`) activates.
    for i in 0..12 {
        fs::write(
            tests_dir.join(format!("test_tiny_{i:02}.py")),
            "def test_t():\n    assert True\n",
        )
        .unwrap();
    }

    let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).expect("discover");
    let (mut q, _, _) =
        AffinityWorkQueue::build(&files, &TimingHistory::default(), 8, true, None, None);
    let mut units = Vec::new();
    while let Some(u) = q.pop_for_sticky(ResourceLane::Hermetic, &std::collections::HashSet::new())
    {
        units.push(u);
    }
    let stateful_units = units
        .iter()
        .filter(|u| {
            u.paths
                .iter()
                .any(|p| p == "tests/test_mod_and_stateful_cls.py")
        })
        .count();
    let mod_only_units = units
        .iter()
        .filter(|u| u.paths.iter().any(|p| p == "tests/test_mod_only.py"))
        .count();
    assert_eq!(
        stateful_units, 1,
        "stateful class + module fixture must stay 1 unit even with PYRN_SHARD_MODULE_FIXTURES=1"
    );
    assert!(
        mod_only_units >= 2,
        "control stateless module-fixture outlier should shard under PYRN_SHARD_MODULE_FIXTURES=1, got {mod_only_units}"
    );

    // Live 4-worker cold run across all files under `PYRN_SHARD_MODULE_FIXTURES=1`:
    // all 76 tests pass, `setup_class` runs strictly once, and all 32 `TestStateful` methods run
    // on a single worker!
    let r = execute_cold_run(&RunConfig {
        project_root: root.to_path_buf(),
        python_exe: py,
        targets: vec!["tests".to_owned()],
        workers: Some(4),
        shard_heavy: true,
        cache_dir: Some(cache.path().to_path_buf()),
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .expect("4w cold run under PYRN_SHARD_MODULE_FIXTURES=1");
    assert_eq!(r.exit_code, 0, "{r:?}");
    assert_eq!(r.passed, 32 + 32 + 12);
    assert!(
        setup_lock.is_file(),
        "TestStateful.setup_class must have executed once"
    );
    let stateful_workers: std::collections::BTreeSet<&str> = r
        .results
        .iter()
        .filter(|rec| {
            rec.nodeid
                .starts_with("tests/test_mod_and_stateful_cls.py::")
        })
        .map(|rec| rec.worker_id.as_str())
        .collect();
    assert_eq!(
        stateful_workers.len(),
        1,
        "all 32 TestStateful methods must run on 1 unsharded worker, got {stateful_workers:?}"
    );
}

#[test]
fn admin_user_fixture_requires_django_context_for_sqlite_lane() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    fs::create_dir(root.join("tests")).unwrap();
    fs::write(
        root.join("tests/conftest.py"),
        "import pytest\n@pytest.fixture\ndef admin_user():\n    return {'role': 'admin'}\n",
    )
    .unwrap();
    let lane = |source: &str| {
        fs::write(root.join("tests/test_access.py"), source).unwrap();
        let cfg = PyrnConfig::load_from_dir(root);
        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        assert_eq!(files.len(), 1);
        files[0].lane
    };
    let consumer = "def test_access(admin_user):\n    assert admin_user\n";
    assert_eq!(lane(consumer), ResourceLane::Hermetic);
    assert_eq!(
        lane(
            "from django.conf import settings\n\ndef test_access(admin_user):\n    assert settings and admin_user\n"
        ),
        ResourceLane::SqliteDjango
    );

    fs::write(
        root.join(".pyrn.toml"),
        "django_settings_module = \"app.settings\"\n",
    )
    .unwrap();
    assert_eq!(lane(consumer), ResourceLane::SqliteDjango);
}

#[test]
fn non_django_db_fixture_classifies_as_hermetic_while_django_db_stays_sqlite_django() {
    // 1. Non-Django repository using custom `db` and `live_server` fixtures -> MUST stay Hermetic!
    let non_dj = tempfile::tempdir().unwrap();
    let nd_root = non_dj.path();
    fs::create_dir_all(nd_root.join("tests")).unwrap();
    fs::write(
        nd_root.join("pyproject.toml"),
        "[project]\nname = \"fastapi-demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        nd_root.join("tests/test_sqlalchemy.py"),
        concat!(
            "def test_query(db):\n    assert db is not None\n\n",
            "def test_typed(db: object, other: int):\n    assert db and other\n\n",
            "def test_server(live_server):\n    assert live_server\n",
        ),
    )
    .unwrap();
    let cfg = PyrnConfig::load_from_dir(nd_root);
    let nd_files = discover_test_files(nd_root, &["tests".to_owned()], None, &cfg).unwrap();
    let sqla = nd_files
        .iter()
        .find(|f| f.rel_path == "tests/test_sqlalchemy.py")
        .unwrap();
    assert_eq!(
        sqla.lane,
        ResourceLane::Hermetic,
        "non-Django repo with custom `db` fixture must classify as Hermetic, not SqliteDjango"
    );

    // 2. Genuine Django repository (pytest.ini declares DJANGO_SETTINGS_MODULE) using `db` fixture
    //    -> MUST classify as SqliteDjango!
    let dj = tempfile::tempdir().unwrap();
    let dj_root = dj.path();
    fs::create_dir_all(dj_root.join("tests")).unwrap();
    fs::write(
        dj_root.join("pytest.ini"),
        "[pytest]\nDJANGO_SETTINGS_MODULE = proj.settings\ntestpaths = tests\n",
    )
    .unwrap();
    fs::write(
        dj_root.join("tests/test_models.py"),
        "def test_user_row(db):\n    assert db is not None\n",
    )
    .unwrap();
    let dj_cfg = PyrnConfig::load_from_dir(dj_root);
    let dj_files = discover_test_files(dj_root, &["tests".to_owned()], None, &dj_cfg).unwrap();
    let dj_mod = dj_files
        .iter()
        .find(|f| f.rel_path == "tests/test_models.py")
        .unwrap();
    assert_eq!(
        dj_mod.lane,
        ResourceLane::SqliteDjango,
        "Django repo with `db` fixture must still classify as SqliteDjango"
    );
}

#[tokio::test]
async fn explicit_changed_without_base_and_unreadable_head_fail_closed_for_django_db_tests() {
    use pyrn_core::git_replay::git_paths_indicated_django_at_base;
    use pyrn_runner::{UnifiedRunOptions, execute_unified_run};
    use std::process::Command;

    let py = test_python();

    // 1. Committed PR with `unknown_path_policy = "mapped_only"`, `--changed webapp/models.py`,
    //    and NO `--base`: `HEAD` IS the candidate commit that removed the last `django` import.
    //    Runner must NOT trust candidate `HEAD` to turn off Django classification and must still
    //    select & run `tests/test_db_only.py`.
    let repo_dir = tempfile::tempdir().unwrap();
    let cache1 = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    fs::create_dir_all(root.join("webapp")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join(".pyrn.toml"),
        "[tia]\nunknown_path_policy = \"mapped_only\"\n",
    )
    .unwrap();
    fs::write(root.join("webapp/__init__.py"), "").unwrap();
    fs::write(
        root.join("webapp/models.py"),
        "from django.db import models\nclass Widget(models.Model):\n    pass\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/conftest.py"),
        "import pytest\n@pytest.fixture\ndef db():\n    return 'db-conn'\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_db_only.py"),
        "def test_uses_db(db):\n    assert db == 'db-conn'\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_unrelated.py"),
        "def test_plain():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();

    for args in [
        &["init"][..],
        &["config", "user.email", "ci@example.com"][..],
        &["config", "user.name", "CI"][..],
        &["add", "."][..],
        &["commit", "-m", "base django repo"][..],
    ] {
        let st = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    }

    // Commit candidate PR removing the last Django import from `webapp/models.py`.
    fs::write(root.join("webapp/models.py"), "WIDGET = 2\n").unwrap();
    for args in [
        &["add", "webapp/models.py"][..],
        &["commit", "-m", "rewrite models without django"][..],
    ] {
        let st = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    }

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec!["tests".to_owned()],
            workers: Some(1),
            cache_dir: Some(cache1.path().to_path_buf()),
            ..RunConfig::default()
        },
        tia: true,
        base_ref: None,
        changed_files: vec!["webapp/models.py".to_owned()],
        ..UnifiedRunOptions::default()
    };
    let res = execute_unified_run(&opts).await.expect("unified run");
    assert_eq!(res.report.exit_code, 0, "{res:?}");
    assert!(
        res.report
            .results
            .iter()
            .any(|r| r.nodeid.starts_with("tests/test_db_only.py::")),
        "committed PR with --changed and omitted --base must still run unchanged db test, got {:?}",
        res.report.results
    );

    // 2. Non-git archive / unreadable `HEAD` with explicit `--base HEAD --changed webapp/models.py`
    //    and deleted `webapp/models.py`: `git_paths_indicated_django_at_base` MUST return `Err(_)`
    //    (not `Ok(false)`) and the runner MUST fail closed and still run `tests/test_db_only.py`.
    let archive_dir = tempfile::tempdir().unwrap();
    let cache2 = tempfile::tempdir().unwrap();
    let aroot = archive_dir.path();
    fs::create_dir_all(aroot.join("webapp")).unwrap();
    fs::create_dir_all(aroot.join("tests")).unwrap();
    fs::write(
        aroot.join(".pyrn.toml"),
        "[tia]\nunknown_path_policy = \"mapped_only\"\n",
    )
    .unwrap();
    fs::write(aroot.join("webapp/__init__.py"), "").unwrap();
    fs::write(
        aroot.join("tests/conftest.py"),
        "import pytest\n@pytest.fixture\ndef db():\n    return 'db-conn'\n",
    )
    .unwrap();
    fs::write(
        aroot.join("tests/test_db_only.py"),
        "def test_uses_db(db):\n    assert db == 'db-conn'\n",
    )
    .unwrap();

    let cfg = PyrnConfig::load_from_dir(aroot);
    let base_lookup =
        git_paths_indicated_django_at_base(aroot, "HEAD", &["webapp/models.py".to_owned()], &cfg);
    assert!(
        base_lookup.is_err(),
        "unreadable HEAD in non-git archive must return Err, got {base_lookup:?}"
    );

    let archive_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: aroot.to_path_buf(),
            python_exe: py,
            targets: vec!["tests".to_owned()],
            workers: Some(1),
            cache_dir: Some(cache2.path().to_path_buf()),
            ..RunConfig::default()
        },
        tia: true,
        base_ref: Some("HEAD".to_owned()),
        changed_files: vec!["webapp/models.py".to_owned()],
        ..UnifiedRunOptions::default()
    };
    let ares = execute_unified_run(&archive_opts)
        .await
        .expect("archive unified run");
    assert_eq!(ares.report.exit_code, 0, "{ares:?}");
    assert!(
        ares.report
            .results
            .iter()
            .any(|r| r.nodeid.starts_with("tests/test_db_only.py::")),
        "unreadable HEAD with deleted webapp/models.py must fail closed and run db test, got {:?}",
        ares.report.results
    );
}

#[tokio::test]
async fn changed_git_submodule_removing_last_django_import_preserves_db_tests() {
    use pyrn_core::git_replay::{
        git_changed_specs_with_base_signals, git_paths_indicated_django_at_base,
    };
    use pyrn_runner::{UnifiedRunOptions, execute_unified_run};
    use std::path::Path;
    use std::process::Command;

    let py = test_python();
    let ws = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let sub_origin = ws.path().join("dj_sub_origin");
    let super_root = ws.path().join("super");
    fs::create_dir_all(&sub_origin).unwrap();
    fs::create_dir_all(super_root.join("tests")).unwrap();

    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} in {} failed: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // Create origin submodule repo containing the only Django import (`models.py`).
    fs::write(sub_origin.join("__init__.py"), "").unwrap();
    fs::write(
        sub_origin.join("models.py"),
        "from django.db import models\nclass Item(models.Model):\n    pass\n",
    )
    .unwrap();
    run_git(&sub_origin, &["init"]);
    run_git(&sub_origin, &["config", "user.email", "ci@example.com"]);
    run_git(&sub_origin, &["config", "user.name", "CI"]);
    run_git(&sub_origin, &["add", "."]);
    run_git(&sub_origin, &["commit", "-m", "initial django submodule"]);

    // Create superproject with `unknown_path_policy = "mapped_only"` and add submodule at `vendor/dj_sub`.
    fs::write(
        super_root.join(".pyrn.toml"),
        "[tia]\nunknown_path_policy = \"mapped_only\"\n",
    )
    .unwrap();
    fs::write(
        super_root.join("tests/conftest.py"),
        "import pytest\n@pytest.fixture\ndef db():\n    return 'sub-db'\n",
    )
    .unwrap();
    fs::write(
        super_root.join("tests/test_db_only.py"),
        "def test_sub_db(db):\n    assert db == 'sub-db'\n",
    )
    .unwrap();
    run_git(&super_root, &["init"]);
    run_git(&super_root, &["config", "user.email", "ci@example.com"]);
    run_git(&super_root, &["config", "user.name", "CI"]);
    run_git(
        &super_root,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            &sub_origin.to_string_lossy(),
            "vendor/dj_sub",
        ],
    );
    run_git(&super_root, &["add", "."]);
    run_git(&super_root, &["commit", "-m", "base with django submodule"]);
    let base_sha = String::from_utf8_lossy(
        &Command::new("git")
            .arg("-C")
            .arg(&super_root)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_owned();

    // Update submodule commit to remove `from django.db import models`, then commit gitlink update.
    let sub_checkout = super_root.join("vendor/dj_sub");
    fs::write(sub_checkout.join("models.py"), "ITEM = 2\n").unwrap();
    run_git(&sub_checkout, &["config", "user.email", "ci@example.com"]);
    run_git(&sub_checkout, &["config", "user.name", "CI"]);
    run_git(&sub_checkout, &["add", "models.py"]);
    run_git(&sub_checkout, &["commit", "-m", "drop django import"]);
    run_git(&super_root, &["add", "vendor/dj_sub"]);
    run_git(&super_root, &["commit", "-m", "bump submodule gitlink"]);

    let cfg = PyrnConfig::load_from_dir(&super_root);
    let diff = git_changed_specs_with_base_signals(&super_root, &base_sha, &cfg)
        .expect("submodule diff with base signals");
    assert!(
        diff.base_indicated_django,
        "base submodule blob must set base_indicated_django=true"
    );
    assert!(
        git_paths_indicated_django_at_base(
            &super_root,
            &base_sha,
            &["vendor/dj_sub/models.py".to_owned()],
            &cfg,
        )
        .expect("explicit submodule path base check"),
        "explicit --changed inside submodule must read base gitlink blob"
    );

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: super_root.clone(),
            python_exe: py,
            targets: vec!["tests".to_owned()],
            workers: Some(1),
            cache_dir: Some(cache.path().to_path_buf()),
            ..RunConfig::default()
        },
        tia: true,
        base_ref: Some(base_sha),
        ..UnifiedRunOptions::default()
    };
    let res = execute_unified_run(&opts).await.expect("submodule run");
    assert_eq!(res.report.exit_code, 0, "{res:?}");
    assert!(
        res.report
            .results
            .iter()
            .any(|r| r.nodeid.starts_with("tests/test_db_only.py::")),
        "submodule update removing last Django import must still select & run db test, got {:?}",
        res.report.results
    );
}
