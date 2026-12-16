//! Native pytest session features, including inputs that cannot be result-cached.
use std::fs;
use std::process::Command;

use pyrn_runner::{RunConfig, UnifiedRunOptions, execute_cold_run, execute_unified_run};

fn project() -> Option<(tempfile::TempDir, RunConfig)> {
    let python = std::env::var("PYRN_TEST_PYTHON").unwrap_or_else(|_| "python".to_owned());
    if !Command::new(&python)
        .args(["-c", "import pytest"])
        .output()
        .is_ok_and(|p| p.status.success())
    {
        assert!(
            std::env::var_os("PYRN_TEST_PYTHON").is_none(),
            "pytest unavailable in {python}"
        );
        return None;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir_all(root.join("tests")).unwrap();
    let run = RunConfig {
        project_root: root,
        cache_dir: Some(tmp.path().join("cache")),
        python_exe: python,
        workers: Some(2),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned())].into(),
        ..RunConfig::default()
    };
    Some((tmp, run))
}

#[tokio::test]
async fn pytest_cache_is_persistent_and_mutable_even_with_result_cache() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let root = run.project_root.clone();
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ncache_dir = custom-cache\n",
    )
    .unwrap();
    let file = root.join("tests/test_cache.py");
    fs::write(
        &file,
        r#"def test_fixture(cache, pytestconfig):
    assert cache is pytestconfig.cache
    assert cache.mkdir("plugin").is_dir()
    assert cache.get("example/fixture", None) is None
    cache.set("example/fixture", 1)

def test_indirect(request):
    cache = request.config.cache
    assert cache.get("example/direct", None) is None
    cache.set("example/direct", 1)
"#,
    )
    .unwrap();
    let opts = UnifiedRunOptions {
        run: run.clone(),
        cache: true,
        ..Default::default()
    };
    let first = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(first.passed, 2, "{first:?}");
    assert!(root.join("custom-cache/v/example/fixture").is_file());
    assert!(!root.join("custom-cache/v/cache/nodeids").exists());
    let second = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!((second.tests_cached, second.failed), (0, 2), "{second:?}");

    run.extra_pytest_args.push("--cache-clear".into());
    let refused = execute_cold_run(&run).await;
    assert!(!refused.is_ok_and(|report| report.exit_code == 0));
    assert!(root.join("custom-cache/v/example/fixture").is_file());
    run.extra_pytest_args.clear();

    fs::write(
        root.join("pytest.ini"),
        "[pytest]\naddopts = -p no:cacheprovider\n",
    )
    .unwrap();
    fs::write(
        &file,
        r#"def test_disabled(request):
    assert getattr(request.config, 'cache', None) is None
    assert not request.config.pluginmanager.hasplugin('cacheprovider')
"#,
    )
    .unwrap();
    run.workers = Some(1);
    let disabled = execute_cold_run(&run).await.unwrap();
    assert_eq!(disabled.passed, 1, "{disabled:?}");
}

#[tokio::test]
async fn stepwise_uses_one_collection_and_resumes_from_the_last_failure() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let root = run.project_root.clone();
    fs::write(root.join("pytest.ini"), "[pytest]\naddopts = --sw\n").unwrap();
    for (letter, assertion) in [
        ("a", "True"),
        ("b", "Path('fixed').exists()"),
        ("c", "True"),
    ] {
        fs::write(
            root.join(format!("tests/test_{letter}.py")),
            format!(
                r#"from pathlib import Path
def test_{letter}():
    with Path('order').open('a') as f:
        f.write('{letter}')
    assert {assertion}
"#,
            ),
        )
        .unwrap();
    }
    let first = execute_unified_run(&UnifiedRunOptions {
        run: run.clone(),
        cache: true,
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(first.cas_reads_bypassed);
    let first = first.report;
    assert_eq!((first.passed, first.failed), (1, 1), "{first:?}");
    assert_eq!(fs::read_to_string(root.join("order")).unwrap(), "ab");
    fs::write(root.join("fixed"), "").unwrap();
    fs::write(root.join("pytest.ini"), "[pytest]\n").unwrap();

    // A partial run with stepwise inactive must leave the previous failure
    // intact so the next --stepwise starts at b, not at a.
    let partial = execute_cold_run(&RunConfig {
        targets: vec!["tests/test_c.py".into()],
        ..run.clone()
    })
    .await
    .unwrap();
    assert_eq!(partial.passed, 1, "{partial:?}");
    assert_eq!(fs::read_to_string(root.join("order")).unwrap(), "abc");

    run.extra_pytest_args = vec!["--stepwise".into()];
    let retry = execute_unified_run(&UnifiedRunOptions {
        run,
        cache: true,
        ..Default::default()
    })
    .await
    .unwrap()
    .report;
    assert_eq!(
        (retry.passed, retry.failed, retry.tests_cached),
        (2, 0, 0),
        "{retry:?}"
    );
    assert_eq!(fs::read_to_string(root.join("order")).unwrap(), "abcbc");
}

#[tokio::test]
async fn sibling_conftests_preserve_local_fixtures_and_session_ownership() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    run.workers = Some(1);
    let root = &run.project_root;
    fs::write(root.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        root.join("conftest.py"),
        r#"import os
import pytest

@pytest.fixture(scope="session")
def shared(pytestconfig):
    with (pytestconfig.rootpath / "setups").open("a") as f:
        print(os.getpid(), pytest.version_tuple[:2] >= (9, 2), file=f)
    return []
"#,
    )
    .unwrap();
    // Exercise real pytest scope resolution across collections, including
    // changes to its fixture indexes, without depending on their layout.
    for name in ["left", "right"] {
        let dir = root.join("tests").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("conftest.py"),
            format!("import pytest\n@pytest.fixture(autouse=True)\ndef local(shared):\n    shared.append('{name}')\n    return '{name}'\n"),
        )
        .unwrap();
        fs::write(
            dir.join(format!("test_{name}.py")),
            format!("def test_auto(shared): assert shared[-1] == '{name}'\ndef test_local(local): assert local == '{name}'\n"),
        )
        .unwrap();
    }
    let report = execute_cold_run(&run).await.unwrap();
    assert_eq!((report.exit_code, report.passed), (0, 4), "{report:?}");
    let setups = fs::read_to_string(root.join("setups")).unwrap();
    // Older fixture managers require a fresh process for sibling conftests.
    // From pytest 9.2, the same worker should handle both directories.
    let mut pids = std::collections::HashSet::new();
    for line in setups.lines() {
        let (pid, isolated) = line.split_once(' ').unwrap();
        assert!(pids.insert(pid), "duplicate session setup: {setups}");
        if isolated == "True" {
            assert_eq!(setups.lines().count(), 1, "{setups}");
        }
    }
    assert!(!pids.is_empty());
}

#[tokio::test]
async fn custom_python_and_data_collectors_registered_before_collection() {
    for registration in ["local", "pytest_plugins", "entrypoint"] {
        let Some((_tmp, mut run)) = project() else {
            return;
        };
        let root = run.project_root.clone();
        fs::write(root.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
        let hook = r#"import pytest

class Case(pytest.Item):
    def runtest(self):
        assert self.path.read_text() == "case data"

class Source(pytest.File):
    def collect(self):
        yield Case.from_parent(self, name="custom")

def pytest_collect_file(file_path, parent):
    if file_path.name.endswith(('_spec.py', '.custom')):
        return Source.from_parent(parent, path=file_path)
"#;
        if registration == "local" {
            fs::write(root.join("conftest.py"), hook).unwrap();
        } else {
            fs::write(root.join("plugin_cases.py"), hook).unwrap();
            if registration == "pytest_plugins" {
                fs::write(
                    root.join("conftest.py"),
                    "pytest_plugins = ('plugin_cases',)\n",
                )
                .unwrap();
            } else {
                let dist = root.join("demo_cases-1.dist-info");
                fs::create_dir(&dist).unwrap();
                fs::write(dist.join("METADATA"), "Name: demo-cases\nVersion: 1\n").unwrap();
                fs::write(
                    dist.join("entry_points.txt"),
                    "[pytest11]\ncustom_plugin = plugin_cases\n",
                )
                .unwrap();
                run.env_overrides.insert(
                    "PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(),
                    pyrn_runner::ENV_REMOVE_SENTINEL.into(),
                );
            }
        }
        fs::write(root.join("tests/sample_spec.py"), "case data").unwrap();
        fs::write(root.join("tests/another.custom"), "case data").unwrap();
        fs::write(
            root.join("tests/unrelated.py"),
            "raise AssertionError('never import me')",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_standard.py"),
            "def test_standard(): pass\n",
        )
        .unwrap();
        for cache in [false, true] {
            let report = execute_unified_run(&UnifiedRunOptions {
                run: run.clone(),
                cache,
                ..Default::default()
            })
            .await
            .unwrap()
            .report;
            assert_eq!(
                (report.exit_code, report.passed + report.tests_cached),
                (0, 3),
                "{registration} {cache}: {report:?}"
            );
        }
        run.targets = vec!["tests/another.custom::custom".into()];
        let selected = execute_cold_run(&run).await.unwrap();
        assert_eq!(
            (selected.exit_code, selected.passed),
            (0, 1),
            "{registration}: {selected:?}"
        );
        run.targets = vec!["tests/another.custom::missing".into()];
        // The unified runner reconciles explicit selectors with the complete
        // inventory after collection, including cached results.
        for cache in [false, true] {
            let missing = execute_unified_run(&UnifiedRunOptions {
                run: run.clone(),
                cache,
                ..Default::default()
            })
            .await
            .unwrap()
            .report;
            assert_eq!(missing.exit_code, 4, "{registration}: {missing:?}");
        }
    }
}

#[tokio::test]
async fn session_collection_hooks_see_the_complete_inventory_once() {
    for hook in ["finish", "group", "plugin_finish", "plugin_group"] {
        let Some((_tmp, mut run)) = project() else {
            return;
        };
        let root = &run.project_root;
        let source = if hook.ends_with("finish") {
            "def pytest_collection_finish(session):\n    assert len(session.items) == 3\n    assert not hasattr(session.config, 'finished')\n    session.config.finished = True\n"
        } else {
            "import pytest\ndef pytest_collection_modifyitems(items):\n    for item in items: item.add_marker(pytest.mark.xdist_group(name='shared'))\n"
        };
        if hook.starts_with("plugin") {
            run.extra_pytest_args = vec!["-p".into(), "session_plugin".into()];
            fs::write(root.join("session_plugin.py"), source).unwrap();
        } else {
            fs::write(root.join("conftest.py"), source).unwrap();
        }
        for n in 0..3 {
            fs::write(root.join(format!("tests/test_{n}.py")), "from pathlib import Path\nimport os\ndef test_it():\n    with Path(__file__).with_suffix('.pid').open('x') as f: print(os.getpid(), file=f)\n").unwrap();
        }
        let report = execute_cold_run(&run).await.unwrap();
        assert_eq!((report.exit_code, report.passed), (0, 3), "{report:?}");
        let pids: std::collections::BTreeSet<_> = (0..3)
            .map(|n| fs::read_to_string(root.join(format!("tests/test_{n}.pid"))).unwrap())
            .collect();
        assert_eq!(pids.len(), if hook.ends_with("finish") { 2 } else { 1 });
    }
}

#[tokio::test]
async fn nested_conftest_scopes_ignored_paths_fixtures_and_custom_collection() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let root = &run.project_root;
    let nested = root.join("tests/nested");
    fs::create_dir_all(&nested).unwrap();
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\nconsider_namespace_packages = true\naddopts = --import-mode=importlib\n",
    )
    .unwrap();
    fs::write(
        nested.join("conftest.py"),
        r#"import pytest

@pytest.fixture
def local():
    return 42

def pytest_ignore_collect(collection_path):
    if collection_path.name == 'test_ignored.py':
        return True

def pytest_collect_file(file_path, parent):
    if file_path.name.endswith('.spec.json'):
        (parent.config.rootpath / 'checked').touch()
        return None
"#,
    )
    .unwrap();
    fs::write(nested.join("unused.spec.json"), "{}").unwrap();
    fs::write(nested.join("test_ignored.py"), "raise AssertionError").unwrap();
    fs::write(
        nested.join("test_local.py"),
        "def test_local(local): assert local == 42\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_ignored.py"),
        "def test_outside(): pass\n",
    )
    .unwrap();
    run.workers = Some(1);
    let report = execute_cold_run(&run).await.unwrap();
    assert_eq!((report.exit_code, report.passed), (0, 2), "{report:?}");
    assert!(root.join("checked").exists());

    // A custom collector declining a directory candidate is fine. An explicit
    // target must still surface pytest's collection error.
    run.targets = vec!["tests/nested/unused.spec.json".into()];
    let explicit = execute_cold_run(&run).await.unwrap();
    assert_ne!(explicit.exit_code, 0, "{explicit:?}");
    assert!(!explicit.collection_errors.is_empty(), "{explicit:?}");
}

#[tokio::test]
async fn worker_preserves_unset_encoding_and_explicit_live_server_address() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    run.env_overrides
        .insert("PYTHONUTF8".into(), pyrn_runner::ENV_REMOVE_SENTINEL.into());
    let address = "DJANGO_LIVE_TEST_SERVER_ADDRESS";
    run.env_overrides
        .insert(address.into(), "localhost:47989".into());
    fs::write(
        run.project_root.join("tests/test_env.py"),
        r#"import os
def test_worker_environment():
    assert "PYTHONUTF8" not in os.environ
    assert os.environ["DJANGO_LIVE_TEST_SERVER_ADDRESS"] == "localhost:47989"
    assert int(os.environ["PYRN_PORT_END"]) > int(os.environ["PYRN_PORT_START"])
"#,
    )
    .unwrap();
    let mut opts = UnifiedRunOptions {
        run,
        cache: true,
        ..Default::default()
    };
    let first = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!((first.exit_code, first.passed), (0, 1), "{first:?}");
    opts.run
        .env_overrides
        .insert(address.into(), "localhost:47000".into());
    let changed = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(
        (changed.failed, changed.tests_cached),
        (1, 0),
        "{changed:?}"
    );
}

#[tokio::test]
async fn indirect_package_generator_keeps_shared_lifetime_and_ordinary_generators_parallel() {
    let Some((_tmp, run)) = project() else {
        return;
    };
    let tests = run.project_root.join("tests");
    fs::write(tests.join("__init__.py"), "").unwrap();
    for name in ["a", "b"] {
        fs::write(
            tests.join(format!("test_{name}.py")),
            "def test_resource(resource): assert resource == 42\n",
        )
        .unwrap();
    }
    let conftest = tests.join("conftest.py");
    fs::write(
        &conftest,
        r#"import pytest
from pathlib import Path

@pytest.fixture
def resource(request):
    assert request.scope == "package"
    with Path("events").open("a") as log: print("setup", file=log)
    yield request.param
    with Path("events").open("a") as log: print("teardown", file=log)

def pytest_generate_tests(metafunc):
    configure = metafunc.parametrize
    configure("resource", [42], indirect=True, scope="package")
"#,
    )
    .unwrap();
    let grouped = execute_cold_run(&run).await.unwrap();
    assert_eq!((grouped.exit_code, grouped.passed), (0, 2), "{grouped:?}");
    assert!(grouped.warnings.is_empty(), "{grouped:?}");
    let events = fs::read_to_string(run.project_root.join("events")).unwrap();
    assert_eq!(events.lines().collect::<Vec<_>>(), ["setup", "teardown"]);
    fs::write(
        &conftest,
        r#"def pytest_generate_tests(metafunc):
    if "resource" in metafunc.fixturenames:
        metafunc.parametrize("resource", [42])
"#,
    )
    .unwrap();
    let separate = execute_cold_run(&run).await.unwrap();
    assert_eq!(
        (separate.exit_code, separate.passed),
        (0, 2),
        "{separate:?}"
    );
    assert_eq!(
        separate.schedule_diagnostics.unwrap().package_grouped_files,
        0
    );
    assert_eq!(separate.workers_requested, 2);
}

#[tokio::test]
async fn opaque_late_package_setup_preserves_pytest_outcome_and_blocks_reuse() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let tests = run.project_root.join("tests");
    fs::write(tests.join("__init__.py"), "").unwrap();
    fs::write(
        tests.join("conftest.py"),
        "import pytest\n@pytest.fixture\ndef resource(request): return request.param\n",
    )
    .unwrap();
    fs::write(tests.join("test_other.py"), "def test_other(): pass\n").unwrap();
    fs::write(
        tests.join("test_late.py"),
        r#"exec('''
def pytest_generate_tests(metafunc):
    metafunc.parametrize("resource", [42], indirect=True, scope="package")
''')
def test_late(resource): assert resource == 42
"#,
    )
    .unwrap();
    run.extra_pytest_args = vec!["-W".into(), "error".into()];
    run.trace = true;
    let report = execute_cold_run(&run).await.unwrap();
    assert_eq!((report.exit_code, report.passed), (0, 2), "{report:?}");
    assert!(
        report.warnings.iter().any(|w| w
            .message
            .contains("package fixture 'resource' after scheduling")),
        "{report:?}"
    );
    assert!(
        report
            .traces
            .iter()
            .any(|trace| trace.nodeid.contains("test_late")
                && trace
                    .taint_reasons
                    .iter()
                    .any(|r| r == "dynamic:late_package_scope")),
        "{report:?}"
    );
}

#[tokio::test]
async fn explicit_encoding_and_importlib_preserve_the_callers_search_path() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let root = run.project_root.clone();
    run.env_overrides.insert("PYTHONUTF8".into(), "0".into());
    run.env_overrides
        .insert("PYTHONPATH".into(), pyrn_runner::ENV_REMOVE_SENTINEL.into());
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\naddopts = --import-mode=importlib\n",
    )
    .unwrap();
    fs::write(root.join("private_helper.py"), "x = 1\n").unwrap();
    fs::write(
        root.join("tests/test_path.py"),
        r#"import sys
from importlib.util import find_spec

def test_path(pytestconfig):
    assert sys.flags.utf8_mode == 0
    assert (find_spec("private_helper") is None) == (pytestconfig.getoption("importmode") == "importlib")
"#,
    )
    .unwrap();
    for args in [vec![], vec!["--import-mode".into(), "prepend".into()]] {
        run.extra_pytest_args = args;
        let rep = execute_cold_run(&run).await.unwrap();
        assert_eq!(rep.passed, 1, "{rep:?}");
    }
}

#[tokio::test]
async fn bracket_directories_and_dot_testpaths_collect_only_each_scheduled_file() {
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::create_dir(root.join("tests/[sub]")).unwrap();
    fs::write(root.join("pytest.ini"), "[pytest]\ntestpaths = tests .\n").unwrap();
    fs::write(
        root.join("tests/[sub]/test_one.py"),
        "def test_inside(): assert False\n",
    )
    .unwrap();
    fs::write(root.join("tests/test_two.py"), "def test_outside(): pass\n").unwrap();
    for filter in [false, true] {
        let mut opts = UnifiedRunOptions {
            run: run.clone(),
            ..Default::default()
        };
        if filter {
            opts.run.extra_pytest_args = vec!["-k".into(), "outside".into()];
        }
        let r = execute_unified_run(&opts).await.unwrap().report;
        assert_eq!(
            (r.passed, r.failed, r.exit_code),
            if filter { (1, 0, 0) } else { (1, 1, 1) },
            "{:?}",
            r.results
        );
    }
}

#[tokio::test]
async fn plugin_options_preserve_following_pytest_targets() {
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::write(root.join("conftest.py"), "def pytest_addoption(parser):\n    parser.addoption('--runslow', action='store_true')\n    parser.addoption('--reuse-db', action='store_true')\n    parser.addoption('--env', action='store', default='prod')\n").unwrap();
    fs::write(root.join("tests/__init__.py"), "").unwrap();
    fs::write(
        root.join("tests/test_one.py"),
        "def test_selected(pytestconfig): assert pytestconfig.getoption('--env') == 'prod'\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_two.py"),
        "def test_unselected(): assert False\n",
    )
    .unwrap();
    fs::write(root.join("tests/conftest.py"),
        "def pytest_addoption(parser):\n    parser.addoption('--nested-switch', action='store_true')\n    parser.addoption('--nested-value', action='store')\n").unwrap();
    for args in [
        "--nested-switch tests/test_one.py",
        "--nested-value tests tests/test_one.py",
        "--runslow tests/test_one.py",
        "--reuse-db tests/test_one.py",
        "--pyargs --env prod tests.test_one",
    ] {
        fs::write(
            root.join("pytest.ini"),
            format!("[pytest]\naddopts = {args}\n"),
        )
        .unwrap();
        let r = execute_unified_run(&UnifiedRunOptions {
            run: run.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .report;
        assert_eq!((r.exit_code, r.passed), (0, 1), "{args} {:?}", r.results);
    }
}

#[tokio::test]
async fn xdist_identities_are_session_scoped_only_for_an_enabled_distribution() {
    let Some((tmp, mut run)) = project() else {
        return;
    };
    let root = run.project_root.clone();
    let site = tmp.path().join("plugins");
    let dist = site.join("pytest_xdist-0.0.dist-info");
    fs::create_dir_all(&dist).unwrap();
    fs::create_dir_all(site.join("xdist")).unwrap();
    fs::write(dist.join("METADATA"), "Name: pytest-xdist\nVersion: 0.0\n").unwrap();
    fs::write(
        dist.join("entry_points.txt"),
        "[pytest11]\nxdist = xdist.plugin\n",
    )
    .unwrap();
    fs::write(
        site.join("xdist/__init__.py"),
        "raise AssertionError('unexpected xdist import')\n",
    )
    .unwrap();
    run.env_overrides
        .insert("PYTHONPATH".into(), site.to_string_lossy().into_owned());
    run.env_overrides.insert(
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(),
        pyrn_runner::ENV_REMOVE_SENTINEL.into(),
    );
    fs::write(
        root.join(".pyrn.toml"),
        "[runner]\nxdist_worker_id = true\n",
    )
    .unwrap();
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\nfilterwarnings = error\n",
    )
    .unwrap();
    for letter in ["a", "b"] {
        fs::write(
            root.join(format!("tests/test_{letter}.py")),
            r#"import os
from pathlib import Path
import uuid

def test_ids(worker_id, testrun_uid):
    assert worker_id == os.environ["PYTEST_XDIST_WORKER"]
    assert worker_id.startswith("gw")
    assert uuid.UUID(testrun_uid).hex == testrun_uid
    Path(Path(__file__).stem).write_text(testrun_uid)
"#,
        )
        .unwrap();
    }
    let mut previous = String::new();
    for _ in 0..2 {
        let report = execute_unified_run(&UnifiedRunOptions {
            run: run.clone(),
            cache: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .report;
        assert_eq!((report.passed, report.tests_cached), (2, 0), "{report:?}");
        let uid = fs::read_to_string(root.join("test_a")).unwrap();
        assert_eq!(uid, fs::read_to_string(root.join("test_b")).unwrap());
        assert_ne!(uid, previous);
        previous = uid;
    }
    run.extra_pytest_args = vec!["-p".into(), "no:xdist".into()];
    let disabled = execute_cold_run(&run).await.unwrap();
    assert_ne!(disabled.exit_code, 0, "{disabled:?}");
    assert!(
        format!("{:?}", disabled.results).contains("fixture 'worker_id' not found"),
        "{disabled:?}"
    );
}
