//! A collection hook must see all participants, including on a warm cache.
use std::fs;
use std::process::Command;

use pyrn_runner::{ENV_REMOVE_SENTINEL, RunConfig, UnifiedRunOptions, execute_unified_run};

fn project() -> Option<(tempfile::TempDir, RunConfig)> {
    let python = std::env::var("PYRN_TEST_PYTHON").unwrap_or_else(|_| "python".into());
    if !Command::new(&python)
        .args(["-c", "import pytest"])
        .output()
        .is_ok_and(|out| out.status.success())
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
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\nmarkers = xdist_group(name)\n",
    )
    .unwrap();
    let run = RunConfig {
        project_root: root,
        cache_dir: Some(tmp.path().join("cache")),
        python_exe: python,
        workers: Some(2),
        env_overrides: [
            ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into()),
            ("PYTEST_ADDOPTS".into(), ENV_REMOVE_SENTINEL.into()),
            ("PYTEST_PLUGINS".into(), ENV_REMOVE_SENTINEL.into()),
        ]
        .into(),
        ..RunConfig::default()
    };
    Some((tmp, run))
}

async fn assert_inventory(run: RunConfig, failed: usize) {
    let native = Command::new(&run.python_exe)
        .current_dir(&run.project_root)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .env_remove("PYTEST_ADDOPTS")
        .env_remove("PYTEST_PLUGINS")
        .args(["-B", "-m", "pytest", "-q"])
        .args(&run.targets)
        .output()
        .unwrap();
    assert_eq!(native.status.code(), Some(1), "{native:?}");
    assert!(
        String::from_utf8_lossy(&native.stdout).contains(&format!("{failed} failed, 1 passed")),
        "{native:?}"
    );
    // A cached passing sibling can change the outcome of the failed test.
    for (mode, cache) in [("ordinary", false), ("seed", true), ("warm", true)] {
        let options = UnifiedRunOptions {
            run: run.clone(),
            cache,
            ..Default::default()
        };
        let report = execute_unified_run(&options).await.unwrap().report;
        assert_eq!(
            (
                report.exit_code,
                report.failed,
                report.passed + report.tests_cached
            ),
            (1, failed, 1),
            "{mode}: {report:?}"
        );
    }
}

#[tokio::test]
async fn reexported_collection_finish_observes_the_whole_session() {
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::write(
        root.join("conftest.py"),
        "from helpers import pytest_collection_finish\n",
    )
    .unwrap();
    fs::write(
        root.join("helpers.py"),
        "def pytest_collection_finish(session): session.count = len(session.items)\n",
    )
    .unwrap();
    fs::write(root.join("tests/test_a.py"), "def test_ok(): pass\n").unwrap();
    fs::write(
        root.join("tests/test_b.py"),
        "def test_only_item(request): assert request.session.count == 1\n",
    )
    .unwrap();
    assert_inventory(run, 1).await;
}

#[tokio::test]
async fn cached_pass_cannot_remove_the_first_member_of_a_static_group() {
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::write(root.join("shared.py"), "busy = False\n").unwrap();
    for file in ["tests/test_a.py", "tests/test_b.py"] {
        fs::write(root.join(file), "import shared, pytest\n@pytest.mark.xdist_group('shared')\ndef test_claim():\n    assert not shared.busy\n    shared.busy = True\n").unwrap();
    }
    assert_inventory(run, 1).await;
}

#[tokio::test]
async fn marker_assigned_by_a_collection_helper_keeps_the_group_together() {
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::write(
        root.join("conftest.py"),
        r#"import pytest

def group(item):
    item.add_marker(pytest.mark.xdist_group(name="shared"))

def pytest_collection_modifyitems(items):
    for item in items:
        group(item)
"#,
    )
    .unwrap();
    fs::write(root.join("shared.py"), "busy = False\n").unwrap();
    for file in ["tests/test_a.py", "tests/test_b.py"] {
        fs::write(root.join(file), "import shared\ndef test_claim():\n    assert not shared.busy\n    shared.busy = True\n").unwrap();
    }
    assert_inventory(run, 1).await;
}

#[tokio::test]
async fn explicit_collector_matches_include_binary_and_large_cases() {
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::write(
        root.join("conftest.py"),
        "import sys\npytest_plugins = ['plugin_cases'] if sys.version_info.major == 3 else []\n",
    )
    .unwrap();
    fs::write(
        root.join("plugin_cases.py"),
        r#"import pytest

class Check(pytest.Item):
    def runtest(self):
        assert self.path.read_bytes().startswith(b"valid")

class CaseFile(pytest.File):
    def collect(self):
        yield Check.from_parent(self, name="check")

def pytest_collect_file(file_path, parent):
    if file_path.suffix in (".png", ".json"):
        return CaseFile.from_parent(parent, path=file_path)
"#,
    )
    .unwrap();
    fs::write(root.join("tests/test_ok.py"), "def test_ok(): pass\n").unwrap();
    fs::write(root.join("tests/image.png"), b"\x89PNG\r\n\x1a\n").unwrap();
    fs::write(
        root.join("tests/case.json"),
        format!("{}[]", " ".repeat(2 * 1024 * 1024)),
    )
    .unwrap();
    assert_inventory(run, 2).await;
}

#[tokio::test]
async fn item_expansion_keeps_independent_files_parallel() {
    let Some((_tmp, run)) = project() else { return };
    fs::write(
        run.project_root.join("conftest.py"),
        r#"def pytest_collection_finish(session):
    for index, item in reversed(list(enumerate(session.items))):
        session.items[index:index + 1] = [item]
"#,
    )
    .unwrap();
    for i in 0..4 {
        fs::write(
            run.project_root.join(format!("tests/test_{i}.py")),
            "def test_ok(): pass\n",
        )
        .unwrap();
    }
    let report = execute_unified_run(&UnifiedRunOptions {
        run,
        ..Default::default()
    })
    .await
    .unwrap()
    .report;
    assert_eq!(
        (report.exit_code, report.passed, report.workers_requested),
        (0, 4, 2),
        "{report:?}"
    );
}

async fn run_finish(run: RunConfig, bodies: [&str; 4]) -> pyrn_runner::protocol::RunReport {
    for (i, body) in bodies.into_iter().enumerate() {
        fs::write(
            run.project_root.join(format!("tests/test_hook_{i}.py")),
            body,
        )
        .unwrap();
    }
    execute_unified_run(&UnifiedRunOptions {
        run,
        cache: true,
        ..Default::default()
    })
    .await
    .unwrap()
    .report
}

async fn assert_finish_workers(run: RunConfig, bodies: [&str; 4]) {
    let report = run_finish(run, bodies).await;
    assert_eq!((report.exit_code, report.passed), (0, 4), "{report:?}");
    assert_eq!(
        (report.workers_requested, report.worker_stats.len()),
        (2, 2),
        "{report:?}"
    );
}

#[tokio::test]
async fn installed_finish_hook_updating_only_the_terminal_reporter_stays_parallel() {
    let Some((tmp, mut run)) = project() else {
        return;
    };
    let site = tmp.path().join("site-packages");
    let dist = site.join("inventory_report-1.dist-info");
    fs::create_dir_all(&dist).unwrap();
    fs::write(
        dist.join("METADATA"),
        "Name: inventory-report\nVersion: 1\n",
    )
    .unwrap();
    fs::write(
        dist.join("entry_points.txt"),
        "[pytest11]\ninventory_report = inventory_report\n",
    )
    .unwrap();
    fs::write(
        site.join("inventory_report.py"),
        r#"def pytest_collection_finish(session):
    reporter = session.config.pluginmanager.getplugin("terminalreporter")
    if reporter:
        reporter.tests_count = len(session.items)
"#,
    )
    .unwrap();
    run.env_overrides
        .insert("PYTHONPATH".into(), site.to_string_lossy().into_owned());
    run.env_overrides.insert(
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(),
        ENV_REMOVE_SENTINEL.into(),
    );
    assert_finish_workers(
        run,
        [r#"def test_report(pytestconfig):
    assert pytestconfig.pluginmanager.hasplugin("inventory_report")
    reporter = pytestconfig.pluginmanager.getplugin("terminalreporter")
    assert reporter.tests_count == 4
"#; 4],
    )
    .await;
}

#[tokio::test]
async fn nested_finish_hook_replacing_each_modules_own_import_stays_parallel() {
    let Some((_tmp, run)) = project() else { return };
    fs::write(run.project_root.join("colors.py"), "class Paint: pass\n").unwrap();
    fs::write(
        run.project_root.join("tests/conftest.py"),
        r#"import sys
from pathlib import Path
from colors import Paint

_HERE = str(Path(__file__).parent)

class Checked:
    def __init__(self, target):
        self.target = target

def pytest_collection_finish(session):
    replacements = [("Paint", Paint, Checked(Paint))]
    for mod in list(sys.modules.values()):
        path = getattr(mod, "__file__", None)
        if path is not None and path.startswith(_HERE):
            for name, original, new in replacements:
                if getattr(mod, name, None) is original:
                    setattr(mod, name, new)
"#,
    )
    .unwrap();
    assert_finish_workers(
        run,
        ["import colors\nfrom colors import Paint\ndef test_checked(): assert Paint.target is colors.Paint\n"; 4],
    )
    .await;
}

#[tokio::test]
async fn each_worker_observes_one_complete_inventory_and_each_item_runs_once() {
    check_inventory(false).await;
}

#[tokio::test]
async fn full_inventory_shards_keep_static_worker_groups_together() {
    check_inventory(true).await;
}

#[tokio::test]
async fn workers_disagreeing_on_the_final_inventory_cannot_report_success() {
    let Some((_tmp, run)) = project() else { return };
    fs::write(
        run.project_root.join("tests/conftest.py"),
        r#"def pytest_collection_finish(session):
    try:
        (session.config.rootpath / "first-collector").touch(exist_ok=False)
    except FileExistsError:
        return
    session.items.pop()
"#,
    )
    .unwrap();
    let report = run_finish(run, ["def test_ok(): pass\n"; 4]).await;
    assert_ne!(report.exit_code, 0, "{report:?}");
    assert!(
        report
            .collection_errors
            .iter()
            .any(|message| message.contains("different test inventories")),
        "{report:?}"
    );
}

async fn check_inventory(group_first_and_last: bool) {
    let Some((_tmp, run)) = project() else { return };
    let root = run.project_root.clone();
    fs::write(
        root.join("tests/conftest.py"),
        r#"import os

def pytest_collection_finish(session):
    reporter = session.config.pluginmanager.getplugin("terminalreporter")
    if reporter:
        reporter.tests_count = len(session.items)
    session.total = len(session.items)
    path = session.config.rootpath / f"inventory-{os.getpid()}"
    with path.open("x") as out:
        out.write("\n".join(sorted(item.nodeid for item in session.items)))
"#,
    )
    .unwrap();
    let body = r#"def test_inventory(request):
    import os
    assert request.session.total == 4
    path = request.config.rootpath / f"ran-{request.node.path.stem}"
    with path.open("x") as out:
        out.write(str(os.getpid()))
"#;
    // Separate the two marked files so neither contiguous slicing nor
    // round-robin dispatch can accidentally keep the pair together.
    let grouped = format!("import pytest\n@pytest.mark.xdist_group('pair')\n{body}");
    let edge = if group_first_and_last { &grouped } else { body };
    assert_finish_workers(run, [edge, body, body, edge]).await;
    let expected = (0..4)
        .map(|i| format!("tests/test_hook_{i}.py::test_inventory"))
        .collect::<Vec<_>>()
        .join("\n");
    let runs: Vec<_> = (0..4)
        .map(|i| fs::read_to_string(root.join(format!("ran-test_hook_{i}"))).unwrap())
        .collect();
    if group_first_and_last {
        assert_eq!(runs[0], runs[3], "shared group split across {runs:?}");
    }
    let pids: std::collections::BTreeSet<_> = runs.into_iter().collect();
    assert_eq!(pids.len(), 2, "{pids:?}");
    for pid in pids {
        let inventory = fs::read_to_string(root.join(format!("inventory-{pid}"))).unwrap();
        assert_eq!(inventory.replace("\r\n", "\n"), expected, "worker {pid}");
    }
}

#[tokio::test]
async fn finish_hook_counting_loaded_modules_sees_all_tests_on_each_worker() {
    let Some((_tmp, run)) = project() else { return };
    fs::write(
        run.project_root.join("tests/conftest.py"),
        r#"import sys
from pathlib import Path

_HERE = str(Path(__file__).parent)

def pytest_collection_finish(session):
    cases = []
    for mod in list(sys.modules.values()):
        path = getattr(mod, "__file__", None)
        if path is not None and path.startswith(_HERE):
            if getattr(mod, "case_count", None) is not None:
                cases.append(mod)
    for mod in cases:
        mod.case_count = len(cases)
"#,
    )
    .unwrap();
    assert_finish_workers(
        run,
        ["case_count = 0\ndef test_inventory(): assert case_count == 4\n"; 4],
    )
    .await;
}

#[tokio::test]
async fn full_inventory_counts_shared_collection_warnings_once_and_preserves_selectors() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    fs::write(
        run.project_root.join("tests/conftest.py"),
        "def pytest_collection_finish(session): assert len(session.items) == 4\n",
    )
    .unwrap();
    run.targets = (0..4)
        .map(|i| format!("tests/test_hook_{i}.py::test_one"))
        .collect();
    let report = run_finish(
        run,
        [r#"import warnings
warnings.warn("collection warning")
def test_one(): warnings.warn("executed warning")
def test_two(): assert False
"#; 4],
    )
    .await;
    assert_eq!((report.exit_code, report.passed), (0, 4), "{report:?}");
    for message in ["collection warning", "executed warning"] {
        let count = report
            .warnings
            .iter()
            .filter(|w| w.message == message)
            .map(|w| w.count)
            .sum::<usize>();
        assert_eq!(count, 4, "{report:?}");
    }
}

#[tokio::test]
async fn unselected_siblings_cannot_turn_a_collection_dependent_failure_green() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    fs::write(
        run.project_root.join("conftest.py"),
        "def pytest_collection_finish(session): session.total = len(session.items)\n",
    )
    .unwrap();
    fs::write(
        run.project_root.join("tests/test_selected.py"),
        "def test_count(request): assert request.session.total == 3\ndef test_hidden(): pass\n",
    )
    .unwrap();
    fs::write(
        run.project_root.join("tests/test_peer.py"),
        "def test_peer(): pass\n",
    )
    .unwrap();
    run.targets = vec![
        "tests/test_selected.py::test_count".into(),
        "tests/test_peer.py".into(),
    ];
    assert_inventory(run, 1).await;
}

#[tokio::test]
async fn literal_directory_scan_filters_ids_before_collection_hooks() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let root = run.project_root.clone();
    let directory = root.join("tests/peers/[generated]");
    fs::create_dir_all(&directory).unwrap();
    fs::write(
        directory.join("test_peer.py"),
        "def test_peer(pytestconfig): (pytestconfig.rootpath / 'ran').touch()\n",
    )
    .unwrap();
    fs::write(
        directory.join("test_skipped.py"),
        "import pytest\npytest.skip('optional', allow_module_level=True)\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_selected.py"),
        r#"import pytest
@pytest.mark.filterwarnings("error")
@pytest.mark.parametrize("case", ["selected::value", "hidden"])
def test_one(case):
    assert case == "selected::value"
"#,
    )
    .unwrap();
    fs::write(
        root.join("conftest.py"),
        r#"import pytest
@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items):
    assert all(item.name != "test_one[hidden]" for item in items)

def pytest_collection_finish(session):
    assert all(item.name != "test_one[hidden]" for item in session.items)
"#,
    )
    .unwrap();
    for (case, keyword, markers, exit, passed) in [
        ("missing", None, None, 4, 0),
        ("selected::value", None, None, 0, 2),
        ("selected::value", Some("test_peer"), None, 0, 1),
        ("selected::value", None, Some("not filterwarnings"), 0, 1),
    ] {
        run.keyword = keyword.map(str::to_owned);
        run.markers = markers.map(str::to_owned);
        run.targets = vec![
            format!("tests/test_selected.py::test_one[{case}]"),
            "tests/peers".into(),
        ];
        let report = execute_unified_run(&UnifiedRunOptions {
            run: run.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .report;
        assert_eq!(
            (report.exit_code, report.passed),
            (exit, passed),
            "{report:?}"
        );
        assert_eq!(root.join("ran").exists(), exit == 0, "{report:?}");
        assert!(report.warnings.is_empty(), "{report:?}");
    }
}

#[tokio::test]
async fn retries_recollect_the_user_selection_but_run_only_the_failure() {
    for maxfail in [None, Some(1)] {
        let Some((_tmp, mut run)) = project() else {
            return;
        };
        fs::write(
            run.project_root.join("conftest.py"),
            r#"def pytest_collection_modifyitems(items):
    assert sorted(item.name for item in items) == ["test_one[ok]", "test_one[try::again]"]

def pytest_collection_finish(session):
    assert len(session.items) == 2
"#,
        )
        .unwrap();
        fs::write(
            run.project_root.join("tests/test_cases.py"),
            r#"import pytest
@pytest.mark.parametrize("case", ["ok", "try::again", "hidden"])
def test_one(case, pytestconfig):
    path = pytestconfig.rootpath / "attempts"
    with path.open("a") as log:
        print(case, file=log)
    assert case == "ok" or path.read_text().count("try::again") == 2
"#,
        )
        .unwrap();
        run.targets = vec![
            "tests/test_cases.py::test_one[ok]".into(),
            "tests/test_cases.py::test_one[try::again]".into(),
        ];
        run.reruns = 1;
        run.maxfail = maxfail;
        let report = pyrn_runner::execute_cold_run(&run).await.unwrap();
        assert_eq!((report.exit_code, report.flaky), (0, 1), "{report:?}");
        let attempts = fs::read_to_string(run.project_root.join("attempts")).unwrap();
        assert_eq!(
            attempts.lines().collect::<Vec<_>>(),
            ["ok", "try::again", "try::again"],
            "{report:?}"
        );
    }
}

#[tokio::test]
async fn finish_hook_groups_added_by_an_imported_helper_share_a_process() {
    let Some((_tmp, run)) = project() else { return };
    fs::write(
        run.project_root.join("helpers.py"),
        r#"import pytest

def assign(items):
    for i, item in enumerate(items):
        for group in (i, i+1):
            item.add_marker(pytest.mark.xdist_group(name=str(group)))

seen = []
"#,
    )
    .unwrap();
    fs::write(run.project_root.join("conftest.py"), "from helpers import assign\ndef pytest_collection_finish(session): assign(session.items)\n").unwrap();
    let report = run_finish(
        run,
        [r#"from helpers import seen
def test_one():
    assert not seen
    seen.append(True)
"#; 4],
    )
    .await;
    // A split would incorrectly turn additional cases green.
    assert_eq!(
        (report.exit_code, report.passed, report.failed),
        (1, 1, 3),
        "{report:?}"
    );
}

#[tokio::test]
async fn grouped_shards_can_run_their_declared_package_fixtures_without_late_scope_warnings() {
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::write(
        root.join("helpers.py"),
        r#"import pytest
def group(items):
    for item in items:
        item.add_marker(pytest.mark.xdist_group("both"))
"#,
    )
    .unwrap();
    fs::write(
        root.join("conftest.py"),
        "from helpers import group\ndef pytest_collection_finish(session): group(session.items)\n",
    )
    .unwrap();
    for package in ["red", "blue"] {
        let dir = root.join("tests").join(package);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("__init__.py"), "").unwrap();
        fs::write(
            dir.join("conftest.py"),
            r#"import pytest
@pytest.fixture(scope="package")
def shared(): return 1
"#,
        )
        .unwrap();
        fs::write(
            dir.join("test_one.py"),
            "def test_it(shared): assert shared == 1\n",
        )
        .unwrap();
    }
    let report = execute_unified_run(&UnifiedRunOptions {
        run,
        ..Default::default()
    })
    .await
    .unwrap()
    .report;
    assert_eq!(
        (report.exit_code, report.passed, report.workers_requested),
        (0, 2, 2),
        "{report:?}"
    );
    assert_eq!(report.results[0].worker_id, report.results[1].worker_id);
    assert!(
        report
            .warnings
            .iter()
            .all(|w| !w.message.contains("package fixture")),
        "{:?}",
        report.warnings
    );
}

#[tokio::test]
async fn junit_keeps_one_error_per_failed_collector_across_inventory_copies() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let root = &run.project_root;
    fs::write(
        root.join("conftest.py"),
        "def pytest_collection_finish(session): session.observed = len(session.items)\n",
    )
    .unwrap();
    for i in 0..4 {
        fs::write(root.join(format!("tests/test_{i}.py")), "import warnings\nwarnings.warn('deprecated', DeprecationWarning)\ndef test_it(): pass\n").unwrap();
    }
    run.extra_pytest_args = vec!["-W".into(), "error::DeprecationWarning".into()];
    for workers in [1, 2] {
        run.workers = Some(workers);
        let report = execute_unified_run(&UnifiedRunOptions {
            run: run.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .report;
        assert_eq!(
            (report.exit_code, report.collection_errors.len()),
            (2, 4),
            "{report:?}"
        );
        let xml = pyrn_runner::diagnostics::format_junit_xml(&report, "warnings");
        assert_eq!(xml.matches("<error type=").count(), 4, "{xml}");
        for i in 0..4 {
            let path = format!("tests/test_{i}.py: ");
            assert_eq!(
                report
                    .collection_errors
                    .iter()
                    .filter(|error| error.starts_with(&path))
                    .count(),
                1,
                "{xml}"
            );
        }
    }
}

#[tokio::test]
async fn finish_hook_groups_do_not_capture_unrelated_work_or_repeat_collection() {
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::write(
        root.join("conftest.py"),
        r#"import pytest, os

def pytest_collection_finish(session):
    assert len(session.items) == 8
    (session.config.rootpath / f'once-{os.getpid()}').touch(exist_ok=False)
    for item in session.items:
        if item.path.stem in ('test_0', 'test_1'):
            item.add_marker(pytest.mark.xdist_group('pair'))
"#,
    )
    .unwrap();
    // Force the longest job to wait for all six other files. A fixed
    // partition cannot satisfy this dependency, even with uniform timings.
    for i in 0..8 {
        let body = if i < 2 {
            r#"def test_group(request):
    import time
    root = request.config.rootpath
    deadline = time.monotonic() + 10
    while len(list(root.glob('finished-*'))) != 6 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(list(root.glob('finished-*'))) == 6
"#
        } else {
            r#"def test_peer(request):
    (request.config.rootpath / ('finished-' + request.node.path.stem)).touch(exist_ok=False)
"#
        };
        fs::write(root.join(format!("tests/test_{i}.py")), body).unwrap();
    }
    let report = pyrn_runner::execute_cold_run(&run).await.unwrap();
    assert_eq!(
        report
            .schedule_diagnostics
            .as_ref()
            .unwrap()
            .collection_hook_scope,
        pyrn_runner::protocol::CollectionScope::PerWorker
    );
    let hints = pyrn_runner::diagnostics::analyze_run_bottlenecks(
        &report,
        &pyrn_runner::diagnostics::RunBottleneckContext {
            cache_enabled: true,
            ..Default::default()
        },
    );
    assert!(
        hints.iter().any(|hint| hint.code == "cache_session_blocked"
            && hint.cause.contains("complete selection")),
        "{hints:?}"
    );
    assert_eq!((report.exit_code, report.passed), (0, 8), "{report:?}");
    let workers: std::collections::BTreeSet<_> =
        report.results.iter().map(|r| &r.worker_id).collect();
    assert_eq!(workers.len(), 2, "{report:?}");
    assert_eq!(report.results[0].worker_id, report.results[1].worker_id);
}

#[tokio::test]
async fn a_single_heavy_file_can_share_its_full_inventory_across_workers() {
    let Some((_tmp, run)) = project() else { return };
    fs::write(
        run.project_root.join("conftest.py"),
        "def pytest_collection_finish(session):\n    session.expected = len(session.items)\n",
    )
    .unwrap();
    let mut tests = String::new();
    for i in 0..64 {
        tests.push_str(&format!(
            "def test_{i}(request): assert request.session.expected == 64\n"
        ));
    }
    fs::write(run.project_root.join("tests/test_heavy.py"), tests).unwrap();
    let report = pyrn_runner::execute_cold_run(&run).await.unwrap();
    assert_eq!((report.exit_code, report.passed), (0, 64), "{report:?}");
    let items: std::collections::BTreeSet<_> = report.results.iter().map(|r| &r.nodeid).collect();
    let workers: std::collections::BTreeSet<_> =
        report.results.iter().map(|r| &r.worker_id).collect();
    assert_eq!(items.len(), 64);
    assert_eq!(workers.len(), 2, "{report:?}");
}

#[tokio::test]
async fn stopping_after_a_pass_cannot_hide_the_rest_of_an_assignment() {
    let Some((_tmp, run)) = project() else { return };
    fs::write(
        run.project_root.join("conftest.py"),
        "def pytest_collection_finish(session): assert len(session.items) == 3\n",
    )
    .unwrap();
    fs::write(
        run.project_root.join("tests/test_second.py"),
        "def test_peer(): pass\n",
    )
    .unwrap();
    for (signal, expected) in [("shouldstop", 2), ("shouldfail", 1)] {
        fs::write(
            run.project_root.join("tests/test_first.py"),
            format!(
                r#"def test_stop(request):
    request.session.{signal} = 'stop the session'

def test_remaining():
    assert False
"#
            ),
        )
        .unwrap();
        let report = execute_unified_run(&UnifiedRunOptions {
            run: run.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .report;
        assert_eq!(report.exit_code, expected, "{report:?}");
        assert!(
            report
                .collection_errors
                .iter()
                .any(|e| e.contains("stop the session"))
                || report.results.iter().any(|r| r
                    .longrepr
                    .as_deref()
                    .is_some_and(|e| e.contains("stop the session"))),
            "{report:?}"
        );
    }
}

#[tokio::test]
async fn replacement_workers_resume_unclaimed_inventory_after_both_workers_crash() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    run.reruns = 1;
    fs::write(
        run.project_root.join("conftest.py"),
        "def pytest_collection_finish(session): assert len(session.items) == 10\n",
    )
    .unwrap();
    for i in 0..10 {
        let src = format!(
            r#"def test_case(request):
    import os
    root = request.config.rootpath
    if {i} < 2 and not (root / 'attempt-{i}').exists():
        (root / 'attempt-{i}').touch()
        os._exit(10)
    (root / 'ran-{i}').touch(exist_ok=False)
"#
        );
        fs::write(run.project_root.join(format!("tests/test_{i}.py")), src).unwrap();
    }
    let report = pyrn_runner::execute_cold_run(&run).await.unwrap();
    assert_eq!(
        (report.passed, report.flaky, report.results.len()),
        (8, 2, 10),
        "{report:?}"
    );
    assert!(report.collection_errors.is_empty(), "{report:?}");
}

#[tokio::test]
async fn session_finish_can_reject_an_item_in_the_complete_selection() {
    let Some((_tmp, run)) = project() else { return };
    fs::write(
        run.project_root.join("conftest.py"),
        r#"def pytest_sessionfinish(session, exitstatus):
    if len(session.items) == 4 and any(it.name == 'test_forbidden' for it in session.items):
        session.exitstatus = 1
"#,
    )
    .unwrap();
    for name in ["one", "two", "three", "forbidden"] {
        fs::write(
            run.project_root.join(format!("tests/test_{name}.py")),
            format!("def test_{name}(): pass\n"),
        )
        .unwrap();
    }
    let report = execute_unified_run(&UnifiedRunOptions {
        run,
        ..Default::default()
    })
    .await
    .unwrap()
    .report;
    assert_eq!(report.passed, 4, "{report:?}");
    assert_ne!(report.exit_code, 0, "{report:?}");
}

#[tokio::test]
async fn per_worker_inventory_runs_independent_files_in_parallel_while_serializing_serial_markers()
{
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\nmarkers =\n    xdist_group(name)\n    postgresql\n",
    )
    .unwrap();
    fs::write(
        root.join(".pyrn.toml"),
        "[runner]\nserial_markers = [\"postgresql\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("conftest.py"),
        "def pytest_collection_finish(session):\n    session.total = len(session.items)\n",
    )
    .unwrap();
    for i in 0..2 {
        let wait_for_peer = if i == 0 {
            r#"        deadline = time.monotonic() + 10
        while not list(root.glob('hermetic-ran-*')) and time.monotonic() < deadline:
            time.sleep(0.01)
        assert list(root.glob('hermetic-ran-*')), 'hermetic files did not run in parallel'"#
        } else {
            "        pass"
        };
        fs::write(
            root.join(format!("tests/test_pg_{i}.py")),
            format!(
                r#"import pytest, time

@pytest.mark.postgresql
def test_pg(request):
    assert request.session.total == 6
    root = request.config.rootpath
    lock = root / 'pg.lock'
    with lock.open('x'):
        pass
    try:
{wait_for_peer}
    finally:
        lock.unlink()
"#
            ),
        )
        .unwrap();
    }
    for i in 0..4 {
        fs::write(
            root.join(format!("tests/test_fast_{i}.py")),
            r#"def test_fast(request):
    assert request.session.total == 6
    (request.config.rootpath / f'hermetic-ran-{request.node.path.stem}').touch(exist_ok=False)
"#,
        )
        .unwrap();
    }
    let report = pyrn_runner::execute_cold_run(&run).await.unwrap();
    assert_eq!(
        report
            .schedule_diagnostics
            .as_ref()
            .unwrap()
            .collection_hook_scope,
        pyrn_runner::protocol::CollectionScope::PerWorker,
        "{report:?}"
    );
    assert_eq!((report.exit_code, report.passed), (0, 6), "{report:?}");
    let workers: std::collections::BTreeSet<_> =
        report.results.iter().map(|r| &r.worker_id).collect();
    assert_eq!(workers.len(), 2, "expected 2 active workers: {report:?}");
    let pg_workers: std::collections::BTreeSet<_> = report
        .results
        .iter()
        .filter(|r| r.nodeid.contains("test_pg_"))
        .map(|r| &r.worker_id)
        .collect();
    assert_eq!(
        pg_workers.len(),
        1,
        "all SerialExternal files must share one worker: {report:?}"
    );
}
