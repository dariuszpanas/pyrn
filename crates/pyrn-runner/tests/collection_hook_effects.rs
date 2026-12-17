//! Local finish hooks must neither replicate collection nor disable selection.
use pyrn_runner::{ENV_REMOVE_SENTINEL, RunConfig, UnifiedRunOptions, execute_unified_run};
use std::fs;
use std::process::Command;

fn project() -> Option<(tempfile::TempDir, RunConfig)> {
    let python = std::env::var("PYRN_TEST_PYTHON").unwrap_or_else(|_| "python".into());
    if !Command::new(&python)
        .args(["-c", "import pytest"])
        .output()
        .is_ok_and(|r| r.status.success())
    {
        assert!(std::env::var_os("PYRN_TEST_PYTHON").is_none());
        return None;
    }
    let tmp = tempfile::tempdir().unwrap();
    // Windows TEMP can use an 8.3 alias. Give PYTHONPATH the same spelling
    // as the worker's canonical project root so this tests a normal install.
    let base = pyrn_runner::isolation::clean_canonical_path(fs::canonicalize(tmp.path()).unwrap());
    let root = base.join("project");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\nmarkers = isolated\n",
    )
    .unwrap();
    for i in 0..4 {
        fs::write(
            root.join(format!("tests/test_{i}.py")),
            "def test_ok(): pass\n",
        )
        .unwrap();
    }
    let run = RunConfig {
        project_root: root,
        cache_dir: Some(base.join("cache")),
        python_exe: python,
        workers: Some(2),
        env_overrides: [
            ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into()),
            ("PYTEST_ADDOPTS".into(), ENV_REMOVE_SENTINEL.into()),
            ("PYTEST_PLUGINS".into(), ENV_REMOVE_SENTINEL.into()),
        ]
        .into(),
        ..Default::default()
    };
    Some((tmp, run))
}

async fn check_independent(run: &RunConfig) {
    let opts = UnifiedRunOptions {
        run: run.clone(),
        cache: true,
        ..Default::default()
    };
    let cold = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (
            cold.report.exit_code,
            cold.report.passed,
            cold.report.worker_stats.len()
        ),
        (0, 4, 2),
        "{cold:?}"
    );
    let warm = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (warm.report.exit_code, warm.report.tests_cached),
        (0, 4),
        "{warm:?}"
    );
    let changed = "tests/test_1.py";
    let original = fs::read_to_string(run.project_root.join(changed)).unwrap();
    fs::write(
        run.project_root.join(changed),
        format!("{original}\ndef test_changed(): assert False\n"),
    )
    .unwrap();
    let tia = execute_unified_run(&UnifiedRunOptions {
        run: run.clone(),
        tia: true,
        changed_files: vec![changed.into()],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        (tia.report.exit_code, tia.report.passed, tia.report.failed),
        (1, 1, 1),
        "{tia:?}"
    );
}

#[tokio::test]
async fn telemetry_finalizer_allows_independent_collection_and_selection() {
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::write(
        root.join("metrics.py"),
        r#"class Span:
    def set_attribute(self, key, value):
        self.last = (key, value)
"#,
    )
    .unwrap();
    fs::write(
        root.join("conftest.py"),
        r#"import pytest
from metrics import Span
key = pytest.StashKey()

def pytest_sessionstart(session):
    session.stash[key] = Span()

def pytest_sessionfinish(session, exitstatus):
    trace = session.stash.get(key, None)
    if trace:
        trace.set_attribute("suite.count", session.testscollected)
"#,
    )
    .unwrap();
    let report = pyrn_runner::execute_cold_run(&run).await.unwrap();
    let schedule = report.schedule_diagnostics.as_ref().unwrap();
    assert_eq!(
        (report.exit_code, report.passed, schedule.largest_unit_files),
        (0, 4, 1),
        "{report:?}"
    );
    // Even when session completion prevents result reuse, the finalizer
    // does not require collecting unrelated files for a targeted change.
    let result = execute_unified_run(&UnifiedRunOptions {
        run,
        cache: true,
        tia: true,
        changed_files: vec!["tests/test_0.py".into()],
        ..Default::default()
    })
    .await
    .unwrap()
    .report;
    assert_eq!((result.exit_code, result.passed), (0, 1), "{result:?}");
}

#[tokio::test]
async fn finalizer_deciding_exit_from_the_count_still_observes_all_items() {
    for hook in [
        r#"def pytest_sessionfinish(session, exitstatus):
    if session.testscollected == 4:
        session.exitstatus = 1
"#,
        r#"class Gate:
    def set_attribute(self, name, count):
        if count == 4:
            self.owner.exitstatus = 1

def pytest_sessionfinish(session, exitstatus):
    gate = Gate()
    gate.owner = session
    gate.set_attribute("count", session.testscollected)
"#,
        r#"from metrics import meter
def pytest_sessionfinish(session, exitstatus):
    if meter.set_attribute("count", session.testscollected):
        session.exitstatus = 1
"#,
    ] {
        let Some((_tmp, run)) = project() else { return };
        fs::write(run.project_root.join("metrics.py"),"class Meter:\n    def set_attribute(self, name, count): return count == 4\nmeter = Meter()\n").unwrap();
        fs::write(run.project_root.join("conftest.py"), hook).unwrap();
        let result = execute_unified_run(&UnifiedRunOptions {
            run,
            cache: true,
            tia: true,
            changed_files: vec!["tests/test_0.py".into()],
            ..Default::default()
        })
        .await
        .unwrap()
        .report;
        assert_eq!((result.passed, result.tests_cached), (4, 0), "{result:?}");
        assert_ne!(result.exit_code, 0, "{result:?}");
    }
}

#[tokio::test]
async fn installed_terminal_counter_and_read_only_conftest_allow_selection_and_hits() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let root = &run.project_root;
    let site = root.join("site-packages");
    let dist = site.join("counts-1.dist-info");
    fs::create_dir_all(&dist).unwrap();
    fs::write(dist.join("METADATA"), "Name: counts\nVersion: 1\n").unwrap();
    fs::write(
        dist.join("entry_points.txt"),
        "[pytest11]\ncounts = counts\n",
    )
    .unwrap();
    fs::write(
        site.join("counts.py"),
        r#"def pytest_collection_finish(session):
    console = session.config.pluginmanager.getplugin("terminalreporter")
    if console:
        console.planned = len(session.items)
"#,
    )
    .unwrap();
    fs::write(
        root.join("conftest.py"),
        r#"def pytest_collection_finish(session):
    count = len(session.items)
    print(f"Collected {count}")
    for case in session.items:
        print(case.nodeid)
"#,
    )
    .unwrap();
    run.env_overrides
        .insert("PYTHONPATH".into(), site.to_string_lossy().into_owned());
    run.env_overrides.insert(
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(),
        ENV_REMOVE_SENTINEL.into(),
    );
    // Ordinary config reads never expose the reporter to the helper.
    fs::write(
        root.join("tests/test_2.py"),
        "def test_option(pytestconfig): assert pytestconfig.getini('testpaths') == ['tests']\n",
    )
    .unwrap();
    check_independent(&run).await;
    // Now the output counter is a real input, even though the read itself
    // happens through an ordinary helper outside the test files. The cached
    // siblings must participate in the count.
    fs::write(
        root.join("helpers.py"),
        "def total(output): return getattr(output, 'planned')\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_1.py"),
        r#"import helpers
def test_output(pytestconfig):
    console = pytestconfig.pluginmanager.getplugin('terminalreporter')
    assert helpers.total(console) == 4
"#,
    )
    .unwrap();
    let outcome = execute_unified_run(&UnifiedRunOptions {
        run,
        cache: true,
        tia: true,
        changed_files: vec!["tests/test_1.py".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        (
            outcome.report.exit_code,
            outcome.report.passed,
            outcome.report.tests_cached
        ),
        (0, 4, 0),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn markers_added_after_deselection_still_protect_full_inventory() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let root = &run.project_root;
    fs::write(
        root.join("conftest.py"),
        r#"import pytest
pytest_plugins = ['late']
def pytest_collection_finish(session):
    count = sum(case.get_closest_marker("isolated") is not None for case in session.items)
    if count == 0:
        return
    session.total = len(session.items)
"#,
    )
    .unwrap();
    fs::write(
        root.join("helpers.py"),
        r#"import pytest
def restore(items):
    for item in items:
        item.add_marker(pytest.mark.isolated)
"#,
    )
    .unwrap();
    fs::write(
        root.join("tests/test_1.py"),
        "def test_inventory(request): assert request.session.total == 4\n",
    )
    .unwrap();
    run.markers = Some("not isolated".into());
    for (i, (imports, options, action)) in [
        (
            "",
            "trylast=True",
            "for item in items: item.add_marker(pytest.mark.isolated)",
        ),
        (
            "from helpers import restore as late",
            "trylast=True",
            "late(items)",
        ),
        (
            "import helpers as h",
            "wrapper=True, tryfirst=True",
            "yield\n    h.restore(items)",
        ),
        (
            "",
            "trylast=True",
            "from helpers import restore\n    for case in items: restore([case])",
        ),
    ]
    .iter()
    .enumerate()
    {
        fs::write(root.join("late.py"),format!("import pytest\n{imports}\n@pytest.hookimpl({options})\ndef pytest_collection_modifyitems(items):\n    {action}\n")).unwrap();
        let mut run = run.clone();
        run.cache_dir = Some(root.parent().unwrap().join(format!("cache-{i}")));
        let outcome = execute_unified_run(&UnifiedRunOptions {
            run,
            cache: true,
            tia: true,
            changed_files: vec!["tests/test_1.py".into()],
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(
            (
                outcome.report.exit_code,
                outcome.report.passed,
                outcome.report.tests_cached
            ),
            (0, 4, 0),
            "{outcome:?}"
        );
    }
}

fn with_module_adapter(run: &RunConfig) {
    let root = &run.project_root;
    fs::write(root.join("values.py"), "class Original: pass\n").unwrap();
    fs::write(
        root.join("tests/conftest.py"),
        r#"import sys
from pathlib import Path
from values import Original

HERE = str(Path(__file__).parent)

class Adapter:
    def __init__(self, value):
        self.original = value
    def touch(self):
        self.used = True

def pytest_collection_finish(session):
    replacements = [('Original', Original, Adapter(Original))]
    for mod in list(sys.modules.values()):
        path = getattr(mod, '__file__', None)
        if path is not None and path.startswith(HERE):
            for field, value, wrapped in replacements:
                if getattr(mod, field, None) is value:
                    setattr(mod, field, wrapped)
"#,
    )
    .unwrap();
}

#[tokio::test]
async fn module_local_wrappers_allow_selection_and_hits() {
    let Some((_tmp, run)) = project() else { return };
    with_module_adapter(&run);
    let root = &run.project_root;
    for i in 0..4 {
        fs::write(root.join(format!("tests/test_{i}.py")), "import values\nfrom values import Original\ndef test_ok(): assert Original.original is values.Original\n").unwrap();
    }
    check_independent(&run).await;
}

#[tokio::test]
async fn repeated_collection_preserves_shared_adapter_identity() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    with_module_adapter(&run);
    let root = &run.project_root;
    fs::write(
        root.join("tests/shared.py"),
        "from values import Original\n",
    )
    .unwrap();
    for i in 0..4 {
        fs::write(
            root.join(format!("tests/test_{i}.py")),
            "import shared, conftest, values\nfrom values import Original\ndef test_same():\n    Original.touch()\n    assert Original is shared.Original is conftest.Original\n    assert Original.original is values.Original\n",
        ).unwrap();
    }
    let reference = Command::new(&run.python_exe)
        .args(["-m", "pytest", "-q"])
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .env_remove("PYTEST_ADDOPTS")
        .env_remove("PYTEST_PLUGINS")
        .current_dir(root)
        .output()
        .unwrap();
    assert!(reference.status.success(), "{reference:?}");
    run.workers = Some(1);
    let report = pyrn_runner::execute_cold_run(&run).await.unwrap();
    assert_eq!((report.exit_code, report.passed), (0, 4), "{report:?}");
    assert!(report.worker_stats[0].units_run > 1);
}

#[tokio::test]
async fn a_test_rebinding_the_wrapped_import_keeps_its_own_value() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    with_module_adapter(&run);
    run.workers = Some(1);
    for i in 0..4 {
        fs::write(
            run.project_root.join(format!("tests/test_{i}.py")),
            r#"import conftest, values
from values import Original

def test_use():
    if not hasattr(values, 'replacement'):
        assert Original.original is values.Original
        values.replacement = object()
    else:
        # A subsequent call wraps the current binding. Restoring the first
        # import here would silently discard the previous test's mutation.
        assert conftest.Original.original is values.replacement
        assert Original is values.Original
    conftest.Original = values.replacement
"#,
        )
        .unwrap();
    }
    let report = pyrn_runner::execute_cold_run(&run).await.unwrap();
    assert_eq!((report.exit_code, report.passed), (0, 4), "{report:?}");
}

#[tokio::test]
async fn effective_markers_gate_inventory_effects_and_respect_overrides() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let root = &run.project_root;
    fs::write(
        root.join("readers.py"),
        r#"class Record:
    @classmethod
    def from_case(cls, case, root):
        return str(case.path.relative_to(root))
"#,
    )
    .unwrap();
    fs::write(
        root.join("conftest.py"),
        r#"import pytest
from readers import Record as Entry
def relative(case, root):
    return case.path.relative_to(root)
@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config, items):
    for item in items:
        assert Entry.from_case(item, config.rootpath) == str(relative(item, config.rootpath))
@pytest.hookimpl(trylast=True)
def pytest_collection_finish(session):
    if session.config.option.collectonly or session.testsfailed:
        return
    marked = sum(case.get_closest_marker("isolated") is not None for case in session.items)
    if marked == 0:
        return
    session.total = len(session.items)
"#,
    )
    .unwrap();
    fs::write(root.join("tests/test_0.py"),"import pytest\ndef test_ok(): pass\n@pytest.mark.isolated\ndef test_shared(request): assert request.session.total == 6\n").unwrap();
    run.env_overrides
        .insert("PYTEST_ADDOPTS".into(), "-m 'not isolated'".into());
    check_independent(&run).await;
    // Override the environment and include the marked test. It must see the
    // entire selection on cold and repeated requests, including cached peers.
    run.markers = Some("isolated or not isolated".into());
    for _ in 0..2 {
        let outcome = execute_unified_run(&UnifiedRunOptions {
            run: run.clone(),
            cache: true,
            tia: true,
            changed_files: vec!["tests/test_0.py".into()],
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(
            (
                outcome.report.exit_code,
                outcome.report.passed,
                outcome.report.failed,
                outcome.report.tests_cached
            ),
            (1, 5, 1, 0),
            "{outcome:?}"
        );
    }
}

#[tokio::test]
async fn declared_plugin_fixture_can_consume_a_reporter_counter() {
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::write(
        root.join("conftest.py"),
        r#"pytest_plugins = ["suite_plugin"]

def pytest_collection_finish(session):
    console = session.config.pluginmanager.getplugin("terminalreporter")
    if console:
        console.planned = len(session.items)
"#,
    )
    .unwrap();
    fs::write(
        root.join("suite_plugin.py"),
        "pytest_plugins = ['count_plugin']\n",
    )
    .unwrap();
    fs::write(
        root.join("count_plugin.py"),
        r#"import pytest

@pytest.fixture
def expected_total(pytestconfig):
    return pytestconfig.pluginmanager.getplugin("terminalreporter").planned
"#,
    )
    .unwrap();
    fs::write(
        root.join("tests/test_1.py"),
        "def test_total(expected_total): assert expected_total == 4\n",
    )
    .unwrap();
    let result = execute_unified_run(&UnifiedRunOptions {
        run,
        cache: true,
        tia: true,
        changed_files: vec!["tests/test_1.py".into()],
        ..Default::default()
    })
    .await
    .unwrap()
    .report;
    assert_eq!(
        (result.exit_code, result.passed, result.tests_cached),
        (0, 4, 0),
        "{result:?}"
    );
}

#[tokio::test]
async fn ordinary_helpers_can_consume_a_reporter_counter_through_config() {
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::write(
        root.join("reader.py"),
        "def read_total(config): return config.pluginmanager.getplugin('terminalreporter').planned\ndef read_request(request): return read_total(request.config)\n",
    )
    .unwrap();
    let finish = r#"import pytest
def pytest_collection_finish(session):
    console = session.config.pluginmanager.getplugin("terminalreporter")
    if console:
        console.planned = len(session.items)
"#;
    for (fixture, test) in [
        (
            "from reader import read_total\n@pytest.fixture\ndef total(pytestconfig): return read_total(pytestconfig)\n",
            "def test_total(total): assert total == 4\n",
        ),
        (
            "",
            "def test_total(request):\n    import reader as r\n    assert r.read_total(request.config) == 4\n",
        ),
        (
            "from reader import read_request\n@pytest.fixture\ndef total(request): return read_request(request)\n",
            "def test_total(total): assert total == 4\n",
        ),
    ] {
        fs::write(root.join("conftest.py"), format!("{finish}{fixture}")).unwrap();
        fs::write(root.join("tests/test_1.py"), test).unwrap();
        let result = execute_unified_run(&UnifiedRunOptions {
            run: run.clone(),
            cache: true,
            tia: true,
            changed_files: vec!["tests/test_1.py".into()],
            ..Default::default()
        })
        .await
        .unwrap()
        .report;
        assert_eq!(
            (result.exit_code, result.passed, result.tests_cached),
            (0, 4, 0),
            "{result:?}"
        );
    }
}

#[tokio::test]
async fn finish_replacements_cannot_hide_a_dependency_on_the_inventory() {
    let Some((_tmp, run)) = project() else { return };
    let root = &run.project_root;
    fs::write(
        root.join("custom.py"),
        r#"def count(original):
    def wrapped(session):
        session.total = len(session.items)
        original(session)
    return wrapped
"#,
    )
    .unwrap();
    fs::write(
        root.join("tests/test_1.py"),
        "def test_count(request): assert request.session.total == 4\n",
    )
    .unwrap();
    for hook in [
        "@count\ndef pytest_collection_finish(session): pass",
        "def pytest_collection_finish(session): pass\npytest_collection_finish = count(pytest_collection_finish)",
        "@pytest.hookimpl(specname='pytest_collection_finish')\ndef pytest_count(session): session.total = len(session.items)",
    ] {
        fs::write(
            root.join("conftest.py"),
            format!("import pytest\nfrom custom import count\n{hook}\n"),
        )
        .unwrap();
        let report = execute_unified_run(&UnifiedRunOptions {
            run: run.clone(),
            cache: true,
            tia: true,
            changed_files: vec!["tests/test_1.py".into()],
            ..Default::default()
        })
        .await
        .unwrap()
        .report;
        assert_eq!(
            (report.exit_code, report.passed, report.tests_cached),
            (0, 4, 0),
            "{hook}: {report:?}"
        );
    }
}

#[tokio::test]
async fn tryfirst_modifyitems_adding_excluded_marker_stays_independent_and_parallel() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let root = &run.project_root;
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\nmarkers =\n    real_ray\n    tooling\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_tooling.py"),
        "def test_excluded(): assert False\n",
    )
    .unwrap();
    fs::write(
        root.join("conftest.py"),
        r#"import pytest

@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config, items):
    for item in items:
        if item.path.stem == "test_tooling":
            item.add_marker(pytest.mark.tooling)

def pytest_collection_finish(session):
    count = sum(case.get_closest_marker("real_ray") is not None for case in session.items)
    if count == 0:
        return
    session.total = len(session.items)
"#,
    )
    .unwrap();
    run.markers = Some("not real_ray and not tooling".into());
    let cold = pyrn_runner::execute_cold_run(&run).await.unwrap();
    let sched = cold.schedule_diagnostics.as_ref().unwrap();
    assert_eq!(
        sched.collection_hook_scope,
        pyrn_runner::protocol::CollectionScope::Independent,
        "{cold:?}"
    );
    assert_eq!(
        (cold.exit_code, cold.passed, cold.worker_stats.len()),
        (0, 4, 2),
        "{cold:?}"
    );
    check_independent(&run).await;
}

#[tokio::test]
async fn late_modifyitems_unrelated_excluded_marker_stays_independent_while_guarded_and_wrapper_escalate()
 {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let root = &run.project_root;
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\nmarkers =\n    real_ray\n    tooling\n",
    )
    .unwrap();
    fs::write(
        root.join("conftest.py"),
        r#"import pytest
pytest_plugins = ["late"]

def pytest_collection_finish(session):
    count = sum(case.get_closest_marker("real_ray") is not None for case in session.items)
    if count == 0:
        return
    session.total = len(session.items)
"#,
    )
    .unwrap();
    run.markers = Some("not real_ray and not tooling".into());

    // 1. Late modifyitems adding an unrelated excluded marker (`tooling`) cannot restore `real_ray`.
    fs::write(
        root.join("late.py"),
        r#"import pytest

@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(items):
    for item in items:
        item.add_marker(pytest.mark.tooling)
"#,
    )
    .unwrap();
    let cold = execute_unified_run(&UnifiedRunOptions {
        run: run.clone(),
        cache: true,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        cold.report
            .schedule_diagnostics
            .as_ref()
            .unwrap()
            .collection_hook_scope,
        pyrn_runner::protocol::CollectionScope::Independent,
        "{cold:?}"
    );
    assert_eq!(
        (
            cold.report.exit_code,
            cold.report.passed,
            cold.report.worker_stats.len()
        ),
        (0, 4, 2),
        "{cold:?}"
    );

    // 2. Late modifyitems adding the guarded marker (`real_ray`) OR a `tryfirst=True, hookwrapper=True`
    //    hook restoring `real_ray` after yield must conservatively escalate to PerWorker.
    fs::write(
        root.join("tests/test_1.py"),
        "def test_inventory(request): assert request.session.total == 4\n",
    )
    .unwrap();
    for (idx, late_src) in [
        r#"import pytest

@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(items):
    for item in items:
        item.add_marker(pytest.mark.real_ray)
"#,
        r#"import pytest

@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_collection_modifyitems(items):
    yield
    for item in items:
        item.add_marker(pytest.mark.real_ray)
"#,
    ]
    .iter()
    .enumerate()
    {
        fs::write(root.join("late.py"), late_src).unwrap();
        let mut case_run = run.clone();
        case_run.cache_dir = Some(root.parent().unwrap().join(format!("cache-esc-{idx}")));
        let outcome = execute_unified_run(&UnifiedRunOptions {
            run: case_run,
            cache: true,
            tia: true,
            changed_files: vec!["tests/test_1.py".into()],
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(
            outcome
                .report
                .schedule_diagnostics
                .as_ref()
                .unwrap()
                .collection_hook_scope,
            pyrn_runner::protocol::CollectionScope::PerWorker,
            "{late_src}: {outcome:?}"
        );
        assert_eq!(
            (
                outcome.report.exit_code,
                outcome.report.passed,
                outcome.report.tests_cached
            ),
            (0, 4, 0),
            "{late_src}: {outcome:?}"
        );
    }
}

#[tokio::test]
async fn tryfirst_modifyitems_updating_markexpr_dict_escalates_to_per_worker() {
    let Some((_tmp, mut run)) = project() else {
        return;
    };
    let root = &run.project_root;
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\nmarkers =\n    real_ray\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_0.py"),
        "import pytest\n@pytest.mark.real_ray\ndef test_ok(): pass\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_1.py"),
        "def test_inventory(request): assert request.session.total == 4\n",
    )
    .unwrap();
    run.markers = Some("not real_ray".into());
    for (idx, update_stmt) in [
        r#"config.option.__dict__.update({"markexpr": ""})"#,
        r#"config.option.__dict__.update(markexpr="")"#,
    ]
    .iter()
    .enumerate()
    {
        fs::write(
            root.join("conftest.py"),
            format!(
                r#"import pytest

@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config, items):
    {update_stmt}

def pytest_collection_finish(session):
    count = sum(case.get_closest_marker("real_ray") is not None for case in session.items)
    if count == 0:
        return
    session.total = len(session.items)
"#
            ),
        )
        .unwrap();
        let mut case_run = run.clone();
        case_run.cache_dir = Some(root.parent().unwrap().join(format!("cache-markexpr-{idx}")));
        let outcome = execute_unified_run(&UnifiedRunOptions {
            run: case_run,
            cache: true,
            tia: true,
            changed_files: vec!["tests/test_1.py".into()],
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(
            outcome
                .report
                .schedule_diagnostics
                .as_ref()
                .unwrap()
                .collection_hook_scope,
            pyrn_runner::protocol::CollectionScope::PerWorker,
            "{update_stmt}: {outcome:?}"
        );
        assert_eq!(
            (
                outcome.report.exit_code,
                outcome.report.passed,
                outcome.report.tests_cached
            ),
            (0, 4, 0),
            "{update_stmt}: {outcome:?}"
        );
    }
}
