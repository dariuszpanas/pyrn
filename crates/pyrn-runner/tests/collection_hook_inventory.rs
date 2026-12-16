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
