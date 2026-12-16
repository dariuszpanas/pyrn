//! Reruns must narrow execution only after the original collection hooks run.
use std::fs;
use std::process::Command;

use pyrn_runner::{ENV_REMOVE_SENTINEL, RunConfig, execute_cold_run};

#[tokio::test]
async fn retrying_only_the_failure_preserves_the_sibling_inventory() {
    let python = std::env::var("PYRN_TEST_PYTHON").unwrap_or_else(|_| "python".into());
    if !Command::new(&python)
        .args(["-c", "import pytest"])
        .output()
        .is_ok_and(|out| out.status.success())
    {
        assert!(std::env::var_os("PYRN_TEST_PYTHON").is_none());
        return;
    }

    // Cover the final retry pass and the inline --maxfail pass.
    for (workers, maxfail) in [(2, None), (1, Some(1))] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project");
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
        fs::write(
            root.join("conftest.py"),
            "def pytest_collection_finish(session): session.count = len(session.items)\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_a.py"),
            r#"from pathlib import Path

def test_sibling():
    with Path(__file__).with_suffix(".log").open("a") as out:
        out.write("ran")
"#,
        )
        .unwrap();
        fs::write(
            root.join("tests/test_b.py"),
            "def test_only_item(request): assert request.session.count == 1\n",
        )
        .unwrap();
        let report = execute_cold_run(&RunConfig {
            project_root: root.clone(),
            cache_dir: Some(tmp.path().join("cache")),
            python_exe: python.clone(),
            workers: Some(workers),
            reruns: 1,
            maxfail,
            env_overrides: [
                ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into()),
                ("PYTEST_ADDOPTS".into(), ENV_REMOVE_SENTINEL.into()),
                ("PYTEST_PLUGINS".into(), ENV_REMOVE_SENTINEL.into()),
            ]
            .into(),
            ..RunConfig::default()
        })
        .await
        .unwrap();
        assert_eq!(
            (report.exit_code, report.passed, report.failed, report.flaky),
            (1, 1, 1, 0),
            "{maxfail:?}: {report:?}"
        );
        assert!(
            report
                .results
                .iter()
                .any(|r| { r.nodeid.ends_with("::test_only_item") && r.attempts == 2 })
        );
        assert_eq!(
            fs::read_to_string(root.join("tests/test_a.log")).unwrap(),
            "ran"
        );
    }
}
