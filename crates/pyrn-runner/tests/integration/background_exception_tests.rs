//! Background exceptions must retain pytest warning policy and item attribution.

use pyrn_runner::{ExecVerdict, RunConfig, TestOutcome, execute_cold_run};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

fn test_python() -> Option<String> {
    let python = std::env::var("PYRN_TEST_PYTHON").unwrap_or_else(|_| "python".to_owned());
    Command::new(&python)
        .args(["-c", "import pytest"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
        .then_some(python)
}

fn write_background_suite(repo: &Path) {
    fs::write(
        repo.join("conftest.py"),
        r#"import json
from pathlib import Path

def pytest_warning_recorded(warning_message, when, nodeid, location):
    with (Path(__file__).parent / "warnings.jsonl").open("a", encoding="utf-8") as output:
        output.write(json.dumps({
            "category": warning_message.category.__name__,
            "when": when,
            "nodeid": nodeid,
        }) + "\n")
"#,
    )
    .unwrap();
    fs::write(
        repo.join("test_background.py"),
        r#"import gc
import threading

def raise_in_thread():
    raise ValueError("background thread failure")

def test_01_thread():
    thread = threading.Thread(target=raise_in_thread)
    thread.start()
    thread.join()

def test_02_after_thread():
    assert True

def test_03_unraisable():
    class Broken:
        def __del__(self):
            raise ValueError("background destructor failure")
    broken = Broken()
    del broken
    gc.collect()

def test_04_after_unraisable():
    assert True
"#,
    )
    .unwrap();
}

fn read_warnings(repo: &Path) -> Vec<Value> {
    fs::read_to_string(repo.join("warnings.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).expect("warning event"))
        .collect()
}

fn assert_warning_attribution(events: &[Value], policy: &str) {
    if policy != "default" {
        assert!(
            events.is_empty(),
            "{policy}: unexpected warnings: {events:?}"
        );
        return;
    }
    assert_eq!(events.len(), 2, "warnings must be emitted once: {events:?}");
    for (category, nodeid) in [
        ("PytestUnhandledThreadExceptionWarning", "test_01_thread"),
        ("PytestUnraisableExceptionWarning", "test_03_unraisable"),
    ] {
        let event = events
            .iter()
            .find(|event| event["category"] == category)
            .unwrap_or_else(|| panic!("missing {category}: {events:?}"));
        assert_eq!(event["when"], "runtest");
        assert_eq!(event["nodeid"], format!("test_background.py::{nodeid}"));
    }
}

#[tokio::test]
async fn background_exception_policy_and_attribution_match_pytest() {
    let Some(python) = test_python() else {
        return;
    };
    for policy in ["default", "error", "ignore"] {
        let args: Vec<String> = if policy == "default" {
            Vec::new()
        } else {
            vec!["-W".to_owned(), policy.to_owned()]
        };
        let ordinary = tempfile::tempdir().unwrap();
        write_background_suite(ordinary.path());
        let output = Command::new(&python)
            .args(["-m", "pytest", "-q", "test_background.py"])
            .args(&args)
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .current_dir(ordinary.path())
            .output()
            .expect("ordinary pytest");
        let expected_exit = i32::from(policy == "error");
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "pytest {policy}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let ordinary_warnings = read_warnings(ordinary.path());
        assert_warning_attribution(&ordinary_warnings, policy);

        for fast_path in [true, false] {
            let repo = tempfile::tempdir().unwrap();
            let cache = tempfile::tempdir().unwrap();
            write_background_suite(repo.path());
            let report = execute_cold_run(&RunConfig {
                project_root: repo.path().to_path_buf(),
                python_exe: python.clone(),
                targets: vec!["test_background.py".to_owned()],
                workers: Some(1),
                cache_dir: Some(cache.path().to_path_buf()),
                extra_pytest_args: args.clone(),
                env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned())]
                    .into_iter()
                    .collect(),
                fast_path,
                sqlite_template: false,
                ..RunConfig::default()
            })
            .await
            .expect("background exception run");
            assert_eq!(report.exit_code, expected_exit, "{policy}: {report:?}");
            assert_eq!(report.results.len(), 4, "{policy}: {report:?}");
            assert_eq!(report.fast_path_tests, 0, "active hooks require pytest");
            assert_eq!(
                report.verdict,
                if policy == "error" {
                    ExecVerdict::Failed
                } else {
                    ExecVerdict::Pass
                }
            );
            for (name, category) in [
                ("test_01_thread", "PytestUnhandledThreadExceptionWarning"),
                ("test_03_unraisable", "PytestUnraisableExceptionWarning"),
                ("test_02_after_thread", ""),
                ("test_04_after_unraisable", ""),
            ] {
                let record = report
                    .results
                    .iter()
                    .find(|record| record.nodeid.ends_with(name))
                    .expect("test result");
                let fails = policy == "error" && !category.is_empty();
                assert_eq!(
                    record.outcome,
                    if fails {
                        TestOutcome::Failed
                    } else {
                        TestOutcome::Passed
                    },
                    "{policy}, fast_path={fast_path}: {record:?}"
                );
                if fails {
                    assert!(record.longrepr.as_deref().unwrap_or("").contains(category));
                }
            }
            let warnings = read_warnings(repo.path());
            assert_warning_attribution(&warnings, policy);
            assert_eq!(
                warnings, ordinary_warnings,
                "warning policy must match pytest"
            );
        }
    }
}

#[tokio::test]
async fn each_background_plugin_requires_full_protocol_when_enabled_alone() {
    let Some(python) = test_python() else {
        return;
    };
    for (disabled, selected, category) in [
        (
            "no:unraisableexception",
            "thread",
            "PytestUnhandledThreadExceptionWarning",
        ),
        (
            "no:threadexception",
            "unraisable",
            "PytestUnraisableExceptionWarning",
        ),
    ] {
        let repo = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_background_suite(repo.path());
        let report = execute_cold_run(&RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            workers: Some(1),
            cache_dir: Some(cache.path().to_path_buf()),
            keyword: Some(selected.to_owned()),
            extra_pytest_args: ["-p", disabled, "-W", "error"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned())]
                .into_iter()
                .collect(),
            sqlite_template: false,
            ..RunConfig::default()
        })
        .await
        .expect("individual background plugin");
        assert_eq!(report.exit_code, 1, "{disabled}: {report:?}");
        assert_eq!(report.results.len(), 2);
        assert_eq!(report.failed, 1);
        assert_eq!(report.passed, 1);
        assert_eq!(report.fast_path_tests, 0, "{disabled}: {report:?}");
        let failure = report
            .results
            .iter()
            .find(|record| record.outcome == TestOutcome::Failed)
            .expect("background failure");
        assert!(!failure.nodeid.contains("after_"), "{failure:?}");
        assert!(failure.longrepr.as_deref().unwrap_or("").contains(category));
    }
}

#[tokio::test]
async fn disabling_background_plugins_still_runs_the_pytest_protocol() {
    let Some(python) = test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::write(
        repo.path().join("test_pure.py"),
        "def test_pure():\n    assert True\n",
    )
    .unwrap();
    // The legacy opt-in must never suppress a real autouse fixture, including
    // when neither of pytest's background exception plugins is enabled.
    fs::write(
        repo.path().join(".pyrn.toml"),
        "pure_autouse_guards = [\"prepare\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("test_guard.py"),
        r#"import pytest

prepared = False

@pytest.fixture(autouse=True)
def prepare(request):
    request.module.prepared = True

def test_guard():
    assert prepared
"#,
    )
    .unwrap();
    let report = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python,
        workers: Some(1),
        cache_dir: Some(cache.path().to_path_buf()),
        extra_pytest_args: ["-p", "no:threadexception", "-p", "no:unraisableexception"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned())]
            .into_iter()
            .collect(),
        sqlite_template: false,
        ..RunConfig::default()
    })
    .await
    .expect("explicit plugin opt-out");
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.passed, 2, "{report:?}");
    assert_eq!(report.fast_path_tests, 0, "{report:?}");
    assert!(report.results.iter().all(|result| !result.fast_path));
}
