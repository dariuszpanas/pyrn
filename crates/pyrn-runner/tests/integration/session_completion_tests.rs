use pyrn_runner::{
    DaemonResponse, DaemonServeConfig, ExecVerdict, RunConfig, SlotRole, UnifiedRunOptions,
    build_compact_receipt, daemon_status, daemon_stop, execute_unified_run, serve_daemon,
};
use std::{fs, path::Path, process::Command, time::Duration};

fn test_python() -> Option<String> {
    if let Ok(python) = std::env::var("PYRN_TEST_PYTHON") {
        assert!(
            Command::new(&python)
                .args(["-c", "import pytest"])
                .status()
                .unwrap()
                .success()
        );
        return Some(python);
    }
    ["python", "python3"]
        .into_iter()
        .find(|python| {
            Command::new(python)
                .args(["-c", "import pytest"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        })
        .map(str::to_owned)
}

fn options(repo: &Path, cache: &Path, python: &str, daemon: bool) -> UnifiedRunOptions {
    UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.to_owned(),
            python_exe: python.to_owned(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache.to_owned()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon,
        cache: true,
        ..UnifiedRunOptions::default()
    }
}

fn fixture(repo: &Path, hook: &str, test: &str) {
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(repo.join("conftest.py"), hook).unwrap();
    fs::write(repo.join("tests/test_completion.py"), test).unwrap();
}

fn pytest_status(repo: &Path, python: &str) -> i32 {
    let output = Command::new(python)
        .args(["-m", "pytest", "-q", "-p", "no:cacheprovider"])
        .current_dir(repo)
        .output()
        .unwrap();
    output.status.code().unwrap()
}

fn assert_failure(out: &pyrn_runner::UnifiedRunOutcome, expected_errors: usize) {
    assert_eq!(out.report.exit_code, 1, "{out:?}");
    assert_eq!(out.report.verdict, ExecVerdict::Failed, "{out:?}");
    assert_eq!(out.report.errors, expected_errors, "{out:?}");
    assert_eq!(
        (out.report.tests_cached, out.cache_seeded),
        (0, 0),
        "{out:?}"
    );
    assert_eq!(out.report.session_finalization_required, Some(true));
    let (receipt, _) = build_compact_receipt(&out.report, &out.env_fingerprint);
    assert_eq!(receipt.verdict, ExecVerdict::Failed);
    assert!(receipt.crash_capsule.is_some());
}

#[tokio::test]
async fn sessionfinish_exitstatus_changes_match_pytest_failure_and_receipt() {
    let Some(python) = test_python() else {
        return;
    };
    for status in [0, 1, 3, 4, 5] {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let cache = temp.path().join("cache");
        fixture(
            &repo,
            &format!(
                "def pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = {status}\n"
            ),
            "def test_pass():\n    assert True\n",
        );
        assert_eq!(pytest_status(&repo, &python), status);
        let out = execute_unified_run(&options(&repo, &cache, &python, false))
            .await
            .unwrap();
        assert_eq!(out.report.passed, 1, "{out:?}");
        if status == 0 {
            assert_eq!(
                (out.report.exit_code, out.report.errors, out.cache_seeded),
                (0, 0, 0),
                "{out:?}"
            );
            assert_eq!(out.report.session_finalization_required, Some(true));
        } else {
            assert_failure(&out, 1);
            assert!(out.report.results.iter().any(
                |row| row.nodeid.starts_with("<session teardown:")
                    && row.longrepr.as_deref().is_some_and(|message| {
                        message.contains(&format!("exit status from 0 to {status}"))
                    })
            ));
        }
    }
}

#[tokio::test]
async fn sessionfinish_exceptions_stay_errors_and_prior_test_failure_is_not_counted_twice() {
    let Some(python) = test_python() else {
        return;
    };
    for hook in [
        "def pytest_sessionfinish(session, exitstatus):\n    raise RuntimeError('completion rejected')\n",
        "import pytest\ndef pytest_sessionfinish(session, exitstatus):\n    pytest.exit('completion rejected', returncode=3)\n",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        fixture(&repo, hook, "def test_pass():\n    assert True\n");
        assert_ne!(pytest_status(&repo, &python), 0);
        let out = execute_unified_run(&options(&repo, &temp.path().join("cache"), &python, false))
            .await
            .unwrap();
        assert_failure(&out, 1);
        assert!(out.report.results.iter().any(|row| {
            row.longrepr
                .as_deref()
                .is_some_and(|message| message.contains("completion rejected"))
        }));
    }
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fixture(
        &repo,
        "def pytest_sessionfinish(session, exitstatus):\n    assert exitstatus == 1\n",
        "def test_fail():\n    assert False\n",
    );
    assert_eq!(pytest_status(&repo, &python), 1);
    let out = execute_unified_run(&options(&repo, &temp.path().join("cache"), &python, false))
        .await
        .unwrap();
    assert_failure(&out, 0);
    assert_eq!(
        (out.report.failed, out.report.results.len()),
        (1, 1),
        "{out:?}"
    );
}

#[tokio::test]
async fn completion_validation_cannot_be_skipped_by_test_or_empty_collection_cache() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let gate = temp.path().join("completion_status.txt");
    fs::write(&gate, "0").unwrap();
    fixture(
        &repo,
        &format!(
            "from pathlib import Path\ndef pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = int(Path({}).read_text())\n",
            serde_json::to_string(&gate.to_string_lossy()).unwrap()
        ),
        "def test_pass():\n    assert True\n",
    );
    let opts = options(&repo, &temp.path().join("cache"), &python, false);
    // External completion state changes with byte-for-byte identical test/config source.
    let pass = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (pass.report.exit_code, pass.report.passed, pass.cache_seeded),
        (0, 1, 0),
        "{pass:?}"
    );
    fs::write(&gate, "1").unwrap();
    for _ in 0..2 {
        let fail = execute_unified_run(&opts).await.unwrap();
        assert_failure(&fail, 1);
    }
    let mut deselected = opts.clone();
    deselected.run.keyword = Some("absent_name".to_owned());
    for status in ["0", "1", "1"] {
        fs::write(&gate, status).unwrap();
        let out = execute_unified_run(&deselected).await.unwrap();
        assert_eq!(
            (out.cache_seeded, out.report.empty_collection_cached),
            (0, 0),
            "{out:?}"
        );
        assert_eq!(out.report.total_collected, 0, "{out:?}");
        if status == "1" {
            assert_failure(&out, 1);
        }
    }
}

#[tokio::test]
async fn warm_completion_finishes_before_each_response_and_never_seeds_cas() {
    let Some(python) = test_python() else {
        return;
    };
    check_warm_completion(&python, false).await;
}

#[tokio::test]
async fn terminal_summary_validation_finishes_before_each_warm_response() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fixture(
        &repo,
        "def pytest_terminal_summary(terminalreporter, exitstatus, config):\n    raise RuntimeError('terminal summary rejected')\n",
        "def test_pass():\n    assert True\n",
    );
    assert_ne!(pytest_status(&repo, &python), 0);
    let cold = execute_unified_run(&options(&repo, &temp.path().join("cache"), &python, false))
        .await
        .unwrap();
    assert_failure(&cold, 1);
    assert!(cold.report.results.iter().any(|row| {
        row.longrepr
            .as_deref()
            .is_some_and(|message| message.contains("terminal summary rejected"))
    }));
    check_warm_completion(&python, true).await;
}

async fn check_warm_completion(python: &str, terminal_summary: bool) {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    let gate = temp.path().join("completion_status.txt");
    let log = temp.path().join("completion_log.txt");
    let hook = if terminal_summary {
        "def pytest_terminal_summary(terminalreporter, exitstatus, config):"
    } else {
        "def pytest_sessionfinish(session, exitstatus):"
    };
    let finish = if terminal_summary {
        "if status:\n        raise RuntimeError('terminal summary rejected')"
    } else {
        "session.exitstatus = status"
    };
    fixture(
        &repo,
        &format!(
            "from pathlib import Path\n{hook}\n    with open({}, 'a') as stream:\n        stream.write('finished\\n')\n    status = int(Path({}).read_text())\n    {finish}\n",
            serde_json::to_string(&log.to_string_lossy()).unwrap(),
            serde_json::to_string(&gate.to_string_lossy()).unwrap()
        ),
        "def test_pass():\n    assert True\n",
    );
    fs::write(&gate, "0").unwrap();
    let cfg = DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.to_owned(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move {
        serve_daemon(cfg).await.unwrap();
    });
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(&repo, python, SlotRole::Verify, Some(&cache)).await
            && workers_total > 0
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "daemon did not become ready");
    let opts = options(&repo, &cache, python, true);
    for (index, status) in ["0", "1", "0"].into_iter().enumerate() {
        fs::write(&gate, status).unwrap();
        let out = execute_unified_run(&opts).await.unwrap();
        assert_eq!(
            fs::read_to_string(&log).unwrap().lines().count(),
            index + 1,
            "response preceded completion: {out:?}"
        );
        assert_eq!(
            (out.report.tests_cached, out.cache_seeded),
            (0, 0),
            "{out:?}"
        );
        assert_eq!(out.report.session_finalization_required, Some(true));
        if status == "1" {
            assert_failure(&out, 1);
        } else {
            assert_eq!(
                (out.report.exit_code, out.report.passed, out.report.errors),
                (0, 1, 0),
                "{out:?}"
            );
        }
    }
    daemon_stop(&repo, python, SlotRole::Verify, Some(&cache))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fs::read_to_string(&log).unwrap().lines().count(),
        3,
        "sessions should finalize exactly once"
    );
}

#[tokio::test]
async fn unfinished_session_completion_times_out_to_an_error() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fixture(
        &repo,
        "import time\ndef pytest_sessionfinish(session, exitstatus):\n    time.sleep(60)\n",
        "def test_pass():\n    assert True\n",
    );
    let out = execute_unified_run(&options(&repo, &temp.path().join("cache"), &python, false))
        .await
        .unwrap();
    assert_failure(&out, 1);
    assert!(out.report.results.iter().any(|row| {
        row.longrepr
            .as_deref()
            .is_some_and(|message| message.contains("session shutdown timed out"))
    }));
}
