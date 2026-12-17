//! Integration tests for cold-run UX progress and bounded post-`SessionClosed` worker exit (#596).

use pyrn_runner::{ExecVerdict, LogProgress, RunConfig, execute_cold_run};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

fn test_python() -> Option<String> {
    if let Ok(p) = std::env::var("PYRN_TEST_PYTHON")
        && !p.trim().is_empty()
    {
        return Some(p);
    }
    for cand in ["python", "python3"] {
        if Command::new(cand)
            .args(["-c", "import pytest"])
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some(cand.to_owned());
        }
    }
    None
}

fn has_coverage(python: &str) -> bool {
    Command::new(python)
        .args(["-c", "import coverage"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn write_sessionfinish_conftest(repo: &Path, marker_file: &Path) {
    let marker_json = serde_json::to_string(&marker_file.to_string_lossy()).unwrap();
    fs::write(
        repo.join("conftest.py"),
        format!(
            "def pytest_sessionfinish(session, exitstatus):\n\
             \x20\x20\x20\x20with open({marker_json}, 'a', encoding='utf-8') as f:\n\
             \x20\x20\x20\x20\x20\x20\x20\x20f.write(f'finished:{{exitstatus}}\\n')\n"
        ),
    )
    .unwrap();
}

#[tokio::test]
async fn cold_run_bounds_post_session_closed_exit_wait_for_lingering_non_daemon_thread() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let marker = tmp.path().join("session_finished.txt");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    write_sessionfinish_conftest(&repo, &marker);
    fs::write(
        repo.join("tests/test_lingering_thread.py"),
        concat!(
            "import threading\n",
            "import time\n",
            "\n",
            "def test_spawns_lingering_non_daemon_thread():\n",
            "    t = threading.Thread(target=time.sleep, args=(30,), daemon=False)\n",
            "    t.start()\n",
            "    assert t.is_alive()\n",
        ),
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_fast_sibling.py"),
        "def test_fast():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();

    let cfg = RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(2),
        cache_dir: Some(cache),
        test_timeout_secs: 20,
        log_progress: Some(LogProgress::new(false)),
        ..RunConfig::default()
    };

    let t0 = Instant::now();
    let report = execute_cold_run(&cfg)
        .await
        .expect("cold run should succeed");
    let elapsed = t0.elapsed();

    assert_eq!(report.exit_code, 0, "unexpected report: {report:?}");
    assert_eq!(report.verdict, ExecVerdict::Pass, "{report:?}");
    assert_eq!(report.passed, 2, "{report:?}");
    assert_eq!(report.errors, 0, "{report:?}");
    assert_eq!(report.failed, 0, "{report:?}");
    assert!(
        marker.is_file(),
        "pytest_sessionfinish must have completed before bounded post-SessionClosed exit"
    );
    let marker_body = fs::read_to_string(&marker).unwrap();
    assert!(
        marker_body.contains("finished:0"),
        "expected clean session finish status, got: {marker_body:?}"
    );
    assert!(
        elapsed < Duration::from_secs(8),
        "lingering non-daemon thread should be bounded after SessionClosed instead of stalling 15-30s (took {elapsed:?})"
    );
}

#[tokio::test]
async fn cold_run_lingering_non_daemon_thread_preserves_coverage_shard_flush() {
    let Some(python) = test_python() else {
        return;
    };
    if !has_coverage(&python) {
        return;
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let marker = tmp.path().join("session_finished.txt");
    let cov_out = tmp.path().join(".coverage");
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    fs::write(repo.join("pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.join("pkg/work.py"),
        "def compute(x):\n    return x * 2\n",
    )
    .unwrap();
    write_sessionfinish_conftest(&repo, &marker);
    fs::write(
        repo.join("tests/test_cov_lingering.py"),
        concat!(
            "import threading\n",
            "import time\n",
            "from pkg.work import compute\n",
            "\n",
            "def test_cov_and_lingering_thread():\n",
            "    t = threading.Thread(target=time.sleep, args=(30,), daemon=False)\n",
            "    t.start()\n",
            "    assert compute(21) == 42\n",
        ),
    )
    .unwrap();

    let cfg = RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(1),
        cache_dir: Some(cache),
        test_timeout_secs: 20,
        cov_sysmon: true,
        cov_source: vec!["pkg".to_owned()],
        cov_out: Some(cov_out.clone()),
        log_progress: Some(LogProgress::new(false)),
        ..RunConfig::default()
    };

    let t0 = Instant::now();
    let report = execute_cold_run(&cfg)
        .await
        .expect("cold run with coverage should succeed");
    let elapsed = t0.elapsed();

    assert_eq!(report.exit_code, 0, "{report:?}");
    assert_eq!(report.verdict, ExecVerdict::Pass, "{report:?}");
    assert_eq!(report.passed, 1, "{report:?}");
    assert_eq!(report.errors, 0, "{report:?}");
    assert!(marker.is_file(), "pytest_sessionfinish should have run");
    assert!(
        report.coverage_file.is_some() && cov_out.is_file(),
        "coverage shard must be flushed before SessionClosed and merged: {report:?}"
    );
    assert!(
        fs::metadata(&cov_out).unwrap().len() > 0,
        "merged .coverage database must be non-empty"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "coverage run with lingering non-daemon thread should not stall 15-30s (took {elapsed:?})"
    );
}
