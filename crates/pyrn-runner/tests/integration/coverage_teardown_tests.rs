//! Regression tests for issue #118: cold-run coverage must stay active through final session
//! fixture teardown, `pytest_sessionfinish`, and `pytest_unconfigure` (including failing
//! teardowns), preserve per-unit/module teardown checkpoints across worker crashes, and maintain
//! explicit warm-daemon deferred-teardown vs finalized-session coverage semantics.

use pyrn_runner::{
    DaemonResponse, DaemonServeConfig, ExecVerdict, RunConfig, SlotRole, TestOutcome,
    UnifiedRunOptions, daemon_status, daemon_stop, execute_cold_run, execute_unified_run,
    serve_daemon,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn test_python_with_coverage() -> Option<String> {
    let candidates: Vec<String> = match std::env::var("PYRN_TEST_PYTHON") {
        Ok(py) if !py.trim().is_empty() => vec![py],
        _ => vec!["python3".to_owned(), "python".to_owned()],
    };
    for py in candidates {
        let ok = Command::new(&py)
            .args(["-c", "import pytest, coverage"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Some(py);
        }
    }
    None
}

fn write_repo_file(repo: &Path, rel: &str, content: &str) {
    let path = repo.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write repo file");
}

/// Export a `.coverage` SQLite database via `coverage json` and return the file measurement entry
/// matching `file_suffix` (e.g., `"cleanup_module.py"`).
fn read_coverage_file_entry(
    python: &str,
    repo: &Path,
    cov_file: &Path,
    file_suffix: &str,
) -> (Vec<i64>, Vec<i64>, f64) {
    assert!(
        cov_file.is_file(),
        "expected coverage file to exist: {cov_file:?}"
    );
    let json_dir = tempfile::tempdir().expect("temp json dir");
    let json_path = json_dir.path().join("cov.json");
    let out = Command::new(python)
        .current_dir(repo)
        .env("COVERAGE_FILE", cov_file)
        .args(["-m", "coverage", "json", "-o", json_path.to_str().unwrap()])
        .output()
        .expect("run coverage json");
    assert!(
        out.status.success(),
        "coverage json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value =
        serde_json::from_str(&fs::read_to_string(&json_path).expect("read cov json"))
            .expect("parse cov json");
    let files = parsed["files"]
        .as_object()
        .expect("coverage json files object");
    let (_, entry) = files
        .iter()
        .find(|(k, _)| {
            let norm = k.replace('\\', "/");
            norm == file_suffix || norm.ends_with(&format!("/{file_suffix}"))
        })
        .unwrap_or_else(|| {
            panic!(
                "file '{file_suffix}' not found in coverage json keys: {:?}",
                files.keys().collect::<Vec<_>>()
            )
        });
    let executed: Vec<i64> = entry["executed_lines"]
        .as_array()
        .expect("executed_lines array")
        .iter()
        .map(|v| v.as_i64().unwrap())
        .collect();
    let missing: Vec<i64> = entry["missing_lines"]
        .as_array()
        .expect("missing_lines array")
        .iter()
        .map(|v| v.as_i64().unwrap())
        .collect();
    let pct = entry["summary"]["percent_covered"]
        .as_f64()
        .expect("percent_covered float");
    (executed, missing, pct)
}

fn suppressed_cov_config(root: &Path, python: String) -> RunConfig {
    let repo = root.join("repo");
    write_repo_file(
        &repo,
        "pytest.ini",
        "[pytest]\naddopts = --strict-markers -W error\n",
    );
    let site = root.join("site-packages");
    let stub = r#"from pathlib import Path
Path(__file__).with_name("imported").touch()
raise AssertionError("pytest-cov must stay suppressed")
"#;
    write_repo_file(&site, "pytest_cov/__init__.py", stub);
    write_repo_file(&site, "pytest_cov/plugin.py", stub);
    write_repo_file(
        &site,
        "pytest_cov-7.0.0.dist-info/METADATA",
        "Metadata-Version: 2.1\nName: pytest-cov\nVersion: 7.0.0\n",
    );
    write_repo_file(
        &site,
        "pytest_cov-7.0.0.dist-info/entry_points.txt",
        "[pytest11]\npytest_cov = pytest_cov.plugin\n",
    );
    RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(root.join("cache")),
        env_overrides: [("PYTHONPATH".to_owned(), site.to_string_lossy().into_owned())].into(),
        test_timeout_secs: 20,
        ..RunConfig::default()
    }
}

#[tokio::test]
async fn suppressed_pytest_cov_no_cover_respects_plugin_selection_and_project_marker() {
    let Some(python) = test_python_with_coverage() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = suppressed_cov_config(tmp.path(), python);
    write_repo_file(
        &cfg.project_root,
        "test_disabled.py",
        r#"import pytest

def test_disabled(request):
    with pytest.raises(pytest.fail.Exception, match="no_cover"):
        pytest.mark.no_cover
    with pytest.raises(pytest.FixtureLookupError):
        request.getfixturevalue("no_cover")
"#,
    );
    cfg.targets = vec!["test_disabled.py".to_owned()];
    let mut blocked = cfg.clone();
    blocked.extra_pytest_args = vec!["-p".to_owned(), "no:cov".to_owned()];
    let mut no_autoload = cfg.clone();
    no_autoload
        .env_overrides
        .insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into());
    for (case, run) in [("no:cov", blocked), ("no autoload", no_autoload)] {
        let report = execute_cold_run(&run).await.expect("disabled pytest-cov");
        assert_eq!(
            (report.exit_code, report.passed),
            (0, 1),
            "{case}: {report:?}"
        );
    }

    write_repo_file(
        &cfg.project_root,
        "test_project.py",
        r#"import pytest

@pytest.mark.no_cover
def test_project(no_cover, pytestconfig):
    markers = [m for m in pytestconfig.getini("markers") if m.startswith("no_cover")]
    assert markers == ["no_cover: project marker"]
"#,
    );
    let mut project = cfg.clone();
    project.targets = vec!["test_project.py".to_owned()];
    project.extra_pytest_args = vec!["-o".into(), "markers=no_cover: project marker".into()];
    let report = execute_cold_run(&project)
        .await
        .expect("project no_cover marker");
    assert_eq!((report.exit_code, report.passed), (0, 1), "{report:?}");

    // A package without a pytest11 entry point must not provide either API.
    let site = tmp.path().join("site-packages");
    fs::remove_file(site.join("pytest_cov-7.0.0.dist-info/entry_points.txt")).unwrap();
    let report = execute_cold_run(&cfg)
        .await
        .expect("missing pytest-cov entry point");
    assert_eq!((report.exit_code, report.passed), (0, 1), "{report:?}");
    assert!(!site.join("pytest_cov/imported").exists());
}

#[tokio::test]
async fn suppressed_pytest_cov_no_cover_excludes_only_marked_and_fixture_test_calls() {
    let Some(python) = test_python_with_coverage() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = suppressed_cov_config(tmp.path(), python);
    write_repo_file(
        &cfg.project_root,
        "measured.py",
        r#"def marked():
    return 1
def requested():
    return 2
def ordinary():
    return 3
def cleanup(name):
    if name == "test_marked":
        return 4
    return 5
"#,
    );
    write_repo_file(
        &cfg.project_root,
        "test_calls.py",
        r#"import pytest
import measured

@pytest.fixture
def cleanup(request):
    yield
    measured.cleanup(request.node.name)

@pytest.mark.no_cover
def test_marked(cleanup):
    assert measured.marked() == 1

def test_requested(no_cover, cleanup):
    assert measured.requested() == 2

def test_ordinary():
    assert measured.ordinary() == 3
"#,
    );
    let cov = tmp.path().join("pyrn.coverage");
    cfg.cov_sysmon = true;
    cfg.cov_out = Some(cov.clone());
    cfg.cov_source = vec!["measured".to_owned()];
    let report = execute_cold_run(&cfg)
        .await
        .expect("coverage with suppressed pytest-cov");
    assert_eq!((report.exit_code, report.passed), (0, 3), "{report:?}");
    assert!(
        !tmp.path()
            .join("site-packages/pytest_cov/imported")
            .exists()
    );
    let (executed, missing, _) =
        read_coverage_file_entry(&cfg.python_exe, &cfg.project_root, &cov, "measured.py");
    assert_eq!(missing, [2, 4]);
    assert_eq!(executed, [1, 3, 5, 6, 7, 8, 9, 10]);
}

#[tokio::test]
async fn cold_coverage_captures_session_fixture_teardown_matching_pytest_and_threshold() {
    let Some(python) = test_python_with_coverage() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().join("repo");
    write_repo_file(
        &repo,
        "cleanup_module.py",
        "def cleanup():\n    x = 42\n    return x\n",
    );
    write_repo_file(
        &repo,
        "conftest.py",
        "import pytest\nimport cleanup_module\n\n@pytest.fixture(scope='session', autouse=True)\ndef setup():\n    yield\n    cleanup_module.cleanup()\n",
    );
    write_repo_file(&repo, "test_ok.py", "def test_ok():\n    assert True\n");

    // 1. Baseline: ordinary `coverage run --source=cleanup_module -m pytest`
    let pytest_cov = tmp.path().join("pytest.coverage");
    let pytest_out = Command::new(&python)
        .current_dir(&repo)
        .env("COVERAGE_FILE", &pytest_cov)
        .args([
            "-m",
            "coverage",
            "run",
            "--source=cleanup_module",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
        ])
        .output()
        .expect("run baseline coverage pytest");
    assert!(
        pytest_out.status.success(),
        "baseline pytest failed: {}",
        String::from_utf8_lossy(&pytest_out.stderr)
    );
    let (pt_exec, pt_miss, pt_pct) =
        read_coverage_file_entry(&python, &repo, &pytest_cov, "cleanup_module.py");
    assert_eq!(pt_exec, vec![1, 2, 3]);
    assert!(pt_miss.is_empty());
    assert!((pt_pct - 100.0).abs() < 1e-6);

    // 2. Pyrn cold run with `--cov-source cleanup_module --cov-fail-under 100`
    let pyrn_cov = tmp.path().join("pyrn.coverage");
    let cache_dir = tmp.path().join("cache");
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.clone()),
        cov_sysmon: true,
        cov_out: Some(pyrn_cov.clone()),
        cov_source: vec!["cleanup_module".to_owned()],
        cov_fail_under: Some(100.0),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let rep = execute_cold_run(&cfg).await.expect("cold cov run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.exit_code, 0, "report: {rep:?}");
    assert!(
        rep.coverage_threshold_error.is_none(),
        "unexpected threshold error: {:?}",
        rep.coverage_threshold_error
    );
    let (pyrn_exec, pyrn_miss, pyrn_pct) =
        read_coverage_file_entry(&python, &repo, &pyrn_cov, "cleanup_module.py");
    assert_eq!(
        pyrn_exec, pt_exec,
        "pyrn must match pytest executed lines including session teardown"
    );
    assert_eq!(pyrn_miss, pt_miss);
    assert!((pyrn_pct - pt_pct).abs() < 1e-6);

    // 3. Threshold enforcement: adding an unexecuted line fails `--cov-fail-under 100` while
    //    still recording the cleanup lines as executed.
    write_repo_file(
        &repo,
        "cleanup_module.py",
        "def cleanup():\n    x = 42\n    return x\n\ndef unused():\n    return 99\n",
    );
    let pyrn_cov_fail = tmp.path().join("pyrn_fail.coverage");
    let cfg_fail = RunConfig {
        cov_out: Some(pyrn_cov_fail.clone()),
        ..cfg
    };
    let rep_fail = execute_cold_run(&cfg_fail)
        .await
        .expect("cold cov fail run");
    assert_eq!(
        rep_fail.verdict,
        ExecVerdict::Failed,
        "report: {rep_fail:?}"
    );
    assert_eq!(rep_fail.exit_code, 1, "report: {rep_fail:?}");
    assert!(
        rep_fail.coverage_threshold_error.is_some(),
        "expected coverage threshold error for uncovered function"
    );
    let (fail_exec, fail_miss, _) =
        read_coverage_file_entry(&python, &repo, &pyrn_cov_fail, "cleanup_module.py");
    assert_eq!(fail_exec, vec![1, 2, 3, 5]);
    assert_eq!(fail_miss, vec![6]);
}

#[tokio::test]
async fn cold_coverage_failing_session_teardown_persists_measured_lines_and_fails_run() {
    let Some(python) = test_python_with_coverage() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().join("repo");
    write_repo_file(
        &repo,
        "cleanup_module.py",
        "def cleanup_before_error():\n    val = 7\n    return val\n",
    );
    write_repo_file(
        &repo,
        "conftest.py",
        "import pytest\nimport cleanup_module\n\n@pytest.fixture(scope='session', autouse=True)\ndef failing_session_fix():\n    yield\n    cleanup_module.cleanup_before_error()\n    raise RuntimeError('session teardown boom')\n",
    );
    write_repo_file(&repo, "test_ok.py", "def test_ok():\n    assert True\n");

    let cov_out = tmp.path().join("failing_teardown.coverage");
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache")),
        cov_sysmon: true,
        cov_out: Some(cov_out.clone()),
        cov_source: vec!["cleanup_module".to_owned()],
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let rep = execute_cold_run(&cfg)
        .await
        .expect("cold failing teardown run");
    assert_eq!(rep.verdict, ExecVerdict::Failed, "report: {rep:?}");
    assert_eq!(rep.exit_code, 1, "report: {rep:?}");
    assert_eq!(rep.errors, 1, "expected session teardown error: {rep:?}");
    assert!(
        rep.results.iter().any(|r| {
            r.nodeid.starts_with("<session teardown:")
                && r.longrepr
                    .as_deref()
                    .is_some_and(|msg| msg.contains("session teardown boom"))
        }),
        "expected session teardown error record: {:?}",
        rep.results
    );

    let (exec, miss, pct) = read_coverage_file_entry(&python, &repo, &cov_out, "cleanup_module.py");
    assert_eq!(
        exec,
        vec![1, 2, 3],
        "failing session teardown must still persist executed cleanup lines"
    );
    assert!(miss.is_empty());
    assert!((pct - 100.0).abs() < 1e-6);
}

#[tokio::test]
async fn cold_coverage_captures_sessionfinish_and_unconfigure_hooks() {
    let Some(python) = test_python_with_coverage() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().join("repo");
    write_repo_file(
        &repo,
        "hooks_module.py",
        "def on_teardown():\n    a = 1\n    return a\n\ndef on_sessionfinish():\n    b = 2\n    return b\n\ndef on_unconfigure():\n    c = 3\n    return c\n",
    );
    write_repo_file(
        &repo,
        "conftest.py",
        "import pytest\nimport hooks_module\n\n@pytest.fixture(scope='session', autouse=True)\ndef sess():\n    yield\n    hooks_module.on_teardown()\n\ndef pytest_sessionfinish(session, exitstatus):\n    hooks_module.on_sessionfinish()\n\ndef pytest_unconfigure(config):\n    hooks_module.on_unconfigure()\n",
    );
    write_repo_file(&repo, "test_ok.py", "def test_ok():\n    assert True\n");

    let cov_ok = tmp.path().join("hooks_ok.coverage");
    let cfg_ok = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_ok")),
        cov_sysmon: true,
        cov_out: Some(cov_ok.clone()),
        cov_source: vec!["hooks_module".to_owned()],
        cov_fail_under: Some(100.0),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let rep_ok = execute_cold_run(&cfg_ok).await.expect("hooks ok run");
    assert_eq!(rep_ok.verdict, ExecVerdict::Pass, "report: {rep_ok:?}");
    assert_eq!(rep_ok.exit_code, 0, "report: {rep_ok:?}");
    let (_, miss_ok, pct_ok) = read_coverage_file_entry(&python, &repo, &cov_ok, "hooks_module.py");
    assert!(
        miss_ok.is_empty(),
        "expected 100% coverage across teardown, sessionfinish, and unconfigure; missing={miss_ok:?}"
    );
    assert!((pct_ok - 100.0).abs() < 1e-6);

    // Failing pytest_sessionfinish still persists coverage across teardown, sessionfinish, and
    // unconfigure while failing the run.
    write_repo_file(
        &repo,
        "conftest.py",
        "import pytest\nimport hooks_module\n\n@pytest.fixture(scope='session', autouse=True)\ndef sess():\n    yield\n    hooks_module.on_teardown()\n\ndef pytest_sessionfinish(session, exitstatus):\n    hooks_module.on_sessionfinish()\n    raise RuntimeError('sessionfinish boom')\n\ndef pytest_unconfigure(config):\n    hooks_module.on_unconfigure()\n",
    );
    let cov_err = tmp.path().join("hooks_err.coverage");
    let cfg_err = RunConfig {
        cov_out: Some(cov_err.clone()),
        cov_fail_under: None,
        cache_dir: Some(tmp.path().join("cache_err")),
        ..cfg_ok
    };
    let rep_err = execute_cold_run(&cfg_err).await.expect("hooks err run");
    assert_eq!(rep_err.verdict, ExecVerdict::Failed, "report: {rep_err:?}");
    assert_eq!(rep_err.exit_code, 1);
    assert!(
        rep_err.results.iter().any(|r| {
            r.longrepr
                .as_deref()
                .is_some_and(|m| m.contains("sessionfinish boom"))
        }),
        "expected sessionfinish error in results: {:?}",
        rep_err.results
    );
    let (_, miss_err, pct_err) =
        read_coverage_file_entry(&python, &repo, &cov_err, "hooks_module.py");
    assert!(
        miss_err.is_empty(),
        "failing sessionfinish must still persist measured lines; missing={miss_err:?}"
    );
    assert!((pct_err - 100.0).abs() < 1e-6);
}

#[tokio::test]
async fn cold_coverage_preserves_module_teardown_and_crash_checkpoints() {
    let Some(python) = test_python_with_coverage() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().join("repo");
    let pid_log = tmp.path().join("pids.log");
    let pid_log_json = serde_json::to_string(&pid_log.to_string_lossy()).unwrap();
    write_repo_file(
        &repo,
        "mod_cleanup.py",
        "def work():\n    a = 10\n    return a\n\ndef mod_teardown():\n    b = 20\n    return b\n",
    );
    // Give each directory its own conftest.py so the two files stay in separate work units on the
    // single Hermetic worker, and give `tests/a/test_1_good.py` more tests so LPT schedules it
    // before `tests/b/test_2_crash.py`. Unit 1 completes and tears down its module fixture, then
    // unit 2 immediately hard-crashes the exact same worker PID with `os._exit(1)` so shutdown
    // `finally:` never runs on that worker.
    write_repo_file(&repo, "tests/a/conftest.py", "");
    write_repo_file(
        &repo,
        "tests/a/test_1_good.py",
        &format!(
            "import os\nfrom pathlib import Path\nimport pytest\nimport mod_cleanup\n\nPID_LOG = Path({pid_log_json})\n\n@pytest.fixture(scope='module')\ndef mod_fix():\n    yield\n    mod_cleanup.mod_teardown()\n\ndef test_ok_1(mod_fix):\n    with PID_LOG.open('a', encoding='utf-8') as fh:\n        fh.write(f'good:{{os.getpid()}}\\n')\n    assert mod_cleanup.work() == 10\n\ndef test_ok_2(mod_fix):\n    assert mod_cleanup.work() == 10\n\ndef test_ok_3(mod_fix):\n    assert mod_cleanup.work() == 10\n"
        ),
    );
    write_repo_file(&repo, "tests/b/conftest.py", "");
    write_repo_file(
        &repo,
        "tests/b/test_2_crash.py",
        &format!(
            "import os\nfrom pathlib import Path\n\nPID_LOG = Path({pid_log_json})\n\ndef test_crash():\n    with PID_LOG.open('a', encoding='utf-8') as fh:\n        fh.write(f'crash:{{os.getpid()}}\\n')\n    os._exit(1)\n"
        ),
    );

    let cov_out = tmp.path().join("crash_checkpoint.coverage");
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache")),
        cov_sysmon: true,
        cov_out: Some(cov_out.clone()),
        cov_source: vec!["mod_cleanup".to_owned()],
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let rep = execute_cold_run(&cfg).await.expect("crash checkpoint run");
    assert!(
        rep.results
            .iter()
            .any(|r| r.nodeid.contains("test_ok_1") && r.outcome == TestOutcome::Passed),
        "expected test_ok_1 to pass: {:?}",
        rep.results
    );
    assert!(
        rep.results
            .iter()
            .any(|r| r.nodeid.contains("test_crash") && r.outcome == TestOutcome::Crashed),
        "expected test_crash to record Crashed: {:?}",
        rep.results
    );
    let pid_lines: Vec<String> = fs::read_to_string(&pid_log)
        .expect("read pid log")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        pid_lines.len(),
        2,
        "expected good then crash: {pid_lines:?}"
    );
    let good_pid = pid_lines[0]
        .strip_prefix("good:")
        .expect("good unit must execute before crash unit");
    let crash_pid = pid_lines[1]
        .strip_prefix("crash:")
        .expect("crash unit must execute second");
    assert_eq!(
        good_pid, crash_pid,
        "crash must happen in the same worker PID so shutdown finally never saves unit 1"
    );

    let (_, miss, pct) = read_coverage_file_entry(&python, &repo, &cov_out, "mod_cleanup.py");
    assert!(
        miss.is_empty(),
        "completed unit's test and module teardown coverage must survive a later worker crash; missing={miss:?}"
    );
    assert!((pct - 100.0).abs() < 1e-6);
}

async fn start_test_daemon(repo: &Path, cache: &Path, python: &str) -> tokio::task::JoinHandle<()> {
    let cfg = DaemonServeConfig {
        project_root: repo.to_path_buf(),
        python_exe: python.to_owned(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move {
        serve_daemon(cfg).await.unwrap();
    });
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(repo, python, SlotRole::Verify, Some(cache)).await
            && workers_total > 0
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "warm daemon did not become ready");
    handle
}

#[tokio::test]
async fn warm_daemon_deferred_session_teardown_vs_finalized_session_coverage() {
    let Some(python) = test_python_with_coverage() else {
        return;
    };

    // Part A: Standard warm daemon — session fixtures intentionally stay alive across runs.
    // Module teardown IS measured during the run; deferred session teardown has NOT executed and
    // is NOT included in the completed run's coverage (nor mutated retroactively on daemon stop).
    let tmp_warm = tempfile::tempdir().expect("temp warm repo");
    let repo_warm = tmp_warm.path().join("repo");
    let cache_warm = tmp_warm.path().join("cache");
    let log_warm = tmp_warm.path().join("lifecycle.log");
    write_repo_file(
        &repo_warm,
        "warm_mod.py",
        "def mod_cleanup():\n    a = 11\n    return a\n\ndef deferred_session_cleanup():\n    b = 22\n    return b\n",
    );
    write_repo_file(
        &repo_warm,
        "conftest.py",
        &format!(
            "from pathlib import Path\nimport pytest\nimport warm_mod\n\nLOG = Path({})\n\n@pytest.fixture(scope='session', autouse=True)\ndef keep_warm():\n    with LOG.open('a', encoding='utf-8') as fh:\n        fh.write('setup\\n')\n    yield\n    with LOG.open('a', encoding='utf-8') as fh:\n        fh.write('teardown\\n')\n    warm_mod.deferred_session_cleanup()\n",
            serde_json::to_string(&log_warm.to_string_lossy()).unwrap()
        ),
    );
    write_repo_file(
        &repo_warm,
        "tests/test_warm.py",
        "import pytest\nimport warm_mod\n\n@pytest.fixture(scope='module')\ndef mod_fix():\n    yield\n    warm_mod.mod_cleanup()\n\ndef test_warm(mod_fix):\n    assert True\n",
    );

    let handle_warm = start_test_daemon(&repo_warm, &cache_warm, &python).await;

    let cov_warm: PathBuf = tmp_warm.path().join("warm.coverage");
    let opts_warm_cov = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo_warm.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache_warm.clone()),
            cov_sysmon: true,
            cov_out: Some(cov_warm.clone()),
            cov_source: vec!["warm_mod".to_owned()],
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        ..UnifiedRunOptions::default()
    };
    let out1 = execute_unified_run(&opts_warm_cov)
        .await
        .expect("warm daemon cov run 1");
    assert_eq!(out1.report.verdict, ExecVerdict::Pass, "{out1:?}");
    assert_eq!(out1.report.session_finalization_required, Some(false));
    let log_after_1 = fs::read_to_string(&log_warm).expect("read lifecycle log");
    assert_eq!(
        log_after_1.lines().collect::<Vec<_>>(),
        vec!["setup"],
        "session fixture must stay alive after standard warm daemon run"
    );
    let (warm_exec_1, warm_miss_1, _) =
        read_coverage_file_entry(&python, &repo_warm, &cov_warm, "warm_mod.py");
    assert!(
        warm_exec_1.contains(&2) && warm_exec_1.contains(&3),
        "module teardown must be covered in warm daemon run: exec={warm_exec_1:?}"
    );
    assert!(
        warm_miss_1.contains(&6) && warm_miss_1.contains(&7),
        "deferred session teardown must NOT be attributed to a warm run while still alive: exec={warm_exec_1:?} miss={warm_miss_1:?}"
    );

    // Second warm run reuses the exact same live session fixture (no second setup, no teardown).
    let opts_warm_plain = UnifiedRunOptions {
        run: RunConfig {
            cov_sysmon: false,
            cov_out: None,
            cov_source: Vec::new(),
            ..opts_warm_cov.run.clone()
        },
        daemon: true,
        ..UnifiedRunOptions::default()
    };
    let out2 = execute_unified_run(&opts_warm_plain)
        .await
        .expect("warm daemon plain run 2");
    assert_eq!(out2.report.verdict, ExecVerdict::Pass, "{out2:?}");
    assert_eq!(
        fs::read_to_string(&log_warm)
            .expect("read lifecycle log")
            .lines()
            .collect::<Vec<_>>(),
        vec!["setup"],
        "second warm run must reuse the live session fixture"
    );

    // Stopping the daemon runs deferred session teardown without mutating the completed Run 1
    // coverage file.
    daemon_stop(&repo_warm, &python, SlotRole::Verify, Some(&cache_warm))
        .await
        .expect("stop warm daemon");
    let _ = handle_warm.await;
    assert_eq!(
        fs::read_to_string(&log_warm)
            .expect("read lifecycle log after stop")
            .lines()
            .collect::<Vec<_>>(),
        vec!["setup", "teardown"],
        "deferred session teardown should execute when the warm daemon stops"
    );
    let (warm_exec_after_stop, warm_miss_after_stop, _) =
        read_coverage_file_entry(&python, &repo_warm, &cov_warm, "warm_mod.py");
    assert_eq!(warm_exec_after_stop, warm_exec_1);
    assert_eq!(warm_miss_after_stop, warm_miss_1);

    // Part B: Finalized warm daemon (custom `pytest_sessionfinish` requires immediate session
    // finalization before returning). Session teardown, `pytest_sessionfinish`, and
    // `pytest_unconfigure` execute before shard merge and ARE measured in coverage.
    let tmp_fin = tempfile::tempdir().expect("temp finalized warm repo");
    let repo_fin = tmp_fin.path().join("repo");
    let cache_fin = tmp_fin.path().join("cache");
    write_repo_file(
        &repo_fin,
        "fin_mod.py",
        "def sess_cleanup():\n    x = 1\n    return x\n\ndef finish_hook():\n    y = 2\n    return y\n\ndef unconfig_hook():\n    z = 3\n    return z\n",
    );
    write_repo_file(
        &repo_fin,
        "conftest.py",
        "import pytest\n\n@pytest.fixture(scope='session', autouse=True)\ndef sess():\n    yield\n    import fin_mod\n    fin_mod.sess_cleanup()\n\ndef pytest_sessionfinish(session, exitstatus):\n    import fin_mod\n    fin_mod.finish_hook()\n\ndef pytest_unconfigure(config):\n    import fin_mod\n    fin_mod.unconfig_hook()\n",
    );
    write_repo_file(
        &repo_fin,
        "tests/test_fin.py",
        "import fin_mod\n\ndef test_fin():\n    assert callable(fin_mod.sess_cleanup)\n",
    );

    let handle_fin = start_test_daemon(&repo_fin, &cache_fin, &python).await;
    let cov_fin = tmp_fin.path().join("fin.coverage");
    let opts_fin = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo_fin.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache_fin.clone()),
            cov_sysmon: true,
            cov_out: Some(cov_fin.clone()),
            cov_source: vec!["fin_mod".to_owned()],
            cov_fail_under: Some(100.0),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        ..UnifiedRunOptions::default()
    };
    let out_fin = execute_unified_run(&opts_fin)
        .await
        .expect("finalized warm daemon cov run");
    assert_eq!(out_fin.report.verdict, ExecVerdict::Pass, "{out_fin:?}");
    assert_eq!(out_fin.report.exit_code, 0, "{out_fin:?}");
    assert_eq!(out_fin.report.session_finalization_required, Some(true));
    let (_, fin_miss, fin_pct) =
        read_coverage_file_entry(&python, &repo_fin, &cov_fin, "fin_mod.py");
    assert!(
        fin_miss.is_empty(),
        "finalized warm daemon run must capture session teardown, sessionfinish, and unconfigure; missing={fin_miss:?}"
    );
    assert!((fin_pct - 100.0).abs() < 1e-6);

    daemon_stop(&repo_fin, &python, SlotRole::Verify, Some(&cache_fin))
        .await
        .expect("stop finalized daemon");
    let _ = handle_fin.await;
}
