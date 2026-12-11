//! Round 2 runtime tests covering per-repo `PYTHONPYCACHEPREFIX` isolation, batched coverage
//! combining/reporting/error surfacing, streaming worker pool dispatch, `PYTEST_ADDOPTS`
//! forwarding, warm daemon hardening, and supervisor crash/timeout/conftest edge cases.

use pyrn_runner::daemon::{
    DaemonServeConfig, DaemonStateFile, daemon_status, daemon_stop, execute_via_daemon,
    send_daemon_request, serve_daemon,
};
use pyrn_runner::discovery::DiscoveredFile;
use pyrn_runner::isolation::{
    CacheLayout, invalidate_stale_pycache, prepare_pycache_prefix, sanitize_pytest_addopts,
    short_pycache_prefix,
};
use pyrn_runner::protocol::{
    CoverageFilterOptions, DaemonRequest, DaemonResponse, DaemonRunOverrides, ExecVerdict,
    IgnoreFilterOptions, LastFailedNoFailures, ResourceLane, SlotRole,
};
use pyrn_runner::supervisor::{RunConfig, execute_cold_run, find_conftest_seed_dir};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

fn find_test_python() -> Option<String> {
    if let Ok(explicit) = std::env::var("PYRN_TEST_PYTHON")
        && !explicit.trim().is_empty()
    {
        return Some(explicit);
    }
    for cand in ["python3", "python"] {
        if let Ok(out) = std::process::Command::new(cand)
            .args(["-c", "import pytest; print(1)"])
            .output()
            && out.status.success()
        {
            return Some(cand.to_owned());
        }
    }
    None
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&p, content).expect("write test fixture file");
}

fn count_pyc_files(dir: &Path) -> usize {
    if !dir.is_dir() {
        return 0;
    }
    walkdir::WalkDir::new(dir)
        .into_iter()
        .flatten()
        .filter(|e| {
            e.file_type().is_file()
                && e.path()
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("pyc"))
        })
        .count()
}

#[tokio::test]
async fn pycache_prefix_is_scoped_per_repo_and_never_deletes_sibling_repo_bytecode() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_a = tmp.path().join("repo_alpha");
    let repo_b = tmp.path().join("repo_beta");
    let cache_a = tmp.path().join("cache_a");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(&repo_a).expect("repo_a");
    fs::create_dir_all(&repo_b).expect("repo_b");

    let prefix_a = short_pycache_prefix(&python, &repo_a);
    let prefix_b = short_pycache_prefix(&python, &repo_b);
    assert_ne!(
        prefix_a, prefix_b,
        "distinct repos sharing the same interpreter must use distinct PYTHONPYCACHEPREFIX dirs"
    );

    write_file(
        &repo_a,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\".\"]\n",
    );
    write_file(&repo_a, "mod_a.py", "VAL = 101\n");
    write_file(
        &repo_a,
        "tests/test_a.py",
        "import mod_a\ndef test_a():\n    assert mod_a.VAL == 101\n",
    );

    write_file(
        &repo_b,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\".\"]\n",
    );
    write_file(&repo_b, "mod_b.py", "VAL = 202\n");
    write_file(
        &repo_b,
        "tests/test_b.py",
        "import mod_b\ndef test_b():\n    assert mod_b.VAL == 202\n",
    );

    let rep_a = execute_cold_run(&RunConfig {
        project_root: repo_a.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_a),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("run repo_a");
    assert_eq!(rep_a.exit_code, 0, "{:?}", rep_a.results);
    assert_eq!(count_pyc_files(&repo_a), 0, "no .pyc inside repo_a");

    let pre_a = prepare_pycache_prefix(&python, &repo_a).expect("prepare prefix_a");
    let a_pycs_before = count_pyc_files(&pre_a);
    assert!(a_pycs_before > 0, "repo_a should populate its own prefix");

    // Running repo_b immediately must NOT prune or touch repo_a's `.pyc` files.
    let rep_b = execute_cold_run(&RunConfig {
        project_root: repo_b.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_b),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("run repo_b");
    assert_eq!(rep_b.exit_code, 0, "{:?}", rep_b.results);
    assert_eq!(count_pyc_files(&repo_b), 0, "no .pyc inside repo_b");

    let a_pycs_after = count_pyc_files(&pre_a);
    assert_eq!(
        a_pycs_after, a_pycs_before,
        "running repo_b must not delete repo_a's cached .pyc files"
    );
    assert_eq!(
        invalidate_stale_pycache(&pre_a, &repo_a),
        0,
        "unchanged repo_a should keep its .pyc files warm"
    );
}

#[tokio::test]
async fn coveragerc_fail_under_enforced_without_cli_cov_report_or_fail_under() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("cov_rc_repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\".\"]\n",
    );
    write_file(
        &repo,
        ".coveragerc",
        "[run]\nsource = mypkg\nbranch = True\n\n[report]\nfail_under = 95\n",
    );
    write_file(&repo, "mypkg/__init__.py", "");
    write_file(
        &repo,
        "mypkg/core.py",
        "def classify(x: int) -> str:\n    if x > 0:\n        return 'pos'\n    return 'nonpos'\n",
    );
    write_file(
        &repo,
        "tests/test_core.py",
        "from mypkg.core import classify\ndef test_only_pos():\n    assert classify(5) == 'pos'\n",
    );

    // No `--cov-report` and no `--cov-fail-under`: `.coveragerc` `[report] fail_under = 95` MUST fail!
    let rep = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        cov_sysmon: true,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold cov run");
    assert_eq!(
        rep.exit_code, 1,
        "expected exit 1 from .coveragerc fail_under=95, got: {rep:?}"
    );
    assert_eq!(rep.verdict, ExecVerdict::Failed);
    assert!(
        rep.coverage_threshold_error.is_some(),
        "expected coverage_threshold_error to be populated: {rep:?}"
    );

    // Multi-format batched coverage report (term + xml + json + html) works in one pass.
    let rep_multi = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache),
        cov_sysmon: true,
        cov_report: vec![
            "term-missing".to_owned(),
            "xml:out/cov.xml".to_owned(),
            "json:out/cov.json".to_owned(),
            "html:out/htmlcov".to_owned(),
        ],
        cov_fail_under: Some(10.0),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("multi-format cov run");
    assert_eq!(rep_multi.exit_code, 0, "{rep_multi:?}");
    assert!(rep_multi.coverage_term_report.is_some());
    assert_eq!(rep_multi.coverage_reports.len(), 3);
    assert!(repo.join("out/cov.xml").is_file());
    assert!(repo.join("out/cov.json").is_file());
    assert!(repo.join("out/htmlcov/index.html").is_file());
}

#[tokio::test]
async fn malformed_cov_config_surfaces_error_instead_of_silent_pass() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("bad_cov_cfg_repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(
        &repo,
        "bad.coveragerc",
        "[run\nthis is not valid ini syntax ===\n",
    );
    write_file(
        &repo,
        "tests/test_ok.py",
        "def test_ok():\n    assert 1 + 1 == 2\n",
    );

    let res = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache),
        cov_sysmon: true,
        cov_config: Some(PathBuf::from("bad.coveragerc")),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await;
    assert!(
        res.is_err(),
        "malformed --cov-config must return an explicit error instead of exiting 0"
    );
    let err_msg = format!("{:#}", res.unwrap_err());
    assert!(
        err_msg.to_ascii_lowercase().contains("config")
            || err_msg.to_ascii_lowercase().contains("coverage"),
        "unexpected error message for malformed --cov-config: {err_msg}"
    );
}

#[tokio::test]
async fn streaming_worker_pool_executes_parallel_files_and_collects_all_results() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("streaming_repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    for i in 0..8 {
        write_file(
            &repo,
            &format!("tests/test_s{i}.py"),
            &format!("def test_case_{i}():\n    assert {i} >= 0\n"),
        );
    }

    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(4),
        role: SlotRole::Agent,
        cache_dir: Some(cache),
        test_timeout_secs: 20,
        env_overrides: BTreeMap::new(),
        ..RunConfig::default()
    })
    .await
    .expect("streaming cold run");
    assert_eq!(rep.exit_code, 0, "{:?}", rep.results);
    assert_eq!(rep.passed, 8);
    assert_eq!(rep.failed, 0);
    assert_eq!(rep.worker_stats.len(), 4);
}

async fn wait_for_daemon_ready(
    repo: &Path,
    python: &str,
    role: SlotRole,
    cache_dir: &Path,
) -> bool {
    for _ in 0..80 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(repo, python, role, Some(cache_dir)).await
            && workers_total >= 1
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    false
}

#[test]
fn sanitize_pytest_addopts_strips_conflicts_and_preserves_compatible_flags() {
    let cleaned = sanitize_pytest_addopts(
        "-n auto --dist=loadscope --maxschedchunk 2 --testrunuid=abc123 --cov=pkg --cov-report=term -c alt.ini -W error -o xfail_strict=true -m 'not slow'",
    );
    assert!(!cleaned.contains("-n"), "got: {cleaned}");
    assert!(!cleaned.contains("--dist"), "got: {cleaned}");
    assert!(!cleaned.contains("--maxschedchunk"), "got: {cleaned}");
    assert!(!cleaned.contains("--testrunuid"), "got: {cleaned}");
    assert!(!cleaned.contains("--cov"), "got: {cleaned}");
    assert!(cleaned.contains("-c alt.ini"), "got: {cleaned}");
    assert!(cleaned.contains("-W error"), "got: {cleaned}");
    assert!(cleaned.contains("-o xfail_strict=true"), "got: {cleaned}");
    assert!(cleaned.contains("-m 'not slow'"), "got: {cleaned}");

    assert_eq!(sanitize_pytest_addopts("-n 4 --cov --cov-branch"), "");
}

#[tokio::test]
async fn pytest_addopts_alt_config_file_is_forwarded_to_workers() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("addopts_repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(
        &repo,
        "alt.ini",
        "[pytest]\ntestpaths = alt_tests\nfilterwarnings =\n    error\n",
    );
    write_file(
        &repo,
        "alt_tests/test_alt.py",
        "import warnings\ndef test_warns():\n    warnings.warn('boom', UserWarning)\n",
    );

    let mut env = BTreeMap::new();
    env.insert("PYTEST_ADDOPTS".to_owned(), "-n auto -c alt.ini".to_owned());
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache),
        test_timeout_secs: 20,
        env_overrides: env,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with PYTEST_ADDOPTS");
    assert_eq!(
        rep.exit_code, 1,
        "worker must honor `-c alt.ini` filterwarnings=error from PYTEST_ADDOPTS: {rep:?}"
    );
    assert_eq!(rep.failed, 1);
}

#[tokio::test]
async fn daemon_executes_serial_markers_instead_of_silently_dropping_them() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("daemon_serial_repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"serial: serial external test\"]\n",
    );
    write_file(
        &repo,
        ".pyrn.toml",
        "[runner]\nserial_markers = [\"serial\"]\n",
    );
    write_file(
        &repo,
        "tests/test_normal.py",
        "def test_normal():\n    assert True\n",
    );
    write_file(
        &repo,
        "tests/test_serial.py",
        "import pytest\n\n@pytest.mark.serial\ndef test_serial_must_fail():\n    assert False\n",
    );

    let server = tokio::spawn(serve_daemon(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    }));
    assert!(
        wait_for_daemon_ready(&repo, &python, SlotRole::Agent, &cache).await,
        "daemon failed to start"
    );

    // Full suite must run BOTH normal and serial tests (exit 1, passed=1, failed=1).
    let full = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon full run");
    assert_eq!(full.exit_code, 1, "{full:?}");
    assert_eq!(full.passed, 1, "{full:?}");
    assert_eq!(full.failed, 1, "{full:?}");

    // Explicit serial target must run and fail (exit 1, failed=1).
    let targeted = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_serial.py".to_owned()],
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon targeted serial run");
    assert_eq!(targeted.exit_code, 1, "{targeted:?}");
    assert_eq!(targeted.failed, 1, "{targeted:?}");

    let _ = daemon_stop(&repo, &python, SlotRole::Agent, Some(&cache)).await;
    let _ = server.await;
}

#[tokio::test]
async fn daemon_scopes_conftest_and_recovers_from_malformed_tcp_and_transient_errors() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("daemon_hardening_repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    // Broken `tests/conftest.py` must NOT block daemon startup or running `other/test_other.py`!
    write_file(
        &repo,
        "tests/conftest.py",
        "raise RuntimeError('broken tests conftest must not load at boot')\n",
    );
    write_file(
        &repo,
        "other/test_other.py",
        "def test_other_ok():\n    assert True\n",
    );
    write_file(
        &repo,
        "pkg_a/conftest.py",
        "import os\nos.environ['PKG_A_CONFTEST_LOADED'] = 'YES'\n",
    );
    write_file(
        &repo,
        "pkg_a/test_a.py",
        "import os\ndef test_a():\n    assert os.environ.get('PKG_A_CONFTEST_LOADED') == 'YES'\n",
    );
    write_file(&repo, "pkg_b/conftest.py", "PKG_B = True\n");
    write_file(
        &repo,
        "pkg_b/test_b.py",
        "import os\ndef test_b():\n    assert 'PKG_A_CONFTEST_LOADED' not in os.environ\n",
    );

    let server = tokio::spawn(serve_daemon(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    }));
    assert!(
        wait_for_daemon_ready(&repo, &python, SlotRole::Agent, &cache).await,
        "daemon must boot even when tests/conftest.py is broken"
    );

    // 1. Duplicate `serve_daemon` must fail fast without overwriting live `daemon.json`.
    let dup = serve_daemon(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    })
    .await;
    assert!(dup.is_err(), "duplicate daemon start must be rejected");

    // 2. Running `other/test_other.py` succeeds without loading broken `tests/conftest.py`.
    let rep_other = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["other/test_other.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("run other/test_other.py");
    assert_eq!(rep_other.exit_code, 0, "{rep_other:?}");

    // 3. Running `pkg_a/test_a.py` then `pkg_b/test_b.py` must NOT leak `pkg_a/conftest.py`!
    let rep_a = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["pkg_a/test_a.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("run pkg_a");
    assert_eq!(rep_a.exit_code, 0, "{rep_a:?}");

    let rep_b = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["pkg_b/test_b.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("run pkg_b");
    assert_eq!(
        rep_b.exit_code, 0,
        "pkg_a/conftest.py must not leak into pkg_b/test_b.py: {rep_b:?}"
    );

    // 4. Sending malformed non-UTF8 bytes over raw TCP must return Error without crashing daemon!
    let layout = CacheLayout::prepare(Some(&cache), SlotRole::Agent, &repo, &python, "")
        .expect("cache layout");
    let state: DaemonStateFile =
        serde_json::from_str(&fs::read_to_string(&layout.daemon_state_path).unwrap()).unwrap();
    {
        let mut s = TcpStream::connect((state.host.as_str(), state.port))
            .await
            .expect("raw tcp connect");
        s.write_all(&[0xff, 0xfe, 0xfd, b'\n']).await.unwrap();
        s.flush().await.unwrap();
        let mut r = BufReader::new(s);
        let mut line = String::new();
        let n = r.read_line(&mut line).await.unwrap();
        assert!(n > 0, "expected error response for non-UTF8 TCP bytes");
        assert!(line.contains("error"), "unexpected response: {line}");
    }
    assert!(
        daemon_status(&repo, &python, SlotRole::Agent, Some(&cache))
            .await
            .is_ok(),
        "daemon must stay alive after malformed non-UTF8 TCP request"
    );

    // 5. Transient root `conftest.py` syntax error during recycle must return Err without killing daemon.
    write_file(&repo, "conftest.py", "def broken(:\n");
    let err_run = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["other/test_other.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await;
    assert!(err_run.is_err(), "broken root conftest should fail request");
    assert!(
        daemon_status(&repo, &python, SlotRole::Agent, Some(&cache))
            .await
            .is_ok(),
        "daemon must stay alive after transient conftest syntax error"
    );

    // Fix root `conftest.py` -> next run recovers cleanly!
    write_file(&repo, "conftest.py", "FIXED = True\n");
    let recovered = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["other/test_other.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon should recover after conftest fix");
    assert_eq!(recovered.exit_code, 0, "{recovered:?}");

    // 6. Forward-slash vs backslash `--python` spelling finds the exact same live daemon!
    #[cfg(windows)]
    {
        let alt_python = python.replace('\\', "/");
        assert!(
            daemon_status(&repo, &alt_python, SlotRole::Agent, Some(&cache))
                .await
                .is_ok(),
            "forward-slash --python must hash identically to backslash --python"
        );
    }

    // 7. `daemon_status` must NOT block while a slow test run is active!
    write_file(
        &repo,
        "other/test_slow.py",
        "import time\ndef test_slow():\n    time.sleep(1.5)\n",
    );
    let slow_repo = repo.clone();
    let slow_py = python.clone();
    let slow_cache = cache.clone();
    let slow_task = tokio::spawn(async move {
        execute_via_daemon(&RunConfig {
            project_root: slow_repo,
            python_exe: slow_py,
            targets: vec!["other/test_slow.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(slow_cache),
            test_timeout_secs: 20,
            ..RunConfig::default()
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(250)).await;
    let t_status = Instant::now();
    let st = daemon_status(&repo, &python, SlotRole::Agent, Some(&cache))
        .await
        .expect("non-blocking daemon status during active run");
    let status_ms = t_status.elapsed().as_millis();
    assert!(matches!(st, DaemonResponse::Status { .. }));
    assert!(
        status_ms < 800,
        "daemon status blocked on active run ({status_ms} ms)"
    );
    let slow_rep = slow_task.await.unwrap().expect("slow run");
    assert_eq!(slow_rep.exit_code, 0, "{slow_rep:?}");

    let _ = daemon_stop(&repo, &python, SlotRole::Agent, Some(&cache)).await;
    let _ = server.await;

    // 8. Stale `daemon.json` pointing to a closed loopback port is auto-cleaned on access.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let stale_path = tmp.path().join("stale_daemon.json");
    let stale_state = DaemonStateFile {
        pid: 999_999,
        host: "127.0.0.1".to_owned(),
        port: dead_port,
        auth_token: "dead".to_owned(),
        project_root: repo.to_string_lossy().into_owned(),
        role: SlotRole::Agent,
        workers: 1,
    };
    fs::write(&stale_path, serde_json::to_string(&stale_state).unwrap()).unwrap();
    let stale_res = send_daemon_request(&stale_path, |auth_token| DaemonRequest::Status {
        auth_token,
    })
    .await;
    assert!(stale_res.is_err());
    assert!(
        !stale_path.exists(),
        "stale daemon.json should be auto-removed on connection refused"
    );
}

#[tokio::test]
async fn daemon_forwards_client_env_flags_and_preserves_cov_accuracy_and_respawn_shards() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("daemon_cov_env_repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\".\"]\n",
    );
    write_file(&repo, "pkg/__init__.py", "");
    write_file(
        &repo,
        "pkg/mod_a.py",
        concat!(
            "CONST_1 = 1\n",
            "CONST_2 = 2\n",
            "CONST_3 = 3\n",
            "CONST_4 = 4\n",
            "CONST_5 = 5\n",
            "class Helper:\n",
            "    def compute(self, x):\n",
            "        return x + CONST_1 + CONST_2 + CONST_3 + CONST_4 + CONST_5\n",
            "def run_a(x):\n",
            "    return Helper().compute(x)\n",
        ),
    );
    write_file(&repo, "pkg/mod_b.py", "def run_b(x):\n    return x * 2\n");
    write_file(
        &repo,
        "tests/test_01_a.py",
        "import os, warnings\nfrom pkg.mod_a import run_a\n\ndef test_a():\n    if os.environ.get('TRIGGER_WARN') == '1':\n        warnings.warn('client flag check', UserWarning)\n    expected = os.environ.get('DAEMON_CLIENT_KEY', 'default')\n    assert expected in ('default', 'client_override')\n    assert run_a(10) == 25\n",
    );
    write_file(
        &repo,
        "tests/test_02_crash.py",
        "import os\ndef test_crash():\n    if os.environ.get('DO_CRASH') == '1':\n        os._exit(1)\n    assert True\n",
    );
    write_file(
        &repo,
        "tests/test_03_b.py",
        "from pkg.mod_b import run_b\ndef test_b():\n    assert run_b(5) == 10\n",
    );

    let server = tokio::spawn(serve_daemon(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    }));
    assert!(
        wait_for_daemon_ready(&repo, &python, SlotRole::Agent, &cache).await,
        "daemon failed to start"
    );

    // 1. Warm non-cov run imports `pkg.mod_a`.
    let r1 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_01_a.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("warm non-cov run");
    assert_eq!(r1.exit_code, 0, "{r1:?}");

    // 2. Subsequent `--cov` run must still measure import-time definitions (`100%` for `pkg/mod_a.py`).
    let cov_json = tmp.path().join("daemon_full_cov.json");
    let r2 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_01_a.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        cov_source: vec!["pkg.mod_a".to_owned()],
        cov_report: vec![format!("json:{}", cov_json.display())],
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon cov run after warm non-cov");
    assert_eq!(r2.exit_code, 0, "{r2:?}");
    let cov_data: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cov_json).unwrap()).unwrap();
    let pct = cov_data["totals"]["percent_covered"]
        .as_f64()
        .unwrap_or(0.0);
    assert!(
        pct >= 99.0,
        "daemon --cov after warm run must capture import-time definitions (expected ~100%, got {pct}%): {cov_data}"
    );

    // 3. Client env + `-W error` forwarding causes warning test to fail.
    let mut env_warn = BTreeMap::new();
    env_warn.insert("TRIGGER_WARN".to_owned(), "1".to_owned());
    env_warn.insert("DAEMON_CLIENT_KEY".to_owned(), "client_override".to_owned());
    let r3 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_01_a.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        extra_pytest_args: vec!["-W".to_owned(), "error".to_owned()],
        env_overrides: env_warn,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon run with -W error");
    assert_eq!(
        r3.exit_code, 1,
        "daemon must forward client env and -W error flag: {r3:?}"
    );

    // 4. Daemon `--cov` worker respawn after `os._exit(1)` must NOT overwrite prior passing unit's shard!
    let cov_respawn_json = tmp.path().join("daemon_respawn_cov.json");
    let mut env_crash = BTreeMap::new();
    env_crash.insert("DO_CRASH".to_owned(), "1".to_owned());
    let r4 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec![
            "tests/test_01_a.py".to_owned(),
            "tests/test_02_crash.py".to_owned(),
            "tests/test_03_b.py".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        cov_source: vec!["pkg".to_owned()],
        cov_report: vec![format!("json:{}", cov_respawn_json.display())],
        env_overrides: env_crash,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon cov respawn run");
    assert_eq!(r4.exit_code, 1, "{r4:?}");
    assert_eq!(r4.passed, 2, "{r4:?}");
    assert_eq!(r4.crashed, 1, "{r4:?}");
    let cov_respawn: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cov_respawn_json).unwrap()).unwrap();
    let files_obj = cov_respawn["files"].as_object().expect("files object");
    let mod_a_cov = files_obj
        .iter()
        .find(|(k, _)| k.replace('\\', "/").ends_with("pkg/mod_a.py"))
        .and_then(|(_, v)| v["summary"]["percent_covered"].as_f64())
        .unwrap_or(0.0);
    let mod_b_cov = files_obj
        .iter()
        .find(|(k, _)| k.replace('\\', "/").ends_with("pkg/mod_b.py"))
        .and_then(|(_, v)| v["summary"]["percent_covered"].as_f64())
        .unwrap_or(0.0);
    assert!(
        mod_a_cov > 0.0 && mod_b_cov > 0.0,
        "respawned daemon worker must preserve both pre-crash and post-crash coverage shards (mod_a={mod_a_cov}%, mod_b={mod_b_cov}%)"
    );

    let _ = daemon_stop(&repo, &python, SlotRole::Agent, Some(&cache)).await;
    let _ = server.await;
}

#[tokio::test]
async fn batch_collection_crash_bisects_siblings_and_names_crashing_file() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("batch_bisect_repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    for i in 0..12 {
        if i == 5 {
            write_file(&repo, "tests/test_05.py", "import os\nos._exit(1)\n");
        } else {
            write_file(
                &repo,
                &format!("tests/test_{i:02}.py"),
                &format!("def test_ok_{i:02}():\n    assert True\n"),
            );
        }
    }

    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with batch collection crash");
    assert_eq!(rep.exit_code, 1, "{rep:?}");
    assert_eq!(
        rep.passed, 11,
        "all 11 healthy sibling files must run after bisecting crashing batch: {rep:?}"
    );
    assert!(
        rep.collection_errors
            .iter()
            .any(|e| e.replace('\\', "/").contains("tests/test_05.py")),
        "collection_errors must name the crashing file tests/test_05.py: {:?}",
        rep.collection_errors
    );
}

#[tokio::test]
async fn collection_crash_retries_the_entire_worker_group() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("group_retry_repo");
    fs::create_dir_all(&repo).expect("repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = ['tests']\nmarkers = ['xdist_group(name): worker affinity']\n",
    );
    write_file(
        &repo,
        "conftest.py",
        r#"def pytest_collection_modifyitems(items):
    names = {item.name for item in items}
    group = {'test_alpha', 'test_beta'}
    if names & group:
        assert group <= names, 'worker group was split during collection recovery'
"#,
    );
    write_file(
        &repo,
        "tests/test_alpha.py",
        r#"import os
from pathlib import Path
import pytest

pytestmark = pytest.mark.xdist_group('shared')
marker = Path('collection-attempted')
if not marker.exists():
    marker.touch()
    os._exit(17)


def test_alpha():
    pass
"#,
    );
    write_file(
        &repo,
        "tests/test_beta.py",
        "import pytest\n\n@pytest.mark.xdist_group('shared')\ndef test_beta(): pass\n",
    );

    let report = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache")),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with worker group collection crash");
    assert_eq!(report.exit_code, 0, "{report:?}");
    assert_eq!(report.passed, 2, "{report:?}");
    assert_eq!(report.worker_restarts, 1, "{report:?}");
}

#[tokio::test]
async fn find_conftest_seed_dir_never_leaks_sibling_subdir_conftest_when_root_has_no_files() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("sibling_conftest_repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("repo");

    // Deliberately ZERO regular files in `repo/` or `repo/tests/`!
    write_file(
        &repo,
        "tests/a_sub/conftest.py",
        "import os\nos.environ['SUBDIR_A_CONFTEST_LOADED'] = 'YES'\n",
    );
    write_file(
        &repo,
        "tests/a_sub/test_a.py",
        "import os\ndef test_a():\n    assert os.environ.get('SUBDIR_A_CONFTEST_LOADED') == 'YES'\n",
    );
    write_file(&repo, "tests/b_sub/conftest.py", "B = 1\n");
    write_file(
        &repo,
        "tests/b_sub/test_b.py",
        "import os\ndef test_b():\n    assert 'SUBDIR_A_CONFTEST_LOADED' not in os.environ\n",
    );

    let files = vec![
        DiscoveredFile {
            rel_path: "tests/a_sub/test_a.py".to_owned(),
            abs_path: repo.join("tests/a_sub/test_a.py"),
            lane: ResourceLane::Hermetic,
            line_count: 3,
            estimated_tests: 1,
            has_module_fixture: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        },
        DiscoveredFile {
            rel_path: "tests/b_sub/test_b.py".to_owned(),
            abs_path: repo.join("tests/b_sub/test_b.py"),
            lane: ResourceLane::Hermetic,
            line_count: 3,
            estimated_tests: 1,
            has_module_fixture: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        },
    ];
    assert_eq!(
        find_conftest_seed_dir(&repo, &files),
        None,
        "must not fall back to tests/a_sub/test_a.py or tests/ directory"
    );

    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with isolated sibling conftests");
    assert_eq!(
        rep.exit_code, 0,
        "a_sub/conftest.py must not leak onto b_sub worker: {:?}",
        rep.results
    );
    assert_eq!(rep.passed, 2);
}

#[tokio::test]
async fn maxfail_cancels_slow_siblings_and_collection_hang_honors_small_timeout() {
    let Some(python) = find_test_python() else {
        return;
    };

    // Part A: `-x` / `--maxfail 1` cancels in-flight 10-second sibling workers immediately.
    let tmp_a = tempfile::tempdir().expect("tempdir a");
    let repo_a = tmp_a.path().join("maxfail_cancel_repo");
    let cache_a = tmp_a.path().join("cache_a");
    fs::create_dir_all(&repo_a).expect("repo_a");
    write_file(
        &repo_a,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(
        &repo_a,
        "tests/test_00_fast_fail.py",
        "def test_fast_fail():\n    assert False\n",
    );
    for i in 1..=3 {
        write_file(
            &repo_a,
            &format!("tests/test_{i:02}_slow.py"),
            &format!("import time\ndef test_slow_{i}():\n    time.sleep(10.0)\n"),
        );
    }
    let t0 = Instant::now();
    let rep_a = execute_cold_run(&RunConfig {
        project_root: repo_a,
        python_exe: python.clone(),
        workers: Some(4),
        maxfail: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_a),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("maxfail run");
    let elapsed_a = t0.elapsed();
    assert_eq!(rep_a.exit_code, 1, "{rep_a:?}");
    assert!(
        elapsed_a < Duration::from_secs(6),
        "maxfail=1 should cancel slow 10s sibling workers instead of waiting {elapsed_a:?}"
    );

    // Part B: collection hang respects small `--test-timeout 2` (does NOT wait 45 seconds!).
    let tmp_b = tempfile::tempdir().expect("tempdir b");
    let repo_b = tmp_b.path().join("collect_hang_repo");
    let cache_b = tmp_b.path().join("cache_b");
    fs::create_dir_all(&repo_b).expect("repo_b");
    write_file(
        &repo_b,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(
        &repo_b,
        "tests/test_hang_collect.py",
        "import time\ntime.sleep(30.0)\ndef test_never():\n    assert True\n",
    );
    let t1 = Instant::now();
    let rep_b = execute_cold_run(&RunConfig {
        project_root: repo_b,
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_b),
        test_timeout_secs: 2,
        ..RunConfig::default()
    })
    .await
    .expect("collection hang run");
    let elapsed_b = t1.elapsed();
    assert_ne!(rep_b.exit_code, 0, "{rep_b:?}");
    assert!(
        elapsed_b < Duration::from_secs(12),
        "collection hang with --test-timeout 2 should time out near 4s, not 45s (took {elapsed_b:?})"
    );
}

#[tokio::test]
async fn daemon_resets_worker_abort_state_even_when_coverage_reporting_fails() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("daemon_cov_err_reset_repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\".\"]\n",
    );
    write_file(&repo, "pkg/__init__.py", "");
    write_file(&repo, "pkg/mod_x.py", "def compute(x):\n    return x + 1\n");
    write_file(
        &repo,
        "tests/test_fail.py",
        "from pkg.mod_x import compute\ndef test_fail():\n    assert compute(1) == 999\n",
    );
    write_file(
        &repo,
        "tests/test_pass.py",
        "from pkg.mod_x import compute\ndef test_pass():\n    assert compute(1) == 2\n",
    );

    // An existing directory passed as `xml:<dir>` forces `coverage.xml_report` to fail with an I/O
    // error after tests finish executing.
    let unwritable_xml_target = tmp.path().join("xml_is_a_dir");
    fs::create_dir_all(&unwritable_xml_target).expect("create dir blocking xml file");

    let server = tokio::spawn(serve_daemon(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    }));
    assert!(
        wait_for_daemon_ready(&repo, &python, SlotRole::Agent, &cache).await,
        "daemon failed to start"
    );

    // Run 1: Failing test under `PYTEST_ADDOPTS=-x` sets pytest's `session.shouldfail`, then
    // coverage reporting fails when writing XML to an existing directory.
    let mut env_x = BTreeMap::new();
    env_x.insert("PYTEST_ADDOPTS".to_owned(), "-x".to_owned());
    let r1 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_fail.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        cov_source: vec!["pkg".to_owned()],
        cov_report: vec![format!("xml:{}", unwritable_xml_target.display())],
        env_overrides: env_x.clone(),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await;
    assert!(
        r1.is_err(),
        "expected coverage reporting error on unwritable XML directory, got: {r1:?}"
    );

    // Run 2: Subsequent non-coverage request with the exact same `PYTEST_ADDOPTS=-x` reuses the
    // surviving worker pool without recycling; it must execute `test_pass.py` (`passed=1`) rather
    // than short-circuiting with stale `session.shouldfail` (`passed=0`).
    let r2 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_pass.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        env_overrides: env_x.clone(),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("post-error non-cov passing run");
    assert_eq!(r2.exit_code, 0, "{r2:?}");
    assert_eq!(
        r2.passed, 1,
        "surviving worker must have reset session.shouldfail after cov reporting error: {r2:?}"
    );

    // Run 3: Failing test under the same `PYTEST_ADDOPTS=-x` must also execute and fail (not
    // return empty success).
    let r3 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_fail.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        env_overrides: env_x,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("post-error non-cov failing run");
    assert_eq!(r3.exit_code, 1, "{r3:?}");
    assert_eq!(r3.failed, 1, "{r3:?}");

    let _ = daemon_stop(&repo, &python, SlotRole::Agent, Some(&cache)).await;
    let _ = server.await;
}

fn pid_is_alive_for_test(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let pid_s = pid.to_string();
        std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .stdin(std::process::Stdio::null())
            .output()
            .ok()
            .is_some_and(|out| {
                String::from_utf8_lossy(&out.stdout)
                    .split_whitespace()
                    .any(|tok| tok == pid_s)
            })
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

#[tokio::test]
async fn cold_run_timeout_kills_worker_and_grandchild_process_tree() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("grandchild_cleanup_repo");
    let cache = tmp.path().join("cache");
    let pid_file = tmp.path().join("grandchild_pids.txt");
    fs::create_dir_all(&repo).expect("repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(
        &repo,
        "tests/test_spawn_child.py",
        &format!(
            concat!(
                "import os, pathlib, subprocess, sys, time\n",
                "def test_spawn_child():\n",
                "    p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n",
                "    pathlib.Path({:?}).write_text(f'{{os.getpid()}},{{p.pid}}', encoding='utf-8')\n",
                "    time.sleep(60)\n",
            ),
            pid_file.to_string_lossy()
        ),
    );

    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache),
        test_timeout_secs: 2,
        ..RunConfig::default()
    })
    .await
    .expect("timeout run");
    assert_ne!(rep.exit_code, 0, "{rep:?}");

    let raw = fs::read_to_string(&pid_file).expect("pids written");
    let mut parts = raw.trim().split(',');
    let worker_pid: u32 = parts.next().unwrap().parse().expect("worker pid");
    let grandchild_pid: u32 = parts.next().unwrap().parse().expect("grandchild pid");
    let mut both_dead = false;
    for _ in 0..40 {
        if !pid_is_alive_for_test(worker_pid) && !pid_is_alive_for_test(grandchild_pid) {
            both_dead = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        both_dead,
        "timeout must kill both worker ({worker_pid}) and grandchild ({grandchild_pid})"
    );
}

#[tokio::test]
async fn sitecustomize_via_pythonpath_uses_managed_pycache_and_invalidates_same_mtime_edits() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("sitecustomize_pycache_repo");
    let cache = tmp.path().join("cache");
    let site_dir = repo.join("boot_site");
    fs::create_dir_all(&site_dir).expect("boot_site");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    let sc_path = site_dir.join("sitecustomize.py");
    let v1 = "BOOT_VAL = 1111\n";
    let v2 = "BOOT_VAL = 2222\n";
    assert_eq!(v1.len(), v2.len());
    fs::write(&sc_path, v1).expect("write sitecustomize v1");
    let orig_mtime = fs::metadata(&sc_path)
        .expect("stat sitecustomize")
        .modified()
        .expect("mtime");

    write_file(
        &repo,
        "tests/test_sitecustomize.py",
        concat!(
            "import os, sitecustomize\n",
            "def test_sitecustomize_value():\n",
            "    assert sitecustomize.BOOT_VAL == int(os.environ['EXP_BOOT_VAL'])\n",
        ),
    );

    let run_with = |exp: &str| {
        let mut env = BTreeMap::new();
        env.insert(
            "PYTHONPATH".to_owned(),
            site_dir.to_string_lossy().into_owned(),
        );
        env.insert("EXP_BOOT_VAL".to_owned(), exp.to_owned());
        RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            env_overrides: env,
            ..RunConfig::default()
        }
    };

    let r1 = execute_cold_run(&run_with("1111")).await.expect("run 1");
    assert_eq!(r1.exit_code, 0, "run 1 failed: {:?}", r1.results);
    assert!(
        !site_dir.join("__pycache__").exists(),
        "sitecustomize.py startup import must not write in-repo __pycache__"
    );

    // Same-size, preserved-mtime overwrite of `sitecustomize.py` must never execute stale `.pyc`.
    fs::write(&sc_path, v2).expect("write sitecustomize v2");
    fs::File::options()
        .write(true)
        .open(&sc_path)
        .expect("open sitecustomize")
        .set_modified(orig_mtime)
        .expect("pin mtime");

    let r2 = execute_cold_run(&run_with("2222")).await.expect("run 2");
    assert_eq!(
        r2.exit_code, 0,
        "sitecustomize.py edit (1111 -> 2222) executed stale .pyc! results={:?}",
        r2.results
    );
    assert!(
        !site_dir.join("__pycache__").exists(),
        "sitecustomize.py must stay out of in-repo __pycache__ across runs"
    );
}

#[test]
fn sanitize_pytest_addopts_quotes_backslashes_for_python_shlex_roundtrip() {
    let raw =
        r#"-n auto '--junitxml=C:\out\results.xml' "--basetemp=C:\it's\tmp" -W 'ignore:foo\bar'"#;
    let sanitized = sanitize_pytest_addopts(raw);
    assert!(
        sanitized.contains(r"'--junitxml=C:\out\results.xml'"),
        "expected single-quoted Windows backslash path, got: {sanitized}"
    );
    assert!(
        sanitized.contains(r#""--basetemp=C:\\it's\\tmp""#),
        "expected escaped double-quoted path with apostrophe, got: {sanitized}"
    );
    assert!(
        sanitized.contains(r"'ignore:foo\bar'"),
        "expected quoted backslash warning filter, got: {sanitized}"
    );

    if let Some(python) = find_test_python() {
        let out = std::process::Command::new(&python)
            .args([
                "-c",
                "import json, shlex, sys; print(json.dumps(shlex.split(sys.argv[1])))",
                &sanitized,
            ])
            .output()
            .expect("run python shlex.split");
        assert!(
            out.status.success(),
            "python shlex.split failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Vec<String> =
            serde_json::from_slice(&out.stdout).expect("parse shlex JSON output");
        assert_eq!(
            parsed,
            vec![
                r"--junitxml=C:\out\results.xml",
                r"--basetemp=C:\it's\tmp",
                "-W",
                r"ignore:foo\bar",
            ]
        );
    }

    #[cfg(windows)]
    {
        let unquoted = sanitize_pytest_addopts(r"-n auto --junitxml=C:\out\results.xml");
        assert_eq!(unquoted, r"'--junitxml=C:\out\results.xml'");
    }
}

#[tokio::test]
async fn daemon_forwards_request_env_and_removals_to_coverage_reporting() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("daemon_cov_env_repo");
    let cache = tmp.path().join("cache");
    let out_dir = tmp.path().join("cov_out");
    fs::create_dir_all(&repo).expect("repo");
    fs::create_dir_all(&out_dir).expect("out_dir");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\".\"]\n",
    );
    write_file(
        &repo,
        ".coveragerc",
        "[run]\nsource = ${PYRN_TEST_COV_SRC?}\n\n[xml]\noutput = ${PYRN_TEST_COV_DIR?}/${CARGO_PKG_NAME-removed_ok}.xml\n",
    );
    write_file(&repo, "pkg/__init__.py", "");
    write_file(&repo, "pkg/core.py", "def double(x):\n    return x * 2\n");
    write_file(
        &repo,
        "tests/test_core.py",
        "from pkg.core import double\ndef test_double():\n    assert double(3) == 6\n",
    );

    let server = tokio::spawn(serve_daemon(DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    }));
    assert!(
        wait_for_daemon_ready(&repo, &python, SlotRole::Agent, &cache).await,
        "daemon failed to start"
    );

    // 1. Daemon request supplies `PYRN_TEST_COV_SRC` & `PYRN_TEST_COV_DIR` absent from daemon
    //    startup env; coverage combine/report must inherit them to resolve `.coveragerc`.
    let out_dir_str = out_dir.to_string_lossy().replace('\\', "/");
    let mut env_add = BTreeMap::new();
    env_add.insert("PYRN_TEST_COV_SRC".to_owned(), "pkg".to_owned());
    env_add.insert("PYRN_TEST_COV_DIR".to_owned(), out_dir_str.clone());
    let r1 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        cov_sysmon: true,
        cov_report: vec!["xml".to_owned()],
        env_overrides: env_add,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon cov run with request env additions");
    assert_eq!(r1.exit_code, 0, "{r1:?}");
    let pkg_name = std::env::var("CARGO_PKG_NAME").unwrap_or_else(|_| "removed_ok".to_owned());
    let expected_add_xml = out_dir.join(format!("{pkg_name}.xml"));
    assert!(
        expected_add_xml.is_file(),
        "coverage XML must be written using request env substitutions ({}): {:?}",
        expected_add_xml.display(),
        r1.coverage_reports
    );
    let xml1 = fs::read_to_string(&expected_add_xml).expect("read xml1");
    assert!(xml1.contains("core.py"), "xml1 missing core.py: {xml1}");

    // 2. Send a daemon request whose `client_env` removes `CARGO_PKG_NAME` (present in the daemon
    //    startup env) while keeping `PYRN_TEST_COV_SRC` & `PYRN_TEST_COV_DIR`. Coverage reporting
    //    must honor the removal so `${CARGO_PKG_NAME-removed_ok}` resolves to `removed_ok.xml`.
    if std::env::var("CARGO_PKG_NAME").is_ok() {
        let layout = CacheLayout::prepare(
            Some(&cache),
            SlotRole::Agent,
            &repo,
            &python,
            "0000000000000000",
        )
        .expect("cache layout");
        let mut client_env_removed = BTreeMap::new();
        for (k, v) in std::env::vars() {
            if !k.eq_ignore_ascii_case("CARGO_PKG_NAME") {
                client_env_removed.insert(k, v);
            }
        }
        client_env_removed.insert("PYRN_TEST_COV_SRC".to_owned(), "pkg".to_owned());
        client_env_removed.insert("PYRN_TEST_COV_DIR".to_owned(), out_dir_str);

        let resp =
            send_daemon_request(&layout.daemon_state_path, |auth_token| DaemonRequest::Run {
                auth_token,
                paths: Vec::new(),
                markers: None,
                keyword: None,
                test_timeout_secs: 20,
                reruns: 0,
                fast_path: true,
                shard_heavy: true,
                trace: false,
                trace_granularity: "file".to_owned(),
                trace_symbols: false,
                cov_sysmon: true,
                cov_out: None,
                cov_filters: Box::new(CoverageFilterOptions::default()),
                explicit_nodeids_by_file: None,
                exclude_nodeids_by_file: None,
                maxfail: None,
                last_failed: false,
                last_failed_no_failures: LastFailedNoFailures::All,
                failed_first: false,
                ignore_filters: Box::new(IgnoreFilterOptions::default()),
                collect_only: false,
                run_overrides: Box::new(DaemonRunOverrides {
                    config_file: None,
                    extra_pytest_args: Vec::new(),
                    client_env: client_env_removed,
                    passthrough_stdout: false,
                    cov_report: vec!["xml".to_owned()],
                    cov_fail_under: None,
                    report_outputs: Vec::new(),
                    speculative_custom_files: None,
                    explicit_init_paths: None,
                    reflect_symbol_lines: None,
                    speculative_cache_hits: false,
                }),
            })
            .await
            .expect("daemon cov run with env removal");
        let DaemonResponse::RunResult { report: r2 } = resp else {
            panic!("expected RunResult, got {resp:?}");
        };
        assert_eq!(r2.exit_code, 0, "{r2:?}");
        let expected_removed_xml = out_dir.join("removed_ok.xml");
        assert!(
            expected_removed_xml.is_file(),
            "coverage XML must honor removed env vars ({}): {:?}",
            expected_removed_xml.display(),
            r2.coverage_reports
        );
        let xml2 = fs::read_to_string(&expected_removed_xml).expect("read xml2");
        assert!(xml2.contains("core.py"), "xml2 missing core.py: {xml2}");
    }

    let _ = daemon_stop(&repo, &python, SlotRole::Agent, Some(&cache)).await;
    let _ = server.await;
}
