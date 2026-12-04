//! Round 2 runtime tests covering per-repo `PYTHONPYCACHEPREFIX` isolation, batched coverage
//! combining/reporting/error surfacing, streaming worker pool dispatch, `PYTEST_ADDOPTS`
//! forwarding, warm daemon hardening, and supervisor crash/timeout/conftest edge cases.

use pyrn_runner::isolation::{
    invalidate_stale_pycache, prepare_pycache_prefix, short_pycache_prefix,
};
use pyrn_runner::protocol::{ExecVerdict, SlotRole};
use pyrn_runner::supervisor::{RunConfig, execute_cold_run};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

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
