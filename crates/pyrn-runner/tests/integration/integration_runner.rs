//! End-to-end integration tests for `pyrn-runner`:
//! - `pyproject.toml` `python_files = ["test_*.py", "*_test.py"]` discovery
//! - Hybrid Direct Fast-Path parity (`indirect=True`, zero-arg autouse error, opt-in `.pyrn.toml` `pure_autouse_guards`)
//! - Watchdog hang isolation, `os._exit(139)` crash recovery, flake detection, and crash-during-flake-rerun respawn
//! - Embedded PEP 669 + PEP 578 + `os.environ` dynamic tracing (`env_vars_read`)
//! - Unified `--tia --cache` pipeline (CAS hit/miss, `SlotRole` segregation, env-var invalidation, 0-worker cached run)
//! - Built-in `--cov-sysmon` isolated coverage capture + clean merge
//! - `pyrn doctor` (`collect_doctor_report`)

use pyrn_runner::{
    ConfidenceTier, ENV_REMOVE_SENTINEL, ExecVerdict, RunConfig, SlotRole, TestOutcome,
    UnifiedRunOptions, collect_doctor_report, execute_cold_run, execute_unified_run,
    execute_unified_run_with_env,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn find_test_python() -> Option<String> {
    if let Ok(p) = std::env::var("PYRN_TEST_PYTHON")
        && !p.is_empty()
    {
        return Some(p);
    }
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(venv) = std::env::var("VIRTUAL_ENV") {
        let base = PathBuf::from(venv);
        for rel in [
            Path::new("Scripts").join("python.exe"),
            Path::new("bin").join("python"),
        ] {
            let cand = base.join(rel);
            if cand.is_file() {
                candidates.push(cand.to_string_lossy().into_owned());
            }
        }
    }
    candidates.push("python".to_owned());
    candidates.push("python3".to_owned());
    for cand in candidates {
        if (cand.contains('\\') || cand.contains('/')) && !Path::new(&cand).is_file() {
            continue;
        }
        let ok = std::process::Command::new(&cand)
            .args(["-c", "import pytest"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Some(cand);
        }
    }
    None
}

fn resilience_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests_resilience")
}

#[tokio::test]
async fn discovers_custom_suffix_and_preserves_indirect_and_fast_path_parity() {
    let Some(python) = find_test_python() else {
        return;
    };
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cfg = RunConfig {
        project_root: resilience_dir(),
        python_exe: python,
        targets: vec![".".to_owned()],
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        fast_path: true,
        // Even with background exception plugins disabled, pytest must run every item.
        extra_pytest_args: vec![
            "-p".to_owned(),
            "no:threadexception".to_owned(),
            "-p".to_owned(),
            "no:unraisableexception".to_owned(),
        ],
        trace: true,
        trace_granularity: "test".to_owned(),
        ..RunConfig::default()
    };

    let rep = execute_cold_run(&cfg).await.expect("cold run");
    assert_eq!(rep.exit_code, 0, "unexpected failures: {:?}", rep.results);
    assert_eq!(rep.verdict, ExecVerdict::Pass);

    // 1. Both `test_*.py` AND `custom_naming_test.py` (`*_test.py`) were discovered and passed!
    assert!(
        rep.results
            .iter()
            .any(|r| r.nodeid.contains("custom_naming_test.py") && r.outcome == TestOutcome::Passed),
        "expected *_test.py to be discovered: {:?}",
        rep.results
    );

    // 2. `@pytest.mark.parametrize("doubled", [5, 7], indirect=True)` ran through full pytest (NOT fast_path)!
    let indirect_recs: Vec<_> = rep
        .results
        .iter()
        .filter(|r| {
            r.nodeid
                .contains("test_indirect_parametrize_fixture_is_never_bypassed")
        })
        .collect();
    assert_eq!(indirect_recs.len(), 2);
    for r in indirect_recs {
        assert_eq!(r.outcome, TestOutcome::Passed);
        assert!(
            !r.fast_path,
            "indirect=True must never use direct fast-path"
        );
    }

    // Direct parameters also use the full pytest protocol.
    let pure_recs: Vec<_> = rep
        .results
        .iter()
        .filter(|r| r.nodeid.contains("test_pure_direct_parametrize_fast_path"))
        .collect();
    assert_eq!(pure_recs.len(), 3);
    for r in pure_recs {
        assert_eq!(r.outcome, TestOutcome::Passed);
        assert!(!r.fast_path, "direct parameters must use pytest");
    }

    // 4. `os.environ` read proxy captured BOTH present/defaulted and absent env vars!
    let env_trace = rep
        .traces
        .iter()
        .find(|t| t.nodeid.contains("test_reads_feature_env_var"))
        .expect("dynamic trace for env probe test");
    assert!(
        env_trace
            .env_vars_read
            .iter()
            .any(|k| k.eq_ignore_ascii_case("PYRN_TEST_ENV_PROBE")),
        "expected PYRN_TEST_ENV_PROBE in env_vars_read, got {:?}",
        env_trace.env_vars_read
    );
    assert!(
        env_trace
            .env_vars_read
            .iter()
            .any(|k| k.eq_ignore_ascii_case("PYRN_TEST_ENV_ABSENT")),
        "expected PYRN_TEST_ENV_ABSENT in env_vars_read, got {:?}",
        env_trace.env_vars_read
    );
}

#[tokio::test]
async fn unified_tia_and_cas_cache_seeds_serves_hits_and_isolates_roles() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");

    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npython_files = [\"test_*.py\", \"*_test.py\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join(".pyrn.toml"),
        "pure_autouse_guards = [\"_opt_in_pure_guard\"]\n",
    )
    .unwrap();
    fs::create_dir_all(repo.path().join("pkg")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(repo.path().join("pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.path().join("pkg/math_ops.py"),
        "def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/conftest.py"),
        "import pytest\n\n@pytest.fixture(autouse=True)\ndef _opt_in_pure_guard(request):\n    return None\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_add.py"),
        "from pkg.math_ops import add\n\ndef test_add_basic():\n    assert add(2, 3) == 5\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/mul_test.py"),
        "from pkg.math_ops import mul\n\ndef test_mul_basic():\n    assert mul(3, 4) == 12\n",
    )
    .unwrap();

    // A cold Agent run executes both tests through pytest and seeds CAS.
    let opts_agent = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            workers: Some(2),
            role: SlotRole::Agent,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            fast_path: true,
            // Even with background exception plugins disabled, pytest must run every item.
            extra_pytest_args: vec![
                "-p".to_owned(),
                "no:threadexception".to_owned(),
                "-p".to_owned(),
                "no:unraisableexception".to_owned(),
            ],
            ..RunConfig::default()
        },
        daemon: false,
        tia: false,
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let out1 = execute_unified_run(&opts_agent).await.expect("run 1");
    assert_eq!(out1.report.exit_code, 0);
    assert_eq!(out1.report.passed, 2);
    assert_eq!(out1.report.tests_cached, 0);
    assert_eq!(
        out1.report.fast_path_tests, 0,
        "legacy pure_autouse_guards must preserve pytest execution"
    );
    assert_eq!(out1.cache_seeded, 2);

    // Run 2 (Agent role, unchanged): 100% CAS cache hit -> ZERO workers spawned!
    let out2 = execute_unified_run(&opts_agent).await.expect("run 2");
    assert_eq!(out2.report.exit_code, 0);
    assert_eq!(out2.report.tests_cached, 2);
    assert_eq!(out2.report.workers_requested, 0);
    assert_eq!(out2.report.worker_limit_reason, "all_cached");

    // Run 3 (Verify role): strictly isolated from Agent cache -> must execute both tests fresh!
    let mut opts_verify = opts_agent.clone();
    opts_verify.run.role = SlotRole::Verify;
    let out3 = execute_unified_run(&opts_verify)
        .await
        .expect("run 3 verify");
    assert_eq!(out3.report.exit_code, 0);
    assert_eq!(
        out3.report.tests_cached, 0,
        "verify role must NOT read agent cache"
    );
    assert_eq!(out3.report.passed, 2);
    assert_eq!(out3.cache_seeded, 2);
}

#[tokio::test]
async fn cov_sysmon_and_doctor_work_cleanly_without_touching_repo() {
    let Some(python) = find_test_python() else {
        return;
    };
    let has_cov = std::process::Command::new(&python)
        .args(["-c", "import coverage"])
        .status()
        .is_ok_and(|s| s.success());
    if !has_cov {
        return;
    }

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cov_out = cache_dir.path().join("merged.coverage");

    let cfg = RunConfig {
        project_root: resilience_dir(),
        python_exe: python.clone(),
        targets: vec!["custom_naming_test.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        cov_sysmon: true,
        cov_out: Some(cov_out.clone()),
        ..RunConfig::default()
    };
    let rep = execute_cold_run(&cfg).await.expect("cov run");
    assert_eq!(rep.exit_code, 0);
    assert_eq!(rep.passed, 1);
    assert!(
        cov_out.is_file(),
        "expected merged sysmon coverage at {}",
        cov_out.display()
    );
    assert!(rep.coverage_file.is_some());

    let doc = collect_doctor_report(
        &resilience_dir(),
        &python,
        SlotRole::Agent,
        Some(cache_dir.path()),
    )
    .await
    .expect("doctor");
    assert!(doc.python_version.is_some());
    assert!(doc.pytest_version.is_some());
    assert!(doc.worker_budget.selected_workers >= 1);
    assert!(doc.worker_budget_explanation.contains("workers="));
}

#[tokio::test]
async fn warm_daemon_handles_same_size_edit_and_deleted_test_file_invalidation() {
    use pyrn_runner::{
        DaemonResponse, DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon,
        serve_daemon,
    };

    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");

    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npython_files = [\"test_*.py\", \"*_test.py\"]\n",
    )
    .unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    let edit_path = repo.path().join("tests/test_edit.py");
    let del_path = repo.path().join("tests/del_test.py");
    fs::write(&edit_path, "def test_v():\n    assert 1 == 1\n").unwrap();
    fs::write(&del_path, "def test_d():\n    assert 2 == 2\n").unwrap();

    let daemon_cfg = DaemonServeConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let server_handle = tokio::spawn(async move {
        let _ = serve_daemon(daemon_cfg).await;
    });

    // Wait until daemon is ready (bounded poll up to 15s).
    let mut ready = false;
    for _ in 0..60 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) = daemon_status(
            repo.path(),
            &python,
            SlotRole::Agent,
            Some(cache_dir.path()),
        )
        .await
            && workers_total == 2
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(ready, "warm daemon failed to start");

    let run_cfg = RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    // Run 1: both pass!
    let r1 = execute_via_daemon(&run_cfg).await.expect("daemon run 1");
    assert_eq!(r1.exit_code, 0);
    assert_eq!(r1.passed, 2);

    // Same-size edit (`1 == 1` -> `1 == 2`) AND delete `del_test.py`!
    fs::write(&edit_path, "def test_v():\n    assert 1 == 2\n").unwrap();
    fs::remove_file(&del_path).unwrap();

    // Run 2: MUST observe the edit (fail `test_v`) AND drop deleted `del_test.py` (total=1)!
    let r2 = execute_via_daemon(&run_cfg).await.expect("daemon run 2");
    assert_eq!(r2.total_collected, 1);
    assert_eq!(r2.failed, 1);
    assert_eq!(r2.exit_code, 1);

    let stop = daemon_stop(
        repo.path(),
        &python,
        SlotRole::Agent,
        Some(cache_dir.path()),
    )
    .await
    .expect("daemon stop");
    assert!(matches!(stop, DaemonResponse::Stopped));
    let _ = server_handle.await;
}

#[tokio::test]
async fn crash_during_flake_rerun_respawns_worker_cleanly() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");

    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\".\"]\n",
    )
    .unwrap();
    // Always crashes with os._exit(139) so both initial run AND flake rerun attempt crash!
    fs::write(
        repo.path().join("test_rerun_crash.py"),
        "import os\n\ndef test_always_crashes():\n    os._exit(139)\n\ndef test_healthy():\n    assert True\n",
    )
    .unwrap();

    let cfg = RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python,
        targets: vec!["test_rerun_crash.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 15,
        reruns: 1,
        ..RunConfig::default()
    };

    let rep = execute_cold_run(&cfg).await.expect("crash rerun");
    assert_eq!(rep.exit_code, 1);
    assert_eq!(rep.crashed, 1);
    assert_eq!(
        rep.passed, 1,
        "healthy sibling test MUST still be requeued and pass"
    );
    assert!(
        rep.worker_restarts >= 2,
        "expected >=2 restarts (initial crash + flake rerun crash), got {}",
        rep.worker_restarts
    );
    let crashed_rec = rep
        .results
        .iter()
        .find(|r| r.nodeid.contains("test_always_crashes"))
        .expect("crashed record");
    assert_eq!(crashed_rec.attempts, 2);
    assert_eq!(crashed_rec.outcome, TestOutcome::Crashed);
}

#[tokio::test]
async fn inherited_unittest_and_mixed_static_never_dropped_under_tia_or_cache() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");

    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/base_helpers.py"),
        "import unittest\n\nclass BaseCheck(unittest.TestCase):\n    def test_inherited_assertion(self):\n        assert False, 'inherited failure MUST run'\n",
    )
    .unwrap();
    // Pure inherited file: ZERO static `def test_*` functions!
    fs::write(
        repo.path().join("tests/test_child.py"),
        "from tests.base_helpers import BaseCheck\n\nclass TestChild(BaseCheck):\n    pass\n",
    )
    .unwrap();
    // Mixed file: 1 static passing test + 1 inherited failing test!
    fs::write(
        repo.path().join("tests/test_mixed.py"),
        "from tests.base_helpers import BaseCheck\n\ndef test_static_ok():\n    assert 1 + 1 == 2\n\nclass TestMixedChild(BaseCheck):\n    pass\n",
    )
    .unwrap();

    // 1. Pure inherited file under `--cache`: MUST fail with exit_code=1 (never false-positive exit=0)!
    let pure_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            targets: vec!["tests/test_child.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: false,
        tia: false,
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let pure_out = execute_unified_run(&pure_opts)
        .await
        .expect("pure inherited --cache");
    assert_eq!(pure_out.report.exit_code, 1);
    assert_eq!(
        pure_out.report.failed, 2,
        "pytest collects both imported BaseCheck and TestChild (2 failures)"
    );

    // 2. Pure inherited file under `--tia --cache` when `base_helpers.py` changes: MUST fail!
    let mut tia_opts = pure_opts.clone();
    tia_opts.tia = true;
    tia_opts.changed_files = vec!["tests/base_helpers.py".to_owned()];
    let tia_out = execute_unified_run(&tia_opts)
        .await
        .expect("pure inherited --tia --cache");
    assert_eq!(tia_out.report.exit_code, 1);
    assert_eq!(tia_out.report.failed, 2);

    // 3. Mixed file Run 1 & Run 2 under `--cache`:
    //    Run 1 runs all -> static passes (seeded), inherited fails (2 failures)!
    //    Run 2 serves static from CAS (`tests_cached == 1`) AND STILL runs inherited failing tests (`failed == 2, exit=1`)!
    let mut mixed_opts = pure_opts;
    mixed_opts.run.targets = vec!["tests/test_mixed.py".to_owned()];
    let m1 = execute_unified_run(&mixed_opts).await.expect("mixed run 1");
    assert_eq!(m1.report.exit_code, 1);
    assert_eq!(m1.report.passed, 1);
    assert_eq!(m1.report.failed, 2);
    assert_eq!(m1.cache_seeded, 1);

    let m2 = execute_unified_run(&mixed_opts).await.expect("mixed run 2");
    assert_eq!(
        m2.report.exit_code, 1,
        "Run 2 MUST NOT skip inherited failure"
    );
    assert_eq!(
        m2.report.tests_cached, 1,
        "static test should be served from CAS"
    );
    assert_eq!(
        m2.report.failed, 2,
        "inherited failing tests must still execute and fail"
    );
}

#[tokio::test]
async fn django_settings_module_preserves_cas_hits_across_runs() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");

    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::create_dir_all(repo.path().join("testproject")).unwrap();
    fs::write(repo.path().join("testproject/__init__.py"), "").unwrap();
    fs::write(
        repo.path().join("testproject/settings.py"),
        "SECRET_KEY = 'test'\nINSTALLED_APPS = []\nDATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': ':memory:'}}\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_env_cas.py"),
        "def test_one():\n    assert 2 + 2 == 4\n\ndef test_two():\n    assert 'ok'.upper() == 'OK'\n",
    )
    .unwrap();

    let mut env = BTreeMap::new();
    env.insert(
        "DJANGO_SETTINGS_MODULE".to_owned(),
        "testproject.settings".to_owned(),
    );

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Agent,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: false,
        tia: false,
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let r1 = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run 1 with DJANGO_SETTINGS_MODULE");
    assert_eq!(r1.report.exit_code, 0);
    assert_eq!(r1.report.passed, 2);
    assert_eq!(r1.cache_seeded, 2);

    let r2 = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run 2 with DJANGO_SETTINGS_MODULE");
    assert_eq!(r2.report.exit_code, 0);
    assert_eq!(
        r2.report.tests_cached, 2,
        "Run 2 with DJANGO_SETTINGS_MODULE must get 100% CAS hits"
    );
    assert_eq!(r2.report.workers_requested, 0);
}

#[tokio::test]
async fn multi_fault_flake_rerun_recovers_all_siblings_after_crash() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let marker = repo.path().join("flake_seen.marker");
    let marker_esc = marker.to_string_lossy().replace('\\', "/");

    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\".\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("test_all_four_faults.py"),
        format!(
            "import os, time\n\
             from pathlib import Path\n\n\
             def test_healthy_1():\n    assert 1 + 1 == 2\n\n\
             def test_hang():\n    time.sleep(30)\n\n\
             def test_healthy_2():\n    assert sum(range(5)) == 10\n\n\
             def test_crash_1():\n    os._exit(139)\n\n\
             def test_healthy_3():\n    assert 'ok'.upper() == 'OK'\n\n\
             def test_flake():\n    p = Path('{marker_esc}')\n    if not p.exists():\n        p.write_text('1')\n        raise AssertionError('transient flake')\n    assert True\n\n\
             def test_crash_2():\n    os._exit(139)\n"
        ),
    )
    .unwrap();

    let cfg = RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python,
        targets: vec!["test_all_four_faults.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 2,
        reruns: 1,
        ..RunConfig::default()
    };

    let rep = execute_cold_run(&cfg).await.expect("4-fault storm");
    assert_eq!(rep.exit_code, 1);
    assert_eq!(rep.passed, 3, "all 3 healthy siblings must pass");
    assert_eq!(rep.timed_out, 1);
    assert_eq!(rep.crashed, 2);
    assert_eq!(
        rep.flaky, 1,
        "sibling flake MUST still be rerun after earlier crash!"
    );
    assert!(
        rep.worker_restarts >= 5,
        "expected >=5 restarts (hang + 2 initial crashes + 2 rerun crashes), got {}",
        rep.worker_restarts
    );

    let find = |needle: &str| {
        rep.results
            .iter()
            .find(|r| r.nodeid.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle}"))
    };
    assert_eq!(find("test_hang").outcome, TestOutcome::TimedOut);
    assert_eq!(find("test_hang").attempts, 1);
    assert_eq!(find("test_crash_1").outcome, TestOutcome::Crashed);
    assert_eq!(find("test_crash_1").attempts, 2);
    assert_eq!(find("test_flake").outcome, TestOutcome::Flaky);
    assert_eq!(find("test_flake").attempts, 2);
    assert_eq!(find("test_crash_2").outcome, TestOutcome::Crashed);
    assert_eq!(find("test_crash_2").attempts, 2);
}

#[tokio::test]
async fn cov_sysmon_captures_import_time_definitions_and_relative_cov_out() {
    let Some(python) = find_test_python() else {
        return;
    };
    let has_cov = std::process::Command::new(&python)
        .args(["-c", "import coverage"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_cov {
        return;
    }

    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");

    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n\n[tool.coverage.run]\nsource = [\"pkg\"]\n",
    )
    .unwrap();
    fs::create_dir_all(repo.path().join("pkg")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(repo.path().join("pkg/__init__.py"), "VERSION = '1.0'\n").unwrap();
    fs::write(
        repo.path().join("pkg/calc.py"),
        concat!(
            "FACTOR = 2\n\n",
            "class Multiplier:\n",
            "    def scale(self, x: int) -> int:\n",
            "        return x * FACTOR\n",
        ),
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_calc.py"),
        concat!(
            "from pkg.calc import Multiplier\n\n",
            "def test_scale():\n",
            "    assert Multiplier().scale(21) == 42\n",
        ),
    )
    .unwrap();

    let cov_out = repo.path().join(".coverage");
    let cfg = RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_calc.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_sysmon: true,
        cov_out: Some(PathBuf::from(".coverage")),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    let rep = execute_cold_run(&cfg).await.expect("cov-sysmon run");
    assert_eq!(rep.exit_code, 0, "unexpected run report: {rep:?}");
    assert_eq!(rep.passed, 1, "unexpected run report: {rep:?}");
    assert!(cov_out.is_file(), "merged .coverage file must exist");

    let json_out = repo.path().join("cov.json");
    let status = std::process::Command::new(&python)
        .args(["-m", "coverage", "json", "-o", json_out.to_str().unwrap()])
        .current_dir(repo.path())
        .env("COVERAGE_FILE", &cov_out)
        .status()
        .expect("coverage json");
    assert!(status.success());

    let parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_out).unwrap()).unwrap();
    let pct = parsed["totals"]["percent_covered"]
        .as_f64()
        .expect("percent_covered");
    assert!(
        pct >= 99.9,
        "import-time class/def/constant lines must be covered under --cov-sysmon, got {pct}%: {parsed}"
    );
}

#[tokio::test]
async fn tia_fails_closed_to_full_verified_when_git_base_is_missing() {
    let Some(python) = find_test_python() else {
        return;
    };

    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/test_alpha.py"),
        "def test_alpha():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_beta.py"),
        "def test_beta():\n    assert 2 + 2 == 4\n",
    )
    .unwrap();

    // Directory is not even a git repository, so resolving `origin/main` must fail closed.
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        tia: true,
        base_ref: Some("origin/main".to_owned()),
        ..UnifiedRunOptions::default()
    };

    let outcome = execute_unified_run(&opts).await.expect("fail-closed run");
    let impact = outcome.impact.expect("impact metadata");
    assert_eq!(impact.effective_tier, ConfidenceTier::FullVerified);
    assert!(
        impact
            .full_fallback_reasons
            .iter()
            .any(|r| r.contains("fail-closed")),
        "expected fail-closed git fallback reason, got {:?}",
        impact.full_fallback_reasons
    );
    assert_eq!(outcome.report.exit_code, 0);
    assert_eq!(outcome.report.passed, 2);
}

#[tokio::test]
async fn tia_with_cache_bypasses_cas_reads_on_full_verified_fallback() {
    let Some(python) = find_test_python() else {
        return;
    };

    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::create_dir_all(repo.path().join("config")).unwrap();
    fs::write(repo.path().join("config/policy.yaml"), "strict: true\n").unwrap();
    fs::write(
        repo.path().join("tests/test_alpha.py"),
        "def test_alpha():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_beta.py"),
        "def test_beta():\n    assert True\n",
    )
    .unwrap();

    // 1. Seed the CAS cache with a clean full run.
    let seed_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let seeded = execute_unified_run(&seed_opts).await.expect("seed run");
    assert_eq!(seeded.report.passed, 2);
    assert_eq!(seeded.cache_seeded, 2);

    // 2. Simulate an unmapped non-Python file edit under `--tia --cache`:
    //    TIA fails closed to FullVerified and MUST bypass CAS reads so both tests run cold.
    fs::write(repo.path().join("config/policy.yaml"), "strict: false\n").unwrap();
    let fallback_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        tia: true,
        cache: true,
        changed_files: vec!["config/policy.yaml".to_owned()],
        ..UnifiedRunOptions::default()
    };
    let outcome = execute_unified_run(&fallback_opts)
        .await
        .expect("fallback run");
    let impact = outcome.impact.expect("impact metadata");
    assert_eq!(impact.effective_tier, ConfidenceTier::FullVerified);
    assert_eq!(
        outcome.report.tests_cached, 0,
        "FullVerified fallback must not serve stale CAS hits"
    );
    assert_eq!(outcome.report.passed, 2);
}

#[test]
fn git_changed_specs_uses_merge_base_when_base_branch_advances() {
    let repo = tempfile::tempdir().expect("temp git repo");
    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(args)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.email", "ci@example.com"]);
    run_git(&["config", "user.name", "CI"]);
    fs::create_dir_all(repo.path().join("pkg")).unwrap();
    fs::write(repo.path().join("pkg/a.py"), "def a():\n    return 1\n").unwrap();
    fs::write(repo.path().join("pkg/b.py"), "def b():\n    return 2\n").unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "initial"]);

    // Branch off main and edit only pkg/a.py.
    run_git(&["checkout", "-b", "feature"]);
    fs::write(repo.path().join("pkg/a.py"), "def a():\n    return 10\n").unwrap();
    run_git(&["add", "pkg/a.py"]);
    run_git(&["commit", "-m", "feature change"]);

    // Advance main independently with an edit to pkg/b.py.
    run_git(&["checkout", "main"]);
    fs::write(repo.path().join("pkg/b.py"), "def b():\n    return 20\n").unwrap();
    run_git(&["add", "pkg/b.py"]);
    run_git(&["commit", "-m", "main change"]);

    // Switch back to feature: diffing against main must use merge-base and see ONLY pkg/a.py.
    run_git(&["checkout", "feature"]);
    let cfg = pyrn_core::config::PyrnConfig::load_from_dir(repo.path());
    let specs = pyrn_core::git_replay::git_changed_specs_against_base(repo.path(), "main", &cfg)
        .expect("git specs");
    let paths: Vec<String> = specs.into_iter().map(|s| s.path).collect();
    assert_eq!(paths, vec!["pkg/a.py".to_owned()]);
}

#[tokio::test]
async fn cache_and_tia_respect_testpaths_and_ignore_scripts_test_files() {
    let Some(python) = find_test_python() else {
        return;
    };

    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");
    fs::write(repo.path().join(".pyrn.toml"), "testpaths = [\"tests\"]\n").unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::create_dir_all(repo.path().join("scripts")).unwrap();
    fs::write(
        repo.path().join("tests/test_real.py"),
        "def test_real():\n    assert True\n",
    )
    .unwrap();
    // Helper CLI script named `test_*.py` outside `testpaths` with non-fixture arguments.
    fs::write(
        repo.path().join("scripts/test_helper_cli.py"),
        "def test_remote_endpoint(address: str) -> bool:\n    return bool(address)\n",
    )
    .unwrap();

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let outcome = execute_unified_run(&opts).await.expect("cached run");
    assert_eq!(outcome.report.exit_code, 0, "{:?}", outcome.report);
    assert_eq!(outcome.report.passed, 1);
    assert_eq!(outcome.report.failed, 0);
}

fn read_coverage_filenames(
    python: &str,
    repo_root: &Path,
    cov_file: &Path,
    rcfile: Option<&Path>,
) -> (Vec<String>, f64) {
    let json_out = cov_file.with_extension("json");
    let mut cmd = std::process::Command::new(python);
    cmd.args(["-m", "coverage", "json"]);
    if let Some(rc) = rcfile {
        cmd.arg("--rcfile").arg(rc);
    }
    cmd.args(["-o", json_out.to_str().unwrap()])
        .current_dir(repo_root)
        .env("COVERAGE_FILE", cov_file);
    let out = cmd.output().expect("coverage json");
    assert!(
        out.status.success(),
        "coverage json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_out).unwrap()).unwrap();
    let mut files: Vec<String> = parsed["files"]
        .as_object()
        .expect("files map")
        .keys()
        .map(|k| k.replace('\\', "/"))
        .collect();
    files.sort();
    let pct = parsed["totals"]["percent_covered"]
        .as_f64()
        .expect("percent_covered");
    (files, pct)
}

#[tokio::test]
async fn cov_sysmon_supports_per_module_source_include_omit_and_cov_config() {
    let Some(python) = find_test_python() else {
        return;
    };
    let has_cov = std::process::Command::new(&python)
        .args(["-c", "import coverage"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_cov {
        return;
    }

    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");

    // Deliberately use `source_pkgs` in pyproject.toml to verify CLI overrides clear `source_pkgs`.
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n\n[tool.coverage.run]\nsource_pkgs = [\"pkg\"]\n",
    )
    .unwrap();
    fs::create_dir_all(repo.path().join("pkg")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::create_dir_all(repo.path().join("sub")).unwrap();
    fs::write(repo.path().join("pkg/__init__.py"), "PKG_VER = '1.0'\n").unwrap();
    fs::write(
        repo.path().join("pkg/mod_a.py"),
        "OFFSET = 1\n\ndef fn_a(x: int) -> int:\n    return x + OFFSET\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("pkg/mod_b.py"),
        "FACTOR = 2\n\ndef fn_b(x: int) -> int:\n    return x * FACTOR\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("pkg/mod_c.py"),
        "BIAS = 3\n\ndef fn_c(x: int) -> int:\n    return x - BIAS\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_mods.py"),
        concat!(
            "from pkg.mod_a import fn_a\n",
            "from pkg.mod_b import fn_b\n",
            "from pkg.mod_c import fn_c\n\n",
            "def test_all_mods():\n",
            "    assert fn_a(1) == 2\n",
            "    assert fn_b(3) == 6\n",
            "    assert fn_c(5) == 2\n",
        ),
    )
    .unwrap();
    fs::write(
        repo.path().join("sub/custom.coveragerc"),
        "[run]\nsource = pkg.mod_c\n",
    )
    .unwrap();

    // 1. `--cov-source pkg.mod_a` (implying `--cov-sysmon`) measures ONLY mod_a.py with import parity.
    let cov_a = cache_dir.path().join("cov_a.coverage");
    let rep_a = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_mods.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_out: Some(cov_a.clone()),
        cov_source: vec!["pkg.mod_a".to_owned()],
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cov-source run");
    assert_eq!(rep_a.exit_code, 0, "{rep_a:?}");
    let (files_a, pct_a) = read_coverage_filenames(&python, repo.path(), &cov_a, None);
    assert_eq!(files_a, vec!["pkg/mod_a.py".to_owned()]);
    assert!(
        pct_a >= 99.9,
        "expected import-time coverage parity, got {pct_a}%"
    );

    // 2. `--cov-include "*/mod_b.py"` overrides pyproject `source_pkgs` and measures ONLY mod_b.py.
    let cov_b = cache_dir.path().join("cov_b.coverage");
    let rep_b = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_mods.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_out: Some(cov_b.clone()),
        cov_include: vec!["*/mod_b.py".to_owned()],
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cov-include run");
    assert_eq!(rep_b.exit_code, 0, "{rep_b:?}");
    let (files_b, _) = read_coverage_filenames(&python, repo.path(), &cov_b, None);
    assert_eq!(files_b, vec!["pkg/mod_b.py".to_owned()]);

    // 3. `--cov-omit "*/mod_c.py"` preserves pyproject `source_pkgs` while excluding mod_c.py.
    let cov_omit = cache_dir.path().join("cov_omit.coverage");
    let rep_omit = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_mods.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_out: Some(cov_omit.clone()),
        cov_omit: vec!["*/mod_c.py".to_owned()],
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cov-omit run");
    assert_eq!(rep_omit.exit_code, 0, "{rep_omit:?}");
    let (files_omit, _) = read_coverage_filenames(&python, repo.path(), &cov_omit, None);
    assert!(files_omit.contains(&"pkg/mod_a.py".to_owned()));
    assert!(files_omit.contains(&"pkg/mod_b.py".to_owned()));
    assert!(
        !files_omit.contains(&"pkg/mod_c.py".to_owned()),
        "mod_c.py should be omitted: {files_omit:?}"
    );

    // 4. Relative `--cov-config sub/custom.coveragerc` resolves against repo root and scopes to mod_c.py.
    let cov_cfg = cache_dir.path().join("cov_cfg.coverage");
    let rep_cfg = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_mods.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_out: Some(cov_cfg.clone()),
        cov_config: Some(PathBuf::from("sub/custom.coveragerc")),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cov-config run");
    assert_eq!(rep_cfg.exit_code, 0, "{rep_cfg:?}");
    let rc_abs = repo.path().join("sub/custom.coveragerc");
    let (files_cfg, _) = read_coverage_filenames(&python, repo.path(), &cov_cfg, Some(&rc_abs));
    assert_eq!(files_cfg, vec!["pkg/mod_c.py".to_owned()]);

    // 5. Validation rejects mutually exclusive `--cov-source` + `--cov-include` and missing `--cov-config`.
    assert!(
        execute_cold_run(&RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            cov_source: vec!["pkg.mod_a".to_owned()],
            cov_include: vec!["*/mod_b.py".to_owned()],
            ..RunConfig::default()
        })
        .await
        .is_err()
    );
    assert!(
        execute_cold_run(&RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python,
            cov_config: Some(PathBuf::from("does-not-exist.coveragerc")),
            ..RunConfig::default()
        })
        .await
        .is_err()
    );
}

#[tokio::test]
async fn cov_sysmon_daemon_switches_per_module_filters_without_restart() {
    use pyrn_runner::{
        DaemonResponse, DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon,
        serve_daemon,
    };

    let Some(python) = find_test_python() else {
        return;
    };
    let has_cov = std::process::Command::new(&python)
        .args(["-c", "import coverage"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_cov {
        return;
    }

    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");

    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n\n[tool.coverage.run]\nsource = [\"pkg\"]\n",
    )
    .unwrap();
    fs::create_dir_all(repo.path().join("pkg")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(repo.path().join("pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.path().join("pkg/mod_a.py"),
        "def fn_a(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("pkg/mod_b.py"),
        "def fn_b(x: int) -> int:\n    return x * 2\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_mods.py"),
        concat!(
            "from pkg.mod_a import fn_a\n",
            "from pkg.mod_b import fn_b\n\n",
            "def test_both():\n",
            "    assert fn_a(1) == 2\n",
            "    assert fn_b(2) == 4\n",
        ),
    )
    .unwrap();

    let daemon_cfg = DaemonServeConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let server_handle = tokio::spawn(async move {
        let _ = serve_daemon(daemon_cfg).await;
    });

    let mut ready = false;
    for _ in 0..60 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) = daemon_status(
            repo.path(),
            &python,
            SlotRole::Agent,
            Some(cache_dir.path()),
        )
        .await
            && workers_total == 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(ready, "warm daemon failed to start");

    // Run 1: `--cov-source pkg.mod_a` -> measures ONLY mod_a.py.
    let cov1 = cache_dir.path().join("daemon_cov_a.coverage");
    let r1 = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_mods.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_out: Some(cov1.clone()),
        cov_source: vec!["pkg.mod_a".to_owned()],
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon run 1");
    assert_eq!(r1.exit_code, 0, "{r1:?}");
    let (files1, _) = read_coverage_filenames(&python, repo.path(), &cov1, None);
    assert_eq!(files1, vec!["pkg/mod_a.py".to_owned()]);

    // Run 2: switch to `--cov-source pkg.mod_b` on the SAME warm daemon without leaking mod_a.
    let cov2 = cache_dir.path().join("daemon_cov_b.coverage");
    let r2 = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_mods.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_out: Some(cov2.clone()),
        cov_source: vec!["pkg.mod_b".to_owned()],
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon run 2");
    assert_eq!(r2.exit_code, 0, "{r2:?}");
    let (files2, _) = read_coverage_filenames(&python, repo.path(), &cov2, None);
    assert_eq!(files2, vec!["pkg/mod_b.py".to_owned()]);

    // Run 3: no CLI filters -> reverts cleanly to pyproject.toml (`source = ["pkg"]`).
    let cov3 = cache_dir.path().join("daemon_cov_all.coverage");
    let r3 = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_mods.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_sysmon: true,
        cov_out: Some(cov3.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon run 3");
    assert_eq!(r3.exit_code, 0, "{r3:?}");
    let (files3, _) = read_coverage_filenames(&python, repo.path(), &cov3, None);
    assert!(files3.contains(&"pkg/mod_a.py".to_owned()));
    assert!(files3.contains(&"pkg/mod_b.py".to_owned()));

    if let Ok(DaemonResponse::Status { runs_served, .. }) = daemon_status(
        repo.path(),
        &python,
        SlotRole::Agent,
        Some(cache_dir.path()),
    )
    .await
    {
        assert_eq!(runs_served, 3);
    } else {
        panic!("expected daemon status");
    }

    let stop = daemon_stop(
        repo.path(),
        &python,
        SlotRole::Agent,
        Some(cache_dir.path()),
    )
    .await
    .expect("daemon stop");
    assert!(matches!(stop, DaemonResponse::Stopped));
    let _ = server_handle.await;
}

#[tokio::test]
async fn nodeid_targets_work_across_cold_daemon_and_tia_cache_and_reject_missing_paths() {
    use pyrn_runner::{
        DaemonResponse, DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon,
        serve_daemon,
    };

    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");
    fs::create_dir_all(repo.path().join("pkg")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(repo.path().join("pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.path().join("pkg/calc.py"),
        "def inc(x):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_targets.py"),
        concat!(
            "import pytest\n",
            "from pkg.calc import inc\n\n",
            "def test_one():\n",
            "    assert inc(1) == 2\n\n",
            "def test_two():\n",
            "    assert inc(2) == 3\n\n",
            "@pytest.mark.parametrize('val', ['a::b', 'other'])\n",
            "def test_colon_param(val):\n",
            "    assert isinstance(val, str)\n\n",
            "@pytest.mark.parametrize('k', ['pass_case', 'fail_case'])\n",
            "def test_partial_param(k):\n",
            "    assert k == 'pass_case'\n\n",
            "class TestCls:\n",
            "    def test_first(self):\n",
            "        assert True\n\n",
            "    @pytest.mark.parametrize('p', ['p1', 'p2'])\n",
            "    def test_m(self, p):\n",
            "        assert p in ('p1', 'p2')\n\n",
            "class TestClsExtra:\n",
            "    def test_should_not_run(self):\n",
            "        assert True\n",
        ),
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_sibling.py"),
        "def test_sib():\n    assert True\n",
    )
    .unwrap();

    let nodeids_of = |rep: &pyrn_runner::RunReport| -> Vec<String> {
        let mut ids: Vec<String> = rep.results.iter().map(|r| r.nodeid.clone()).collect();
        ids.sort();
        ids
    };

    // 1. Cold mode: function nodeid, parametrized method nodeid, and `::` inside param id.
    let cold_fn = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec![
            "tests/test_targets.py::test_one".to_owned(),
            "tests/test_targets.py::TestCls::test_m[p1]".to_owned(),
            "tests/test_targets.py::test_colon_param[a::b]".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold nodeid run");
    assert_eq!(cold_fn.exit_code, 0, "{cold_fn:?}");
    assert_eq!(
        nodeids_of(&cold_fn),
        vec![
            "tests/test_targets.py::TestCls::test_m[p1]".to_owned(),
            "tests/test_targets.py::test_colon_param[a::b]".to_owned(),
            "tests/test_targets.py::test_one".to_owned(),
        ]
    );

    // 2. Cold mode: class target runs all methods inside TestCls (and NOT TestClsExtra).
    let cold_cls = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_targets.py::TestCls".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold class run");
    assert_eq!(cold_cls.exit_code, 0, "{cold_cls:?}");
    assert_eq!(
        nodeids_of(&cold_cls),
        vec![
            "tests/test_targets.py::TestCls::test_first".to_owned(),
            "tests/test_targets.py::TestCls::test_m[p1]".to_owned(),
            "tests/test_targets.py::TestCls::test_m[p2]".to_owned(),
        ]
    );

    // 3. Cold mode: mixed `file::nodeid` + sibling whole file runs nodeid in first and all in sibling.
    let cold_mixed = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec![
            "tests/test_targets.py::test_one".to_owned(),
            "tests/test_sibling.py".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold mixed run");
    assert_eq!(cold_mixed.exit_code, 0, "{cold_mixed:?}");
    assert_eq!(
        nodeids_of(&cold_mixed),
        vec![
            "tests/test_sibling.py::test_sib".to_owned(),
            "tests/test_targets.py::test_one".to_owned(),
        ]
    );

    // 4. Missing explicit target path fails fast with an error.
    let missing_err = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/does_not_exist.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect_err("missing target should error");
    assert!(
        missing_err.to_string().contains("does not exist"),
        "unexpected error: {missing_err:#}"
    );

    // 5. Unified `--tia --cache` with nodeid targets:
    //    - caches `test_one` and serves it as a 0-worker CAS hit on Run 2 without including `test_two`.
    let unified_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            targets: vec!["tests/test_targets.py::test_one".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: false,
        tia: true,
        cache: true,
        changed_files: vec!["pkg/calc.py".to_owned()],
        ..UnifiedRunOptions::default()
    };
    let u1 = execute_unified_run(&unified_opts)
        .await
        .expect("unified run 1");
    assert_eq!(u1.report.exit_code, 0, "{:?}", u1.report);
    assert_eq!(
        nodeids_of(&u1.report),
        vec!["tests/test_targets.py::test_one".to_owned()]
    );
    assert_eq!(u1.cache_seeded, 1);

    let u2 = execute_unified_run(&unified_opts)
        .await
        .expect("unified run 2");
    assert_eq!(u2.report.exit_code, 0, "{:?}", u2.report);
    assert_eq!(u2.report.tests_cached, 1);
    assert_eq!(u2.report.workers_requested, 0);
    assert!(u2.report.worker_stats.is_empty());
    assert_eq!(
        nodeids_of(&u2.report),
        vec!["tests/test_targets.py::test_one".to_owned()]
    );
    assert_eq!(u2.report.results[0].outcome, TestOutcome::Cached);

    // 6. CAS soundness: passing parametrized slice `[pass_case]` must NOT seed the whole family,
    //    so running the unparametrized `test_partial_param` still executes `[fail_case]` and fails.
    let partial_slice = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            targets: vec!["tests/test_targets.py::test_partial_param[pass_case]".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("partial param slice");
    assert_eq!(
        partial_slice.report.exit_code, 0,
        "{:?}",
        partial_slice.report
    );
    assert_eq!(partial_slice.cache_seeded, 0);
    assert_eq!(
        nodeids_of(&partial_slice.report),
        vec!["tests/test_targets.py::test_partial_param[pass_case]".to_owned()]
    );

    let full_param = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            targets: vec!["tests/test_targets.py::test_partial_param".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("full param family");
    assert_eq!(
        full_param.report.exit_code, 1,
        "failing param must not be masked by CAS"
    );

    // 7. Warm `--daemon` mode: nodeid, class, parametrized method, and missing target error
    //    must NOT crash the daemon.
    let daemon_cache = tempfile::tempdir().expect("daemon cache dir");
    let daemon_cfg = DaemonServeConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let server_handle = tokio::spawn(async move {
        let _ = serve_daemon(daemon_cfg).await;
    });

    let mut ready = false;
    for _ in 0..60 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) = daemon_status(
            repo.path(),
            &python,
            SlotRole::Agent,
            Some(daemon_cache.path()),
        )
        .await
            && workers_total == 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(ready, "warm daemon failed to start");

    let d1 = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_targets.py::TestCls::test_m[p2]".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon parametrized nodeid run");
    assert_eq!(d1.exit_code, 0, "{d1:?}");
    assert_eq!(
        nodeids_of(&d1),
        vec!["tests/test_targets.py::TestCls::test_m[p2]".to_owned()]
    );

    // Nonexistent target errors cleanly without stopping the warm daemon.
    let d_missing = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/missing_file.py::test_x".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await;
    assert!(d_missing.is_err());

    // Subsequent class target on the SAME warm daemon still succeeds!
    let d2 = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_targets.py::TestCls".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon class run after missing target error");
    assert_eq!(d2.exit_code, 0, "{d2:?}");
    assert_eq!(
        nodeids_of(&d2),
        vec![
            "tests/test_targets.py::TestCls::test_first".to_owned(),
            "tests/test_targets.py::TestCls::test_m[p1]".to_owned(),
            "tests/test_targets.py::TestCls::test_m[p2]".to_owned(),
        ]
    );

    let stop = daemon_stop(
        repo.path(),
        &python,
        SlotRole::Agent,
        Some(daemon_cache.path()),
    )
    .await
    .expect("daemon stop");
    assert!(matches!(stop, DaemonResponse::Stopped));
    let _ = server_handle.await;
}

#[tokio::test]
async fn full_pytest_failure_captures_stdout_stderr_and_logging_sections() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_capture_sections.py"),
        concat!(
            "import logging\n",
            "import sys\n",
            "import pytest\n\n",
            "@pytest.fixture\n",
            "def noisy_fixture():\n",
            "    print('fixture-setup-stdout')\n",
            "    yield 'ok'\n",
            "    print('fixture-teardown-stdout')\n\n",
            "def test_full_pytest_captures_all_streams(noisy_fixture):\n",
            "    print('call-stdout-marker')\n",
            "    print('call-stderr-marker', file=sys.stderr)\n",
            "    logging.getLogger('pyrn.test').warning('call-log-marker')\n",
            "    assert noisy_fixture == 'boom'\n",
        ),
    )
    .unwrap();

    let rep = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python,
        targets: vec!["tests/test_capture_sections.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with failing full-pytest test");

    assert_eq!(rep.exit_code, 1);
    assert_eq!(rep.results.len(), 1);
    let rec = &rep.results[0];
    assert_eq!(rec.outcome, TestOutcome::Failed);
    assert!(
        !rec.fast_path,
        "fixture test must execute via full pytest protocol"
    );
    let longrepr = rec.longrepr.as_deref().expect("longrepr present");
    assert!(
        longrepr.contains("AssertionError"),
        "missing assertion traceback: {longrepr}"
    );
    assert!(
        longrepr.contains("Captured stdout setup") && longrepr.contains("fixture-setup-stdout"),
        "missing setup stdout section: {longrepr}"
    );
    assert!(
        longrepr.contains("Captured stdout call") && longrepr.contains("call-stdout-marker"),
        "missing call stdout section: {longrepr}"
    );
    assert!(
        longrepr.contains("Captured stderr call") && longrepr.contains("call-stderr-marker"),
        "missing call stderr section: {longrepr}"
    );
    assert!(
        longrepr.contains("Captured log call") && longrepr.contains("call-log-marker"),
        "missing call log section: {longrepr}"
    );
    assert!(
        longrepr.contains("Captured stdout teardown")
            && longrepr.contains("fixture-teardown-stdout"),
        "missing teardown stdout section: {longrepr}"
    );
    // Ensure accumulated pytest report sections were deduplicated cleanly.
    assert_eq!(
        longrepr.matches("--- Captured stdout setup ---").count(),
        1,
        "setup section should not be duplicated: {longrepr}"
    );
    assert_eq!(
        longrepr.matches("--- Captured stdout call ---").count(),
        1,
        "call stdout section should not be duplicated: {longrepr}"
    );
}

#[tokio::test]
async fn maxfail_stops_early_in_cold_daemon_and_respects_flake_reruns() {
    use pyrn_runner::{
        DaemonResponse, DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon,
        serve_daemon,
    };

    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();

    // 4 files with 3 failing tests each (12 total tests).
    for idx in 1..=4 {
        fs::write(
            repo.path().join(format!("tests/test_fail_{idx}.py")),
            concat!(
                "def test_a():\n    assert False\n\n",
                "def test_b():\n    assert False\n\n",
                "def test_c():\n    assert False\n",
            ),
        )
        .unwrap();
    }

    // 1. Cold mode `-x` (`maxfail = Some(1)`) stops after the very first failure (mid-file + remaining files skipped).
    let rep_x = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        maxfail: Some(1),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold -x run");
    assert_eq!(rep_x.exit_code, 1);
    assert_eq!(rep_x.verdict, ExecVerdict::Failed);
    assert_eq!(rep_x.failed, 1);
    assert_eq!(
        rep_x.total_collected, 1,
        "single-worker -x must stop immediately after 1st failure: {:?}",
        rep_x.results
    );

    // 2. Cold mode `--maxfail 2` stops after exactly 2 deterministic failures on a 12-test suite.
    let rep_mf2 = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        maxfail: Some(2),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold --maxfail 2 run");
    assert_eq!(rep_mf2.exit_code, 1);
    assert_eq!(rep_mf2.failed, 2);
    assert_eq!(rep_mf2.total_collected, 2);

    // 3. Warm `--daemon` mode: `--maxfail 2` stops early AND keeps daemon healthy for subsequent runs.
    fs::write(
        repo.path().join("tests/test_ok_only.py"),
        "def test_ok_1():\n    assert True\n\ndef test_ok_2():\n    assert True\n",
    )
    .unwrap();
    let daemon_cache = tempfile::tempdir().expect("daemon cache");
    let daemon_cfg = DaemonServeConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let server_handle = tokio::spawn(async move {
        let _ = serve_daemon(daemon_cfg).await;
    });
    let mut ready = false;
    for _ in 0..60 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) = daemon_status(
            repo.path(),
            &python,
            SlotRole::Agent,
            Some(daemon_cache.path()),
        )
        .await
            && workers_total == 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(ready, "warm daemon failed to start");

    let d_mf = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec![
            "tests/test_fail_1.py".to_owned(),
            "tests/test_fail_2.py".to_owned(),
            "tests/test_fail_3.py".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        maxfail: Some(2),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon --maxfail 2");
    assert_eq!(d_mf.exit_code, 1);
    assert_eq!(d_mf.failed, 2);
    assert_eq!(d_mf.total_collected, 2);

    // Warm daemon remains completely healthy for a subsequent full passing run.
    let d_ok = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_ok_only.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon follow-up passing run");
    assert_eq!(d_ok.exit_code, 0);
    assert_eq!(d_ok.passed, 2);

    let stop = daemon_stop(
        repo.path(),
        &python,
        SlotRole::Agent,
        Some(daemon_cache.path()),
    )
    .await
    .expect("daemon stop");
    assert!(matches!(stop, DaemonResponse::Stopped));
    let _ = server_handle.await;

    // 4. Flake + `--maxfail 1 --reruns 2`: a flaky test that recovers on rerun does NOT trip
    //    `--maxfail=1`, so all subsequent test files still run and pass (`ExecVerdict::Flaky`).
    let flake_repo = tempfile::tempdir().expect("flake repo");
    let flake_cache = tempfile::tempdir().expect("flake cache");
    fs::create_dir_all(flake_repo.path().join("tests")).unwrap();
    fs::write(
        flake_repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    let sentinel = flake_cache.path().join("flake_once.flag");
    let sentinel_py = sentinel.to_string_lossy().replace('\\', "/");
    fs::write(
        flake_repo.path().join("tests/test_01_flake.py"),
        format!(
            concat!(
                "from pathlib import Path\n\n",
                "def test_recovers_on_rerun():\n",
                "    p = Path(r'{sentinel}')\n",
                "    if not p.exists():\n",
                "        p.write_text('seen', encoding='utf-8')\n",
                "        assert False, 'first attempt flake'\n",
                "    assert True\n",
            ),
            sentinel = sentinel_py
        ),
    )
    .unwrap();
    fs::write(
        flake_repo.path().join("tests/test_02_after_flake.py"),
        "def test_still_runs():\n    assert True\n",
    )
    .unwrap();

    let rep_flake = execute_cold_run(&RunConfig {
        project_root: flake_repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(flake_cache.path().to_path_buf()),
        reruns: 2,
        maxfail: Some(1),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("flake with maxfail=1 reruns=2");
    assert_eq!(rep_flake.exit_code, 0, "{rep_flake:?}");
    assert_eq!(rep_flake.verdict, ExecVerdict::Flaky);
    assert_eq!(rep_flake.flaky, 1);
    assert_eq!(rep_flake.passed, 1);
    assert_eq!(rep_flake.failed, 0);

    // 5. Exhausted deterministic failure with `--maxfail 1 --reruns 1` DOES stop remaining files!
    let det_repo = tempfile::tempdir().expect("det repo");
    let det_cache = tempfile::tempdir().expect("det cache");
    fs::create_dir_all(det_repo.path().join("tests")).unwrap();
    fs::write(
        det_repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    for idx in 1..=4 {
        fs::write(
            det_repo.path().join(format!("tests/test_det_{idx}.py")),
            "def test_always_fails():\n    assert False\n",
        )
        .unwrap();
    }
    let rep_det = execute_cold_run(&RunConfig {
        project_root: det_repo.path().to_path_buf(),
        python_exe: python,
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(det_cache.path().to_path_buf()),
        reruns: 1,
        maxfail: Some(1),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("deterministic failure with maxfail=1 reruns=1");
    assert_eq!(rep_det.exit_code, 1);
    assert_eq!(rep_det.failed, 1);
    assert_eq!(
        rep_det.total_collected, 1,
        "should stop remaining files once deterministic failure exhausts reruns: {:?}",
        rep_det.results
    );
    assert_eq!(rep_det.results[0].attempts, 2);
}

#[tokio::test]
async fn last_failed_lfnf_and_failed_first_work_in_cold_and_daemon_modes() {
    use pyrn_runner::{
        DaemonResponse, DaemonServeConfig, LastFailedNoFailures, daemon_status, daemon_stop,
        execute_via_daemon, serve_daemon,
    };

    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();

    let order_log = cache_dir.path().join("exec_order.txt");
    let order_log_py = order_log.to_string_lossy().replace('\\', "/");
    let fail_flag = cache_dir.path().join("should_fail.flag");
    fs::write(&fail_flag, "1").unwrap();
    let fail_flag_py = fail_flag.to_string_lossy().replace('\\', "/");

    // Make test_alpha.py appear much heavier (many tests) than test_zeta.py so LPT normally runs
    // test_alpha.py first unless `--ff` prioritizes previously failed test_zeta.py.
    fs::write(
        repo.path().join("tests/test_alpha.py"),
        format!(
            concat!(
                "from pathlib import Path\n",
                "LOG = Path(r'{log}')\n\n",
                "def _mark(name):\n",
                "    with LOG.open('a', encoding='utf-8') as fh:\n",
                "        fh.write(name + '\\n')\n\n",
                "def test_a1():\n    _mark('a1')\n    assert True\n",
                "def test_a2():\n    _mark('a2')\n    assert True\n",
                "def test_a3():\n    _mark('a3')\n    assert True\n",
                "def test_a4():\n    _mark('a4')\n    assert True\n",
                "def test_a5():\n    _mark('a5')\n    assert True\n",
            ),
            log = order_log_py
        ),
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_zeta.py"),
        format!(
            concat!(
                "from pathlib import Path\n",
                "LOG = Path(r'{log}')\n",
                "FLAG = Path(r'{flag}')\n\n",
                "def test_z_ok():\n",
                "    with LOG.open('a', encoding='utf-8') as fh:\n",
                "        fh.write('z_ok\\n')\n",
                "    assert True\n\n",
                "def test_z_toggle():\n",
                "    with LOG.open('a', encoding='utf-8') as fh:\n",
                "        fh.write('z_toggle\\n')\n",
                "    assert not FLAG.exists(), 'toggled failure'\n",
            ),
            log = order_log_py,
            flag = fail_flag_py
        ),
    )
    .unwrap();

    // 1. Cold full run: test_z_toggle fails, recording it in last_failed.json.
    let r1 = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("initial cold run");
    assert_eq!(r1.exit_code, 1);
    assert_eq!(r1.total_collected, 7);
    assert_eq!(r1.failed, 1);

    // 2. Cold `--lf`: executes ONLY `tests/test_zeta.py::test_z_toggle`.
    let r_lf = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        last_failed: true,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold --lf run");
    assert_eq!(r_lf.exit_code, 1);
    assert_eq!(r_lf.results.len(), 1);
    assert_eq!(r_lf.results[0].nodeid, "tests/test_zeta.py::test_z_toggle");

    // 3. Cold `--ff`: prioritizes previously failed `test_zeta.py` ahead of larger `test_alpha.py`.
    let _ = fs::remove_file(&order_log);
    let r_ff = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        failed_first: true,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold --ff run");
    assert_eq!(r_ff.exit_code, 1);
    assert_eq!(r_ff.total_collected, 7);
    let order_lines: Vec<String> = fs::read_to_string(&order_log)
        .expect("read order log")
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(
        order_lines.first().is_some_and(|s| s.starts_with("z_")),
        "expected test_zeta.py to execute before test_alpha.py under --ff, got {order_lines:?}"
    );

    // 4. Fix failure -> cold `--lf` runs only test_z_toggle, passes, and clears last_failed.json.
    fs::remove_file(&fail_flag).unwrap();
    let r_lf_pass = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        last_failed: true,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold --lf passing run");
    assert_eq!(r_lf_pass.exit_code, 0);
    assert_eq!(r_lf_pass.results.len(), 1);
    assert_eq!(
        r_lf_pass.results[0].nodeid,
        "tests/test_zeta.py::test_z_toggle"
    );

    // 5. After clearing: `--lf --lfnf none` skips all tests; `--lf --lfnf all` runs all 7 tests.
    let r_lfnf_none = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        last_failed: true,
        last_failed_no_failures: LastFailedNoFailures::None,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold --lf --lfnf none");
    assert_eq!(r_lfnf_none.exit_code, 0);
    assert_eq!(r_lfnf_none.total_collected, 0);

    let r_lfnf_all = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        last_failed: true,
        last_failed_no_failures: LastFailedNoFailures::All,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold --lf --lfnf all");
    assert_eq!(r_lfnf_all.exit_code, 0);
    assert_eq!(r_lfnf_all.total_collected, 7);

    // 6. Warm `--daemon` mode: verifies `--lf`, `--lfnf none`, and `--ff` end-to-end.
    let daemon_cache = tempfile::tempdir().expect("daemon cache");
    let daemon_cfg = DaemonServeConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let server_handle = tokio::spawn(async move {
        let _ = serve_daemon(daemon_cfg).await;
    });
    let mut ready = false;
    for _ in 0..60 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) = daemon_status(
            repo.path(),
            &python,
            SlotRole::Agent,
            Some(daemon_cache.path()),
        )
        .await
            && workers_total == 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(ready, "warm daemon failed to start");

    fs::write(&fail_flag, "1").unwrap();
    let d1 = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon initial failing run");
    assert_eq!(d1.exit_code, 1);
    assert_eq!(d1.total_collected, 7);

    let d_lf = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        last_failed: true,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon --lf run");
    assert_eq!(d_lf.exit_code, 1);
    assert_eq!(d_lf.results.len(), 1);
    assert_eq!(d_lf.results[0].nodeid, "tests/test_zeta.py::test_z_toggle");

    // Daemon `--ff`: even though test_alpha.py is warm in the worker, failed test_zeta.py runs first.
    let _ = fs::remove_file(&order_log);
    let d_ff = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        failed_first: true,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon --ff run");
    assert_eq!(d_ff.exit_code, 1);
    let d_order: Vec<String> = fs::read_to_string(&order_log)
        .expect("read daemon order log")
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(
        d_order.first().is_some_and(|s| s.starts_with("z_")),
        "expected daemon --ff to run test_zeta.py first despite warm test_alpha.py, got {d_order:?}"
    );

    // Fix failure -> daemon `--lf` clears last_failed.json -> `--lf --lfnf none` runs 0 tests.
    fs::remove_file(&fail_flag).unwrap();
    let d_clear = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        last_failed: true,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon --lf clear run");
    assert_eq!(d_clear.exit_code, 0);
    assert_eq!(d_clear.results.len(), 1);

    let d_none = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        last_failed: true,
        last_failed_no_failures: LastFailedNoFailures::None,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon --lf --lfnf none");
    assert_eq!(d_none.exit_code, 0);
    assert_eq!(d_none.total_collected, 0);

    let stop = daemon_stop(
        repo.path(),
        &python,
        SlotRole::Agent,
        Some(daemon_cache.path()),
    )
    .await
    .expect("daemon stop");
    assert!(matches!(stop, DaemonResponse::Stopped));
    let _ = server_handle.await;
}

#[tokio::test]
async fn ignore_filters_and_collect_only_work_across_cold_daemon_and_tia() {
    use pyrn_runner::{
        DaemonResponse, DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon,
        serve_daemon,
    };

    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let side_effect = cache_dir.path().join("must_not_run.txt");
    let side_effect_py = side_effect.to_string_lossy().replace('\\', "/");

    fs::create_dir_all(repo.path().join("pkg")).unwrap();
    fs::create_dir_all(repo.path().join("tests/vendor")).unwrap();
    fs::create_dir_all(repo.path().join("tests/e2e")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join(".pyrn.toml"),
        "ignore = [\"tests/vendor\"]\nignore_globs = [\"*_slow.py\"]\n",
    )
    .unwrap();
    fs::write(repo.path().join("pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.path().join("pkg/math.py"),
        "def dbl(x):\n    return x * 2\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_core.py"),
        format!(
            concat!(
                "from pathlib import Path\n",
                "import pytest\n",
                "from pkg.math import dbl\n\n",
                "SIDE = Path(r'{side}')\n\n",
                "@pytest.mark.parametrize('x', [1, 2])\n",
                "def test_dbl(x):\n",
                "    SIDE.write_text('ran', encoding='utf-8')\n",
                "    assert dbl(x) == x * 2\n",
            ),
            side = side_effect_py
        ),
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_extra.py"),
        "from pkg.math import dbl\n\ndef test_extra():\n    assert dbl(3) == 6\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_api_slow.py"),
        "def test_ignored_by_config_glob():\n    assert False\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/vendor/test_vendored.py"),
        "def test_ignored_by_config_dir():\n    assert False\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/e2e/test_browser.py"),
        "def test_ignored_by_cli_flag():\n    assert False\n",
    )
    .unwrap();

    // 1. Cold `--collect-only` with CLI `--ignore tests/e2e` and `--ignore-glob test_extra.py`:
    //    collects exact parametrized nodeids from test_core.py WITHOUT running any test body!
    let co_cold = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        ignore: vec!["tests/e2e".to_owned()],
        ignore_globs: vec!["test_extra.py".to_owned()],
        collect_only: true,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold --collect-only");
    assert_eq!(co_cold.exit_code, 0, "{co_cold:?}");
    assert!(
        !side_effect.exists(),
        "--collect-only must NOT execute any test bodies!"
    );
    assert!(co_cold.results.is_empty());
    assert_eq!(co_cold.total_collected, 2);
    assert_eq!(
        co_cold.collected_nodeids,
        vec![
            "tests/test_core.py::test_dbl[1]".to_owned(),
            "tests/test_core.py::test_dbl[2]".to_owned(),
        ]
    );

    // 2. Unified `--tia --cache` honors BOTH `.pyrn.toml` ignores and CLI `--ignore`.
    let unified = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            targets: vec!["tests".to_owned()],
            ignore: vec!["tests/e2e".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        tia: true,
        cache: true,
        changed_files: vec!["pkg/math.py".to_owned()],
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("unified tia+cache with ignores");
    assert_eq!(unified.report.exit_code, 0, "{:?}", unified.report);
    let mut ran_ids: Vec<String> = unified
        .report
        .results
        .iter()
        .map(|r| r.nodeid.clone())
        .collect();
    ran_ids.sort();
    assert_eq!(
        ran_ids,
        vec![
            "tests/test_core.py::test_dbl[1]".to_owned(),
            "tests/test_core.py::test_dbl[2]".to_owned(),
            "tests/test_extra.py::test_extra".to_owned(),
        ]
    );
    assert!(side_effect.exists());
    let _ = fs::remove_file(&side_effect);

    // 3. Warm `--daemon` mode: `--collect-only` + `--ignore` collects without running, then normal run executes.
    let daemon_cache = tempfile::tempdir().expect("daemon cache");
    let daemon_cfg = DaemonServeConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let server_handle = tokio::spawn(async move {
        let _ = serve_daemon(daemon_cfg).await;
    });
    let mut ready = false;
    for _ in 0..60 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) = daemon_status(
            repo.path(),
            &python,
            SlotRole::Agent,
            Some(daemon_cache.path()),
        )
        .await
            && workers_total == 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(ready, "warm daemon failed to start");

    let d_co = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        ignore: vec!["tests/e2e".to_owned()],
        collect_only: true,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon --collect-only");
    assert_eq!(d_co.exit_code, 0, "{d_co:?}");
    assert!(
        !side_effect.exists(),
        "daemon --collect-only must NOT execute any test bodies!"
    );
    assert_eq!(
        d_co.collected_nodeids,
        vec![
            "tests/test_core.py::test_dbl[1]".to_owned(),
            "tests/test_core.py::test_dbl[2]".to_owned(),
            "tests/test_extra.py::test_extra".to_owned(),
        ]
    );

    // Follow-up real execution on the same warm daemon works cleanly.
    let d_run = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        ignore: vec!["tests/e2e".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon run after collect-only");
    assert_eq!(d_run.exit_code, 0);
    assert_eq!(d_run.passed, 3);
    assert!(side_effect.exists());

    let stop = daemon_stop(
        repo.path(),
        &python,
        SlotRole::Agent,
        Some(daemon_cache.path()),
    )
    .await
    .expect("daemon stop");
    assert!(matches!(stop, DaemonResponse::Stopped));
    let _ = server_handle.await;
}

#[tokio::test]
async fn cov_branch_reports_fail_under_and_cache_guard_work_in_cold_and_daemon_modes() {
    use pyrn_runner::{
        DaemonResponse, DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon,
        serve_daemon,
    };

    let Some(python) = find_test_python() else {
        eprintln!("skipping cov branch/report test: no Python 3.12+ with pytest + coverage");
        return;
    };
    let check = std::process::Command::new(&python)
        .args([
            "-c",
            "import coverage, sys; assert sys.version_info >= (3, 12)",
        ])
        .status();
    if !check.is_ok_and(|s| s.success()) {
        eprintln!("skipping cov branch/report test: coverage or Python 3.12+ unavailable");
        return;
    }

    let repo = tempfile::tempdir().expect("tempdir");
    let cache_dir = tempfile::tempdir().expect("cache");
    let pkg = repo.path().join("pkg");
    let tests_dir = repo.path().join("tests");
    fs::create_dir_all(&pkg).unwrap();
    fs::create_dir_all(&tests_dir).unwrap();

    fs::write(pkg.join("__init__.py"), "").unwrap();
    fs::write(
        pkg.join("logic.py"),
        concat!(
            "def classify(x: int) -> str:\n",
            "    if x > 0:\n",
            "        return 'pos'\n",
            "    return 'neg'\n",
        ),
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_logic.py"),
        "from pkg.logic import classify\n\ndef test_pos():\n    assert classify(1) == 'pos'\n",
    )
    .unwrap();

    // 1. Cold mode: `--cov-branch` + all report formats + passing `--cov-fail-under`.
    let cold_ok = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_branch: true,
        cov_source: vec!["pkg".to_owned()],
        cov_report: vec![
            "term-missing".to_owned(),
            "xml:reports/cov.xml".to_owned(),
            "json:reports/cov.json".to_owned(),
            "html:reports/htmlcov".to_owned(),
        ],
        cov_fail_under: Some(50.0),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold branch + reports run");
    assert_eq!(cold_ok.exit_code, 0, "{cold_ok:?}");
    assert_eq!(cold_ok.verdict, ExecVerdict::Pass);
    assert!(cold_ok.coverage_threshold_error.is_none());
    let term_txt = cold_ok
        .coverage_term_report
        .as_deref()
        .expect("term-missing output");
    assert!(
        term_txt.contains("Branch"),
        "expected Branch column:\n{term_txt}"
    );
    assert!(
        term_txt.contains("BrPart"),
        "expected BrPart column:\n{term_txt}"
    );
    assert!(
        term_txt.contains("Missing"),
        "expected Missing column:\n{term_txt}"
    );
    assert!(repo.path().join("reports/cov.xml").is_file());
    assert!(repo.path().join("reports/cov.json").is_file());
    assert!(repo.path().join("reports/htmlcov/index.html").is_file());

    let cov_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(repo.path().join("reports/cov.json")).expect("read cov.json"),
    )
    .expect("parse cov.json");
    assert_eq!(cov_json["meta"]["branch_coverage"], serde_json::json!(true));
    assert!(
        cov_json["totals"]["num_branches"].as_u64().unwrap_or(0) >= 2,
        "expected recorded branches in {cov_json}"
    );
    assert!(
        cov_json["totals"]["num_partial_branches"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "expected partial branch in {cov_json}"
    );

    // 2. Cold mode: failing `--cov-fail-under=99` exits 1 while STILL emitting XML report.
    let cold_fail = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_branch: true,
        cov_source: vec!["pkg".to_owned()],
        cov_report: vec![
            "term-missing".to_owned(),
            "xml:reports/fail_cov.xml".to_owned(),
        ],
        cov_fail_under: Some(99.0),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold fail-under run");
    assert_eq!(cold_fail.exit_code, 1, "{cold_fail:?}");
    assert_eq!(cold_fail.verdict, ExecVerdict::Failed);
    let gate_err = cold_fail
        .coverage_threshold_error
        .as_deref()
        .expect("threshold failure message");
    assert!(
        gate_err.contains("99"),
        "expected fail-under=99 diagnostic, got: {gate_err}"
    );
    assert!(
        repo.path().join("reports/fail_cov.xml").is_file(),
        "XML report must still be written when threshold fails"
    );

    // 3. Warm `--daemon` mode: toggles `--cov-branch` on -> off cleanly without restart & enforces `--cov-fail-under`.
    let daemon_cache = tempfile::tempdir().expect("daemon cache");
    let daemon_cfg = DaemonServeConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let server_handle = tokio::spawn(async move {
        let _ = serve_daemon(daemon_cfg).await;
    });
    let mut ready = false;
    for _ in 0..60 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) = daemon_status(
            repo.path(),
            &python,
            SlotRole::Agent,
            Some(daemon_cache.path()),
        )
        .await
            && workers_total == 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(ready, "warm daemon failed to start");

    let d_branch = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        cov_branch: true,
        cov_source: vec!["pkg".to_owned()],
        cov_report: vec!["json:reports/daemon_branch.json".to_owned()],
        cov_fail_under: Some(50.0),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon branch run");
    assert_eq!(d_branch.exit_code, 0, "{d_branch:?}");
    let dj_branch: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(repo.path().join("reports/daemon_branch.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        dj_branch["meta"]["branch_coverage"],
        serde_json::json!(true)
    );
    assert!(dj_branch["totals"]["num_branches"].as_u64().unwrap_or(0) >= 2);

    let d_line = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        cov_branch: false,
        cov_source: vec!["pkg".to_owned()],
        cov_report: vec!["json:reports/daemon_line.json".to_owned()],
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon line-only run");
    assert_eq!(d_line.exit_code, 0, "{d_line:?}");
    let dj_line: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(repo.path().join("reports/daemon_line.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(dj_line["meta"]["branch_coverage"], serde_json::json!(false));

    let d_fail = execute_via_daemon(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.path().to_path_buf()),
        cov_branch: true,
        cov_source: vec!["pkg".to_owned()],
        cov_fail_under: Some(99.0),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon fail-under run");
    assert_eq!(d_fail.exit_code, 1, "{d_fail:?}");
    assert_eq!(d_fail.verdict, ExecVerdict::Failed);
    assert!(d_fail.coverage_threshold_error.is_some());

    let stop = daemon_stop(
        repo.path(),
        &python,
        SlotRole::Agent,
        Some(daemon_cache.path()),
    )
    .await
    .expect("daemon stop");
    assert!(matches!(stop, DaemonResponse::Stopped));
    let _ = server_handle.await;

    // 4. `--cache` + coverage safeguard rejects by default across any `--cov-*` flag, and succeeds with `--allow-partial-cov`.
    let guard_err = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            targets: vec!["tests".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            cov_branch: true,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect_err("--cache + --cov-branch must fail fast by default");
    let msg = guard_err.to_string();
    assert!(
        msg.contains("--allow-partial-cov"),
        "expected actionable safeguard error mentioning --allow-partial-cov, got: {msg}"
    );

    let allowed = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            targets: vec!["tests".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            cov_source: vec!["pkg".to_owned()],
            cov_report: vec!["json:reports/partial.json".to_owned()],
            ..RunConfig::default()
        },
        cache: true,
        allow_partial_cov: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("--cache + --cov-source + --allow-partial-cov succeeds");
    assert_eq!(allowed.report.exit_code, 0);
    assert!(repo.path().join("reports/partial.json").is_file());
}

#[tokio::test]
async fn autodetects_pytest_ini_tox_ini_and_setup_cfg_without_pyproject() {
    use pyrn_core::config::PyrnConfig;
    use pyrn_runner::scan_repo_fingerprint;

    let Some(python) = find_test_python() else {
        eprintln!("skipping pytest config autodetect test: no Python with pytest found");
        return;
    };

    let cases: &[(&str, &str)] = &[
        (
            "pytest.ini",
            concat!(
                "[pytest]\n",
                "testpaths = specs\n",
                "python_files = spec_*.py\n",
                "python_functions = check_*\n",
                "norecursedirs = .git skipped_suite\n",
            ),
        ),
        (
            "tox.ini",
            concat!(
                "[tox]\nenvlist = py312\n\n",
                "[pytest]\n",
                "testpaths =\n    specs\n",
                "python_files = spec_*.py\n",
                "python_functions = check_*\n",
                "norecursedirs = skipped_suite\n",
            ),
        ),
        (
            "setup.cfg",
            concat!(
                "[metadata]\nname = legacy-pkg\n\n",
                "[tool:pytest]\n",
                "testpaths = specs\n",
                "python_files = spec_*.py\n",
                "python_functions = check_*\n",
                "norecursedirs = skipped_suite\n",
            ),
        ),
    ];

    for (cfg_name, cfg_body) in cases {
        let repo = tempfile::tempdir().expect("tempdir");
        let cache_dir = tempfile::tempdir().expect("cache");
        let specs = repo.path().join("specs");
        let skipped = specs.join("skipped_suite");
        fs::create_dir_all(&skipped).unwrap();

        fs::write(repo.path().join(cfg_name), cfg_body).unwrap();
        fs::write(
            specs.join("spec_math.py"),
            "def check_addition():\n    assert 2 + 2 == 4\n",
        )
        .unwrap();
        fs::write(
            skipped.join("spec_ignored.py"),
            "def check_should_not_run():\n    raise AssertionError('norecursedirs violated')\n",
        )
        .unwrap();

        let loaded = PyrnConfig::load_from_dir(repo.path());
        assert_eq!(loaded.pytest_config_source.as_deref(), Some(*cfg_name));
        let fp_before = scan_repo_fingerprint(repo.path(), &loaded);

        // Execute WITHOUT `-c` and WITHOUT explicit targets: pyrn must auto-detect config,
        // discover `specs/spec_math.py`, skip `specs/skipped_suite`, and forward `-c` so
        // pytest honors `python_functions = check_*`!
        let rep = execute_cold_run(&RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        })
        .await
        .unwrap_or_else(|e| panic!("cold run failed for {cfg_name}: {e:#}"));
        assert_eq!(rep.exit_code, 0, "{cfg_name}: {rep:?}");
        assert_eq!(rep.passed, 1, "{cfg_name}: {rep:?}");
        assert_eq!(rep.results.len(), 1, "{cfg_name}: {rep:?}");
        assert_eq!(
            rep.results[0].nodeid, "specs/spec_math.py::check_addition",
            "{cfg_name}"
        );

        // Editing the pytest config file must change `core_epoch` for warm daemon invalidation.
        fs::write(
            repo.path().join(cfg_name),
            format!("{cfg_body}\n# edited\n"),
        )
        .unwrap();
        let fp_after = scan_repo_fingerprint(repo.path(), &loaded);
        assert_ne!(
            fp_before.core_epoch, fp_after.core_epoch,
            "editing {cfg_name} must invalidate core_epoch"
        );
    }
}

#[tokio::test]
async fn custom_serial_markers_and_tainted_markers_fixtures_work_end_to_end() {
    use pyrn_runner::ResourceLane;

    let Some(python) = find_test_python() else {
        eprintln!("skipping configurable lanes/taints test: no Python with pytest found");
        return;
    };

    let repo = tempfile::tempdir().expect("tempdir");
    let cache_dir = tempfile::tempdir().expect("cache");
    let tests_dir = repo.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();

    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\n  \"exclusive_hw: serial lane\",\n  \"non_deterministic: bypass CAS\",\n]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join(".pyrn.toml"),
        concat!(
            "[runner]\n",
            "serial_markers = [\"exclusive_hw\"]\n",
            "[tia]\n",
            "tainted_markers = [\"non_deterministic\"]\n",
            "tainted_fixtures = [\"external_bus\"]\n",
        ),
    )
    .unwrap();
    fs::write(
        tests_dir.join("conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef external_bus():\n    return 'bus'\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_serial_lane.py"),
        "import pytest\n\n@pytest.mark.exclusive_hw\ndef test_hw_step():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_taint_and_cache.py"),
        concat!(
            "import pytest\n\n",
            "def test_pure_cached():\n",
            "    assert 2 + 2 == 4\n\n",
            "@pytest.mark.non_deterministic\n",
            "def test_marked_tainted():\n",
            "    assert True\n\n",
            "def test_fixture_tainted(external_bus):\n",
            "    assert external_bus == 'bus'\n",
        ),
    )
    .unwrap();

    // Run 1 with `--cache`: seeds pure tests, routes `test_serial_lane.py` to `SerialExternal`,
    // and records worker-side + static taints for `non_deterministic` and `external_bus`.
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let r1 = execute_unified_run(&opts).await.expect("run 1");
    assert_eq!(r1.report.exit_code, 0, "{r1:?}");
    assert_eq!(r1.report.passed, 4);
    assert_eq!(r1.report.tests_tainted, 2, "{r1:?}");
    let hw_rec = r1
        .report
        .results
        .iter()
        .find(|r| r.nodeid == "tests/test_serial_lane.py::test_hw_step")
        .expect("serial lane result");
    assert_eq!(
        hw_rec.lane,
        ResourceLane::SerialExternal,
        "configured serial_markers must route test file to SerialExternal lane"
    );
    // Worker traces MUST carry configured marker & fixture taint reasons too!
    let marked_trace = r1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_taint_and_cache.py::test_marked_tainted")
        .expect("marked trace");
    assert!(
        marked_trace
            .taint_reasons
            .iter()
            .any(|r| r == "marker:non_deterministic"),
        "worker trace missing marker taint: {:?}",
        marked_trace.taint_reasons
    );
    let fixture_trace = r1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_taint_and_cache.py::test_fixture_tainted")
        .expect("fixture trace");
    assert!(
        fixture_trace
            .taint_reasons
            .iter()
            .any(|r| r == "fixture:external_bus"),
        "worker trace missing fixture taint: {:?}",
        fixture_trace.taint_reasons
    );

    // Run 2 with `--cache`: pure tests (`test_hw_step`, `test_pure_cached`) hit CAS cache (2 cached),
    // while both custom-tainted tests ALWAYS re-execute (2 executed, 0 cached)!
    let r2 = execute_unified_run(&opts).await.expect("run 2");
    assert_eq!(r2.report.exit_code, 0, "{r2:?}");
    assert_eq!(r2.report.tests_cached, 2, "{r2:?}");
    assert_eq!(r2.report.passed, 2, "{r2:?}");
    let executed_ids: Vec<&str> = r2
        .report
        .results
        .iter()
        .filter(|r| r.outcome != pyrn_runner::TestOutcome::Cached)
        .map(|r| r.nodeid.as_str())
        .collect();
    assert_eq!(
        executed_ids,
        vec![
            "tests/test_taint_and_cache.py::test_fixture_tainted",
            "tests/test_taint_and_cache.py::test_marked_tainted",
        ]
    );
}

#[tokio::test]
async fn cov_append_combines_multiphase_runs_and_suppresses_term_report_on_none() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping --cov-append test: no Python with pytest found");
        return;
    };
    let has_cov = std::process::Command::new(&python)
        .args(["-c", "import coverage"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_cov {
        eprintln!("skipping --cov-append test: coverage not installed");
        return;
    }

    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("cache dir");
    fs::create_dir_all(repo.path().join("pkg")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n\n[tool.coverage.run]\nsource = [\"pkg\"]\n",
    )
    .unwrap();
    fs::write(repo.path().join("pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.path().join("pkg/mod_a.py"),
        "def alpha(x):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("pkg/mod_b.py"),
        "def beta(x):\n    return x * 2\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_a.py"),
        "from pkg.mod_a import alpha\ndef test_alpha():\n    assert alpha(1) == 2\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_b.py"),
        "from pkg.mod_b import beta\ndef test_beta():\n    assert beta(3) == 6\n",
    )
    .unwrap();

    let combined = cache_dir.path().join("combined.coverage");

    // Phase 1: measure only `tests/test_a.py`; `--cov-report=` suppresses term report while failing 95%.
    let p1 = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_a.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_out: Some(combined.clone()),
        cov_source: vec!["pkg".to_owned()],
        cov_report: vec![String::new()],
        cov_fail_under: Some(95.0),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("phase 1");
    assert_eq!(
        p1.exit_code, 1,
        "phase 1 alone should fail 95% gate: {p1:?}"
    );
    assert!(
        p1.coverage_term_report.is_none(),
        "empty --cov-report= must suppress terminal table, got: {:?}",
        p1.coverage_term_report
    );
    assert!(
        p1.coverage_threshold_error.is_some(),
        "empty --cov-report= must still enforce --cov-fail-under: {p1:?}"
    );

    // Phase 2: append `tests/test_b.py` into `combined.coverage` -> combined coverage reaches 100%!
    let p2 = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_b.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_append: true,
        cov_out: Some(combined.clone()),
        cov_source: vec!["pkg".to_owned()],
        cov_report: vec!["term".to_owned()],
        cov_fail_under: Some(95.0),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("phase 2");
    assert_eq!(
        p2.exit_code, 0,
        "phase 2 with --cov-append should reach 100% combined coverage: {p2:?}"
    );
    let term2 = p2.coverage_term_report.as_deref().unwrap_or("");
    assert!(
        term2.contains("mod_a.py") && term2.contains("mod_b.py"),
        "{term2}"
    );
    let (files, _) = read_coverage_filenames(&python, repo.path(), &combined, None);
    assert!(files.contains(&"pkg/mod_a.py".to_owned()), "{files:?}");
    assert!(files.contains(&"pkg/mod_b.py".to_owned()), "{files:?}");

    // Phase 3: 0-test append (`-m nonexistent`) preserves existing combined coverage and evaluates `--cov-report=none`.
    let p3 = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        markers: Some("nonexistent_marker".to_owned()),
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        cov_append: true,
        cov_out: Some(combined.clone()),
        cov_source: vec!["pkg".to_owned()],
        cov_report: vec!["none".to_owned()],
        cov_fail_under: Some(95.0),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("phase 3");
    assert_eq!(p3.exit_code, 0, "{p3:?}");
    assert!(p3.coverage_file.is_some());
    assert!(p3.coverage_term_report.is_none());
}

#[tokio::test]
async fn full_and_transitive_runs_dual_seed_lower_tiers_one_way() {
    let Some(python) = find_test_python() else {
        return;
    };

    let repo = tempfile::tempdir().expect("temp repo");
    fs::create_dir_all(repo.path().join("pkg")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(repo.path().join("pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.path().join("pkg/math_ops.py"),
        "def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_add.py"),
        "from pkg.math_ops import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_mul.py"),
        "from pkg.math_ops import mul\n\ndef test_mul():\n    assert mul(2, 3) == 6\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_tainted.py"),
        "import subprocess, sys\n\ndef test_subproc():\n    out = subprocess.check_output([sys.executable, '-c', 'print(1)'])\n    assert out.strip() == b'1'\n",
    )
    .unwrap();

    // 1. Seed on `main` using `--tier full --cache`.
    //    `test_add` and `test_mul` pass & are untainted -> seeded for FullVerified, TransitiveImpacted,
    //    and StrictImpacted; `test_subproc` is tainted and must NEVER be seeded for any tier.
    let full_cache_dir = tempfile::tempdir().expect("full cache dir");
    let full_seed = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(full_cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("full seed run");
    assert_eq!(full_seed.report.exit_code, 0, "{:?}", full_seed.report);
    assert_eq!(full_seed.report.passed, 3);
    assert_eq!(
        full_seed.cache_seeded, 2,
        "cache_seeded must report distinct passing untainted test families, not tier multiples"
    );

    // 2. Subsequent `--tier strict --cache` run reuses `main`-seeded keys for both untainted tests
    //    and re-runs ONLY the tainted test!
    let strict_after_full = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(full_cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("strict after full");
    assert_eq!(strict_after_full.report.exit_code, 0);
    assert_eq!(
        strict_after_full.report.tests_cached, 2,
        "StrictImpacted must hit CAS entries dual-seeded by FullVerified"
    );
    assert_eq!(
        strict_after_full.report.passed, 1,
        "only the tainted test should execute"
    );

    // 3. Subsequent `--tier transitive --cache` run also gets CAS hits for untainted tests!
    let trans_after_full = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::TransitiveImpacted,
            cache_dir: Some(full_cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("transitive after full");
    assert_eq!(trans_after_full.report.exit_code, 0);
    assert_eq!(
        trans_after_full.report.tests_cached, 2,
        "TransitiveImpacted must hit CAS entries dual-seeded by FullVerified"
    );
    assert_eq!(trans_after_full.report.passed, 1);

    // 4. Whole-file --changed still serves test_add when the bytes are unchanged.
    // The observed child may read any changed file. Only its caller executes.
    let mut tia_options = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(full_cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        tia: true,
        cache: true,
        changed_files: vec!["tests/test_add.py".to_owned()],
        ..UnifiedRunOptions::default()
    };
    let strict_tia = execute_unified_run(&tia_options)
        .await
        .expect("strict tia after full");
    assert_eq!(strict_tia.report.exit_code, 0);
    assert_eq!(strict_tia.report.tests_cached, 1);
    assert_eq!(strict_tia.report.passed, 1);
    assert!(
        strict_tia
            .report
            .results
            .iter()
            .any(|r| r.nodeid == "tests/test_tainted.py::test_subproc")
    );

    // Restricting the request to the cached file still needs no workers.
    tia_options.run.targets = vec!["tests/test_add.py".to_owned()];
    let cached_only = execute_unified_run(&tia_options)
        .await
        .expect("strict tia cached file");
    assert_eq!(cached_only.report.exit_code, 0);
    assert_eq!(cached_only.report.tests_cached, 1);
    assert_eq!(cached_only.report.workers_requested, 0);

    // 5. One-way monotonicity: seeding under `--tier strict --cache` must NEVER satisfy
    //    `--tier transitive --cache` or `--tier full --cache`.
    let strict_only_cache = tempfile::tempdir().expect("strict-only cache");
    let strict_seed = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            targets: vec!["tests/test_add.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(strict_only_cache.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("strict seed");
    assert_eq!(strict_seed.cache_seeded, 1);

    let full_after_strict = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            targets: vec!["tests/test_add.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(strict_only_cache.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("full after strict");
    assert_eq!(
        full_after_strict.report.tests_cached, 0,
        "StrictImpacted entries must NEVER satisfy FullVerified lookups"
    );
    assert_eq!(full_after_strict.report.passed, 1);

    // 6. TransitiveImpacted seeds StrictImpacted, but NEVER satisfies FullVerified.
    let trans_only_cache = tempfile::tempdir().expect("trans-only cache");
    let trans_seed = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            targets: vec!["tests/test_add.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::TransitiveImpacted,
            cache_dir: Some(trans_only_cache.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("trans seed");
    assert_eq!(trans_seed.cache_seeded, 1);

    let strict_after_trans = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            targets: vec!["tests/test_add.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(trans_only_cache.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("strict after trans");
    assert_eq!(strict_after_trans.report.tests_cached, 1);
    assert_eq!(strict_after_trans.report.workers_requested, 0);

    let full_after_trans = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python,
            targets: vec!["tests/test_add.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(trans_only_cache.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("full after trans");
    assert_eq!(
        full_after_trans.report.tests_cached, 0,
        "TransitiveImpacted entries must NEVER satisfy FullVerified lookups"
    );
    assert_eq!(full_after_trans.report.passed, 1);
}

#[tokio::test]
async fn serial_only_suite_spawns_single_serial_worker_with_zero_idle_parallel_workers() {
    let Some(python) = find_test_python() else {
        return;
    };

    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("temp cache");
    let tests_dir = repo.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[project]\nname = \"serial-demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"live_cluster: serial\", \"postgresql: serial\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join(".pyrn.toml"),
        "serial_markers = [\"live_cluster\", \"postgresql\"]\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("helpers.py"),
        "import pytest\n\n@pytest.mark.postgresql\nclass PgBase:\n    pass\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_live.py"),
        "import pytest\n\n@pytest.mark.live_cluster\ndef test_live_only():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_pg_inherited.py"),
        "from tests.helpers import PgBase\n\nclass TestChild(PgBase):\n    def test_pg(self):\n        assert True\n",
    )
    .unwrap();

    // 1. Direct serial-only file with `-w 4` spawns strictly 1 SerialExternal worker (0 idle).
    let live_run = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        targets: vec!["tests/test_live.py".to_owned()],
        markers: Some("live_cluster".to_owned()),
        workers: Some(4),
        role: SlotRole::Verify,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("live_cluster serial run");
    assert_eq!(live_run.exit_code, 0, "{live_run:?}");
    assert_eq!(live_run.passed, 1, "{live_run:?}");
    assert_eq!(
        live_run.workers_requested, 1,
        "serial-only run must spawn strictly 1 worker with 0 idle parallel workers: {live_run:?}"
    );

    // 2. Positive `-m postgresql` with marker inherited from helper module still routes to
    //    SerialExternal and spawns strictly 1 worker with `-w 4`.
    let pg_run = execute_cold_run(&RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python,
        targets: vec!["tests/test_pg_inherited.py".to_owned()],
        markers: Some("postgresql".to_owned()),
        workers: Some(4),
        role: SlotRole::Verify,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("postgresql inherited serial run");
    assert_eq!(pg_run.exit_code, 0, "{pg_run:?}");
    assert_eq!(pg_run.passed, 1, "{pg_run:?}");
    assert_eq!(
        pg_run.workers_requested, 1,
        "positive serial-marker expression must route inherited file to single serial worker: {pg_run:?}"
    );
}

fn create_offline_child_venv(base_python: &str, venv_dir: &Path) -> (String, PathBuf) {
    let status = std::process::Command::new(base_python)
        .args(["-m", "venv", "--without-pip"])
        .arg(venv_dir)
        .status()
        .expect("spawn python -m venv");
    assert!(
        status.success(),
        "python -m venv --without-pip failed for {}",
        venv_dir.display()
    );

    let venv_py = if cfg!(windows) {
        venv_dir.join("Scripts").join("python.exe")
    } else {
        venv_dir.join("bin").join("python")
    };
    assert!(
        venv_py.is_file(),
        "expected venv interpreter at {}",
        venv_py.display()
    );
    let venv_py_str = venv_py.to_string_lossy().into_owned();

    let out = std::process::Command::new(&venv_py_str)
        .args([
            "-c",
            "import sysconfig; print(sysconfig.get_path('purelib'))",
        ])
        .output()
        .expect("query venv purelib");
    assert!(out.status.success(), "query venv purelib failed");
    let venv_site = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    fs::create_dir_all(&venv_site).unwrap();

    // Copy pytest and its tiny transitive pure-Python dependencies directly into the child venv's
    // own site-packages (100% offline, self-contained, zero executable `.pth` hooks).
    let copy_script = r#"
import importlib.metadata as md, pathlib, re, shutil, sys
dst_root = pathlib.Path(sys.argv[1])
seen = set()
queue = ['pytest']
while queue:
    name = queue.pop(0)
    norm = re.sub(r'[-_.]+', '-', name).lower()
    if norm in seen:
        continue
    seen.add(norm)
    try:
        dist = md.distribution(name)
    except md.PackageNotFoundError:
        continue
    for f in (dist.files or []):
        parts = pathlib.Path(f).parts
        if any(p == '..' or p == '__pycache__' for p in parts):
            continue
        if str(f).endswith(('.pyc', '.pyo')):
            continue
        src = pathlib.Path(dist.locate_file(f))
        if not src.is_file():
            continue
        dst = dst_root / pathlib.Path(f)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    for req in (dist.requires or []):
        if 'extra ==' in req or 'extra==' in req:
            continue
        m = re.match(r'^([A-Za-z0-9._-]+)', req.strip())
        if m:
            queue.append(m.group(1))
"#;
    let copy_out = std::process::Command::new(base_python)
        .args(["-c", copy_script])
        .arg(&venv_site)
        .output()
        .expect("copy pytest closure into child venv");
    assert!(
        copy_out.status.success(),
        "copy pytest into child venv failed: {}",
        String::from_utf8_lossy(&copy_out.stderr)
    );

    (venv_py_str, venv_site)
}

#[tokio::test]
async fn timed_function_shards_rerun_an_edited_import_and_reuse_an_independent_pass() {
    use pyrn_runner::{CacheLayout, TimingHistory};

    let Some(python) = find_test_python() else {
        return;
    };
    if !std::process::Command::new(&python)
        .args(["-c", "import sys; assert hasattr(sys, 'monitoring')"])
        .output()
        .unwrap()
        .status
        .success()
    {
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir(&repo).unwrap();
    let dependency = repo.join("runtime_value.py");
    fs::write(&dependency, "VALUE = 7\n").unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\npythonpath = .\n").unwrap();
    fs::write(
        repo.join("test_independent.py"),
        "def test_independent():\n    pass\n",
    )
    .unwrap();
    let path = "test_runtime.py";
    let mut source = String::from("from runtime_value import VALUE\n");
    let mut history = TimingHistory::default();
    // Without weighted placement, 18 expensive positions all land on shard zero.
    for index in 0..44 {
        let name = format!("test_case_{index:02}");
        let body = if index == 0 {
            "assert VALUE == 7"
        } else {
            "pass"
        };
        source.push_str(&format!("\ndef {name}():\n    {body}\n"));
        let ms = if index < 36 && index % 2 == 0 {
            1000.0
        } else {
            1.0
        };
        history.test_ms.insert(format!("{path}::{name}"), ms);
    }
    fs::write(repo.join(path), source).unwrap();
    history.file_ms.insert(path.into(), 18_026.0);
    let layout = CacheLayout::prepare(
        Some(&cache),
        SlotRole::Verify,
        &repo,
        &python,
        "no-django-sqlite",
    )
    .unwrap();
    fs::write(layout.timings_path, serde_json::to_vec(&history).unwrap()).unwrap();
    let env = BTreeMap::from([
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned()),
        ("PYRN_SHARD_MODULE_FIXTURES".to_owned(), "0".to_owned()),
        ("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
        ("PYTEST_ADDOPTS".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
        ("PYTHONPATH".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
    ]);
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(2),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache),
            trace_granularity: "symbol".into(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.unwrap().report;
    assert_eq!(cold.passed, 45, "{cold:?}");
    assert_eq!(
        cold.worker_stats.iter().map(|w| w.units_run).sum::<usize>(),
        3,
        "two runtime shards and one independent unit: {:?}",
        cold.worker_stats
    );
    let warm = run().await.unwrap().report;
    assert_eq!(warm.tests_cached, 45, "{warm:?}");
    fs::write(dependency, "VALUE = 11\n").unwrap();
    let edited = run().await.unwrap().report;
    assert_eq!(edited.failed, 1, "{edited:?}");
    assert!(
        edited
            .results
            .iter()
            .any(|row| row.nodeid == "test_runtime.py::test_case_00"
                && row.outcome == TestOutcome::Failed)
    );
    assert!(
        edited
            .results
            .iter()
            .any(|row| row.nodeid == "test_independent.py::test_independent"
                && row.outcome == TestOutcome::Cached)
    );
}

#[tokio::test]
async fn continued_async_tests_share_the_anyio_module_backend() {
    let Some(base_python) = find_test_python() else {
        return;
    };
    if !std::process::Command::new(&base_python)
        .args(["-c", "import sys; assert hasattr(sys, 'monitoring')"])
        .output()
        .expect("check tracing support")
        .status
        .success()
    {
        return;
    }

    let tmp = tempfile::tempdir().expect("temp workspace");
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let (python, site) = create_offline_child_venv(&base_python, &tmp.path().join("venv"));
    let plugin = site.join("anyio");
    let plugin_metadata = site.join("anyio-4.16.0.dist-info");
    fs::create_dir(&plugin).unwrap();
    fs::create_dir(&plugin_metadata).unwrap();
    fs::write(plugin.join("__init__.py"), "").unwrap();
    fs::write(
        plugin_metadata.join("METADATA"),
        "Metadata-Version: 2.1\nName: anyio\nVersion: 4.16.0\n",
    )
    .unwrap();
    fs::write(
        plugin_metadata.join("entry_points.txt"),
        "[pytest11]\nanyio = anyio.pytest_plugin\n",
    )
    .unwrap();

    // Exercise AnyIO's auto-mode collection and lazy module backend using only pytest.
    // These test coroutines complete in one step, so no event loop dependency is needed.
    let lifecycle = tmp.path().join("lifecycle.txt");
    let lifecycle_literal = serde_json::to_string(&lifecycle).unwrap();
    fs::write(
        plugin.join("pytest_plugin.py"),
        format!(
            r#"from inspect import iscoroutinefunction
from pathlib import Path

import pytest

LIFECYCLE = Path({lifecycle_literal})

@pytest.fixture(scope="module")
def anyio_backend():
    with LIFECYCLE.open("ab") as log:
        log.write(b"setup\n")
    yield
    with LIFECYCLE.open("ab") as log:
        log.write(b"teardown\n")

@pytest.hookimpl(tryfirst=True)
def pytest_pycollect_makeitem(collector, name, obj):
    if collector.istestfunction(obj, name) and iscoroutinefunction(obj):
        pytest.mark.usefixtures("anyio_backend")(obj)

@pytest.hookimpl(tryfirst=True)
def pytest_pyfunc_call(pyfuncitem):
    if iscoroutinefunction(pyfuncitem.obj):
        assert "anyio_backend" in pyfuncitem.funcargs
        try:
            pyfuncitem.obj().send(None)
        except StopIteration:
            return True
        raise AssertionError("test coroutine unexpectedly suspended")
"#
        ),
    )
    .unwrap();

    const ASYNC_CASES: usize = 36;
    let mut tests = String::from("from pathlib import Path\n\n");
    for case in 0..ASYNC_CASES {
        tests.push_str(&format!(
            r#"async \
def test_case_{case}():
    assert Path('data.txt').read_text(encoding='utf-8') == 'ready'

"#
        ));
    }
    fs::write(repo.join("test_continued.py"), tests).unwrap();
    fs::write(
        repo.join("test_independent.py"),
        "def test_independent():\n    assert True\n",
    )
    .unwrap();
    let input = repo.join("data.txt");
    fs::write(&input, "ready").unwrap();
    for args in [["init", "-q"], ["add", "."]] {
        assert!(
            std::process::Command::new("git")
                .args(args)
                .current_dir(&repo)
                .status()
                .expect("initialize indexed test project")
                .success()
        );
    }

    let env = BTreeMap::from([
        ("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned()),
        (
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(),
            ENV_REMOVE_SENTINEL.to_owned(),
        ),
        ("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
        ("PYTEST_ADDOPTS".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
        ("PYTHONPATH".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
        ("PYTHONHOME".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
    ]);
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(6),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(tmp.path().join("cas")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let lifecycle_log = || fs::read_to_string(&lifecycle).expect("backend lifecycle receipt");

    let cold = run().await.expect("cold run");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report);
    assert_eq!(cold.report.passed, ASYNC_CASES + 1);
    assert_eq!(lifecycle_log(), "setup\nteardown\n");

    let warm = run().await.expect("unchanged run");
    assert_eq!(warm.report.exit_code, 0);
    assert_eq!(warm.report.tests_cached, ASYNC_CASES + 1);
    assert_eq!(lifecycle_log(), "setup\nteardown\n");

    fs::write(input, "changed").unwrap();
    let edited = run().await.expect("run after editing the input");
    assert_eq!(edited.report.failed, ASYNC_CASES, "{:?}", edited.report);
    assert!(edited.report.results.iter().any(|row| {
        row.nodeid == "test_independent.py::test_independent" && row.outcome == TestOutcome::Cached
    }));
    assert_eq!(lifecycle_log(), "setup\nteardown\nsetup\nteardown\n");
}

#[tokio::test]
async fn pep660_checkout_finder_keeps_cache_across_unrelated_readme_edits() {
    let Some(base_python) = find_test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src/widget")).unwrap();
    let repo = pyrn_runner::isolation::clean_canonical_path(fs::canonicalize(repo).unwrap());
    let package = repo.join("src/widget");
    let (python, site) = create_offline_child_venv(&base_python, &temp.path().join("venv"));
    let info = site.join("sample-0.1.dist-info");
    fs::create_dir(&info).unwrap();
    let url = format!(
        "file:///{}",
        repo.to_string_lossy()
            .replace('\\', "/")
            .trim_start_matches('/')
    );
    fs::write(
        info.join("direct_url.json"),
        serde_json::json!({
            "url": url, "dir_info": {"editable": true}
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        info.join("WHEEL"),
        "Wheel-Version: 1.0\nGenerator: setuptools (84.2.1)\n",
    )
    .unwrap();
    fs::write(
        site.join("__editable__.sample-0.1.pth"),
        "import __editable___sample_0_1_finder; __editable___sample_0_1_finder.install()\n",
    )
    .unwrap();
    let finder = site.join("__editable___sample_0_1_finder.py");
    let source = format!(
        r#"from __future__ import annotations
import sys
from importlib.util import spec_from_file_location
from pathlib import Path

MAPPING: dict[str, str] = {{'widget': {package:?}}}
NAMESPACES: dict[str, list[str]] = {{}}

class _EditableFinder:
    @classmethod
    def find_spec(cls, fullname, path=None, target=None):
        if fullname in MAPPING:
            init = Path(MAPPING[fullname]) / "__init__.py"
            return spec_from_file_location(fullname, init)

def install():
    if not any(finder == _EditableFinder for finder in sys.meta_path):
        sys.meta_path.append(_EditableFinder)
"#
    );
    fs::write(&finder, &source).unwrap();
    let readme = repo.join("README.md");
    let module = package.join("__init__.py");
    fs::write(&readme, "# original").unwrap();
    fs::write(&module, "VALUE = 42\n").unwrap();
    fs::write(
        repo.join("test_widget.py"),
        "import widget\ndef test_widget():\n    assert widget.VALUE == 42\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_docs.py"),
        "from pathlib import Path\ndef test_docs():\n    assert Path('README.md').read_text().startswith('#')\n",
    )
    .unwrap();
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(temp.path().join("cache")),
            env_overrides: BTreeMap::from([
                ("PYTHONPATH".into(), ENV_REMOVE_SENTINEL.into()),
                ("PYTEST_PLUGINS".into(), ENV_REMOVE_SENTINEL.into()),
                ("PYTEST_ADDOPTS".into(), ENV_REMOVE_SENTINEL.into()),
                ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into()),
            ]),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run(&opts);
    let cold = run().await.unwrap();
    assert_eq!(cold.report.passed, 2, "{:?}", cold.report.results);
    assert_eq!(cold.cache_seeded, 2, "{cold:?}");
    assert_eq!(run().await.unwrap().report.tests_cached, 2);
    fs::write(&readme, "# edited").unwrap();
    let docs = run().await.unwrap();
    assert_eq!(docs.env_fingerprint, cold.env_fingerprint);
    assert_eq!(docs.report.tests_cached, 1, "{:?}", docs.report.results);
    assert_eq!(docs.report.passed, 1, "{:?}", docs.report.results);
    assert!(docs.report.results.iter().any(|row| {
        row.nodeid == "test_widget.py::test_widget" && row.outcome == TestOutcome::Cached
    }));
    assert_eq!(run().await.unwrap().report.tests_cached, 2);
    fs::write(&module, "VALUE = 100\n").unwrap();
    let changed = run().await.unwrap();
    assert_eq!(changed.report.failed, 1, "{:?}", changed.report.results);
    assert_eq!(
        changed.report.tests_cached, 1,
        "{:?}",
        changed.report.results
    );

    // A finder with extra startup effects must keep the broad key even if its
    // distribution, module name and checkout mapping all look ordinary.
    fs::write(&module, "VALUE = 42\n").unwrap();
    fs::write(
        &finder,
        format!("{source}    sys.from_readme = Path('README.md').read_text()\n"),
    )
    .unwrap();
    fs::write(
        repo.join("test_widget.py"),
        "import sys\ndef test_startup():\n    assert sys.from_readme == '# edited'\n",
    )
    .unwrap();
    let startup = run().await.unwrap();
    assert_eq!(startup.report.exit_code, 0, "{:?}", startup.report.results);
    fs::write(&readme, "# changed again").unwrap();
    let changed = run().await.unwrap();
    assert_ne!(startup.env_fingerprint, changed.env_fingerprint);
    assert_eq!(changed.report.failed, 1, "{:?}", changed.report.results);
}

#[tokio::test]
async fn verify_result_cache_scopes_declared_ignored_output_bytes() {
    let Some(base_python) = find_test_python() else {
        return;
    };
    if !std::process::Command::new(&base_python)
        .args(["-c", "import sys; assert hasattr(sys, 'monitoring')"])
        .output()
        .expect("check tracing support")
        .status
        .success()
    {
        return;
    }

    let tmp = tempfile::tempdir().expect("temp project");
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let (python, site) = create_offline_child_venv(&base_python, &tmp.path().join("venv"));
    fs::write(site.join("editable.pth"), format!("{}\n", repo.display())).unwrap();
    fs::write(repo.join(".gitignore"), "generated.txt\n").unwrap();
    fs::write(
        repo.join(".pyrn.toml"),
        "[runner]\nverify_cache_output_paths = [\"generated.txt\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_reader.py"),
        r#"
from pathlib import Path

def test_reader():
    try:
        value = Path('generated.txt').read_text(encoding='utf-8')
    except FileNotFoundError:
        value = 'expected'
    assert value == 'expected'
"#,
    )
    .unwrap();
    fs::write(
        repo.join("test_independent.py"),
        "def test_independent():\n    assert True\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .expect("git init")
            .success()
    );
    let env = BTreeMap::from([
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned()),
        ("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned()),
        ("PYTHONPATH".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
        ("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
        ("PYTEST_ADDOPTS".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
    ]);
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(tmp.path().join("cas")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let expect_outcome = |out: &pyrn_runner::UnifiedRunOutcome, nodeid, outcome| {
        assert!(
            out.report
                .results
                .iter()
                .any(|row| row.nodeid == nodeid && row.outcome == outcome),
            "{nodeid} expected {outcome:?}, got {:?}",
            out.report.results
        );
    };
    let reader = "test_reader.py::test_reader";
    let independent = "test_independent.py::test_independent";
    let output = repo.join("generated.txt");
    let absent = run().await.expect("run before creating output");
    assert_eq!(absent.report.exit_code, 0);

    fs::write(&output, "expected").unwrap();
    let created = run().await.expect("run after creating output");
    assert_ne!(absent.env_fingerprint, created.env_fingerprint);
    assert_eq!(created.report.tests_cached, 0);
    let warm = run().await.expect("warm scoped run");
    expect_outcome(&warm, independent, TestOutcome::Cached);
    expect_outcome(&warm, reader, TestOutcome::Passed);

    fs::write(&output, "changed and longer").unwrap();
    let edited = run().await.expect("run after editing output");
    assert_eq!(warm.env_fingerprint, edited.env_fingerprint);
    expect_outcome(&edited, independent, TestOutcome::Cached);
    expect_outcome(&edited, reader, TestOutcome::Failed);

    fs::remove_file(&output).unwrap();
    let deleted = run().await.expect("run after deleting output");
    assert_eq!(absent.env_fingerprint, deleted.env_fingerprint);
    expect_outcome(&deleted, reader, TestOutcome::Passed);

    fs::write(&output, "expected").unwrap();
    fs::write(
        repo.join("sitecustomize.py"),
        "from pathlib import Path\nvalue = Path(__file__).with_name('generated.txt').read_bytes()\n",
    )
    .unwrap();
    let opaque = run().await.expect("run with startup code");
    assert_eq!(opaque.report.exit_code, 0);
    let opaque_warm = run().await.expect("warm run with startup code");
    expect_outcome(&opaque_warm, independent, TestOutcome::Cached);
    fs::write(&output, "changed and longer").unwrap();
    let opaque_edited = run().await.expect("run after opaque startup input changed");
    assert_ne!(opaque_warm.env_fingerprint, opaque_edited.env_fingerprint);
    expect_outcome(&opaque_edited, independent, TestOutcome::Passed);
    expect_outcome(&opaque_edited, reader, TestOutcome::Failed);

    fs::remove_file(repo.join("sitecustomize.py")).unwrap();
    fs::write(repo.join(".pyrn.toml"), "").unwrap();
    fs::write(&output, "expected").unwrap();
    let default = run().await.expect("run without the opt-in");
    assert_eq!(default.report.exit_code, 0);
    let default_warm = run().await.expect("warm run without the opt-in");
    expect_outcome(&default_warm, independent, TestOutcome::Cached);
    fs::write(&output, "changed and longer").unwrap();
    let default_edited = run().await.expect("edit output without the opt-in");
    assert_ne!(default_warm.env_fingerprint, default_edited.env_fingerprint);
    expect_outcome(&default_edited, independent, TestOutcome::Passed);
    expect_outcome(&default_edited, reader, TestOutcome::Failed);
}

#[test]
fn memoized_root_metadata_requires_stock_lookup_and_preserves_ordinary_reads() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir(&root).unwrap();
    let worker = tmp.path().join("worker.py");
    fs::write(&worker, pyrn_runner::EMBEDDED_WORKER_PY).unwrap();
    let output = std::process::Command::new(python)
        .args([
            "-B",
            "-c",
            r#"
import importlib.metadata as md, os, runpy, sys
from pathlib import Path
w = runpy.run_path(sys.argv[1])["_trace_support"]()
root = Path.cwd().resolve()
tracer = w._WorkerTracer(root, granularity="symbol")
def lookup(name):
    context = md.DistributionFinder.Context(name=name, path=[str(root)])
    assert not list(md.MetadataPathFinder.find_distributions(context))
def sample(name, mixed=False):
    tracer.active = w._ActiveTestCapture("test_a.py::test_a", "test_a.py", [], [], set(), 0)
    lookup(name)
    if mixed:
        os.listdir(root)
    trace = tracer.end_test("passed")
    assert not trace.get("metadata_root_absent"), trace
    assert "." in trace.get("listed_dirs", []), trace
tracer.install()
try:
    lookup(None)
    sample("missing")
    sample(None)
    sample("missing", mixed=True)
    md.FreezableDefaultDict.__getitem__ = lambda self, key: []
    try:
        sample("missing")
    finally:
        del md.FreezableDefaultDict.__getitem__
    tracer.begin_collect()
    exec(compile("lookup('missing')", str(root / "test_a.py"), "exec"))
    tracer.end_collect()
    assert "." in tracer._unit_collect_cap.listed_dirs
    tracer.begin_collect()
    tracer.end_collect()
    tracer.active = w._ActiveTestCapture("test_a.py::test_a", "test_a.py", [], [], set(), 0)
    assert "." in tracer.end_test("passed")["listed_dirs"]

    # Both a plugin lookup and a direct scan need a root dependency.
    import pluggy
    hooks = pluggy.PluginManager("probe")
    class External:
        scan = False

        @pluggy.HookimplMarker("probe")
        def pytest_configure(self):
            lookup("missing")
            if self.scan:
                os.listdir(root)

    plugin = External()
    hooks.register(plugin)
    for scan in (False, True):
        plugin.scan = scan
        tracer.begin_collect()
        hooks.hook.pytest_configure()
        tracer.end_collect()
        retained = tracer._retained_collection_cap
        assert "." in retained.listed_dirs, retained.listed_dirs
finally:
    tracer.uninstall()
"#,
        ])
        .arg(worker)
        .current_dir(&root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(any(windows, target_os = "linux"))]
#[tokio::test]
async fn verify_memoized_root_metadata_reruns_when_distribution_appears() {
    use std::process::Command;

    let Some(base_python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    // The Windows runner's temporary directory may use an 8.3 alias. Use
    // the worker's exact resolved checkout spelling for the editable import.
    let repo = pyrn_runner::isolation::clean_canonical_path(fs::canonicalize(repo).unwrap());
    fs::write(repo.join("log.txt"), "original\n").unwrap();
    let (python, site) = create_offline_child_venv(&base_python, &tmp.path().join("venv"));
    fs::write(site.join("editable.pth"), format!("{}\n", repo.display())).unwrap();
    fs::write(repo.join(".gitignore"), "/log.txt\n/*.dist-info/\n").unwrap();
    fs::write(
        repo.join(".pyrn.toml"),
        "[runner]\nverify_cache_output_paths = [\"log.txt\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\naddopts = -p no:cacheprovider\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_metadata.py"),
        r#"
import os
from importlib.metadata import DistributionFinder, MetadataPathFinder

context = DistributionFinder.Context(name="pyrn-root-probe", path=[os.getcwd()])
distributions = list(MetadataPathFinder.find_distributions(context))

def test_absent():
    assert not distributions
"#,
    )
    .unwrap();
    fs::write(
        repo.join("test_writer.py"),
        r#"
import os

def test_replace_output():
    with open("log.txt") as log:
        previous = log.read()
    os.remove("log.txt")
    with open("log.txt", "w", newline="") as log:
        log.write(previous + "!")
"#,
    )
    .unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success()
    );
    let env = BTreeMap::from([
        ("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned()),
        (
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(),
            ENV_REMOVE_SENTINEL.to_owned(),
        ),
        ("PYTHONPATH".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
        ("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
        ("PYTEST_ADDOPTS".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
    ]);
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(tmp.path().join("cas")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("collect the root metadata consumer");
    assert_eq!(cold.report.passed, 2, "{:?}", cold.report.results);
    assert!(
        cold.report
            .traces
            .iter()
            .any(|trace| trace.listed_dirs.iter().any(|d| d == ".")),
        "{:?}",
        cold.report.traces
    );
    run().await.expect("seed the verified collection trace");
    let warm = run().await.expect("reuse the metadata absence result");
    assert_eq!(
        fs::read_to_string(repo.join("log.txt")).unwrap(),
        "original\n!!!"
    );
    for (id, outcome) in [
        ("test_metadata.py::test_absent", TestOutcome::Passed),
        ("test_writer.py::test_replace_output", TestOutcome::Passed),
    ] {
        assert!(
            warm.report
                .results
                .iter()
                .any(|r| r.nodeid == id && r.outcome == outcome),
            "{id} expected {outcome:?}, got {:?}",
            warm.report.results
        );
    }

    let distribution = repo.join("pyrn_root_probe-1.0.dist-info");
    fs::create_dir(&distribution).unwrap();
    fs::write(
        distribution.join("METADATA"),
        "Name: pyrn-root-probe\nVersion: 1.0\n",
    )
    .unwrap();
    let changed = run().await.expect("rerun the metadata consumer");
    assert_eq!(changed.report.tests_cached, 0);
    assert_eq!(changed.report.failed, 1, "{:?}", changed.report.results);
}

#[tokio::test]
async fn cas_env_fingerprint_isolates_venvs_plugins_configs_and_fails_closed_on_pythonhome() {
    let Some(base_python) = find_test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("temp workspace");
    let repo = tmp.path().join("repo");
    let tests_dir = repo.join("tests");
    let cache_dir = tmp.path().join("shared-cas-cache");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_venv_cas.py"),
        "import my_dep_pkg\n\ndef test_dep_value(monkeypatch):\n    assert my_dep_pkg.VALUE == 1\n",
    )
    .unwrap();

    let (py_a, site_a) = create_offline_child_venv(&base_python, &tmp.path().join("venv-alpha"));
    let (py_b, site_b) = create_offline_child_venv(&base_python, &tmp.path().join("venv-beta"));

    fs::write(site_a.join("my_dep_pkg.py"), "VALUE = 1\n").unwrap();
    fs::write(site_b.join("my_dep_pkg.py"), "VALUE = 1\n").unwrap();

    let make_opts = |python_exe: String,
                     config_file: Option<PathBuf>,
                     extra_pytest_args: Vec<String>| UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe,
            targets: vec!["tests/test_venv_cas.py".to_owned()],
            config_file,
            extra_pytest_args,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache_dir.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // 1. Seed CAS using venv-alpha.
    let run_a1 = execute_unified_run(&make_opts(py_a.clone(), None, Vec::new()))
        .await
        .expect("run alpha 1");
    assert_eq!(run_a1.report.exit_code, 0, "{:?}", run_a1.report);
    assert_eq!(run_a1.report.passed, 1);
    assert_eq!(run_a1.cache_seeded, 1);

    // 2. Identical venv-beta at a different path gets a portable 100% CAS hit (0 workers).
    let run_b1 = execute_unified_run(&make_opts(py_b.clone(), None, Vec::new()))
        .await
        .expect("run beta 1");
    assert_eq!(run_b1.report.exit_code, 0, "{:?}", run_b1.report);
    assert_eq!(
        run_b1.report.tests_cached, 1,
        "equivalent venv at a different path must share portable CAS entries"
    );
    assert_eq!(run_b1.report.workers_requested, 0);

    // 3. Modifying an installed package in venv-beta (without touching repo or uv.lock) must miss
    //    CAS and execute Python, catching the failing assertion instead of serving a stale pass.
    fs::write(site_b.join("my_dep_pkg.py"), "VALUE = 2\n").unwrap();
    let run_b2 = execute_unified_run(&make_opts(py_b, None, Vec::new()))
        .await
        .expect("run beta 2");
    assert_eq!(
        run_b2.report.tests_cached, 0,
        "installed package change must invalidate CAS env fingerprint"
    );
    assert_ne!(
        run_b2.report.exit_code, 0,
        "test must fail after venv-beta dependency broke"
    );
    assert_eq!(run_b2.report.failed, 1);

    // 4. Adding a `[pytest11]` plugin in venv-alpha (without touching repo or uv.lock) must miss
    //    CAS and execute the plugin hook.
    let plug_dist = site_a.join("failplug-0.1.0.dist-info");
    fs::create_dir_all(&plug_dist).unwrap();
    fs::write(
        plug_dist.join("METADATA"),
        "Metadata-Version: 2.1\nName: failplug\nVersion: 0.1.0\n",
    )
    .unwrap();
    fs::write(
        plug_dist.join("entry_points.txt"),
        "[pytest11]\nfailplug = failplug\n",
    )
    .unwrap();
    fs::write(
        site_a.join("failplug.py"),
        "import pytest\n\ndef pytest_runtest_setup(item):\n    pytest.fail('pytest11 plugin active')\n",
    )
    .unwrap();

    let run_a_plugin = execute_unified_run(&make_opts(py_a.clone(), None, Vec::new()))
        .await
        .expect("run alpha with pytest11 plugin");
    assert_eq!(
        run_a_plugin.report.tests_cached, 0,
        "adding a [pytest11] plugin must invalidate CAS env fingerprint"
    );
    assert_ne!(
        run_a_plugin.report.exit_code, 0,
        "[pytest11] plugin must execute and fail test setup"
    );

    // Clean up the failing plugin so venv-alpha matches the clean seeded state again.
    fs::remove_dir_all(&plug_dist).unwrap();
    fs::remove_file(site_a.join("failplug.py")).unwrap();

    // 5. Non-empty PYTHONHOME fails closed: skips CAS reads AND skips seeding.
    // Use the real base prefix so Python boots cleanly when `env_override` is propagated to workers.
    let base_prefix_out = std::process::Command::new(&base_python)
        .args(["-c", "import sys; print(sys.base_prefix)"])
        .output()
        .expect("query base_prefix");
    assert!(base_prefix_out.status.success());
    let real_base_prefix = String::from_utf8_lossy(&base_prefix_out.stdout)
        .trim()
        .to_owned();
    let mut env_home = BTreeMap::new();
    env_home.insert("PYTHONHOME".to_owned(), real_base_prefix);
    let run_home =
        execute_unified_run_with_env(&make_opts(py_a.clone(), None, Vec::new()), Some(&env_home))
            .await
            .expect("run with PYTHONHOME fail-closed");
    assert_eq!(run_home.report.exit_code, 0);
    assert_eq!(
        run_home.report.tests_cached, 0,
        "PYTHONHOME must fail closed and bypass CAS reads"
    );
    assert_eq!(
        run_home.cache_seeded, 0,
        "PYTHONHOME must fail closed and avoid seeding CAS"
    );

    // 6. Explicit `-c custom.ini` content edits and `extra_pytest_args` changes invalidate CAS.
    let custom_ini = repo.join("custom.ini");
    fs::write(&custom_ini, "[pytest]\ntestpaths = tests\n").unwrap();
    let run_cfg1 = execute_unified_run(&make_opts(
        py_a.clone(),
        Some(PathBuf::from("custom.ini")),
        Vec::new(),
    ))
    .await
    .expect("run custom.ini 1");
    assert_eq!(run_cfg1.report.exit_code, 0);
    assert_eq!(run_cfg1.report.tests_cached, 0);
    assert_eq!(run_cfg1.cache_seeded, 1);

    let run_cfg2 = execute_unified_run(&make_opts(
        py_a.clone(),
        Some(PathBuf::from("custom.ini")),
        Vec::new(),
    ))
    .await
    .expect("run custom.ini 2");
    assert_eq!(
        run_cfg2.report.tests_cached, 1,
        "cfg1_fp={} cfg2_fp={} cfg1_traces={:?} cfg2={:?}",
        run_cfg1.env_fingerprint, run_cfg2.env_fingerprint, run_cfg1.report.traces, run_cfg2.report
    );
    assert_eq!(run_cfg2.report.workers_requested, 0);

    fs::write(&custom_ini, "[pytest]\ntestpaths = tests\naddopts = -v\n").unwrap();
    let run_cfg3 = execute_unified_run(&make_opts(
        py_a.clone(),
        Some(PathBuf::from("custom.ini")),
        Vec::new(),
    ))
    .await
    .expect("run custom.ini 3 after edit");
    assert_eq!(
        run_cfg3.report.tests_cached, 0,
        "editing explicit -c config file must invalidate CAS"
    );

    let run_extra = execute_unified_run(&make_opts(
        py_a.clone(),
        Some(PathBuf::from("custom.ini")),
        vec!["-o".to_owned(), "log_cli=false".to_owned()],
    ))
    .await
    .expect("run with extra_pytest_args");
    assert_eq!(
        run_extra.report.tests_cached, 0,
        "changing extra_pytest_args must invalidate CAS"
    );

    // 7. Cold `execute_unified_run_with_env` propagates `PYTHONPATH` overrides to workers so the
    //    fingerprinted dependency matches the actual module imported during execution.
    let pp_bad = tmp.path().join("pp-bad");
    fs::create_dir_all(&pp_bad).unwrap();
    fs::write(pp_bad.join("my_dep_pkg.py"), "VALUE = 999\n").unwrap();
    let mut env_pp_bad = BTreeMap::new();
    env_pp_bad.insert(
        "PYTHONPATH".to_owned(),
        pp_bad.to_string_lossy().into_owned(),
    );
    let run_pp_bad =
        execute_unified_run_with_env(&make_opts(py_a, None, Vec::new()), Some(&env_pp_bad))
            .await
            .expect("run with PYTHONPATH override");
    assert_eq!(run_pp_bad.report.tests_cached, 0);
    assert_ne!(
        run_pp_bad.report.exit_code, 0,
        "cold worker must inherit PYTHONPATH override (importing VALUE=999 and failing)"
    );
    assert_eq!(run_pp_bad.cache_seeded, 0);
}

#[tokio::test]
async fn daemon_recycles_on_site_packages_change_and_blocks_mismatched_cas_seeding() {
    use pyrn_runner::{
        DaemonResponse, DaemonServeConfig, daemon_status, daemon_stop, serve_daemon,
    };

    let Some(base_python) = find_test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("temp workspace");
    let repo = tmp.path().join("repo");
    let tests_dir = repo.join("tests");
    let cache_dir = tmp.path().join("daemon-cas-cache");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_daemon_dep.py"),
        "import os\nimport dep_live\n\ndef test_live_dep():\n    assert dep_live.VAL == 1\n\ndef test_monkeypatch_env_still_seeds(monkeypatch):\n    monkeypatch.setenv('PYRN_TEMP_SETTING', 'temporary')\n    assert os.getenv('PYRN_TEMP_SETTING') == 'temporary'\n    assert os.getenv('PYRN_DAEMON_PARITY_PROBE') is None\n",
    )
    .unwrap();

    let (py_a, site_a) = create_offline_child_venv(&base_python, &tmp.path().join("venv-daemon"));
    fs::write(site_a.join("dep_live.py"), "VAL = 1\n").unwrap();

    let daemon_cfg = DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: py_a.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache_dir.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let server_handle = tokio::spawn(async move {
        let _ = serve_daemon(daemon_cfg).await;
    });

    let mut ready = false;
    for _ in 0..80 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(&repo, &py_a, SlotRole::Verify, Some(&cache_dir)).await
            && workers_total >= 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    assert!(ready, "daemon failed to become ready");

    let make_daemon_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: py_a.clone(),
            targets: vec!["tests/test_daemon_dep.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache_dir.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon: true,
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // 1. Seed CAS via warm daemon when dep_live.VAL == 1 (including a test that uses
    //    `monkeypatch.setenv`, which must NOT falsely trigger a daemon env parity mismatch).
    let d1 = execute_unified_run(&make_daemon_opts())
        .await
        .expect("daemon run 1");
    assert_eq!(d1.report.exit_code, 0, "{:?}", d1.report);
    assert_eq!(d1.report.passed, 2);
    assert_eq!(
        d1.cache_seeded, 2,
        "matching daemon startup env must seed CAS even when a test uses monkeypatch.setenv"
    );

    let d1_hit = execute_unified_run(&make_daemon_opts())
        .await
        .expect("daemon run 1b CAS hit");
    assert_eq!(d1_hit.report.exit_code, 0);
    assert_eq!(d1_hit.report.tests_cached, 2);
    assert_eq!(d1_hit.report.workers_requested, 0);

    // 2. Edit site-packages/dep_live.py while the daemon stays running: daemon MUST recycle warm
    //    workers, pick up VAL = 2, and fail instead of seeding a stale pass from sys.modules!
    fs::write(site_a.join("dep_live.py"), "VAL = 2\n").unwrap();
    let d2 = execute_unified_run(&make_daemon_opts())
        .await
        .expect("daemon run 2 after site-packages edit");
    assert_eq!(
        d2.report.tests_cached, 0,
        "site-packages edit must invalidate CAS lookup"
    );
    assert_ne!(
        d2.report.exit_code, 0,
        "daemon must recycle warm workers when site-packages changes"
    );
    assert_eq!(d2.report.failed, 1);

    // 3. Restore VAL = 1, then run with a mismatched client env (both runtime var PYTHONOPTIMIZE=1
    //    AND observed test var PYRN_DAEMON_PARITY_PROBE=client_val vs daemon unset):
    //    daemon execution passes, but CAS MUST refuse to seed under mismatched client envs!
    fs::write(site_a.join("dep_live.py"), "VAL = 1\n").unwrap();
    let mut mismatched_env = BTreeMap::new();
    mismatched_env.insert("PYTHONOPTIMIZE".to_owned(), "1".to_owned());
    let d3 = execute_unified_run_with_env(&make_daemon_opts(), Some(&mismatched_env))
        .await
        .expect("daemon run 3 with mismatched client env");
    assert_eq!(d3.report.exit_code, 0, "{:?}", d3.report);
    assert_eq!(d3.report.tests_cached, 0);
    assert_eq!(
        d3.cache_seeded, 0,
        "mismatched client vs daemon runtime env must refuse CAS seeding"
    );

    let mut mismatched_observed_env = BTreeMap::new();
    mismatched_observed_env.insert(
        "PYRN_DAEMON_PARITY_PROBE".to_owned(),
        "client_only".to_owned(),
    );
    let d4 = execute_unified_run_with_env(&make_daemon_opts(), Some(&mismatched_observed_env))
        .await
        .expect("daemon run 4 with mismatched observed startup env");
    assert_eq!(d4.report.exit_code, 0, "{:?}", d4.report);
    assert_eq!(
        d4.cache_seeded, 0,
        "mismatched daemon startup env for an observed variable must refuse CAS seeding"
    );

    let _ = daemon_stop(&repo, &py_a, SlotRole::Verify, Some(&cache_dir)).await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), server_handle).await;
}

#[tokio::test]
async fn collection_empty_cache_skips_pure_static_files_invalidates_and_dual_seeds_tiers() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let cache_dir = tempfile::tempdir().expect("cache dir");

    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::create_dir_all(repo.join("tests/pkg_a")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\nmarkers = [\n    \"slow: slow tests\",\n]\n",
    )
    .unwrap();
    fs::write(repo.join("pkg/__init__.py"), "VAL = 1\n").unwrap();
    fs::write(repo.join("pkg/helper.py"), "TAG = 'v1'\n").unwrap();
    fs::write(repo.join("tests/pkg_a/__init__.py"), "PKG_A = 1\n").unwrap();
    fs::write(
        repo.join("tests/pkg_a/test_slow_only.py"),
        "import pytest\nfrom pkg.helper import TAG\n\n@pytest.mark.slow\ndef test_slow_one():\n    assert TAG == 'v1'\n\n@pytest.mark.slow\ndef test_slow_two():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/pkg_a/test_fast.py"),
        "def test_fast_ok():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_non_static.py"),
        "import os\nimport pytest\n\n_FLAG = os.getenv('PYRN_NON_STATIC_PROBE', '')\n\n@pytest.mark.slow\ndef test_non_static_slow():\n    assert _FLAG is not None\n",
    )
    .unwrap();

    let make_opts =
        |targets: Vec<&str>, markers: Option<&str>, tier: ConfidenceTier| UnifiedRunOptions {
            run: RunConfig {
                project_root: repo.clone(),
                python_exe: python.clone(),
                targets: targets.into_iter().map(str::to_owned).collect(),
                markers: markers.map(str::to_owned),
                workers: Some(2),
                role: SlotRole::Verify,
                tier,
                cache_dir: Some(cache_dir.path().to_path_buf()),
                test_timeout_secs: 20,
                extra_pytest_args: vec!["-p".to_owned(), "no:locust".to_owned()],
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };

    // 1. Cold FullVerified run: seeds test_cache (test_fast_ok) and collection_empty_cache
    //    (tests/pkg_a/test_slow_only.py), while failing closed on tests/test_non_static.py.
    let r1 = execute_unified_run(&make_opts(
        vec!["."],
        Some("not slow"),
        ConfidenceTier::FullVerified,
    ))
    .await
    .expect("run 1");
    assert_eq!(r1.report.exit_code, 0, "{:?}", r1.report);
    assert_eq!(r1.report.passed, 1);
    assert_eq!(r1.report.deselected, 3);
    assert_eq!(r1.report.empty_collection_cached, 0);
    assert!(
        r1.report.empty_collected_files.iter().any(|e| {
            e.file_path == "tests/pkg_a/test_slow_only.py"
                && e.deselected == 2
                && e.clean_unexecuted_worker
        }),
        "expected pure-static empty file from clean worker: {:?}",
        r1.report.empty_collected_files
    );

    // 2. Second full run: pure-static empty file hits collection_empty_cache while non-static
    //    file still collects normally and deselected count stays exact (3).
    let r2 = execute_unified_run(&make_opts(
        vec!["."],
        Some("not slow"),
        ConfidenceTier::FullVerified,
    ))
    .await
    .expect("run 2");
    assert_eq!(r2.report.exit_code, 0, "{:?}", r2.report);
    assert_eq!(r2.report.tests_cached, 1);
    assert_eq!(r2.report.empty_collection_cached, 1);
    assert_eq!(r2.report.deselected, 3);

    // 3. Pure-static subtree run: 100% cached across test_cache + collection_empty_cache -> 0 workers!
    let r_zero = execute_unified_run(&make_opts(
        vec!["tests/pkg_a"],
        Some("not slow"),
        ConfidenceTier::FullVerified,
    ))
    .await
    .expect("run zero workers");
    assert_eq!(r_zero.report.exit_code, 0);
    assert_eq!(r_zero.report.workers_requested, 0);
    assert_eq!(r_zero.report.tests_cached, 1);
    assert_eq!(r_zero.report.empty_collection_cached, 1);
    assert_eq!(r_zero.report.deselected, 2);

    // 4. Monotonic cross-tier dual-seeding: FullVerified run must satisfy StrictImpacted lookup!
    let r_strict = execute_unified_run(&make_opts(
        vec!["tests/pkg_a"],
        Some("not slow"),
        ConfidenceTier::StrictImpacted,
    ))
    .await
    .expect("run strict dual-seeded hit");
    assert_eq!(r_strict.report.exit_code, 0);
    assert_eq!(r_strict.report.workers_requested, 0);
    assert_eq!(r_strict.report.tests_cached, 1);
    assert_eq!(r_strict.report.empty_collection_cached, 1);
    assert_eq!(r_strict.report.deselected, 2);

    // 5. Changing selector (-m slow) misses collection_empty_cache and executes the 2 slow tests.
    let r_slow = execute_unified_run(&make_opts(
        vec!["tests/pkg_a/test_slow_only.py"],
        Some("slow"),
        ConfidenceTier::FullVerified,
    ))
    .await
    .expect("run slow selector");
    assert_eq!(r_slow.report.exit_code, 0);
    assert_eq!(r_slow.report.empty_collection_cached, 0);
    assert_eq!(r_slow.report.passed, 2);

    // 6. Editing imported helper invalidates collection_empty_cache.
    fs::write(repo.join("pkg/helper.py"), "TAG = 'v2'\n").unwrap();
    let r_helper = execute_unified_run(&make_opts(
        vec!["tests/pkg_a/test_slow_only.py"],
        Some("not slow"),
        ConfidenceTier::FullVerified,
    ))
    .await
    .expect("run after helper edit");
    assert_eq!(r_helper.report.exit_code, 0);
    assert_eq!(r_helper.report.empty_collection_cached, 0);
    assert_eq!(r_helper.report.deselected, 2);

    // 7. Editing ancestor package __init__.py invalidates collection_empty_cache.
    fs::write(repo.join("tests/pkg_a/__init__.py"), "PKG_A = 2\n").unwrap();
    let r_init = execute_unified_run(&make_opts(
        vec!["tests/pkg_a/test_slow_only.py"],
        Some("not slow"),
        ConfidenceTier::FullVerified,
    ))
    .await
    .expect("run after ancestor __init__ edit");
    assert_eq!(r_init.report.exit_code, 0);
    assert_eq!(r_init.report.empty_collection_cached, 0);
    assert_eq!(r_init.report.deselected, 2);

    // 8. Editing the test file so one test now matches `-m "not slow"` invalidates and runs it.
    fs::write(
        repo.join("tests/pkg_a/test_slow_only.py"),
        "import pytest\nfrom pkg.helper import TAG\n\ndef test_now_fast():\n    assert TAG == 'v2'\n\n@pytest.mark.slow\ndef test_slow_two():\n    assert True\n",
    )
    .unwrap();
    let r_edit = execute_unified_run(&make_opts(
        vec!["tests/pkg_a/test_slow_only.py"],
        Some("not slow"),
        ConfidenceTier::FullVerified,
    ))
    .await
    .expect("run after test edit");
    assert_eq!(r_edit.report.exit_code, 0);
    assert_eq!(r_edit.report.empty_collection_cached, 0);
    assert_eq!(r_edit.report.passed, 1);
    assert_eq!(r_edit.report.deselected, 1);

    // 9. PYTHONHASHSEED=random fails closed on empty-collection cache reads and seeding.
    fs::write(
        repo.join("tests/pkg_a/test_slow_only.py"),
        "import pytest\nfrom pkg.helper import TAG\n\n@pytest.mark.slow\ndef test_slow_one():\n    assert TAG == 'v2'\n",
    )
    .unwrap();
    let r_seed_again = execute_unified_run(&make_opts(
        vec!["tests/pkg_a/test_slow_only.py"],
        Some("not slow"),
        ConfidenceTier::FullVerified,
    ))
    .await
    .expect("re-seed");
    assert_eq!(r_seed_again.report.exit_code, 0);

    let mut rand_env = BTreeMap::new();
    rand_env.insert("PYTHONHASHSEED".to_owned(), "random".to_owned());
    let r_rand = execute_unified_run_with_env(
        &make_opts(
            vec!["tests/pkg_a/test_slow_only.py"],
            Some("not slow"),
            ConfidenceTier::FullVerified,
        ),
        Some(&rand_env),
    )
    .await
    .expect("run with random hashseed");
    assert_eq!(r_rand.report.exit_code, 0);
    assert_eq!(
        r_rand.report.empty_collection_cached, 0,
        "PYTHONHASHSEED=random must fail closed on collection_empty_cache"
    );
}

#[tokio::test]
async fn collection_empty_cache_respects_pure_collection_hooks_and_fails_closed_on_unverified_hooks()
 {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let cache_dir = tempfile::tempdir().expect("cache dir");

    fs::create_dir_all(repo.join("scripts")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\nmarkers = [\n    \"slow: slow tests\",\n]\n",
    )
    .unwrap();
    fs::write(repo.join("scripts/__init__.py"), "").unwrap();
    fs::write(repo.join("scripts/tax_helper.py"), "MARK_SLOW = True\n").unwrap();
    fs::write(
        repo.join("scripts/tax_hook.py"),
        "import pytest\nfrom scripts.tax_helper import MARK_SLOW\n\ndef pytest_collection_modifyitems(items):\n    if MARK_SLOW:\n        for item in items:\n            item.add_marker(pytest.mark.slow)\n",
    )
    .unwrap();
    fs::write(repo.join("tests/_cf_sibling.py"), "SIB = 1\n").unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        "import _cf_sibling\npytest_plugins = ['scripts.tax_hook']\n_USED = _cf_sibling.SIB\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_tagged.py"),
        "def test_tagged_one():\n    assert True\n",
    )
    .unwrap();

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_tagged.py".to_owned()],
            markers: Some("not slow".to_owned()),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            extra_pytest_args: vec!["-p".to_owned(), "no:locust".to_owned()],
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // 1. Without opt-in, `scripts/tax_hook.py` is unverified -> fails closed (never cached).
    let u1 = execute_unified_run(&make_opts())
        .await
        .expect("unverified 1");
    assert_eq!(u1.report.exit_code, 0, "{:?}", u1.report);
    assert_eq!(u1.report.deselected, 1);
    assert!(u1.report.empty_collected_files.is_empty());

    let u2 = execute_unified_run(&make_opts())
        .await
        .expect("unverified 2");
    assert_eq!(u2.report.exit_code, 0);
    assert_eq!(u2.report.empty_collection_cached, 0);

    // 2. Opt in `tests/conftest.py` and `scripts/tax_hook.py` via `[runner].pure_collection_hooks`
    //    -> seeds & hits!
    fs::write(
        repo.join(".pyrn.toml"),
        "[runner]\npure_collection_hooks = [\"tests/conftest.py\", \"scripts/tax_hook.py\"]\n",
    )
    .unwrap();
    let v1 = execute_unified_run(&make_opts()).await.expect("verified 1");
    assert_eq!(v1.report.exit_code, 0, "{:?}", v1.report);
    assert_eq!(v1.report.deselected, 1);
    assert_eq!(v1.report.empty_collected_files.len(), 1);

    let v2 = execute_unified_run(&make_opts()).await.expect("verified 2");
    assert_eq!(v2.report.exit_code, 0);
    assert_eq!(v2.report.empty_collection_cached, 1);
    assert_eq!(v2.report.workers_requested, 0);
    assert_eq!(v2.report.deselected, 1);

    // 3. Editing transitive dependency `scripts/tax_helper.py` invalidates collection_env_fp!
    fs::write(repo.join("scripts/tax_helper.py"), "MARK_SLOW = False\n").unwrap();
    let v3 = execute_unified_run(&make_opts())
        .await
        .expect("after helper edit");
    assert_eq!(v3.report.exit_code, 0);
    assert_eq!(v3.report.empty_collection_cached, 0);
    assert_eq!(v3.report.passed, 1);

    // 4. Restore `MARK_SLOW = True`, re-seed, then edit sibling `tests/_cf_sibling.py` imported
    //    via pytest prepend mode from `tests/conftest.py` -> must invalidate collection_env_fp!
    fs::write(repo.join("scripts/tax_helper.py"), "MARK_SLOW = True\n").unwrap();
    let v4 = execute_unified_run(&make_opts()).await.expect("re-seed");
    assert_eq!(v4.report.exit_code, 0);
    let v4_hit = execute_unified_run(&make_opts())
        .await
        .expect("re-seed hit");
    assert_eq!(v4_hit.report.empty_collection_cached, 1);

    fs::write(repo.join("tests/_cf_sibling.py"), "SIB = 2\n").unwrap();
    let v5 = execute_unified_run(&make_opts())
        .await
        .expect("after conftest sibling edit");
    assert_eq!(v5.report.exit_code, 0);
    assert_eq!(
        v5.report.empty_collection_cached, 0,
        "editing a sibling module imported by conftest.py must invalidate collection_empty_cache"
    );

    // 5. An unallowlisted conftest implementing only `pytest_itemcollected` (adding markers
    //    before deselection) must fail closed and never seed collection_empty_cache!
    fs::write(
        repo.join(".pyrn.toml"),
        "[runner]\npure_collection_hooks = [\"scripts/tax_hook.py\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        "import pytest\n\ndef pytest_itemcollected(item):\n    item.add_marker(pytest.mark.slow)\n",
    )
    .unwrap();
    let ic1 = execute_unified_run(&make_opts())
        .await
        .expect("itemcollected 1");
    assert_eq!(ic1.report.exit_code, 0, "{:?}", ic1.report);
    assert_eq!(ic1.report.deselected, 1);
    assert!(
        ic1.report.empty_collected_files.is_empty(),
        "unverified pytest_itemcollected hook must fail closed: {:?}",
        ic1.report.empty_collected_files
    );
    let ic2 = execute_unified_run(&make_opts())
        .await
        .expect("itemcollected 2");
    assert_eq!(ic2.report.empty_collection_cached, 0);

    // 6. An unallowlisted conftest implementing `pytest_configure` (which can dynamically alter
    //    `python_functions` or other collection rules) must fail closed and never seed!
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npython_functions = [\"disabled_*\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        "import os\n\ndef pytest_configure(config):\n    key = ''.join(['PYRN_CFG', '_PREFIX'])\n    config.addinivalue_line('python_functions', os.getenv(key, 'disabled_*'))\n",
    )
    .unwrap();
    let cfg_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_tagged.py".to_owned()],
            markers: None,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            extra_pytest_args: vec!["-p".to_owned(), "no:locust".to_owned()],
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let cf1 = execute_unified_run(&cfg_opts)
        .await
        .expect("pytest_configure 1");
    assert_eq!(cf1.report.exit_code, 0, "{:?}", cf1.report);
    assert!(
        cf1.report.empty_collected_files.is_empty(),
        "unverified pytest_configure startup hook must fail closed: {:?}",
        cf1.report.empty_collected_files
    );
    let mut cfg_env = BTreeMap::new();
    cfg_env.insert("PYRN_CFG_PREFIX".to_owned(), "test_*".to_owned());
    let cf2 = execute_unified_run_with_env(&cfg_opts, Some(&cfg_env))
        .await
        .expect("pytest_configure 2 with env change");
    assert_eq!(cf2.report.empty_collection_cached, 0);
    assert_eq!(
        cf2.report.passed, 1,
        "test must still execute when unverified pytest_configure widens python_functions"
    );

    // 7. An unallowlisted conftest with ZERO pytest hooks that mutates `_pytest` collection at
    //    import time based on a dynamically named env var must fail closed and never seed!
    fs::write(repo.join("pyproject.toml"), "[tool.pytest.ini_options]\n").unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        "import os\nimport _pytest.python\n\nif not os.getenv(''.join(['PYRN_IMP', '_ALLOW'])):\n    _pytest.python.Module.collect = lambda self: []\n",
    )
    .unwrap();
    let imp1 = execute_unified_run(&cfg_opts)
        .await
        .expect("import-time mutation 1");
    assert_eq!(imp1.report.exit_code, 0, "{:?}", imp1.report);
    assert!(
        imp1.report.empty_collected_files.is_empty(),
        "unallowlisted conftest with import-time side effects must fail closed: {:?}",
        imp1.report.empty_collected_files
    );
    let mut imp_env = BTreeMap::new();
    imp_env.insert("PYRN_IMP_ALLOW".to_owned(), "1".to_owned());
    let imp2 = execute_unified_run_with_env(&cfg_opts, Some(&imp_env))
        .await
        .expect("import-time mutation 2 with env change");
    assert_eq!(imp2.report.empty_collection_cached, 0);
    assert_eq!(
        imp2.report.passed, 1,
        "test must still execute after import-time conftest env var flips"
    );

    // 8. When a project root has no local pytest config and inherits a parent-directory
    //    `pytest.ini` (or a nested `tests/pytest.ini`), empty-collection caching must fail closed
    //    so edits to the inherited config can never leave stale empty hits behind!
    let parent_tmp = tempfile::tempdir().expect("parent cfg dir");
    let inherited_repo = parent_tmp.path().join("subproj");
    fs::create_dir_all(inherited_repo.join("tests")).unwrap();
    fs::write(
        parent_tmp.path().join("pytest.ini"),
        "[pytest]\npython_functions = disabled_*\n",
    )
    .unwrap();
    fs::write(
        inherited_repo.join("tests/test_inherited.py"),
        "def test_must_not_be_skipped():\n    assert True\n",
    )
    .unwrap();
    let inherited_cache = tempfile::tempdir().expect("inherited cache dir");
    let inherited_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: inherited_repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_inherited.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(inherited_cache.path().to_path_buf()),
            test_timeout_secs: 20,
            extra_pytest_args: vec!["-p".to_owned(), "no:locust".to_owned()],
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let inherited1 = execute_unified_run(&inherited_opts)
        .await
        .expect("inherited cfg 1");
    assert_eq!(inherited1.report.exit_code, 0, "{:?}", inherited1.report);
    assert!(
        inherited1.report.empty_collected_files.is_empty(),
        "inherited parent pytest.ini must fail closed: {:?}",
        inherited1.report.empty_collected_files
    );
    fs::write(
        parent_tmp.path().join("pytest.ini"),
        "[pytest]\npython_functions = test_*\n",
    )
    .unwrap();
    let inherited2 = execute_unified_run(&inherited_opts)
        .await
        .expect("inherited cfg 2");
    assert_eq!(inherited2.report.empty_collection_cached, 0);
    assert_eq!(
        inherited2.report.passed, 1,
        "editing inherited parent pytest.ini must execute the newly matching test"
    );
}

#[tokio::test]
async fn collection_empty_cache_fails_closed_on_parent_package_skip_daemon_and_keeps_package_fixtures()
 {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let cache_dir = tempfile::tempdir().expect("cache dir");

    // Part A: parent package calling `pytest.skip(allow_module_level=True)` must fail closed.
    fs::create_dir_all(repo.join("tests/skipped_pkg")).unwrap();
    fs::write(
        repo.join("tests/skipped_pkg/__init__.py"),
        "import pytest\npytest.skip('skip whole package', allow_module_level=True)\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/skipped_pkg/test_child.py"),
        "def test_never_collected():\n    assert True\n",
    )
    .unwrap();

    // Part B: package-scoped fixture parity alongside priority empty-candidate batching.
    fs::create_dir_all(repo.join("tests/pkg_fix")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\nmarkers = [\n    \"slow: slow tests\",\n]\n",
    )
    .unwrap();
    fs::write(repo.join("tests/pkg_fix/__init__.py"), "").unwrap();
    fs::write(
        repo.join("tests/pkg_fix/conftest.py"),
        "import pytest\n\n@pytest.fixture(scope='package')\ndef pkg_token():\n    return 'pkg-ok'\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/pkg_fix/test_p1.py"),
        "def test_uses_pkg_one(pkg_token):\n    assert pkg_token == 'pkg-ok'\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/pkg_fix/test_p2.py"),
        "def test_uses_pkg_two(pkg_token):\n    assert pkg_token == 'pkg-ok'\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/pkg_fix/test_e1.py"),
        "import pytest\n@pytest.mark.slow\ndef test_e1():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/pkg_fix/test_e2.py"),
        "import pytest\n@pytest.mark.slow\ndef test_e2():\n    assert True\n",
    )
    .unwrap();

    let skip_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/skipped_pkg/test_child.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let s1 = execute_unified_run(&skip_opts).await.expect("pkg skip 1");
    assert_eq!(s1.report.exit_code, 0, "{:?}", s1.report);
    assert!(s1.report.empty_collected_files.is_empty());
    let s2 = execute_unified_run(&skip_opts).await.expect("pkg skip 2");
    assert_eq!(s2.report.empty_collection_cached, 0);

    // Package-scoped fixtures + empty-candidate batching run cleanly and cache both empty files.
    let pkg_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/pkg_fix".to_owned()],
            markers: Some("not slow".to_owned()),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            extra_pytest_args: vec!["-p".to_owned(), "no:locust".to_owned()],
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let p1 = execute_unified_run(&pkg_opts).await.expect("pkg fix 1");
    assert_eq!(p1.report.exit_code, 0, "{:?}", p1.report);
    assert_eq!(p1.report.passed, 2);
    assert_eq!(p1.report.deselected, 2);
    let p2 = execute_unified_run(&pkg_opts).await.expect("pkg fix 2");
    assert_eq!(p2.report.exit_code, 0);
    assert_eq!(p2.report.workers_requested, 0);
    assert_eq!(p2.report.tests_cached, 2);
    assert_eq!(p2.report.empty_collection_cached, 2);
    assert_eq!(p2.report.deselected, 2);

    // Part C: Warm `--daemon` mode must NEVER seed `collection_empty_cache`.
    let daemon_tmp = tempfile::tempdir().expect("daemon repo");
    let d_repo = daemon_tmp.path().to_path_buf();
    let d_cache = daemon_tmp.path().join(".cache");
    fs::create_dir_all(d_repo.join("tests")).unwrap();
    fs::write(
        d_repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\nmarkers = [\n    \"slow: slow tests\",\n]\n",
    )
    .unwrap();
    fs::write(
        d_repo.join("tests/test_daemon_empty.py"),
        "import pytest\n@pytest.mark.slow\ndef test_only_slow():\n    assert True\n",
    )
    .unwrap();

    let daemon_cfg = pyrn_runner::DaemonServeConfig {
        project_root: d_repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: Some("not slow".to_owned()),
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(d_cache.clone()),
        sqlite_template: false,
        extra_pytest_args: vec!["-p".to_owned(), "no:locust".to_owned()],
    };
    let server_handle = tokio::spawn(async move {
        let _ = pyrn_runner::serve_daemon(daemon_cfg).await;
    });
    let mut ready = false;
    for _ in 0..80 {
        if let Ok(pyrn_runner::DaemonResponse::Status { workers_total, .. }) =
            pyrn_runner::daemon_status(&d_repo, &python, SlotRole::Verify, Some(&d_cache)).await
            && workers_total >= 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    assert!(ready, "daemon failed to become ready");

    let d_opts = |daemon: bool| UnifiedRunOptions {
        run: RunConfig {
            project_root: d_repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_daemon_empty.py".to_owned()],
            markers: Some("not slow".to_owned()),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(d_cache.clone()),
            test_timeout_secs: 20,
            extra_pytest_args: vec!["-p".to_owned(), "no:locust".to_owned()],
            ..RunConfig::default()
        },
        daemon,
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let dm1 = execute_unified_run(&d_opts(true))
        .await
        .expect("daemon run");
    assert_eq!(dm1.report.exit_code, 0, "{:?}", dm1.report);
    let cold_check = execute_unified_run(&d_opts(false))
        .await
        .expect("cold after daemon");
    assert_eq!(
        cold_check.report.empty_collection_cached, 0,
        "warm --daemon run must never seed collection_empty_cache"
    );
    let cold_hit = execute_unified_run(&d_opts(false))
        .await
        .expect("cold hit after cold seed");
    assert_eq!(cold_hit.report.empty_collection_cached, 1);
    assert_eq!(cold_hit.report.workers_requested, 0);

    let _ = pyrn_runner::daemon_stop(&d_repo, &python, SlotRole::Verify, Some(&d_cache)).await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), server_handle).await;
}

#[tokio::test]
async fn dynamic_plugin_registration_triggers_fallback_preserves_failures_and_blocks_seeding() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let flake_flag = tmp.path().join("flake_once.flag");

    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\nmarkers = [\n    \"slow: slow tests\",\n]\n",
    )
    .unwrap();
    fs::write(
        repo.join("my_dyn_plugin.py"),
        "def pytest_configure(config):\n    pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_cached_ok.py"),
        "def test_cached_ok():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_empty_pure.py"),
        "import pytest\n@pytest.mark.slow\ndef test_only_slow():\n    assert True\n",
    )
    .unwrap();

    let make_opts = |reruns: u32| UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec![".".to_owned()],
            markers: Some("not slow".to_owned()),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            reruns,
            extra_pytest_args: vec!["-p".to_owned(), "no:locust".to_owned()],
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // 1. Seed BOTH test_cache (test_cached_ok) and collection_empty_cache (test_empty_pure).
    let seed = execute_unified_run(&make_opts(0)).await.expect("seed run");
    assert_eq!(seed.report.exit_code, 0, "{:?}", seed.report);
    assert_eq!(seed.cache_seeded, 1);

    // 2. Add a test file registering a dynamic plugin (`pytest_plugins`) with a fail-once test.
    let flag_repr = serde_json::to_string(&flake_flag.to_string_lossy().into_owned()).unwrap();
    fs::write(
        repo.join("tests/test_dyn.py"),
        format!(
            "from pathlib import Path\n\npytest_plugins = ['my_dyn_plugin']\nFLAG = Path({flag_repr})\n\ndef test_dyn_pass():\n    assert True\n\ndef test_fail_once():\n    if not FLAG.exists():\n        FLAG.write_text('seen')\n        assert False, 'pass1 deterministic failure'\n    assert True\n"
        ),
    )
    .unwrap();

    // 3. With `reruns == 0`, Pass 1 detects dynamic plugin registration, triggers full fallback
    //    Pass 2 (running test_cached_ok without cache exclusions), preserves Pass 1's failure on
    //    test_fail_once, and refuses to seed CAS.
    let fb0 = execute_unified_run(&make_opts(0))
        .await
        .expect("fallback reruns=0");
    assert!(fb0.report.dynamic_plugin_registered);
    assert_eq!(fb0.report.tests_cached, 0);
    assert_eq!(fb0.report.empty_collection_cached, 0);
    assert_eq!(fb0.cache_seeded, 0);
    assert_eq!(
        fb0.report.failed, 1,
        "Pass 1 failure must be preserved: {:?}",
        fb0.report.results
    );
    assert_ne!(fb0.report.exit_code, 0);
    assert!(
        fb0.report
            .results
            .iter()
            .any(|r| r.nodeid.ends_with("test_cached_ok") && r.outcome == TestOutcome::Passed),
        "fallback Pass 2 must execute previously cached tests: {:?}",
        fb0.report.results
    );
    assert!(
        fb0.report
            .results
            .iter()
            .any(|r| r.nodeid.ends_with("test_fail_once") && r.outcome == TestOutcome::Failed),
        "test_fail_once must stay Failed when reruns==0: {:?}",
        fb0.report.results
    );

    // Verify last_failed.json was re-synced with Pass 1's preserved failure.
    let lf_check = execute_unified_run(&UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec![".".to_owned()],
            markers: Some("not slow".to_owned()),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            last_failed: true,
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: false,
        ..UnifiedRunOptions::default()
    })
    .await
    .expect("--lf check");
    assert!(
        lf_check
            .report
            .results
            .iter()
            .any(|r| r.nodeid.ends_with("test_fail_once")),
        "last_failed.json must retain preserved Pass 1 failure: {:?}",
        lf_check.report.results
    );

    // 4. Reset flag and run with `reruns == 1`: Pass 1 fail -> Pass 2 pass classifies as Flaky!
    let _ = fs::remove_file(&flake_flag);
    let fb1 = execute_unified_run(&make_opts(1))
        .await
        .expect("fallback reruns=1");
    assert!(fb1.report.dynamic_plugin_registered);
    assert_eq!(fb1.cache_seeded, 0);
    assert_eq!(fb1.report.failed, 0, "{:?}", fb1.report.results);
    assert_eq!(fb1.report.flaky, 1, "{:?}", fb1.report.results);
    assert!(
        fb1.report
            .results
            .iter()
            .any(|r| r.nodeid.ends_with("test_fail_once") && r.outcome == TestOutcome::Flaky),
        "expected Flaky outcome when reruns > 0: {:?}",
        fb1.report.results
    );

    // 5. A dynamic plugin registered ONLY during a flake retry (attempt 2, with no plugin
    //    registered on attempt 1) must still propagate `dynamic_plugin_registered`, trigger
    //    the full fallback Pass 2 for cached files, and block CAS seeding!
    let _ = fs::remove_file(&flake_flag);
    fs::write(
        repo.join("tests/test_dyn.py"),
        format!(
            "from pathlib import Path\n\nFLAG = Path({flag_repr})\n\nclass _RetryPlugin:\n    pass\n\ndef test_retry_only_plugin(request):\n    if not FLAG.exists():\n        FLAG.write_text('attempt1')\n        assert False, 'fail before retry plugin registration'\n    request.config.pluginmanager.register(_RetryPlugin())\n    assert True\n"
        ),
    )
    .unwrap();
    let fb_retry = execute_unified_run(&make_opts(1))
        .await
        .expect("fallback on retry-only plugin registration");
    assert!(
        fb_retry.report.dynamic_plugin_registered,
        "plugin registered only during flake retry must propagate dynamic_plugin_registered"
    );
    assert_eq!(fb_retry.report.tests_cached, 0);
    assert_eq!(fb_retry.report.empty_collection_cached, 0);
    assert_eq!(fb_retry.cache_seeded, 0);
    assert!(
        fb_retry
            .report
            .results
            .iter()
            .any(|r| r.nodeid.ends_with("test_cached_ok") && r.outcome == TestOutcome::Passed),
        "fallback Pass 2 must re-execute cached tests when retry registers a dynamic plugin: {:?}",
        fb_retry.report.results
    );
}

#[tokio::test]
async fn issue_66_protocol_warnings_isolation_and_assertion_diffs_fast_and_full_path() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        r#"from pathlib import Path
import pytest

@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item, nextitem):
    log = Path(item.config.rootpath) / "protocol_hooks.log"
    with log.open("a", encoding="utf-8") as fh:
        fh.write(f"enter:{item.nodeid}\n")
    yield
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_issue_66.py"),
        r#"import warnings
import pytest

@pytest.mark.filterwarnings("error::RuntimeWarning")
def test_mark_filterwarnings_turns_warning_into_error():
    warnings.warn("boom runtime warning", RuntimeWarning)

def test_a_mutates_warning_filter():
    warnings.simplefilter("error")

def test_b_warning_does_not_leak():
    warnings.warn("harmless runtime warning", RuntimeWarning)

def test_list_assertion_diff():
    assert [1, 2] == [1]

def test_dict_assertion_diff():
    assert {"a": 1, "b": 2} == {"a": 1}
"#,
    )
    .unwrap();

    // Verify both values of the legacy option on pure tests without any custom hooks.
    let repo_no_hook = tmp.path().join("no_hook");
    fs::create_dir_all(repo_no_hook.join("tests")).unwrap();
    fs::copy(
        repo.join("tests/test_issue_66.py"),
        repo_no_hook.join("tests/test_issue_66.py"),
    )
    .unwrap();

    for fast_path in [true, false] {
        let cache_dir = tempfile::tempdir().expect("cache dir");
        let cfg = RunConfig {
            project_root: repo_no_hook.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_issue_66.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            fast_path,
            // Even with background exception plugins disabled, pytest must run every item.
            extra_pytest_args: vec![
                "-p".to_owned(),
                "no:threadexception".to_owned(),
                "-p".to_owned(),
                "no:unraisableexception".to_owned(),
            ],
            ..RunConfig::default()
        };
        let rep = execute_cold_run(&cfg).await.expect("issue 66 run");
        assert_ne!(rep.exit_code, 0, "fast_path={fast_path}: expected failures");

        let by_name = |suffix: &str| {
            rep.results
                .iter()
                .find(|r| r.nodeid.ends_with(suffix))
                .unwrap_or_else(|| {
                    panic!(
                        "fast_path={fast_path}: missing test {suffix} in {:?}",
                        rep.results
                    )
                })
        };

        // 1. @pytest.mark.filterwarnings("error::RuntimeWarning") fails the test
        let fw = by_name("test_mark_filterwarnings_turns_warning_into_error");
        assert_eq!(
            fw.outcome,
            TestOutcome::Failed,
            "fast_path={fast_path}: mark.filterwarnings must turn warning into failure: {:?}",
            fw
        );

        // 2. warnings.simplefilter("error") in test_a must NOT leak into test_b
        let ta = by_name("test_a_mutates_warning_filter");
        let tb = by_name("test_b_warning_does_not_leak");
        assert_eq!(ta.outcome, TestOutcome::Passed, "fast_path={fast_path}");
        assert_eq!(
            tb.outcome,
            TestOutcome::Passed,
            "fast_path={fast_path}: warning filter leaked from test_a into test_b: {:?}",
            tb
        );
        assert!(!ta.fast_path);
        assert!(!tb.fast_path);

        // 3. Failing assertions show pytest's assertion diff under either legacy setting.
        let list_diff = by_name("test_list_assertion_diff");
        assert_eq!(list_diff.outcome, TestOutcome::Failed);
        assert!(!list_diff.fast_path);
        let list_lr = list_diff.longrepr.as_deref().unwrap_or("");
        assert!(
            list_lr.contains("Left contains one more item: 2"),
            "fast_path={fast_path}: expected pytest list diff explanation, got:\n{list_lr}"
        );

        let dict_diff = by_name("test_dict_assertion_diff");
        assert_eq!(dict_diff.outcome, TestOutcome::Failed);
        assert!(!dict_diff.fast_path);
        let dict_lr = dict_diff.longrepr.as_deref().unwrap_or("");
        assert!(
            dict_lr.contains("Left contains 1 more item") && dict_lr.contains("'b': 2"),
            "fast_path={fast_path}: expected pytest dict diff explanation, got:\n{dict_lr}"
        );
    }

    // 4. With custom conftest.py pytest_runtest_protocol hookwrapper, hook runs for every item
    //    under both legacy option values.
    for fast_path in [true, false] {
        let log_path = repo.join("protocol_hooks.log");
        let _ = fs::remove_file(&log_path);
        let cache_dir = tempfile::tempdir().expect("cache dir");
        let cfg = RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            targets: vec!["tests/test_issue_66.py".to_owned()],
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            fast_path,
            ..RunConfig::default()
        };
        let rep = execute_cold_run(&cfg).await.expect("hook run");
        assert_eq!(rep.results.len(), 5);
        let log_txt = fs::read_to_string(&log_path).expect("protocol_hooks.log written");
        assert!(
            log_txt.contains("test_b_warning_does_not_leak"),
            "fast_path={fast_path}: custom pytest_runtest_protocol hook did not fire:\n{log_txt}"
        );
        assert!(
            log_txt.contains("test_mark_filterwarnings_turns_warning_into_error"),
            "fast_path={fast_path}: custom pytest_runtest_protocol hook did not fire:\n{log_txt}"
        );
    }
}

#[tokio::test]
async fn runner_tia_preserves_base_django_detection_when_last_django_module_is_deleted() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping base Django deletion recovery test: no Python with pytest found");
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    let cache_dir = tempfile::tempdir().expect("cache");

    fs::create_dir_all(repo.join("webapp")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join(".pyrn.toml"),
        "[tia]\nunknown_path_policy = \"mapped_only\"\n",
    )
    .unwrap();
    fs::write(repo.join("webapp/__init__.py"), "").unwrap();
    // Sole Django-importing module in the repository (no manage.py, no DJANGO_SETTINGS_MODULE in config).
    fs::write(
        repo.join("webapp/models.py"),
        "from django.db import models\nclass Widget(models.Model):\n    pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef db():\n    return 'fake_db'\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_db_only.py"),
        "def test_uses_db(db):\n    assert db == 'fake_db'\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_unrelated.py"),
        "def test_math():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test User"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "initial"]);

    // Delete the sole Django-importing module (`webapp/models.py`) in the candidate working tree.
    fs::remove_file(repo.join("webapp/models.py")).unwrap();

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.to_path_buf(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        tia: true,
        base_ref: Some("HEAD".to_owned()),
        ..UnifiedRunOptions::default()
    };
    let res = execute_unified_run(&opts).await.expect("unified TIA run");
    assert_eq!(res.report.exit_code, 0, "{res:?}");
    let executed: Vec<&str> = res
        .report
        .results
        .iter()
        .map(|r| r.nodeid.as_str())
        .collect();
    assert!(
        executed
            .iter()
            .any(|n| n.starts_with("tests/test_db_only.py::")),
        "deleting sole Django models.py must still preserve base Django detection and run test_db_only.py, got {executed:?}"
    );
    assert!(
        !executed
            .iter()
            .any(|n| n.starts_with("tests/test_unrelated.py::")),
        "unrelated non-db test must stay unselected under mapped_only, got {executed:?}"
    );
}
