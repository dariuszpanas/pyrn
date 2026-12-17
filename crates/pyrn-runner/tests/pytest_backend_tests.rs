//! Integration tests for `pyrn_runner::pytest_backend` (`--backend=auto|pyrn|pytest`).

use pyrn_runner::protocol::{ExecVerdict, LastFailedNoFailures, TestOutcome};
use pyrn_runner::{
    BackendMode, NativePytestPassthroughConfig, RunConfig, UnifiedRunOptions,
    execute_native_pytest_passthrough, execute_unified_run,
    execute_unified_run_with_empty_exit_code,
};
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::time::Instant;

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

fn python_has_coverage(python: &str) -> bool {
    Command::new(python)
        .args(["-c", "import coverage"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn python_has_xdist(python: &str) -> bool {
    Command::new(python)
        .args(["-c", "import xdist"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn base_run_config(repo: &std::path::Path, cache: &std::path::Path, python: &str) -> RunConfig {
    RunConfig {
        project_root: repo.to_path_buf(),
        python_exe: python.to_owned(),
        cache_dir: Some(cache.to_path_buf()),
        env_overrides: BTreeMap::from([(
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(),
            "1".to_owned(),
        )]),
        ..RunConfig::default()
    }
}

#[tokio::test]
async fn auto_backend_routes_tiny_cold_runs_to_pytest_and_larger_or_worker_runs_to_pyrn() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_one.py"),
        "def test_a(): assert 1 + 1 == 2\ndef test_b(): assert 2 + 2 == 4\ndef test_c(): assert 3 + 3 == 6\n",
    )
    .unwrap();

    // 1 file (3 cases) cold run in Auto mode -> native pytest backend.
    let one_file = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(one_file.backend, BackendMode::Pytest);
    assert_eq!(one_file.report.mode, "pytest");
    assert_eq!(one_file.report.worker_limit_reason, "auto_native_pytest");
    assert_eq!((one_file.report.exit_code, one_file.report.passed), (0, 3));
    assert!(one_file.report.bottlenecks.is_empty());

    // Explicit BackendMode::Pyrn forces PyRN workers even on 1 file.
    let forced_pyrn = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Pyrn),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(forced_pyrn.backend, BackendMode::Pyrn);
    assert_eq!(forced_pyrn.report.mode, "cold");
    assert_eq!(
        (forced_pyrn.report.exit_code, forced_pyrn.report.passed),
        (0, 3)
    );

    // 2 files still route to native pytest unless `-w > 1`, `--cache`, or `--tia` is set.
    fs::write(
        repo.join("tests/test_two.py"),
        "def test_two(): assert True\n",
    )
    .unwrap();
    let two_files = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(two_files.backend, BackendMode::Pytest);
    assert_eq!(two_files.report.passed, 4);

    // Explicit `-w 2` keeps 2 files on PyRN workers.
    let mut parallel_cfg = base_run_config(&repo, &cache, &python);
    parallel_cfg.workers = Some(2);
    let parallel_out = execute_unified_run(&UnifiedRunOptions {
        run: parallel_cfg,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(parallel_out.backend, BackendMode::Pyrn);
    assert_eq!(parallel_out.report.mode, "cold");
    assert_eq!(parallel_out.report.passed, 4);

    // `--cache` keeps 2 files on PyRN workers.
    let cached_out = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        cache: true,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(cached_out.backend, BackendMode::Pyrn);
    assert_ne!(cached_out.report.mode, "pytest");
    assert_eq!(cached_out.report.passed, 4);

    // 3 files exceed the tiny-suite threshold -> Auto selects PyRN workers.
    fs::write(
        repo.join("tests/test_three.py"),
        "def test_three(): assert True\n",
    )
    .unwrap();
    let three_files = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(three_files.backend, BackendMode::Pyrn);
    assert_eq!(three_files.report.mode, "cold");
    assert_eq!(three_files.report.passed, 5);

    // Explicit BackendMode::Pytest runs all 3 files natively without starting PyRN workers.
    let explicit_pytest = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(explicit_pytest.backend, BackendMode::Pytest);
    assert_eq!(explicit_pytest.report.mode, "pytest");
    assert_eq!(
        explicit_pytest.report.worker_limit_reason,
        "explicit_pytest_backend"
    );
    assert_eq!(explicit_pytest.report.passed, 5);
}

#[tokio::test]
async fn pyrn_toml_runner_backend_is_honored_and_overridable() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join(".pyrn.toml"), "[runner]\nbackend = \"pytest\"\n").unwrap();
    for i in 0..3 {
        fs::write(
            repo.join(format!("tests/test_{i}.py")),
            format!("def test_{i}(): assert {i} >= 0\n"),
        )
        .unwrap();
    }

    // Inherited from `.pyrn.toml` -> runs native pytest even with 3 files.
    let from_cfg = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: None,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(from_cfg.backend, BackendMode::Pytest);
    assert_eq!(from_cfg.report.mode, "pytest");
    assert_eq!(from_cfg.report.passed, 3);

    // Explicit override `Some(BackendMode::Auto)` overrides `.pyrn.toml` and selects PyRN for 3 files.
    let overridden = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Auto),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(overridden.backend, BackendMode::Pyrn);
    assert_eq!(overridden.report.mode, "cold");
    assert_eq!(overridden.report.passed, 3);
}

#[tokio::test]
async fn native_pytest_normalizes_all_outcomes_warnings_collection_skips_and_empty_exit() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_outcomes.py"),
        r#"import warnings
import pytest

@pytest.fixture
def broken_setup():
    raise RuntimeError("boom in setup")

def test_pass():
    warnings.warn("sample deprecation", UserWarning)
    assert True

def test_fail():
    print("stdout before fail")
    assert 1 == 2

@pytest.mark.skip(reason="not needed")
def test_skip():
    assert False

@pytest.mark.xfail(reason="known issue")
def test_xfail():
    assert False

@pytest.mark.xfail(reason="fixed unexpectedly")
def test_xpass():
    assert True

def test_setup_error(broken_setup):
    assert True
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_mod_skip.py"),
        "import pytest\npytest.skip('module skipped', allow_module_level=True)\ndef test_never(): pass\n",
    )
    .unwrap();

    let out = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    let rep = &out.report;
    assert_eq!(out.backend, BackendMode::Pytest);
    assert_eq!(rep.mode, "pytest");
    assert_eq!(rep.exit_code, 1, "{rep:?}");
    assert_eq!(rep.passed, 1, "{rep:?}");
    assert_eq!(rep.failed, 1, "{rep:?}");
    assert_eq!(rep.errors, 1, "{rep:?}");
    assert_eq!(rep.skipped, 2, "{rep:?}"); // 1 item skip + 1 module collection skip
    assert_eq!(rep.xfailed, 1, "{rep:?}");
    assert_eq!(rep.xpassed, 1, "{rep:?}");
    assert_eq!(rep.total_collected, 6, "{rep:?}");
    assert_eq!(
        rep.collection_skips
            .get("tests/test_mod_skip.py")
            .map(String::as_str),
        Some("module skipped")
    );
    assert!(
        rep.warnings
            .iter()
            .any(|w| w.message.contains("sample deprecation")),
        "{:?}",
        rep.warnings
    );
    let failed_rec = rep
        .results
        .iter()
        .find(|r| r.nodeid.ends_with("::test_fail"))
        .expect("test_fail record");
    assert!(
        failed_rec
            .longrepr
            .as_deref()
            .is_some_and(|lr| lr.contains("stdout before fail")),
        "{failed_rec:?}"
    );

    // Empty selection (`-k no_such_test`) honors `empty_exit_code`.
    let mut empty_cfg = base_run_config(&repo, &cache, &python);
    empty_cfg.keyword = Some("no_such_test_name_xyz".to_owned());
    let empty_fail = execute_unified_run_with_empty_exit_code(
        &UnifiedRunOptions {
            run: empty_cfg.clone(),
            backend: Some(BackendMode::Pytest),
            ..Default::default()
        },
        None,
        5,
    )
    .await
    .unwrap();
    assert_eq!(empty_fail.report.exit_code, 5);
    assert_eq!(empty_fail.report.total_collected, 0);
    assert!(empty_fail.report.deselected >= 6);

    let empty_ok = execute_unified_run_with_empty_exit_code(
        &UnifiedRunOptions {
            run: empty_cfg,
            backend: Some(BackendMode::Pytest),
            ..Default::default()
        },
        None,
        0,
    )
    .await
    .unwrap();
    assert_eq!(empty_ok.report.exit_code, 0);

    // `--collect-only` collects nodeids without running tests.
    let mut collect_cfg = base_run_config(&repo, &cache, &python);
    collect_cfg.collect_only = true;
    let collected = execute_unified_run(&UnifiedRunOptions {
        run: collect_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(collected.report.exit_code, 0);
    assert_eq!(collected.report.collected_nodeids.len(), 6);
    assert!(collected.report.results.is_empty());
}

#[tokio::test]
async fn native_pytest_supports_coverage_reports_and_fail_under() {
    let Some(python) = test_python() else {
        return;
    };
    if !python_has_coverage(&python) {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.join("pkg/calc.py"),
        "def add(a, b):\n    if a < 0:\n        return b - a\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_calc.py"),
        "from pkg.calc import add\ndef test_add():\n    assert add(2, 3) == 5\n",
    )
    .unwrap();

    let mut cov_cfg = base_run_config(&repo, &cache, &python);
    cov_cfg.cov_sysmon = true;
    cov_cfg.cov_source = vec!["pkg".to_owned()];
    cov_cfg.cov_out = Some(repo.join(".coverage.native"));
    cov_cfg.cov_report = vec![
        "term-missing".to_owned(),
        format!("xml:{}", repo.join("cov.xml").display()),
    ];
    cov_cfg.cov_fail_under = Some(99.0);

    let out = execute_unified_run(&UnifiedRunOptions {
        run: cov_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(out.backend, BackendMode::Pytest);
    assert_eq!(out.report.passed, 1);
    assert_eq!(
        out.report.exit_code, 1,
        "expected fail_under threshold failure"
    );
    assert!(out.report.coverage_threshold_error.is_some());
    assert!(out.report.coverage_term_report.is_some());
    assert!(repo.join(".coverage.native").is_file());
    assert!(repo.join("cov.xml").is_file());
}

#[tokio::test]
async fn native_pytest_passthrough_executes_inspection_flags_cleanly() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\nmarkers =\n    smoke: fast smoke checks\n",
    )
    .unwrap();

    let code = execute_native_pytest_passthrough(&NativePytestPassthroughConfig {
        project_root: repo.clone(),
        cwd: repo,
        python_exe: python,
        config_file: None,
        args: vec!["--markers".to_owned()],
        env_overrides: BTreeMap::from([(
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(),
            "1".to_owned(),
        )]),
        interactive_tty: false,
        pin_rootdir: true,
        last_failed_nodeids: None,
    })
    .await
    .unwrap();
    assert_eq!(code, 0);
}

#[cfg(windows)]
#[tokio::test]
async fn native_pytest_windows_job_object_cleans_up_surviving_grandchild() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    let pid_file = repo.join("grandchild.pid");
    fs::write(
        repo.join("test_spawn.py"),
        r#"import subprocess, sys
from pathlib import Path

def test_spawns_background_sleeper():
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    Path("grandchild.pid").write_text(str(proc.pid), encoding="utf-8")
"#,
    )
    .unwrap();

    let out = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(out.report.exit_code, 0, "{out:?}");
    let pid_text = fs::read_to_string(&pid_file).expect("grandchild pid recorded");
    let pid = pid_text.trim();
    assert!(!pid.is_empty());

    // Give Windows a brief moment to finalize Job Object teardown, then verify the sleeper is gone.
    let mut alive = true;
    for _ in 0..20 {
        let query = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&query.stdout);
        if !text.contains(pid) {
            alive = false;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        !alive,
        "expected pyrn-win32 Job Object to terminate surviving grandchild PID {pid}"
    );
}

#[tokio::test]
async fn native_pytest_preserves_pyrn_toml_discovery_overrides() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("specs/ignored_vendor")).unwrap();
    fs::write(
        repo.join(".pyrn.toml"),
        r#"testpaths = ["specs"]
python_files = ["check_*.py"]
python_classes = ["Check*"]
python_functions = ["verify_*"]
norecursedirs = ["ignored_vendor"]
"#,
    )
    .unwrap();
    fs::write(
        repo.join("specs/check_alpha.py"),
        "class CheckMath:\n    def verify_add(self):\n        assert 2 + 2 == 4\n",
    )
    .unwrap();
    fs::write(
        repo.join("specs/ignored_vendor/check_skip.py"),
        "def verify_should_not_run():\n    assert False\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_default.py"),
        "def test_should_not_run():\n    assert False\n",
    )
    .unwrap();

    // Auto mode selects native pytest for the single discovered file and preserves all 5 overrides.
    let auto_out = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Auto),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(auto_out.backend, BackendMode::Pytest);
    assert_eq!(auto_out.report.exit_code, 0, "{:?}", auto_out.report);
    assert_eq!(auto_out.report.passed, 1, "{:?}", auto_out.report);
    assert_eq!(
        auto_out.report.collected_nodeids,
        vec!["specs/check_alpha.py::CheckMath::verify_add"]
    );

    // Explicit `--backend=pytest` honors the same overrides, and CLI `-o` still wins over `.pyrn.toml`.
    let mut cli_override_cfg = base_run_config(&repo, &cache, &python);
    cli_override_cfg.extra_pytest_args = vec![
        "-o".to_owned(),
        "testpaths=.".to_owned(),
        "-o".to_owned(),
        "python_files=test_*.py".to_owned(),
        "-o".to_owned(),
        "python_functions=test_*".to_owned(),
    ];
    let overridden = execute_unified_run(&UnifiedRunOptions {
        run: cli_override_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(overridden.backend, BackendMode::Pytest);
    assert_eq!(overridden.report.failed, 1, "{:?}", overridden.report);
    assert_eq!(
        overridden.report.collected_nodeids,
        vec!["test_default.py::test_should_not_run"]
    );
}

#[tokio::test]
async fn native_pytest_enforces_test_timeout_watchdog() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo.join("test_hang.py"),
        r#"import time

def test_fast_ok():
    assert True

def test_hangs_forever():
    time.sleep(30)
"#,
    )
    .unwrap();

    let mut cfg = base_run_config(&repo, &cache, &python);
    cfg.test_timeout_secs = 1;

    let started = Instant::now();
    let out = execute_unified_run(&UnifiedRunOptions {
        run: cfg,
        backend: Some(BackendMode::Auto),
        ..Default::default()
    })
    .await
    .unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs() < 12,
        "watchdog should terminate hanging test promptly (took {elapsed:?})"
    );
    assert_eq!(out.backend, BackendMode::Pytest);
    assert_eq!(out.report.exit_code, 1, "{:?}", out.report);
    assert_eq!(out.report.verdict, ExecVerdict::Failed, "{:?}", out.report);
    assert_eq!(out.report.passed, 1, "{:?}", out.report);
    assert_eq!(out.report.timed_out, 1, "{:?}", out.report);
    let timed_out_rec = out
        .report
        .results
        .iter()
        .find(|r| r.outcome == TestOutcome::TimedOut)
        .expect("timed out test record");
    assert!(
        timed_out_rec.nodeid.ends_with("::test_hangs_forever"),
        "{timed_out_rec:?}"
    );
    assert!(
        timed_out_rec
            .longrepr
            .as_deref()
            .is_some_and(|m| m.contains("watchdog timeout")),
        "{timed_out_rec:?}"
    );
}

#[tokio::test]
async fn native_pytest_terminates_descendant_holding_inherited_pipes() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo.join("test_pipe_holder.py"),
        r#"import subprocess, sys

def test_spawns_descendant_inheriting_pipes():
    subprocess.Popen(
        [sys.executable, "-c", "import sys, time; sys.stderr.write('bg\\n'); sys.stderr.flush(); time.sleep(60)"]
    )
"#,
    )
    .unwrap();

    let mut cfg = base_run_config(&repo, &cache, &python);
    cfg.extra_pytest_args = vec!["--capture=tee-sys".to_owned()];

    let started = Instant::now();
    let out = execute_unified_run(&UnifiedRunOptions {
        run: cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(out.report.exit_code, 0, "{:?}", out.report);
    assert_eq!(out.report.passed, 1, "{:?}", out.report);
    assert!(
        elapsed.as_secs() < 12,
        "run should not stall waiting for descendant pipe EOF (took {elapsed:?})"
    );
}

#[tokio::test]
async fn native_pytest_supports_strict_markers_no_cache_and_no_cover() {
    let Some(python) = test_python() else {
        return;
    };
    if !python_has_coverage(&python) {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\naddopts = --strict-markers\n",
    )
    .unwrap();
    fs::write(
        repo.join("target_mod.py"),
        r#"def branch(mode):
    if mode == "mark":
        return 1
    if mode == "fixture":
        return 2
    return 3
"#,
    )
    .unwrap();
    fs::write(
        repo.join("test_markers.py"),
        r#"import pytest
from target_mod import branch

@pytest.mark.no_cache
@pytest.mark.no_cover
def test_mark_excluded():
    assert branch("mark") == 1

def test_fixture_excluded(no_cover):
    assert branch("fixture") == 2

def test_covered():
    assert branch("covered") == 3
"#,
    )
    .unwrap();

    // Coverage run under `--strict-markers` accepts `no_cache` and pauses coverage for `no_cover`.
    let cov_json = repo.join("cov.json");
    let mut cfg = base_run_config(&repo, &cache, &python);
    cfg.cov_sysmon = true;
    cfg.cov_source = vec!["target_mod".to_owned()];
    cfg.cov_out = Some(repo.join(".coverage"));
    cfg.cov_report = vec![format!("json:{}", cov_json.display())];

    let out = execute_unified_run(&UnifiedRunOptions {
        run: cfg,
        backend: Some(BackendMode::Auto),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(out.backend, BackendMode::Pytest);
    assert_eq!(out.report.exit_code, 0, "{:?}", out.report);
    assert_eq!(out.report.passed, 3, "{:?}", out.report);

    let cov_data: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cov_json).unwrap()).unwrap();
    let missing: Vec<i64> = cov_data["files"]["target_mod.py"]["missing_lines"]
        .as_array()
        .expect("missing_lines array")
        .iter()
        .filter_map(|v| v.as_i64())
        .collect();
    // Lines 3 (`return 1`) and 5 (`return 2`) ran only under `no_cover` and must remain uncovered.
    assert!(
        missing.contains(&3) && missing.contains(&5),
        "expected no_cover lines 3 and 5 to remain missing, got {missing:?}"
    );
    assert!(
        !missing.contains(&6),
        "expected covered line 6 (`return 3`) to be executed, got {missing:?}"
    );
}

#[tokio::test]
async fn native_pytest_isolates_config_less_project_from_parent_pytest_ini() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    // Parent directory has a restrictive `pytest.ini` AND a parent `conftest.py` that must NOT
    // leak into the config-less child repo, while the child's own `conftest.py` MUST load.
    fs::write(
        tmp.path().join("pytest.ini"),
        "[pytest]\npython_functions = check_*\n",
    )
    .unwrap();
    fs::write(
        tmp.path().join("conftest.py"),
        "raise RuntimeError('parent conftest above project_root must not load')\n",
    )
    .unwrap();
    let repo = tmp.path().join("child_repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef local_value():\n    return 42\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_isolated.py"),
        r#"def test_uses_local_conftest(local_value):
    assert local_value == 42

def test_must_run_and_fail(local_value):
    assert local_value == 0

def check_parent_only():
    assert True
"#,
    )
    .unwrap();

    for mode in [BackendMode::Auto, BackendMode::Pytest] {
        let out = execute_unified_run(&UnifiedRunOptions {
            run: base_run_config(&repo, &cache, &python),
            backend: Some(mode),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(out.backend, BackendMode::Pytest);
        assert_eq!(out.report.exit_code, 1, "mode={mode:?}: {:?}", out.report);
        assert_eq!(out.report.passed, 1, "mode={mode:?}: {:?}", out.report);
        assert_eq!(out.report.failed, 1, "mode={mode:?}: {:?}", out.report);
        assert_eq!(
            out.report.collected_nodeids,
            vec![
                "test_isolated.py::test_uses_local_conftest",
                "test_isolated.py::test_must_run_and_fail"
            ],
            "parent pytest.ini/conftest must not leak while repo/conftest.py loads ({mode:?})"
        );
    }

    // Passthrough (`--pdb` / `--markers`) also pins config + `--confcutdir` and loads repo/conftest.py.
    let pass_code = execute_native_pytest_passthrough(&NativePytestPassthroughConfig {
        project_root: repo.clone(),
        cwd: repo,
        python_exe: python,
        config_file: None,
        args: vec![
            "-q".to_owned(),
            "test_isolated.py::test_uses_local_conftest".to_owned(),
        ],
        env_overrides: BTreeMap::new(),
        interactive_tty: false,
        pin_rootdir: true,
        last_failed_nodeids: None,
    })
    .await
    .unwrap();
    assert_eq!(
        pass_code, 0,
        "passthrough must load repo/conftest.py and isolate from parent pytest.ini/conftest.py"
    );
}

#[tokio::test]
async fn native_pytest_lf_and_ff_share_last_failed_store_with_pyrn_workers() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    let flag_file = repo.join("fail_second.flag");
    fs::write(&flag_file, "1").unwrap();
    fs::write(
        repo.join("test_shared_lf.py"),
        r#"from pathlib import Path

def test_alpha_passes():
    assert True

def test_beta_flips():
    assert not Path("fail_second.flag").exists()
"#,
    )
    .unwrap();

    // 1. Run on PyRN workers first so failure is recorded ONLY in PyRN's shared `LastFailedStore`
    // (never in pytest's `.pytest_cache`).
    let pyrn_fail = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Pyrn),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(pyrn_fail.backend, BackendMode::Pyrn);
    assert_eq!(pyrn_fail.report.failed, 1, "{:?}", pyrn_fail.report);
    assert!(
        !repo.join(".pytest_cache").exists(),
        "PyRN worker run must not rely on .pytest_cache"
    );

    // 2. `--backend=pytest --ff` prioritizes the PyRN-recorded failure first (even with `-p no:cacheprovider`).
    let mut ff_cfg = base_run_config(&repo, &cache, &python);
    ff_cfg.failed_first = true;
    ff_cfg.extra_pytest_args = vec!["-p".to_owned(), "no:cacheprovider".to_owned()];
    let ff_out = execute_unified_run(&UnifiedRunOptions {
        run: ff_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(ff_out.backend, BackendMode::Pytest);
    assert_eq!(
        ff_out.report.collected_nodeids,
        vec![
            "test_shared_lf.py::test_beta_flips",
            "test_shared_lf.py::test_alpha_passes"
        ],
        "expected --ff to run PyRN-recorded failure first"
    );

    // 3. `--backend=pytest --lf --lfnf=none` selects ONLY the failed test recorded by PyRN.
    let mut lf_cfg = base_run_config(&repo, &cache, &python);
    lf_cfg.last_failed = true;
    lf_cfg.last_failed_no_failures = LastFailedNoFailures::None;
    lf_cfg.extra_pytest_args = vec!["-p".to_owned(), "no:cacheprovider".to_owned()];
    let lf_fail = execute_unified_run(&UnifiedRunOptions {
        run: lf_cfg.clone(),
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(lf_fail.backend, BackendMode::Pytest);
    assert_eq!(lf_fail.report.exit_code, 1, "{:?}", lf_fail.report);
    assert_eq!(
        lf_fail.report.collected_nodeids,
        vec!["test_shared_lf.py::test_beta_flips"]
    );

    // 4. Fix the failing test, re-run `--backend=pytest --lf --lfnf=none` -> passes and clears store.
    fs::remove_file(&flag_file).unwrap();
    let lf_pass = execute_unified_run(&UnifiedRunOptions {
        run: lf_cfg.clone(),
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(lf_pass.report.exit_code, 0, "{:?}", lf_pass.report);
    assert_eq!(lf_pass.report.passed, 1, "{:?}", lf_pass.report);

    // 5. Subsequent `--backend=pytest --lf --lfnf=none` runs 0 tests and exits 0 (`last_failed_none`).
    let lf_empty = execute_unified_run(&UnifiedRunOptions {
        run: lf_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(lf_empty.report.exit_code, 0, "{:?}", lf_empty.report);
    assert_eq!(lf_empty.report.total_collected, 0, "{:?}", lf_empty.report);
    assert_eq!(lf_empty.report.worker_limit_reason, "last_failed_none");
}

#[tokio::test]
async fn native_pytest_forwards_effective_doctest_globs() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ndoctest_glob = *.rst\n").unwrap();
    fs::write(repo.join("test_ok.py"), "def test_ok():\n    assert True\n").unwrap();
    fs::write(repo.join("broken.rst"), "Example:\n\n>>> 1 + 1\n3\n").unwrap();

    for mode in [BackendMode::Auto, BackendMode::Pytest] {
        let out = execute_unified_run(&UnifiedRunOptions {
            run: base_run_config(&repo, &cache, &python),
            backend: Some(mode),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(out.backend, BackendMode::Pytest);
        assert_eq!(out.report.exit_code, 1, "mode={mode:?}: {:?}", out.report);
        assert_eq!(out.report.passed, 1, "mode={mode:?}: {:?}", out.report);
        assert_eq!(out.report.failed, 1, "mode={mode:?}: {:?}", out.report);
        assert!(
            out.report
                .collected_nodeids
                .iter()
                .any(|n| n.contains("broken.rst")),
            "expected broken.rst doctest to be collected ({mode:?}): {:?}",
            out.report.collected_nodeids
        );
    }

    let pass_code = execute_native_pytest_passthrough(&NativePytestPassthroughConfig {
        project_root: repo.clone(),
        cwd: repo,
        python_exe: python,
        config_file: None,
        args: vec!["-q".to_owned()],
        env_overrides: BTreeMap::new(),
        interactive_tty: false,
        pin_rootdir: true,
        last_failed_nodeids: None,
    })
    .await
    .unwrap();
    assert_eq!(
        pass_code, 1,
        "passthrough must also collect failing broken.rst doctest"
    );
}

#[tokio::test]
async fn native_pytest_preserves_last_failed_store_on_implicit_partial_runs() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests/unit")).unwrap();
    fs::create_dir_all(repo.join("tests/integration")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo.join("tests/unit/test_unit.py"),
        "def test_unit_ok():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/integration/test_int.py"),
        "def test_int_fail():\n    assert False\n",
    )
    .unwrap();

    // 1. Record failure in `tests/integration/test_int.py`.
    let initial = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Pyrn),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(initial.report.failed, 1);

    // 2. Passing no-target native run from `tests/unit` subdirectory must NOT wipe integration failure.
    let mut subdir_cfg = base_run_config(&repo, &cache, &python);
    subdir_cfg.env_overrides.insert(
        pyrn_runner::env_fp::INVOCATION_DIR_KEY.to_owned(),
        "tests/unit".to_owned(),
    );
    let sub_out = execute_unified_run(&UnifiedRunOptions {
        run: subdir_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(sub_out.report.exit_code, 0, "{:?}", sub_out.report);
    assert_eq!(sub_out.report.passed, 1, "{:?}", sub_out.report);

    // 3. Passing no-target native run whose scope comes from `pytest.ini` `addopts` must also NOT wipe it.
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\naddopts = tests/unit/test_unit.py\n",
    )
    .unwrap();
    let addopts_out = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(addopts_out.report.exit_code, 0, "{:?}", addopts_out.report);
    assert_eq!(addopts_out.report.passed, 1, "{:?}", addopts_out.report);

    // 4. Reset pytest.ini and verify `--lf --lfnf=none` still reruns `tests/integration/test_int.py::test_int_fail`.
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    let mut lf_cfg = base_run_config(&repo, &cache, &python);
    lf_cfg.last_failed = true;
    lf_cfg.last_failed_no_failures = LastFailedNoFailures::None;
    let lf_out = execute_unified_run(&UnifiedRunOptions {
        run: lf_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(lf_out.report.exit_code, 1, "{:?}", lf_out.report);
    assert_eq!(
        lf_out.report.collected_nodeids,
        vec!["tests/integration/test_int.py::test_int_fail"]
    );
}

#[tokio::test]
async fn native_pytest_passthrough_applies_pyrn_toml_ignores() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests/unit/excluded_dir")).unwrap();
    fs::write(
        repo.join(".pyrn.toml"),
        "ignore = [\"tests/unit/excluded_dir/test_bad.py\"]\nignore_globs = [\"*_ignored.py\", \"tests/*/test_wild_bad.py\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/unit/excluded_dir/test_bad.py"),
        "raise RuntimeError('ignored file must not be imported during passthrough')\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/unit/test_skip_ignored.py"),
        "def test_should_be_ignored():\n    assert False\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/unit/test_wild_bad.py"),
        "raise RuntimeError('wildcard-prefixed ignore_glob must match from nested cwd')\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/unit/test_good.py"),
        "def test_good():\n    assert True\n",
    )
    .unwrap();

    // Both root and nested subdirectory passthrough invocations honor `.pyrn.toml` ignores and
    // wildcard-prefixed `ignore_globs`.
    for (cwd, pin_rootdir) in [(repo.clone(), true), (repo.join("tests/unit"), false)] {
        let code = execute_native_pytest_passthrough(&NativePytestPassthroughConfig {
            project_root: repo.clone(),
            cwd,
            python_exe: python.clone(),
            config_file: None,
            args: vec!["-q".to_owned()],
            env_overrides: BTreeMap::new(),
            interactive_tty: false,
            pin_rootdir,
            last_failed_nodeids: None,
        })
        .await
        .unwrap();
        assert_eq!(code, 0, "pin_rootdir={pin_rootdir}");
    }

    // Structured nested subdirectory invocation also honors wildcard-prefixed `ignore_globs`.
    let mut sub_cfg = base_run_config(&repo, &cache, &python);
    sub_cfg.env_overrides.insert(
        pyrn_runner::env_fp::INVOCATION_DIR_KEY.to_owned(),
        "tests/unit".to_owned(),
    );
    let sub_out = execute_unified_run(&UnifiedRunOptions {
        run: sub_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(sub_out.report.exit_code, 0, "{:?}", sub_out.report);
    assert_eq!(
        sub_out.report.collected_nodeids,
        vec!["tests/unit/test_good.py::test_good"]
    );
}

#[tokio::test]
async fn native_pytest_collection_errors_and_nested_config_nodeids_work_with_lf() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();

    // Part A: Native collection error (ImportError) is prefixed with repo-relative path so
    // `LastFailedStore` retains it for subsequent `--lf --lfnf=none`.
    let repo_a = tmp.path().join("repo_collect_err");
    let cache_a = tmp.path().join("cache_a");
    fs::create_dir_all(repo_a.join("tests")).unwrap();
    fs::write(repo_a.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo_a.join("tests/test_ok.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo_a.join("tests/test_broken_import.py"),
        "import nonexistent_module_for_lf_test\ndef test_never():\n    assert True\n",
    )
    .unwrap();

    let first_err = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo_a, &cache_a, &python),
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(first_err.report.exit_code, 2, "{:?}", first_err.report);
    assert!(
        first_err
            .report
            .collection_errors
            .iter()
            .any(|e| e.starts_with("tests/test_broken_import.py:")),
        "expected file-prefixed collection error, got {:?}",
        first_err.report.collection_errors
    );

    // Fix the import error so the file now collects and runs; `--lf --lfnf=none` MUST select it
    // (and NOT skip it as empty).
    fs::write(
        repo_a.join("tests/test_broken_import.py"),
        "def test_recovered():\n    assert True\n",
    )
    .unwrap();
    let mut lf_a = base_run_config(&repo_a, &cache_a, &python);
    lf_a.last_failed = true;
    lf_a.last_failed_no_failures = LastFailedNoFailures::None;
    let recovered = execute_unified_run(&UnifiedRunOptions {
        run: lf_a,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(recovered.report.exit_code, 0, "{:?}", recovered.report);
    assert_eq!(
        recovered.report.collected_nodeids,
        vec!["tests/test_broken_import.py::test_recovered"]
    );

    // Part B: Nested `-c tests/pytest.ini` (where pytest `config.rootpath` is `repo_b/tests`
    // rather than `project_root`) rebases nodeids to `project_root` so `LastFailedStore` retains
    // the failure and subsequent `--lf --lfnf=none` reruns it.
    let repo_b = tmp.path().join("repo_nested_cfg");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(repo_b.join("tests")).unwrap();
    fs::write(repo_b.join("tests/pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo_b.join("tests/test_good.py"),
        "def test_good():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo_b.join("tests/test_bad.py"),
        "def test_bad():\n    assert False\n",
    )
    .unwrap();

    let mut nested_cfg = base_run_config(&repo_b, &cache_b, &python);
    nested_cfg.config_file = Some(repo_b.join("tests/pytest.ini"));
    let fail_b = execute_unified_run(&UnifiedRunOptions {
        run: nested_cfg.clone(),
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(fail_b.report.exit_code, 1, "{:?}", fail_b.report);
    assert!(
        fail_b
            .report
            .collected_nodeids
            .contains(&"tests/test_bad.py::test_bad".to_owned()),
        "expected project_root-relative nodeid, got {:?}",
        fail_b.report.collected_nodeids
    );

    nested_cfg.last_failed = true;
    nested_cfg.last_failed_no_failures = LastFailedNoFailures::None;
    let lf_b = execute_unified_run(&UnifiedRunOptions {
        run: nested_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(lf_b.report.exit_code, 1, "{:?}", lf_b.report);
    assert_eq!(
        lf_b.report.collected_nodeids,
        vec!["tests/test_bad.py::test_bad"]
    );

    #[cfg(unix)]
    {
        // Reproduces macOS `/var` -> `/private/var` symlink mismatch when `-c` is passed via a
        // symlink alias in `extra_pytest_args` while `project_root` is canonicalized.
        let alias = tmp.path().join("repo_nested_alias");
        std::os::unix::fs::symlink(&repo_b, &alias).unwrap();
        let mut sym_cfg = base_run_config(&repo_b, &cache_b, &python);
        sym_cfg.extra_pytest_args = vec![
            "-c".to_owned(),
            alias
                .join("tests/pytest.ini")
                .to_string_lossy()
                .into_owned(),
        ];
        let sym_out = execute_unified_run(&UnifiedRunOptions {
            run: sym_cfg,
            backend: Some(BackendMode::Pytest),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(sym_out.report.exit_code, 1, "{:?}", sym_out.report);
        assert!(
            sym_out
                .report
                .collected_nodeids
                .contains(&"tests/test_bad.py::test_bad".to_owned()),
            "expected project_root-relative nodeid across symlinked -c, got {:?}",
            sym_out.report.collected_nodeids
        );
    }
}

#[tokio::test]
async fn native_pytest_preserves_repeated_executions_with_keep_duplicates() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo.join("test_repeat.py"),
        r#"from pathlib import Path

def test_fail_then_pass():
    marker = Path("ran_once.flag")
    if not marker.exists():
        marker.write_text("1", encoding="utf-8")
        assert False, "first execution fails"
    assert True
"#,
    )
    .unwrap();

    let mut cfg = base_run_config(&repo, &cache, &python);
    cfg.extra_pytest_args = vec!["--keep-duplicates".to_owned()];
    cfg.targets = vec!["test_repeat.py".to_owned(), "test_repeat.py".to_owned()];

    let out = execute_unified_run(&UnifiedRunOptions {
        run: cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(out.backend, BackendMode::Pytest);
    assert_eq!(out.report.verdict, ExecVerdict::Failed, "{:?}", out.report);
    assert_eq!(out.report.exit_code, 1, "{:?}", out.report);
    assert_eq!(out.report.failed, 1, "{:?}", out.report);
    assert_eq!(out.report.passed, 1, "{:?}", out.report);
    let pairs: Vec<(&str, TestOutcome)> = out
        .report
        .results
        .iter()
        .map(|r| (r.nodeid.as_str(), r.outcome))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("test_repeat.py::test_fail_then_pass", TestOutcome::Failed),
            ("test_repeat.py::test_fail_then_pass", TestOutcome::Passed),
        ],
        "{:?}",
        out.report.results
    );
    assert!(
        out.report.results[0]
            .longrepr
            .as_deref()
            .is_some_and(|s| s.contains("first execution fails")),
        "{:?}",
        out.report.results[0]
    );
    assert!(
        out.report.results[1].longrepr.is_none(),
        "{:?}",
        out.report.results[1]
    );

    // Subsequent `--lf --lfnf=none` must still select the test because execution 1 failed.
    let mut lf_cfg = base_run_config(&repo, &cache, &python);
    lf_cfg.last_failed = true;
    lf_cfg.last_failed_no_failures = LastFailedNoFailures::None;
    let lf_out = execute_unified_run(&UnifiedRunOptions {
        run: lf_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(lf_out.report.exit_code, 0, "{:?}", lf_out.report);
    assert_eq!(
        lf_out.report.collected_nodeids,
        vec!["test_repeat.py::test_fail_then_pass"]
    );
}

#[tokio::test]
async fn native_pytest_sanitizes_explicit_override_ini_addopts_with_cov() {
    let Some(python) = test_python() else {
        return;
    };
    if !python_has_coverage(&python) {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo.join("pkg/__init__.py"),
        "def answer(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_pkg.py"),
        "from pkg import answer\n\ndef test_answer():\n    assert answer(41) == 42\n",
    )
    .unwrap();

    let xml_path = repo.join("cov.xml");
    let mut cfg = base_run_config(&repo, &cache, &python);
    cfg.cov_sysmon = true;
    cfg.cov_source = vec!["pkg".to_owned()];
    cfg.cov_report = vec![format!("xml:{}", xml_path.display())];
    cfg.extra_pytest_args = vec!["-o".to_owned(), "addopts=--cov=pkg -q".to_owned()];
    cfg.env_overrides
        .insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());

    let out = execute_unified_run(&UnifiedRunOptions {
        run: cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(out.backend, BackendMode::Pytest);
    assert_eq!(out.report.exit_code, 0, "{:?}", out.report);
    assert_eq!(out.report.passed, 1, "{:?}", out.report);
    let xml = fs::read_to_string(&xml_path).expect("coverage XML generated");
    assert!(xml.contains("pkg"), "{xml}");

    // Passthrough path also sanitizes explicit `-o addopts=--cov=pkg`.
    let mut pass_env = BTreeMap::new();
    pass_env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    let pass_code = execute_native_pytest_passthrough(&NativePytestPassthroughConfig {
        project_root: repo.clone(),
        cwd: repo,
        python_exe: python,
        config_file: None,
        args: vec![
            "--markers".to_owned(),
            "-o".to_owned(),
            "addopts=--cov=pkg".to_owned(),
        ],
        env_overrides: pass_env,
        interactive_tty: false,
        pin_rootdir: true,
        last_failed_nodeids: None,
    })
    .await
    .unwrap();
    assert_eq!(pass_code, 0);
}

#[tokio::test]
async fn native_pytest_recovers_streamed_results_and_lf_on_mid_run_crash() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo.join("test_crash.py"),
        r#"import os

def test_a_fails():
    if os.environ.get("FIX_FAILURES") == "1":
        assert True
        return
    assert False, "earlier failure"

def test_b_crashes():
    if os.environ.get("FIX_FAILURES") == "1":
        assert True
        return
    os._exit(7)

def test_c_unreached():
    assert True
"#,
    )
    .unwrap();

    // Even with `test_timeout_secs == 0`, `--json`/non-TTY runs still stream live events so
    // an abrupt mid-run `os._exit(7)` recovers prior completed tests and the active crashed node.
    let mut cfg = base_run_config(&repo, &cache, &python);
    cfg.test_timeout_secs = 0;

    let out = execute_unified_run(&UnifiedRunOptions {
        run: cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(out.backend, BackendMode::Pytest);
    assert_eq!(out.report.verdict, ExecVerdict::Failed, "{:?}", out.report);
    assert_eq!(out.report.exit_code, 7, "{:?}", out.report);
    assert_eq!(out.report.failed, 1, "{:?}", out.report);
    assert_eq!(out.report.crashed, 1, "{:?}", out.report);
    assert_eq!(out.report.total_collected, 3, "{:?}", out.report);
    let pairs: Vec<(&str, TestOutcome)> = out
        .report
        .results
        .iter()
        .map(|r| (r.nodeid.as_str(), r.outcome))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("test_crash.py::test_a_fails", TestOutcome::Failed),
            ("test_crash.py::test_b_crashes", TestOutcome::Crashed),
        ],
        "{:?}",
        out.report.results
    );
    assert!(
        out.report.results[0]
            .longrepr
            .as_deref()
            .is_some_and(|s| s.contains("earlier failure")),
        "{:?}",
        out.report.results[0]
    );
    assert!(
        out.report.results[1]
            .longrepr
            .as_deref()
            .is_some_and(|s| s.contains("crashed")),
        "{:?}",
        out.report.results[1]
    );

    // Subsequent `--lf --lfnf=none` must select BOTH the earlier failure and the crashed test,
    // without selecting `test_c_unreached`.
    let mut lf_cfg = base_run_config(&repo, &cache, &python);
    lf_cfg.last_failed = true;
    lf_cfg.last_failed_no_failures = LastFailedNoFailures::None;
    lf_cfg
        .env_overrides
        .insert("FIX_FAILURES".to_owned(), "1".to_owned());
    let lf_out = execute_unified_run(&UnifiedRunOptions {
        run: lf_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(lf_out.report.exit_code, 0, "{:?}", lf_out.report);
    assert_eq!(
        lf_out.report.collected_nodeids,
        vec![
            "test_crash.py::test_a_fails",
            "test_crash.py::test_b_crashes",
        ]
    );
}

#[tokio::test]
async fn native_pytest_preserves_unittest_and_pytest9_subtest_diagnostics() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo.join("tests/test_subtests.py"),
        r#"import unittest

class SubTestCase(unittest.TestCase):
    def test_unittest_subtest_failure(self):
        for i in range(3):
            with self.subTest(i=i):
                self.assertNotEqual(i, 1, "subtest i=1 must fail")

def test_pytest_subtests_fixture(subtests):
    for i in range(3):
        with subtests.test(msg="check", i=i):
            assert i != 2, "native subtest 2 must fail"
"#,
    )
    .unwrap();

    let mut cfg = base_run_config(&repo, &cache, &python);
    cfg.targets = vec!["tests/test_subtests.py".to_owned()];
    let out = execute_unified_run(&UnifiedRunOptions {
        run: cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();

    assert_eq!(out.backend, BackendMode::Pytest);
    assert_eq!(out.report.exit_code, 1, "{:?}", out.report);
    assert_eq!(out.report.failed, 2, "{:?}", out.report);

    let ut = out
        .report
        .results
        .iter()
        .find(|r| r.nodeid.ends_with("test_unittest_subtest_failure"))
        .expect("unittest subtest result");
    assert_eq!(ut.outcome, TestOutcome::Failed, "{ut:?}");
    let ut_lr = ut.longrepr.as_deref().unwrap_or("");
    assert!(
        ut_lr.contains("subtest i=1 must fail") && ut_lr.contains("i=1"),
        "expected unittest subtest context and traceback, got:\n{ut_lr}"
    );

    let pt = out
        .report
        .results
        .iter()
        .find(|r| r.nodeid.ends_with("test_pytest_subtests_fixture"))
        .expect("pytest subtests result");
    assert_eq!(pt.outcome, TestOutcome::Failed, "{pt:?}");
    let pt_lr = pt.longrepr.as_deref().unwrap_or("");
    assert!(
        pt_lr.contains("native subtest 2 must fail")
            && pt_lr.contains("check")
            && pt_lr.contains("i=2"),
        "expected pytest 9 subtests context and traceback, got:\n{pt_lr}"
    );
}

fn write_counting_python_wrapper(
    dir: &std::path::Path,
    real_python: &str,
    log_path: &std::path::Path,
) -> String {
    #[cfg(windows)]
    {
        let shim = dir.join("py_count_shim.cmd");
        fs::write(
            &shim,
            format!(
                "@echo off\r\necho hit>>\"{}\"\r\n\"{real_python}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
                log_path.display()
            ),
        )
        .unwrap();
        shim.to_string_lossy().into_owned()
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let shim = dir.join("py_count_shim.sh");
        fs::write(
            &shim,
            format!(
                "#!/bin/sh\necho hit >> \"{}\"\nexec \"{real_python}\" \"$@\"\n",
                log_path.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
        shim.to_string_lossy().into_owned()
    }
}

fn write_failing_python_wrapper(dir: &std::path::Path) -> String {
    #[cfg(windows)]
    {
        let shim = dir.join("py_broken_shim.cmd");
        fs::write(&shim, "@echo off\r\nexit /b 1\r\n").unwrap();
        shim.to_string_lossy().into_owned()
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let shim = dir.join("py_broken_shim.sh");
        fs::write(&shim, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
        shim.to_string_lossy().into_owned()
    }
}

#[tokio::test]
async fn auto_native_pytest_enforces_runtime_floor_before_collection_and_spawns_once() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let log_path = tmp.path().join("python_invocations.log");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo.join("conftest.py"),
        "from pathlib import Path\nPath('conftest_loaded').touch()\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_control.py"),
        "from pathlib import Path\nPath('collected').touch()\ndef test_pass():\n    assert True\n",
    )
    .unwrap();

    let counting_py = write_counting_python_wrapper(tmp.path(), &python, &log_path);

    // 1. Supported tiny `--backend=auto` run spawns exactly ONE Python invocation.
    let ok_out = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &counting_py),
        backend: Some(BackendMode::Auto),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(ok_out.backend, BackendMode::Pytest);
    assert_eq!(ok_out.report.worker_limit_reason, "auto_native_pytest");
    assert_eq!((ok_out.report.exit_code, ok_out.report.passed), (0, 1));
    let count = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    assert_eq!(
        count, 1,
        "expected exactly 1 Python invocation, got {count}"
    );

    let reset_markers = || {
        let _ = fs::remove_file(repo.join("collected"));
        let _ = fs::remove_file(repo.join("conftest_loaded"));
        let _ = fs::remove_file(&log_path);
    };

    // 2. Unsupported pytest version (8.3.5) fails with UnsupportedRuntime before collection
    //    using only 1 Python invocation, while explicit `--backend=pytest` stays exempt.
    reset_markers();
    let old_pytest_dir = tmp.path().join("old_pytest_env");
    fs::create_dir_all(&old_pytest_dir).unwrap();
    fs::write(
        old_pytest_dir.join("sitecustomize.py"),
        "import pytest\npytest.__version__ = '8.3.5'\n",
    )
    .unwrap();

    let mut old_auto_cfg = base_run_config(&repo, &cache, &counting_py);
    old_auto_cfg.env_overrides.insert(
        "PYTHONPATH".to_owned(),
        old_pytest_dir.to_string_lossy().into_owned(),
    );
    let old_err = execute_unified_run(&UnifiedRunOptions {
        run: old_auto_cfg,
        backend: Some(BackendMode::Auto),
        ..Default::default()
    })
    .await
    .expect_err("pytest 8.3.5 must fail under BackendMode::Auto");
    assert!(
        old_err.is::<pyrn_runner::diagnostics::UnsupportedRuntime>(),
        "expected UnsupportedRuntime, got: {old_err:#}"
    );
    let old_msg = old_err.to_string();
    assert!(
        old_msg.contains("Python >= 3.12")
            && old_msg.contains("pytest >= 8.4")
            && old_msg.contains("pytest 8.3.5")
            && old_msg.contains("pip install"),
        "unexpected error message: {old_msg}"
    );
    assert!(!repo.join("collected").exists(), "test file was imported");
    assert!(
        !repo.join("conftest_loaded").exists(),
        "conftest.py was imported"
    );
    let count = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    assert_eq!(
        count, 1,
        "expected 1 invocation on floor failure, got {count}"
    );

    // Explicit `--backend=pytest` stays free of PyRN's worker runtime floor.
    let mut old_explicit_cfg = base_run_config(&repo, &cache, &counting_py);
    old_explicit_cfg.env_overrides.insert(
        "PYTHONPATH".to_owned(),
        old_pytest_dir.to_string_lossy().into_owned(),
    );
    let explicit_ok = execute_unified_run(&UnifiedRunOptions {
        run: old_explicit_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(explicit_ok.backend, BackendMode::Pytest);
    assert_eq!(
        (explicit_ok.report.exit_code, explicit_ok.report.passed),
        (0, 1)
    );

    // 3. Pre-release pytest version string (e.g. `9.0.0rc1`) satisfies `>= 8.4`.
    reset_markers();
    let prerelease_dir = tmp.path().join("prerelease_pytest_env");
    fs::create_dir_all(&prerelease_dir).unwrap();
    fs::write(
        prerelease_dir.join("sitecustomize.py"),
        "import pytest\npytest.__version__ = '9.0.0rc1'\n",
    )
    .unwrap();
    let mut pre_cfg = base_run_config(&repo, &cache, &counting_py);
    pre_cfg.env_overrides.insert(
        "PYTHONPATH".to_owned(),
        prerelease_dir.to_string_lossy().into_owned(),
    );
    let pre_out = execute_unified_run(&UnifiedRunOptions {
        run: pre_cfg,
        backend: Some(BackendMode::Auto),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(pre_out.backend, BackendMode::Pytest);
    assert_eq!((pre_out.report.exit_code, pre_out.report.passed), (0, 1));

    // 4. Missing `pytest` package (`ImportError`) fails cleanly with UnsupportedRuntime and zero collection.
    reset_markers();
    let missing_pytest_dir = tmp.path().join("missing_pytest_env");
    fs::create_dir_all(&missing_pytest_dir).unwrap();
    fs::write(
        missing_pytest_dir.join("pytest.py"),
        "raise ModuleNotFoundError(\"No module named 'pytest'\")\n",
    )
    .unwrap();
    let mut missing_cfg = base_run_config(&repo, &cache, &counting_py);
    missing_cfg.env_overrides.insert(
        "PYTHONPATH".to_owned(),
        missing_pytest_dir.to_string_lossy().into_owned(),
    );
    let missing_err = execute_unified_run(&UnifiedRunOptions {
        run: missing_cfg,
        backend: Some(BackendMode::Auto),
        ..Default::default()
    })
    .await
    .expect_err("missing pytest must fail under BackendMode::Auto");
    assert!(
        missing_err.is::<pyrn_runner::diagnostics::UnsupportedRuntime>(),
        "expected UnsupportedRuntime, got: {missing_err:#}"
    );
    assert!(
        missing_err.to_string().contains("pytest unavailable"),
        "{missing_err}"
    );
    assert!(!repo.join("collected").exists());
    assert!(!repo.join("conftest_loaded").exists());

    // 5. Broken / unexecutable Python binaries fail cleanly with UnsupportedRuntime.
    reset_markers();
    let nonexistent_py = tmp
        .path()
        .join("no_such_python_binary_589")
        .to_string_lossy()
        .into_owned();
    let broken_shim = write_failing_python_wrapper(tmp.path());
    for bad_py in [nonexistent_py, broken_shim] {
        let bad_err = execute_unified_run(&UnifiedRunOptions {
            run: base_run_config(&repo, &cache, &bad_py),
            backend: Some(BackendMode::Auto),
            ..Default::default()
        })
        .await
        .expect_err("broken Python must fail under BackendMode::Auto");
        assert!(
            bad_err.is::<pyrn_runner::diagnostics::UnsupportedRuntime>(),
            "bad_py={bad_py}: expected UnsupportedRuntime, got: {bad_err:#}"
        );
        assert!(
            bad_err.to_string().contains("Python unavailable"),
            "bad_py={bad_py}: {bad_err}"
        );
        assert!(!repo.join("collected").exists());
        assert!(!repo.join("conftest_loaded").exists());
    }
}

#[tokio::test]
async fn auto_native_pytest_preserves_existing_coverage_on_unsupported_runtime() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo.join("pkg/__init__.py"),
        "def inc(n: int) -> int:\n    return n + 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_cov_guard.py"),
        "from pkg import inc\n\ndef test_inc():\n    assert inc(1) == 2\n",
    )
    .unwrap();

    let existing_cov = tmp.path().join("existing.coverage");
    let sentinel = b"existing-coverage-sentinel";
    fs::write(&existing_cov, sentinel).unwrap();

    // 1. Unsupported pytest version must preserve pre-existing coverage data.
    let old_pytest_dir = tmp.path().join("old_pytest_cov");
    fs::create_dir_all(&old_pytest_dir).unwrap();
    fs::write(
        old_pytest_dir.join("sitecustomize.py"),
        "import pytest\npytest.__version__ = '8.3.5'\n",
    )
    .unwrap();

    let mut old_cfg = base_run_config(&repo, &cache, &python);
    old_cfg.cov_sysmon = true;
    old_cfg.cov_out = Some(existing_cov.clone());
    old_cfg.cov_source = vec!["pkg".to_owned()];
    old_cfg.env_overrides.insert(
        "PYTHONPATH".to_owned(),
        old_pytest_dir.to_string_lossy().into_owned(),
    );
    let err = execute_unified_run(&UnifiedRunOptions {
        run: old_cfg,
        backend: Some(BackendMode::Auto),
        ..Default::default()
    })
    .await
    .expect_err("pytest 8.3.5 must fail under BackendMode::Auto");
    assert!(err.is::<pyrn_runner::diagnostics::UnsupportedRuntime>());
    assert_eq!(
        fs::read(&existing_cov).unwrap(),
        sentinel,
        "rejected auto run must preserve pre-existing coverage file"
    );

    // 2. Unexecutable Python binary must neither erase existing coverage nor create new parent dirs.
    let uncreated_parent = tmp.path().join("never_created_cov_dir");
    let mut bad_py_cfg = base_run_config(
        &repo,
        &cache,
        &tmp.path().join("no_such_python_cov_589").to_string_lossy(),
    );
    bad_py_cfg.cov_sysmon = true;
    bad_py_cfg.cov_out = Some(uncreated_parent.join(".coverage"));
    let bad_err = execute_unified_run(&UnifiedRunOptions {
        run: bad_py_cfg,
        backend: Some(BackendMode::Auto),
        ..Default::default()
    })
    .await
    .expect_err("missing Python must fail under BackendMode::Auto");
    assert!(bad_err.is::<pyrn_runner::diagnostics::UnsupportedRuntime>());
    assert!(
        !uncreated_parent.exists(),
        "rejected startup must not create coverage parent directory"
    );
    assert_eq!(fs::read(&existing_cov).unwrap(), sentinel);

    // 3. Supported run replaces the sentinel file with fresh coverage data.
    if python_has_coverage(&python) {
        let mut ok_cfg = base_run_config(&repo, &cache, &python);
        ok_cfg.cov_sysmon = true;
        ok_cfg.cov_out = Some(existing_cov.clone());
        ok_cfg.cov_source = vec!["pkg".to_owned()];
        let ok_out = execute_unified_run(&UnifiedRunOptions {
            run: ok_cfg,
            backend: Some(BackendMode::Auto),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(ok_out.backend, BackendMode::Pytest);
        assert_eq!((ok_out.report.exit_code, ok_out.report.passed), (0, 1));
        let fresh = fs::read(&existing_cov).unwrap();
        assert_ne!(fresh, sentinel, "supported run must replace stale coverage");
        assert!(
            fresh.starts_with(b"SQLite format 3\0"),
            "expected valid coverage SQLite database"
        );
    }
}

#[tokio::test]
async fn auto_backend_bypasses_worker_pool_on_confirmed_static_single_unit_collapse() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let log_file = repo.join("pkg_events.log");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("tests/__init__.py"), "").unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        r#"import pathlib
import pytest

LOG = pathlib.Path(__file__).resolve().parents[1] / "pkg_events.log"

@pytest.fixture(scope="package", autouse=True)
def shared_pkg():
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write("setup\n")
    yield "ok"
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write("teardown\n")
"#,
    )
    .unwrap();
    for i in 0..4 {
        fs::write(
            repo.join(format!("tests/test_{i}.py")),
            format!("def test_{i}(shared_pkg): assert shared_pkg == 'ok'\n"),
        )
        .unwrap();
    }

    // 1. Confirmed static single-unit collapse (4 files > AUTO_TINY_MAX_TEST_FILES) in Auto
    // mode routes directly to native pytest without starting a PyRN worker pool.
    let auto_out = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(auto_out.backend, BackendMode::Pytest);
    assert_eq!(auto_out.report.mode, "pytest");
    assert_eq!(
        auto_out.report.worker_limit_reason,
        "auto_single_unit_pytest"
    );
    assert_eq!(
        (auto_out.report.exit_code, auto_out.report.passed),
        (0, 4),
        "{:?}",
        auto_out.report
    );
    assert_eq!(
        fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        vec!["setup", "teardown"]
    );

    // 2. Explicit `--backend=pyrn`, `--cache`, `--collect-only`, and `-w 2` stay on PyRN.
    let explicit_pyrn = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Pyrn),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(explicit_pyrn.backend, BackendMode::Pyrn);
    assert_eq!(explicit_pyrn.report.mode, "cold");
    assert_eq!(explicit_pyrn.report.passed, 4);

    let cached_out = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        cache: true,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(cached_out.backend, BackendMode::Pyrn);
    assert_ne!(cached_out.report.mode, "pytest");
    assert_eq!(cached_out.report.passed, 4);

    let mut collect_cfg = base_run_config(&repo, &cache, &python);
    collect_cfg.collect_only = true;
    let collect_out = execute_unified_run(&UnifiedRunOptions {
        run: collect_cfg,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(collect_out.backend, BackendMode::Pyrn);
    assert_eq!(collect_out.report.mode, "cold");

    let mut parallel_cfg = base_run_config(&repo, &cache, &python);
    parallel_cfg.workers = Some(2);
    let parallel_out = execute_unified_run(&UnifiedRunOptions {
        run: parallel_cfg,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(parallel_out.backend, BackendMode::Pyrn);
    assert_eq!(parallel_out.report.mode, "cold");

    // 3. Uncertain conftest grouping (needs_check == true) must NOT bypass to native pytest:
    // PyRN verifies at worker startup, ungroups the 4 files, and executes them as 4 units.
    fs::write(
        repo.join("tests/conftest.py"),
        "def build(): return 1\nVALUE = build()\n",
    )
    .unwrap();
    for i in 0..4 {
        fs::write(
            repo.join(format!("tests/test_{i}.py")),
            format!("def test_{i}(): assert True\n"),
        )
        .unwrap();
    }
    let uncertain_out = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(uncertain_out.backend, BackendMode::Pyrn);
    assert_eq!(uncertain_out.report.mode, "cold");
    assert_eq!(uncertain_out.report.passed, 4);
    let schedule = uncertain_out.report.schedule_diagnostics.as_ref().unwrap();
    assert_eq!(schedule.package_grouped_files, 0, "{schedule:?}");
    assert_eq!(schedule.scheduled_units, 4, "{schedule:?}");
}

#[tokio::test]
async fn explicit_pytest_backend_preserves_xdist_flags_while_auto_strips_them() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    // Register xdist-shaped CLI options in conftest so this test works even without pytest-xdist.
    fs::write(
        repo.join("conftest.py"),
        r#"def pytest_addoption(parser):
    group = parser.getgroup('xdist')
    group._addoption('-n', '--numprocesses', action='store', default=None, dest='numprocesses')
    group.addoption('--dist', action='store', default='no', dest='dist')
    group.addoption('--worksteal', action='store_true', default=False, dest='worksteal')
"#,
    )
    .unwrap();
    fs::write(
        repo.join("test_opts.py"),
        r#"import json
import os

def test_record_opts(request):
    out = os.environ['OPTS_OUT']
    data = {
        'n': request.config.getoption('numprocesses'),
        'dist': request.config.getoption('dist'),
        'worksteal': request.config.getoption('worksteal'),
    }
    with open(out, 'w', encoding='utf-8') as fh:
        json.dump(data, fh)
"#,
    )
    .unwrap();

    // 1. pytest.ini addopts with xdist + PyRN-managed --cov/--junitxml flags.
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\naddopts = -n 4 --dist=loadscope --worksteal --cov=pkg --junitxml=out.xml\n",
    )
    .unwrap();

    let explicit_out_file = tmp.path().join("explicit_ini.json");
    let mut explicit_cfg = base_run_config(&repo, &cache, &python);
    explicit_cfg.env_overrides.insert(
        "OPTS_OUT".to_owned(),
        explicit_out_file.to_string_lossy().into_owned(),
    );
    let explicit = execute_unified_run(&UnifiedRunOptions {
        run: explicit_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(explicit.backend, BackendMode::Pytest);
    assert_eq!(
        (explicit.report.exit_code, explicit.report.passed),
        (0, 1),
        "{:?}",
        explicit.report
    );
    let got_explicit: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&explicit_out_file).unwrap()).unwrap();
    assert_eq!(got_explicit["n"], "4");
    assert_eq!(got_explicit["dist"], "loadscope");
    assert_eq!(got_explicit["worksteal"], true);

    let auto_out_file = tmp.path().join("auto_ini.json");
    let mut auto_cfg = base_run_config(&repo, &cache, &python);
    auto_cfg.env_overrides.insert(
        "OPTS_OUT".to_owned(),
        auto_out_file.to_string_lossy().into_owned(),
    );
    let auto = execute_unified_run(&UnifiedRunOptions {
        run: auto_cfg,
        backend: Some(BackendMode::Auto),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(auto.backend, BackendMode::Pytest);
    assert_eq!((auto.report.exit_code, auto.report.passed), (0, 1));
    let got_auto: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&auto_out_file).unwrap()).unwrap();
    assert!(got_auto["n"].is_null(), "{got_auto}");
    assert_eq!(got_auto["dist"], "no");
    assert_eq!(got_auto["worksteal"], false);

    // 2. PYTEST_ADDOPTS and `-o addopts=...` preserve xdist under explicit `--backend=pytest`.
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    let env_out_file = tmp.path().join("explicit_env.json");
    let mut env_cfg = base_run_config(&repo, &cache, &python);
    env_cfg.env_overrides.insert(
        "PYTEST_ADDOPTS".to_owned(),
        "-n auto --dist=loadfile --cov=pkg".to_owned(),
    );
    env_cfg.env_overrides.insert(
        "OPTS_OUT".to_owned(),
        env_out_file.to_string_lossy().into_owned(),
    );
    let explicit_env = execute_unified_run(&UnifiedRunOptions {
        run: env_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        (explicit_env.report.exit_code, explicit_env.report.passed),
        (0, 1)
    );
    let got_env: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&env_out_file).unwrap()).unwrap();
    assert_eq!(got_env["n"], "auto");
    assert_eq!(got_env["dist"], "loadfile");

    let ov_out_file = tmp.path().join("explicit_override.json");
    let mut ov_cfg = base_run_config(&repo, &cache, &python);
    ov_cfg.extra_pytest_args = vec!["-o".to_owned(), "addopts=-n 3 --cov=pkg".to_owned()];
    ov_cfg.env_overrides.insert(
        "OPTS_OUT".to_owned(),
        ov_out_file.to_string_lossy().into_owned(),
    );
    let explicit_ov = execute_unified_run(&UnifiedRunOptions {
        run: ov_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        (explicit_ov.report.exit_code, explicit_ov.report.passed),
        (0, 1)
    );
    let got_ov: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&ov_out_file).unwrap()).unwrap();
    assert_eq!(got_ov["n"], "3");
}

#[tokio::test]
async fn native_pytest_reporter_handles_simulated_xdist_controller_and_workerinput_guard() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();

    // 1. Simulated xdist controller session: duplicate node_collection_finished across 2 workers,
    //    duplicate failed collectreport, interleaved gw0/gw1 reports for the same nodeid, and a
    //    worker crash report (`when="???"`).
    let ctrl_repo = tmp.path().join("ctrl_repo");
    let ctrl_cache = tmp.path().join("ctrl_cache");
    fs::create_dir_all(&ctrl_repo).unwrap();
    fs::write(ctrl_repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        ctrl_repo.join("conftest.py"),
        r#"import types
import pytest

class _FakeXdistHooks:
    @pytest.hookspec
    def pytest_xdist_node_collection_finished(self, node, ids):
        pass

    @pytest.hookspec
    def pytest_testnodedown(self, node, error):
        pass

def pytest_configure(config):
    config.pluginmanager.add_hookspecs(_FakeXdistHooks)

def pytest_collection(session):
    return True

def pytest_runtestloop(session):
    hook = session.config.hook
    gw0 = types.SimpleNamespace(
        gateway=types.SimpleNamespace(id='gw0'),
        workerinfo={'id': 'gw0', 'version_info': (3, 12, 0), 'sysplatform': 'test', 'executable': 'python'},
    )
    gw1 = types.SimpleNamespace(
        gateway=types.SimpleNamespace(id='gw1'),
        workerinfo={'id': 'gw1', 'version_info': (3, 12, 0), 'sysplatform': 'test', 'executable': 'python'},
    )
    ids = ['test_sim.py::test_each', 'test_sim.py::test_crash', 'test_sim.py::test_presetup_crash']
    hook.pytest_xdist_node_collection_finished(node=gw0, ids=ids)
    hook.pytest_xdist_node_collection_finished(node=gw1, ids=ids)
    session.testscollected = len(ids)
    for _ in (gw0, gw1):
        crep = pytest.CollectReport('test_broken.py', 'failed', 'ImportError: boom', [])
        hook.pytest_collectreport(report=crep)
    loc = ('test_sim.py', 1, 'test_each')
    hook.pytest_runtest_logstart(nodeid='test_sim.py::test_each', location=loc)
    hook.pytest_runtest_logstart(nodeid='test_sim.py::test_each', location=loc)
    for wid_node, when in [
        (gw0, 'setup'),
        (gw1, 'setup'),
        (gw0, 'call'),
        (gw1, 'call'),
        (gw0, 'teardown'),
    ]:
        rep = pytest.TestReport('test_sim.py::test_each', loc, {}, 'passed', None, when)
        rep.node = wid_node
        hook.pytest_runtest_logreport(report=rep)
    hook.pytest_runtest_logfinish(nodeid='test_sim.py::test_each', location=loc)
    rep = pytest.TestReport('test_sim.py::test_each', loc, {}, 'passed', None, 'teardown')
    rep.node = gw1
    hook.pytest_runtest_logreport(report=rep)
    hook.pytest_runtest_logfinish(nodeid='test_sim.py::test_each', location=loc)
    crash_loc = ('test_sim.py', 2, 'test_crash')
    hook.pytest_runtest_logstart(nodeid='test_sim.py::test_crash', location=crash_loc)
    for when in ('setup', 'call'):
        rep = pytest.TestReport('test_sim.py::test_crash', crash_loc, {}, 'passed', None, when)
        rep.node = gw0
        hook.pytest_runtest_logreport(report=rep)
    hook.pytest_testnodedown(node=gw0, error='worker crashed in teardown')
    crash = pytest.TestReport(
        'test_sim.py::test_crash',
        ('test_sim.py', None, 'test_sim.py'),
        {},
        'failed',
        "worker 'gw0' crashed",
        '???',
    )
    hook.pytest_runtest_logreport(report=crash)
    # --dist=each pre-setup crash: gw1 has pending passing setup+call while gw0 crashes before
    # emitting any setup report; gw0's crash must stay separate from gw1's passing result.
    pre_loc = ('test_sim.py', 3, 'test_presetup_crash')
    hook.pytest_runtest_logstart(nodeid='test_sim.py::test_presetup_crash', location=pre_loc)
    hook.pytest_runtest_logstart(nodeid='test_sim.py::test_presetup_crash', location=pre_loc)
    for when in ('setup', 'call'):
        rep = pytest.TestReport('test_sim.py::test_presetup_crash', pre_loc, {}, 'passed', None, when)
        rep.node = gw1
        hook.pytest_runtest_logreport(report=rep)
    hook.pytest_testnodedown(node=gw0, error='worker crashed in setup')
    pre_crash = pytest.TestReport(
        'test_sim.py::test_presetup_crash',
        ('test_sim.py', None, 'test_sim.py'),
        {},
        'failed',
        'worker crashed before setup',
        '???',
    )
    hook.pytest_runtest_logreport(report=pre_crash)
    rep = pytest.TestReport('test_sim.py::test_presetup_crash', pre_loc, {}, 'passed', None, 'teardown')
    rep.node = gw1
    hook.pytest_runtest_logreport(report=rep)
    hook.pytest_runtest_logfinish(nodeid='test_sim.py::test_presetup_crash', location=pre_loc)
    session.testsfailed = 2
    return True
"#,
    )
    .unwrap();
    fs::write(
        ctrl_repo.join("test_sim.py"),
        "def test_placeholder(): pass\n",
    )
    .unwrap();

    let ctrl_out = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&ctrl_repo, &ctrl_cache, &python),
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        ctrl_out.report.collected_nodeids,
        vec![
            "test_sim.py::test_each",
            "test_sim.py::test_crash",
            "test_sim.py::test_presetup_crash",
        ],
        "{:?}",
        ctrl_out.report
    );
    assert_eq!(
        ctrl_out.report.collection_errors.len(),
        1,
        "duplicate worker collectreport must be deduplicated: {:?}",
        ctrl_out.report.collection_errors
    );
    assert_eq!(ctrl_out.report.passed, 3, "{:?}", ctrl_out.report.results);
    assert_eq!(ctrl_out.report.crashed, 2, "{:?}", ctrl_out.report.results);
    assert_eq!(
        ctrl_out.report.results.len(),
        5,
        "teardown crash aggregates into one crash while pre-setup crash stays separate from healthy worker: {:?}",
        ctrl_out.report.results
    );
    assert!(ctrl_out.report.results.iter().any(|r| {
        r.nodeid == "test_sim.py::test_presetup_crash" && r.outcome == TestOutcome::Passed
    }));
    assert!(ctrl_out.report.results.iter().any(|r| {
        r.nodeid == "test_sim.py::test_presetup_crash" && r.outcome == TestOutcome::Crashed
    }));
    assert!(ctrl_out.report.results.iter().any(|r| {
        r.nodeid == "test_sim.py::test_crash"
            && r.outcome == TestOutcome::Crashed
            && r.longrepr
                .as_deref()
                .is_some_and(|m| m.contains("worker 'gw0' crashed"))
    }));

    // 2. Worker guard: when `config.workerinput` is present, `_PyrnNativePlugin` must stay inert
    //    and avoid emitting test records or writing competing report JSON files.
    let worker_repo = tmp.path().join("worker_repo");
    let worker_cache = tmp.path().join("worker_cache");
    fs::create_dir_all(&worker_repo).unwrap();
    fs::write(
        worker_repo.join("pytest.ini"),
        "[pytest]\naddopts = --strict-markers\n",
    )
    .unwrap();
    fs::write(
        worker_repo.join("conftest.py"),
        r#"import pytest

@pytest.hookimpl(tryfirst=True)
def pytest_configure(config):
    config.workerinput = {'workerid': 'gw0'}
"#,
    )
    .unwrap();
    fs::write(
        worker_repo.join("test_w.py"),
        "import pytest\n\n@pytest.mark.no_cache\ndef test_ok(): assert True\n",
    )
    .unwrap();

    let worker_out = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&worker_repo, &worker_cache, &python),
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(
        !worker_out
            .report
            .collection_errors
            .iter()
            .any(|e| e.contains("no_cache")),
        "worker config must still register no_cache under --strict-markers: {:?}",
        worker_out.report.collection_errors
    );
    assert_eq!(
        worker_out.report.passed, 0,
        "xdist worker must not record or write competing report records: {:?}",
        worker_out.report
    );
    assert!(
        worker_out.report.results.is_empty(),
        "xdist worker must not emit TestFinished records: {:?}",
        worker_out.report.results
    );
}

#[tokio::test]
async fn explicit_pytest_backend_executes_real_pytest_xdist_and_merges_coverage() {
    let Some(python) = test_python() else {
        return;
    };
    if !python_has_xdist(&python) {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = -n 2 --dist=loadscope\n",
    )
    .unwrap();
    fs::write(repo.join("pkg/__init__.py"), "").unwrap();
    fs::write(repo.join("pkg/boot.py"), "BOOT_VALUE = 40 + 2\n").unwrap();
    fs::write(repo.join("conftest.py"), "import pkg.boot\n").unwrap();
    fs::write(
        repo.join("pkg/alpha.py"),
        "def double(x: int) -> int:\n    return x * 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("pkg/beta.py"),
        "def triple(x: int) -> int:\n    return x * 3\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_alpha.py"),
        r#"import os
import warnings
import pytest
from pkg.alpha import double

def test_alpha_ok():
    assert os.environ.get('PYTEST_XDIST_WORKER', '').startswith('gw')
    warnings.warn('xdist alpha warning', UserWarning)
    assert double(3) == 6

@pytest.mark.skip(reason='intentional skip')
def test_alpha_skip():
    pass
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_beta.py"),
        r#"import os
from pkg.beta import triple

def test_beta_ok():
    assert os.environ.get('PYTEST_XDIST_WORKER', '').startswith('gw')
    assert triple(4) == 12
"#,
    )
    .unwrap();

    // 1. Explicit `--backend=pytest` honors `addopts = -n 2 --dist=loadscope` and merges worker coverage.
    let xml_path = repo.join("xdist-cov.xml");
    let mut xdist_cfg = base_run_config(&repo, &cache, &python);
    xdist_cfg.extra_pytest_args = vec!["-p".to_owned(), "xdist".to_owned()];
    if python_has_coverage(&python) {
        xdist_cfg.cov_sysmon = true;
        xdist_cfg.cov_source = vec!["pkg".to_owned()];
        xdist_cfg.cov_report = vec![format!("xml:{}", xml_path.display())];
    }
    let out = execute_unified_run(&UnifiedRunOptions {
        run: xdist_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(out.backend, BackendMode::Pytest);
    assert_eq!(out.report.exit_code, 0, "{:?}", out.report);
    assert_eq!(
        out.report.total_collected, 3,
        "{:?}",
        out.report.collected_nodeids
    );
    assert_eq!(out.report.passed, 2);
    assert_eq!(out.report.skipped, 1);
    assert_eq!(out.report.failed, 0);
    assert!(
        out.report
            .warnings
            .iter()
            .any(|w| w.message.contains("xdist alpha warning")),
        "{:?}",
        out.report.warnings
    );
    if python_has_coverage(&python) {
        assert!(out.report.coverage_file.is_some(), "{:?}", out.report);
        let xml = fs::read_to_string(&xml_path).expect("xdist coverage XML generated");
        assert!(xml.contains("alpha.py"), "{xml}");
        assert!(xml.contains("beta.py"), "{xml}");
        assert!(
            xml.contains("boot.py"),
            "conftest import must be covered: {xml}"
        );
        assert!(
            xml.contains("filename=\"pkg/boot.py\"")
                && xml.contains("lines-valid=\"5\" lines-covered=\"5\""),
            "conftest import-time statements must execute under worker coverage: {xml}"
        );
        assert!(xml.contains("hits=\"1\""), "{xml}");
    }

    // 2. Empty selection under xdist honors empty_exit_code (5 vs 0) without pre-collection errors.
    let mut empty_cfg = base_run_config(&repo, &cache, &python);
    empty_cfg.keyword = Some("does_not_match_anything".to_owned());
    empty_cfg.extra_pytest_args = vec!["-p".to_owned(), "xdist".to_owned()];
    let empty_opts = UnifiedRunOptions {
        run: empty_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    };
    let empty_out = execute_unified_run_with_empty_exit_code(&empty_opts, None, 5)
        .await
        .unwrap();
    assert_eq!(empty_out.report.exit_code, 5, "{:?}", empty_out.report);
    assert!(
        empty_out.report.collection_errors.is_empty(),
        "{:?}",
        empty_out.report.collection_errors
    );
    let empty_allowed = execute_unified_run_with_empty_exit_code(&empty_opts, None, 0)
        .await
        .unwrap();
    assert_eq!(
        empty_allowed.report.exit_code, 0,
        "{:?}",
        empty_allowed.report
    );

    // 3. `--dist=each` executes each test on every worker without dropping concurrent reports.
    let mut each_cfg = base_run_config(&repo, &cache, &python);
    each_cfg.targets = vec!["tests/test_beta.py".to_owned()];
    each_cfg.extra_pytest_args = vec![
        "-p".to_owned(),
        "xdist".to_owned(),
        "--dist=each".to_owned(),
    ];
    let each_out = execute_unified_run(&UnifiedRunOptions {
        run: each_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(each_out.report.exit_code, 0, "{:?}", each_out.report);
    assert_eq!(each_out.report.passed, 2, "{:?}", each_out.report.results);

    // 4. `--strict-markers` + `@pytest.mark.no_cache` + `-n 2` succeeds cleanly in xdist workers
    //    even without coverage enabled.
    let strict_repo = tmp.path().join("strict_xdist_repo");
    fs::create_dir_all(strict_repo.join("tests")).unwrap();
    fs::write(
        strict_repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = -n 2 --strict-markers\n",
    )
    .unwrap();
    fs::write(
        strict_repo.join("tests/test_strict_no_cache.py"),
        r#"import os
import pytest

@pytest.mark.no_cache
def test_strict_marked_in_xdist():
    assert os.environ.get('PYTEST_XDIST_WORKER', '').startswith('gw')
"#,
    )
    .unwrap();
    let mut strict_cfg = base_run_config(&strict_repo, &cache, &python);
    strict_cfg.extra_pytest_args = vec!["-p".to_owned(), "xdist".to_owned()];
    let strict_out = execute_unified_run(&UnifiedRunOptions {
        run: strict_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(strict_out.report.exit_code, 0, "{:?}", strict_out.report);
    assert_eq!(strict_out.report.passed, 1, "{:?}", strict_out.report);
    assert!(
        strict_out.report.collection_errors.is_empty(),
        "{:?}",
        strict_out.report.collection_errors
    );

    // 5. Explicit `--backend=pytest --lf` with `addopts = -n 2` filters collection inside xdist
    //    workers so only previously failed tests execute.
    let lf_repo = tmp.path().join("lf_xdist_repo");
    let lf_cache = tmp.path().join("lf_xdist_cache");
    fs::create_dir_all(lf_repo.join("tests")).unwrap();
    fs::write(
        lf_repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = -n 2\n",
    )
    .unwrap();
    fs::write(
        lf_repo.join("tests/test_lf_xdist.py"),
        r#"import os

def test_pass_never_rerun_under_lf():
    assert os.environ.get('PYTEST_XDIST_WORKER', '').startswith('gw')
    assert os.environ.get('FAIL_IF_RERUN') != '1'

def test_flaky_target():
    assert os.environ.get('PYTEST_XDIST_WORKER', '').startswith('gw')
    assert os.environ.get('FIX_TARGET') == '1'
"#,
    )
    .unwrap();
    let mut seed_cfg = base_run_config(&lf_repo, &lf_cache, &python);
    seed_cfg.extra_pytest_args = vec!["-p".to_owned(), "xdist".to_owned()];
    let seed_out = execute_unified_run(&UnifiedRunOptions {
        run: seed_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(seed_out.report.exit_code, 1, "{:?}", seed_out.report);
    assert_eq!(
        (seed_out.report.passed, seed_out.report.failed),
        (1, 1),
        "{:?}",
        seed_out.report.results
    );

    let mut lf_cfg = base_run_config(&lf_repo, &lf_cache, &python);
    lf_cfg.last_failed = true;
    lf_cfg.extra_pytest_args = vec!["-p".to_owned(), "xdist".to_owned()];
    lf_cfg
        .env_overrides
        .insert("FAIL_IF_RERUN".to_owned(), "1".to_owned());
    lf_cfg
        .env_overrides
        .insert("FIX_TARGET".to_owned(), "1".to_owned());
    let lf_out = execute_unified_run(&UnifiedRunOptions {
        run: lf_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(lf_out.report.exit_code, 0, "{:?}", lf_out.report);
    assert_eq!(
        lf_out.report.collected_nodeids,
        vec!["tests/test_lf_xdist.py::test_flaky_target"]
    );
    assert_eq!(
        (lf_out.report.passed, lf_out.report.failed),
        (1, 0),
        "{:?}",
        lf_out.report.results
    );

    // 6. Real xdist worker crash during teardown after a passing call aggregates into one crashed
    //    result rather than emitting both a pass and a crash.
    let crash_repo = tmp.path().join("crash_xdist_repo");
    let crash_cache = tmp.path().join("crash_xdist_cache");
    fs::create_dir_all(crash_repo.join("tests")).unwrap();
    fs::write(
        crash_repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = -n 2 --max-worker-restart=0\n",
    )
    .unwrap();
    fs::write(
        crash_repo.join("tests/test_teardown_crash.py"),
        r#"import os
import pytest

@pytest.fixture
def crash_in_teardown():
    yield
    os._exit(1)

def test_pass_then_teardown_crash(crash_in_teardown):
    assert os.environ.get('PYTEST_XDIST_WORKER', '').startswith('gw')
"#,
    )
    .unwrap();
    let mut crash_cfg = base_run_config(&crash_repo, &crash_cache, &python);
    crash_cfg.extra_pytest_args = vec!["-p".to_owned(), "xdist".to_owned()];
    let crash_out = execute_unified_run(&UnifiedRunOptions {
        run: crash_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_ne!(crash_out.report.exit_code, 0, "{:?}", crash_out.report);
    assert_eq!(crash_out.report.passed, 0, "{:?}", crash_out.report.results);
    assert_eq!(
        crash_out.report.crashed, 1,
        "{:?}",
        crash_out.report.results
    );
    assert_eq!(
        crash_out.report.results.len(),
        1,
        "{:?}",
        crash_out.report.results
    );

    // 7. Module-level collection skips (`pytest.skip(..., allow_module_level=True)` and
    //    `pytest.importorskip(...)`) under `-n 2` are forwarded from xdist workers and
    //    deduplicated cleanly into `collection_skips` and `report.skipped`.
    let skip_repo = tmp.path().join("skip_xdist_repo");
    let skip_cache = tmp.path().join("skip_xdist_cache");
    fs::create_dir_all(skip_repo.join("tests")).unwrap();
    fs::write(
        skip_repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = -n 2\n",
    )
    .unwrap();
    fs::write(
        skip_repo.join("tests/test_mod_skip.py"),
        "import pytest\npytest.skip('optional dep', allow_module_level=True)\n",
    )
    .unwrap();
    fs::write(
        skip_repo.join("tests/test_importorskip.py"),
        "import pytest\npytest.importorskip('definitely_missing_pyrn_dep_xyz')\n",
    )
    .unwrap();
    fs::write(
        skip_repo.join("tests/test_present.py"),
        "import os\ndef test_present():\n    assert os.environ.get('PYTEST_XDIST_WORKER', '').startswith('gw')\n",
    )
    .unwrap();
    let mut skip_cfg = base_run_config(&skip_repo, &skip_cache, &python);
    skip_cfg.extra_pytest_args = vec!["-p".to_owned(), "xdist".to_owned()];
    let skip_out = execute_unified_run(&UnifiedRunOptions {
        run: skip_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(skip_out.report.exit_code, 0, "{:?}", skip_out.report);
    assert_eq!(skip_out.report.total_collected, 1, "{:?}", skip_out.report);
    assert_eq!(skip_out.report.passed, 1, "{:?}", skip_out.report);
    assert_eq!(
        skip_out.report.collection_skips.len(),
        2,
        "both skipped modules must be reported once across 2 workers: {:?}",
        skip_out.report.collection_skips
    );
    assert_eq!(
        skip_out
            .report
            .collection_skips
            .get("tests/test_mod_skip.py")
            .map(String::as_str),
        Some("optional dep")
    );
    assert!(
        skip_out
            .report
            .collection_skips
            .get("tests/test_importorskip.py")
            .is_some_and(|r| r.contains("definitely_missing_pyrn_dep_xyz")),
        "{:?}",
        skip_out.report.collection_skips
    );
    assert_eq!(
        skip_out.report.skipped, 2,
        "report.skipped must count deduplicated module skips: {:?}",
        skip_out.report
    );

    // 8. Worker-side `pytest_deselected` counts under `-n 2` (including custom `conftest.py`
    //    deselection without CLI `-k`/`-m` flags) are forwarded, deduplicated across workers,
    //    and mark the run partial so `LastFailedStore` preserves deselected failures.
    let deselect_repo = tmp.path().join("deselect_xdist_repo");
    let deselect_cache = tmp.path().join("deselect_xdist_cache");
    fs::create_dir_all(deselect_repo.join("tests")).unwrap();
    fs::write(
        deselect_repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = -n 2\n",
    )
    .unwrap();
    fs::write(
        deselect_repo.join("tests/conftest.py"),
        r#"import os

def pytest_collection_modifyitems(config, items):
    if os.environ.get("DESELECT_BROKEN") != "1":
        return
    kept = []
    deselected = []
    for item in items:
        if item.name == "test_broken":
            deselected.append(item)
        else:
            kept.append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = kept
"#,
    )
    .unwrap();
    fs::write(
        deselect_repo.join("tests/test_deselect_xdist.py"),
        r#"import os

def test_ok():
    assert os.environ.get("PYTEST_XDIST_WORKER", "").startswith("gw")

def test_broken():
    assert os.environ.get("PYTEST_XDIST_WORKER", "").startswith("gw")
    assert os.environ.get("FIX_BROKEN") == "1"
"#,
    )
    .unwrap();

    let mut ds_seed_cfg = base_run_config(&deselect_repo, &deselect_cache, &python);
    ds_seed_cfg.extra_pytest_args = vec!["-p".to_owned(), "xdist".to_owned()];
    let ds_seed = execute_unified_run(&UnifiedRunOptions {
        run: ds_seed_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(ds_seed.report.exit_code, 1, "{:?}", ds_seed.report);
    assert_eq!(
        (
            ds_seed.report.passed,
            ds_seed.report.failed,
            ds_seed.report.deselected
        ),
        (1, 1, 0),
        "{:?}",
        ds_seed.report
    );

    // Conftest deselects `test_broken` dynamically on both workers with no CLI selection flags.
    let mut ds_partial_cfg = base_run_config(&deselect_repo, &deselect_cache, &python);
    ds_partial_cfg.extra_pytest_args = vec!["-p".to_owned(), "xdist".to_owned()];
    ds_partial_cfg
        .env_overrides
        .insert("DESELECT_BROKEN".to_owned(), "1".to_owned());
    let ds_partial = execute_unified_run(&UnifiedRunOptions {
        run: ds_partial_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(ds_partial.report.exit_code, 0, "{:?}", ds_partial.report);
    assert_eq!(
        (
            ds_partial.report.passed,
            ds_partial.report.failed,
            ds_partial.report.deselected
        ),
        (1, 0, 1),
        "worker deselection must be forwarded and deduplicated across 2 workers: {:?}",
        ds_partial.report
    );

    // Subsequent `--lf --lfnf=none` must still remember `test_broken` because `deselected > 0`
    // kept the prior run partial in `LastFailedStore`.
    let mut ds_lf_cfg = base_run_config(&deselect_repo, &deselect_cache, &python);
    ds_lf_cfg.last_failed = true;
    ds_lf_cfg.last_failed_no_failures = LastFailedNoFailures::None;
    ds_lf_cfg.extra_pytest_args = vec!["-p".to_owned(), "xdist".to_owned()];
    ds_lf_cfg
        .env_overrides
        .insert("FIX_BROKEN".to_owned(), "1".to_owned());
    let ds_lf = execute_unified_run(&UnifiedRunOptions {
        run: ds_lf_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(ds_lf.report.exit_code, 0, "{:?}", ds_lf.report);
    assert_eq!(
        ds_lf.report.collected_nodeids,
        vec!["tests/test_deselect_xdist.py::test_broken"]
    );
    assert_eq!(
        (ds_lf.report.passed, ds_lf.report.deselected),
        (1, 1),
        "{:?}",
        ds_lf.report
    );

    // 9. Native timeout watchdog under `-n 2` enforces per-test deadlines across concurrent
    //    workers: sibling fast completions must not reset a hung test's deadline or erase its
    //    nodeid.
    let wd_repo = tmp.path().join("watchdog_xdist_repo");
    let wd_cache = tmp.path().join("watchdog_xdist_cache");
    fs::create_dir_all(wd_repo.join("tests")).unwrap();
    fs::write(
        wd_repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = -n 2 --dist=loadfile\n",
    )
    .unwrap();
    fs::write(
        wd_repo.join("tests/test_hang.py"),
        "import time\n\ndef test_hang():\n    time.sleep(20)\n",
    )
    .unwrap();
    fs::write(
        wd_repo.join("tests/test_fast.py"),
        "import time\nimport pytest\n\n@pytest.mark.parametrize('i', range(30))\ndef test_fast(i):\n    time.sleep(0.3)\n",
    )
    .unwrap();
    let mut wd_cfg = base_run_config(&wd_repo, &wd_cache, &python);
    wd_cfg.test_timeout_secs = 2;
    wd_cfg.extra_pytest_args = vec!["-p".to_owned(), "xdist".to_owned()];
    let wd_out = execute_unified_run(&UnifiedRunOptions {
        run: wd_cfg,
        backend: Some(BackendMode::Pytest),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        wd_out.report.verdict,
        ExecVerdict::Failed,
        "{:?}",
        wd_out.report
    );
    assert_eq!(wd_out.report.timed_out, 1, "{:?}", wd_out.report);
    assert!(
        wd_out
            .report
            .results
            .iter()
            .any(|r| r.outcome == TestOutcome::TimedOut
                && r.nodeid == "tests/test_hang.py::test_hang"),
        "expected timed out record attributed to tests/test_hang.py::test_hang, got: {:?}",
        wd_out.report.results
    );
    assert!(
        wd_out.report.passed >= 1 && wd_out.report.passed < 30,
        "expected sibling worker to complete fast tests concurrently while test_hang timed out before draining all 30: {:?}",
        wd_out.report
    );

    // 10. `--backend=auto` tiny suite strips `-n 2` and runs serially without PYTEST_XDIST_WORKER.
    let tiny_repo = tmp.path().join("tiny_repo");
    fs::create_dir_all(tiny_repo.join("tests")).unwrap();
    fs::write(
        tiny_repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = -n 2\n",
    )
    .unwrap();
    fs::write(
        tiny_repo.join("tests/test_serial.py"),
        "import os\ndef test_serial():\n    assert 'PYTEST_XDIST_WORKER' not in os.environ\n",
    )
    .unwrap();
    let mut auto_cfg = base_run_config(&tiny_repo, &cache, &python);
    auto_cfg.extra_pytest_args = vec!["-p".to_owned(), "xdist".to_owned()];
    let auto_out = execute_unified_run(&UnifiedRunOptions {
        run: auto_cfg,
        backend: Some(BackendMode::Auto),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(auto_out.backend, BackendMode::Pytest);
    assert_eq!(auto_out.report.worker_limit_reason, "auto_native_pytest");
    assert_eq!((auto_out.report.exit_code, auto_out.report.passed), (0, 1));
}
