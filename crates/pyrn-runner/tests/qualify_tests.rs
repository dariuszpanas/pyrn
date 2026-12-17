//! Integration and unit tests for `pyrn_runner::qualify` (`pyrn qualify`).

use pyrn_runner::protocol::{
    ConfidenceTier, ExecVerdict, ResourceLane, RunReport, SlotRole, TestOutcome, TestRecord,
};
use pyrn_runner::{
    CacheLayout, LastFailedStore, QualifyDivergenceKind, QualifyReport, RunConfig,
    compare_qualify_reports, empty_report, run_qualify,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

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

fn base_qualify_config(repo: &Path, python: &str) -> RunConfig {
    RunConfig {
        project_root: repo.to_path_buf(),
        python_exe: python.to_owned(),
        workers: Some(2),
        env_overrides: BTreeMap::from([(
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(),
            "1".to_owned(),
        )]),
        ..RunConfig::default()
    }
}

fn synthetic_record(nodeid: &str, outcome: TestOutcome) -> TestRecord {
    TestRecord {
        nodeid: nodeid.to_owned(),
        outcome,
        setup_ms: 1.0,
        call_ms: 2.0,
        teardown_ms: 0.5,
        total_ms: 3.5,
        worker_id: "w0".to_owned(),
        lane: ResourceLane::Hermetic,
        fast_path: false,
        attempts: 1,
        longrepr: None,
    }
}

fn synthetic_report(
    mode: &str,
    wall_ms: u64,
    exit_code: i32,
    records: Vec<TestRecord>,
) -> RunReport {
    let mut rep = empty_report(
        mode,
        SlotRole::Verify,
        ConfidenceTier::FullVerified,
        1,
        "test",
        wall_ms,
        0,
    );
    rep.exit_code = exit_code;
    rep.verdict = if exit_code == 0 {
        ExecVerdict::Pass
    } else if exit_code == 2 {
        ExecVerdict::ConfigError
    } else {
        ExecVerdict::Failed
    };
    rep.total_collected = records.len();
    rep.tests_selected = records.len();
    for rec in &records {
        match rec.outcome {
            TestOutcome::Passed => rep.passed += 1,
            TestOutcome::Failed => rep.failed += 1,
            TestOutcome::Skipped => rep.skipped += 1,
            TestOutcome::Xfailed => rep.xfailed += 1,
            TestOutcome::Xpassed => rep.xpassed += 1,
            TestOutcome::Error => rep.errors += 1,
            TestOutcome::TimedOut => rep.timed_out += 1,
            TestOutcome::Crashed => rep.crashed += 1,
            TestOutcome::Flaky => rep.flaky += 1,
            TestOutcome::Cached => rep.tests_cached += 1,
        }
    }
    rep.results = records;
    rep
}

#[tokio::test]
async fn qualify_matching_suite_passes_with_exact_counts_speedup_and_isolated_last_failed() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let user_cache = tmp.path().join("user-cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_alpha.py"),
        r#"import pytest

def test_pass_a():
    assert 1 + 1 == 2

@pytest.mark.parametrize("v", [1, 2])
def test_param(v):
    assert v > 0
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_beta.py"),
        r#"import pytest

@pytest.mark.skip(reason="intentional skip")
def test_skip():
    assert False

@pytest.mark.xfail(reason="expected failure")
def test_xfail():
    assert False

@pytest.mark.xfail(reason="unexpected pass")
def test_xpass():
    assert True
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_mod_skip.py"),
        "import pytest\npytest.skip('skip module', allow_module_level=True)\ndef test_never(): pass\n",
    )
    .unwrap();

    // Seed a persistent LastFailedStore in `user_cache` and verify `run_qualify` ignores
    // `last_failed: true` and leaves the caller's LastFailedStore untouched.
    let canon_repo = fs::canonicalize(&repo).unwrap();
    let layout = CacheLayout::prepare(
        Some(&user_cache),
        SlotRole::Verify,
        &canon_repo,
        &python,
        "",
    )
    .unwrap();
    let mut seed_lf = LastFailedStore::default();
    seed_lf.failed_by_file.insert(
        "tests/test_alpha.py".to_owned(),
        vec!["tests/test_alpha.py::test_pass_a".to_owned()],
    );
    seed_lf.save(&layout.last_failed_path);
    let lf_before = fs::read_to_string(&layout.last_failed_path).unwrap();

    let mut cfg = base_qualify_config(&repo, &python);
    cfg.role = SlotRole::Verify;
    cfg.cache_dir = Some(user_cache.clone());
    cfg.last_failed = true;
    let report = run_qualify(&cfg).await.unwrap();

    assert!(report.ok, "{report:?}");
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.matched_nodes, 6);
    assert_eq!(report.pytest.passed, 3);
    assert_eq!(report.pyrn.passed, 3);
    assert_eq!(report.pytest.skipped, 2); // 1 test skip + 1 module collection skip
    assert_eq!(report.pyrn.skipped, 2);
    assert_eq!(report.pytest.xfailed, 1);
    assert_eq!(report.pyrn.xfailed, 1);
    assert_eq!(report.pytest.xpassed, 1);
    assert_eq!(report.pyrn.xpassed, 1);
    assert_eq!(report.false_greens, 0);
    assert_eq!(report.missing_in_pyrn, 0);
    assert_eq!(report.extra_in_pyrn, 0);
    assert_eq!(report.outcome_mismatches, 0);
    assert!(report.divergences.is_empty());
    assert!(report.quarantine_candidates.is_empty());
    assert!(report.timing.pytest_ms > 0);
    assert!(report.timing.pyrn_ms > 0);
    assert!(report.timing.speedup.is_some_and(|s| s > 0.0));

    // Caller's LastFailedStore must remain byte-for-byte untouched.
    let lf_after = fs::read_to_string(&layout.last_failed_path).unwrap();
    assert_eq!(lf_before, lf_after);

    // Matching suite with a genuine failure + setup error in BOTH backends still qualifies (`rc=0`).
    fs::write(
        repo.join("tests/test_both_fail.py"),
        r#"import pytest

@pytest.fixture
def bad_fixture():
    raise RuntimeError("boom")

def test_fail_both():
    assert 1 == 2

def test_err_both(bad_fixture):
    assert True
"#,
    )
    .unwrap();
    let both_fail = run_qualify(&base_qualify_config(&repo, &python))
        .await
        .unwrap();
    assert!(both_fail.ok, "{both_fail:?}");
    assert_eq!(both_fail.exit_code, 0);
    assert_eq!(both_fail.pytest.exit_code, 1);
    assert_eq!(both_fail.pyrn.exit_code, 1);
    assert_eq!(both_fail.pytest.failed, 1);
    assert_eq!(both_fail.pyrn.failed, 1);
    assert_eq!(both_fail.pytest.errors, 1);
    assert_eq!(both_fail.pyrn.errors, 1);
    assert_eq!(both_fail.matched_nodes, 8);

    // Target + passthrough `-k` filter runs exact same subset in both legs.
    let mut filtered = base_qualify_config(&repo, &python);
    filtered.targets = vec!["tests/test_alpha.py".to_owned()];
    filtered.extra_pytest_args = vec!["-k".to_owned(), "test_param".to_owned()];
    let filtered_rep = run_qualify(&filtered).await.unwrap();
    assert!(filtered_rep.ok, "{filtered_rep:?}");
    assert_eq!(filtered_rep.matched_nodes, 2);
}

#[tokio::test]
async fn qualify_hard_fails_on_false_green_and_reports_quarantine_candidate() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    // `xdist_worker_id = true` exports `PYTEST_XDIST_WORKER` inside pyrn workers while native
    // pytest strips it, giving a deterministic cross-backend divergence for testing.
    fs::write(
        repo.join(".pyrn.toml"),
        "[runner]\nxdist_worker_id = true\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_clean.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_false_green.py"),
        r#"import os

def test_only_green_in_pyrn():
    assert os.environ.get("PYTEST_XDIST_WORKER") is not None

def test_second_false_green():
    assert os.environ.get("PYTEST_XDIST_WORKER", "").startswith("gw")
"#,
    )
    .unwrap();

    let report = run_qualify(&base_qualify_config(&repo, &python))
        .await
        .unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.exit_code, 1);
    assert_eq!(report.pytest.exit_code, 1);
    assert_eq!(report.pyrn.exit_code, 0);
    assert_eq!(report.matched_nodes, 1);
    assert_eq!(report.false_greens, 2);
    assert!(
        report.divergences.iter().any(|d| {
            d.kind == QualifyDivergenceKind::FalseGreen
                && d.nodeid == "tests/test_false_green.py::test_only_green_in_pyrn"
                && d.pytest_outcome == Some(TestOutcome::Failed)
                && d.pyrn_outcome == Some(TestOutcome::Passed)
        }),
        "{:?}",
        report.divergences
    );
    assert!(
        report
            .divergences
            .iter()
            .any(|d| d.kind == QualifyDivergenceKind::ExitCodeMismatch),
        "{:?}",
        report.divergences
    );
    assert_eq!(report.quarantine_candidates.len(), 1);
    let cand = &report.quarantine_candidates[0];
    assert_eq!(cand.path, "tests/test_false_green.py");
    assert_eq!(cand.divergence_count, 2);
    assert!(cand.has_false_green);
    assert_eq!(cand.kinds, vec![QualifyDivergenceKind::FalseGreen]);
}

#[tokio::test]
async fn qualify_hard_fails_on_missing_node_id_even_when_both_exit_zero() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join(".pyrn.toml"),
        "[runner]\nxdist_worker_id = true\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_dropped.py"),
        r#"import os

def test_common():
    assert True

if os.environ.get("PYTEST_XDIST_WORKER") is None:
    def test_only_in_pytest():
        assert True
"#,
    )
    .unwrap();

    let report = run_qualify(&base_qualify_config(&repo, &python))
        .await
        .unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.exit_code, 1);
    assert_eq!(report.pytest.exit_code, 0);
    assert_eq!(report.pyrn.exit_code, 0);
    assert_eq!(report.matched_nodes, 1);
    assert_eq!(report.missing_in_pyrn, 1);
    assert_eq!(report.extra_in_pyrn, 0);
    assert!(
        report.divergences.iter().any(|d| {
            d.kind == QualifyDivergenceKind::MissingInPyrn
                && d.nodeid == "tests/test_dropped.py::test_only_in_pytest"
                && d.pytest_outcome == Some(TestOutcome::Passed)
                && d.pyrn_outcome.is_none()
        }),
        "{:?}",
        report.divergences
    );
    assert_eq!(report.quarantine_candidates.len(), 1);
    assert_eq!(
        report.quarantine_candidates[0].path,
        "tests/test_dropped.py"
    );
    assert!(!report.quarantine_candidates[0].has_false_green);
    assert_eq!(
        report.quarantine_candidates[0].kinds,
        vec![QualifyDivergenceKind::MissingInPyrn]
    );

    // `--collect-only` passthrough also catches the missing node ID.
    let mut co_cfg = base_qualify_config(&repo, &python);
    co_cfg.extra_pytest_args = vec!["--collect-only".to_owned()];
    let co_report = run_qualify(&co_cfg).await.unwrap();
    assert!(!co_report.ok, "{co_report:?}");
    assert_eq!(co_report.exit_code, 1);
    assert_eq!(co_report.missing_in_pyrn, 1);
    assert_eq!(
        co_report.quarantine_candidates[0].path,
        "tests/test_dropped.py"
    );
}

#[test]
fn qualify_report_json_roundtrip_and_diff_edge_cases() {
    // Collection error in pyrn only -> CollectionErrorMismatch + quarantine candidate + ExitCodeMismatch.
    let pt = synthetic_report(
        "pytest",
        300,
        0,
        vec![synthetic_record(
            "tests/test_broken.py::test_a",
            TestOutcome::Passed,
        )],
    );
    let mut py = synthetic_report("cold", 150, 2, Vec::new());
    py.collection_errors
        .push("tests/test_broken.py: ImportError: no module named foo".to_owned());

    let rep = compare_qualify_reports(&pt, &py, None);
    assert!(!rep.ok);
    assert_eq!(rep.exit_code, 1);
    assert_eq!(rep.missing_in_pyrn, 1);
    assert!(
        rep.divergences
            .iter()
            .any(|d| d.kind == QualifyDivergenceKind::CollectionErrorMismatch)
    );
    assert_eq!(rep.quarantine_candidates.len(), 1);
    assert_eq!(rep.quarantine_candidates[0].path, "tests/test_broken.py");

    // JSON round-trip preserves all fields cleanly.
    let json_text = serde_json::to_string_pretty(&rep).unwrap();
    let parsed: QualifyReport = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed, rep);

    // Duplicate nodeid count mismatch under `--keep-duplicates`.
    let pt_dup = synthetic_report(
        "pytest",
        100,
        0,
        vec![
            synthetic_record("tests/test_dup.py::test_x", TestOutcome::Passed),
            synthetic_record("tests/test_dup.py::test_x", TestOutcome::Passed),
        ],
    );
    let py_dup = synthetic_report(
        "cold",
        80,
        0,
        vec![synthetic_record(
            "tests/test_dup.py::test_x",
            TestOutcome::Passed,
        )],
    );
    let dup_rep = compare_qualify_reports(&pt_dup, &py_dup, None);
    assert!(!dup_rep.ok);
    assert_eq!(dup_rep.exit_code, 1);
    assert!(
        dup_rep
            .divergences
            .iter()
            .any(|d| d.kind == QualifyDivergenceKind::CountMismatch)
    );

    // Empty selection in both legs exits 5 (not qualified).
    let pt_empty = synthetic_report("pytest", 50, 5, Vec::new());
    let py_empty = synthetic_report("cold", 40, 5, Vec::new());
    let empty_rep = compare_qualify_reports(&pt_empty, &py_empty, None);
    assert!(!empty_rep.ok);
    assert_eq!(empty_rep.exit_code, 5);
    assert!(empty_rep.divergences.is_empty());
}

#[tokio::test]
async fn qualify_isolates_pytest_cache_fixture_per_leg_and_preserves_user_cache() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();

    // Seed an existing `.pytest_cache` value that both legs should observe identically, while
    // mutating a counter in the `cache` fixture that would break leg 2 if `.pytest_cache` were shared.
    let seed_dir = repo.join(".pytest_cache/v/demo");
    fs::create_dir_all(&seed_dir).unwrap();
    let seed_file = seed_dir.join("seed");
    fs::write(&seed_file, "\"initial-seed\"").unwrap();

    fs::write(
        repo.join("tests/test_cache_isolation.py"),
        r#"def test_stateful_cache_fixture(cache):
    assert cache.get("demo/seed", None) == "initial-seed"
    prev = cache.get("demo/counter", 0)
    assert prev == 0
    cache.set("demo/counter", prev + 1)
    cache.set("demo/seed", "mutated-by-test")
"#,
    )
    .unwrap();

    let report = run_qualify(&base_qualify_config(&repo, &python))
        .await
        .unwrap();
    assert!(report.ok, "{report:?}");
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.matched_nodes, 1);
    assert_eq!(report.pytest.passed, 1);
    assert_eq!(report.pyrn.passed, 1);

    // User's persistent `.pytest_cache` must remain untouched (no mutation of `seed`, no `counter` created).
    assert_eq!(fs::read_to_string(&seed_file).unwrap(), "\"initial-seed\"");
    assert!(!seed_dir.join("counter").exists());

    // Custom `cache_dir` configured in `pytest.ini` is also seeded and isolated per leg.
    let custom_seed_dir = repo.join("custom_cache/v/demo");
    fs::create_dir_all(&custom_seed_dir).unwrap();
    let custom_seed_file = custom_seed_dir.join("seed");
    fs::write(&custom_seed_file, "\"initial-seed\"").unwrap();
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\ncache_dir = custom_cache\n",
    )
    .unwrap();
    let custom_rep = run_qualify(&base_qualify_config(&repo, &python))
        .await
        .unwrap();
    assert!(custom_rep.ok, "{custom_rep:?}");
    assert_eq!(
        fs::read_to_string(&custom_seed_file).unwrap(),
        "\"initial-seed\""
    );
    assert!(!custom_seed_dir.join("counter").exists());

    // `-p no:cacheprovider -W error` must not warn about unknown `cache_dir` option.
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_cache_isolation.py"),
        "def test_no_cacheprovider():\n    assert True\n",
    )
    .unwrap();
    let mut no_cp = base_qualify_config(&repo, &python);
    no_cp.extra_pytest_args = vec![
        "-p".to_owned(),
        "no:cacheprovider".to_owned(),
        "-W".to_owned(),
        "error".to_owned(),
    ];
    let no_cp_rep = run_qualify(&no_cp).await.unwrap();
    assert!(no_cp_rep.ok, "{no_cp_rep:?}");
    assert_eq!(no_cp_rep.matched_nodes, 1);
}

#[tokio::test]
async fn qualify_validates_stateful_flags_in_config_addopts_env_and_ini_overrides() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_ok.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    // 1. Project `pytest.ini` `addopts = --lf` is rejected before running either leg.
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = --lf\n",
    )
    .unwrap();
    let err = run_qualify(&base_qualify_config(&repo, &python))
        .await
        .expect_err("config addopts = --lf must be rejected");
    assert!(err.to_string().contains("--lf"), "{err:#}");

    // 2. Overriding config `addopts` with `-o addopts=` clears `--lf` and qualifies cleanly.
    let mut cleared = base_qualify_config(&repo, &python);
    cleared.extra_pytest_args = vec!["-o".to_owned(), "addopts=".to_owned()];
    let ok_rep = run_qualify(&cleared).await.unwrap();
    assert!(ok_rep.ok, "{ok_rep:?}");
    assert_eq!(ok_rep.matched_nodes, 1);

    // 3. `PYTEST_ADDOPTS=--lf` is rejected even when config `addopts` is clean.
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    let mut env_lf = base_qualify_config(&repo, &python);
    env_lf
        .env_overrides
        .insert("PYTEST_ADDOPTS".to_owned(), "--lf".to_owned());
    let err = run_qualify(&env_lf)
        .await
        .expect_err("PYTEST_ADDOPTS=--lf must be rejected");
    assert!(err.to_string().contains("PYTEST_ADDOPTS"), "{err:#}");

    // 4. `-o addopts=--lf`, `--override-ini=addopts=--lf`, `--cache-clear`, `--cache-show`, and stepwise reset/skip aliases are rejected.
    for extra in [
        vec!["-o".to_owned(), "addopts=--lf".to_owned()],
        vec!["--override-ini=addopts=--lf".to_owned()],
        vec!["--cache-clear".to_owned()],
        vec!["--cache-show".to_owned()],
        vec!["--sw-skip".to_owned()],
        vec!["--stepwise-reset".to_owned()],
        vec!["--sw-reset".to_owned()],
    ] {
        let mut cfg = base_qualify_config(&repo, &python);
        cfg.extra_pytest_args = extra.clone();
        let err = run_qualify(&cfg)
            .await
            .expect_err(&format!("expected error for {extra:?}"));
        assert!(!err.to_string().is_empty(), "{extra:?}");
    }

    // 5. Legacy `--collectonly` alias (via passthrough or `PYTEST_ADDOPTS`) runs collect-only in
    // both backends without executing test bodies.
    fs::write(
        repo.join("tests/test_ok.py"),
        "def test_never_executed():\n    raise AssertionError('test body must not execute in collectonly')\n",
    )
    .unwrap();
    let mut collectonly_arg = base_qualify_config(&repo, &python);
    collectonly_arg.extra_pytest_args = vec!["--collectonly".to_owned()];
    let co_rep = run_qualify(&collectonly_arg).await.unwrap();
    assert!(co_rep.ok, "{co_rep:?}");
    assert_eq!(co_rep.matched_nodes, 1);
    assert_eq!(co_rep.pytest.total_executed, 0);
    assert_eq!(co_rep.pyrn.total_executed, 0);

    let mut collectonly_env = base_qualify_config(&repo, &python);
    collectonly_env
        .env_overrides
        .insert("PYTEST_ADDOPTS".to_owned(), "--collectonly".to_owned());
    let co_env_rep = run_qualify(&collectonly_env).await.unwrap();
    assert!(co_env_rep.ok, "{co_env_rep:?}");
    assert_eq!(co_env_rep.matched_nodes, 1);
    assert_eq!(co_env_rep.pytest.total_executed, 0);
    assert_eq!(co_env_rep.pyrn.total_executed, 0);

    // 6. Fail-fast flags (`--maxfail=1`, `-x`, `--exitfirst`, `-vx`, `RunConfig.maxfail`,
    // `PYTEST_ADDOPTS=-x`, and `pytest.ini` `addopts = --maxfail=1`) are rejected before running.
    fs::write(
        repo.join("tests/test_ok.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();
    for extra in [
        vec!["--maxfail=1".to_owned()],
        vec!["--maxfail".to_owned(), "2".to_owned()],
        vec!["-x".to_owned()],
        vec!["--exitfirst".to_owned()],
        vec!["-vx".to_owned()],
    ] {
        let mut cfg = base_qualify_config(&repo, &python);
        cfg.extra_pytest_args = extra.clone();
        let err = run_qualify(&cfg)
            .await
            .expect_err(&format!("expected fail-fast rejection for {extra:?}"));
        assert!(err.to_string().contains("fail-fast"), "{extra:?}: {err:#}");
    }

    let mut cfg_maxfail = base_qualify_config(&repo, &python);
    cfg_maxfail.maxfail = Some(1);
    let err = run_qualify(&cfg_maxfail)
        .await
        .expect_err("RunConfig.maxfail = Some(1) must be rejected");
    assert!(err.to_string().contains("fail-fast"), "{err:#}");

    let mut env_x = base_qualify_config(&repo, &python);
    env_x
        .env_overrides
        .insert("PYTEST_ADDOPTS".to_owned(), "-x".to_owned());
    let err = run_qualify(&env_x)
        .await
        .expect_err("PYTEST_ADDOPTS=-x must be rejected");
    assert!(err.to_string().contains("PYTEST_ADDOPTS"), "{err:#}");

    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = --maxfail=1\n",
    )
    .unwrap();
    let err = run_qualify(&base_qualify_config(&repo, &python))
        .await
        .expect_err("config addopts = --maxfail=1 must be rejected");
    assert!(err.to_string().contains("--maxfail=1"), "{err:#}");

    // `-o addopts=` cleanly clears config `addopts = --maxfail=1`.
    let mut cleared_mf = base_qualify_config(&repo, &python);
    cleared_mf.extra_pytest_args = vec!["-o".to_owned(), "addopts=".to_owned()];
    let ok_mf = run_qualify(&cleared_mf).await.unwrap();
    assert!(ok_mf.ok, "{ok_mf:?}");
    assert_eq!(ok_mf.matched_nodes, 1);
}

#[tokio::test]
async fn qualify_ignores_runner_pytest_files_so_quarantined_files_still_compare_pure_pyrn() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    // Quarantine `tests/test_false_green.py` in `.pyrn.toml`: normal `pyrn run` routes it to
    // native pytest, but `pyrn qualify` MUST still run it on pure `pyrn` workers vs pure `pytest`
    // so divergences in quarantined files are detected rather than masked.
    fs::write(
        repo.join(".pyrn.toml"),
        "[runner]\nxdist_worker_id = true\npytest_files = [\"tests/test_false_green.py\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_clean.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_false_green.py"),
        "import os\ndef test_divergent():\n    assert os.environ.get('PYTEST_XDIST_WORKER') is not None\n",
    )
    .unwrap();

    let report = run_qualify(&base_qualify_config(&repo, &python))
        .await
        .unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.exit_code, 1);
    assert_eq!(report.false_greens, 1);
    assert_eq!(report.matched_nodes, 1);
    assert_eq!(report.quarantine_candidates.len(), 1);
    assert_eq!(
        report.quarantine_candidates[0].path,
        "tests/test_false_green.py"
    );
    assert!(report.quarantine_candidates[0].has_false_green);
}
