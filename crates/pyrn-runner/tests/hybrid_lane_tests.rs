//! Integration tests for the per-file hybrid `pytest` quarantine lane (`[runner].pytest_files`
//! and `UnifiedRunOptions::pytest_files`).

use pyrn_runner::protocol::{ExecVerdict, HybridLaneSummary, LastFailedNoFailures};
use pyrn_runner::{
    BackendMode, CacheLayout, LastFailedStore, RunConfig, UnifiedRunOptions, execute_unified_run,
    execute_unified_run_with_empty_exit_code, format_junit_xml,
};
use std::collections::BTreeMap;
use std::fs;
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

fn python_has_coverage(python: &str) -> bool {
    Command::new(python)
        .args(["-c", "import coverage"])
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
async fn hybrid_splits_pyrn_and_pytest_lanes_and_merges_reports_and_junit() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests/legacy")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join(".pyrn.toml"),
        "[runner]\npytest_files = [\"tests/legacy/*.py\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_fast_a.py"),
        "def test_a1(): assert 1 + 1 == 2\ndef test_a2(): assert 2 + 2 == 4\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_fast_b.py"),
        "def test_b1(): assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/legacy/test_old.py"),
        "def test_old1(): assert 3 * 3 == 9\ndef test_old2(): assert 4 * 4 == 16\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_compat_legacy.py"),
        "def test_compat(): assert 'ok'.upper() == 'OK'\n",
    )
    .unwrap();

    let mut cfg = base_run_config(&repo, &cache, &python);
    cfg.workers = Some(2);
    let out = execute_unified_run(&UnifiedRunOptions {
        run: cfg,
        pytest_files: vec!["*_legacy.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();

    assert_eq!(out.backend, BackendMode::Pyrn);
    assert_eq!(out.report.mode, "hybrid");
    assert_eq!(out.report.exit_code, 0);
    assert_eq!(out.report.verdict, ExecVerdict::Pass);
    assert_eq!(out.report.total_collected, 6);
    assert_eq!(out.report.passed, 6);
    assert_eq!(out.report.failed, 0);
    assert_eq!(
        out.report.hybrid_lane,
        Some(HybridLaneSummary::active(2, 2))
    );
    assert_eq!(
        out.report.hybrid_lane.as_ref().unwrap().format_summary(),
        "2 files via pyrn, 2 files via pytest lane"
    );

    // Verify each file executed on its assigned lane.
    for rec in &out.report.results {
        if rec.nodeid.starts_with("tests/legacy/test_old.py::")
            || rec.nodeid.starts_with("tests/test_compat_legacy.py::")
        {
            assert_eq!(
                rec.worker_id, "pytest",
                "quarantined test should run on native pytest lane: {rec:?}"
            );
        } else {
            assert_ne!(
                rec.worker_id, "pytest",
                "non-quarantined test should run on PyRN workers: {rec:?}"
            );
        }
    }

    // JUnit XML generated from merged report contains all test cases across both lanes.
    let xml = format_junit_xml(&out.report, "hybrid-suite");
    assert!(xml.contains("tests=\"6\""), "{xml}");
    assert!(xml.contains("test_a1"), "{xml}");
    assert!(xml.contains("test_b1"), "{xml}");
    assert!(xml.contains("test_old1"), "{xml}");
    assert!(xml.contains("test_compat"), "{xml}");
}

#[tokio::test]
async fn hybrid_handles_empty_and_all_quarantined_partitions_cleanly() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    for name in ["test_one.py", "test_two.py", "test_three.py"] {
        fs::write(
            repo.join("tests").join(name),
            "def test_ok(): assert True\n",
        )
        .unwrap();
    }

    // Case (a): zero matched files -> normal PyRN cold path untouched.
    let none_matched = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        pytest_files: vec!["tests/nonexistent_*.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(none_matched.backend, BackendMode::Pyrn);
    assert_eq!(none_matched.report.mode, "cold");
    assert_eq!(none_matched.report.passed, 3);
    assert!(none_matched.report.hybrid_lane.is_none());

    // Case (b): 100% matched -> delegates directly to native pytest (no empty worker pool).
    let all_matched = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        pytest_files: vec!["tests/**/*.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(all_matched.backend, BackendMode::Pytest);
    assert_eq!(all_matched.report.mode, "pytest");
    assert_eq!(
        all_matched.report.worker_limit_reason,
        "hybrid_pytest_quarantine"
    );
    assert_eq!(all_matched.report.passed, 3);
    assert_eq!(
        all_matched.report.hybrid_lane,
        Some(HybridLaneSummary::active(0, 3))
    );
    assert!(
        all_matched
            .report
            .results
            .iter()
            .all(|r| r.worker_id == "pytest")
    );
}

#[tokio::test]
async fn hybrid_fails_closed_for_per_worker_hooks_modes_and_cross_lane_nodeids() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_fast.py"),
        "def test_fast(): assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_legacy.py"),
        "def test_legacy(): assert True\n",
    )
    .unwrap();

    // 1. `--backend=pytest` skips hybrid splitting with clear diagnostic.
    let explicit_pytest = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Pytest),
        pytest_files: vec!["tests/test_legacy.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(explicit_pytest.backend, BackendMode::Pytest);
    assert_eq!(explicit_pytest.report.passed, 2);
    assert!(
        explicit_pytest
            .report
            .hybrid_lane
            .as_ref()
            .and_then(|h| h.skipped_reason.as_deref())
            .is_some_and(|r| r.contains("--backend=pytest"))
    );

    // 2. `--cache` skips hybrid splitting fail-closed.
    let cached = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        cache: true,
        pytest_files: vec!["tests/test_legacy.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_ne!(cached.report.mode, "hybrid");
    assert_eq!(cached.report.passed, 2);
    assert!(
        cached
            .report
            .hybrid_lane
            .as_ref()
            .and_then(|h| h.skipped_reason.as_deref())
            .is_some_and(|r| r.contains("--cache"))
    );

    // 3. `--tia` skips hybrid splitting fail-closed.
    let tia = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        tia: true,
        changed_files: vec!["tests/test_fast.py".to_owned()],
        pytest_files: vec!["tests/test_legacy.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_ne!(tia.report.mode, "hybrid");
    assert!(
        tia.report
            .hybrid_lane
            .as_ref()
            .and_then(|h| h.skipped_reason.as_deref())
            .is_some_and(|r| r.contains("--tia"))
    );

    // 4. Cross-lane non-file nodeid selectors refuse splitting fail-closed.
    let mut nodeid_cfg = base_run_config(&repo, &cache, &python);
    nodeid_cfg.targets = vec![
        "tests/test_fast.py::test_fast".to_owned(),
        "tests/test_legacy.py::test_legacy".to_owned(),
    ];
    let cross_nodeid = execute_unified_run(&UnifiedRunOptions {
        run: nodeid_cfg,
        pytest_files: vec!["tests/test_legacy.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(cross_nodeid.report.mode, "cold");
    assert_eq!(cross_nodeid.report.passed, 2);
    assert!(
        cross_nodeid
            .report
            .hybrid_lane
            .as_ref()
            .and_then(|h| h.skipped_reason.as_deref())
            .is_some_and(|r| r.contains("nodeid"))
    );

    // 5. Whole-suite `CollectionScope::PerWorker` hook refuses splitting fail-closed so both
    //    files share the complete collection inventory.
    fs::write(
        repo.join("conftest.py"),
        "def pytest_collection_finish(session):\n    session.config._seen_total = len(session.items)\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_fast.py"),
        "def test_fast(request):\n    assert request.config._seen_total == 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_legacy.py"),
        "def test_legacy(request):\n    assert request.config._seen_total == 2\n",
    )
    .unwrap();
    let per_worker = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        pytest_files: vec!["tests/test_legacy.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(per_worker.report.mode, "cold");
    assert_eq!(per_worker.report.exit_code, 0);
    assert_eq!(per_worker.report.passed, 2);
    assert!(
        per_worker
            .report
            .hybrid_lane
            .as_ref()
            .and_then(|h| h.skipped_reason.as_deref())
            .is_some_and(|r| r.contains("PerWorker"))
    );
}

#[tokio::test]
async fn hybrid_preserves_last_failed_across_both_lanes_and_handles_exit_codes() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_pyrn.py"),
        "def test_pyrn_ok(): assert True\ndef test_pyrn_fail(): assert False\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pyrn_extra.py"),
        "def test_extra_ok(): assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_legacy.py"),
        "def test_legacy_ok(): assert True\ndef test_legacy_fail(): assert False\n",
    )
    .unwrap();

    let pytest_patterns = vec!["tests/test_legacy.py".to_owned()];

    // Run 1: both lanes have failures -> exit 1 and LastFailedStore captures BOTH lanes.
    let run1 = execute_unified_run_with_empty_exit_code(
        &UnifiedRunOptions {
            run: base_run_config(&repo, &cache, &python),
            pytest_files: pytest_patterns.clone(),
            ..Default::default()
        },
        None,
        5,
    )
    .await
    .unwrap();
    assert_eq!(run1.report.mode, "hybrid");
    assert_eq!(run1.report.exit_code, 1);
    assert_eq!((run1.report.passed, run1.report.failed), (3, 2));

    let layout = CacheLayout::prepare(
        Some(&cache),
        run1.report.role,
        &fs::canonicalize(&repo).unwrap(),
        &python,
        "",
    )
    .unwrap();
    let lf1 = LastFailedStore::load(&layout.last_failed_path);
    assert_eq!(
        lf1.failed_by_file.get("tests/test_pyrn.py"),
        Some(&vec!["tests/test_pyrn.py::test_pyrn_fail".to_owned()])
    );
    assert_eq!(
        lf1.failed_by_file.get("tests/test_legacy.py"),
        Some(&vec!["tests/test_legacy.py::test_legacy_fail".to_owned()])
    );

    // Fix ONLY PyRN lane failure; run `--lf` -> PyRN clears while pytest lane failure stays.
    fs::write(
        repo.join("tests/test_pyrn.py"),
        "def test_pyrn_ok(): assert True\ndef test_pyrn_fail(): assert True\n",
    )
    .unwrap();
    let mut lf_cfg = base_run_config(&repo, &cache, &python);
    lf_cfg.last_failed = true;
    let run2 = execute_unified_run_with_empty_exit_code(
        &UnifiedRunOptions {
            run: lf_cfg.clone(),
            pytest_files: pytest_patterns.clone(),
            ..Default::default()
        },
        None,
        5,
    )
    .await
    .unwrap();
    assert_eq!(run2.report.exit_code, 1);
    assert_eq!((run2.report.passed, run2.report.failed), (1, 1));
    let lf2 = LastFailedStore::load(&layout.last_failed_path);
    assert!(!lf2.failed_by_file.contains_key("tests/test_pyrn.py"));
    assert_eq!(
        lf2.failed_by_file.get("tests/test_legacy.py"),
        Some(&vec!["tests/test_legacy.py::test_legacy_fail".to_owned()])
    );

    // Fix pytest lane failure; run `--lf` -> only pytest lane runs and store becomes empty.
    fs::write(
        repo.join("tests/test_legacy.py"),
        "def test_legacy_ok(): assert True\ndef test_legacy_fail(): assert True\n",
    )
    .unwrap();
    let run3 = execute_unified_run_with_empty_exit_code(
        &UnifiedRunOptions {
            run: lf_cfg.clone(),
            pytest_files: pytest_patterns.clone(),
            ..Default::default()
        },
        None,
        5,
    )
    .await
    .unwrap();
    assert_eq!(run3.report.exit_code, 0);
    assert_eq!((run3.report.passed, run3.report.failed), (1, 0));
    assert_eq!(
        run3.report.hybrid_lane,
        Some(HybridLaneSummary::active(0, 1))
    );
    assert!(LastFailedStore::load(&layout.last_failed_path).is_empty());

    // `--lf --lfnf=none` with empty store -> exit 0 (`last_failed_none`).
    let mut lfnf_none_cfg = lf_cfg;
    lfnf_none_cfg.last_failed_no_failures = LastFailedNoFailures::None;
    let run4 = execute_unified_run_with_empty_exit_code(
        &UnifiedRunOptions {
            run: lfnf_none_cfg,
            pytest_files: pytest_patterns.clone(),
            ..Default::default()
        },
        None,
        5,
    )
    .await
    .unwrap();
    assert_eq!(run4.report.exit_code, 0);
    assert_eq!(run4.report.total_collected, 0);
    assert_eq!(run4.report.worker_limit_reason, "last_failed_none");

    // `-k` matching only one lane -> exit 0 (NEVER exit 5); `-k` matching neither -> exit 5.
    let mut k_pyrn_only = base_run_config(&repo, &cache, &python);
    k_pyrn_only.keyword = Some("test_extra_ok".to_owned());
    let only_pyrn = execute_unified_run_with_empty_exit_code(
        &UnifiedRunOptions {
            run: k_pyrn_only,
            pytest_files: pytest_patterns.clone(),
            ..Default::default()
        },
        None,
        5,
    )
    .await
    .unwrap();
    assert_eq!(only_pyrn.report.exit_code, 0);
    assert_eq!(only_pyrn.report.passed, 1);

    let mut k_pytest_only = base_run_config(&repo, &cache, &python);
    k_pytest_only.keyword = Some("test_legacy_ok".to_owned());
    let only_pytest = execute_unified_run_with_empty_exit_code(
        &UnifiedRunOptions {
            run: k_pytest_only,
            pytest_files: pytest_patterns.clone(),
            ..Default::default()
        },
        None,
        5,
    )
    .await
    .unwrap();
    assert_eq!(only_pytest.report.exit_code, 0);
    assert_eq!(only_pytest.report.passed, 1);

    let mut k_none = base_run_config(&repo, &cache, &python);
    k_none.keyword = Some("no_such_test_anywhere".to_owned());
    let empty_both = execute_unified_run_with_empty_exit_code(
        &UnifiedRunOptions {
            run: k_none,
            pytest_files: pytest_patterns,
            ..Default::default()
        },
        None,
        5,
    )
    .await
    .unwrap();
    assert_eq!(empty_both.report.exit_code, 5);
    assert_eq!(empty_both.report.total_collected, 0);
}

#[tokio::test]
async fn hybrid_combines_coverage_across_both_lanes_before_enforcing_fail_under() {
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
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\npythonpath = .\n",
    )
    .unwrap();
    fs::write(repo.join("pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.join("pkg/mod.py"),
        "def pyrn_path(x):\n    a = x + 1\n    b = a * 2\n    return b\n\n\
         def pytest_path(x):\n    c = x + 10\n    d = c * 3\n    return d\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pyrn.py"),
        "from pkg.mod import pyrn_path\n\ndef test_pyrn_cov():\n    assert pyrn_path(2) == 6\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_legacy.py"),
        "from pkg.mod import pytest_path\n\ndef test_pytest_cov():\n    assert pytest_path(2) == 36\n",
    )
    .unwrap();

    let cov_out = tmp.path().join("merged.coverage");
    let cov_json = tmp.path().join("cov.json");
    let mut cfg = base_run_config(&repo, &cache, &python);
    cfg.cov_sysmon = true;
    cfg.cov_source = vec!["pkg".to_owned()];
    cfg.cov_out = Some(cov_out.clone());
    cfg.cov_report = vec![format!("json:{}", cov_json.display())];
    // Neither lane alone exceeds ~60%, so passing 95% proves both shards were combined!
    cfg.cov_fail_under = Some(95.0);

    let out = execute_unified_run(&UnifiedRunOptions {
        run: cfg,
        pytest_files: vec!["tests/test_legacy.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();

    assert_eq!(out.report.mode, "hybrid");
    assert_eq!(
        out.report.exit_code, 0,
        "combined coverage should pass 95% threshold: {:?}",
        out.report.coverage_threshold_error
    );
    assert!(out.report.coverage_threshold_error.is_none());
    assert!(cov_out.is_file());
    assert!(cov_json.is_file());

    let cov_doc: serde_json::Value = serde_json::from_slice(&fs::read(&cov_json).unwrap()).unwrap();
    let pct = cov_doc["totals"]["percent_covered"].as_f64().unwrap();
    assert!(
        pct >= 99.0,
        "expected ~100% combined coverage across both lanes, got {pct}%: {cov_doc}"
    );
}

#[tokio::test]
async fn hybrid_maxfail_stops_before_second_lane_and_preserves_last_failed() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_pyrn.py"),
        "def test_pyrn_fail(): assert False\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_legacy.py"),
        "def test_legacy_should_not_run():\n    raise AssertionError('should have stopped at maxfail=1')\n",
    )
    .unwrap();

    let mut cfg = base_run_config(&repo, &cache, &python);
    cfg.maxfail = Some(1);
    let out = execute_unified_run(&UnifiedRunOptions {
        run: cfg,
        pytest_files: vec!["tests/test_legacy.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();

    assert_eq!(out.report.mode, "hybrid");
    assert_eq!(out.report.exit_code, 1);
    assert_eq!(out.report.failed, 1);
    assert_eq!(
        out.report.hybrid_lane,
        Some(HybridLaneSummary::active(1, 0))
    );
    assert!(
        out.report
            .results
            .iter()
            .all(|r| r.nodeid.starts_with("tests/test_pyrn.py::"))
    );
}

#[tokio::test]
async fn hybrid_preserves_caller_explicit_nodeids_allowlist_on_quarantined_file() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_fast.py"),
        "def test_fast_unselected():\n    raise AssertionError('unselected file must not run')\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_legacy.py"),
        "def test_selected():\n    assert True\n\n\
         def test_unselected_in_legacy():\n    raise AssertionError('unselected item must not run')\n",
    )
    .unwrap();

    let mut allowlist = std::collections::BTreeMap::new();
    allowlist.insert(
        "tests/test_legacy.py".to_owned(),
        vec!["tests/test_legacy.py::test_selected".to_owned()],
    );

    // Case 1: no original targets + allowlist targeting only a quarantined file.
    let mut cfg = base_run_config(&repo, &cache, &python);
    cfg.explicit_nodeids_by_file = Some(allowlist.clone());
    let out = execute_unified_run(&UnifiedRunOptions {
        run: cfg,
        pytest_files: vec!["tests/test_legacy.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();

    assert_eq!(out.report.exit_code, 0, "{:?}", out.report.results);
    assert_eq!(out.backend, BackendMode::Pyrn);
    assert_eq!(out.report.passed, 1);
    assert_eq!(out.report.failed, 0);
    assert_eq!(out.report.results.len(), 1);
    assert_eq!(
        out.report.results[0].nodeid,
        "tests/test_legacy.py::test_selected"
    );
    assert!(
        out.report
            .hybrid_lane
            .as_ref()
            .and_then(|h| h.skipped_reason.as_deref())
            .is_some_and(|r| r.contains("allowlist")),
        "expected skipped diagnostic, got: {:?}",
        out.report.hybrid_lane
    );

    // Case 2: file target matching the quarantined file + item-level allowlist.
    let mut cfg2 = base_run_config(&repo, &cache, &python);
    cfg2.targets = vec!["tests/test_legacy.py".to_owned()];
    cfg2.explicit_nodeids_by_file = Some(allowlist);
    let out2 = execute_unified_run(&UnifiedRunOptions {
        run: cfg2,
        pytest_files: vec!["tests/test_legacy.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();

    assert_eq!(out2.report.exit_code, 0, "{:?}", out2.report.results);
    assert_eq!(out2.backend, BackendMode::Pyrn);
    assert_eq!(out2.report.passed, 1);
    assert_eq!(out2.report.results.len(), 1);
    assert_eq!(
        out2.report.results[0].nodeid,
        "tests/test_legacy.py::test_selected"
    );
}

#[tokio::test]
async fn hybrid_resolves_parent_dir_components_in_relative_paths_and_globs() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests/unit")).unwrap();
    fs::create_dir_all(repo.join("tests/legacy")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/unit/test_fast.py"),
        "def test_fast(): assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/legacy/test_old.py"),
        "def test_old(): assert True\n",
    )
    .unwrap();

    for pattern in [
        "tests/unit/../legacy/test_old.py",
        "tests/unit/../legacy/*.py",
    ] {
        let cfg = base_run_config(&repo, &cache, &python);
        let out = execute_unified_run(&UnifiedRunOptions {
            run: cfg,
            backend: Some(BackendMode::Pyrn),
            pytest_files: vec![pattern.to_owned()],
            ..Default::default()
        })
        .await
        .unwrap();

        assert_eq!(out.report.mode, "hybrid", "pattern={pattern}");
        assert_eq!(out.report.exit_code, 0, "pattern={pattern}");
        assert_eq!(
            out.report.hybrid_lane,
            Some(HybridLaneSummary::active(1, 1)),
            "pattern={pattern}"
        );
        let legacy = out
            .report
            .results
            .iter()
            .find(|r| r.nodeid == "tests/legacy/test_old.py::test_old")
            .unwrap();
        assert_eq!(legacy.worker_id, "pytest", "pattern={pattern}");
        let fast = out
            .report
            .results
            .iter()
            .find(|r| r.nodeid == "tests/unit/test_fast.py::test_fast")
            .unwrap();
        assert_ne!(fast.worker_id, "pytest", "pattern={pattern}");
    }
}

#[tokio::test]
async fn hybrid_rejects_exit_5_from_nonempty_quarantined_lane() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_pyrn.py"),
        "def test_pyrn_ok(): assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_legacy.py"),
        "import pytest\n\ndef test_bypass():\n    pytest.exit('bypass', returncode=5)\n",
    )
    .unwrap();

    // 1. Test-body `pytest.exit(returncode=5)` on a nonempty quarantined lane must fail with 5.
    let opts = UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Pyrn),
        pytest_files: vec!["tests/test_legacy.py".to_owned()],
        ..Default::default()
    };
    let out = execute_unified_run(&opts).await.unwrap();
    assert_eq!(out.report.mode, "hybrid");
    assert_eq!(out.report.exit_code, 5, "{:?}", out.report);
    assert_eq!(out.report.verdict, ExecVerdict::Failed);

    // Even with `--allow-empty` (`empty_exit_code = 0`), nonempty exit 5 must still fail with 5.
    let out_allow_empty = pyrn_runner::execute_unified_run_with_empty_exit_code(&opts, None, 0)
        .await
        .unwrap();
    assert_eq!(out_allow_empty.report.exit_code, 5);
    assert_eq!(out_allow_empty.report.verdict, ExecVerdict::Failed);

    // 2. Module import-time `pytest.exit(returncode=5)` before collection finishes must also fail.
    fs::write(
        repo.join("tests/test_legacy.py"),
        "import pytest\npytest.exit('import bypass', returncode=5)\ndef test_never(): assert False\n",
    )
    .unwrap();
    let out_import = execute_unified_run(&opts).await.unwrap();
    assert_ne!(
        out_import.report.exit_code, 0,
        "import-time pytest.exit(5) must fail closed: {:?}",
        out_import.report
    );
    assert_ne!(out_import.report.verdict, ExecVerdict::Pass);
}

#[tokio::test]
async fn hybrid_honors_conftest_collect_ignore_and_hooks_in_native_lane() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        concat!(
            "collect_ignore = ['test_legacy_ignored.py']\n",
            "collect_ignore_glob = ['*_glob_ignored.py']\n",
            "\n",
            "def pytest_ignore_collect(collection_path, config):\n",
            "    if collection_path.name == 'test_hook_ignored.py':\n",
            "        return True\n",
            "    return None\n",
        ),
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_fast.py"),
        "def test_fast(): assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_legacy_active.py"),
        "def test_active(): assert True\n",
    )
    .unwrap();
    for ignored in [
        "tests/test_legacy_ignored.py",
        "tests/test_legacy_glob_ignored.py",
        "tests/test_hook_ignored.py",
    ] {
        fs::write(
            repo.join(ignored),
            "raise RuntimeError('ignored file must never be imported')\n",
        )
        .unwrap();
    }

    // 1. Split run with active + ignored quarantined files skips all three ignored files cleanly.
    let out = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Pyrn),
        pytest_files: vec![
            "tests/test_legacy_*.py".to_owned(),
            "tests/test_hook_ignored.py".to_owned(),
        ],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(out.report.mode, "hybrid");
    assert_eq!(
        out.report.exit_code, 0,
        "{:?}",
        out.report.collection_errors
    );
    assert_eq!(out.report.passed, 2);
    assert_eq!(out.report.results.len(), 2);
    assert!(
        out.report
            .results
            .iter()
            .any(|r| r.nodeid == "tests/test_fast.py::test_fast" && r.worker_id != "pytest")
    );
    assert!(
        out.report
            .results
            .iter()
            .any(|r| r.nodeid == "tests/test_legacy_active.py::test_active"
                && r.worker_id == "pytest")
    );

    // 2. When EVERY quarantined file is ignored, native lane collects 0 items cleanly without
    // falling back to `testpaths`/`cwd` (so `test_fast.py` runs exactly once on PyRN).
    let out_all_ignored = execute_unified_run(&UnifiedRunOptions {
        run: base_run_config(&repo, &cache, &python),
        backend: Some(BackendMode::Pyrn),
        pytest_files: vec!["tests/test_legacy_ignored.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(out_all_ignored.report.mode, "hybrid");
    assert_eq!(
        out_all_ignored.report.exit_code, 0,
        "{:?}",
        out_all_ignored.report.collection_errors
    );
    assert_eq!(out_all_ignored.report.passed, 2);
    assert_eq!(
        out_all_ignored
            .report
            .results
            .iter()
            .filter(|r| r.nodeid == "tests/test_fast.py::test_fast")
            .count(),
        1,
        "ignored native lane must not fall back to testpaths and duplicate test_fast"
    );

    // 3. Explicit CLI file targets remain exempt from `collect_ignore`, matching native pytest.
    fs::write(
        repo.join("tests/test_legacy_ignored.py"),
        "def test_explicit_exempt(): assert True\n",
    )
    .unwrap();
    let mut cfg_explicit = base_run_config(&repo, &cache, &python);
    cfg_explicit.targets = vec![
        "tests/test_fast.py".to_owned(),
        "tests/test_legacy_ignored.py".to_owned(),
    ];
    let out_explicit = execute_unified_run(&UnifiedRunOptions {
        run: cfg_explicit,
        backend: Some(BackendMode::Pyrn),
        pytest_files: vec!["tests/test_legacy_ignored.py".to_owned()],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(out_explicit.report.mode, "hybrid");
    assert_eq!(out_explicit.report.exit_code, 0);
    assert_eq!(out_explicit.report.passed, 2);
    assert!(out_explicit.report.results.iter().any(|r| {
        r.nodeid == "tests/test_legacy_ignored.py::test_explicit_exempt" && r.worker_id == "pytest"
    }));
}
