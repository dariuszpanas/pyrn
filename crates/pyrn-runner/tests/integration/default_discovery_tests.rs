use pyrn_runner::{
    DaemonResponse, DaemonServeConfig, RunConfig, SlotRole, UnifiedRunOptions, daemon_status,
    daemon_stop, execute_unified_run, serve_daemon,
};
use std::{
    collections::BTreeSet,
    fs,
    process::{Command, Stdio},
    time::Duration,
};

fn python() -> Option<String> {
    let python = std::env::var("PYRN_TEST_PYTHON").unwrap_or_else(|_| "python".to_owned());
    Command::new(&python)
        .args(["-c", "import pytest"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
        .then_some(python)
}

#[tokio::test]
async fn implicit_discovery_matches_pytest_in_cold_cached_warm_and_tia_runs() {
    let Some(python) = python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(repo.join("pkg/tests")).unwrap();
    fs::write(
        repo.join("test_root.py"),
        "def test_root():\n    assert False\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_inside.py"),
        "def test_inside():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("pkg/tests/test_nested.py"),
        "def test_nested():\n    assert True\n",
    )
    .unwrap();
    let collected = Command::new(&python)
        .args(["-m", "pytest", "--collect-only", "-q"])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert!(
        collected.status.success(),
        "{}",
        String::from_utf8_lossy(&collected.stderr)
    );
    let expected: BTreeSet<String> = String::from_utf8_lossy(&collected.stdout)
        .lines()
        .filter(|line| line.contains("::"))
        .map(str::to_owned)
        .collect();
    assert_eq!(expected.len(), 3);
    let ordinary = Command::new(&python)
        .args(["-m", "pytest", "-q"])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert_eq!(ordinary.status.code(), Some(1));
    let mut opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache.clone()),
            collect_only: true,
            trace: true,
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        ..UnifiedRunOptions::default()
    };
    let cold_collection = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        cold_collection
            .report
            .collected_nodeids
            .into_iter()
            .collect::<BTreeSet<_>>(),
        expected
    );
    opts.run.collect_only = false;
    opts.cache = true;
    for _ in 0..2 {
        let run = execute_unified_run(&opts).await.unwrap();
        assert_eq!((run.report.exit_code, run.report.failed), (1, 1), "{run:?}");
        assert_eq!(run.report.passed + run.report.tests_cached, 2, "{run:?}");
    }
    let mut tia = opts.clone();
    tia.tia = true;
    tia.changed_files = vec!["test_root.py".to_owned()];
    let selected = execute_unified_run(&tia).await.unwrap();
    assert_eq!(
        (selected.report.exit_code, selected.report.failed),
        (1, 1),
        "{selected:?}"
    );
    assert_eq!(
        selected
            .impact
            .unwrap()
            .impacted
            .iter()
            .map(|file| file.test_file.as_str())
            .collect::<Vec<_>>(),
        ["test_root.py"]
    );

    let cfg = DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let daemon = tokio::spawn(async move {
        serve_daemon(cfg).await.unwrap();
    });
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(&repo, &python, SlotRole::Verify, Some(&cache)).await
            && workers_total > 0
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready);
    opts.daemon = true;
    opts.run.collect_only = true;
    let warm_collection = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        warm_collection
            .report
            .collected_nodeids
            .into_iter()
            .collect::<BTreeSet<_>>(),
        expected
    );
    opts.run.collect_only = false;
    let warm = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (warm.report.exit_code, warm.report.failed),
        (1, 1),
        "{warm:?}"
    );
    assert_eq!(warm.report.passed + warm.report.tests_cached, 2, "{warm:?}");
    daemon_stop(&repo, &python, SlotRole::Verify, Some(&cache))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), daemon)
        .await
        .unwrap()
        .unwrap();

    // Explicit configuration and invocation targets still narrow pytest collection.
    opts.daemon = false;
    opts.cache = false;
    opts.run.collect_only = true;
    for (filename, body) in [
        ("pytest.ini", "[pytest]\ntestpaths = tests\n"),
        ("custom.ini", "[pytest]\ntestpaths = tests\n"),
    ] {
        fs::write(repo.join(filename), body).unwrap();
        opts.run.config_file = Some(repo.join(filename));
        let scoped = execute_unified_run(&opts).await.unwrap();
        assert_eq!(
            scoped.report.collected_nodeids,
            ["tests/test_inside.py::test_inside"]
        );
    }
    opts.run.extra_pytest_args = vec!["-o".to_owned(), "testpaths=".to_owned()];
    let cleared = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        cleared
            .report
            .collected_nodeids
            .into_iter()
            .collect::<BTreeSet<_>>(),
        expected
    );
    opts.run.extra_pytest_args.clear();
    opts.run.targets = vec!["test_root.py".to_owned()];
    let target = execute_unified_run(&opts).await.unwrap();
    assert_eq!(target.report.collected_nodeids, ["test_root.py::test_root"]);
}
