use pyrn_runner::{
    ConfidenceTier, DaemonResponse, DaemonServeConfig, ExecVerdict, RunConfig, SlotRole,
    UnifiedRunOptions, daemon_status, daemon_stop, execute_unified_run, serve_daemon,
};
use std::{fs, path::Path, time::Duration};

fn test_python() -> Option<String> {
    if let Ok(python) = std::env::var("PYRN_TEST_PYTHON") {
        assert!(
            std::process::Command::new(&python)
                .args(["-c", "import pytest"])
                .status()
                .expect("configured Python")
                .success()
        );
        return Some(python);
    }
    ["python", "python3"]
        .into_iter()
        .find(|python| {
            std::process::Command::new(python)
                .args(["-c", "import pytest"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        })
        .map(str::to_owned)
}

fn options(
    repo: &Path,
    cache: &Path,
    python: &str,
    daemon: bool,
    markers: Option<&str>,
) -> UnifiedRunOptions {
    UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.to_owned(),
            python_exe: python.to_owned(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.to_owned()),
            markers: markers.map(str::to_owned),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon,
        cache: true,
        ..UnifiedRunOptions::default()
    }
}

async fn start(
    repo: &Path,
    cache: &Path,
    python: &str,
    markers: &str,
) -> tokio::task::JoinHandle<()> {
    let cfg = DaemonServeConfig {
        project_root: repo.to_owned(),
        python_exe: python.to_owned(),
        config_file: None,
        markers: Some(markers.to_owned()),
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.to_owned()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move {
        serve_daemon(cfg).await.expect("serve daemon");
    });
    for _ in 0..100 {
        if let Ok(DaemonResponse::Status {
            workers_total,
            marker_selection,
            ..
        }) = daemon_status(repo, python, SlotRole::Verify, Some(cache)).await
            && workers_total > 0
        {
            assert_eq!(
                marker_selection
                    .expect("selection contract")
                    .markers
                    .as_deref(),
                Some(markers)
            );
            return handle;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon did not become ready");
}

async fn stop(repo: &Path, cache: &Path, python: &str, handle: tokio::task::JoinHandle<()>) {
    daemon_stop(repo, python, SlotRole::Verify, Some(cache))
        .await
        .expect("stop daemon");
    tokio::time::timeout(Duration::from_secs(20), handle)
        .await
        .expect("daemon stopped")
        .unwrap();
}

fn fixture(repo: &Path, failing: bool) {
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\nmarkers =\n    fast: selected parameter\n",
    )
    .unwrap();
    let condition = if failing { "x == 1" } else { "x in (1, 2)" };
    fs::write(repo.join("tests/test_marker.py"), format!(
        "import pytest\n\n@pytest.mark.parametrize('x', [pytest.param(1, marks=pytest.mark.fast), 2])\ndef test_case(x):\n    assert {condition}\n"
    )).unwrap();
}

#[tokio::test]
async fn inherited_daemon_marker_never_seeds_or_reads_an_unfiltered_family() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fixture(&repo, true);
    let handle = start(&repo, &cache, &python, "fast").await;
    let warm = execute_unified_run(&options(&repo, &cache, &python, true, None))
        .await
        .unwrap();
    assert_eq!(
        (
            warm.report.exit_code,
            warm.report.passed,
            warm.report.failed,
            warm.report.tests_cached,
            warm.cache_seeded
        ),
        (0, 1, 0, 0, 1),
        "{warm:?}"
    );
    assert_eq!(
        warm.report
            .daemon_marker_selection
            .unwrap()
            .markers
            .as_deref(),
        Some("fast")
    );
    let hit = execute_unified_run(&options(&repo, &cache, &python, true, None))
        .await
        .unwrap();
    assert_eq!(
        (hit.report.exit_code, hit.report.tests_cached),
        (0, 1),
        "{hit:?}"
    );

    // Clearing the startup default and overriding it must both execute the failing member.
    for marker in ["", "not fast"] {
        let run = execute_unified_run(&options(&repo, &cache, &python, true, Some(marker)))
            .await
            .unwrap();
        assert_eq!(
            (
                run.report.exit_code,
                run.report.failed,
                run.report.tests_cached,
                run.cache_seeded
            ),
            (1, 1, 0, 0),
            "{marker:?}: {run:?}"
        );
        assert_eq!(run.report.verdict, ExecVerdict::Failed);
    }
    stop(&repo, &cache, &python, handle).await;
    let cold = execute_unified_run(&options(&repo, &cache, &python, false, None))
        .await
        .unwrap();
    assert_eq!(
        (
            cold.report.exit_code,
            cold.report.total_collected,
            cold.report.passed,
            cold.report.failed,
            cold.report.tests_cached,
            cold.cache_seeded
        ),
        (1, 2, 1, 1, 0, 0),
        "{cold:?}"
    );
    let filtered = execute_unified_run(&options(&repo, &cache, &python, false, Some("fast")))
        .await
        .unwrap();
    assert_eq!(filtered.report.exit_code, 0, "{filtered:?}");
    assert_eq!(filtered.report.passed + filtered.report.tests_cached, 1);
    assert_eq!(filtered.report.failed, 0);

    // A new daemon with another default cannot consume the former daemon's passing subset.
    let handle = start(&repo, &cache, &python, "not fast").await;
    let changed = execute_unified_run(&options(&repo, &cache, &python, true, None))
        .await
        .unwrap();
    assert_eq!(
        (
            changed.report.exit_code,
            changed.report.failed,
            changed.report.tests_cached,
            changed.cache_seeded
        ),
        (1, 1, 0, 0),
        "{changed:?}"
    );
    stop(&repo, &cache, &python, handle).await;
}

#[tokio::test]
async fn cold_unfiltered_family_cannot_replace_a_filtered_daemon_request() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fixture(&repo, false);
    let cold = execute_unified_run(&options(&repo, &cache, &python, false, None))
        .await
        .unwrap();
    assert_eq!((cold.report.passed, cold.cache_seeded), (2, 1), "{cold:?}");
    let handle = start(&repo, &cache, &python, "fast").await;
    let warm = execute_unified_run(&options(&repo, &cache, &python, true, None))
        .await
        .unwrap();
    assert_eq!(
        (
            warm.report.total_collected,
            warm.report.passed,
            warm.report.tests_cached,
            warm.cache_seeded
        ),
        (1, 1, 0, 1),
        "{warm:?}"
    );
    stop(&repo, &cache, &python, handle).await;
}
