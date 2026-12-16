//! Session and Config objects belong to one pytest invocation.
use std::fs;
use std::time::Duration;

use pyrn_runner::RunConfig;
use pyrn_runner::daemon::{
    DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon, serve_daemon,
};

async fn full_then_subset(owner: Option<&str>) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("pytest.ini"), "[pytest]\n").unwrap();
    let operation = match owner {
        Some(name) => format!("{name}.total = getattr({name}, 'total', len(session.items))"),
        None => "assert len(session.items) in (2, 4)".to_owned(),
    };
    fs::write(
        root.join("conftest.py"),
        format!("def pytest_collection_finish(session):\n    {operation}\n"),
    )
    .unwrap();
    let check = owner.map_or("True".to_owned(), |name| {
        format!("request.{name}.total == 4")
    });
    for i in 0..4 {
        fs::write(
            root.join(format!("test_{i}.py")),
            format!(
                r#"import os
from pathlib import Path

def test_count(request):
    (Path(__file__).parents[1] / f"pid-{{os.getpid()}}").touch()
    assert {check}
"#
            ),
        )
        .unwrap();
    }
    let mut cfg = RunConfig {
        project_root: root.clone(),
        cache_dir: Some(tmp.path().join("cache")),
        python_exe: std::env::var("PYRN_TEST_PYTHON")
            .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into()),
        workers: Some(2),
        ..RunConfig::default()
    };
    let server = DaemonServeConfig {
        project_root: root.clone(),
        python_exe: cfg.python_exe.clone(),
        workers: cfg.workers,
        role: cfg.role,
        cache_dir: cfg.cache_dir.clone(),
        config_file: None,
        markers: None,
        extra_pytest_args: vec![],
        sqlite_template: false,
    };
    let handle = tokio::spawn(serve_daemon(server));
    for _ in 0..200 {
        if daemon_status(&root, &cfg.python_exe, cfg.role, cfg.cache_dir.as_deref())
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
    let full = execute_via_daemon(&cfg).await;
    cfg.targets = vec!["test_0.py".into(), "test_2.py".into()];
    let subset = execute_via_daemon(&cfg).await;
    daemon_stop(&root, &cfg.python_exe, cfg.role, cfg.cache_dir.as_deref())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let full = full.unwrap();
    assert_eq!((full.exit_code, full.passed), (0, 4), "{full:?}");
    let subset = subset.unwrap();
    if owner.is_some() {
        assert_eq!(
            (subset.exit_code, subset.failed),
            (1, 2),
            "{owner:?}: {subset:?}"
        );
    } else {
        assert_eq!((subset.exit_code, subset.passed), (0, 2), "{subset:?}");
        let pids = fs::read_dir(tmp.path())
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("pid-")
            })
            .count();
        assert_eq!(pids, 2, "an inert hook should keep the same worker pool");
    }
}

#[tokio::test]
async fn daemon_collection_attributes_cannot_outlive_a_request() {
    full_then_subset(Some("session.config")).await;
    full_then_subset(Some("session")).await;
    full_then_subset(None).await;
}
