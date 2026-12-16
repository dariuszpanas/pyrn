//! A nested invocation inherits project configuration, not the project's cwd.
use pyrn_runner::{
    DaemonResponse, DaemonServeConfig, SlotRole, daemon_status, daemon_stop, serve_daemon,
};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

#[test]
fn nested_commands_share_the_inferred_root_and_respect_explicit_dot() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let nested = root.join("tests");
    fs::create_dir_all(&nested).unwrap();
    fs::write(root.join("pytest.ini"), "[pytest]\n").unwrap();
    let python = std::env::var("PYRN_TEST_PYTHON").unwrap_or_else(|_| "python".into());
    for (args, expected) in [
        (&["config", "show"][..], &root),
        (&["config", "show", "--repo", "."][..], &nested),
        (&["doctor"][..], &root),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_pyrn"))
            .current_dir(&nested)
            .env("PYRN_PYTHON", &python)
            .env("PYRN_CACHE_DIR", tmp.path().join("cache"))
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        let resolved = doc.get("doctor").unwrap_or(&doc)["project_root"]
            .as_str()
            .unwrap();
        assert_eq!(
            fs::canonicalize(resolved).unwrap(),
            fs::canonicalize(expected).unwrap()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_cwd_controls_relative_assets_across_cache_and_daemon_runs() {
    let python = std::env::var("PYRN_TEST_PYTHON").unwrap_or_else(|_| "python".into());
    if !Command::new(&python)
        .args(["-c", "import pytest"])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        assert!(std::env::var_os("PYRN_TEST_PYTHON").is_none());
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let tests = root.join("tests");
    let cache = tmp.path().join("cache");
    let trace = tmp.path().join("trace.json");
    fs::create_dir_all(&tests).unwrap();
    fs::write(root.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(root.join("data.txt"), "expected").unwrap();
    fs::write(tests.join("data.txt"), "wrong").unwrap();
    fs::write(
        tests.join("test_data.py"),
        r#"from pathlib import Path

def test_data():
    assert Path("data.txt").read_text() == "expected"
"#,
    )
    .unwrap();

    let invoke = |cwd: &Path, options: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_pyrn"))
            .current_dir(cwd)
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .env("PYRN_INVOCATION_DIR", "../outside")
            .args([
                "run",
                "--json",
                "-w",
                "1",
                "--python",
                &python,
                "--cache-dir",
            ])
            .arg(&cache)
            .arg("--trace-out")
            .arg(&trace)
            .args(options)
            .output()
            .unwrap()
    };

    let seed = invoke(&root, &["--cache"]);
    assert!(seed.status.success(), "{seed:?}");
    let hit = invoke(&root, &["--cache"]);
    assert!(hit.status.success(), "{hit:?}");
    let json: Value = serde_json::from_slice(&hit.stdout).unwrap();
    assert_eq!(json["receipt"]["tests_cached"], 1, "{json}");

    let miss = invoke(&tests, &["--cache", "test_data.py::test_data"]);
    assert_eq!(miss.status.code(), Some(1), "{miss:?}");
    let json: Value = serde_json::from_slice(&miss.stdout).unwrap();
    assert_eq!(json["receipt"]["tests_cached"], 0);
    let exported: Value = serde_json::from_slice(&fs::read(&trace).unwrap()).unwrap();
    let case = &exported["tests"][0];
    assert_eq!(case["nodeid"], "tests/test_data.py::test_data");
    assert!(
        case["read_assets"]
            .as_array()
            .unwrap()
            .contains(&Value::from("tests/data.txt")),
        "{case}"
    );

    // Check the opposite polarity, including startup, import and fixture code.
    fs::write(root.join("data.txt"), "wrong").unwrap();
    fs::write(tests.join("data.txt"), "expected").unwrap();
    fs::write(
        root.join("conftest.py"),
        r#"import os
import pytest
from pathlib import Path

started = Path.cwd()

@pytest.fixture(autouse=True)
def check_invocation(pytestconfig):
    assert "PYRN_INVOCATION_DIR" not in os.environ
    assert pytestconfig.rootpath.resolve() == Path(__file__).resolve().parent
    assert pytestconfig.invocation_params.dir.resolve() == started == Path.cwd()
"#,
    )
    .unwrap();
    let nested = invoke(&tests, &[]);
    assert!(nested.status.success(), "{nested:?}");

    let daemon = tokio::spawn(serve_daemon(DaemonServeConfig {
        project_root: root.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: vec![],
    }));
    for _ in 0..150 {
        if matches!(
            daemon_status(&root, &python, SlotRole::Agent, Some(&cache)).await,
            Ok(DaemonResponse::Status { .. })
        ) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let first = invoke(&tests, &["--daemon"]);
    let explicit = invoke(&tests, &["--daemon", "--repo", "..", "tests/test_data.py"]);
    let again = invoke(&tests, &["--daemon"]);
    daemon_stop(&root, &python, SlotRole::Agent, Some(&cache))
        .await
        .unwrap();
    daemon.await.unwrap().unwrap();
    assert!(first.status.success(), "{first:?}");
    assert_eq!(explicit.status.code(), Some(1), "{explicit:?}");
    assert!(again.status.success(), "{again:?}");
}
