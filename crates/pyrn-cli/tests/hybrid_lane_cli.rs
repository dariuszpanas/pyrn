//! End-to-end CLI tests for the per-file hybrid `pytest` quarantine lane
//! (`--pytest-files` and `.pyrn.toml` `[runner].pytest_files`).

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

fn find_test_python() -> Option<String> {
    if let Ok(p) = std::env::var("PYRN_TEST_PYTHON")
        && !p.trim().is_empty()
    {
        return Some(p);
    }
    for cand in ["python", "python3"] {
        if Command::new(cand)
            .args(["-c", "import pytest"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return Some(cand.to_owned());
        }
    }
    None
}

fn python_has_coverage(python: &str) -> bool {
    Command::new(python)
        .args(["-c", "import coverage"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn pyrn_cmd(cwd: &Path, cache: &Path, python: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pyrn"));
    cmd.current_dir(cwd)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .env_remove("PYTEST_ADDOPTS")
        .env_remove("PYTEST_PLUGINS")
        .env("PYRN_PYTHON", python)
        .env("PYRN_CACHE_DIR", cache);
    cmd
}

#[test]
fn cli_hybrid_lane_prints_summary_and_merges_junit_json_ndjson_and_coverage() {
    let Some(python) = find_test_python() else {
        return;
    };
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
        repo.join("pkg/calc.py"),
        "def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pyrn.py"),
        "from pkg.calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pyrn_extra.py"),
        "def test_extra():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_legacy.py"),
        "from pkg.calc import mul\n\ndef test_mul():\n    assert mul(3, 4) == 12\n",
    )
    .unwrap();

    // 1. Repeatable `--pytest-files` flag: 1-line human summary + merged JUnit XML.
    let junit_path = tmp.path().join("hybrid-junit.xml");
    let human = pyrn_cmd(&repo, &cache, &python)
        .args([
            "--plain",
            "run",
            "--pytest-files",
            "tests/test_legacy.py",
            "--junitxml",
            junit_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(human.status.success(), "{human:?}");
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        stdout.contains("2 files via pyrn, 1 file via pytest lane"),
        "missing 1-line hybrid lane summary in stdout:\n{stdout}"
    );
    assert!(stdout.contains("3 passed"), "{stdout}");
    let xml = fs::read_to_string(&junit_path).unwrap();
    assert!(xml.contains("tests=\"3\""), "{xml}");
    assert!(xml.contains("test_add"), "{xml}");
    assert!(xml.contains("test_extra"), "{xml}");
    assert!(xml.contains("test_mul"), "{xml}");

    // 2. `.pyrn.toml` `[runner].pytest_files` + `--json` structured output.
    fs::write(
        repo.join(".pyrn.toml"),
        "[runner]\npytest_files = [\"tests/test_legacy.py\"]\n",
    )
    .unwrap();
    let json_out = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--json"])
        .output()
        .unwrap();
    assert!(json_out.status.success(), "{json_out:?}");
    let doc: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["receipt"]["tests_passed"], 3);
    assert_eq!(doc["hybrid_lane"]["pyrn_files"], 2, "{doc}");
    assert_eq!(doc["hybrid_lane"]["pytest_files"], 1, "{doc}");
    assert!(doc["hybrid_lane"].get("skipped_reason").is_none(), "{doc}");

    // 3. `--ndjson` emits a single unified run_started / test_finished* / run_finished stream.
    let ndjson_out = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--ndjson"])
        .output()
        .unwrap();
    assert!(ndjson_out.status.success(), "{ndjson_out:?}");
    let events: Vec<Value> = String::from_utf8_lossy(&ndjson_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid NDJSON event"))
        .collect();
    assert_eq!(
        events.iter().filter(|e| e["type"] == "run_started").count(),
        1,
        "{events:?}"
    );
    assert_eq!(events[0]["mode"], "hybrid", "{events:?}");
    assert_eq!(
        events
            .iter()
            .filter(|e| e["type"] == "test_finished")
            .count(),
        3,
        "{events:?}"
    );
    assert_eq!(events.last().unwrap()["type"], "run_finished");
    assert_eq!(events.last().unwrap()["passed"], 3);

    // 4. Fail-closed diagnostic emitted when `--backend=pytest` or `--cache` is active.
    let skipped_out = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--backend=pytest", "--json"])
        .output()
        .unwrap();
    assert!(skipped_out.status.success(), "{skipped_out:?}");
    let stderr = String::from_utf8_lossy(&skipped_out.stderr);
    assert!(
        stderr.contains("hybrid pytest_files lane skipped"),
        "expected fail-closed diagnostic on stderr, got:\n{stderr}"
    );
    let skipped_doc: Value = serde_json::from_slice(&skipped_out.stdout).unwrap();
    assert!(
        skipped_doc["hybrid_lane"]["skipped_reason"]
            .as_str()
            .is_some_and(|s| s.contains("--backend=pytest")),
        "{skipped_doc}"
    );

    // 5. Combined coverage across both lanes via CLI.
    if python_has_coverage(&python) {
        let cov_out = tmp.path().join("cli.coverage");
        let cov_run = pyrn_cmd(&repo, &cache, &python)
            .args([
                "run",
                "--cov-sysmon",
                "--cov-source=pkg",
                "--cov-out",
                cov_out.to_str().unwrap(),
                "--cov-fail-under=95",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(cov_run.status.success(), "{cov_run:?}");
        assert!(cov_out.is_file());
        let cov_doc: Value = serde_json::from_slice(&cov_run.stdout).unwrap();
        assert_eq!(cov_doc["ok"], true, "{cov_doc}");
        assert!(cov_doc.get("coverage_threshold_error").is_none());
    }

    // 6. Nested subdirectory invocation rebases relative `--pytest-files` cleanly,
    // including parent-relative paths (`../legacy/test_old.py`) and globs (`../legacy/*.py`).
    fs::remove_file(repo.join(".pyrn.toml")).unwrap();
    let nested = pyrn_cmd(&repo.join("tests"), &cache, &python)
        .args(["run", "--pytest-files", "test_legacy.py", "--json"])
        .output()
        .unwrap();
    assert!(nested.status.success(), "{nested:?}");
    let nested_doc: Value = serde_json::from_slice(&nested.stdout).unwrap();
    assert_eq!(nested_doc["ok"], true, "{nested_doc}");
    assert_eq!(nested_doc["hybrid_lane"]["pyrn_files"], 2, "{nested_doc}");
    assert_eq!(nested_doc["hybrid_lane"]["pytest_files"], 1, "{nested_doc}");

    fs::create_dir_all(repo.join("tests/unit")).unwrap();
    fs::create_dir_all(repo.join("tests/legacy")).unwrap();
    fs::write(
        repo.join("tests/unit/test_sub_fast.py"),
        "def test_sub_fast(): assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/legacy/test_old.py"),
        "def test_old(): assert True\n",
    )
    .unwrap();
    for pat in ["../legacy/test_old.py", "../legacy/*.py"] {
        let parent_rel = pyrn_cmd(&repo.join("tests/unit"), &cache, &python)
            .args([
                "run",
                "--backend=pyrn",
                "test_sub_fast.py",
                "../legacy/test_old.py",
                "--pytest-files",
                pat,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            parent_rel.status.success(),
            "pat={pat} failed: {parent_rel:?}"
        );
        let parent_doc: Value = serde_json::from_slice(&parent_rel.stdout).unwrap();
        assert_eq!(parent_doc["ok"], true, "pat={pat} doc={parent_doc}");
        assert_eq!(
            parent_doc["hybrid_lane"]["pyrn_files"], 1,
            "pat={pat} doc={parent_doc}"
        );
        assert_eq!(
            parent_doc["hybrid_lane"]["pytest_files"], 1,
            "pat={pat} doc={parent_doc}"
        );
    }
}
