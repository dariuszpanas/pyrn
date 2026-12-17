//! End-to-end CLI tests for `pyrn qualify`.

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
fn cli_qualify_matching_suite_reports_human_summary_and_structured_json() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("pkg/tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = pkg/tests\n").unwrap();
    fs::write(
        repo.join("pkg/tests/test_one.py"),
        "def test_add():\n    assert 2 + 2 == 4\n\ndef test_mul():\n    assert 3 * 3 == 9\n",
    )
    .unwrap();
    fs::write(
        repo.join("pkg/tests/test_two.py"),
        "def test_sub():\n    assert 5 - 2 == 3\n",
    )
    .unwrap();

    // 1. Human summary with `--plain`, `--repo`, `--python`, `-w`, and passthrough `-- -k`.
    let human = pyrn_cmd(tmp.path(), &cache, &python)
        .args([
            "--plain",
            "qualify",
            "--repo",
            repo.to_str().unwrap(),
            "--python",
            &python,
            "-w",
            "2",
            "pkg/tests",
            "--",
            "-k",
            "test_add or test_sub",
        ])
        .output()
        .unwrap();
    assert!(human.status.success(), "{human:?}");
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(stdout.contains("QUALIFIED (100% parity)"), "{stdout}");
    assert!(stdout.contains("2 matched"), "{stdout}");
    assert!(stdout.contains("pytest"), "{stdout}");
    assert!(stdout.contains("pyrn"), "{stdout}");
    assert!(stdout.contains("speedup"), "{stdout}");

    // 2. Structured `--json` output on full suite.
    let json_out = pyrn_cmd(&repo, &cache, &python)
        .args(["qualify", "-w", "2", "--json"])
        .output()
        .unwrap();
    assert!(json_out.status.success(), "{json_out:?}");
    let doc: Value = serde_json::from_slice(&json_out.stdout).expect("valid qualify JSON");
    assert_eq!(doc["schema_version"], "pyrn.v1", "{doc}");
    assert_eq!(doc["command"], "qualify", "{doc}");
    assert_eq!(doc["ok"], true, "{doc}");
    assert_eq!(doc["exit_code"], 0, "{doc}");
    assert_eq!(doc["matched_nodes"], 3, "{doc}");
    assert_eq!(doc["false_greens"], 0, "{doc}");
    assert_eq!(doc["missing_in_pyrn"], 0, "{doc}");
    assert_eq!(doc["extra_in_pyrn"], 0, "{doc}");
    assert_eq!(doc["outcome_mismatches"], 0, "{doc}");
    assert_eq!(doc["pytest"]["passed"], 3, "{doc}");
    assert_eq!(doc["pyrn"]["passed"], 3, "{doc}");
    assert!(doc["timing"]["pytest_ms"].as_u64().unwrap() > 0, "{doc}");
    assert!(doc["timing"]["pyrn_ms"].as_u64().unwrap() > 0, "{doc}");
    assert!(doc["timing"]["speedup"].as_f64().unwrap() > 0.0, "{doc}");
    assert_eq!(doc["divergences"].as_array().unwrap().len(), 0, "{doc}");
    assert_eq!(
        doc["quarantine_candidates"].as_array().unwrap().len(),
        0,
        "{doc}"
    );

    // 3. Nested invocation from subdirectory without `--repo`.
    let nested = pyrn_cmd(&repo.join("pkg"), &cache, &python)
        .args(["qualify", "tests/test_two.py", "--json"])
        .output()
        .unwrap();
    assert!(nested.status.success(), "{nested:?}");
    let nested_doc: Value = serde_json::from_slice(&nested.stdout).unwrap();
    assert_eq!(nested_doc["ok"], true, "{nested_doc}");
    assert_eq!(nested_doc["matched_nodes"], 1, "{nested_doc}");
}

#[test]
fn cli_qualify_false_green_hard_fails_with_rc_1_and_quarantine_candidate() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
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
        "import os\ndef test_false_green():\n    assert os.environ.get('PYTEST_XDIST_WORKER') is not None\n",
    )
    .unwrap();

    // Human mode reports divergence and quarantine candidate file and exits 1.
    let human = pyrn_cmd(&repo, &cache, &python)
        .args(["--plain", "qualify", "-w", "2"])
        .output()
        .unwrap();
    assert_eq!(human.status.code(), Some(1), "{human:?}");
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(stdout.contains("DIVERGED"), "{stdout}");
    assert!(stdout.contains("FALSE GREEN"), "{stdout}");
    assert!(stdout.contains("Quarantine Candidates"), "{stdout}");
    assert!(stdout.contains("tests/test_false_green.py"), "{stdout}");
    assert!(!stdout.contains("tests/test_clean.py"), "{stdout}");

    // JSON mode exits 1 and surfaces false_green + deduplicated quarantine candidate.
    let json_out = pyrn_cmd(&repo, &cache, &python)
        .args(["qualify", "-w", "2", "--json"])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(1), "{json_out:?}");
    let doc: Value = serde_json::from_slice(&json_out.stdout).expect("valid JSON");
    assert_eq!(doc["ok"], false, "{doc}");
    assert_eq!(doc["exit_code"], 1, "{doc}");
    assert_eq!(doc["false_greens"], 1, "{doc}");
    assert_eq!(doc["matched_nodes"], 1, "{doc}");
    let candidates = doc["quarantine_candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1, "{doc}");
    assert_eq!(candidates[0]["path"], "tests/test_false_green.py");
    assert_eq!(candidates[0]["has_false_green"], true);
}

#[test]
fn cli_qualify_missing_node_id_hard_fails_with_rc_1() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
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

def test_kept():
    assert True

if os.environ.get("PYTEST_XDIST_WORKER") is None:
    def test_dropped():
        assert True
"#,
    )
    .unwrap();

    let json_out = pyrn_cmd(&repo, &cache, &python)
        .args(["qualify", "--json"])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(1), "{json_out:?}");
    let doc: Value = serde_json::from_slice(&json_out.stdout).expect("valid JSON");
    assert_eq!(doc["ok"], false, "{doc}");
    assert_eq!(doc["exit_code"], 1, "{doc}");
    assert_eq!(doc["missing_in_pyrn"], 1, "{doc}");
    assert_eq!(doc["pytest"]["exit_code"], 0, "{doc}");
    assert_eq!(doc["pyrn"]["exit_code"], 0, "{doc}");
    let divs = doc["divergences"].as_array().unwrap();
    assert_eq!(divs.len(), 1, "{doc}");
    assert_eq!(divs[0]["kind"], "missing_in_pyrn");
    assert_eq!(divs[0]["nodeid"], "tests/test_dropped.py::test_dropped");
    let candidates = doc["quarantine_candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1, "{doc}");
    assert_eq!(candidates[0]["path"], "tests/test_dropped.py");
}

#[test]
fn cli_qualify_rejects_stateful_and_interactive_flags_with_rc_2_json() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("tests/test_a.py"), "def test_a(): pass\n").unwrap();

    for bad in [
        "--lf",
        "--cache-clear",
        "--cache-show",
        "--pdb",
        "--cov=pkg",
        "-n",
        "--bogus-unknown-pytest-flag",
    ] {
        let out = pyrn_cmd(&repo, &cache, &python)
            .args(["qualify", "--json", "--", bad])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{bad}: {out:?}");
        let doc: Value = serde_json::from_slice(&out.stdout).expect("valid error JSON");
        assert_eq!(doc["command"], "qualify", "{doc}");
        assert_eq!(doc["ok"], false, "{doc}");
        assert_eq!(doc["exit_code"], 2, "{doc}");
        assert!(!doc["error"].as_str().unwrap_or("").is_empty(), "{doc}");
    }

    // `PYTEST_ADDOPTS=--lf` is also rejected cleanly with rc=2 JSON.
    let env_lf = pyrn_cmd(&repo, &cache, &python)
        .env("PYTEST_ADDOPTS", "--lf")
        .args(["qualify", "--json"])
        .output()
        .unwrap();
    assert_eq!(env_lf.status.code(), Some(2), "{env_lf:?}");
    let doc: Value = serde_json::from_slice(&env_lf.stdout).expect("valid error JSON");
    assert_eq!(doc["ok"], false, "{doc}");
    assert_eq!(doc["exit_code"], 2, "{doc}");
    assert!(
        doc["error"]
            .as_str()
            .unwrap_or("")
            .contains("PYTEST_ADDOPTS"),
        "{doc}"
    );
}
