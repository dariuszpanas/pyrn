use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_test_python() -> Option<String> {
    if let Ok(p) = std::env::var("PYRN_TEST_PYTHON")
        && !p.is_empty()
    {
        return Some(p);
    }
    let mut candidates = Vec::new();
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
        let ok = Command::new(&cand)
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

#[test]
fn cli_exits_with_code_2_on_nonexistent_target_and_malformed_nodeid() {
    let repo = tempfile::tempdir().expect("temp repo");
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/test_sample.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");

    let missing = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "tests/does_not_exist.py",
        ])
        .output()
        .expect("run pyrn with missing target");
    assert_eq!(missing.status.code(), Some(2), "{missing:?}");
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.contains("does not exist"),
        "expected actionable error on stderr, got: {stderr}"
    );

    let malformed = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "tests/test_sample.py::",
        ])
        .output()
        .expect("run pyrn with malformed nodeid");
    assert_eq!(malformed.status.code(), Some(2), "{malformed:?}");
    let mal_stderr = String::from_utf8_lossy(&malformed.stderr);
    assert!(
        mal_stderr.contains("empty nodeid selector"),
        "expected malformed selector error on stderr, got: {mal_stderr}"
    );
}

#[test]
fn cli_empty_selection_guard_exits_5_on_non_tia_and_0_on_tia_zero_impact() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache = tempfile::tempdir().expect("temp cache");
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(repo.path().join("README.md"), "# docs\n").unwrap();
    fs::write(
        repo.path().join("tests/test_sample.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // 1. `-k nonexistent --fail-on-empty` -> exits 5 with structured JSON metadata.
    let k_fail = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "-k",
            "nonexistent_selector",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("run -k nonexistent --fail-on-empty");
    assert_eq!(k_fail.status.code(), Some(5), "{k_fail:?}");
    let parsed: serde_json::Value =
        serde_json::from_slice(&k_fail.stdout).expect("valid json output");
    assert_eq!(parsed["exit_code"], 5);
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["empty_selection"], true);
    assert!(
        parsed["receipt"]["summary"]
            .as_str()
            .is_some_and(|s| s.contains("no_tests_collected=true"))
    );

    // 2. `-m nonexistent --no-tests-exit-code 5` -> exits 5 and warns in human output.
    let m_fail = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "-m",
            "nonexistent_marker",
            "--no-tests-exit-code",
            "5",
        ])
        .output()
        .expect("run -m nonexistent --no-tests-exit-code 5");
    assert_eq!(m_fail.status.code(), Some(5), "{m_fail:?}");
    let m_stdout = String::from_utf8_lossy(&m_fail.stdout);
    assert!(
        m_stdout.contains("NO TESTS COLLECTED") && m_stdout.contains("no tests collected"),
        "expected empty-selection diagnostic warning, got: {m_stdout}"
    );

    // 3. Legitimate `--tia` 0-impact run (`--changed README.md`) with `--fail-on-empty` still exits 0!
    let tia_zero = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "README.md",
            "--fail-on-empty",
        ])
        .output()
        .expect("run --tia --changed README.md --fail-on-empty");
    assert_eq!(
        tia_zero.status.code(),
        Some(0),
        "0-impact TIA run must stay exit 0 even with --fail-on-empty: {tia_zero:?}"
    );
    let tia_stdout = String::from_utf8_lossy(&tia_zero.stdout);
    assert!(
        tia_stdout.contains("0 impacted tests"),
        "expected TIA 0-impact notice, got: {tia_stdout}"
    );
}
