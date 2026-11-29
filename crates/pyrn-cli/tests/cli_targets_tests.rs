use std::fs;
use std::process::Command;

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
