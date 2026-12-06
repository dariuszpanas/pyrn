use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_pyrn");
const ZERO: &str = "0000000000000000000000000000000000000000";

fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("invoke Git fixture command");
    assert!(output.status.success(), "git {args:?}: {output:?}");
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn python() -> Option<String> {
    let mut candidates = std::env::var("PYRN_TEST_PYTHON")
        .ok()
        .into_iter()
        .chain(["python".to_owned(), "python3".to_owned()]);
    candidates.find(|candidate| {
        Command::new(candidate)
            .args(["-c", "import pytest"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    })
}

fn fixture() -> (tempfile::TempDir, String) {
    let repo = tempfile::tempdir().unwrap();
    fs::create_dir(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join(".gitignore"),
        "__pycache__/\n.pytest_cache/\n.pyrn/\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    fs::write(repo.path().join("calc.py"), "def value():\n    return 1\n").unwrap();
    fs::write(
        repo.path().join("tests/test_calc.py"),
        "from calc import value\n\ndef test_value():\n    assert value() == 1\n",
    )
    .unwrap();
    git(repo.path(), &["init", "-q"]);
    git(
        repo.path(),
        &["config", "user.email", "test@example.invalid"],
    );
    git(repo.path(), &["config", "user.name", "Test"]);
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-qm", "passing baseline"]);
    let base = git(repo.path(), &["rev-parse", "HEAD"]);
    (repo, base)
}

fn commit_regression(repo: &Path) -> String {
    fs::write(repo.join("calc.py"), "def value():\n    return 2\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-qm", "committed regression"]);
    git(repo, &["rev-parse", "HEAD"])
}

fn command(repo: &Path, python: &str) -> Command {
    let mut command = Command::new(BIN);
    command
        .args([
            "--plain", "pre-push", "--python", python, "-w", "1", "--json", "--repo",
        ])
        .arg(repo)
        .env_remove("PRE_COMMIT_FROM_REF")
        .env_remove("PRE_COMMIT_TO_REF")
        .env_remove("PRE_COMMIT_LOCAL_BRANCH")
        .env_remove("PYTEST_ADDOPTS");
    command
}

fn assert_failed_test(output: &Output) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["receipt"]["tests_failed"], 1);
}

#[test]
fn pre_commit_range_includes_earlier_commits_in_a_clean_push() {
    let Some(python) = python() else { return };
    let (repo, base) = fixture();
    commit_regression(repo.path());
    fs::write(repo.path().join("README.md"), "Unrelated follow-up\n").unwrap();
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-qm", "unrelated final commit"]);
    let candidate = git(repo.path(), &["rev-parse", "HEAD"]);
    let output = command(repo.path(), &python)
        .env("PRE_COMMIT_FROM_REF", base)
        .env("PRE_COMMIT_TO_REF", candidate)
        .output()
        .unwrap();
    assert_failed_test(&output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("comparing outgoing HEAD"));
}

#[test]
fn pre_commit_unknown_or_missing_base_runs_full_suite_without_cache() {
    let Some(python) = python() else { return };
    let (repo, _) = fixture();
    let candidate = commit_regression(repo.path());
    for base in [
        None,
        Some(ZERO),
        Some("1111111111111111111111111111111111111111"),
    ] {
        let mut command = command(repo.path(), &python);
        command.env("PRE_COMMIT_TO_REF", &candidate);
        if let Some(base) = base {
            command.env("PRE_COMMIT_FROM_REF", base);
        }
        let output = command.output().unwrap();
        assert_failed_test(&output);
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(json["impact"].is_null());
        assert_eq!(json["receipt"]["tests_cached"], 0);
        assert!(String::from_utf8_lossy(&output.stderr).contains("full suite without CAS reads"));
    }
}

#[test]
fn pre_commit_rollback_and_divergence_run_full_suite_without_cache() {
    let Some(python) = python() else { return };
    for diverged in [false, true] {
        let (repo, original) = fixture();
        let candidate = commit_regression(repo.path());
        if diverged {
            git(repo.path(), &["checkout", "--detach", &original]);
        }
        fs::write(repo.path().join("calc.py"), "def value():\n    return 1\n").unwrap();
        fs::write(repo.path().join("README.md"), "Passing remote revision\n").unwrap();
        git(repo.path(), &["add", "."]);
        git(repo.path(), &["commit", "-qm", "passing remote revision"]);
        let remote = git(repo.path(), &["rev-parse", "HEAD"]);
        git(repo.path(), &["checkout", "--detach", &candidate]);
        let output = command(repo.path(), &python)
            .env("PRE_COMMIT_FROM_REF", remote)
            .env("PRE_COMMIT_TO_REF", candidate)
            .output()
            .unwrap();
        assert_failed_test(&output);
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(json["impact"].is_null());
        assert_eq!(json["receipt"]["tests_cached"], 0);
        assert!(String::from_utf8_lossy(&output.stderr).contains("full suite without CAS reads"));
    }
}

#[test]
fn incomplete_pre_commit_metadata_falls_back_to_full_suite() {
    let Some(python) = python() else { return };
    let (repo, _) = fixture();
    commit_regression(repo.path());
    // A partial pair cannot establish the outgoing comparison. The new-branch
    // all-files path may expose LOCAL_BRANCH without FROM_REF/TO_REF.
    for (from_ref, local_branch) in [(Some("HEAD"), None), (None, Some("HEAD"))] {
        let mut command = command(repo.path(), &python);
        if let Some(from_ref) = from_ref {
            command.env("PRE_COMMIT_FROM_REF", from_ref);
        }
        if let Some(local_branch) = local_branch {
            command.env("PRE_COMMIT_LOCAL_BRANCH", local_branch);
        }
        let output = command.output().unwrap();
        assert_failed_test(&output);
        assert!(String::from_utf8_lossy(&output.stderr).contains("full suite without CAS reads"));
    }
}

#[test]
fn pre_commit_unaffected_change_selects_no_tests_and_manifest_always_runs() {
    let Some(python) = python() else { return };
    let (repo, base) = fixture();
    fs::write(repo.path().join("README.md"), "Documentation only\n").unwrap();
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-qm", "documentation"]);
    let output = command(repo.path(), &python)
        .env("PRE_COMMIT_FROM_REF", base)
        .env("PRE_COMMIT_TO_REF", "HEAD")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["receipt"]["tests_selected"], 0);
    let manifest = include_str!("../../../../.pre-commit-hooks.yaml");
    let hook = manifest.split("- id: pyrn-tia").nth(1).unwrap();
    assert!(hook.contains("entry: pyrn pre-push"));
    assert!(hook.contains("always_run: true"));
    assert!(!hook.contains("--base HEAD"));
}

#[test]
fn pre_commit_rejects_unavailable_or_non_head_candidate_and_dirty_checkout() {
    let (repo, base) = fixture();
    commit_regression(repo.path());
    for candidate in [base.as_str(), "1111111111111111111111111111111111111111"] {
        let output = command(repo.path(), "unused-python")
            .env("PRE_COMMIT_TO_REF", candidate)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
    }
    let nested = command(&repo.path().join("tests"), "unused-python")
        .output()
        .unwrap();
    assert_eq!(nested.status.code(), Some(2), "{nested:?}");
    assert!(String::from_utf8_lossy(&nested.stderr).contains("repository root"));
    fs::write(
        repo.path().join("untracked.py"),
        "influences_runtime = True\n",
    )
    .unwrap();
    let output = command(repo.path(), "unused-python").output().unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("clean checkout"));
}

fn native(repo: &Path, python: &str, input: &str) -> Output {
    let mut child = command(repo, python)
        .args(["--git-hook", "origin", "unused-local-remote"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn native_reads_all_updates_before_running_and_ignores_deletions() {
    let (repo, base) = fixture();
    let candidate = commit_regression(repo.path());
    let input = format!(
        "refs/heads/current {candidate} refs/heads/current {base}\nrefs/heads/other {base} refs/heads/other {ZERO}\n"
    );
    let output = native(repo.path(), "unused-python", &input);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("not the checked-out HEAD"));
    let deleted = native(
        repo.path(),
        "unused-python",
        &format!("(delete) {ZERO} refs/heads/old {base}\n"),
    );
    assert_eq!(deleted.status.code(), Some(0), "{deleted:?}");
    let malformed = native(repo.path(), "unused-python", "not an update\n");
    assert_eq!(malformed.status.code(), Some(2), "{malformed:?}");
}

#[test]
fn native_new_branch_and_multiple_bases_fall_back_to_full_suite() {
    let Some(python) = python() else { return };
    let (repo, base) = fixture();
    let candidate = commit_regression(repo.path());
    for input in [
        format!("refs/heads/new {candidate} refs/heads/new {ZERO}\n"),
        format!(
            "refs/heads/a {candidate} refs/heads/a {base}\nrefs/heads/b {candidate} refs/heads/b {candidate}\n"
        ),
    ] {
        let output = native(repo.path(), &python, &input);
        assert_failed_test(&output);
        assert!(String::from_utf8_lossy(&output.stderr).contains("full suite without CAS reads"));
    }
}

fn quote_sh(value: &str) -> String {
    format!("'{}'", value.replace('\\', "/").replace('\'', "'\\''"))
}

fn install_native_hook(repo: &Path, python: &str) {
    let hook = repo.join(".git/hooks/pre-push");
    fs::write(
        &hook,
        format!(
            "#!/bin/sh\nexec {} --plain pre-push --python {} -w 1 --git-hook \"$@\"\n",
            quote_sh(BIN),
            quote_sh(python)
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(hook, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn remote_for(repo: &Path) -> tempfile::TempDir {
    let remote = tempfile::tempdir().unwrap();
    git(remote.path(), &["init", "--bare", "-q"]);
    git(
        repo,
        &["remote", "add", "origin", remote.path().to_str().unwrap()],
    );
    git(repo, &["push", "-q", "origin", "HEAD:refs/heads/main"]);
    remote
}

#[test]
fn actual_git_pre_push_blocks_committed_regression_after_unrelated_commit() {
    let Some(python) = python() else { return };
    let (repo, base) = fixture();
    let remote = remote_for(repo.path());
    commit_regression(repo.path());
    fs::write(repo.path().join("README.md"), "Later unrelated edit\n").unwrap();
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-qm", "later unrelated edit"]);
    install_native_hook(repo.path(), &python);
    let output = Command::new("git")
        .args(["push", "origin", "HEAD:refs/heads/main"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("comparing outgoing HEAD"));
    assert_eq!(git(remote.path(), &["rev-parse", "refs/heads/main"]), base);
}

#[test]
fn actual_git_pre_push_blocks_force_push_rollback_and_divergence() {
    let Some(python) = python() else { return };
    for diverged in [false, true] {
        let (repo, original) = fixture();
        let candidate = commit_regression(repo.path());
        if diverged {
            git(repo.path(), &["checkout", "--detach", &original]);
        }
        fs::write(repo.path().join("calc.py"), "def value():\n    return 1\n").unwrap();
        fs::write(repo.path().join("README.md"), "Passing remote revision\n").unwrap();
        git(repo.path(), &["add", "."]);
        git(repo.path(), &["commit", "-qm", "passing remote revision"]);
        let remote_tip = git(repo.path(), &["rev-parse", "HEAD"]);
        let remote = remote_for(repo.path());
        git(repo.path(), &["checkout", "--detach", &candidate]);
        install_native_hook(repo.path(), &python);
        let output = Command::new("git")
            .args(["push", "--force", "origin", "HEAD:refs/heads/main"])
            .current_dir(repo.path())
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("full suite without CAS reads"));
        assert_eq!(
            git(remote.path(), &["rev-parse", "refs/heads/main"]),
            remote_tip
        );
    }
}

#[test]
fn actual_git_pre_push_rejects_second_non_head_update() {
    let (repo, base) = fixture();
    let remote = remote_for(repo.path());
    git(repo.path(), &["branch", "other", &base]);
    fs::write(
        repo.path().join("README.md"),
        "Current branch documentation\n",
    )
    .unwrap();
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-qm", "documentation"]);
    install_native_hook(repo.path(), "unused-python");
    let output = Command::new("git")
        .args([
            "push",
            "origin",
            "HEAD:refs/heads/main",
            "other:refs/heads/other",
        ])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("not the checked-out HEAD"));
    assert_eq!(git(remote.path(), &["rev-parse", "refs/heads/main"]), base);
}

#[test]
fn actual_git_pre_push_accepts_passing_committed_changes() {
    let Some(python) = python() else { return };
    let (repo, _) = fixture();
    let remote = remote_for(repo.path());
    fs::write(repo.path().join("calc.py"), "def value():\n    return 3\n").unwrap();
    fs::write(
        repo.path().join("tests/test_calc.py"),
        "from calc import value\n\ndef test_value():\n    assert value() == 3\n",
    )
    .unwrap();
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-qm", "passing change"]);
    let candidate = git(repo.path(), &["rev-parse", "HEAD"]);
    install_native_hook(repo.path(), &python);
    let output = Command::new("git")
        .args(["push", "origin", "HEAD:refs/heads/main"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        git(remote.path(), &["rev-parse", "refs/heads/main"]),
        candidate
    );
}
