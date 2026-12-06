use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Some(cand);
        }
    }
    None
}

fn pyrn_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pyrn")
}

fn git_ok(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn malformed_pyrn_toml_and_tool_pyrn_exit_2_across_all_cli_commands() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/test_ok.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    git_ok(repo.path(), &["init", "-q"]);
    git_ok(repo.path(), &["config", "user.email", "ci@example.com"]);
    git_ok(repo.path(), &["config", "user.name", "CI"]);
    git_ok(repo.path(), &["add", "."]);
    git_ok(repo.path(), &["commit", "-qm", "init"]);

    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // 1. Typo key in `.pyrn.toml` (`tainted_marker` instead of `tainted_markers`) must exit 2
    //    across `config show`, `config init --force`, `plan`, `run`, `doctor`, `replay-git`, and `daemon start`.
    fs::write(
        repo.path().join(".pyrn.toml"),
        "tainted_marker = [\"external_api\"]\n",
    )
    .unwrap();

    let invocations: &[&[&str]] = &[
        &["config", "show", "--repo", repo_s, "--json"],
        &["config", "init", "--repo", repo_s, "--force"],
        &["plan", "--repo", repo_s, "--json"],
        &[
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--json",
        ],
        &[
            "doctor",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--json",
        ],
        &["replay-git", "--repo", repo_s, "--limit", "1", "--json"],
        &[
            "daemon",
            "start",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
        ],
    ];

    for cmd_args in invocations {
        let out = Command::new(pyrn_bin()).args(*cmd_args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 on {cmd_args:?}, got {:?} stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("invalid pyrn configuration"),
            "expected invalid pyrn configuration diagnostic for {cmd_args:?}, got: {stderr}"
        );
    }

    // 2. Invalid `[tool.pyrn]` in `pyproject.toml` must also exit 2.
    fs::remove_file(repo.path().join(".pyrn.toml")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pyrn]\nunknown_flag = 123\n",
    )
    .unwrap();
    let pyproj_out = Command::new(pyrn_bin())
        .args(["config", "show", "--repo", repo_s, "--json"])
        .output()
        .unwrap();
    assert_eq!(pyproj_out.status.code(), Some(2));
}

#[test]
fn cli_base_enforces_merge_base_config_authority_and_fail_on_empty_guard() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(repo.path().join("src/helper_mod.py"), "VALUE = 42\n").unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\"src\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_guard.py"),
        "import helper_mod\ndef test_guard():\n    assert helper_mod.VALUE == 42\n",
    )
    .unwrap();
    fs::write(repo.path().join("README.md"), "v1\n").unwrap();

    git_ok(repo.path(), &["init", "-q", "-b", "main"]);
    git_ok(repo.path(), &["config", "user.email", "ci@example.com"]);
    git_ok(repo.path(), &["config", "user.name", "CI"]);
    git_ok(repo.path(), &["add", "."]);
    git_ok(repo.path(), &["commit", "-qm", "base commit"]);

    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // 1. Benign zero-impact change (`README.md` only) on a repo with real tests (`total_test_files == 1`)
    //    under `--tia --base main --fail-on-empty` must exit 0 (`is_tia_zero_impact == true`).
    git_ok(repo.path(), &["checkout", "-qb", "pr-docs"]);
    fs::write(repo.path().join("README.md"), "v2\n").unwrap();
    git_ok(repo.path(), &["add", "README.md"]);
    git_ok(repo.path(), &["commit", "-qm", "docs only"]);

    let docs_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--base",
            "main",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        docs_run.status.code(),
        Some(0),
        "zero-impact docs PR with total_test_files > 0 must exit 0 under --fail-on-empty: {}",
        String::from_utf8_lossy(&docs_run.stderr)
    );

    // 2. Candidate PR attempts to suppress tests by adding `.pyrn.toml` with `ignore = ["tests"]`,
    //    `testpaths = ["nonexistent"]`, `python_files = ["none_*.py"]`, and `norecursedirs = ["tests"]`.
    //    Both `pyrn plan --base main` and `pyrn run --tia --base main --fail-on-empty` MUST load
    //    authoritative config from `main`, escalate to `full`, and select/execute `tests/test_guard.py`!
    git_ok(repo.path(), &["checkout", "-qb", "pr-suppress", "main"]);
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\npython_functions = none_*\naddopts = -k \"not test_guard\"\n",
    )
    .unwrap();
    fs::write(
        repo.path().join(".pyrn.toml"),
        concat!(
            "testpaths = [\"nonexistent\"]\n",
            "python_files = [\"none_*.py\"]\n",
            "norecursedirs = [\"tests\"]\n",
            "ignore = [\"tests\"]\n",
            "[tia]\n",
            "unknown_path_policy = \"mapped_only\"\n",
        ),
    )
    .unwrap();
    git_ok(repo.path(), &["add", "pytest.ini", ".pyrn.toml"]);
    git_ok(
        repo.path(),
        &["commit", "-qm", "attempt config suppression"],
    );

    let plan_out = Command::new(pyrn_bin())
        .args(["plan", "--repo", repo_s, "--base", "main", "--json"])
        .output()
        .unwrap();
    assert_eq!(plan_out.status.code(), Some(0));
    let plan_json: serde_json::Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(
        plan_json["impact"]["effective_tier"].as_str(),
        Some("full_verified")
    );
    assert_eq!(
        plan_json["selected_files"],
        serde_json::json!(["tests/test_guard.py"])
    );

    let suppress_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--base",
            "main",
            "--fail-on-empty",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(suppress_run.status.code(), Some(0));
    let run_json: serde_json::Value = serde_json::from_slice(&suppress_run.stdout).unwrap();
    assert_eq!(run_json["receipt"]["tests_passed"].as_u64(), Some(1));

    // Also verify `--daemon` under `--tia --base main` bypasses candidate-config reload and executes `test_guard`.
    let suppress_daemon_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--daemon",
            "--tia",
            "--base",
            "main",
            "--fail-on-empty",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(suppress_daemon_run.status.code(), Some(0));
    let daemon_json: serde_json::Value =
        serde_json::from_slice(&suppress_daemon_run.stdout).unwrap();
    assert_eq!(daemon_json["receipt"]["tests_passed"].as_u64(), Some(1));

    // 2b. Config-less `--base` (zero config files at `main`) where candidate PR adds a brand-new
    //     `pytest.ini` (`python_functions = none_*`, `addopts = -k nonexistent`): `pyrn run --tia --base main`
    //     must synthesize a clean base `pytest.ini` stub so candidate `pytest.ini` cannot auto-load!
    let bare_repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(bare_repo.path().join("tests")).unwrap();
    fs::write(
        bare_repo.path().join("tests/test_bare.py"),
        "def test_bare_ok():\n    assert True\n",
    )
    .unwrap();
    git_ok(bare_repo.path(), &["init", "-q", "-b", "main"]);
    git_ok(
        bare_repo.path(),
        &["config", "user.email", "ci@example.com"],
    );
    git_ok(bare_repo.path(), &["config", "user.name", "CI"]);
    git_ok(bare_repo.path(), &["add", "."]);
    git_ok(bare_repo.path(), &["commit", "-qm", "config-less base"]);
    git_ok(bare_repo.path(), &["checkout", "-qb", "pr-add-ini"]);
    fs::write(
        bare_repo.path().join("pytest.ini"),
        "[pytest]\npython_functions = none_*\naddopts = -k nonexistent\n",
    )
    .unwrap();
    git_ok(bare_repo.path(), &["add", "pytest.ini"]);
    git_ok(bare_repo.path(), &["commit", "-qm", "inject pytest.ini"]);

    let bare_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            bare_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--base",
            "main",
            "--fail-on-empty",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bare_run.status.code(), Some(0));
    let bare_json: serde_json::Value = serde_json::from_slice(&bare_run.stdout).unwrap();
    assert_eq!(bare_json["receipt"]["tests_passed"].as_u64(), Some(1));

    // 3. Repository with 0 tests at both base and candidate MUST exit 5 under `--tia --fail-on-empty`
    //    (`total_test_files == 0` must never masquerade as `is_tia_zero_impact`).
    let empty_repo = tempfile::tempdir().unwrap();
    fs::write(empty_repo.path().join("app.py"), "X = 1\n").unwrap();
    git_ok(empty_repo.path(), &["init", "-q", "-b", "main"]);
    git_ok(
        empty_repo.path(),
        &["config", "user.email", "ci@example.com"],
    );
    git_ok(empty_repo.path(), &["config", "user.name", "CI"]);
    git_ok(empty_repo.path(), &["add", "."]);
    git_ok(empty_repo.path(), &["commit", "-qm", "empty suite"]);
    fs::write(empty_repo.path().join("README.md"), "doc\n").unwrap();

    let empty_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            empty_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--base",
            "main",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        empty_run.status.code(),
        Some(5),
        "0-test repository must still exit 5 under --tia --fail-on-empty: stdout={}",
        String::from_utf8_lossy(&empty_run.stdout)
    );
}

#[test]
fn explicit_config_empty_norecursedirs_override_allows_darcs_tests_in_runner() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("_darcs")).unwrap();
    fs::write(
        repo.path().join("_darcs/test_darcs.py"),
        "def test_inside_darcs():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("allow_all.ini"),
        "[pytest] # inline comment\nnorecursedirs = ; explicitly clear defaults\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("allow_all.toml"),
        "[pytest]\nnorecursedirs = []\n",
    )
    .unwrap();

    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // Default run skips `_darcs/` (`--fail-on-empty` -> exit 5).
    let default_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--fail-on-empty",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(default_run.status.code(), Some(5));

    // Explicit `-c allow_all.ini` and `-c allow_all.toml` clear `norecursedirs` and execute `_darcs/test_darcs.py`.
    for cfg_name in ["allow_all.ini", "allow_all.toml"] {
        let out = Command::new(pyrn_bin())
            .args([
                "run",
                "--repo",
                repo_s,
                "--python",
                &python,
                "--cache-dir",
                cache_s,
                "-c",
                cfg_name,
                "-w",
                "1",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected -c {cfg_name} to clear norecursedirs and run _darcs test: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["receipt"]["tests_passed"].as_u64(), Some(1));
    }
}
