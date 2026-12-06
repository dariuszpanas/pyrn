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

    // Explicitly targeting `_darcs` (`pyrn run _darcs`) or configuring `-o testpaths=_darcs`
    // with default `norecursedirs` must collect `_darcs/test_darcs.py` while still excluding
    // `_darcs/.nested_hidden/test_ignored.py` strictly below `_darcs`.
    fs::create_dir_all(repo.path().join("_darcs/.nested_hidden")).unwrap();
    fs::write(
        repo.path().join("_darcs/.nested_hidden/test_ignored.py"),
        "def test_should_stay_excluded():\n    assert False\n",
    )
    .unwrap();

    let explicit_dir_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--cache",
            "-w",
            "1",
            "--json",
            "_darcs",
        ])
        .output()
        .unwrap();
    assert_eq!(
        explicit_dir_run.status.code(),
        Some(0),
        "explicit directory target _darcs must run _darcs/test_darcs.py under default norecursedirs: stdout={} stderr={}",
        String::from_utf8_lossy(&explicit_dir_run.stdout),
        String::from_utf8_lossy(&explicit_dir_run.stderr)
    );
    let explicit_dir_json: serde_json::Value =
        serde_json::from_slice(&explicit_dir_run.stdout).unwrap();
    assert_eq!(
        explicit_dir_json["receipt"]["tests_passed"].as_u64(),
        Some(1)
    );

    let testpaths_override_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--json",
            "--",
            "-o",
            "testpaths=_darcs",
        ])
        .output()
        .unwrap();
    assert_eq!(testpaths_override_run.status.code(), Some(0));
    let tp_json: serde_json::Value =
        serde_json::from_slice(&testpaths_override_run.stdout).unwrap();
    assert_eq!(tp_json["receipt"]["tests_passed"].as_u64(), Some(1));
}

#[test]
fn base_ref_authority_isolates_cas_across_different_base_configs_and_hits_same_base() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(repo.path().join("app.py"), "VAL = 1\n").unwrap();
    fs::write(
        repo.path().join("tests/test_warn.py"),
        "import warnings\nfrom app import VAL\n\ndef test_emits_warning():\n    warnings.warn('dep', UserWarning)\n    assert VAL >= 1\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\nfilterwarnings = ignore\n",
    )
    .unwrap();

    git_ok(repo.path(), &["init", "-q", "-b", "base-ignore"]);
    git_ok(repo.path(), &["config", "user.email", "ci@example.com"]);
    git_ok(repo.path(), &["config", "user.name", "CI"]);
    git_ok(repo.path(), &["add", "."]);
    git_ok(repo.path(), &["commit", "-qm", "base-ignore"]);

    // Create `base-error` where `filterwarnings = error` turns `UserWarning` into a test failure.
    git_ok(repo.path(), &["checkout", "-qb", "base-error"]);
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\nfilterwarnings = error\n",
    )
    .unwrap();
    git_ok(repo.path(), &["add", "pytest.ini"]);
    git_ok(repo.path(), &["commit", "-qm", "base-error"]);

    // Candidate checkout branched from `base-error` modifying only `app.py` (so `pytest.ini`
    // in the candidate working tree equals `base-error` and `StrictImpacted` does NOT trigger
    // `FullVerified` fallback when diffed against `base-error`).
    git_ok(repo.path(), &["checkout", "-qb", "candidate"]);
    fs::write(repo.path().join("app.py"), "VAL = 2\n").unwrap();
    git_ok(repo.path(), &["add", "app.py"]);
    git_ok(repo.path(), &["commit", "-qm", "touch app"]);

    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // 1. Run `candidate` against `--base base-ignore` with `--cache`: authoritative `base-ignore`
    //    `filterwarnings = ignore` passes and seeds CAS (including cross-tier `StrictImpacted`).
    let run_ignore = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--cache",
            "--base",
            "base-ignore",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_ignore.status.code(),
        Some(0),
        "expected --base base-ignore to pass under filterwarnings=ignore: stdout={} stderr={}",
        String::from_utf8_lossy(&run_ignore.stdout),
        String::from_utf8_lossy(&run_ignore.stderr)
    );
    let ignore_json: serde_json::Value = serde_json::from_slice(&run_ignore.stdout).unwrap();
    assert_eq!(ignore_json["receipt"]["tests_passed"].as_u64(), Some(1));
    assert_eq!(ignore_json["cache_seeded"].as_u64(), Some(1));

    // 2. Run the EXACT SAME `candidate` checkout against `--base base-error` with `--cache`:
    //    must NOT collide with `base-ignore`'s CAS entry; must execute under `filterwarnings = error`
    //    and fail with exit code 1!
    let run_error = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--cache",
            "--base",
            "base-error",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_error.status.code(),
        Some(1),
        "expected --base base-error to miss base-ignore CAS and fail under filterwarnings=error: stdout={} stderr={}",
        String::from_utf8_lossy(&run_error.stdout),
        String::from_utf8_lossy(&run_error.stderr)
    );
    let error_json: serde_json::Value = serde_json::from_slice(&run_error.stdout).unwrap();
    assert_eq!(error_json["receipt"]["tests_cached"].as_u64(), Some(0));
    assert_eq!(error_json["receipt"]["tests_failed"].as_u64(), Some(1));

    // 3. Branch `candidate-ignore` from `base-ignore` touching only `app.py` and run `--tia --cache --base base-ignore`
    //    twice: ephemeral base-config directory names must NOT perturb `cas_env_fp`, so the second
    //    run hits CAS cleanly (`tests_cached == 1`).
    git_ok(
        repo.path(),
        &["checkout", "-qb", "candidate-ignore", "base-ignore"],
    );
    fs::write(repo.path().join("app.py"), "VAL = 3\n").unwrap();
    git_ok(repo.path(), &["add", "app.py"]);
    git_ok(repo.path(), &["commit", "-qm", "touch app on ignore base"]);

    let seed_same_base = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--cache",
            "--base",
            "base-ignore",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(seed_same_base.status.code(), Some(0));

    let hit_same_base = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--cache",
            "--base",
            "base-ignore",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(hit_same_base.status.code(), Some(0));
    let hit_json: serde_json::Value = serde_json::from_slice(&hit_same_base.stdout).unwrap();
    assert_eq!(
        hit_json["receipt"]["tests_cached"].as_u64(),
        Some(1),
        "expected repeated --tia --cache --base base-ignore run to hit CAS deterministically: {hit_json}"
    );

    // 4. Empty-collection caching (`-m slow` deselecting `test_emits_warning`) under `--tia --cache --base`:
    //    `pyrn_worker.py` must recognize `trusted_config_root` so Run 1 seeds `collection_empty_cache`
    //    and Run 2 short-circuits with `limiting_factor == "all_cached"` (0 workers booted).
    let seed_empty_coll = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--cache",
            "--base",
            "base-ignore",
            "-m",
            "slow",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(seed_empty_coll.status.code(), Some(0));

    let hit_empty_coll = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--cache",
            "--base",
            "base-ignore",
            "-m",
            "slow",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(hit_empty_coll.status.code(), Some(0));
    let seed_empty_json: serde_json::Value =
        serde_json::from_slice(&seed_empty_coll.stdout).unwrap();
    let seed_summary = seed_empty_json["receipt"]["summary"].as_str().unwrap_or("");
    assert!(
        !seed_summary.contains("workers=0(all_cached)"),
        "first -m slow run must collect via worker before seeding: {seed_summary}"
    );
    let hit_empty_json: serde_json::Value = serde_json::from_slice(&hit_empty_coll.stdout).unwrap();
    let hit_summary = hit_empty_json["receipt"]["summary"].as_str().unwrap_or("");
    assert!(
        hit_summary.contains("workers=0(all_cached)"),
        "expected second --tia --cache --base -m slow run to hit collection_empty_cache: {hit_empty_json}"
    );

    // 5. Explicit relative `-o pythonpath=src` override under `--tia --base`: must be rebased
    //    against `project_root` rather than the ephemeral base snapshot directory so imports from
    //    `src/` succeed instead of failing with `ModuleNotFoundError`.
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::write(repo.path().join("src/ext_pkg.py"), "MAGIC = 42\n").unwrap();
    fs::write(
        repo.path().join("tests/test_src_import.py"),
        "from ext_pkg import MAGIC\n\ndef test_src_override_import():\n    assert MAGIC == 42\n",
    )
    .unwrap();
    let py_path_override = Command::new(pyrn_bin())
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
            "base-ignore",
            "-w",
            "1",
            "--json",
            "--",
            "-o",
            "pythonpath=src",
        ])
        .output()
        .unwrap();
    assert_eq!(
        py_path_override.status.code(),
        Some(0),
        "expected --tia --base -- -o pythonpath=src to resolve src against project_root: stdout={} stderr={}",
        String::from_utf8_lossy(&py_path_override.stdout),
        String::from_utf8_lossy(&py_path_override.stderr)
    );
    let pp_json: serde_json::Value = serde_json::from_slice(&py_path_override.stdout).unwrap();
    assert!(
        pp_json["receipt"]["tests_passed"].as_u64().unwrap_or(0) >= 1,
        "expected test_src_override_import to pass: {pp_json}"
    );
}

#[test]
fn run_tia_base_pytest_addopts_pythonpath_override_replaces_and_clears_base_pythonpath() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    git_ok(repo.path(), &["init"]);
    git_ok(repo.path(), &["config", "user.email", "test@example.com"]);
    git_ok(repo.path(), &["config", "user.name", "Test"]);

    fs::create_dir_all(repo.path().join("old_pkg")).unwrap();
    fs::create_dir_all(repo.path().join("new_pkg")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\ntestpaths = tests\npythonpath = old_pkg\n",
    )
    .unwrap();
    fs::write(repo.path().join("old_pkg/mod_x.py"), "WHO = 'old'\n").unwrap();
    fs::write(repo.path().join("new_pkg/mod_x.py"), "WHO = 'new'\n").unwrap();
    fs::write(
        repo.path().join("tests/test_which_pkg.py"),
        "from mod_x import WHO\n\ndef test_who():\n    assert WHO == 'new_v2'\n",
    )
    .unwrap();
    git_ok(repo.path(), &["add", "."]);
    git_ok(
        repo.path(),
        &["commit", "-m", "base with old_pkg pythonpath"],
    );
    git_ok(repo.path(), &["branch", "base-pp"]);

    // Candidate edits ONLY `WHO` in `new_pkg/mod_x.py`; under `PYTEST_ADDOPTS="-o pythonpath=new_pkg"`,
    // TIA must resolve `mod_x` to `new_pkg/mod_x.py`, select `tests/test_which_pkg.py`, and
    // workers must import `new_pkg/mod_x.py` (`WHO == 'new_v2'`) rather than `old_pkg/mod_x.py`.
    fs::write(repo.path().join("new_pkg/mod_x.py"), "WHO = 'new_v2'\n").unwrap();

    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache_dir.path().to_str().unwrap();

    let replace_run = Command::new(pyrn_bin())
        .env("PYTEST_ADDOPTS", "-o pythonpath=new_pkg")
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
            "base-pp",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        replace_run.status.code(),
        Some(0),
        "expected PYTEST_ADDOPTS='-o pythonpath=new_pkg' to replace base old_pkg and pass: stdout={} stderr={}",
        String::from_utf8_lossy(&replace_run.stdout),
        String::from_utf8_lossy(&replace_run.stderr)
    );
    let replace_json: serde_json::Value = serde_json::from_slice(&replace_run.stdout).unwrap();
    assert_eq!(
        replace_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected test_who to run and pass with WHO == 'new': {replace_json}"
    );

    // An empty `PYTEST_ADDOPTS="-o pythonpath="` must clear base `pythonpath = old_pkg` so
    // `from mod_x import WHO` fails collection with `ModuleNotFoundError` instead of falling back
    // to `old_pkg`.
    fs::write(
        repo.path().join("tests/test_which_pkg.py"),
        "from mod_x import WHO\n\ndef test_who():\n    assert WHO in ('old', 'new')\n",
    )
    .unwrap();
    let clear_run = Command::new(pyrn_bin())
        .env("PYTEST_ADDOPTS", "-o pythonpath=")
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
            "base-pp",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_ne!(
        clear_run.status.code(),
        Some(0),
        "expected PYTEST_ADDOPTS='-o pythonpath=' to clear base old_pkg and fail import: stdout={} stderr={}",
        String::from_utf8_lossy(&clear_run.stdout),
        String::from_utf8_lossy(&clear_run.stderr)
    );
}

#[test]
fn explicit_testpaths_build_tests_and_package_build_target_discover_and_run_on_disk() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();

    // 1. On-disk `pytest.ini` configuring `testpaths = build/tests` WITHOUT `build/__init__.py`:
    //    both `pyrn plan` (`InMemoryTree::load_from_fs`) and `pyrn run --cache` must discover
    //    `build/tests/test_in_build.py` while still skipping `norecursedirs` (`venv`) strictly
    //    below `build/tests`.
    fs::create_dir_all(repo.path().join("build/tests/venv")).unwrap();
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\ntestpaths = build/tests\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("build/tests/test_in_build.py"),
        "def test_build_suite():\n    assert 2 + 2 == 4\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("build/tests/venv/test_ignored_venv.py"),
        "def test_should_not_run():\n    assert False\n",
    )
    .unwrap();

    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache_dir.path().to_str().unwrap();

    let plan_out = Command::new(pyrn_bin())
        .args(["plan", "--repo", repo_s, "--json"])
        .output()
        .unwrap();
    assert_eq!(
        plan_out.status.code(),
        Some(0),
        "plan failed: stdout={} stderr={}",
        String::from_utf8_lossy(&plan_out.stdout),
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_json: serde_json::Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(
        plan_json["selected_files"],
        serde_json::json!(["build/tests/test_in_build.py"]),
        "expected InMemoryTree::load_from_fs to index configured build/tests suite: {plan_json}"
    );

    let run_out = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--cache",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "expected testpaths = build/tests on disk to run and pass: stdout={} stderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_json: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(
        run_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected build/tests/test_in_build.py to pass: {run_json}"
    );

    // 2. Explicit CLI directory target `pyrn run build` when `build/__init__.py` marks `build`
    //    as an intentional Python package.
    let pkg_repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(pkg_repo.path().join("build")).unwrap();
    fs::write(pkg_repo.path().join("build/__init__.py"), "").unwrap();
    fs::write(
        pkg_repo.path().join("build/test_pkg_build.py"),
        "def test_pkg_build_ok():\n    assert True\n",
    )
    .unwrap();
    let pkg_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            pkg_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--json",
            "build",
        ])
        .output()
        .unwrap();
    assert_eq!(
        pkg_run.status.code(),
        Some(0),
        "expected `pyrn run build` on Python package `build/` to pass: stdout={} stderr={}",
        String::from_utf8_lossy(&pkg_run.stdout),
        String::from_utf8_lossy(&pkg_run.stderr)
    );
    let pkg_json: serde_json::Value = serde_json::from_slice(&pkg_run.stdout).unwrap();
    assert_eq!(
        pkg_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected build/test_pkg_build.py to pass: {pkg_json}"
    );

    // 3. `pytest.ini` `[pytest] # sec comment` + `testpaths = tests # integration` must preserve
    //    `iniconfig` inline value tokens so both `tests/` and `integration/` suites are discovered
    //    and executed on ordinary `pyrn run`.
    let ini_repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(ini_repo.path().join("tests")).unwrap();
    fs::create_dir_all(ini_repo.path().join("integration")).unwrap();
    fs::write(
        ini_repo.path().join("pytest.ini"),
        "[pytest] # section comment\ntestpaths = tests # integration\n",
    )
    .unwrap();
    fs::write(
        ini_repo.path().join("tests/test_unit.py"),
        "def test_u():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        ini_repo.path().join("integration/test_integ.py"),
        "def test_i():\n    assert True\n",
    )
    .unwrap();
    let ini_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            ini_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ini_run.status.code(),
        Some(0),
        "expected testpaths = tests # integration to run both suites: stdout={} stderr={}",
        String::from_utf8_lossy(&ini_run.stdout),
        String::from_utf8_lossy(&ini_run.stderr)
    );
    let ini_json: serde_json::Value = serde_json::from_slice(&ini_run.stdout).unwrap();
    assert_eq!(
        ini_json["receipt"]["tests_passed"].as_u64(),
        Some(2),
        "expected both tests/test_unit.py and integration/test_integ.py to pass: {ini_json}"
    );

    // 4. Explicit excluded directory target (`_darcs`) in a repo WITHOUT configured `testpaths`
    //    must still register `_darcs` in `DependencyGraph` so `pyrn run _darcs --tia --changed
    //    _darcs/conftest.py` builds fixture edges and selects `_darcs/test_darcs_tia.py`.
    let darcs_repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(darcs_repo.path().join("_darcs")).unwrap();
    fs::write(
        darcs_repo.path().join("_darcs/conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef darcs_val():\n    return 7\n",
    )
    .unwrap();
    fs::write(
        darcs_repo.path().join("_darcs/test_darcs_tia.py"),
        "def test_uses_darcs_fixture(darcs_val):\n    assert darcs_val == 7\n",
    )
    .unwrap();
    let darcs_tia_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            darcs_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--changed",
            "_darcs/conftest.py",
            "-w",
            "1",
            "--json",
            "_darcs",
        ])
        .output()
        .unwrap();
    assert_eq!(
        darcs_tia_run.status.code(),
        Some(0),
        "expected `pyrn run _darcs --tia --changed _darcs/conftest.py` to select and pass: stdout={} stderr={}",
        String::from_utf8_lossy(&darcs_tia_run.stdout),
        String::from_utf8_lossy(&darcs_tia_run.stderr)
    );
    let darcs_tia_json: serde_json::Value = serde_json::from_slice(&darcs_tia_run.stdout).unwrap();
    assert_eq!(
        darcs_tia_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected _darcs/test_darcs_tia.py to be selected via conftest fixture edge and pass: {darcs_tia_json}"
    );
}
