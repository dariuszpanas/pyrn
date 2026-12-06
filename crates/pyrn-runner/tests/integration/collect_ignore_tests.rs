//! Regression tests for dynamic `conftest.py` `collect_ignore` / `collect_ignore_glob`,
//! custom `pytest_ignore_collect` hooks (including `False` overrides), explicit `-- --ignore` /
//! `-- --ignore-glob` and `addopts` parity, and user-explicit CLI target `isinitpath` exemptions
//! across cold runs, unified `--cache` runs, and warm `--daemon` runs (issue #193).

use pyrn_runner::daemon::{
    DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon, serve_daemon,
};
use pyrn_runner::{
    DaemonResponse, RunConfig, SlotRole, UnifiedRunOptions, execute_cold_run, execute_unified_run,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

fn find_test_python() -> Option<String> {
    if let Ok(p) = std::env::var("PYRN_TEST_PYTHON")
        && !p.is_empty()
    {
        return Some(p);
    }
    let mut candidates: Vec<String> = Vec::new();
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

fn write_file(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&p, content).expect("write test file");
}

#[tokio::test]
async fn dynamic_conftest_collect_ignore_glob_and_hooks_match_pytest_semantics() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("collect_ignore_repo");
    fs::create_dir_all(&repo).expect("create repo");

    // Root conftest ignores `test`, while `testpaths = ["test"]` marks `test` as an initpath,
    // matching pytest's rule that `testpaths` entries are not skipped by root `collect_ignore`.
    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"test\"]\naddopts = \"--ignore-glob=*_addopts_skip.py\"\n",
    );
    write_file(&repo, "conftest.py", "collect_ignore = [\"test\"]\n");
    write_file(
        &repo,
        "test/conftest.py",
        concat!(
            "import sys\n",
            "\n",
            "collect_ignore = [\"sql/test_ignored_file.py\", \"ignored_dir\", \"ignored_dir_valid\"]\n",
            "collect_ignore_glob = []\n",
            "if sys.version_info < (99, 0):\n",
            "    collect_ignore_glob.append(\"*_py99.py\")\n",
            "\n",
            "def pytest_ignore_collect(collection_path, config):\n",
            "    if collection_path.name == \"test_override_py99.py\":\n",
            "        return False\n",
            "    if collection_path.name == \"test_hook_skip.py\":\n",
            "        return True\n",
            "    return None\n",
        ),
    );

    // Valid tests expected to run on default discovery.
    write_file(
        &repo,
        "test/sql/test_ok.py",
        "def test_ok():\n    assert 1 + 1 == 2\n",
    );
    write_file(
        &repo,
        "test/sql/test_override_py99.py",
        "def test_override():\n    assert True\n",
    );

    // Files containing invalid Python syntax (including unbalanced delimiters and Python 3.14-style
    // syntax) that MUST be skipped before AST/module import without panicking discovery.
    write_file(
        &repo,
        "test/sql/test_tstrings_py99.py",
        "def test_future():\n    x = t\"future syntax\" (\n",
    );
    write_file(
        &repo,
        "test/sql/test_unclosed_class_py99.py",
        "class Broken:\n    x = (\n",
    );
    write_file(&repo, "test/sql/test_ignored_file.py", "broken = (\n");
    write_file(&repo, "test/sql/test_hook_skip.py", "broken = (\n");
    write_file(&repo, "test/sql/test_addopts_skip.py", "broken = (\n");

    // Ignored directory whose own `conftest.py` explodes if imported at all.
    write_file(
        &repo,
        "test/ignored_dir/conftest.py",
        "raise RuntimeError('ignored_dir conftest must never be imported')\n",
    );
    write_file(&repo, "test/ignored_dir/test_never.py", "broken = (\n");

    // Ignored directory with valid test + nested py99 file, for testing explicit directory target.
    write_file(
        &repo,
        "test/ignored_dir_valid/test_valid_sub.py",
        "def test_valid_sub():\n    assert True\n",
    );
    write_file(
        &repo,
        "test/ignored_dir_valid/test_sub_py99.py",
        "broken = (\n",
    );

    // 1. Default discovery (`targets = []`): honors dynamic `collect_ignore_glob`, `collect_ignore`
    //    (file + subdir without loading subdir's conftest), `pytest_ignore_collect` (True & False
    //    override), `addopts --ignore-glob`, and `testpaths` initpath exemption.
    let rep_default = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_default")),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("default discovery cold run");
    assert_eq!(
        rep_default.exit_code, 0,
        "default discovery must skip dynamically ignored files without SyntaxError: results={:?}, errors={:?}",
        rep_default.results, rep_default.collection_errors
    );
    assert!(rep_default.collection_errors.is_empty());
    let mut nodeids: Vec<&str> = rep_default
        .results
        .iter()
        .map(|r| r.nodeid.as_str())
        .collect();
    nodeids.sort_unstable();
    assert_eq!(
        nodeids,
        vec![
            "test/sql/test_ok.py::test_ok",
            "test/sql/test_override_py99.py::test_override",
        ]
    );

    // 2. Explicit directory target `test/ignored_dir_valid`: directory itself is an initpath so it
    //    IS entered, while `test_sub_py99.py` inside it is still ignored by `*_py99.py`.
    let rep_dir = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["test/ignored_dir_valid".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_dir")),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("explicit ignored dir target run");
    assert_eq!(
        rep_dir.exit_code, 0,
        "explicit dir target must enter dir while still applying child collect_ignore_glob: results={:?}, errors={:?}",
        rep_dir.results, rep_dir.collection_errors
    );
    assert_eq!(rep_dir.passed, 1);
    assert_eq!(
        rep_dir.results[0].nodeid,
        "test/ignored_dir_valid/test_valid_sub.py::test_valid_sub"
    );

    // 3. Explicit file target (`test/sql/test_tstrings_py99.py`): matches pytest's `isinitpath` by
    //    NOT skipping an explicitly requested file, so its `SyntaxError` is surfaced.
    let rep_explicit = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["test/sql/test_tstrings_py99.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_explicit")),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("explicit file target run");
    assert_ne!(
        rep_explicit.exit_code, 0,
        "explicit file target matching collect_ignore_glob must still be collected (SyntaxError)"
    );
    assert!(
        !rep_explicit.collection_errors.is_empty(),
        "expected SyntaxError collection error for explicit ignored file target: {:?}",
        rep_explicit
    );

    // 4. Unified `--cache` run (cold seed + warm second run where `lib.rs` rewrites `targets` to
    //    remaining non-cached files): `explicit_init_paths` provenance keeps discovered ignored
    //    files ignored across both passes.
    let unified_cache = tmp.path().join("cache_unified");
    for pass in 1..=2 {
        let out = execute_unified_run(&UnifiedRunOptions {
            run: RunConfig {
                project_root: repo.clone(),
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Agent,
                cache_dir: Some(unified_cache.clone()),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        })
        .await
        .expect("unified --cache run");
        assert_eq!(
            out.report.exit_code, 0,
            "unified --cache pass {pass} failed: results={:?}, errors={:?}",
            out.report.results, out.report.collection_errors
        );
        assert!(out.report.collection_errors.is_empty());
        assert_eq!(out.report.results.len(), 2);
    }

    // 5. Warm `--daemon` run: default discovery ignores `test_tstrings_py99.py`, while a subsequent
    //    explicit file target request on the same daemon pool still surfaces its `SyntaxError`.
    let daemon_cache = tmp.path().join("cache_daemon");
    let serve_cfg = DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let server_handle = tokio::spawn(async move {
        let _ = serve_daemon(serve_cfg).await;
    });
    let mut ready = false;
    for _ in 0..60 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(&repo, &python, SlotRole::Agent, Some(&daemon_cache)).await
            && workers_total == 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(ready, "warm daemon failed to start");

    let d1 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon default run");
    assert_eq!(
        d1.exit_code, 0,
        "daemon default discovery must skip ignored files: results={:?}, errors={:?}",
        d1.results, d1.collection_errors
    );
    assert_eq!(d1.passed, 2);

    let d2 = execute_via_daemon(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["test/sql/test_tstrings_py99.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(daemon_cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("daemon explicit ignored file run");
    assert_ne!(d2.exit_code, 0);
    assert!(!d2.collection_errors.is_empty());

    let stop = daemon_stop(&repo, &python, SlotRole::Agent, Some(&daemon_cache))
        .await
        .expect("daemon stop");
    assert!(matches!(stop, DaemonResponse::Stopped));
    let _ = server_handle.await;
}

#[tokio::test]
async fn passthrough_ignore_and_ignore_glob_args_match_pytest_semantics() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("passthrough_ignore_repo");
    fs::create_dir_all(&repo).expect("create repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"test\"]\n",
    );
    write_file(
        &repo,
        "test/sql/test_ok.py",
        "def test_ok():\n    assert True\n",
    );
    write_file(&repo, "test/sql/test_cli_py99.py", "broken = (\n");
    write_file(&repo, "test/sql/test_cli_exact.py", "broken = (\n");
    write_file(
        &repo,
        "test/skip_dir/conftest.py",
        "raise RuntimeError('skip_dir conftest must never be imported')\n",
    );
    write_file(&repo, "test/skip_dir/test_in_skip.py", "broken = (\n");

    // 1. `-- --ignore-glob=*_py99.py --ignore test/sql/test_cli_exact.py --ignore=test/skip_dir`
    //    AND root-anchored `--ignore-glob=test_ok.py` (which in pytest does NOT match nested
    //    `test/sql/test_ok.py`).
    let rep = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        extra_pytest_args: vec![
            "--ignore-glob=*_py99.py".to_owned(),
            "--ignore".to_owned(),
            "test/sql/test_cli_exact.py".to_owned(),
            "--ignore=test/skip_dir".to_owned(),
            "--ignore-glob=test_ok.py".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_cli")),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("passthrough ignore/ignore-glob run");
    assert_eq!(
        rep.exit_code, 0,
        "passthrough --ignore / --ignore-glob failed: results={:?}, errors={:?}",
        rep.results, rep.collection_errors
    );
    assert!(rep.collection_errors.is_empty());
    assert_eq!(rep.passed, 1);
    assert_eq!(rep.results[0].nodeid, "test/sql/test_ok.py::test_ok");

    // 2. Explicit `--collect-only` with `-- --ignore-glob=*_py99.py` also honors the ignore list.
    let rep_co = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        collect_only: true,
        extra_pytest_args: vec![
            "--ignore-glob".to_owned(),
            "*_py99.py".to_owned(),
            "--ignore=test/sql/test_cli_exact.py".to_owned(),
            "--ignore=test/skip_dir".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_co")),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("collect-only passthrough ignore-glob run");
    assert_eq!(rep_co.exit_code, 0, "{:?}", rep_co.collection_errors);
    assert_eq!(
        rep_co.collected_nodeids,
        vec!["test/sql/test_ok.py::test_ok".to_owned()]
    );

    // 3. Explicit CLI file target with `-- --ignore-glob=*_py99.py` is NOT ignored (pytest parity).
    let rep_explicit = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["test/sql/test_cli_py99.py".to_owned()],
        extra_pytest_args: vec!["--ignore-glob=*_py99.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_explicit")),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("explicit file target with --ignore-glob");
    assert_ne!(rep_explicit.exit_code, 0);
    assert!(!rep_explicit.collection_errors.is_empty());

    // 4. All discovered files ignored -> empty collection with zero errors (never invokes
    //    `perform_collect(args=[])` against the whole repository). Note: `--ignore=test/skip_dir`
    //    excludes the directory itself so `skip_dir/conftest.py` is never imported, matching pytest.
    let rep_all_ignored = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        extra_pytest_args: vec![
            "--ignore-glob=*.py".to_owned(),
            "--ignore=test/skip_dir".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(tmp.path().join("cache_all_ignored")),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("all-ignored run");
    assert!(
        rep_all_ignored.collection_errors.is_empty(),
        "unexpected collection errors when all files ignored: {:?}",
        rep_all_ignored.collection_errors
    );
    assert_eq!(rep_all_ignored.total_collected, 0);
    assert_eq!(rep_all_ignored.passed, 0);
}
