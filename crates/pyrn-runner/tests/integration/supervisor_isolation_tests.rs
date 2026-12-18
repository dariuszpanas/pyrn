//! Regression tests for `pyrn-runner` isolation & supervisor stability:
//! - Persistent short `PYTHONPYCACHEPREFIX` with optional `PYTHONDONTWRITEBYTECODE=1`,
//!   repo `__pycache__` cleanliness, and same-second/same-size stale `.pyc` soundness guard
//! - Multibyte UTF-8 stderr char-boundary safety (`recent_stderr` and `attach_pipe_drainers`)
//! - Fast worker startup failure surfacing captured Python stderr (no 60s hang)
//! - Strictly targeted `find_conftest_seed_dir` scoping (LCA)
//! - Concurrent cold-run disjoint `PYRN_PORT_START` allocation
//! - Graceful shutdown collection of worker session teardown `WorkerError` events

use pyrn_runner::daemon::{
    DaemonServeConfig, daemon_status, daemon_stop, execute_via_daemon, serve_daemon,
};
use pyrn_runner::discovery::{DiscoveredFile, to_rel_posix};
use pyrn_runner::isolation::{
    WorkerSandbox, invalidate_pycache_for_rel_paths, invalidate_stale_pycache,
    prepare_pycache_prefix, short_pycache_prefix,
};
use pyrn_runner::protocol::{DaemonResponse, ExecVerdict, ResourceLane, SlotRole, TestOutcome};
use pyrn_runner::supervisor::{
    RunConfig, WorkerSpawnSpec, execute_cold_run, find_conftest_seed_dir, spawn_worker,
};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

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
        let ok = std::process::Command::new(&cand)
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

fn write_file(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&p, content).expect("write test file");
}

#[tokio::test]
async fn closed_output_reports_blocked_items_and_finishes_fresh_sibling_units() {
    let Some(python) = find_test_python() else {
        return;
    };
    for (capture, after_close) in [
        ("fd", "pass"),
        ("sys", "pytest.skip('after closing')"),
        ("no", "pytest.xfail('after closing')"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        write_file(
            &repo,
            "test_a_close.py",
            &format!(
                r#"from pathlib import Path
import pytest
import sys

@pytest.fixture(scope="session", autouse=True)
def session_cleanup():
    yield
    Path("finalized").touch()

def test_close():
    sys.stdout.close()
    {after_close}

def test_blocked():
    Path("blocked").touch()
"#
            ),
        );
        write_file(
            &repo,
            "test_b_good.py",
            r#"from pathlib import Path

def test_good():
    assert Path("finalized").exists()
    print("healthy stream")
    Path("ran").touch()
"#,
        );
        let report = execute_cold_run(&RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
            extra_pytest_args: vec![format!("--capture={capture}")],
            ..RunConfig::default()
        })
        .await
        .unwrap();
        assert_eq!(
            (report.exit_code, report.results.len(), report.passed),
            (1, 3, 1),
            "{capture}: {report:?}"
        );
        assert!(report.collection_errors.is_empty(), "{report:?}");
        assert!(
            report
                .results
                .iter()
                .any(|r| r.nodeid.ends_with("::test_close") && r.outcome.is_failure()),
            "{report:?}"
        );
        assert!(
            report
                .results
                .iter()
                .any(|r| r.nodeid.ends_with("::test_blocked")
                    && r.outcome == TestOutcome::Error
                    && r.longrepr
                        .as_deref()
                        .is_some_and(|s| s.contains("Not run because a previous test closed"))),
            "{report:?}"
        );
        assert!(!repo.join("blocked").exists());
        assert!(repo.join("ran").exists());
    }
}

fn make_discovered(root: &Path, rel: &str) -> DiscoveredFile {
    let abs = root.join(rel);
    DiscoveredFile {
        rel_path: to_rel_posix(root, &abs),
        abs_path: abs,
        lane: ResourceLane::Hermetic,
        line_count: 1,
        estimated_tests: 1,
        has_module_fixture: false,
        has_transactional_django_db: false,
        has_ordinary_django_db: false,
        package_fixture_roots: Vec::new(),
        speculative_custom_file: false,
    }
}

fn count_dir_entries_matching<F>(root: &Path, pred: &F) -> usize
where
    F: Fn(&Path) -> bool,
{
    let mut count = 0usize;
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if pred(&path) {
            count += 1;
        }
        if path.is_dir() {
            count += count_dir_entries_matching(&path, pred);
        }
    }
    count
}

#[test]
fn short_pycache_prefix_is_compact_outside_repo_and_segregates_inputs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("sample_repo");
    fs::create_dir_all(&repo).expect("create repo");

    let p1 = short_pycache_prefix("python3.12", &repo);
    let p2 = short_pycache_prefix("python3.13", &repo);
    assert_ne!(
        p1, p2,
        "different interpreters should use distinct prefixes"
    );
    assert!(
        !p1.starts_with(&repo),
        "pycache prefix must reside outside repository: {}",
        p1.display()
    );
    let leaf = p1
        .file_name()
        .and_then(|s| s.to_str())
        .expect("prefix leaf");
    assert_eq!(leaf.len(), 12, "prefix leaf should be 12 hex chars");
    assert!(leaf.chars().all(|c| c.is_ascii_hexdigit()));

    #[cfg(windows)]
    {
        let p_c = short_pycache_prefix("python", Path::new(r"C:\work\app"));
        let p_d = short_pycache_prefix("python", Path::new(r"D:\work\app"));
        assert_ne!(
            p_c, p_d,
            "Windows C: and D: repos must not share a PYTHONPYCACHEPREFIX due to drive stripping"
        );
    }
}

#[test]
fn worker_sandboxes_allocate_disjoint_port_blocks_for_same_slot() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut seen_starts: HashSet<u16> = HashSet::new();
    let mut sandboxes = Vec::new();
    for i in 0..8 {
        let sb = WorkerSandbox::create(tmp.path(), 0, &format!("w0-test-{i}"), None)
            .expect("create sandbox");
        assert!(sb.port_start >= 20000);
        assert!(sb.port_end < 49000);
        assert_eq!(sb.port_end - sb.port_start, 99);
        assert!(
            seen_starts.insert(sb.port_start),
            "duplicate port_start allocated: {}",
            sb.port_start
        );
        sandboxes.push(sb);
    }
}

#[test]
fn find_conftest_seed_dir_strictly_scopes_to_targeted_lca() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    write_file(root, "tests/conftest.py", "X = 1\n");
    write_file(root, "tests/unit/conftest.py", "U = 1\n");
    write_file(root, "tests/integration/conftest.py", "I = 1\n");
    write_file(root, "tests/unit/test_u.py", "def test_u(): pass\n");
    write_file(root, "tests/integration/test_i.py", "def test_i(): pass\n");
    write_file(root, "other_tests/test_o.py", "def test_o(): pass\n");

    // Empty slice -> None.
    assert_eq!(find_conftest_seed_dir(root, &[]), None);

    // Targeting unrelated `other_tests/test_o.py` MUST NOT seed `tests/` — it returns the
    // concrete file `other_tests/test_o.py` so pytest neither falls back to `testpaths` nor
    // globs child `other_tests/test*/conftest.py` directories!
    let other_only = vec![make_discovered(root, "other_tests/test_o.py")];
    assert_eq!(
        find_conftest_seed_dir(root, &other_only),
        Some(root.join("other_tests").join("test_o.py"))
    );

    // Targeting a single nested subtree seeds that subtree's `conftest.py` file (NOT the dir,
    // preventing pytest from globbing `tests/unit/test_unrelated/conftest.py`).
    let unit_only = vec![make_discovered(root, "tests/unit/test_u.py")];
    assert_eq!(
        find_conftest_seed_dir(root, &unit_only),
        Some(root.join("tests").join("unit").join("conftest.py"))
    );

    // Targeting sibling subtrees under `tests/` seeds `tests/conftest.py` (NOT `tests/` dir).
    let both_sub = vec![
        make_discovered(root, "tests/unit/test_u.py"),
        make_discovered(root, "tests/integration/test_i.py"),
    ];
    assert_eq!(
        find_conftest_seed_dir(root, &both_sub),
        Some(root.join("tests").join("conftest.py"))
    );

    // Targeting both `tests/` and `other_tests/` without root conftest -> `other_tests/test_o.py`
    // (a conftest-free file anchor, NOT `tests/` and NOT a directory that globs `tests/`).
    let cross_root = vec![
        make_discovered(root, "tests/unit/test_u.py"),
        make_discovered(root, "other_tests/test_o.py"),
    ];
    assert_eq!(
        find_conftest_seed_dir(root, &cross_root),
        Some(root.join("other_tests").join("test_o.py"))
    );

    // When every targeted file has its own leaf conftest and no root conftest exists, anchor on
    // a root config file (`pyproject.toml`) rather than a directory or a sibling's leaf conftest.
    write_file(root, "pyproject.toml", "[tool.pytest.ini_options]\n");
    write_file(root, "other_tests/conftest.py", "O = 1\n");
    assert_eq!(
        find_conftest_seed_dir(root, &cross_root),
        Some(root.join("pyproject.toml"))
    );

    // Once root `conftest.py` exists, cross-root targets seed `root/conftest.py` (file anchor).
    write_file(root, "conftest.py", "ROOT = 1\n");
    assert_eq!(
        find_conftest_seed_dir(root, &cross_root),
        Some(root.join("conftest.py"))
    );
    assert_eq!(
        find_conftest_seed_dir(root, &other_only),
        Some(root.join("other_tests").join("conftest.py"))
    );
}

#[tokio::test]
async fn pycache_prefix_keeps_repo_clean_and_handles_same_second_same_size_edits() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("stale_pyc_repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("create repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\".\"]\n",
    );
    let v1 = "def get_value():\n    return 1111\n";
    let v2 = "def get_value():\n    return 2222\n";
    assert_eq!(v1.len(), v2.len(), "test requires identical byte length");

    write_file(&repo, "calc.py", v1);
    write_file(
        &repo,
        "tests/test_calc.py",
        concat!(
            "import os, sys\n",
            "from pathlib import Path\n",
            "import calc\n",
            "\n",
            "def test_pycache_env_and_value():\n",
            "    assert sys.dont_write_bytecode is False\n",
            "    assert sys.pycache_prefix is not None and len(sys.pycache_prefix) > 0\n",
            "    assert not Path(sys.pycache_prefix).resolve().is_relative_to(Path.cwd().resolve())\n",
            "    expected = int(os.environ['EXPECTED_CALC_VAL'])\n",
            "    assert calc.get_value() == expected\n",
        ),
    );

    let calc_path = repo.join("calc.py");
    let orig_mtime = fs::metadata(&calc_path)
        .expect("stat calc.py")
        .modified()
        .expect("mtime");

    // Explicitly enable writes for both runs even on CI hosts that disable them.
    let mut env1 = BTreeMap::new();
    env1.insert("EXPECTED_CALC_VAL".to_owned(), "1111".to_owned());
    env1.insert("PYTHONDONTWRITEBYTECODE".to_owned(), String::new());
    let cfg1 = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        env_overrides: env1,
        ..RunConfig::default()
    };
    let rep1 = execute_cold_run(&cfg1).await.expect("run 1");
    assert_eq!(rep1.exit_code, 0, "run 1 failed: {:?}", rep1.results);
    assert_eq!(rep1.passed, 1);

    // Repo must contain ZERO `__pycache__` directories or `.pyc` files!
    let repo_pycache_dirs = count_dir_entries_matching(&repo, &|p| {
        p.is_dir() && p.file_name().is_some_and(|n| n == "__pycache__")
    });
    let repo_pyc_files = count_dir_entries_matching(&repo, &|p| {
        p.is_file() && p.extension().is_some_and(|e| e == "pyc")
    });
    assert_eq!(repo_pycache_dirs, 0, "no __pycache__ allowed inside repo");
    assert_eq!(repo_pyc_files, 0, "no .pyc allowed inside repo");

    // Verify bytecode WAS cached inside the external persistent PYTHONPYCACHEPREFIX.
    let prefix = prepare_pycache_prefix(&python, &repo).expect("prepare prefix");
    let prefix_pycs = count_dir_entries_matching(&prefix, &|p| {
        p.is_file() && p.extension().is_some_and(|e| e == "pyc")
    });
    assert!(
        prefix_pycs > 0,
        "expected .pyc files inside PYTHONPYCACHEPREFIX {}",
        prefix.display()
    );

    // Overwrite `calc.py` with same-length v2=2222 AND pin exact same mtime (worst-case
    // same-second, same-size edit where CPython's timestamp `.pyc` check would serve stale 1111!).
    fs::write(&calc_path, v2).expect("write v2");
    fs::File::options()
        .write(true)
        .open(&calc_path)
        .expect("open calc.py")
        .set_modified(orig_mtime)
        .expect("pin same mtime");

    let mut env2 = BTreeMap::new();
    env2.insert("EXPECTED_CALC_VAL".to_owned(), "2222".to_owned());
    env2.insert("PYTHONDONTWRITEBYTECODE".to_owned(), String::new());
    let cfg2 = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache),
        test_timeout_secs: 20,
        env_overrides: env2,
        ..RunConfig::default()
    };
    let rep2 = execute_cold_run(&cfg2).await.expect("run 2");
    assert_eq!(
        rep2.exit_code, 0,
        "same-second same-size edit executed stale .pyc! results={:?}",
        rep2.results
    );
    assert_eq!(rep2.passed, 1);

    // Deterministically verify in a per-test isolated prefix (immune to concurrent tests pruning
    // the shared global prefix) that an unchanged repo file's `.pyc` remains warm and triggers
    // zero unlinks on subsequent `invalidate_stale_pycache` calls.
    let iso_prefix = tmp.path().join("iso_pc");
    fs::create_dir_all(&iso_prefix).expect("create iso_pc");
    let _ = invalidate_stale_pycache(&iso_prefix, &repo);
    let compile_status = std::process::Command::new(&python)
        .env("PYTHONPYCACHEPREFIX", &iso_prefix)
        .env_remove("PYTHONDONTWRITEBYTECODE")
        .arg("-S") // Isolate this repo-only check from startup .pth modules.
        .arg("-c")
        .arg("import py_compile, sys; py_compile.compile(sys.argv[1], doraise=True)")
        .arg(&calc_path)
        .status()
        .expect("compile calc.py into iso_pc");
    assert!(compile_status.success(), "py_compile calc.py failed");

    assert_eq!(invalidate_stale_pycache(&iso_prefix, &repo), 0);
    let calc_pycs_after = count_dir_entries_matching(&iso_prefix, &|p| {
        p.is_file()
            && p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("calc.") && n.ends_with(".pyc"))
    });
    assert_eq!(
        calc_pycs_after, 1,
        "unchanged calc.py .pyc should remain warm in isolated PYTHONPYCACHEPREFIX"
    );
}

#[tokio::test]
async fn multibyte_utf8_stderr_never_panics_recent_stderr_or_pipe_drainer() {
    let Some(python) = find_test_python() else {
        return;
    };

    // Part A: 180 KB of 3-byte UTF-8 '─' on FD 2 -> exercises `attach_pipe_drainers` truncation.
    let tmp_a = tempfile::tempdir().expect("tempdir a");
    let repo_a = tmp_a.path().join("repo_a");
    let cache_a = tmp_a.path().join("cache_a");
    write_file(
        &repo_a,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(
        &repo_a,
        "tests/test_drain.py",
        concat!(
            "import os\n",
            "def test_huge_multibyte_stderr():\n",
            "    chunk = ('\\u2500' * 3000).encode('utf-8')\n",
            "    for _ in range(20):\n",
            "        os.write(2, chunk)\n",
            "    assert True\n",
        ),
    );
    let rep_a = execute_cold_run(&RunConfig {
        project_root: repo_a,
        python_exe: python.clone(),
        workers: Some(1),
        cache_dir: Some(cache_a),
        test_timeout_secs: 15,
        ..RunConfig::default()
    })
    .await
    .expect("part A cold run should not panic");
    assert_eq!(rep_a.exit_code, 0, "part A failed: {:?}", rep_a.results);
    assert_eq!(rep_a.passed, 1);

    // Part B: 3000 bytes (1000 * '─') on FD 2 then os._exit(1) -> exercises `recent_stderr` slice.
    let tmp_b = tempfile::tempdir().expect("tempdir b");
    let repo_b = tmp_b.path().join("repo_b");
    let cache_b = tmp_b.path().join("cache_b");
    write_file(
        &repo_b,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(
        &repo_b,
        "tests/test_crash.py",
        concat!(
            "import os\n",
            "def test_before():\n",
            "    assert True\n",
            "def test_multibyte_crash():\n",
            "    os.write(2, ('\\u2500' * 1000).encode('utf-8'))\n",
            "    os._exit(1)\n",
            "def test_after():\n",
            "    assert True\n",
        ),
    );
    let rep_b = execute_cold_run(&RunConfig {
        project_root: repo_b,
        python_exe: python,
        workers: Some(1),
        cache_dir: Some(cache_b),
        test_timeout_secs: 15,
        ..RunConfig::default()
    })
    .await
    .expect("part B cold run should not panic on UTF-8 boundary");
    assert_eq!(rep_b.verdict, ExecVerdict::Failed);
    assert_eq!(
        rep_b.passed, 2,
        "expected before+after to pass: {:?}",
        rep_b.results
    );
    assert_eq!(
        rep_b.crashed, 1,
        "expected crash attributed: {:?}",
        rep_b.results
    );
    #[cfg(windows)]
    {
        let reason = rep_b
            .results
            .iter()
            .find(|result| result.nodeid.ends_with("::test_multibyte_crash"))
            .and_then(|result| result.longrepr.as_deref())
            .expect("crash diagnostic");
        assert!(
            reason.contains("worker pid ")
                && reason.contains("worker exited before cleanup (exit code 1)"),
            "{reason}"
        );
    }
}

#[tokio::test]
async fn worker_startup_errors_fail_fast_with_captured_stderr() {
    let Some(python) = find_test_python() else {
        return;
    };

    // (a) SyntaxError in `tests/conftest.py` must fail fast with Python error instead of 60s hang.
    let tmp_a = tempfile::tempdir().expect("tempdir a");
    let repo_a = tmp_a.path().join("broken_conftest");
    let cache_a = tmp_a.path().join("cache_a");
    write_file(
        &repo_a,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(
        &repo_a,
        "tests/conftest.py",
        "def broken_syntax(:\n    pass\n",
    );
    write_file(
        &repo_a,
        "tests/test_ok.py",
        "def test_ok():\n    assert True\n",
    );

    let t0 = Instant::now();
    let res_a = execute_cold_run(&RunConfig {
        project_root: repo_a,
        python_exe: python.clone(),
        workers: Some(1),
        cache_dir: Some(cache_a),
        test_timeout_secs: 15,
        ..RunConfig::default()
    })
    .await;
    let dt_a = t0.elapsed();
    let err_a = res_a.expect_err("broken conftest should fail startup");
    assert!(
        dt_a < Duration::from_secs(10),
        "broken conftest hung too long ({dt_a:?}): {err_a:#}"
    );
    let msg_a = format!("{err_a:#}");
    assert!(
        msg_a.contains("SyntaxError") || msg_a.contains("conftest.py"),
        "expected captured Python stderr in startup error, got: {msg_a}"
    );

    // (b) Invalid passthrough pytest flag must fail fast with pytest usage error.
    let tmp_b = tempfile::tempdir().expect("tempdir b");
    let repo_b = tmp_b.path().join("bad_flag");
    let cache_b = tmp_b.path().join("cache_b");
    write_file(
        &repo_b,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(
        &repo_b,
        "tests/test_ok.py",
        "def test_ok():\n    assert True\n",
    );

    let t1 = Instant::now();
    let res_b = execute_cold_run(&RunConfig {
        project_root: repo_b,
        python_exe: python,
        workers: Some(1),
        cache_dir: Some(cache_b),
        test_timeout_secs: 15,
        extra_pytest_args: vec!["--bogus-pytest-flag-xyz".to_owned()],
        ..RunConfig::default()
    })
    .await;
    let dt_b = t1.elapsed();
    let err_b = res_b.expect_err("invalid pytest flag should fail startup");
    assert!(
        dt_b < Duration::from_secs(10),
        "invalid flag hung too long ({dt_b:?}): {err_b:#}"
    );
    let msg_b = format!("{err_b:#}");
    assert!(
        msg_b.contains("unrecognized arguments") || msg_b.contains("--bogus-pytest-flag-xyz"),
        "expected captured pytest error in startup error, got: {msg_b}"
    );
}

#[tokio::test]
async fn targeting_unrelated_directory_does_not_load_broken_tests_conftest() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("scoped_conftest");
    let cache = tmp.path().join("cache");
    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\", \"other_tests\"]\n",
    );
    write_file(
        &repo,
        "tests/conftest.py",
        "raise RuntimeError('tests/conftest.py must NOT be seeded for other_tests!')\n",
    );
    write_file(
        &repo,
        "tests/test_in_tests.py",
        "def test_a(): assert True\n",
    );
    write_file(
        &repo,
        "other_tests/test_other.py",
        "def test_other_ok(): assert 1 + 1 == 2\n",
    );

    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["other_tests/test_other.py".to_owned()],
        workers: Some(1),
        cache_dir: Some(cache),
        test_timeout_secs: 15,
        ..RunConfig::default()
    })
    .await
    .expect("targeting other_tests should succeed cleanly");
    assert_eq!(rep.exit_code, 0, "unexpected failures: {:?}", rep.results);
    assert_eq!(rep.passed, 1);
}

#[tokio::test]
async fn targeting_nested_test_does_not_preload_unrelated_child_test_conftest() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("child_conftest_isolation");
    let cache = tmp.path().join("cache");
    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(
        &repo,
        "tests/conftest.py",
        concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def root_val():\n",
            "    return 'root_ok'\n",
        ),
    );
    write_file(
        &repo,
        "tests/unit/conftest.py",
        concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def unit_val():\n",
            "    return 'unit_ok'\n",
        ),
    );
    write_file(
        &repo,
        "tests/unit/test_good.py",
        concat!(
            "def test_good_uses_ancestor_conftests(root_val, unit_val):\n",
            "    assert (root_val, unit_val) == ('root_ok', 'unit_ok')\n",
        ),
    );
    // Unrelated child `test*` subdirectory with a broken conftest — passing the directory
    // `tests/unit/` to pytest `_prepareconfig` would glob and import this!
    write_file(
        &repo,
        "tests/unit/test_unrelated/conftest.py",
        "raise RuntimeError('unrelated child conftest must NOT be preloaded!')\n",
    );
    write_file(
        &repo,
        "tests/unit/test_unrelated/test_skip.py",
        "def test_never_selected(): assert False\n",
    );
    // Also verify a conftest-free directory (`other_tests/`) does not descend into child `test*`.
    write_file(
        &repo,
        "other_tests/test_other.py",
        "def test_other_isolated(): assert True\n",
    );
    write_file(
        &repo,
        "other_tests/test_child_broken/conftest.py",
        "raise RuntimeError('other_tests child conftest must NOT be preloaded!')\n",
    );

    let rep_unit = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/unit/test_good.py".to_owned()],
        workers: Some(1),
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect(
        "targeting tests/unit/test_good.py must not load tests/unit/test_unrelated/conftest.py",
    );
    assert_eq!(
        rep_unit.exit_code, 0,
        "unexpected unit failures: {:?}",
        rep_unit.results
    );
    assert_eq!(rep_unit.passed, 1);

    let rep_other = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        targets: vec!["other_tests/test_other.py".to_owned()],
        workers: Some(1),
        cache_dir: Some(cache),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("targeting other_tests/test_other.py must not load other_tests/test_child_broken/conftest.py");
    assert_eq!(
        rep_other.exit_code, 0,
        "unexpected other_tests failures: {:?}",
        rep_other.results
    );
    assert_eq!(rep_other.passed, 1);
}

#[tokio::test]
async fn concurrent_cold_runs_do_not_collide_on_pyrn_port_start() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("port_collision");
    let cache1 = tmp.path().join("cache1");
    let cache2 = tmp.path().join("cache2");
    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(
        &repo,
        "tests/test_port.py",
        concat!(
            "import os, socket, time\n",
            "def test_bind_port_start():\n",
            "    port = int(os.environ['PYRN_PORT_START'])\n",
            "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "    try:\n",
            "        s.bind(('127.0.0.1', port))\n",
            "        s.listen(1)\n",
            "        time.sleep(0.35)\n",
            "    finally:\n",
            "        s.close()\n",
        ),
    );

    let cfg1 = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        cache_dir: Some(cache1),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let cfg2 = RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(1),
        cache_dir: Some(cache2),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    let (r1, r2) = tokio::join!(execute_cold_run(&cfg1), execute_cold_run(&cfg2));
    let rep1 = r1.expect("concurrent run 1");
    let rep2 = r2.expect("concurrent run 2");
    assert_eq!(rep1.exit_code, 0, "run 1 collided: {:?}", rep1.results);
    assert_eq!(rep2.exit_code, 0, "run 2 collided: {:?}", rep2.results);
}

#[tokio::test]
async fn graceful_shutdown_collects_worker_error_and_nonzero_exit() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox_parent = tmp.path().join("sb");
    fs::create_dir_all(&sandbox_parent).expect("create sandbox parent");

    // Mock worker that emits `worker_error` during `shutdown` before closing TCP & exiting 1.
    let script_err = tmp.path().join("mock_teardown_err.py");
    fs::write(
        &script_err,
        concat!(
            "import json, os, socket, sys\n",
            "cfg = json.loads(sys.argv[1])\n",
            "sock = socket.create_connection((cfg['host'], cfg['port']))\n",
            "rfile = sock.makefile('r', encoding='utf-8')\n",
            "wfile = sock.makefile('w', encoding='utf-8')\n",
            "hello = {'event': 'hello', 'auth_token': cfg['auth_token'], 'worker_id': cfg['worker_id'], 'pid': os.getpid(), 'lane': cfg['lane'], 'boot_ms': 1.0}\n",
            "wfile.write(json.dumps(hello) + '\\n')\n",
            "wfile.flush()\n",
            "line = rfile.readline()\n",
            "cmd = json.loads(line)\n",
            "if cmd.get('cmd') == 'shutdown':\n",
            "    err = {'event': 'worker_error', 'message': 'session teardown error: RuntimeError: boom'}\n",
            "    wfile.write(json.dumps(err) + '\\n')\n",
            "    wfile.flush()\n",
            "wfile.close()\n",
            "rfile.close()\n",
            "sock.close()\n",
            "raise SystemExit(1)\n",
        ),
    )
    .expect("write mock worker");

    let listener = Arc::new(Mutex::new(
        TcpListener::bind("127.0.0.1:0").await.expect("bind"),
    ));
    let port = listener.lock().await.local_addr().expect("addr").port();

    let spec = WorkerSpawnSpec {
        project_root: tmp.path().to_path_buf(),
        python_exe: python.clone(),
        worker_script: script_err,
        config_file: None,
        conftest_seed_dir: None,
        extra_conftest_seeds: Vec::new(),
        markers: None,
        sqlite_template_path: None,
        sandbox_parent: sandbox_parent.clone(),
        cov_shard_dir: None,
        cov_sysmon: false,
        cov_branch: false,
        cov_source: Vec::new(),
        cov_include: Vec::new(),
        cov_omit: Vec::new(),
        cov_config: None,
        pure_autouse_guards: Vec::new(),
        pure_collection_hooks: Vec::new(),
        pure_static_collection_files: Vec::new(),
        tainted_markers: Vec::new(),
        tainted_fixtures: Vec::new(),
        extra_pytest_args: Vec::new(),
        env_addopts_forwarded: false,
        xdist_worker_id: false,
        follow_python_children: false,
        capture_boot_trace: false,
        metadata_root_watch: false,
        reflect_symbol_lines: None,
        env_overrides: BTreeMap::new(),
        passthrough_stdout: false,
        host: "127.0.0.1".to_owned(),
        port,
        auth_token: "tok-test-123".to_owned(),
    };

    let worker = spawn_worker(&spec, &listener, 0, ResourceLane::Hermetic, 0)
        .await
        .expect("spawn mock worker");
    let errs = worker.graceful_shutdown_collect_errors().await;
    assert_eq!(
        errs,
        vec!["session teardown error: RuntimeError: boom".to_owned()]
    );

    // Mock worker that closes TCP cleanly and exits 0 -> zero errors.
    let script_ok = tmp.path().join("mock_teardown_ok.py");
    fs::write(
        &script_ok,
        concat!(
            "import json, os, socket, sys\n",
            "cfg = json.loads(sys.argv[1])\n",
            "sock = socket.create_connection((cfg['host'], cfg['port']))\n",
            "rfile = sock.makefile('r', encoding='utf-8')\n",
            "wfile = sock.makefile('w', encoding='utf-8')\n",
            "hello = {'event': 'hello', 'auth_token': cfg['auth_token'], 'worker_id': cfg['worker_id'], 'pid': os.getpid(), 'lane': cfg['lane'], 'boot_ms': 1.0}\n",
            "wfile.write(json.dumps(hello) + '\\n')\n",
            "wfile.flush()\n",
            "_ = rfile.readline()\n",
            "wfile.close()\n",
            "rfile.close()\n",
            "sock.close()\n",
        ),
    )
    .expect("write clean mock worker");

    let mut spec_ok = spec.clone();
    spec_ok.worker_script = script_ok;
    let worker_ok = spawn_worker(&spec_ok, &listener, 1, ResourceLane::Hermetic, 0)
        .await
        .expect("spawn clean mock worker");
    let errs_ok = worker_ok.graceful_shutdown_collect_errors().await;
    assert!(errs_ok.is_empty(), "expected no errors: {errs_ok:?}");

    // Mock worker that exits 1 with stderr and no `worker_error` event -> fallback error captured.
    let script_nz = tmp.path().join("mock_teardown_nz.py");
    fs::write(
        &script_nz,
        concat!(
            "import json, os, socket, sys\n",
            "cfg = json.loads(sys.argv[1])\n",
            "sock = socket.create_connection((cfg['host'], cfg['port']))\n",
            "rfile = sock.makefile('r', encoding='utf-8')\n",
            "wfile = sock.makefile('w', encoding='utf-8')\n",
            "hello = {'event': 'hello', 'auth_token': cfg['auth_token'], 'worker_id': cfg['worker_id'], 'pid': os.getpid(), 'lane': cfg['lane'], 'boot_ms': 1.0}\n",
            "wfile.write(json.dumps(hello) + '\\n')\n",
            "wfile.flush()\n",
            "_ = rfile.readline()\n",
            "sys.stderr.write('fatal session teardown traceback\\n')\n",
            "sys.stderr.flush()\n",
            "wfile.close()\n",
            "rfile.close()\n",
            "sock.close()\n",
            "raise SystemExit(1)\n",
        ),
    )
    .expect("write nonzero mock worker");

    let mut spec_nz = spec;
    spec_nz.worker_script = script_nz;
    let worker_nz = spawn_worker(&spec_nz, &listener, 2, ResourceLane::Hermetic, 0)
        .await
        .expect("spawn nonzero mock worker");
    let errs_nz = worker_nz.graceful_shutdown_collect_errors().await;
    assert_eq!(
        errs_nz.len(),
        1,
        "expected fallback shutdown error: {errs_nz:?}"
    );
    assert!(
        errs_nz[0].contains("fatal session teardown traceback")
            || errs_nz[0].contains("during session shutdown"),
        "unexpected fallback message: {:?}",
        errs_nz
    );

    // Silence unused import warning if TestOutcome is checked in future extensions.
    assert!(TestOutcome::Error.is_failure());
}

#[tokio::test]
async fn warm_daemon_same_second_same_size_test_edit_never_executes_stale_bytecode() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("daemon_stale_pyc");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("create repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\"tests\"]\n",
    );
    // `tests/test_shared_val.py` is classified as a test file (so edits take the warm-daemon
    // `broadcast_invalidate_all` path without recycling workers) AND is imported as a regular
    // Python module (producing a standard CPython timestamp-based `.cpython-XY.pyc`!).
    let val_v1 = "VAL = 1111\n\ndef test_val_module():\n    assert VAL > 0\n";
    let val_v2 = "VAL = 2222\n\ndef test_val_module():\n    assert VAL > 0\n";
    assert_eq!(val_v1.len(), val_v2.len());
    write_file(&repo, "tests/test_shared_val.py", val_v1);

    let test_v1 =
        "def test_hot():\n    import test_shared_val\n    assert test_shared_val.VAL == 1111\n";
    let test_v2 =
        "def test_hot():\n    import test_shared_val\n    assert test_shared_val.VAL == 2222\n";
    assert_eq!(test_v1.len(), test_v2.len());
    write_file(&repo, "tests/test_hot.py", test_v1);

    let shared_path = repo.join("tests/test_shared_val.py");
    let hot_path = repo.join("tests/test_hot.py");
    let shared_mtime = fs::metadata(&shared_path)
        .expect("stat shared")
        .modified()
        .expect("mtime");
    let hot_mtime = fs::metadata(&hot_path)
        .expect("stat hot")
        .modified()
        .expect("mtime");

    let daemon_cfg = DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.clone()),
        sqlite_template: false,
        // Use `--assert=plain` so pytest compiles `tests/test_hot.py` via CPython's timestamp
        // `.cpython-XY.pyc` too, exercising both direct test edits and imported test-module edits.
        extra_pytest_args: vec!["--assert=plain".to_owned()],
    };
    let server_handle = tokio::spawn(async move {
        let _ = serve_daemon(daemon_cfg).await;
    });

    let mut ready = false;
    for _ in 0..80 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(&repo, &python, SlotRole::Agent, Some(&cache_dir)).await
            && workers_total >= 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "warm daemon failed to start");

    let make_run_cfg = || RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_hot.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    // Run 1: populates persistent `.pyc` for both `test_shared_val.py` and `test_hot.py`.
    let r1 = execute_via_daemon(&make_run_cfg())
        .await
        .expect("daemon run 1");
    assert_eq!(r1.exit_code, 0, "daemon run 1 failed: {:?}", r1.results);
    assert_eq!(r1.passed, 1);

    // Run 2: overwrite `tests/test_shared_val.py` with same-length `VAL = 2222` and pin the EXACT
    // same mtime so CPython's timestamp `.pyc` check would serve stale `1111` unless
    // `broadcast_invalidate_all` unlinks its `.pyc` before worker recollection!
    fs::write(&shared_path, val_v2).expect("write val_v2");
    fs::File::options()
        .write(true)
        .open(&shared_path)
        .expect("open shared")
        .set_modified(shared_mtime)
        .expect("pin shared mtime");

    let r2 = execute_via_daemon(&make_run_cfg())
        .await
        .expect("daemon run 2");
    assert_ne!(
        r2.exit_code, 0,
        "warm daemon executed stale `.pyc` after same-second same-size test module edit! results={:?}",
        r2.results
    );
    assert_eq!(r2.failed, 1);

    // Run 3: update `tests/test_hot.py` with same-length expectation `2222` and pinned mtime.
    fs::write(&hot_path, test_v2).expect("write test_v2");
    fs::File::options()
        .write(true)
        .open(&hot_path)
        .expect("open hot")
        .set_modified(hot_mtime)
        .expect("pin hot mtime");

    let r3 = execute_via_daemon(&make_run_cfg())
        .await
        .expect("daemon run 3");
    assert_eq!(
        r3.exit_code, 0,
        "warm daemon executed stale `.pyc` after same-second same-size test edit! results={:?}",
        r3.results
    );
    assert_eq!(r3.passed, 1);

    let _ = daemon_stop(&repo, &python, SlotRole::Agent, Some(&cache_dir)).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), server_handle).await;
}

#[tokio::test]
async fn installed_mirror_checks_old_same_size_sources_and_honors_no_writes() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("project");
    let site = tmp.path().join("site-packages");
    let package = site.join("aged_package");
    let receipt = tmp.path().join("cache_path");
    let write_version = |dir: &Path, version: u8| {
        write_file(dir, "__init__.py", &format!("VALUE = {version}\n"));
        fs::File::options()
            .write(true)
            .open(dir.join("__init__.py"))
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000))
            .unwrap();
    };
    write_version(&package, 1);
    write_file(
        &repo,
        "test_aged.py",
        r#"import os, sys
from pathlib import Path
import aged_package

def test_value():
    assert sys.dont_write_bytecode is (os.environ["NO_WRITES"] == "1")
    path = Path(aged_package.__spec__.cached)
    assert path.is_relative_to(sys.pycache_prefix)
    Path(os.environ["RECEIPT"]).write_text(str(path), encoding="utf8")
    Path(os.environ["RECEIPT"] + ".value").write_text(str(aged_package.VALUE))
    assert aged_package.VALUE == 1
"#,
    );
    let config = |no_writes: &str| RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        cache_dir: Some(tmp.path().join("cache")),
        env_overrides: [
            ("PYTHONPATH".into(), site.to_string_lossy().into_owned()),
            ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into()),
            ("PYTHONDONTWRITEBYTECODE".into(), no_writes.into()),
            ("NO_WRITES".into(), no_writes.into()),
            ("RECEIPT".into(), receipt.to_string_lossy().into_owned()),
        ]
        .into(),
        ..RunConfig::default()
    };
    let first = execute_cold_run(&config("")).await.unwrap();
    assert_eq!(first.passed, 1, "{:?}", first.results);
    let mirror = PathBuf::from(fs::read_to_string(&receipt).unwrap());
    let seed = fs::read(&mirror).unwrap();
    assert_eq!(&seed[4..8], &3u32.to_le_bytes(), "expected checked hash");
    let stamp = fs::metadata(&mirror).unwrap().modified().unwrap();
    let warm = execute_cold_run(&config("")).await.unwrap();
    assert_eq!(warm.passed, 1, "{:?}", warm.results);
    assert_eq!(fs::metadata(&mirror).unwrap().modified().unwrap(), stamp);

    // A replacement package has the same lexical name, size and old mtime,
    // just as when a site-packages link points to a different directory.
    fs::rename(&package, tmp.path().join("old")).unwrap();
    write_version(&package, 2);
    for no_writes in ["1", ""] {
        let observed = receipt.with_extension("value");
        fs::remove_file(&observed).unwrap();
        let changed = execute_cold_run(&config(no_writes)).await.unwrap();
        assert_eq!(changed.failed, 1, "{:?}", changed.results);
        assert_eq!(fs::read_to_string(&observed).unwrap(), "2");
        assert_eq!(fs::read(&mirror).unwrap() == seed, no_writes == "1");
    }
    assert!(!package.join("__pycache__").exists());
    write_version(&package, 1);
    let restored = execute_cold_run(&config("")).await.unwrap();
    assert_eq!(restored.passed, 1, "{:?}", restored.results);
}

#[tokio::test]
async fn external_site_packages_same_second_same_size_edit_never_executes_stale_bytecode() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("ext_dep_repo");
    let ext_site = tmp.path().join("ext_site_packages");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("create repo");
    fs::create_dir_all(&ext_site).expect("create ext_site");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    let dep_v1 = "VAL = 1\n";
    let dep_v2 = "VAL = 2\n";
    assert_eq!(dep_v1.len(), dep_v2.len());
    let dep_path = ext_site.join("ext_live_dep.py");
    fs::write(&dep_path, dep_v1).expect("write dep_v1");
    let orig_mtime = fs::metadata(&dep_path)
        .expect("stat dep")
        .modified()
        .expect("mtime");

    write_file(
        &repo,
        "tests/test_ext_dep.py",
        concat!(
            "import os, ext_live_dep\n",
            "def test_live_val():\n",
            "    assert ext_live_dep.VAL == int(os.environ['EXPECTED_EXT_VAL'])\n",
        ),
    );

    let run_with_expected = |expected: &str| {
        let mut env = BTreeMap::new();
        env.insert(
            "PYTHONPATH".to_owned(),
            ext_site.to_string_lossy().into_owned(),
        );
        env.insert("EXPECTED_EXT_VAL".to_owned(), expected.to_owned());
        RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            env_overrides: env,
            ..RunConfig::default()
        }
    };

    // Run 1: VAL = 1 (compiles racily-written `ext_live_dep.cpython-XY.pyc` outside repo_root).
    let r1 = execute_cold_run(&run_with_expected("1"))
        .await
        .expect("ext run 1");
    assert_eq!(r1.exit_code, 0, "ext run 1 failed: {:?}", r1.results);

    // Edit 1 -> VAL = 2 with identical byte length and pinned same-second mtime.
    fs::write(&dep_path, dep_v2).expect("write dep_v2");
    fs::File::options()
        .write(true)
        .open(&dep_path)
        .expect("open dep")
        .set_modified(orig_mtime)
        .expect("pin dep mtime");

    let r2 = execute_cold_run(&run_with_expected("2"))
        .await
        .expect("ext run 2");
    assert_eq!(
        r2.exit_code, 0,
        "external module edit (1 -> 2) executed stale `.pyc`! results={:?}",
        r2.results
    );

    // Edit 2 -> VAL = 1 with identical byte length and pinned same-second mtime (reproducing the
    // macOS CI `daemon_recycles_on_site_packages_change_and_blocks_mismatched_cas_seeding` failure).
    fs::write(&dep_path, dep_v1).expect("write dep_v1 again");
    fs::File::options()
        .write(true)
        .open(&dep_path)
        .expect("open dep")
        .set_modified(orig_mtime)
        .expect("pin dep mtime");

    let r3 = execute_cold_run(&run_with_expected("1"))
        .await
        .expect("ext run 3");
    assert_eq!(
        r3.exit_code, 0,
        "external module revert (2 -> 1) executed stale `.pyc`! results={:?}",
        r3.results
    );
}

#[tokio::test]
async fn nested_target_build_dist_python_packages_are_invalidated_in_pycache() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("nested_target_pkg");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).expect("create repo");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\"src\"]\n",
    );
    write_file(&repo, "src/demo/__init__.py", "");
    write_file(&repo, "src/demo/target/__init__.py", "");
    write_file(&repo, "src/demo/build/__init__.py", "");
    write_file(&repo, "src/demo/dist/__init__.py", "");

    let t_v1 = "VALUE = 1111\n";
    let t_v2 = "VALUE = 2222\n";
    assert_eq!(t_v1.len(), t_v2.len());
    write_file(&repo, "src/demo/target/calc.py", t_v1);
    write_file(&repo, "src/demo/build/calc.py", t_v1);
    write_file(&repo, "src/demo/dist/calc.py", t_v1);
    write_file(
        &repo,
        "tests/target/test_nested_target.py",
        concat!(
            "import os\n",
            "from demo.target.calc import VALUE as T_VAL\n",
            "from demo.build.calc import VALUE as B_VAL\n",
            "from demo.dist.calc import VALUE as D_VAL\n",
            "def test_nested_target_and_build_packages():\n",
            "    exp = int(os.environ['EXP_NESTED_VAL'])\n",
            "    assert T_VAL == exp\n",
            "    assert B_VAL == exp\n",
            "    assert D_VAL == exp\n",
        ),
    );

    let target_calc = repo.join("src/demo/target/calc.py");
    let build_calc = repo.join("src/demo/build/calc.py");
    let dist_calc = repo.join("src/demo/dist/calc.py");
    let t_mtime = fs::metadata(&target_calc)
        .expect("stat target calc")
        .modified()
        .expect("mtime");
    let b_mtime = fs::metadata(&build_calc)
        .expect("stat build calc")
        .modified()
        .expect("mtime");
    let d_mtime = fs::metadata(&dist_calc)
        .expect("stat dist calc")
        .modified()
        .expect("mtime");

    let run_with = |exp: &str| {
        let mut env = BTreeMap::new();
        env.insert("EXP_NESTED_VAL".to_owned(), exp.to_owned());
        RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            env_overrides: env,
            ..RunConfig::default()
        }
    };

    let r1 = execute_cold_run(&run_with("1111")).await.expect("run 1");
    assert_eq!(r1.exit_code, 0, "run 1 failed: {:?}", r1.results);

    // Overwrite nested `target/`, `build/`, and `dist/` modules with same-size content & pinned mtime.
    for (path, mtime) in [
        (&target_calc, t_mtime),
        (&build_calc, b_mtime),
        (&dist_calc, d_mtime),
    ] {
        fs::write(path, t_v2).expect("write v2");
        fs::File::options()
            .write(true)
            .open(path)
            .expect("open calc")
            .set_modified(mtime)
            .expect("pin mtime");
    }

    let r2 = execute_cold_run(&run_with("2222")).await.expect("run 2");
    assert_eq!(
        r2.exit_code, 0,
        "nested target/build/dist packages executed stale .pyc! results={:?}",
        r2.results
    );
}

#[tokio::test]
async fn in_repo_venv_site_packages_same_second_same_size_edit_never_executes_stale_bytecode() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("in_repo_venv_proj");
    let cache = tmp.path().join("cache");
    let venv_site = repo.join(".venv").join("lib").join("site-packages");
    let custom_site = repo.join("custom_env").join("lib").join("site-packages");
    fs::create_dir_all(&venv_site).expect("create .venv site-packages");
    fs::create_dir_all(&custom_site).expect("create custom site-packages");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );

    let v1 = "VALUE = 1111\n";
    let v2 = "VALUE = 2222\n";
    assert_eq!(v1.len(), v2.len());
    let venv_dep = venv_site.join("inrepo_venv_dep.py");
    let custom_dep = custom_site.join("inrepo_site_dep.py");
    fs::write(&venv_dep, v1).expect("write venv_dep v1");
    fs::write(&custom_dep, v1).expect("write custom_dep v1");
    let venv_mtime = fs::metadata(&venv_dep)
        .expect("stat venv_dep")
        .modified()
        .expect("mtime");
    let custom_mtime = fs::metadata(&custom_dep)
        .expect("stat custom_dep")
        .modified()
        .expect("mtime");

    write_file(
        &repo,
        "tests/test_inrepo_venv.py",
        concat!(
            "import os, inrepo_venv_dep, inrepo_site_dep\n",
            "def test_inrepo_venv_and_site_packages():\n",
            "    exp = int(os.environ['EXP_INREPO_VENV_VAL'])\n",
            "    assert inrepo_venv_dep.VALUE == exp\n",
            "    assert inrepo_site_dep.VALUE == exp\n",
        ),
    );

    let joined_pythonpath = std::env::join_paths([&venv_site, &custom_site])
        .expect("join PYTHONPATH")
        .to_string_lossy()
        .into_owned();

    let run_with = |exp: &str| {
        let mut env = BTreeMap::new();
        env.insert("PYTHONPATH".to_owned(), joined_pythonpath.clone());
        env.insert("EXP_INREPO_VENV_VAL".to_owned(), exp.to_owned());
        RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            env_overrides: env,
            ..RunConfig::default()
        }
    };

    // Deterministically verify (in an isolated prefix immune to parallel test runs) that
    // `invalidate_stale_pycache` prunes racily-written `.pyc` files under both in-repo `.venv/`
    // and nested `site-packages/` while keeping manifest-tracked repo `.pyc` files warm.
    write_file(&repo, "src/inrepo_tracked.py", "TRACKED = 7\n");
    let iso_prefix = tmp.path().join("iso_inrepo_pc");
    fs::create_dir_all(&iso_prefix).expect("create iso_prefix");
    let py_compile_status = std::process::Command::new(&python)
        .env("PYTHONPYCACHEPREFIX", &iso_prefix)
        .env_remove("PYTHONDONTWRITEBYTECODE")
        .arg("-c")
        .arg(concat!(
            "import py_compile, sys; ",
            "[py_compile.compile(p, doraise=True) for p in sys.argv[1:]]",
        ))
        .arg(&venv_dep)
        .arg(&custom_dep)
        .arg(repo.join("src/inrepo_tracked.py"))
        .status()
        .expect("run py_compile into isolated prefix");
    assert!(py_compile_status.success(), "py_compile failed");

    let count_pycs = |needle: &str| -> usize {
        walkdir::WalkDir::new(&iso_prefix)
            .into_iter()
            .flatten()
            .filter(|e| {
                let p = e.path().to_string_lossy().replace('\\', "/");
                p.contains(needle) && p.ends_with(".pyc")
            })
            .count()
    };
    assert_eq!(
        count_pycs("/.venv/"),
        1,
        "expected mirrored inrepo_venv_dep .pyc under .venv mirror"
    );
    assert_eq!(
        count_pycs("/custom_env/lib/site-packages/"),
        1,
        "expected mirrored inrepo_site_dep .pyc under custom_env site-packages mirror"
    );
    assert_eq!(
        count_pycs("inrepo_tracked"),
        1,
        "expected mirrored inrepo_tracked .pyc"
    );

    // Seed the repo manifest first, then recompile all three so tracked repo `.pyc` is unchanged
    // while in-repo `.venv` and `site-packages` `.pyc`s are racily written and must be pruned.
    let _ = invalidate_stale_pycache(&iso_prefix, &repo);
    let py_compile_status2 = std::process::Command::new(&python)
        .env("PYTHONPYCACHEPREFIX", &iso_prefix)
        .env_remove("PYTHONDONTWRITEBYTECODE")
        .arg("-c")
        .arg(concat!(
            "import py_compile, sys; ",
            "[py_compile.compile(p, doraise=True) for p in sys.argv[1:]]",
        ))
        .arg(&venv_dep)
        .arg(&custom_dep)
        .arg(repo.join("src/inrepo_tracked.py"))
        .status()
        .expect("re-run py_compile into isolated prefix");
    assert!(py_compile_status2.success(), "py_compile 2 failed");

    let unlinked = invalidate_stale_pycache(&iso_prefix, &repo);
    assert!(
        unlinked >= 2,
        "expected invalidate_stale_pycache to prune both in-repo venv/site-packages pycs, got {unlinked}"
    );
    assert_eq!(
        count_pycs("/.venv/"),
        0,
        "in-repo .venv racy .pyc should be pruned"
    );
    assert_eq!(
        count_pycs("/custom_env/lib/site-packages/"),
        0,
        "in-repo site-packages racy .pyc should be pruned"
    );
    assert_eq!(
        count_pycs("inrepo_tracked"),
        1,
        "manifest-tracked repo .pyc should remain warm"
    );

    let r1 = execute_cold_run(&run_with("1111")).await.expect("run 1");
    assert_eq!(r1.exit_code, 0, "run 1 failed: {:?}", r1.results);

    // Overwrite both in-repo virtualenv modules with same-size content and pinned mtime (1111 -> 2222).
    for (path, mtime) in [(&venv_dep, venv_mtime), (&custom_dep, custom_mtime)] {
        fs::write(path, v2).expect("write v2");
        fs::File::options()
            .write(true)
            .open(path)
            .expect("open dep")
            .set_modified(mtime)
            .expect("pin mtime");
    }
    let r2 = execute_cold_run(&run_with("2222")).await.expect("run 2");
    assert_eq!(
        r2.exit_code, 0,
        "in-repo .venv/site-packages edit (1111 -> 2222) executed stale .pyc! results={:?}",
        r2.results
    );

    // Revert both modules (2222 -> 1111) with same-size content and pinned mtime.
    for (path, mtime) in [(&venv_dep, venv_mtime), (&custom_dep, custom_mtime)] {
        fs::write(path, v1).expect("write v1 again");
        fs::File::options()
            .write(true)
            .open(path)
            .expect("open dep")
            .set_modified(mtime)
            .expect("pin mtime");
    }
    let r3 = execute_cold_run(&run_with("1111")).await.expect("run 3");
    assert_eq!(
        r3.exit_code, 0,
        "in-repo .venv/site-packages revert (2222 -> 1111) executed stale .pyc! results={:?}",
        r3.results
    );
}

fn try_create_file_symlink(original: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(original, link).expect("create unix file symlink");
        true
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(original, link).is_ok()
    }
}

#[tokio::test]
async fn symlinked_py_file_same_second_same_size_edit_never_executes_stale_bytecode() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("symlink_py_proj");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("src")).expect("create src");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\"src\"]\n",
    );

    let v1 = "VALUE = 1111\n";
    let v2 = "VALUE = 2222\n";
    assert_eq!(v1.len(), v2.len());
    let real_mod = repo.join("src").join("real_mod.py");
    let alias_mod = repo.join("src").join("alias_mod.py");
    fs::write(&real_mod, v1).expect("write real_mod v1");
    if !try_create_file_symlink(&real_mod, &alias_mod) {
        return;
    }
    let orig_mtime = fs::metadata(&real_mod)
        .expect("stat real_mod")
        .modified()
        .expect("mtime");

    write_file(
        &repo,
        "tests/test_symlink_mod.py",
        concat!(
            "import os, alias_mod\n",
            "def test_symlinked_module():\n",
            "    assert alias_mod.VALUE == int(os.environ['EXP_SYMLINK_VAL'])\n",
        ),
    );

    let run_with = |exp: &str| {
        let mut env = BTreeMap::new();
        env.insert("EXP_SYMLINK_VAL".to_owned(), exp.to_owned());
        RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            env_overrides: env,
            ..RunConfig::default()
        }
    };

    let r1 = execute_cold_run(&run_with("1111")).await.expect("run 1");
    assert_eq!(r1.exit_code, 0, "run 1 failed: {:?}", r1.results);

    // Deterministically verify in an isolated prefix that editing `real_mod.py` unlinks
    // `alias_mod.*.pyc` even when `real_mod.py` has an old pinned mtime and identical size.
    let iso_prefix = tmp.path().join("iso_sym_pc");
    fs::create_dir_all(&iso_prefix).expect("create iso_sym_pc");
    let _ = invalidate_stale_pycache(&iso_prefix, &repo);
    let compile_status = std::process::Command::new(&python)
        .env("PYTHONPYCACHEPREFIX", &iso_prefix)
        .env_remove("PYTHONDONTWRITEBYTECODE")
        .arg("-c")
        .arg("import py_compile, sys; py_compile.compile(sys.argv[1], doraise=True)")
        .arg(&alias_mod)
        .status()
        .expect("compile alias_mod.py");
    assert!(compile_status.success(), "py_compile alias_mod.py failed");

    let count_alias_pycs = || -> usize {
        walkdir::WalkDir::new(&iso_prefix)
            .into_iter()
            .flatten()
            .filter(|e| {
                let name = e.file_name().to_string_lossy();
                name.starts_with("alias_mod.") && name.ends_with(".pyc")
            })
            .count()
    };
    assert_eq!(
        count_alias_pycs(),
        1,
        "expected alias_mod .pyc in iso_sym_pc"
    );

    // Unchanged symlink keeps its compiled `.pyc` warm.
    let _ = invalidate_stale_pycache(&iso_prefix, &repo);
    assert_eq!(
        count_alias_pycs(),
        1,
        "unchanged symlinked .py should keep .pyc warm"
    );

    // Overwrite the symlink target with same-size content and pinned mtime (1111 -> 2222).
    fs::write(&real_mod, v2).expect("write real_mod v2");
    fs::File::options()
        .write(true)
        .open(&real_mod)
        .expect("open real_mod")
        .set_modified(orig_mtime)
        .expect("pin real_mod mtime");

    let unlinked = invalidate_stale_pycache(&iso_prefix, &repo);
    assert!(
        unlinked >= 1,
        "expected symlinked alias_mod .pyc invalidation after target edit, got {unlinked}"
    );
    assert_eq!(
        count_alias_pycs(),
        0,
        "alias_mod .pyc should be unlinked after target edit"
    );

    // End-to-end cold run sees 2222 instead of stale 1111 bytecode for alias_mod.py.
    let r2 = execute_cold_run(&run_with("2222")).await.expect("run 2");
    assert_eq!(
        r2.exit_code, 0,
        "symlinked alias_mod.py executed stale .pyc! results={:?}",
        r2.results
    );
}

#[tokio::test]
async fn warm_daemon_symlink_alias_same_second_same_size_edit_never_executes_stale_bytecode() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("warm_daemon_symlink_repo");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).expect("create tests");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\"tests\"]\n",
    );

    let val_v1 = "VAL = 1111\n";
    let val_v2 = "VAL = 2222\n";
    assert_eq!(val_v1.len(), val_v2.len());
    let shared_path = repo.join("tests").join("test_shared_val.py");
    let alias_path = repo.join("tests").join("alias_shared_val.py");
    fs::write(&shared_path, val_v1).expect("write test_shared_val.py");
    if !try_create_file_symlink(&shared_path, &alias_path) {
        return;
    }
    let shared_mtime = fs::metadata(&shared_path)
        .expect("stat test_shared_val")
        .modified()
        .expect("mtime");

    write_file(
        &repo,
        "tests/test_hot_alias.py",
        concat!(
            "def test_hot_alias():\n",
            "    import alias_shared_val\n",
            "    assert alias_shared_val.VAL == 1111\n",
        ),
    );

    // Deterministically verify in an isolated prefix that `invalidate_pycache_for_rel_paths`
    // unlinks the mirrored `alias_shared_val.*.pyc` when `tests/test_shared_val.py` changes.
    let iso_prefix = tmp.path().join("iso_warm_sym_pc");
    fs::create_dir_all(&iso_prefix).expect("create iso_warm_sym_pc");
    let compile_status = std::process::Command::new(&python)
        .env("PYTHONPYCACHEPREFIX", &iso_prefix)
        .env_remove("PYTHONDONTWRITEBYTECODE")
        .arg("-c")
        .arg("import py_compile, sys; py_compile.compile(sys.argv[1], doraise=True)")
        .arg(&alias_path)
        .status()
        .expect("compile alias_shared_val.py");
    assert!(
        compile_status.success(),
        "py_compile alias_shared_val failed"
    );

    let count_alias_pycs = || -> usize {
        walkdir::WalkDir::new(&iso_prefix)
            .into_iter()
            .flatten()
            .filter(|e| {
                let name = e.file_name().to_string_lossy();
                name.starts_with("alias_shared_val.") && name.ends_with(".pyc")
            })
            .count()
    };
    assert_eq!(count_alias_pycs(), 1, "expected alias_shared_val .pyc");
    let unlinked = invalidate_pycache_for_rel_paths(
        &iso_prefix,
        &repo,
        &["tests/test_shared_val.py".to_owned()],
    );
    assert!(
        unlinked >= 1,
        "expected warm invalidation to unlink alias_shared_val .pyc, got {unlinked}"
    );
    assert_eq!(
        count_alias_pycs(),
        0,
        "alias_shared_val .pyc should be unlinked by invalidate_pycache_for_rel_paths"
    );

    // End-to-end warm daemon run: Run 1 imports `alias_shared_val` (VAL == 1111), then edits
    // `tests/test_shared_val.py` with identical byte length & pinned mtime (VAL = 2222), and
    // verifies Run 2 observes 2222 (failing the `== 1111` assertion) instead of stale `.pyc`.
    let daemon_cfg = DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.clone()),
        sqlite_template: false,
        extra_pytest_args: vec!["--assert=plain".to_owned()],
    };
    let server_handle = tokio::spawn(async move {
        let _ = serve_daemon(daemon_cfg).await;
    });

    let mut ready = false;
    for _ in 0..80 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(&repo, &python, SlotRole::Agent, Some(&cache_dir)).await
            && workers_total >= 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "warm daemon failed to start");

    let make_run_cfg = || RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec!["tests/test_hot_alias.py".to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.clone()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    let r1 = execute_via_daemon(&make_run_cfg())
        .await
        .expect("daemon run 1");
    assert_eq!(r1.exit_code, 0, "daemon run 1 failed: {:?}", r1.results);
    assert_eq!(r1.passed, 1);

    fs::write(&shared_path, val_v2).expect("write val_v2");
    fs::File::options()
        .write(true)
        .open(&shared_path)
        .expect("open test_shared_val")
        .set_modified(shared_mtime)
        .expect("pin shared mtime");

    let r2 = execute_via_daemon(&make_run_cfg())
        .await
        .expect("daemon run 2");
    assert_ne!(
        r2.exit_code, 0,
        "warm daemon executed stale symlink alias `.pyc` after same-second same-size edit! results={:?}",
        r2.results
    );
    assert_eq!(r2.failed, 1);

    let _ = daemon_stop(&repo, &python, SlotRole::Agent, Some(&cache_dir)).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), server_handle).await;
}

fn try_create_dir_symlink(original: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(original, link).expect("create unix dir symlink");
        true
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(original, link).is_ok()
    }
}

fn remove_dir_symlink(link: &Path) {
    #[cfg(unix)]
    fs::remove_file(link).expect("remove unix dir symlink");
    #[cfg(windows)]
    fs::remove_dir(link).expect("remove windows dir symlink");
}

#[tokio::test]
async fn retargeted_directory_symlink_with_identical_old_timestamps_invalidates_pycache() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("dir_symlink_retarget_proj");
    let cache = tmp.path().join("cache");
    let v1_dir = tmp.path().join("ext_v1");
    let v2_dir = tmp.path().join("ext_v2");
    fs::create_dir_all(repo.join("src")).expect("create src");
    fs::create_dir_all(&v1_dir).expect("create v1_dir");
    fs::create_dir_all(&v2_dir).expect("create v2_dir");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\"src\"]\n",
    );

    let v1_src = "VALUE = 1111\n";
    let v2_src = "VALUE = 2222\n";
    assert_eq!(v1_src.len(), v2_src.len());

    // Pin both targets to an identical 1-hour-old timestamp (well outside the 30s external racy
    // window) so CPython and non-manifest racy pruning would otherwise treat `active/mod_a.pyc`
    // as completely safe and serve stale bytecode after retargeting!
    let old_mtime = std::time::SystemTime::now()
        .checked_sub(Duration::from_secs(3600))
        .expect("old timestamp");
    for (dir, body) in [(&v1_dir, v1_src), (&v2_dir, v2_src)] {
        let init_p = dir.join("__init__.py");
        let mod_p = dir.join("mod_a.py");
        fs::write(&init_p, "").expect("write __init__.py");
        fs::write(&mod_p, body).expect("write mod_a.py");
        for f in [&init_p, &mod_p] {
            fs::File::options()
                .write(true)
                .open(f)
                .expect("open target file")
                .set_modified(old_mtime)
                .expect("pin old mtime");
        }
    }

    let active_link = repo.join("src").join("active");
    if !try_create_dir_symlink(&v1_dir, &active_link) {
        return;
    }

    write_file(
        &repo,
        "tests/test_dir_symlink.py",
        concat!(
            "import os\n",
            "from active import mod_a\n",
            "def test_active_dir_symlink():\n",
            "    assert mod_a.VALUE == int(os.environ['EXP_DIR_SYM_VAL'])\n",
        ),
    );

    // Deterministically verify in an isolated prefix that unchanged `active -> v1` stays warm
    // while retargeting `active -> v2` unlinks mirrored `active/mod_a.*.pyc`.
    let iso_prefix = tmp.path().join("iso_dir_sym_pc");
    fs::create_dir_all(&iso_prefix).expect("create iso_dir_sym_pc");
    let _ = invalidate_stale_pycache(&iso_prefix, &repo);
    let compile_status = std::process::Command::new(&python)
        .env("PYTHONPYCACHEPREFIX", &iso_prefix)
        .env_remove("PYTHONDONTWRITEBYTECODE")
        .arg("-S") // Exclude unrelated timestamp caches from startup .pth modules.
        .arg("-c")
        .arg("import py_compile, sys; py_compile.compile(sys.argv[1], doraise=True)")
        .arg(active_link.join("mod_a.py"))
        .status()
        .expect("compile active/mod_a.py");
    assert!(
        compile_status.success(),
        "py_compile active/mod_a.py failed"
    );

    let count_active_pycs = || -> usize {
        walkdir::WalkDir::new(&iso_prefix)
            .into_iter()
            .flatten()
            .filter(|e| {
                let p = e.path().to_string_lossy().replace('\\', "/");
                p.contains("/active/") && p.ends_with(".pyc")
            })
            .count()
    };
    assert_eq!(count_active_pycs(), 1, "expected active/mod_a .pyc");
    assert_eq!(
        invalidate_stale_pycache(&iso_prefix, &repo),
        0,
        "unchanged dir symlink with old mtime should keep .pyc warm"
    );
    assert_eq!(count_active_pycs(), 1);

    remove_dir_symlink(&active_link);
    assert!(try_create_dir_symlink(&v2_dir, &active_link));
    let unlinked = invalidate_stale_pycache(&iso_prefix, &repo);
    assert!(
        unlinked >= 1,
        "retargeting dir symlink active -> v2 should unlink active/mod_a .pyc, got {unlinked}"
    );
    assert_eq!(
        count_active_pycs(),
        0,
        "active/mod_a .pyc should be removed after dir symlink retarget"
    );

    // Reset to `v1` and verify end-to-end cold runs across retargeting `v1 -> v2`.
    remove_dir_symlink(&active_link);
    assert!(try_create_dir_symlink(&v1_dir, &active_link));

    let run_with = |exp: &str| {
        let mut env = BTreeMap::new();
        env.insert("EXP_DIR_SYM_VAL".to_owned(), exp.to_owned());
        RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Agent,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            env_overrides: env,
            ..RunConfig::default()
        }
    };

    let r1 = execute_cold_run(&run_with("1111")).await.expect("run 1");
    assert_eq!(r1.exit_code, 0, "run 1 failed: {:?}", r1.results);

    remove_dir_symlink(&active_link);
    assert!(try_create_dir_symlink(&v2_dir, &active_link));

    let r2 = execute_cold_run(&run_with("2222")).await.expect("run 2");
    assert_eq!(
        r2.exit_code, 0,
        "retargeted dir symlink active -> v2 executed stale .pyc! results={:?}",
        r2.results
    );
}

#[tokio::test]
async fn selective_pycache_bootstrap_supports_py315_and_legacy_cache_from_source() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("py315_cfs_repo");
    let cache_shim = tmp.path().join("cache_shim");
    let cache_native = tmp.path().join("cache_native");
    let shim_site = tmp.path().join("py315_site");
    fs::create_dir_all(&shim_site).expect("create shim site dir");

    // Simulate Python 3.15's removal of the deprecated positional `debug_override` parameter from
    // `importlib._bootstrap_external.cache_from_source` during `site.py` startup, before pyrn's
    // selective pycache bootstrap wraps it.
    fs::write(
        shim_site.join("sitecustomize.py"),
        concat!(
            "import importlib._bootstrap_external as _ibe\n",
            "_real_cfs = _ibe.cache_from_source\n",
            "def _py315_cfs(path, *, optimization=None):\n",
            "    return _real_cfs(path, optimization=optimization)\n",
            "_ibe.cache_from_source = _py315_cfs\n",
        ),
    )
    .expect("write sitecustomize.py");

    write_file(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(&repo, "helper_mod.py", "ANSWER = 42\n");
    write_file(
        &repo,
        "tests/test_cache_from_source.py",
        concat!(
            "import importlib._bootstrap_external as ibe\n",
            "import inspect\n",
            "import os\n",
            "import pathlib\n",
            "import sys\n",
            "import warnings\n",
            "import pytest\n",
            "import helper_mod\n",
            "\n",
            "def test_selective_cache_from_source_signature_compat():\n",
            "    assert helper_mod.ANSWER == 42\n",
            "    assert ibe.cache_from_source.__name__ == '_cfs'\n",
            "    prefix = os.path.normcase(os.path.abspath(os.environ['PYTHONPYCACHEPREFIX']))\n",
            "    helper_path = str(pathlib.Path(helper_mod.__file__).resolve())\n",
            "    out = ibe.cache_from_source(helper_path)\n",
            "    assert os.path.normcase(os.path.abspath(out)).startswith(prefix)\n",
            "    out_opt = ibe.cache_from_source(helper_path, optimization=1)\n",
            "    assert os.path.normcase(os.path.abspath(out_opt)).startswith(prefix)\n",
            "    assert '.opt-1.' in os.path.basename(out_opt)\n",
            "    assert ibe.cache_from_source(os.__file__).endswith('.pyc')\n",
            "    assert '.opt-1.' in os.path.basename(ibe.cache_from_source(os.__file__, optimization=1))\n",
            "    params = list(inspect.signature(ibe.cache_from_source).parameters.values())\n",
            "    expect_py315 = os.environ.get('EXPECT_PY315_SIG') == '1' or sys.version_info >= (3, 15)\n",
            "    if expect_py315:\n",
            "        assert [p.name for p in params] == ['path', 'optimization']\n",
            "        assert params[1].kind is inspect.Parameter.KEYWORD_ONLY\n",
            "        with pytest.raises(TypeError):\n",
            "            ibe.cache_from_source(helper_path, True)\n",
            "        with pytest.raises(TypeError):\n",
            "            ibe.cache_from_source(helper_path, None)\n",
            "        with pytest.raises(TypeError):\n",
            "            ibe.cache_from_source(helper_path, debug_override=None)\n",
            "    else:\n",
            "        assert [p.name for p in params] == ['path', 'debug_override', 'optimization']\n",
            "        with warnings.catch_warnings():\n",
            "            warnings.simplefilter('ignore', DeprecationWarning)\n",
            "            assert ibe.cache_from_source(helper_path, True) == out\n",
            "            assert ibe.cache_from_source(helper_path, False) == out_opt\n",
            "            assert ibe.cache_from_source(helper_path, None) == out\n",
            "            assert ibe.cache_from_source(helper_path, debug_override=True) == out\n",
        ),
    );

    let mut shim_env = BTreeMap::new();
    shim_env.insert(
        "PYTHONPATH".to_owned(),
        shim_site.to_string_lossy().into_owned(),
    );
    shim_env.insert("EXPECT_PY315_SIG".to_owned(), "1".to_owned());
    let shim_run = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_shim),
        test_timeout_secs: 20,
        env_overrides: shim_env,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with Python 3.15 cache_from_source shim");
    assert_eq!(
        shim_run.exit_code, 0,
        "worker failed under Python 3.15 cache_from_source signature: results={:?}, collection_errors={:?}",
        shim_run.results, shim_run.collection_errors
    );
    assert_eq!(shim_run.results.len(), 1);
    assert_eq!(shim_run.results[0].outcome, TestOutcome::Passed);

    let native_run = execute_cold_run(&RunConfig {
        project_root: repo.clone(),
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_native),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run with native cache_from_source signature");
    assert_eq!(
        native_run.exit_code, 0,
        "worker failed under native cache_from_source signature: results={:?}, collection_errors={:?}",
        native_run.results, native_run.collection_errors
    );
    assert_eq!(native_run.results.len(), 1);
    assert_eq!(native_run.results[0].outcome, TestOutcome::Passed);

    let pycache_dirs = count_dir_entries_matching(&repo, &|p| {
        p.is_dir() && p.file_name().is_some_and(|n| n == "__pycache__")
    });
    assert_eq!(pycache_dirs, 0, "repo must stay free of __pycache__ dirs");
}
