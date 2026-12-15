//! End-to-end runner + Git `--tia --base HEAD` + CAS regression tests for non-Python asset edits
//! and deletions affecting subprocess callers and `parse_fallback` helpers (`#148`).

use pyrn_runner::{
    ConfidenceTier, ExecVerdict, RunConfig, SlotRole, UnifiedRunOptions, execute_unified_run,
};
use std::fs;
use std::path::Path;
use std::process::Command;

fn test_python() -> Option<String> {
    if let Ok(python) = std::env::var("PYRN_TEST_PYTHON")
        && !python.is_empty()
    {
        assert!(
            Command::new(&python)
                .args(["-c", "import pytest"])
                .status()
                .expect("configured PYRN_TEST_PYTHON")
                .success()
        );
        return Some(python);
    }
    ["python", "python3"]
        .into_iter()
        .find(|python| {
            Command::new(python)
                .args(["-c", "import pytest"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        })
        .map(str::to_owned)
}

fn git_ok(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(repo)
        .args(args)
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {args:?} failed");
}

#[tokio::test]
async fn removed_consumers_skip_only_a_proven_git_deletion_in_verify() {
    let Some(python) = test_python() else { return };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let root = repo.path();
    fs::write(root.join("retired.py"), "def value(): return 1\n").unwrap();
    fs::write(
        root.join("test_old.py"),
        "from retired import value\ndef test_old(): assert value() == 1\n",
    )
    .unwrap();
    fs::write(root.join("test_keep.py"), "def test_keep(): pass\n").unwrap();
    git_ok(root, &["init", "-q"]);
    git_ok(root, &["config", "user.email", "ci@example.com"]);
    git_ok(root, &["config", "user.name", "CI"]);
    git_ok(root, &["add", "."]);
    git_ok(root, &["commit", "-qm", "base"]);
    fs::remove_file(root.join("retired.py")).unwrap();
    fs::remove_file(root.join("test_old.py")).unwrap();
    let mut options = UnifiedRunOptions {
        run: RunConfig {
            project_root: root.to_owned(),
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.path().to_owned()),
            ..RunConfig::default()
        },
        tia: true,
        base_ref: Some("HEAD".to_owned()),
        ..UnifiedRunOptions::default()
    };
    let mut env = std::collections::BTreeMap::from([
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned()),
        ("PYTEST_PLUGINS".to_owned(), String::new()),
        ("PYTEST_ADDOPTS".to_owned(), String::new()),
    ]);
    let isolated = pyrn_runner::execute_unified_run_with_env(&options, Some(&env))
        .await
        .unwrap();
    let impact = isolated.impact.unwrap();
    assert_eq!(
        impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "{impact:?}"
    );
    assert_eq!(impact.impacted_test_files, 0);
    assert_eq!(isolated.report.total_collected, 0);
    assert!(isolated.report.worker_stats.is_empty());

    // An isolated interpreter can now prove that autoload has no entry points.
    // Supply an actual external plugin so this guard also runs on clean CI hosts.
    let plugins = tempfile::tempdir().unwrap();
    fs::write(
        plugins.path().join("outside_plugin.py"),
        "def pytest_configure(config): pass\n",
    )
    .unwrap();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), String::new());
    env.insert("PYTEST_PLUGINS".into(), "outside_plugin".into());
    env.insert(
        "PYTHONPATH".into(),
        plugins.path().to_string_lossy().into_owned(),
    );
    options.run.env_overrides = env.clone();
    let unverified = pyrn_runner::execute_unified_run_with_env(&options, Some(&env))
        .await
        .unwrap();
    assert_eq!(
        unverified.impact.unwrap().effective_tier,
        ConfidenceTier::FullVerified
    );
    assert_eq!(unverified.report.passed, 1);

    options.run.env_overrides.clear();
    options.base_ref = None;
    options.changed_files = vec!["retired.py".into(), "test_old.py".into()];
    let explicit = execute_unified_run(&options).await.unwrap();
    assert_eq!(
        explicit.impact.unwrap().effective_tier,
        ConfidenceTier::FullVerified
    );
    assert_eq!(explicit.report.passed, 1, "{:?}", explicit.report);
}

#[tokio::test]
async fn tia_asset_edit_and_delete_reruns_subprocess_and_parse_fallback_tests_e2e() {
    let Some(python) = test_python() else {
        return;
    };
    // Verify Python >= 3.12 so PEP 701 nested double-quote f-strings execute cleanly in CPython
    // while triggering `parse_fallback` in `rustpython-parser` 0.4.
    let py312 = Command::new(&python)
        .args([
            "-c",
            "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)",
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !py312 {
        return;
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("data")).expect("mkdir data");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");

    fs::write(
        repo.join("pyproject.toml"),
        "[project]\nname = \"tia-asset-exec-e2e\"\n[tool.pytest.ini_options]\npythonpath = [\".\"]\ntestpaths = [\"tests\"]\n",
    )
    .expect("write pyproject");
    fs::write(repo.join("data/expected.txt"), "42\n").expect("write expected.txt");
    fs::write(repo.join("src/__init__.py"), "").expect("write src init");
    // Check `Path.exists()` (stat-only, no `open()` audit event) plus an unsupported PEP 263
    // `iso-8859-15` header (executed natively by CPython while triggering `parse_fallback = true`
    // in `pyrn-core`) so stale CAS seeding on Run 1 would hide deletion on Run 2 if `parse_fallback`
    // were not tainted.
    fs::write(
        repo.join("src/modern_helper.py"),
        b"# -*- coding: iso-8859-15 -*-\n# \xa4\nfrom pathlib import Path\n\ndef check_asset() -> bool:\n    _tag = f\"{'-'.join([\"x\", \"y\"])}\"\n    p = Path('data' + '/' + 'expected.txt')\n    return p.exists() and p.stat().st_size == 3\n",
    )
    .expect("write modern_helper.py");
    fs::write(
        repo.join("tests/test_reader_ok.py"),
        "from pathlib import Path\ndef test_len():\n    assert len(Path('data/expected.txt').read_text().strip()) == 2\n",
    )
    .expect("write test_reader_ok.py");
    fs::write(
        repo.join("tests/test_subprocess.py"),
        "import subprocess, sys\ndef test_subproc():\n    subprocess.run([sys.executable, '-c', \"assert open('data/expected.txt').read().strip() == '42'\"], check=True)\n",
    )
    .expect("write test_subprocess.py");
    fs::write(
        repo.join("tests/test_reader_modern.py"),
        "from src.modern_helper import check_asset\ndef test_modern():\n    assert check_asset()\n",
    )
    .expect("write test_reader_modern.py");
    fs::write(
        repo.join("tests/test_unrelated.py"),
        "def test_unrelated():\n    assert 2 + 2 == 4\n",
    )
    .expect("write test_unrelated.py");

    git_ok(&repo, &["init", "-q"]);
    git_ok(&repo, &["config", "user.email", "test@example.com"]);
    git_ok(&repo, &["config", "user.name", "Test"]);
    git_ok(&repo, &["config", "core.autocrlf", "false"]);
    git_ok(&repo, &["add", "."]);
    git_ok(&repo, &["commit", "-qm", "init"]);

    let make_opts = |tia: bool| UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        tia,
        base_ref: tia.then(|| "HEAD".to_owned()),
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1: warm CAS cache on clean HEAD.
    let initial = execute_unified_run(&make_opts(false))
        .await
        .expect("initial run");
    assert_eq!(initial.report.verdict, ExecVerdict::Pass);
    assert_eq!(initial.report.passed, 4);

    // Run 2: change `data/expected.txt` to `"99\n"` (`test_reader_ok` passes len==2 while
    // `test_subprocess` fails on `== '42'`).
    fs::write(repo.join("data/expected.txt"), "99\n").expect("update expected.txt");
    let modified = execute_unified_run(&make_opts(true))
        .await
        .expect("modified asset tia run");
    assert_eq!(
        modified.report.verdict,
        ExecVerdict::Failed,
        "modifying data/expected.txt must select and fail test_subprocess.py under --tia"
    );
    assert!(modified.report.failed >= 1);

    // Run 3: delete `data/expected.txt` — both `test_subprocess.py` AND `test_reader_modern.py`
    // (which used stat-only `exists()` behind a `parse_fallback` helper) MUST execute and fail!
    fs::remove_file(repo.join("data/expected.txt")).expect("remove expected.txt");
    let deleted = execute_unified_run(&make_opts(true))
        .await
        .expect("deleted asset tia run");
    assert_eq!(deleted.report.verdict, ExecVerdict::Failed);
    assert_eq!(
        deleted.report.failed, 3,
        "expected test_reader_ok, test_subprocess, and test_reader_modern to all fail on deletion, got {:?}",
        deleted.report
    );
}
