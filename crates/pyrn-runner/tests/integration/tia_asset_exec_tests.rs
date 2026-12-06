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
