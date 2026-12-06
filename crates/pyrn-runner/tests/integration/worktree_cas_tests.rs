//! End-to-end integration tests for cross-worktree and shared `--cache-dir` CAS reuse (`#161`):
//! - Linked Git worktrees (`git worktree add`) share `cas_cache.sqlite3` under default cache layout
//!   via canonicalized `git_common_dir` while keeping `last_failed.json`, `timings.json`, and
//!   `daemon.json` isolated per worktree.
//! - Linked worktree `.git` gitlink files are excluded from `InMemoryTree` so `project_fingerprint`
//!   matches byte-for-byte between primary and linked worktrees.
//! - Separate `git clone` checkouts sharing `--cache-dir` achieve 100% CAS hits while preserving
//!   `SlotRole::{Agent, Verify}` segregation.

use pyrn_core::{DependencyGraph, GraphConfig, InMemoryTree, TreeSource, git_common_dir};
use pyrn_runner::{
    CacheLayout, ConfidenceTier, ExecVerdict, RunConfig, SlotRole, UnifiedRunOptions,
    execute_unified_run,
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

fn git_ok(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {args:?} failed in {}", dir.display());
}

fn seed_demo_repo(repo: &Path) {
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join("data")).expect("mkdir data");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");

    fs::write(
        repo.join("pyproject.toml"),
        "[project]\nname = \"worktree-cas-demo\"\n[tool.pytest.ini_options]\npythonpath = [\".\"]\ntestpaths = [\"tests\"]\n",
    )
    .expect("write pyproject");
    fs::write(repo.join("src/__init__.py"), "").expect("write src init");
    fs::write(
        repo.join("src/calc.py"),
        "def compute(x: int) -> int:\n    return x * 3 + 1\n",
    )
    .expect("write calc.py");
    fs::write(repo.join("data/factor.txt"), "7\n").expect("write factor.txt");
    fs::write(
        repo.join("tests/test_calc.py"),
        "from src.calc import compute\ndef test_compute():\n    assert compute(4) == 13\n",
    )
    .expect("write test_calc.py");
    // Exercise runtime PEP 578 dynamic asset tracing across worktrees too (`parts` hides literal path from static AST).
    fs::write(
        repo.join("tests/test_dyn_asset.py"),
        "def test_dynamic_factor():\n    rel = '/'.join(['da' + 'ta', 'fac' + 'tor.txt'])\n    with open(rel, encoding='utf-8') as fh:\n        assert int(fh.read().strip()) == 7\n",
    )
    .expect("write test_dyn_asset.py");
    fs::write(
        repo.join("tests/test_other.py"),
        "def test_other_ok():\n    assert 10 - 3 == 7\n",
    )
    .expect("write test_other.py");

    git_ok(repo, &["init", "-q"]);
    git_ok(repo, &["config", "user.email", "test@example.com"]);
    git_ok(repo, &["config", "user.name", "Test"]);
    git_ok(repo, &["config", "core.autocrlf", "false"]);
    git_ok(repo, &["add", "."]);
    git_ok(repo, &["commit", "-qm", "initial"]);
}

#[tokio::test]
async fn linked_git_worktree_shares_default_cas_and_isolates_per_worktree_state() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let primary = tmp.path().join("primary");
    let linked = tmp.path().join("linked-wt");
    seed_demo_repo(&primary);

    let wt_str = linked.to_string_lossy().into_owned();
    git_ok(
        &primary,
        &["worktree", "add", "-q", "-b", "wt-branch", &wt_str],
    );
    assert!(
        linked.join(".git").is_file(),
        "linked worktree .git should be a regular gitlink file"
    );

    // 1. Canonical `git_common_dir`, `InMemoryTree` paths, and `project_fingerprint` MUST match
    //    between primary and linked worktrees (`.git` gitlink file must never be indexed).
    let common_primary = git_common_dir(&primary).expect("primary common dir");
    let common_linked = git_common_dir(&linked).expect("linked common dir");
    assert_eq!(common_primary, common_linked);

    let tree_primary = InMemoryTree::load_from_fs(&primary).expect("load primary tree");
    let tree_linked = InMemoryTree::load_from_fs(&linked).expect("load linked tree");
    let paths_primary = tree_primary.paths();
    let paths_linked = tree_linked.paths();
    assert!(
        !paths_linked.iter().any(|p| p == ".git"),
        ".git file must not be indexed"
    );
    assert_eq!(paths_primary, paths_linked);

    let g_primary = DependencyGraph::build(&tree_primary, None, GraphConfig::default());
    let g_linked = DependencyGraph::build(&tree_linked, None, GraphConfig::default());
    assert_eq!(g_primary.project_fingerprint, g_linked.project_fingerprint);

    // 2. Under the default OS-temp cache root (`cache_base = None`), primary and linked worktrees
    //    share `cas_db_path` while keeping `last_failed.json`, `timings.json`, and `daemon.json` isolated!
    let layout_primary = CacheLayout::prepare(None, SlotRole::Verify, &primary, &python, "")
        .expect("primary layout");
    let layout_linked =
        CacheLayout::prepare(None, SlotRole::Verify, &linked, &python, "").expect("linked layout");
    assert_eq!(layout_primary.cas_db_path, layout_linked.cas_db_path);
    assert_ne!(layout_primary.project_dir, layout_linked.project_dir);
    assert_ne!(
        layout_primary.last_failed_path,
        layout_linked.last_failed_path
    );
    assert_ne!(layout_primary.timings_path, layout_linked.timings_path);
    assert_ne!(
        layout_primary.daemon_state_path,
        layout_linked.daemon_state_path
    );

    let make_opts = |root: &Path, lf: bool| UnifiedRunOptions {
        run: RunConfig {
            project_root: root.to_path_buf(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: None,
            last_failed: lf,
            ..RunConfig::default()
        },
        tia: false,
        cache: !lf,
        ..UnifiedRunOptions::default()
    };

    // Clean any pre-existing bucket just in case, and clean up our temp bucket before returning.
    if let Some(shared_dir) = layout_primary.cas_db_path.parent() {
        let _ = fs::remove_dir_all(shared_dir);
    }

    // 3. Seed CAS in primary worktree -> 3 executed, 0 cached.
    let run_seed = execute_unified_run(&make_opts(&primary, false))
        .await
        .expect("seed primary");
    assert_eq!(run_seed.report.verdict, ExecVerdict::Pass);
    assert_eq!(run_seed.report.passed, 3);
    assert_eq!(run_seed.report.tests_cached, 0);

    // 4. Run in linked worktree -> 100% CAS hit (`tests_cached == 3`, zero workers spawned)!
    let run_wt_hit = execute_unified_run(&make_opts(&linked, false))
        .await
        .expect("hit linked worktree");
    assert_eq!(run_wt_hit.report.verdict, ExecVerdict::Pass);
    assert_eq!(
        run_wt_hit.report.tests_cached, 3,
        "expected 100% cross-worktree CAS hit (including dynamically traced asset test), got report: {:?}",
        run_wt_hit.report
    );
    assert_eq!(run_wt_hit.report.workers_requested, 0);
    assert_eq!(run_wt_hit.report.worker_limit_reason, "all_cached");

    // 5. Modify dynamic asset `data/factor.txt` ONLY in linked worktree -> `test_dyn_asset.py` MUST
    //    miss CAS and fail while `test_calc.py` and `test_other.py` remain cached, AND `last_failed.json`
    //    must stay isolated to the linked worktree without polluting primary!
    fs::write(linked.join("data/factor.txt"), "99\n").expect("edit factor in linked");
    let run_wt_fail = execute_unified_run(&make_opts(&linked, false))
        .await
        .expect("fail linked worktree");
    assert_eq!(run_wt_fail.report.verdict, ExecVerdict::Failed);
    assert_eq!(run_wt_fail.report.tests_cached, 2);
    assert_eq!(run_wt_fail.report.failed, 1);

    assert!(
        layout_linked.last_failed_path.is_file(),
        "linked worktree should record its own last_failed.json"
    );
    let primary_lf_raw = fs::read_to_string(&layout_primary.last_failed_path).unwrap_or_default();
    assert!(
        !primary_lf_raw.contains("test_dyn_asset.py"),
        "linked worktree failure must not leak into primary worktree last_failed.json: {primary_lf_raw}"
    );

    // Cleanup default-temp test directories.
    if let Some(shared_dir) = layout_primary.cas_db_path.parent() {
        let _ = fs::remove_dir_all(shared_dir);
    }
    let _ = fs::remove_dir_all(&layout_primary.project_dir);
    let _ = fs::remove_dir_all(&layout_linked.project_dir);
}

#[tokio::test]
async fn independent_clones_sharing_explicit_cache_dir_achieve_full_cas_hits_and_isolate_roles() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let clone_a = tmp.path().join("runner-1-checkout");
    let clone_b = tmp.path().join("runner-2-checkout");
    let shared_cache = tmp.path().join("ci-shared-cache");

    seed_demo_repo(&clone_a);
    let src_str = clone_a.to_string_lossy().into_owned();
    let dst_str = clone_b.to_string_lossy().into_owned();
    git_ok(
        tmp.path(),
        &[
            "-c",
            "core.autocrlf=false",
            "clone",
            "-q",
            &src_str,
            &dst_str,
        ],
    );
    assert_ne!(
        git_common_dir(&clone_a),
        git_common_dir(&clone_b),
        "independent clones have distinct .git directories (simulating separate CI runners)"
    );

    let make_opts = |root: &Path, role: SlotRole| UnifiedRunOptions {
        run: RunConfig {
            project_root: root.to_path_buf(),
            python_exe: python.clone(),
            workers: Some(1),
            role,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(shared_cache.clone()),
            ..RunConfig::default()
        },
        tia: false,
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let seed = execute_unified_run(&make_opts(&clone_a, SlotRole::Verify))
        .await
        .expect("seed clone A");
    assert_eq!(seed.report.verdict, ExecVerdict::Pass);
    assert_eq!(seed.report.passed, 3);
    assert_eq!(seed.report.tests_cached, 0);

    // Clone B at a different checkout path sharing `--cache-dir` gets 100% `Verify` CAS hits!
    let hit_b = execute_unified_run(&make_opts(&clone_b, SlotRole::Verify))
        .await
        .expect("hit clone B verify");
    assert_eq!(hit_b.report.verdict, ExecVerdict::Pass);
    assert_eq!(hit_b.report.tests_cached, 3);
    assert_eq!(hit_b.report.workers_requested, 0);
    assert_eq!(hit_b.report.worker_limit_reason, "all_cached");

    // `SlotRole::Agent` uses `<cache-dir>/agent/cas_cache.sqlite3` and must not consume `Verify` entries
    // (or vice versa when seeded in the opposite direction).
    let shared_agent_only = tmp.path().join("agent-only-cache");
    let mut agent_seed_opts = make_opts(&clone_a, SlotRole::Agent);
    agent_seed_opts.run.cache_dir = Some(shared_agent_only.clone());
    let agent_seed = execute_unified_run(&agent_seed_opts)
        .await
        .expect("seed clone A agent");
    assert_eq!(agent_seed.report.verdict, ExecVerdict::Pass);
    assert_eq!(agent_seed.report.passed, 3);

    let mut verify_after_agent_opts = make_opts(&clone_b, SlotRole::Verify);
    verify_after_agent_opts.run.cache_dir = Some(shared_agent_only);
    let verify_after_agent = execute_unified_run(&verify_after_agent_opts)
        .await
        .expect("verify must not trust agent cache");
    assert_eq!(verify_after_agent.report.verdict, ExecVerdict::Pass);
    assert_eq!(
        verify_after_agent.report.tests_cached, 0,
        "Verify role must never consume Agent-seeded CAS entries"
    );
    assert_eq!(verify_after_agent.report.passed, 3);
}
