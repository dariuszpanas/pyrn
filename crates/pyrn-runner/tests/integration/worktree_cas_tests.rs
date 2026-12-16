//! End-to-end integration tests for cross-worktree and shared `--cache-dir` CAS reuse (`#161`):
//! - Linked Git worktrees (`git worktree add`) share `cas_cache.sqlite3` under default cache layout
//!   via canonicalized `git_common_dir` while keeping `last_failed.json`, `timings.json`, and
//!   `daemon.json` isolated per worktree.
//! - Linked worktree `.git` gitlink files are excluded from `InMemoryTree` so `project_fingerprint`
//!   matches byte-for-byte between primary and linked worktrees.
//! - Separate `git clone` checkouts sharing `--cache-dir` achieve 100% CAS hits while preserving
//!   `SlotRole::{Agent, Verify}` segregation.

use pyrn_core::{
    DependencyGraph, GraphConfig, InMemoryTree, TestOutcome, TreeSource, git_common_dir,
};
use pyrn_runner::{
    CacheLayout, ConfidenceTier, ExecVerdict, RunConfig, SlotRole, TimingHistory,
    UnifiedRunOptions, collect_doctor_report, execute_unified_run, remove_cas_db_files,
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

    let mut g_primary = DependencyGraph::build(&tree_primary, None, GraphConfig::default());
    let mut g_linked = DependencyGraph::build(&tree_linked, None, GraphConfig::default());
    assert_eq!(g_primary.project_fingerprint, g_linked.project_fingerprint);
    // These runs use the cold result cache. Derive the same partition as the
    // runner before checking the shared snapshot path below.
    g_primary.apply_cold_config_projection(&tree_primary);
    g_linked.apply_cold_config_projection(&tree_linked);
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

    // 6. Verify non-destructive shared trace unioning + `remove_cas_db_files`:
    //    Rewrite `tests/test_dyn_asset.py` in `linked` so it NO LONGER reads `data/factor.txt`,
    //    plus add a branch-only test file `tests/test_branch_only.py`, and run `--cache` in `linked`.
    //    Then create a fresh third worktree `linked_main` checked out at `HEAD` (`main`):
    //    running `--tia --changed data/factor.txt` in `linked_main` MUST still select
    //    `tests/test_dyn_asset.py` (because `shared_trace_path` preserved `read_assets`!), and
    //    `remove_cas_db_files` must clean sibling `dynamic_traces_*.json` snapshots!
    fs::write(linked.join("data/factor.txt"), "7\n").expect("restore factor in linked");
    fs::write(
        linked.join("tests/test_dyn_asset.py"),
        "def test_dynamic_factor():\n    assert 7 == 7\n",
    )
    .expect("drop asset read on branch");
    fs::write(
        linked.join("tests/test_branch_only.py"),
        "def test_branch_extra():\n    assert True\n",
    )
    .expect("write branch-only test");
    let run_branch = execute_unified_run(&make_opts(&linked, false))
        .await
        .expect("run modified branch");
    assert_eq!(run_branch.report.verdict, ExecVerdict::Pass);

    let linked_main = tmp.path().join("linked-main-wt");
    let wt2_str = linked_main.to_string_lossy().into_owned();
    git_ok(
        &primary,
        &["worktree", "add", "-q", "--detach", &wt2_str, "HEAD"],
    );
    let layout_wt2 = CacheLayout::prepare(None, SlotRole::Verify, &linked_main, &python, "")
        .expect("wt2 layout");

    fs::write(
        linked_main.join("tests/test_local_only.py"),
        "def test_local_only():\n    assert True\n",
    )
    .expect("add a fresh test to create a checkout-local trace");
    let warm_wt2 = execute_unified_run(&make_opts(&linked_main, false))
        .await
        .expect("reuse results from the shared snapshot");
    assert!(warm_wt2.report.results.iter().any(|row| {
        row.nodeid == "tests/test_calc.py::test_compute" && row.outcome == TestOutcome::Cached
    }));
    let local_trace = layout_wt2.project_dir.join("dynamic_traces.json");
    let shared_trace = layout_wt2.cas_db_path.with_file_name(format!(
        "dynamic_traces_{}.json",
        &g_primary.project_fingerprint[..16]
    ));
    assert!(
        fs::read(local_trace).expect("local trace")
            != fs::read(shared_trace).expect("shared trace"),
        "the dependency edit must load distinct local and shared trace files"
    );
    fs::write(
        linked_main.join("src/calc.py"),
        "def compute(x: int) -> int:\n    return x * 3 + 10\n",
    )
    .expect("change an imported dependency in the fresh worktree");
    let wt2_dep_changed = execute_unified_run(&make_opts(&linked_main, false))
        .await
        .expect("rerun affected test after dependency edit");
    assert!(wt2_dep_changed.report.results.iter().any(|row| {
        row.nodeid == "tests/test_calc.py::test_compute" && row.outcome == TestOutcome::Failed
    }));
    assert!(wt2_dep_changed.report.results.iter().any(|row| {
        row.nodeid == "tests/test_other.py::test_other_ok" && row.outcome == TestOutcome::Cached
    }));
    fs::copy(primary.join("src/calc.py"), linked_main.join("src/calc.py"))
        .expect("restore imported dependency");

    let mut tia_opts = make_opts(&linked_main, false);
    tia_opts.tia = true;
    tia_opts.changed_files = vec!["data/factor.txt".to_owned()];
    fs::write(linked_main.join("data/factor.txt"), "100\n").expect("edit factor in wt2");
    let run_wt2_tia = execute_unified_run(&tia_opts)
        .await
        .expect("tia in fresh worktree must retain dynamic asset edge");
    assert_eq!(
        run_wt2_tia.report.verdict,
        ExecVerdict::Failed,
        "branch worktree dropping asset read must not erase shared dynamic trace TIA edge: {:?}",
        run_wt2_tia.report
    );

    let cas_parent = layout_primary.cas_db_path.parent().unwrap();
    let has_shared_traces_before = fs::read_dir(cas_parent).unwrap().flatten().any(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        n.starts_with("dynamic_traces_") && n.ends_with(".json")
    });
    assert!(
        has_shared_traces_before,
        "expected shared dynamic_traces_<fp>.json to exist"
    );
    let cleared = remove_cas_db_files(&layout_primary.cas_db_path).expect("clear cas files");
    assert!(cleared);
    let has_shared_traces_after = fs::read_dir(cas_parent).unwrap().flatten().any(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        n.starts_with("dynamic_traces_") && n.ends_with(".json")
    });
    assert!(
        !has_shared_traces_after,
        "remove_cas_db_files must clean sibling dynamic_traces_*.json files"
    );

    // Cleanup default-temp test directories.
    if let Some(shared_dir) = layout_primary.cas_db_path.parent() {
        let _ = fs::remove_dir_all(shared_dir);
    }
    let _ = fs::remove_dir_all(&layout_primary.project_dir);
    let _ = fs::remove_dir_all(&layout_linked.project_dir);
    let _ = fs::remove_dir_all(&layout_wt2.project_dir);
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

#[tokio::test]
async fn checkout_location_dependent_tests_scope_keys_per_worktree_and_doctor_reads_worktree_timings()
 {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let primary = tmp.path().join("primary-wt");
    let linked = tmp.path().join("linked-wt");
    let explicit_cache = tmp.path().join("shared-cas-dir");
    seed_demo_repo(&primary);

    // Add a mixed test file with two location-dependent tests (`__file__` and `os.getcwd()`)
    // plus one pure location-independent sibling test in the same module.
    fs::write(
        primary.join("tests/test_location.py"),
        r#"import os

def test_dunder_file_checkout_name():
    assert 'primary-wt' in __file__

def test_cwd_checkout_name():
    assert 'primary-wt' in os.getcwd()

def test_pure_sibling_in_same_file():
    assert 21 * 2 == 42
"#,
    )
    .expect("write test_location.py");
    git_ok(&primary, &["add", "tests/test_location.py"]);
    git_ok(&primary, &["commit", "-qm", "add location tests"]);

    let wt_str = linked.to_string_lossy().into_owned();
    git_ok(
        &primary,
        &["worktree", "add", "-q", "-b", "loc-branch", &wt_str],
    );

    let make_opts = |root: &Path| UnifiedRunOptions {
        run: RunConfig {
            project_root: root.to_path_buf(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(explicit_cache.clone()),
            ..RunConfig::default()
        },
        tia: false,
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // 1. Run 1 in `primary-wt` executes all 6 tests and seeds CAS.
    let seed_primary = execute_unified_run(&make_opts(&primary))
        .await
        .expect("seed primary-wt");
    assert_eq!(seed_primary.report.verdict, ExecVerdict::Pass);
    assert_eq!(seed_primary.report.passed, 6);
    assert_eq!(seed_primary.report.tests_cached, 0);

    // 2. Run 2 in `primary-wt` gets 100% single-checkout CAS hits (including both location-dependent tests!).
    let repeat_primary = execute_unified_run(&make_opts(&primary))
        .await
        .expect("repeat primary-wt");
    assert_eq!(repeat_primary.report.verdict, ExecVerdict::Pass);
    assert_eq!(repeat_primary.report.tests_cached, 6);
    assert_eq!(repeat_primary.report.workers_requested, 0);

    // 3. `collect_doctor_report` must expose per-worktree `timings_path` (distinct from `cas_db_path` parent)
    //    with the historical file timings recorded during Run 1!
    let doc_primary =
        collect_doctor_report(&primary, &python, SlotRole::Verify, Some(&explicit_cache))
            .await
            .expect("doctor primary");
    let cas_parent = Path::new(&doc_primary.cas_db_path).parent().unwrap();
    let timings_parent = Path::new(&doc_primary.timings_path).parent().unwrap();
    assert_ne!(
        cas_parent, timings_parent,
        "shared cas_db_path parent must be distinct from per-worktree timings_path parent"
    );
    let primary_history = TimingHistory::load(Path::new(&doc_primary.timings_path));
    assert!(
        !primary_history.file_ms.is_empty(),
        "doctor timings_path should load non-empty TimingHistory recorded by primary run"
    );

    // 4. Run 1 in `linked-wt` MUST get cross-worktree CAS hits on the 4 location-independent tests
    //    (`test_compute`, `test_dynamic_factor`, `test_other_ok`, and `test_pure_sibling_in_same_file`)
    //    while missing CAS and failing on the 2 `primary-wt`-specific location tests!
    let run_linked = execute_unified_run(&make_opts(&linked))
        .await
        .expect("run linked-wt");
    assert_eq!(
        run_linked.report.verdict,
        ExecVerdict::Failed,
        "checkout-dependent tests must not reuse primary-wt's cached pass in linked-wt: {:?}",
        run_linked.report
    );
    assert_eq!(run_linked.report.tests_cached, 4);
    assert_eq!(run_linked.report.failed, 2);
}
