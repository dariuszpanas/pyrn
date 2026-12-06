//! Regression tests for issue #157 (`pyrn-core`):
//! - `.git` gitlink file exclusion (`".git"` and `"sub/.git"`) in `should_index_file` and
//!   `InMemoryTree::load_from_fs`.
//! - `normalize_rel_path` collapsing `//`, `./`, `/./`, and trailing `/.` while preserving `..`
//!   and directory trailing `/`.
//! - `normalize_changed_path_for_repo` and `resolve_changed_file_spec_for_repo` normalizing
//!   `--changed` paths (redundant segments, repo-root/CWD prefixes, case-insensitive disk casing,
//!   and on-disk `symlink_metadata` check before emitting `ChangedSymbols::Deleted`).

use pyrn_core::normalize_rel_path;
use pyrn_core::tree::should_index_file;
#[cfg(feature = "fs")]
use pyrn_core::{
    ChangedSymbols, ConfidenceTier, InMemoryTree, PlanOptions, TreeSource,
    normalize_changed_path_for_repo, plan_python_tests, resolve_changed_file_spec_for_repo,
};
#[cfg(feature = "fs")]
use std::fs;

#[test]
fn normalize_rel_path_collapses_dot_and_duplicate_slashes() {
    assert_eq!(
        normalize_rel_path("./tests/./unit//test_a.py"),
        "tests/unit/test_a.py"
    );
    assert_eq!(
        normalize_rel_path(r"tests\\unit\.\test_a.py"),
        "tests/unit/test_a.py"
    );
    assert_eq!(normalize_rel_path("tests/sub/."), "tests/sub");
    assert_eq!(normalize_rel_path("."), ".");
    assert_eq!(normalize_rel_path("./"), "");
    assert_eq!(normalize_rel_path("tests/"), "tests/");
    assert_eq!(
        normalize_rel_path("../outside/./test_a.py"),
        "../outside/test_a.py"
    );
    assert!(!should_index_file(".git"));
    assert!(!should_index_file("vendor/sub/.git"));
    assert!(!should_index_file(".git/HEAD"));
    assert!(should_index_file(".gitignore"));
    assert!(should_index_file("src/app.py"));
}

#[cfg(feature = "fs")]
#[test]
fn should_index_file_and_load_from_fs_exclude_gitlink_files() {
    assert!(!should_index_file(".git"));
    assert!(!should_index_file("vendor/sub/.git"));
    assert!(!should_index_file(".git/HEAD"));
    assert!(should_index_file(".gitignore"));
    assert!(should_index_file("src/app.py"));

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("vendor/sub")).unwrap();
    // Simulate a Git worktree `.git` gitlink file and a submodule `.git` gitlink file.
    fs::write(root.join(".git"), "gitdir: /nonexistent/worktrees/wt1\n").unwrap();
    fs::write(
        root.join("vendor/sub/.git"),
        "gitdir: ../../.git/modules/vendor/sub\n",
    )
    .unwrap();
    fs::write(root.join("src/app.py"), "VALUE = 1\n").unwrap();
    fs::write(root.join("vendor/sub/mod.py"), "X = 2\n").unwrap();

    let tree = InMemoryTree::load_from_fs(root).expect("load tree with gitlink files");
    assert!(
        tree.raw_blob_hash(".git").is_none(),
        "root .git gitlink file must not be indexed"
    );
    assert!(
        tree.raw_blob_hash("vendor/sub/.git").is_none(),
        "submodule .git gitlink file must not be indexed"
    );
    assert!(tree.raw_blob_hash("src/app.py").is_some());
    assert!(tree.raw_blob_hash("vendor/sub/mod.py").is_some());
}

#[cfg(feature = "fs")]
#[test]
fn resolve_changed_file_spec_normalizes_paths_casing_and_disk_existence() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("subrepo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join(".gitignore"), "tests/generated_ignored.py\n").unwrap();
    fs::write(root.join("src/billing.py"), "def charge(): return 10\n").unwrap();
    fs::write(
        root.join("tests/test_billing.py"),
        "from src.billing import charge\ndef test_charge(): assert charge() == 10\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_unimp.py"),
        "def test_other(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/generated_ignored.py"),
        "def test_gen(): assert True\n",
    )
    .unwrap();

    // Initialize a real `.git` directory so `WalkBuilder` honors `.gitignore` on `generated_ignored.py`.
    fs::create_dir_all(root.join(".git")).unwrap();

    let tree = InMemoryTree::load_from_fs(&root).expect("load repo tree");
    assert!(tree.raw_blob_hash("tests/generated_ignored.py").is_none());

    let abs_test = root.join("tests").join("test_billing.py");
    let src_cwd = root.join("src");
    let parent_cwd = tmp.path();

    let variants: Vec<(Option<&std::path::Path>, String)> = vec![
        (None, "tests/./test_billing.py".to_owned()),
        (None, "tests//test_billing.py".to_owned()),
        (None, "./tests/./test_billing.py".to_owned()),
        (None, abs_test.to_string_lossy().into_owned()),
        (
            Some(src_cwd.as_path()),
            "../tests/test_billing.py".to_owned(),
        ),
        (
            Some(parent_cwd),
            "subrepo/tests/./test_billing.py".to_owned(),
        ),
    ];

    for (cwd_opt, raw) in &variants {
        assert_eq!(
            normalize_changed_path_for_repo(&root, *cwd_opt, raw, &tree),
            "tests/test_billing.py",
            "failed to normalize path {raw:?}"
        );
        let spec = resolve_changed_file_spec_for_repo(&root, *cwd_opt, raw, &tree);
        assert_eq!(
            spec.path, "tests/test_billing.py",
            "failed to normalize {raw:?}"
        );
        assert_eq!(
            spec.symbols,
            ChangedSymbols::All,
            "existing test file must never be marked Deleted for {raw:?}"
        );

        let plan = plan_python_tests(
            None,
            &tree,
            None,
            &PlanOptions {
                explicit_changed: Some(vec![spec]),
                ..PlanOptions::default()
            },
        );
        assert_eq!(
            plan.selected_files,
            vec!["tests/test_billing.py"],
            "expected test_billing.py selected for {raw:?}"
        );
    }

    #[cfg(any(windows, target_os = "macos"))]
    {
        let case_mismatch =
            normalize_changed_path_for_repo(&root, None, r"Tests\.\Test_Billing.py", &tree);
        assert_eq!(case_mismatch, "tests/test_billing.py");
        let case_spec =
            resolve_changed_file_spec_for_repo(&root, None, r"Tests\Test_Billing.py", &tree);
        assert_eq!(case_spec.path, "tests/test_billing.py");
        assert_eq!(case_spec.symbols, ChangedSymbols::All);
    }

    // Differently-cased root prefix (`.../SUBREPO/tests/test_billing.py`):
    // - On case-insensitive filesystems, `SUBREPO` canonicalizes to `root` and strips cleanly.
    // - On case-sensitive filesystems, a missing or distinct sibling `SUBREPO` directory must
    //   NEVER strip its prefix and impersonate `tests/test_billing.py` inside `subrepo`.
    let upper_root = tmp.path().join("SUBREPO");
    let upper_abs_file = format!("{}/tests/test_billing.py", upper_root.to_string_lossy());
    if fs::symlink_metadata(&upper_root).is_ok() {
        assert_eq!(
            normalize_changed_path_for_repo(&root, None, &upper_abs_file, &tree),
            "tests/test_billing.py"
        );
    } else {
        assert_ne!(
            normalize_changed_path_for_repo(&root, None, &upper_abs_file, &tree),
            "tests/test_billing.py",
            "missing differently-cased sibling root must not strip to repo-relative path"
        );
        fs::create_dir_all(upper_root.join("tests")).unwrap();
        fs::write(
            upper_root.join("tests/test_billing.py"),
            "def test_other_repo(): assert True\n",
        )
        .unwrap();
        assert_ne!(
            normalize_changed_path_for_repo(&root, None, &upper_abs_file, &tree),
            "tests/test_billing.py",
            "distinct sibling SUBREPO on case-sensitive FS must not strip into subrepo"
        );
    }

    // Existing gitignored file on disk must emit `ChangedSymbols::All` (escalating fail-closed to
    // `FullVerified`) instead of `ChangedSymbols::Deleted` (`is_safe_deleted` -> 0 tests).
    let ignored_spec =
        resolve_changed_file_spec_for_repo(&root, None, "tests/./generated_ignored.py", &tree);
    assert_eq!(ignored_spec.path, "tests/generated_ignored.py");
    assert_eq!(ignored_spec.symbols, ChangedSymbols::All);
    let ignored_plan = plan_python_tests(
        None,
        &tree,
        None,
        &PlanOptions {
            explicit_changed: Some(vec![ignored_spec]),
            ..PlanOptions::default()
        },
    );
    assert_eq!(
        ignored_plan.impact.effective_tier,
        ConfidenceTier::FullVerified
    );
    assert!(!ignored_plan.selected_files.is_empty());

    // Genuinely deleted unreferenced test file absent from disk still emits `Deleted`.
    let deleted_spec =
        resolve_changed_file_spec_for_repo(&root, None, "tests/truly_deleted_test.py", &tree);
    assert_eq!(deleted_spec.symbols, ChangedSymbols::Deleted);

    // `..` segments following a directory symlink (`link -> other/nested`, `link/../test_x.py`,
    // `/repo/link/../test_x.py`, or CWD-relative `../link/../test_x.py`) must resolve to the same
    // filesystem target the OS opens (`other/test_x.py` on POSIX) rather than lexically collapsing
    // to an unrelated root-level `test_x.py`.
    fs::create_dir_all(root.join("other/nested")).unwrap();
    fs::write(root.join("other/test_x.py"), "def test_x(): assert False\n").unwrap();
    fs::write(root.join("test_x.py"), "def test_x(): assert True\n").unwrap();
    let link_created = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("other/nested"), root.join("link")).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_dir(root.join("other/nested"), root.join("link")).is_ok()
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    };
    if link_created {
        let tree_with_links = InMemoryTree::load_from_fs(&root).expect("reload tree with link");
        let root_canon = fs::canonicalize(&root).unwrap();
        let os_target = fs::canonicalize(root.join("link").join("..").join("test_x.py"))
            .expect("canonicalize link/../test_x.py");
        let expected_rel = os_target
            .strip_prefix(&root_canon)
            .expect("os target inside root")
            .to_string_lossy()
            .replace('\\', "/");
        #[cfg(unix)]
        assert_eq!(expected_rel, "other/test_x.py");

        let abs_via_link = format!("{}/link/../test_x.py", root.to_string_lossy());
        for (cwd_opt, raw_spec) in [
            (None, "link/../test_x.py".to_owned()),
            (None, abs_via_link),
            (Some(src_cwd.as_path()), "../link/../test_x.py".to_owned()),
        ] {
            assert_eq!(
                normalize_changed_path_for_repo(&root, cwd_opt, &raw_spec, &tree_with_links),
                expected_rel,
                "symlink parent-segment normalization mismatch for {raw_spec:?}"
            );
            let spec =
                resolve_changed_file_spec_for_repo(&root, cwd_opt, &raw_spec, &tree_with_links);
            assert_eq!(spec.path, expected_rel);
            assert_eq!(spec.symbols, ChangedSymbols::All);
        }

        #[cfg(unix)]
        {
            // Even when the target in `other/` was deleted while an unrelated root `deleted_y.py`
            // exists, `link/../deleted_y.py` and `/repo/link/../deleted_y.py` must resolve to
            // `other/deleted_y.py` (`Deleted`), never `deleted_y.py` (`All`).
            fs::write(root.join("deleted_y.py"), "def test_y(): assert True\n").unwrap();
            let tree_del = InMemoryTree::load_from_fs(&root).expect("reload tree");
            for raw_del in [
                "link/../deleted_y.py".to_owned(),
                format!("{}/link/../deleted_y.py", root.to_string_lossy()),
            ] {
                let del_spec = resolve_changed_file_spec_for_repo(&root, None, &raw_del, &tree_del);
                assert_eq!(del_spec.path, "other/deleted_y.py");
                assert_eq!(del_spec.symbols, ChangedSymbols::Deleted);
            }
        }
    }
}
