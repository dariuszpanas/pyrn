//! Initial pytest paths, including mixed passing and failing suites.

use pyrn_core::{DependencyGraph, GraphConfig, InMemoryTree, PyrnConfig};
use pyrn_runner::discovery::{discover_test_files, scan_repo_fingerprint};
use pyrn_runner::{RunConfig, UnifiedRunOptions, execute_unified_run};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

fn write(root: &Path, rel: &str, body: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn discover(root: &Path) -> Vec<String> {
    discover_test_files(root, &[], None, &PyrnConfig::load_from_dir(root))
        .unwrap()
        .into_iter()
        .map(|file| file.rel_path)
        .collect()
}

#[tokio::test]
async fn package_cache_only_couples_tests_that_share_a_lifetime() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    write(&root, "pytest.ini", "[pytest]\n");
    write(&root, "tests/__init__.py", "");
    for file in ["test_a", "test_b"] {
        write(
            &root,
            &format!("tests/{file}.py"),
            "def test_case(resource): assert resource == 42\n",
        );
    }
    write(
        &root,
        "tests/test_c.py",
        "import subprocess, sys\ndef test_child(resource):\n    subprocess.run([sys.executable, '-c', 'pass'], check=True)\n",
    );
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: root.clone(),
            python_exe: std::env::var("PYRN_TEST_PYTHON")
                .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into()),
            cache_dir: Some(tmp.path().join("cache")),
            workers: Some(2),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    for (setup, cached) in [
        (
            "class App:\n    pass\napp = App()\n@pytest.fixture\ndef resource(): return 42",
            2,
        ),
        (
            "class App:\n    pass\napp = App()\n@pytest.fixture(scope='package')\ndef resource(): return 42",
            0,
        ),
        (
            "class App:\n    def __new__(cls):\n        return pytest.fixture(scope='package')(lambda: 42)\nresource = App()",
            0,
        ),
    ] {
        write(
            &root,
            "tests/conftest.py",
            &format!("import pytest\n{setup}\n"),
        );
        for expected in [0, cached] {
            let report = execute_unified_run(&opts).await.unwrap().report;
            assert_eq!(
                (report.exit_code, report.passed, report.tests_cached),
                (0, 3 - expected, expected),
                "{setup}"
            );
        }
    }
}

#[test]
fn testpaths_match_components_in_runner_and_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for path in [
        "packages/tests/test_root.py",
        "packages/a/tests/test_a.py",
        "packages/b/tests/test_b.py",
        "packages/b/nested/tests/test_nested.py",
        "packages/.hidden/tests/test_hidden.py",
        "test_other.py",
    ] {
        write(root, path, "def test_case(): pass\n");
    }
    let check = |pattern: &str, expected: &[&str]| {
        write(
            root,
            "pytest.ini",
            &format!("[pytest]\ntestpaths = {pattern}\n"),
        );
        assert_eq!(discover(root), expected, "{pattern}");
        let tree = InMemoryTree::load_from_fs(root).unwrap();
        let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
        assert_eq!(
            graph
                .tests_by_file
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            expected,
            "archive {pattern}"
        );
    };
    check(
        "missing packages/*/tests",
        &["packages/a/tests/test_a.py", "packages/b/tests/test_b.py"],
    );
    check("packages/[!a]/tests", &["packages/b/tests/test_b.py"]);
    check(
        "packages/?/tests/test_a.py",
        &["packages/a/tests/test_a.py"],
    );
    check(
        "packages/**/tests",
        &[
            "packages/a/tests/test_a.py",
            "packages/b/nested/tests/test_nested.py",
            "packages/b/tests/test_b.py",
            "packages/tests/test_root.py",
        ],
    );
    check(
        "missing nowhere/*/tests",
        &[
            "packages/a/tests/test_a.py",
            "packages/b/nested/tests/test_nested.py",
            "packages/b/tests/test_b.py",
            "packages/tests/test_root.py",
            "test_other.py",
        ],
    );
    fs::create_dir(root.join("empty")).unwrap();
    write(root, "pytest.ini", "[pytest]\ntestpaths = empty missing\n");
    assert!(discover(root).is_empty());
}

#[test]
fn testpath_expansion_stays_in_the_project_and_avoids_protected_directories() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    for rel in ["packages/a/tests", "packages/venv/tests", ".git/tests"] {
        write(
            &root,
            &format!("{rel}/test_probe.py"),
            "def test_probe(): pass\n",
        );
    }
    write(
        tmp.path(),
        "outside/tests/test_escape.py",
        "def test_escape(): pass\n",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(tmp.path().join("outside"), root.join("packages/external")).unwrap();
        symlink(&root, root.join("packages/loop")).unwrap();
    }
    write(
        &root,
        "pytest.ini",
        "[pytest]\ntestpaths = packages/**/tests ../*/tests .git/*\n",
    );
    assert_eq!(discover(&root), ["packages/a/tests/test_probe.py"]);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("packages/a/tests"), root.join("alias")).unwrap();
        write(&root, "pytest.ini", "[pytest]\ntestpaths = alias\n");
        assert_eq!(discover(&root), ["alias/test_probe.py"]);
    }
}

#[test]
fn pytest_environment_markers_still_limit_directory_discovery() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(root, "env/pyvenv.cfg", "home = dummy\n");
    write(root, "tools/conda-meta/history", "");
    for path in ["env/tests/test_a.py", "tools/test_b.py", "test_c.py"] {
        write(root, path, "def test_probe(): pass\n");
    }
    assert_eq!(discover(root), ["test_c.py"]);
    write(
        root,
        "pytest.ini",
        "[pytest]\naddopts = --collect-in-virtualenv\n",
    );
    assert_eq!(
        discover(root),
        ["env/tests/test_a.py", "test_c.py", "tools/test_b.py"]
    );
}

#[test]
fn pytest_recursion_is_independent_of_index_exclusions() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let regular = [
        "artifacts/test_a.py",
        "htmlcov/test_b.py",
        "nested/htmlcov/test_c.py",
        "target/test_d.py",
        "tests/test_ok.py",
        "tmp/test_e.py",
    ];
    let excluded = [
        "build/test_f.py",
        "dist/test_g.py",
        "node_modules/test_h.py",
    ];
    for path in regular
        .into_iter()
        .chain(excluded)
        .chain([".git/test_skip.py", "__pycache__/test_skip.py"])
    {
        write(root, path, "def test_case(): pass\n");
    }
    write(root, "pytest.ini", "[pytest]\n");
    assert_eq!(discover(root), regular);
    let fingerprint = scan_repo_fingerprint(root, &PyrnConfig::load_from_dir(root));
    for path in regular {
        assert!(fingerprint.test_files.contains_key(path), "{path}");
    }
    write(root, "pytest.ini", "[pytest]\nnorecursedirs = .git\n");
    let mut all = regular.into_iter().chain(excluded).collect::<Vec<_>>();
    all.sort_unstable();
    assert_eq!(discover(root), all);
    let fingerprint = scan_repo_fingerprint(root, &PyrnConfig::load_from_dir(root));
    for path in excluded {
        assert!(fingerprint.test_files.contains_key(path), "{path}");
    }
    write(root, "pytest.ini", "[pytest]\ntestpaths = htmlcov tests\n");
    assert_eq!(discover(root), ["htmlcov/test_b.py", "tests/test_ok.py"]);
}

#[tokio::test]
async fn partial_suites_match_pytest_under_collection_execution_and_cache() {
    let python = std::env::var("PYRN_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
    for mode in ["glob", "site", "artifacts"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project");
        let passing = "def test_ok(): pass\n";
        let failing = "def test_fails(): assert False\n";
        let failed_path = if mode == "glob" {
            write(
                &root,
                "pytest.ini",
                "[pytest]\ntestpaths = packages/*/tests\npython_files = unit/case_[0-9].py\n",
            );
            write(&root, "packages/a/tests/unit/case_1.py", passing);
            write(&root, "packages/b/tests/unit/case_2.py", failing);
            write(&root, "packages/b/tests/other/case_3.py", failing);
            write(&root, "packages/a/tests/unit/case_z.py", failing);
            write(&root, "unit/case_4.py", failing);
            "packages/b/tests/unit/case_2.py"
        } else if mode == "artifacts" {
            write(&root, "pytest.ini", "[pytest]\n");
            write(&root, "tests/test_regular.py", passing);
            write(&root, "artifacts/test_regression.py", failing);
            "artifacts/test_regression.py"
        } else {
            write(
                &root,
                "pytest.ini",
                "[pytest]\ntestpaths = missing\naddopts = --ignore=site/test_excluded.py\n",
            );
            write(&root, "tests/test_regular.py", passing);
            write(&root, "site/test_regression.py", failing);
            write(&root, "site/test_excluded.py", failing);
            assert!(
                scan_repo_fingerprint(&root, &PyrnConfig::default())
                    .test_files
                    .contains_key("site/test_regression.py")
            );
            "site/test_regression.py"
        };
        let collected = Command::new(&python)
            .current_dir(&root)
            .args(["-m", "pytest", "--collect-only", "-q"])
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .output()
            .unwrap();
        assert!(collected.status.success(), "{collected:?}");
        let expected = String::from_utf8_lossy(&collected.stdout)
            .lines()
            .filter(|line| line.contains("::"))
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        assert_eq!(expected.len(), 2, "{expected:?}");
        assert!(expected.contains(&format!("{failed_path}::test_fails")));
        let mut opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: root,
                python_exe: python.clone(),
                cache_dir: Some(tmp.path().join("cache")),
                workers: Some(1),
                collect_only: true,
                ..RunConfig::default()
            },
            ..UnifiedRunOptions::default()
        };
        let collection = execute_unified_run(&opts).await.unwrap();
        assert_eq!(
            collection
                .report
                .collected_nodeids
                .into_iter()
                .collect::<BTreeSet<_>>(),
            expected
        );
        opts.run.collect_only = false;
        for cached in [false, true, true] {
            opts.cache = cached;
            let report = execute_unified_run(&opts).await.unwrap().report;
            assert_eq!((report.exit_code, report.failed), (1, 1), "{report:?}");
            assert_eq!(report.passed + report.tests_cached, 1, "{report:?}");
        }
        opts.tia = true;
        opts.changed_files = vec![failed_path.into()];
        let report = execute_unified_run(&opts).await.unwrap().report;
        assert_eq!((report.exit_code, report.failed), (1, 1), "{report:?}");
    }
}
