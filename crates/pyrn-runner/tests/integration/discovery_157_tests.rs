//! Regression tests for issue #157 (`pyrn-runner`):
//! 1. `split_python_logical_lines` multiline triple-quoted string scanning inside `(...)` (with
//!    escaped `\"\"\"` and trailing `#` comments) + Python 3.12+ PEP 695 generic class/function
//!    headers (`class TestGeneric[T](StatefulBase):`, `def fix[T]():`) preserving stateful-class
//!    sharding guards.
//! 2. `marker_excluded_by_expr` boolean `MarkerExpr` unsatisfiability evaluation and
//!    `marker_used_in_source` support for `from pytest import mark` / `import pytest as pt` /
//!    ancestor `conftest.py` `pytestmark` keeping `serial_markers` in `ResourceLane::SerialExternal`.
//! 3. Fail-closed `BlockOutcome::Unknown` custom `pytest_collect_file` hooks (plus local `import`
//!    pass-through) and built-in `doctest_glob` (`test*.txt`, `-p no:doctest`, `--doctest-glob`).
//! 4. Cycle-safe symlinked test files and directories (preserving lexical repo-relative nodeids)
//!    and explicit CLI gitignored / `tmp` directory targets.

use pyrn_core::config::PyrnConfig;
use pyrn_runner::discovery::{
    DiscoveryOptions, discover_test_files, discover_test_files_with_options, has_stateful_class,
    resolve_targets,
};
use pyrn_runner::{
    ConfidenceTier, ResourceLane, RunConfig, UnifiedRunOptions, execute_cold_run,
    execute_unified_run,
};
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

fn python_supports_pep695(py: &str) -> bool {
    Command::new(py)
        .args([
            "-B",
            "-c",
            "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn try_symlink_file(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
}

fn try_symlink_dir(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(target, link).is_ok() {
            return true;
        }
        Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

#[tokio::test]
async fn multiline_triple_quotes_and_pep695_preserve_stateful_class_and_fixture_guards() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("tests")).unwrap();

    // 1. Multiline `textwrap.dedent("""...""")` with escaped `\"\"\"` and trailing `#` comment
    //    followed by `StatefulBase` (`setup_class`) and PEP 695 `class TestGeneric[T: (int, str)](StatefulBase):`.
    let mut methods = String::new();
    for i in 0..48 {
        methods.push_str(&format!(
            "    def test_m{i:02}(self): assert self.inits == 1\n"
        ));
    }
    let pep695_file = root.join("tests/test_pep695_stateful.py");
    fs::write(
        &pep695_file,
        format!(
            concat!(
                "import textwrap\n\n",
                "BANNER = textwrap.dedent(\"\"\"\n",
                "    first line\n",
                "    still inside \\\"\\\"\\\" escaped quotes\n",
                "\"\"\")  # closing paren must decrement bracket_depth back to 0\n\n",
                "class StatefulBase:\n",
                "    inits = 0\n",
                "    @classmethod\n",
                "    def setup_class(cls):\n",
                "        cls.inits += 1\n\n",
                "class TestGeneric[T: (int, str)](StatefulBase):\n",
                "{methods}"
            ),
            methods = methods
        ),
    )
    .unwrap();

    // 2. PEP 695 generic `scope="class"` fixture in `conftest.py`.
    fs::create_dir_all(root.join("tests/pep695_fix")).unwrap();
    fs::write(
        root.join("tests/pep695_fix/conftest.py"),
        concat!(
            "import pytest\n\n",
            "@pytest.fixture(scope='class')\n",
            "def shared_box[T = list](request):\n",
            "    return []\n",
        ),
    )
    .unwrap();
    let fix_user = root.join("tests/pep695_fix/test_box.py");
    fs::write(
        &fix_user,
        concat!(
            "class TestBox[U]:\n",
            "    def test_a(self, shared_box):\n",
            "        shared_box.append(1)\n",
            "        assert len(shared_box) >= 1\n",
        ),
    )
    .unwrap();

    // Even before `discover_test_files` populates `file_hints_cache` (or across macOS `/var` ->
    // `/private/var` symlinks and Windows 8.3 `RUNNER~1` short paths), `has_stateful_class` must
    // detect both PEP 695 inherited `setup_class` and PEP 695 `conftest.py` `scope="class"`!
    assert!(
        has_stateful_class(&pep695_file),
        "cold has_stateful_class must detect PEP 695 inherited setup_class"
    );
    assert!(
        has_stateful_class(&fix_user),
        "cold has_stateful_class must detect PEP 695 conftest scope='class' fixture"
    );

    let cfg = PyrnConfig::default();
    let discovered = discover_test_files(root, &[], None, &cfg).expect("discover");
    assert_eq!(discovered.len(), 2);
    assert!(
        has_stateful_class(&pep695_file),
        "multiline dedent + PEP 695 class inheriting setup_class must mark has_stateful_class = true"
    );
    assert!(
        has_stateful_class(&fix_user),
        "PEP 695 class requesting PEP 695 scope='class' fixture must mark has_stateful_class = true"
    );

    if let Some(py) = find_test_python()
        && python_supports_pep695(&py)
    {
        let counter_path = root.join("setup_count.log");
        fs::write(
            &pep695_file,
            format!(
                concat!(
                    "import pathlib, textwrap\n\n",
                    "BANNER = textwrap.dedent(\"\"\"\n",
                    "    hello\n",
                    "\"\"\")  # comment\n\n",
                    "class StatefulBase:\n",
                    "    inits = 0\n",
                    "    @classmethod\n",
                    "    def setup_class(cls):\n",
                    "        cls.inits += 1\n",
                    "        with open({log:?}, 'a', encoding='utf-8') as fh:\n",
                    "            fh.write('init\\n')\n\n",
                    "class TestGeneric[T](StatefulBase):\n",
                    "{methods}"
                ),
                log = counter_path.to_string_lossy(),
                methods = methods
            ),
        )
        .unwrap();

        let report = execute_cold_run(&RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py,
            targets: vec!["tests/test_pep695_stateful.py".to_owned()],
            workers: Some(4),
            shard_heavy: true,
            ..RunConfig::default()
        })
        .await
        .expect("cold run pep695 stateful");
        assert_eq!(report.exit_code, 0, "report: {report:?}");
        assert_eq!(report.passed, 48);
        let log_lines = fs::read_to_string(&counter_path)
            .expect("read setup_count.log")
            .lines()
            .count();
        assert_eq!(
            log_lines, 1,
            "stateful PEP 695 class must never be split across shards"
        );
    }
}

#[test]
fn marker_expr_unsatisfiability_and_imported_mark_aliases_preserve_serial_lane() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("tests/conftest_serial")).unwrap();

    fs::write(
        root.join("tests/test_from_mark.py"),
        "from pytest import mark\n\n@mark.gpu\ndef test_gpu_one(): pass\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_aliased_pytest.py"),
        "import pytest as pt\n\n@pt.mark.gpu\ndef test_gpu_two(): pass\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/conftest_serial/conftest.py"),
        "from pytest import mark as m\npytestmark = m.gpu\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/conftest_serial/test_inherited.py"),
        "def test_gpu_three(): pass\n",
    )
    .unwrap();

    let cfg = PyrnConfig {
        serial_markers: vec!["gpu".to_owned()],
        ..PyrnConfig::default()
    };

    for keep_serial_expr in [
        None,
        Some("fast or not gpu"),
        Some("smoke or (integration and not gpu)"),
        Some("not (not gpu)"),
        Some("not gpu(device='cuda')"),
    ] {
        let files =
            discover_test_files(root, &[], keep_serial_expr, &cfg).expect("discover serial");
        assert_eq!(files.len(), 3);
        for f in &files {
            assert_eq!(
                f.lane,
                ResourceLane::SerialExternal,
                "file {} must stay SerialExternal under -m {keep_serial_expr:?}",
                f.rel_path
            );
        }
    }

    for excluded_expr in [
        "not gpu",
        "fast and not gpu",
        "(fast or gpu) and not fast and not gpu",
    ] {
        let files =
            discover_test_files(root, &[], Some(excluded_expr), &cfg).expect("discover excluded");
        assert_eq!(files.len(), 3);
        for f in &files {
            assert_eq!(
                f.lane,
                ResourceLane::Hermetic,
                "file {} should be excluded from SerialExternal under -m {excluded_expr:?}",
                f.rel_path
            );
        }
    }
}

#[tokio::test]
async fn custom_collector_fail_closed_and_doctest_glob_end_to_end() {
    let Some(py) = find_test_python() else {
        return;
    };
    let cfg = PyrnConfig::default();

    // 1. Custom `pytest_collect_file` with lazy `import json` and dynamic content check fails
    //    closed on `.json` while pruning `.md`, and worker executes matching specs with 0 errors
    //    on non-matching `.json` files.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            r#"import pytest

class SpecItem(pytest.Item):
    def runtest(self):
        assert True

class SpecFile(pytest.File):
    def collect(self):
        yield SpecItem.from_parent(self, name="case_ok")

def pytest_collect_file(file_path, parent):
    import json
    if file_path.suffix == ".json":
        data = json.loads(file_path.read_text(encoding="utf-8"))
        if data.get("is_spec"):
            return SpecFile.from_parent(parent, path=file_path)
    return None
"#,
        )
        .unwrap();
        fs::write(root.join("tests/valid.json"), "{\"is_spec\": true}\n").unwrap();
        fs::write(root.join("tests/fixture.json"), "{\"is_spec\": false}\n").unwrap();
        fs::write(
            root.join("tests/fixture_two.json"),
            "{\"is_spec\": false}\n",
        )
        .unwrap();
        fs::write(root.join("tests/README.md"), "# ignored by suffix guard\n").unwrap();
        // Also place a sibling `other/` directory with its own `conftest.py` so `remove_mods` is
        // non-empty in pytest's `PathAwareHookProxy` / `subset_hook_caller`!
        fs::create_dir_all(root.join("other")).unwrap();
        fs::write(root.join("other/conftest.py"), "import pytest\n").unwrap();
        fs::write(
            root.join("other/test_other.py"),
            "def test_sibling(): assert True\n",
        )
        .unwrap();

        let files = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
        let rels: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(
            rels,
            vec![
                "tests/fixture.json",
                "tests/fixture_two.json",
                "tests/valid.json"
            ]
        );
        assert!(files.iter().all(|f| f.speculative_custom_file));

        for workers in [1usize, 2usize] {
            let rep = execute_cold_run(&RunConfig {
                project_root: root.to_path_buf(),
                python_exe: py.clone(),
                targets: vec!["tests".to_owned(), "other".to_owned()],
                workers: Some(workers),
                ..RunConfig::default()
            })
            .await
            .expect("run custom collector");
            assert_eq!(rep.exit_code, 0, "workers={workers} rep: {rep:?}");
            assert_eq!(rep.passed, 2);
            assert!(rep.collection_errors.is_empty());
        }

        // Explicitly targeting an uncollected non-`.py` file (`tests/fixture.json`) — alone,
        // alongside a passing test file, or alongside an enclosing directory — must preserve
        // pytest's `UsageError` collection failure instead of silently suppressing it.
        let explicit_discovered = discover_test_files(
            root,
            &[
                "tests/fixture.json".to_owned(),
                "other/test_other.py".to_owned(),
            ],
            None,
            &cfg,
        )
        .unwrap();
        let explicit_fixture = explicit_discovered
            .iter()
            .find(|f| f.rel_path == "tests/fixture.json")
            .expect("explicit fixture discovered");
        assert!(
            !explicit_fixture.speculative_custom_file,
            "explicitly targeted non-.py file must not be marked speculative"
        );

        for explicit_targets in [
            vec!["tests/fixture.json".to_owned()],
            vec![
                "tests/fixture.json".to_owned(),
                "other/test_other.py".to_owned(),
            ],
            vec!["tests".to_owned(), "tests/fixture.json".to_owned()],
        ] {
            let rep_exp = execute_cold_run(&RunConfig {
                project_root: root.to_path_buf(),
                python_exe: py.clone(),
                targets: explicit_targets.clone(),
                workers: Some(1),
                ..RunConfig::default()
            })
            .await
            .expect("run explicit uncollected custom target");
            assert_ne!(
                rep_exp.exit_code, 0,
                "explicit uncollected target {explicit_targets:?} must fail: {rep_exp:?}"
            );
            assert!(
                !rep_exp.collection_errors.is_empty(),
                "expected collection error for explicit target {explicit_targets:?}: {rep_exp:?}"
            );
        }

        // Unified `--cache` runs preserve speculative target provenance even when Pass 2 rewrites
        // `exec_cfg.targets` to uncached file paths (`other/test_other.py` hits CAS), while still
        // failing closed on explicit file targets.
        let cache_dir = tempfile::tempdir().expect("cache tempdir");
        for pass in 1..=2 {
            let rep_cached = execute_unified_run(&UnifiedRunOptions {
                run: RunConfig {
                    project_root: root.to_path_buf(),
                    python_exe: py.clone(),
                    targets: vec!["tests".to_owned(), "other".to_owned()],
                    workers: Some(1),
                    cache_dir: Some(cache_dir.path().to_path_buf()),
                    ..RunConfig::default()
                },
                cache: true,
                ..UnifiedRunOptions::default()
            })
            .await
            .expect("unified cache run on directory targets");
            assert_eq!(
                rep_cached.report.exit_code, 0,
                "pass={pass} rep_cached: {rep_cached:?}"
            );
            assert_eq!(rep_cached.report.passed + rep_cached.report.tests_cached, 2);
            if pass == 2 {
                assert_eq!(rep_cached.report.tests_cached, 1);
            }
            assert!(rep_cached.report.collection_errors.is_empty());
        }
        let rep_cached_explicit = execute_unified_run(&UnifiedRunOptions {
            run: RunConfig {
                project_root: root.to_path_buf(),
                python_exe: py.clone(),
                targets: vec![
                    "tests/fixture.json".to_owned(),
                    "other/test_other.py".to_owned(),
                ],
                workers: Some(1),
                cache_dir: Some(cache_dir.path().to_path_buf()),
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        })
        .await
        .expect("unified cache run on explicit uncollected target");
        assert_ne!(rep_cached_explicit.report.exit_code, 0);
        assert!(!rep_cached_explicit.report.collection_errors.is_empty());
    }

    // 2. Built-in `doctest_glob` (`test*.txt` default, `-p no:doctest`, `--doctest-glob=*.rst`,
    //    and `resolve_targets` on `test_doc.txt::test_doc.txt`).
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("tests/test_doc.txt"), ">>> 3 * 7\n21\n").unwrap();
        fs::write(root.join("tests/notes.txt"), ">>> 1 / 0\n").unwrap();
        fs::write(root.join("tests/guide.rst"), ">>> 'py' + 'rn'\n'pyrn'\n").unwrap();
        fs::write(root.join("tests/.hidden_guide.rst"), ">>> 10 + 5\n15\n").unwrap();

        let default_files = discover_test_files(root, &[], None, &cfg).unwrap();
        let default_rels: Vec<&str> = default_files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(default_rels, vec!["tests/test_doc.txt"]);

        let resolved =
            resolve_targets(root, &["tests/test_doc.txt::test_doc.txt".to_owned()]).unwrap();
        assert_eq!(
            resolved.explicit_nodeids_by_file.get("tests/test_doc.txt"),
            Some(&vec!["tests/test_doc.txt::test_doc.txt".to_owned()])
        );

        let no_doctest_args = vec!["-p".to_owned(), "no:doctest".to_owned()];
        let (disabled_files, _) = discover_test_files_with_options(
            root,
            &[],
            None,
            &cfg,
            &DiscoveryOptions {
                extra_pytest_args: &no_doctest_args,
                ..DiscoveryOptions::default()
            },
        )
        .unwrap();
        assert!(disabled_files.is_empty());

        let rst_args = vec!["--doctest-glob=*.rst".to_owned()];
        let (rst_files, _) = discover_test_files_with_options(
            root,
            &[],
            None,
            &cfg,
            &DiscoveryOptions {
                extra_pytest_args: &rst_args,
                ..DiscoveryOptions::default()
            },
        )
        .unwrap();
        let rst_rels: Vec<&str> = rst_files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(rst_rels, vec!["tests/.hidden_guide.rst", "tests/guide.rst"]);

        let rep_default = execute_cold_run(&RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            workers: Some(1),
            ..RunConfig::default()
        })
        .await
        .expect("run default test*.txt doctest");
        assert_eq!(rep_default.exit_code, 0, "rep_default: {rep_default:?}");
        assert_eq!(rep_default.passed, 1);

        let rep_rst = execute_cold_run(&RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            workers: Some(1),
            extra_pytest_args: rst_args,
            ..RunConfig::default()
        })
        .await
        .expect("run *.rst doctest");
        assert_eq!(rep_rst.exit_code, 0, "rep_rst: {rep_rst:?}");
        assert_eq!(rep_rst.passed, 2);

        // Path-containing `--doctest-glob=docs/*/guide.rst` matches `suite/docs/a/b/guide.rst`
        // (pytest `fnmatch_ex` whole-path `*/docs/*/guide.rst` semantics).
        fs::create_dir_all(root.join("suite/docs/a/b")).unwrap();
        fs::write(root.join("suite/docs/a/b/guide.rst"), ">>> 6 * 7\n42\n").unwrap();
        let nested_glob_args = vec!["--doctest-glob=docs/*/guide.rst".to_owned()];
        let (nested_files, _) = discover_test_files_with_options(
            root,
            &[],
            None,
            &cfg,
            &DiscoveryOptions {
                extra_pytest_args: &nested_glob_args,
                ..DiscoveryOptions::default()
            },
        )
        .unwrap();
        let nested_rels: Vec<&str> = nested_files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(nested_rels, vec!["suite/docs/a/b/guide.rst"]);

        let rep_nested = execute_cold_run(&RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py,
            workers: Some(1),
            extra_pytest_args: nested_glob_args,
            ..RunConfig::default()
        })
        .await
        .expect("run path-containing doctest-glob");
        assert_eq!(rep_nested.exit_code, 0, "rep_nested: {rep_nested:?}");
        assert_eq!(rep_nested.passed, 1);
    }
}

#[tokio::test]
async fn cycle_safe_symlinks_and_explicit_gitignored_dir_targets() {
    let Some(py) = find_test_python() else {
        return;
    };
    let cfg = PyrnConfig::default();

    // 1. Explicit CLI gitignored directory (`generated_tests/`) and `norecursedirs` directory (`vendor_suite/`).
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::create_dir_all(root.join("generated_tests")).unwrap();
        fs::create_dir_all(root.join("vendor_suite")).unwrap();
        fs::write(root.join(".gitignore"), "generated_tests/\n").unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nnorecursedirs = vendor_suite\n",
        )
        .unwrap();
        fs::write(root.join("tests/test_tracked.py"), "def test_t(): pass\n").unwrap();
        fs::write(
            root.join("generated_tests/test_gen.py"),
            "def test_generated(): assert 2 + 2 == 4\n",
        )
        .unwrap();
        fs::write(
            root.join("vendor_suite/test_vendor.py"),
            "def test_in_vendor(): assert True\n",
        )
        .unwrap();

        let git_ok = Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .status()
            .is_ok_and(|s| s.success())
            && Command::new("git")
                .args(["add", ".gitignore", "pytest.ini", "tests/test_tracked.py"])
                .current_dir(root)
                .status()
                .is_ok_and(|s| s.success());
        assert!(git_ok, "git init + add must succeed");

        let implicit = discover_test_files(root, &[], None, &cfg).unwrap();
        let implicit_rels: Vec<&str> = implicit.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(
            implicit_rels,
            vec!["generated_tests/test_gen.py", "tests/test_tracked.py"]
        );

        let rep = execute_cold_run(&RunConfig {
            project_root: root.to_path_buf(),
            python_exe: py.clone(),
            targets: vec!["generated_tests".to_owned(), "vendor_suite".to_owned()],
            workers: Some(2),
            ..RunConfig::default()
        })
        .await
        .expect("run explicit gitignored and norecursedirs targets");
        assert_eq!(rep.exit_code, 0, "rep: {rep:?}");
        assert_eq!(rep.passed, 2);
    }

    // 2. Cycle-safe symlinked test directories & files preserving lexical repo-relative paths.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let ext = tempfile::tempdir().expect("extdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests/sub")).unwrap();
        fs::create_dir_all(root.join("shared")).unwrap();
        fs::write(
            root.join("shared/template_cases.py"),
            "def test_shared(): assert True\n",
        )
        .unwrap();

        let ext_suite = ext.path().join("suite");
        fs::create_dir_all(&ext_suite).unwrap();
        fs::write(
            ext_suite.join("test_ext.py"),
            "def test_from_ext(): assert True\n",
        )
        .unwrap();
        // Self-referential directory cycle inside `ext_suite`, plus two sibling directory
        // symlinks (`tests/linked_suite` and `tests/linked_suite_b`) targeting the same suite!
        let has_dir_links = try_symlink_dir(&ext_suite, &ext_suite.join("cycle_back"))
            && try_symlink_dir(&ext_suite, &root.join("tests/linked_suite"))
            && try_symlink_dir(&ext_suite, &root.join("tests/linked_suite_b"));
        let ext_single = ext.path().join("single_case.py");
        fs::write(&ext_single, "def test_ext_single(): assert True\n").unwrap();
        let has_file_links =
            try_symlink_file(
                &root.join("shared/template_cases.py"),
                &root.join("tests/sub/test_inrepo_link.py"),
            ) && try_symlink_file(&ext_single, &root.join("tests/test_ext_link.py"));

        #[cfg(unix)]
        assert!(
            has_dir_links && has_file_links,
            "unix symlinks must succeed"
        );

        if has_dir_links {
            let discovered = discover_test_files(root, &["tests".to_owned()], None, &cfg).unwrap();
            let rels: Vec<&str> = discovered.iter().map(|f| f.rel_path.as_str()).collect();
            assert!(
                rels.contains(&"tests/linked_suite/test_ext.py"),
                "expected first symlinked suite test in {rels:?}"
            );
            assert!(
                rels.contains(&"tests/linked_suite_b/test_ext.py"),
                "expected sibling symlinked suite test in {rels:?}"
            );
            assert!(
                !rels.iter().any(|r| r.contains("cycle_back/cycle_back")),
                "symlink cycle must be broken cleanly: {rels:?}"
            );

            // `..` after a directory symlink must follow filesystem semantics
            // (`link -> other/nested`, `link/../test_x.py` == `other/test_x.py`), never
            // lexically collapse to the unrelated root-level `test_x.py`.
            fs::create_dir_all(root.join("other/nested")).unwrap();
            fs::write(root.join("other/test_x.py"), "def test_x(): assert False\n").unwrap();
            fs::write(root.join("test_x.py"), "def test_x(): assert True\n").unwrap();
            if try_symlink_dir(&root.join("other/nested"), &root.join("link")) {
                let resolved = resolve_targets(root, &["link/../test_x.py".to_owned()])
                    .expect("resolve parent segment after dir symlink");
                // POSIX resolves `..` after following the symlink (`other/test_x.py`), whereas
                // Win32 path normalization collapses `..` lexically first (`test_x.py`); the
                // resolved target must always match the file the OS actually opens.
                let root_canon = fs::canonicalize(root).unwrap();
                let os_target = fs::canonicalize(root.join("link").join("..").join("test_x.py"))
                    .expect("canonicalize os target");
                let expected = os_target
                    .strip_prefix(&root_canon)
                    .expect("os target inside root")
                    .to_string_lossy()
                    .replace('\\', "/");
                #[cfg(unix)]
                assert_eq!(expected, "other/test_x.py");
                assert_eq!(
                    resolved.file_targets,
                    vec![expected],
                    "parent segment after symlink must resolve via filesystem semantics"
                );
            }
        }

        if has_file_links {
            let resolved = resolve_targets(
                root,
                &[
                    "tests/sub/test_inrepo_link.py::test_shared".to_owned(),
                    "tests/test_ext_link.py::test_ext_single".to_owned(),
                ],
            )
            .expect("resolve symlinked nodeid targets");
            assert_eq!(
                resolved
                    .explicit_nodeids_by_file
                    .get("tests/sub/test_inrepo_link.py"),
                Some(&vec![
                    "tests/sub/test_inrepo_link.py::test_shared".to_owned()
                ])
            );
            assert_eq!(
                resolved
                    .explicit_nodeids_by_file
                    .get("tests/test_ext_link.py"),
                Some(&vec!["tests/test_ext_link.py::test_ext_single".to_owned()])
            );

            let rep = execute_cold_run(&RunConfig {
                project_root: root.to_path_buf(),
                python_exe: py.clone(),
                targets: vec![
                    "tests/sub/test_inrepo_link.py::test_shared".to_owned(),
                    "tests/test_ext_link.py::test_ext_single".to_owned(),
                ],
                workers: Some(1),
                ..RunConfig::default()
            })
            .await
            .expect("run symlinked file targets");
            assert_eq!(rep.exit_code, 0, "rep: {rep:?}");
            assert_eq!(rep.passed, 2);

            // Cold strict-TIA run targeting a symlink alias (`tests/test_link.py -> test_real.py`)
            // while declaring `tests/test_real.py` (or an imported source module) changed must
            // select the alias via canonical mapping and execute with lexical nodeids, while
            // skipping unrelated changes cleanly.
            fs::create_dir_all(root.join("pkg")).unwrap();
            fs::write(root.join("pkg/__init__.py"), "").unwrap();
            fs::write(root.join("pkg/calc.py"), "def add(a, b): return a + b\n").unwrap();
            fs::write(root.join("pkg/unrelated.py"), "UNUSED = 1\n").unwrap();
            fs::write(
                root.join("tests/test_real.py"),
                "from pkg.calc import add\ndef test_via_alias(): assert add(2, 3) == 5\n",
            )
            .unwrap();
            fs::write(
                root.join("tests/test_unrelated.py"),
                "from pkg.unrelated import UNUSED\ndef test_u(): assert UNUSED == 1\n",
            )
            .unwrap();
            if try_symlink_file(
                &root.join("tests/test_real.py"),
                &root.join("tests/test_link.py"),
            ) {
                for changed_path in ["tests/test_real.py", "pkg/calc.py"] {
                    let tia_hit = execute_unified_run(&UnifiedRunOptions {
                        run: RunConfig {
                            project_root: root.to_path_buf(),
                            python_exe: py.clone(),
                            targets: vec!["tests/test_link.py".to_owned()],
                            workers: Some(1),
                            tier: ConfidenceTier::StrictImpacted,
                            ..RunConfig::default()
                        },
                        tia: true,
                        changed_files: vec![changed_path.to_owned()],
                        ..UnifiedRunOptions::default()
                    })
                    .await
                    .expect("strict-tia run on symlink alias with impacted target");
                    assert_eq!(tia_hit.report.exit_code, 0, "tia_hit: {tia_hit:?}");
                    assert_eq!(
                        tia_hit.report.tier,
                        ConfidenceTier::StrictImpacted,
                        "expected StrictImpacted (not FullVerified fallback): {tia_hit:?}"
                    );
                    assert_eq!(
                        tia_hit.report.passed, 1,
                        "expected symlink alias to run when {changed_path} changed: {tia_hit:?}"
                    );
                    assert_eq!(
                        tia_hit.report.results[0].nodeid,
                        "tests/test_link.py::test_via_alias"
                    );
                }

                let tia_skip = execute_unified_run(&UnifiedRunOptions {
                    run: RunConfig {
                        project_root: root.to_path_buf(),
                        python_exe: py.clone(),
                        targets: vec!["tests/test_link.py".to_owned()],
                        workers: Some(1),
                        tier: ConfidenceTier::StrictImpacted,
                        ..RunConfig::default()
                    },
                    tia: true,
                    changed_files: vec!["pkg/unrelated.py".to_owned()],
                    ..UnifiedRunOptions::default()
                })
                .await
                .expect("strict-tia run on symlink alias with unrelated change");
                assert_eq!(tia_skip.report.exit_code, 0);
                assert_eq!(tia_skip.report.tier, ConfidenceTier::StrictImpacted);
                assert_eq!(
                    tia_skip.report.passed, 0,
                    "unrelated change should skip alias: {tia_skip:?}"
                );
                assert_eq!(tia_skip.report.total_collected, 0);

                // External symlink (`tests/test_ext_link.py`) absent from `InMemoryTree` is
                // conservatively selected under cold strict TIA.
                let tia_ext = execute_unified_run(&UnifiedRunOptions {
                    run: RunConfig {
                        project_root: root.to_path_buf(),
                        python_exe: py.clone(),
                        targets: vec!["tests/test_ext_link.py".to_owned()],
                        workers: Some(1),
                        tier: ConfidenceTier::StrictImpacted,
                        ..RunConfig::default()
                    },
                    tia: true,
                    changed_files: vec!["pkg/unrelated.py".to_owned()],
                    ..UnifiedRunOptions::default()
                })
                .await
                .expect("tia run on external symlink alias");
                assert_eq!(tia_ext.report.exit_code, 0);
                assert_eq!(tia_ext.report.passed, 1);
                assert_eq!(
                    tia_ext.report.results[0].nodeid,
                    "tests/test_ext_link.py::test_ext_single"
                );
            }
        }
    }
}
