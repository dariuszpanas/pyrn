//! Integration tests verifying `pyrn-runner` file discovery honors `--ignore` and `--ignore-glob`
//! from pytest config `addopts` (including native pytest 9 `[tool.pytest]`, `-c` explicit config,
//! `-o addopts=...` overrides, and `.pyrn.toml` `ignore = []` preservation) (#195).

use std::fs;

use pyrn_core::config::PyrnConfig;
use pyrn_runner::discovery::{
    DiscoveryOptions, apply_pytest_cli_overrides_with_env_addopts,
    apply_pytest_cli_overrides_with_env_addopts_and_pythonpath, discover_test_files,
    discover_test_files_with_options, discover_test_files_with_options_and_env_addopts,
};

fn rels(files: &[pyrn_runner::discovery::DiscoveredFile]) -> Vec<String> {
    let mut out: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
    out.sort();
    out
}

#[test]
fn runner_discovery_honors_native_tool_pytest_addopts_ignore_and_overrides() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();

    fs::create_dir_all(root.join("docs_src/app_testing/tutorial001")).unwrap();
    fs::create_dir_all(root.join("docs_src/sub")).unwrap();
    fs::create_dir_all(root.join("my docs/examples")).unwrap();
    fs::create_dir_all(root.join("tests/alt")).unwrap();

    fs::write(
        root.join("pyproject.toml"),
        br#"[tool.pytest]
addopts = ['--strict-config', '--strict-markers', '--ignore=docs_src', '--ignore=docs_src/sub', '--ignore', 'my docs/examples', '--ignore-glob=*_manual.py']
"#,
    )
    .unwrap();
    fs::write(
        root.join("docs_src/test_top.py"),
        "def test_top(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("docs_src/test_doc_manual.py"),
        "def test_doc_man(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("docs_src/sub/test_sub.py"),
        "def test_sub(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("docs_src/app_testing/tutorial001/test_main.py"),
        "def test_doc(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("my docs/examples/test_space.py"),
        "def test_space(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_api_manual.py"),
        "def test_manual(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_ok.py"),
        "def test_ok(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/alt/test_alt.py"),
        "def test_alt(): assert True\n",
    )
    .unwrap();

    // 1. Loaded `PyrnConfig` excludes `docs_src`, `my docs/examples`, and `*_manual.py`.
    let loaded = PyrnConfig::load_from_dir(root);
    let found_loaded = discover_test_files(root, &[], None, &loaded).expect("discover loaded");
    assert_eq!(
        rels(&found_loaded),
        vec!["tests/alt/test_alt.py", "tests/test_ok.py"]
    );

    // 2. Default `PyrnConfig::default()` (`apply_missing = true`) produces identical discovery.
    let found_default =
        discover_test_files(root, &[], None, &PyrnConfig::default()).expect("discover default");
    assert_eq!(
        rels(&found_default),
        vec!["tests/alt/test_alt.py", "tests/test_ok.py"]
    );

    // 3. Explicit CLI file and directory targets match pytest 9.2 semantics:
    //    - `pytest .` still ignores `docs_src`, `my docs/examples`, and `*_manual.py`.
    //    - explicit file targets are never dropped by `addopts` `--ignore` / `--ignore-glob`.
    //    - explicit dir `docs_src` collects direct/non-ignored children while still enforcing
    //      stricter descendant `--ignore=docs_src/sub` and `--ignore-glob=*_manual.py`.
    //    - explicit dir `docs_src/sub` collects `docs_src/sub/test_sub.py`.
    let found_dot =
        discover_test_files(root, &[".".to_owned()], None, &loaded).expect("discover dot");
    assert_eq!(
        rels(&found_dot),
        vec!["tests/alt/test_alt.py", "tests/test_ok.py"]
    );

    let found_explicit_file = discover_test_files(
        root,
        &["docs_src/sub/test_sub.py".to_owned()],
        None,
        &loaded,
    )
    .expect("discover explicit file");
    assert_eq!(rels(&found_explicit_file), vec!["docs_src/sub/test_sub.py"]);

    let found_explicit_glob_file = discover_test_files(
        root,
        &["docs_src/test_doc_manual.py".to_owned()],
        None,
        &loaded,
    )
    .expect("discover explicit glob-matched file");
    assert_eq!(
        rels(&found_explicit_glob_file),
        vec!["docs_src/test_doc_manual.py"]
    );

    let found_explicit_dir = discover_test_files(root, &["docs_src".to_owned()], None, &loaded)
        .expect("discover explicit dir");
    assert_eq!(
        rels(&found_explicit_dir),
        vec![
            "docs_src/app_testing/tutorial001/test_main.py",
            "docs_src/test_top.py",
        ]
    );

    let found_explicit_subdir =
        discover_test_files(root, &["docs_src/sub".to_owned()], None, &loaded)
            .expect("discover explicit subdir");
    assert_eq!(
        rels(&found_explicit_subdir),
        vec!["docs_src/sub/test_sub.py"]
    );

    // 4. `-o addopts=` clears pytest config `addopts` ignores, and `-o addopts=--ignore=tests/alt`
    //    replaces them with the overridden ignore set.
    let clear_args = vec!["-o".to_owned(), "addopts=".to_owned()];
    let (found_cleared, _) = discover_test_files_with_options(
        root,
        &[],
        None,
        &loaded,
        &DiscoveryOptions {
            config_file: None,
            extra_pytest_args: &clear_args,
            doctest_modules: false,
        },
    )
    .expect("discover cleared");
    assert_eq!(
        rels(&found_cleared),
        vec![
            "docs_src/app_testing/tutorial001/test_main.py",
            "docs_src/sub/test_sub.py",
            "docs_src/test_doc_manual.py",
            "docs_src/test_top.py",
            "my docs/examples/test_space.py",
            "tests/alt/test_alt.py",
            "tests/test_api_manual.py",
            "tests/test_ok.py",
        ]
    );

    let replace_args = vec!["-o".to_owned(), "addopts=--ignore=tests/alt".to_owned()];
    let (found_replaced, _) = discover_test_files_with_options(
        root,
        &[],
        None,
        &loaded,
        &DiscoveryOptions {
            config_file: None,
            extra_pytest_args: &replace_args,
            doctest_modules: false,
        },
    )
    .expect("discover replaced");
    assert_eq!(
        rels(&found_replaced),
        vec![
            "docs_src/app_testing/tutorial001/test_main.py",
            "docs_src/sub/test_sub.py",
            "docs_src/test_doc_manual.py",
            "docs_src/test_top.py",
            "my docs/examples/test_space.py",
            "tests/test_api_manual.py",
            "tests/test_ok.py",
        ]
    );

    // 5. Explicit `-c custom.toml` resets root `pyproject.toml` addopts ignores and applies its own.
    let custom_cfg = root.join("custom_pytest.toml");
    fs::write(
        &custom_cfg,
        "[pytest]\naddopts = ['--ignore=tests/alt', '--ignore=my docs/examples']\n",
    )
    .unwrap();
    let (found_custom, _) = discover_test_files_with_options(
        root,
        &[],
        None,
        &loaded,
        &DiscoveryOptions {
            config_file: Some(&custom_cfg),
            extra_pytest_args: &[],
            doctest_modules: false,
        },
    )
    .expect("discover custom -c");
    assert_eq!(
        rels(&found_custom),
        vec![
            "docs_src/app_testing/tutorial001/test_main.py",
            "docs_src/sub/test_sub.py",
            "docs_src/test_doc_manual.py",
            "docs_src/test_top.py",
            "tests/test_api_manual.py",
            "tests/test_ok.py",
        ]
    );

    // 6. When BOTH `[tool.pytest]` and `[tool.pytest.ini_options]` exist in `pyproject.toml`,
    //    runner discovery (`-c` and `apply_missing` auto-discovery) lets native `[tool.pytest]`
    //    override `[tool.pytest.ini_options]`, matching `PyrnConfig`.
    let both_dir = tempfile::tempdir().expect("tempdir both");
    let both_root = both_dir.path();
    fs::create_dir_all(both_root.join("old_ign")).unwrap();
    fs::create_dir_all(both_root.join("new_ign")).unwrap();
    fs::create_dir_all(both_root.join("tests")).unwrap();
    let both_pyproject = both_root.join("pyproject.toml");
    fs::write(
        &both_pyproject,
        br#"[tool.pytest]
addopts = ['--ignore=new_ign']

[tool.pytest.ini_options]
addopts = '--ignore=old_ign'
"#,
    )
    .unwrap();
    fs::write(
        both_root.join("old_ign/test_old.py"),
        "def test_old(): assert True\n",
    )
    .unwrap();
    fs::write(
        both_root.join("new_ign/test_new.py"),
        "def test_new(): assert True\n",
    )
    .unwrap();
    fs::write(
        both_root.join("tests/test_keep.py"),
        "def test_keep(): assert True\n",
    )
    .unwrap();

    let found_both_auto = discover_test_files(both_root, &[], None, &PyrnConfig::default())
        .expect("discover both auto");
    assert_eq!(
        rels(&found_both_auto),
        vec!["old_ign/test_old.py", "tests/test_keep.py"]
    );
    let (found_both_explicit, _) = discover_test_files_with_options(
        both_root,
        &[],
        None,
        &PyrnConfig::default(),
        &DiscoveryOptions {
            config_file: Some(&both_pyproject),
            extra_pytest_args: &[],
            doctest_modules: false,
        },
    )
    .expect("discover both -c");
    assert_eq!(
        rels(&found_both_explicit),
        vec!["old_ign/test_old.py", "tests/test_keep.py"]
    );

    // 7. `.pyrn.toml` with `ignore = []` (as created by `pyrn config init`) preserves `addopts` ignores,
    //    while explicit `.pyrn.toml` `ignore` entries still suppress explicit CLI targets.
    fs::write(root.join(".pyrn.toml"), "ignore = []\nignore_globs = []\n").unwrap();
    let loaded_empty_pyrn = PyrnConfig::load_from_dir(root);
    let found_empty_pyrn = discover_test_files(root, &[], None, &loaded_empty_pyrn)
        .expect("discover with empty .pyrn.toml");
    assert_eq!(
        rels(&found_empty_pyrn),
        vec!["tests/alt/test_alt.py", "tests/test_ok.py"]
    );
    fs::write(
        root.join(".pyrn.toml"),
        "ignore = [\"tests/alt\"]\nignore_globs = []\n",
    )
    .unwrap();
    let loaded_with_pyrn = PyrnConfig::load_from_dir(root);
    let found_with_pyrn =
        discover_test_files(root, &[], None, &loaded_with_pyrn).expect("discover with .pyrn.toml");
    assert_eq!(rels(&found_with_pyrn), vec!["tests/test_ok.py"]);
    let found_pyrn_ignored_target = discover_test_files(
        root,
        &["tests/alt/test_alt.py".to_owned()],
        None,
        &loaded_with_pyrn,
    )
    .expect("discover pyrn-ignored target");
    assert!(found_pyrn_ignored_target.is_empty());
}

#[test]
fn runner_discovery_matches_pytest_root_glob_testpaths_and_shlex_semantics() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();

    fs::create_dir_all(root.join("tests/sub")).unwrap();
    fs::create_dir_all(root.join("tests docs")).unwrap();
    fs::write(root.join("test_root.py"), "def test_r(): assert True\n").unwrap();
    fs::write(root.join("tests/test_ok.py"), "def test_o(): assert True\n").unwrap();
    fs::write(
        root.join("tests/test_man.py"),
        "def test_m(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/sub/test_sub.py"),
        "def test_s(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("tests docs/test_sp.py"),
        "def test_sp(): assert True\n",
    )
    .unwrap();

    // 1. Root-relative `--ignore-glob=test_*.py` excludes `test_root.py`, NOT `tests/test_ok.py`,
    //    and `shlex.split` `--ignore tests\ docs` excludes `tests docs/` without touching `tests/`.
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\naddopts = --ignore-glob=test_*.py --ignore tests\\ docs\n",
    )
    .unwrap();
    let loaded_glob = PyrnConfig::load_from_dir(root);
    for base in [&loaded_glob, &PyrnConfig::default()] {
        let found = discover_test_files(root, &[], None, base).expect("discover root glob");
        assert_eq!(
            rels(&found),
            vec![
                "tests/sub/test_sub.py",
                "tests/test_man.py",
                "tests/test_ok.py",
            ]
        );
    }

    // `-o addopts=` also parses POSIX shell escapes and root-relative fnmatch character classes.
    let override_args = vec![
        "-o".to_owned(),
        r"addopts=--ignore tests\ docs --ignore-glob=tests/test_[m]*.py --ignore-glob=**/test_root.py"
            .to_owned(),
    ];
    let (found_override, _) = discover_test_files_with_options(
        root,
        &[],
        None,
        &loaded_glob,
        &DiscoveryOptions {
            config_file: None,
            extra_pytest_args: &override_args,
            doctest_modules: false,
        },
    )
    .expect("discover override shlex/glob");
    assert_eq!(
        rels(&found_override),
        vec!["test_root.py", "tests/sub/test_sub.py", "tests/test_ok.py",]
    );

    // 2. Configured `testpaths = tests` is exempt from `--ignore=tests` (matching pytest's
    //    `Dir.collect` / `isinitpath`), while enforcing descendant `--ignore=tests/sub`.
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = --ignore=tests --ignore=tests/sub\n",
    )
    .unwrap();
    let loaded_tp = PyrnConfig::load_from_dir(root);
    for base in [&loaded_tp, &PyrnConfig::default()] {
        let found = discover_test_files(root, &[], None, base).expect("discover testpaths");
        assert_eq!(rels(&found), vec!["tests/test_man.py", "tests/test_ok.py"]);
    }

    // Explicit CLI `.` overrides `testpaths`, so `--ignore=tests` applies again.
    let found_cli_dot =
        discover_test_files(root, &[".".to_owned()], None, &loaded_tp).expect("discover cli dot");
    assert_eq!(
        rels(&found_cli_dot),
        vec!["test_root.py", "tests docs/test_sp.py"]
    );

    // Nested `testpaths = tests/sub` and dotted `testpaths = ./tests/` both bypass `--ignore=tests`.
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests/sub\naddopts = --ignore=tests\n",
    )
    .unwrap();
    assert_eq!(
        rels(&discover_test_files(root, &[], None, &PyrnConfig::load_from_dir(root)).unwrap()),
        vec!["tests/sub/test_sub.py"]
    );

    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = ./tests/\naddopts = --ignore=tests\n",
    )
    .unwrap();
    assert_eq!(
        rels(&discover_test_files(root, &[], None, &PyrnConfig::load_from_dir(root)).unwrap()),
        vec![
            "tests/sub/test_sub.py",
            "tests/test_man.py",
            "tests/test_ok.py",
        ]
    );

    // Root-matching `--ignore-glob=tests` and `--ignore-glob=*s` allow descending into
    // `testpaths = tests`, while `--ignore-glob=tests*` excludes the files beneath it.
    for (glob, expect_empty) in [("tests", false), ("*s", false), ("tests*", true)] {
        fs::write(
            root.join("pytest.ini"),
            format!("[pytest]\ntestpaths = tests\naddopts = --ignore-glob={glob}\n"),
        )
        .unwrap();
        let found = discover_test_files(root, &[], None, &PyrnConfig::load_from_dir(root)).unwrap();
        assert_eq!(found.is_empty(), expect_empty, "glob={glob}");
    }

    // File-level `testpaths` bypasses `--ignore` and `--ignore-glob=*`.
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests/sub/test_sub.py\naddopts = --ignore=tests --ignore-glob=*\n",
    )
    .unwrap();
    assert_eq!(
        rels(&discover_test_files(root, &[], None, &PyrnConfig::load_from_dir(root)).unwrap()),
        vec!["tests/sub/test_sub.py"]
    );

    // `-o testpaths=tests` and `-c custom.ini` also treat their configured root as initial path.
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\naddopts = --ignore=tests\n",
    )
    .unwrap();
    let tp_override = vec!["-o".to_owned(), "testpaths=tests".to_owned()];
    let (found_tp_o, _) = discover_test_files_with_options(
        root,
        &[],
        None,
        &PyrnConfig::load_from_dir(root),
        &DiscoveryOptions {
            config_file: None,
            extra_pytest_args: &tp_override,
            doctest_modules: false,
        },
    )
    .expect("discover -o testpaths=tests");
    assert_eq!(
        rels(&found_tp_o),
        vec![
            "tests/sub/test_sub.py",
            "tests/test_man.py",
            "tests/test_ok.py",
        ]
    );

    let custom_ini = root.join("custom.ini");
    fs::write(
        &custom_ini,
        "[pytest]\ntestpaths = tests\naddopts = --ignore=tests --ignore=tests/sub\n",
    )
    .unwrap();
    let (found_custom_tp, _) = discover_test_files_with_options(
        root,
        &[],
        None,
        &PyrnConfig::default(),
        &DiscoveryOptions {
            config_file: Some(&custom_ini),
            extra_pytest_args: &[],
            doctest_modules: false,
        },
    )
    .expect("discover -c custom.ini testpaths");
    assert_eq!(
        rels(&found_custom_tp),
        vec!["tests/test_man.py", "tests/test_ok.py"]
    );

    // Explicit `.pyrn.toml` `ignore = ["tests"]` still suppresses `testpaths = tests`.
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = --ignore=tests\n",
    )
    .unwrap();
    fs::write(root.join(".pyrn.toml"), "ignore = [\"tests\"]\n").unwrap();
    assert!(
        discover_test_files(root, &[], None, &PyrnConfig::load_from_dir(root))
            .unwrap()
            .is_empty()
    );

    // 3. Host-platform backslash & `normcase` parity (`PRRT_kwDOV9gUg87AZTKv` / `PRRT_kwDOV9gUg87AZTKy`).
    let plat_dir = tempfile::tempdir().expect("tempdir plat");
    let plat_root = plat_dir.path();
    fs::create_dir_all(plat_root.join("tests/generated")).unwrap();
    fs::write(
        plat_root.join("pyproject.toml"),
        br#"[tool.pytest]
addopts = ['--ignore=tests\generated', '--ignore-glob=tests/test_[!A-Z]*.py']
"#,
    )
    .unwrap();
    fs::write(
        plat_root.join("tests/generated/test_g.py"),
        "def test_g(): assert True\n",
    )
    .unwrap();
    fs::write(
        plat_root.join("tests/test_lower.py"),
        "def test_l(): assert True\n",
    )
    .unwrap();
    fs::write(
        plat_root.join("tests/test_Upper.py"),
        "def test_u(): assert True\n",
    )
    .unwrap();
    fs::write(
        plat_root.join("tests/test_1.py"),
        "def test_1(): assert True\n",
    )
    .unwrap();
    let expected_plat = if cfg!(windows) {
        vec!["tests/test_Upper.py", "tests/test_lower.py"]
    } else {
        vec!["tests/generated/test_g.py", "tests/test_Upper.py"]
    };
    let loaded_plat = PyrnConfig::load_from_dir(plat_root);
    for base in [&loaded_plat, &PyrnConfig::default()] {
        let found = discover_test_files(plat_root, &[], None, base).expect("discover plat");
        assert_eq!(rels(&found), expected_plat);
    }

    // 4. Positional targets supplied inside `addopts` (`PRRT_kwDOV9gUg87AZjbI`):
    //    `WalkDir` descends through ignored ancestors to reach exempt targets while keeping
    //    siblings and stricter descendants excluded, and `-o addopts=` / `-c` reset the roots.
    let pos_dir = tempfile::tempdir().expect("tempdir pos");
    let pos_root = pos_dir.path();
    fs::create_dir_all(pos_root.join("tests/sub")).unwrap();
    fs::create_dir_all(pos_root.join("tests/other")).unwrap();
    fs::create_dir_all(pos_root.join("-dash")).unwrap();
    fs::write(
        pos_root.join("tests/test_ok.py"),
        "def test_o(): assert True\n",
    )
    .unwrap();
    fs::write(
        pos_root.join("tests/sub/test_sub.py"),
        "def test_s(): assert True\n",
    )
    .unwrap();
    fs::write(
        pos_root.join("tests/other/test_other.py"),
        "def test_other(): assert True\n",
    )
    .unwrap();
    fs::write(
        pos_root.join("-dash/test_d.py"),
        "def test_d(): assert True\n",
    )
    .unwrap();

    // `addopts = --ignore=tests --ignore=tests/sub tests` collects `tests/test_ok.py` and
    // `tests/other/test_other.py` while still pruning stricter descendant `tests/sub`.
    fs::write(
        pos_root.join("pytest.ini"),
        "[pytest]\naddopts = --ignore=tests --ignore=tests/sub tests\n",
    )
    .unwrap();
    let loaded_pos = PyrnConfig::load_from_dir(pos_root);
    for base in [&loaded_pos, &PyrnConfig::default()] {
        let found = discover_test_files(pos_root, &[], None, base).expect("discover addopts pos");
        assert_eq!(
            rels(&found),
            vec![
                "-dash/test_d.py",
                "tests/other/test_other.py",
                "tests/test_ok.py",
            ]
        );
    }

    // Nested file after `--` (`--ignore=tests -- tests/sub/test_sub.py`) descends through `tests`
    // and `tests/sub`, collecting `tests/sub/test_sub.py` while skipping siblings under `tests`.
    fs::write(
        pos_root.join("pytest.ini"),
        "[pytest]\naddopts = --ignore=tests -- tests/sub/test_sub.py\n",
    )
    .unwrap();
    let loaded_dd = PyrnConfig::load_from_dir(pos_root);
    for base in [&loaded_dd, &PyrnConfig::default()] {
        let found = discover_test_files(pos_root, &[], None, base).expect("discover addopts --");
        assert_eq!(
            rels(&found),
            vec!["-dash/test_d.py", "tests/sub/test_sub.py"]
        );
    }

    // `-dash` target after `--` bypasses `--ignore=-dash`.
    fs::write(
        pos_root.join("pytest.ini"),
        "[pytest]\naddopts = --ignore=-dash --ignore=tests -- -dash\n",
    )
    .unwrap();
    assert_eq!(
        rels(&discover_test_files(pos_root, &[], None, &PyrnConfig::default()).unwrap()),
        vec!["-dash/test_d.py"]
    );

    // `-o addopts=--ignore=tests` drops the previous positional root `tests`, re-ignoring `tests`.
    let drop_root_args = vec!["-o".to_owned(), "addopts=--ignore=tests".to_owned()];
    let (found_dropped, _) = discover_test_files_with_options(
        pos_root,
        &[],
        None,
        &loaded_pos,
        &DiscoveryOptions {
            config_file: None,
            extra_pytest_args: &drop_root_args,
            doctest_modules: false,
        },
    )
    .expect("discover -o drops addopts root");
    assert_eq!(rels(&found_dropped), vec!["-dash/test_d.py"]);

    // Explicit `-c` resets `pytest_addopts_roots` from the root config.
    let reset_cfg = pos_root.join("reset.ini");
    fs::write(&reset_cfg, "[pytest]\naddopts = --ignore=tests\n").unwrap();
    let (found_reset, _) = discover_test_files_with_options(
        pos_root,
        &[],
        None,
        &loaded_pos,
        &DiscoveryOptions {
            config_file: Some(&reset_cfg),
            extra_pytest_args: &[],
            doctest_modules: false,
        },
    )
    .expect("discover -c resets addopts root");
    assert_eq!(rels(&found_reset), vec!["-dash/test_d.py"]);

    // Dual `[tool.pytest]` + `[tool.pytest.ini_options]`: native `addopts = ['--ignore=tests']`
    // clears `pytest_addopts_roots` from `ini_options`.
    fs::remove_file(pos_root.join("pytest.ini")).unwrap();
    fs::write(
        pos_root.join("pyproject.toml"),
        br#"[tool.pytest]
addopts = ['--ignore=tests']

[tool.pytest.ini_options]
addopts = '--ignore=tests tests'
"#,
    )
    .unwrap();
    assert_eq!(
        rels(&discover_test_files(pos_root, &[], None, &PyrnConfig::default()).unwrap()),
        vec!["-dash/test_d.py"]
    );
}

#[test]
fn runner_discovery_preserves_pytest_addopts_env_roots_and_ignores() {
    // `PRRT_kwDOV9gUg87AZ__R`: `PYTEST_ADDOPTS` positional targets act as initial collection
    // roots bypassing config `addopts` `--ignore` / `--ignore-glob` and survive `-o addopts=`.
    let tmp = tempfile::tempdir().expect("tempdir env addopts");
    let root = tmp.path();
    fs::create_dir_all(root.join("tests/sub")).unwrap();
    fs::create_dir_all(root.join("tests docs")).unwrap();
    fs::create_dir_all(root.join("other")).unwrap();
    fs::write(root.join("test_top.py"), "def test_top(): assert True\n").unwrap();
    fs::write(
        root.join("tests/test_ok.py"),
        "def test_ok(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/sub/test_sub.py"),
        "def test_sub(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("tests docs/test_sp.py"),
        "def test_sp(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("other/test_other.py"),
        "def test_other(): assert True\n",
    )
    .unwrap();

    let discover_env = |base: &PyrnConfig, extra: &[String], env_addopts: Option<&str>| {
        let (files, _) = discover_test_files_with_options_and_env_addopts(
            root,
            &[],
            None,
            base,
            &DiscoveryOptions {
                config_file: None,
                extra_pytest_args: extra,
                doctest_modules: false,
            },
            env_addopts,
        )
        .expect("discover with env addopts");
        rels(&files)
    };

    // 1. `addopts = --ignore=tests` + `PYTEST_ADDOPTS=tests` keeps `tests/` eligible.
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\naddopts = --ignore=tests\n",
    )
    .unwrap();
    let loaded = PyrnConfig::load_from_dir(root);
    for base in [&loaded, &PyrnConfig::default()] {
        let found = discover_env(base, &[], Some("tests"));
        assert!(found.contains(&"tests/test_ok.py".to_owned()), "{found:?}");
        assert!(
            found.contains(&"tests/sub/test_sub.py".to_owned()),
            "{found:?}"
        );
    }

    // Also verify `apply_pytest_cli_overrides_with_env_addopts` (shared with runner TIA graph).
    let (eff_cfg, _) =
        apply_pytest_cli_overrides_with_env_addopts(root, &loaded, None, &[], Some("tests"));
    assert_eq!(eff_cfg.pytest_addopts_roots, vec!["tests"]);
    assert!(!eff_cfg.is_collection_ignored("tests/test_ok.py"));

    // 2. `PYTEST_ADDOPTS="--ignore=tests/sub tests"` enters `tests/` while pruning `tests/sub/`.
    let found_sub = discover_env(&loaded, &[], Some("--ignore=tests/sub tests"));
    assert!(found_sub.contains(&"tests/test_ok.py".to_owned()));
    assert!(!found_sub.contains(&"tests/sub/test_sub.py".to_owned()));

    // 3. Nested file target `PYTEST_ADDOPTS=tests/sub/test_sub.py` traverses `tests/` & `tests/sub/`
    //    while leaving sibling `tests/test_ok.py` ignored.
    let found_nested = discover_env(&loaded, &[], Some("tests/sub/test_sub.py"));
    assert!(found_nested.contains(&"tests/sub/test_sub.py".to_owned()));
    assert!(!found_nested.contains(&"tests/test_ok.py".to_owned()));

    // 4. `-o addopts=` overrides config `addopts` ONLY — `PYTEST_ADDOPTS` roots & ignores remain.
    let cli_reignore = vec!["-o".to_owned(), "addopts=--ignore=tests".to_owned()];
    let found_survive = discover_env(&loaded, &cli_reignore, Some("tests"));
    assert!(found_survive.contains(&"tests/test_ok.py".to_owned()));

    let cli_clear = vec!["-o".to_owned(), "addopts=".to_owned()];
    let found_env_ign = discover_env(&loaded, &cli_clear, Some("--ignore=other"));
    assert!(found_env_ign.contains(&"tests/test_ok.py".to_owned()));
    assert!(!found_env_ign.contains(&"other/test_other.py".to_owned()));

    // `-o addopts=...` embedded inside `PYTEST_ADDOPTS` alongside a positional root.
    let found_env_o = discover_env(&loaded, &[], Some("-o addopts=--ignore=tests/sub tests"));
    assert!(found_env_o.contains(&"tests/test_ok.py".to_owned()));
    assert!(!found_env_o.contains(&"tests/sub/test_sub.py".to_owned()));

    // 5. `PYTEST_ADDOPTS` uses POSIX `shlex.split` escapes (even on Windows) for spaced paths.
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\naddopts = --ignore=tests\\ docs\n",
    )
    .unwrap();
    let loaded_sp = PyrnConfig::load_from_dir(root);
    assert!(
        discover_env(&loaded_sp, &[], Some(r"tests\ docs"))
            .contains(&"tests docs/test_sp.py".to_owned())
    );

    // 6. `-k tests` and `.` in `PYTEST_ADDOPTS` do NOT exempt `--ignore=tests`.
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\naddopts = --ignore=tests\n",
    )
    .unwrap();
    let loaded_ign = PyrnConfig::load_from_dir(root);
    assert!(
        !discover_env(&loaded_ign, &[], Some("-k tests")).contains(&"tests/test_ok.py".to_owned())
    );
    assert!(!discover_env(&loaded_ign, &[], Some(".")).contains(&"tests/test_ok.py".to_owned()));

    // 7. `testpaths = tests` stays exempt from `PYTEST_ADDOPTS=--ignore=tests`.
    fs::write(root.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    assert_eq!(
        discover_env(
            &PyrnConfig::load_from_dir(root),
            &[],
            Some("--ignore=tests")
        ),
        vec!["tests/sub/test_sub.py", "tests/test_ok.py"]
    );

    // 8. Single-source and cross-source `--pyargs` across config `addopts`, `PYTEST_ADDOPTS`, and
    //    passthrough `extra_pytest_args`.
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\naddopts = --ignore=test_top.py\n",
    )
    .unwrap();
    assert!(
        discover_env(
            &PyrnConfig::load_from_dir(root),
            &[],
            Some("--pyargs test_top")
        )
        .contains(&"test_top.py".to_owned())
    );
    assert!(
        discover_env(
            &PyrnConfig::load_from_dir(root),
            &["test_top".to_owned()],
            Some("--pyargs")
        )
        .contains(&"test_top.py".to_owned())
    );

    fs::write(
        root.join("pytest.ini"),
        "[pytest]\naddopts = --pyargs --ignore=test_top.py\n",
    )
    .unwrap();
    assert!(
        discover_env(&PyrnConfig::load_from_dir(root), &[], Some("test_top"))
            .contains(&"test_top.py".to_owned())
    );

    fs::write(
        root.join("pytest.ini"),
        "[pytest]\naddopts = --ignore=test_top.py test_top\n",
    )
    .unwrap();
    assert!(
        discover_env(&PyrnConfig::load_from_dir(root), &[], Some("--pyargs"))
            .contains(&"test_top.py".to_owned())
    );
}

#[test]
fn runner_discovery_resolves_absolute_and_parent_escaping_addopts_targets() {
    // `PRRT_kwDOV9gUg87AaPVp`: absolute, nodeid-suffixed, `..`-reentering, and symlinked targets
    // in config `addopts`, `PYTEST_ADDOPTS`, passthrough `extra_pytest_args`, and `testpaths`
    // exempt only the targeted in-repo subtree while outside targets & repo-root stay ignored.
    let tmp = tempfile::tempdir().expect("tempdir abs runner");
    let repo = tmp.path().join("myrepo");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(repo.join("tests/sub")).unwrap();
    fs::create_dir_all(repo.join("docs_src")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(repo.join("test_root.py"), "def test_r(): assert True\n").unwrap();
    fs::write(
        repo.join("tests/test_ok.py"),
        "def test_ok(): assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/sub/test_sub.py"),
        "def test_sub(): assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("docs_src/test_doc.py"),
        "def test_doc(): assert True\n",
    )
    .unwrap();
    fs::write(outside.join("test_ext.py"), "def test_ext(): assert True\n").unwrap();

    let repo_posix = repo.to_string_lossy().replace('\\', "/");
    let outside_posix = outside.to_string_lossy().replace('\\', "/");
    let discover_env = |base: &PyrnConfig, extra: &[String], env_addopts: Option<&str>| {
        let (files, _) = discover_test_files_with_options_and_env_addopts(
            &repo,
            &[],
            None,
            base,
            &DiscoveryOptions {
                config_file: None,
                extra_pytest_args: extra,
                doctest_modules: false,
            },
            env_addopts,
        )
        .expect("discover abs");
        rels(&files)
    };

    // 1. Config `addopts = --ignore=tests --ignore=tests/sub --ignore=docs_src '/repo/tests'`.
    fs::write(
        repo.join("pytest.ini"),
        format!(
            "[pytest]\naddopts = --ignore=tests --ignore=tests/sub --ignore=docs_src '{repo_posix}/tests'\n"
        ),
    )
    .unwrap();
    let loaded = PyrnConfig::load_from_dir(&repo);
    for base in [&loaded, &PyrnConfig::default()] {
        assert_eq!(
            discover_env(base, &[], None),
            vec!["test_root.py", "tests/test_ok.py"]
        );
    }

    // 2. Absolute nested file target with `::nodeid` suffix descends through ignored `tests/sub`.
    fs::write(
        repo.join("pytest.ini"),
        format!(
            "[pytest]\naddopts = --ignore=tests --ignore=docs_src '{repo_posix}/tests/sub/test_sub.py::test_sub'\n"
        ),
    )
    .unwrap();
    assert_eq!(
        discover_env(&PyrnConfig::default(), &[], None),
        vec!["test_root.py", "tests/sub/test_sub.py"]
    );

    // 3. `..`-reentering relative path `../myrepo/tests` exempts `tests` while keeping `docs_src`
    //    and `tests/sub` ignored; bare `..`, repo root itself, and outside dir do NOT exempt.
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\naddopts = --ignore=tests --ignore=tests/sub --ignore=docs_src ../myrepo/tests\n",
    )
    .unwrap();
    assert_eq!(
        discover_env(&PyrnConfig::default(), &[], None),
        vec!["test_root.py", "tests/test_ok.py"]
    );
    for non_exempt in [
        "..".to_owned(),
        format!("'{repo_posix}'"),
        format!("'{outside_posix}'"),
    ] {
        fs::write(
            repo.join("pytest.ini"),
            format!("[pytest]\naddopts = --ignore=tests --ignore=docs_src {non_exempt}\n"),
        )
        .unwrap();
        assert_eq!(
            discover_env(&PyrnConfig::default(), &[], None),
            vec!["test_root.py"],
            "non_exempt={non_exempt}"
        );
    }

    // 4. `PYTEST_ADDOPTS` and passthrough `extra_pytest_args` with absolute targets.
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\naddopts = --ignore=tests --ignore=docs_src\n",
    )
    .unwrap();
    let loaded_ign = PyrnConfig::load_from_dir(&repo);
    let env_target = format!("'{repo_posix}/tests/test_ok.py::test_ok'");
    assert_eq!(
        discover_env(&loaded_ign, &[], Some(&env_target)),
        vec!["test_root.py", "tests/test_ok.py"]
    );
    let extra_target = vec![format!("{repo_posix}/tests")];
    assert_eq!(
        discover_env(&loaded_ign, &extra_target, None),
        vec!["test_root.py", "tests/sub/test_sub.py", "tests/test_ok.py"]
    );

    // 5. Absolute `testpaths = '/repo/tests'` and Windows case-folded drive/path forms.
    fs::write(
        repo.join("pytest.ini"),
        format!("[pytest]\ntestpaths = '{repo_posix}/tests'\naddopts = --ignore=tests\n"),
    )
    .unwrap();
    let (tp_cfg, _) =
        apply_pytest_cli_overrides_with_env_addopts(&repo, &PyrnConfig::default(), None, &[], None);
    assert!(!tp_cfg.is_collection_ignored("tests/test_ok.py"));

    #[cfg(windows)]
    {
        fs::write(
            repo.join("pytest.ini"),
            format!(
                "[pytest]\naddopts = --ignore=tests --ignore=docs_src '{}/TESTS'\n",
                repo_posix.to_uppercase()
            ),
        )
        .unwrap();
        assert_eq!(
            discover_env(&PyrnConfig::default(), &[], None),
            vec!["test_root.py", "tests/sub/test_sub.py", "tests/test_ok.py"]
        );
    }

    // 6. Symlinked (or NTFS junction on Windows) repository alias (`/link_to_repo/tests` and
    //    `/link_to_repo/tests/nonexistent/..` collapsing lexically like `os.path.abspath`).
    let link_repo = tmp.path().join("link_to_repo");
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&repo, &link_repo).is_ok();
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_dir(&repo, &link_repo).is_ok()
        || std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link_repo)
            .arg(&repo)
            .output()
            .is_ok_and(|o| o.status.success());
    if linked {
        let link_posix = link_repo.to_string_lossy().replace('\\', "/");
        for target in [
            format!("{link_posix}/tests"),
            format!("{link_posix}/tests/nonexistent/.."),
        ] {
            fs::write(
                repo.join("pytest.ini"),
                format!("[pytest]\naddopts = --ignore=tests --ignore=docs_src '{target}'\n"),
            )
            .unwrap();
            assert_eq!(
                discover_env(&PyrnConfig::default(), &[], None),
                vec!["test_root.py", "tests/sub/test_sub.py", "tests/test_ok.py"],
                "target={target}"
            );
        }
        // `<link>/tests/nonexistent/../sub` exempts only `tests/sub`, leaving `tests/test_ok.py` ignored.
        fs::write(
            repo.join("pytest.ini"),
            format!(
                "[pytest]\naddopts = --ignore=tests --ignore=docs_src '{link_posix}/tests/nonexistent/../sub'\n"
            ),
        )
        .unwrap();
        assert_eq!(
            discover_env(&PyrnConfig::default(), &[], None),
            vec!["test_root.py", "tests/sub/test_sub.py"]
        );
        // `<link>/nonexistent/..` collapses to repo root and does NOT exempt `tests/`.
        fs::write(
            repo.join("pytest.ini"),
            format!("[pytest]\naddopts = --ignore=tests --ignore=docs_src '{link_posix}/nonexistent/..'\n"),
        )
        .unwrap();
        assert_eq!(
            discover_env(&PyrnConfig::default(), &[], None),
            vec!["test_root.py"]
        );
        let _ = fs::remove_dir(&link_repo);
    }

    // 7. Absolute parent-glob `testpaths` fails open; provably outside `testpaths` stays pruned.
    let parent_posix = tmp.path().to_string_lossy().replace('\\', "/");
    fs::write(
        repo.join("pytest.ini"),
        format!("[pytest]\ntestpaths = '{parent_posix}/*repo/tests'\naddopts = --ignore=tests\n"),
    )
    .unwrap();
    let (glob_tp_cfg, _) =
        apply_pytest_cli_overrides_with_env_addopts(&repo, &PyrnConfig::default(), None, &[], None);
    assert!(!glob_tp_cfg.pytest_addopts_unresolved_roots.is_empty());
    assert!(!glob_tp_cfg.is_collection_ignored("tests/test_ok.py"));

    let outside_tp = tmp.path().join("outside_tp/tests");
    fs::create_dir_all(&outside_tp).unwrap();
    let outside_tp_posix = outside_tp.to_string_lossy().replace('\\', "/");
    fs::write(
        repo.join("pytest.ini"),
        format!("[pytest]\ntestpaths = '{outside_tp_posix}'\naddopts = --ignore=tests\n"),
    )
    .unwrap();
    let (out_tp_cfg, _) =
        apply_pytest_cli_overrides_with_env_addopts(&repo, &PyrnConfig::default(), None, &[], None);
    assert!(out_tp_cfg.pytest_addopts_unresolved_roots.is_empty());
    assert!(out_tp_cfg.is_collection_ignored("tests/test_ok.py"));

    // 8. `--pyargs` with relative `pythonpath`, `-o pythonpath=...`, `addopts -o pythonpath=...`,
    //    cross-source `PYTEST_ADDOPTS`, and absolute `pythonpath = <repo>/src`.
    fs::create_dir_all(repo.join("src/pkg")).unwrap();
    fs::write(repo.join("src/pkg/__init__.py"), "").unwrap();
    fs::write(repo.join("src/pkg/test_mod.py"), "def test_m(): pass\n").unwrap();
    fs::write(repo.join("src/pkg/test_other.py"), "def test_o(): pass\n").unwrap();
    fs::create_dir_all(repo.join("alt/pkg")).unwrap();
    fs::write(repo.join("alt/pkg/__init__.py"), "").unwrap();
    fs::write(repo.join("alt/pkg/test_mod.py"), "def test_m(): pass\n").unwrap();

    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\npythonpath = src\naddopts = --pyargs --ignore=tests --ignore=docs_src --ignore=src/pkg --ignore=alt/pkg pkg.test_mod\n",
    )
    .unwrap();
    assert_eq!(
        discover_env(&PyrnConfig::default(), &[], None),
        vec!["src/pkg/test_mod.py", "test_root.py"]
    );

    // Explicit `-o pythonpath=alt` switches the expanded `--pyargs` root from `src` to `alt`.
    let alt_override = vec!["-o".to_owned(), "pythonpath=alt".to_owned()];
    assert_eq!(
        discover_env(&PyrnConfig::default(), &alt_override, None),
        vec!["alt/pkg/test_mod.py", "test_root.py"]
    );

    // `PYTEST_ADDOPTS` enabling `--pyargs` with config `pythonpath = src`.
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\npythonpath = src\naddopts = --ignore=tests --ignore=docs_src --ignore=src/pkg --ignore=alt/pkg\n",
    )
    .unwrap();
    assert_eq!(
        discover_env(&PyrnConfig::default(), &[], Some("--pyargs pkg.test_mod")),
        vec!["src/pkg/test_mod.py", "test_root.py"]
    );

    // Absolute `pythonpath = <repo>/src` resolves into `src/pkg/test_mod.py` without un-ignoring siblings.
    fs::write(
        repo.join("pytest.ini"),
        format!(
            "[pytest]\npythonpath = '{repo_posix}/src'\naddopts = --pyargs --ignore=tests --ignore=docs_src --ignore=src/pkg --ignore=alt/pkg pkg.test_mod\n"
        ),
    )
    .unwrap();
    assert_eq!(
        discover_env(&PyrnConfig::default(), &[], None),
        vec!["src/pkg/test_mod.py", "test_root.py"]
    );

    // 9. `testpaths` + `--pyargs` with no positional args (with and without `pythonpath`),
    //    prior unresolved `testpaths` inside `base.pytest_addopts_unresolved_roots`, and explicit
    //    `PYTHONPATH` via `apply_pytest_cli_overrides_with_env_addopts_and_pythonpath`.
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\npythonpath = src\ntestpaths = pkg.test_mod\naddopts = --pyargs --ignore=src/pkg --ignore=docs_src\n",
    )
    .unwrap();
    let (tp_pyargs_pp, _) =
        apply_pytest_cli_overrides_with_env_addopts(&repo, &PyrnConfig::default(), None, &[], None);
    assert!(!tp_pyargs_pp.is_collection_ignored("src/pkg/test_mod.py"));
    assert!(tp_pyargs_pp.is_collection_ignored("src/pkg/test_other.py"));
    assert!(tp_pyargs_pp.is_collection_ignored("docs_src/test_doc.py"));

    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = pkg2.test_m2\naddopts = --pyargs --ignore=pkg2\n",
    )
    .unwrap();
    let (tp_pyargs_root, _) =
        apply_pytest_cli_overrides_with_env_addopts(&repo, &PyrnConfig::default(), None, &[], None);
    assert!(!tp_pyargs_root.is_collection_ignored("pkg2/test_m2.py"));
    assert!(tp_pyargs_root.is_collection_ignored("pkg2/test_other.py"));

    // Prior unresolved `testpaths` entry in `base` (no `addopts` in `pytest.ini`, `--pyargs` from
    // `PYTEST_ADDOPTS`) must NOT be mistaken for a positional target.
    let prior_outside = format!("{outside_tp_posix}/missing_sub");
    fs::write(
        repo.join("pytest.ini"),
        format!("[pytest]\npythonpath = src\ntestpaths = pkg.test_mod '{prior_outside}'\n"),
    )
    .unwrap();
    let base_with_unresolved_tp = PyrnConfig {
        testpaths: vec!["pkg.test_mod".to_owned(), prior_outside.clone()],
        pytest_addopts_unresolved_roots: vec![prior_outside.clone()],
        ..PyrnConfig::default()
    };
    let (tp_from_env_pyargs, _) = apply_pytest_cli_overrides_with_env_addopts(
        &repo,
        &base_with_unresolved_tp,
        None,
        &[],
        Some("--pyargs --ignore=src/pkg --ignore=docs_src"),
    );
    assert!(
        tp_from_env_pyargs
            .pytest_addopts_unresolved_roots
            .is_empty()
    );
    assert!(!tp_from_env_pyargs.is_collection_ignored("src/pkg/test_mod.py"));
    assert!(tp_from_env_pyargs.is_collection_ignored("src/pkg/test_other.py"));
    assert!(tp_from_env_pyargs.is_collection_ignored("docs_src/test_doc.py"));

    // Replacing `base.testpaths` via `-o testpaths=pkg.test_mod` plus `PYTHONPATH=<repo>/src`.
    fs::write(
        repo.join("pytest.ini"),
        format!("[pytest]\ntestpaths = '{prior_outside}'\n"),
    )
    .unwrap();
    let abs_src = repo.join("src").to_string_lossy().into_owned();
    let (tp_override_pp, _) = apply_pytest_cli_overrides_with_env_addopts_and_pythonpath(
        &repo,
        &base_with_unresolved_tp,
        None,
        &["-o".to_owned(), "testpaths=pkg.test_mod".to_owned()],
        Some("--pyargs --ignore=src/pkg --ignore=docs_src"),
        Some(&abs_src),
    );
    assert!(tp_override_pp.pytest_addopts_unresolved_roots.is_empty());
    assert!(!tp_override_pp.is_collection_ignored("src/pkg/test_mod.py"));
    assert!(tp_override_pp.is_collection_ignored("src/pkg/test_other.py"));
    assert!(tp_override_pp.is_collection_ignored("docs_src/test_doc.py"));

    // Positional `--pyargs` with `PYTHONPATH=<repo>/src` (and no `pythonpath` in `pytest.ini`).
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\naddopts = --pyargs --ignore=src/pkg --ignore=docs_src pkg.test_mod\n",
    )
    .unwrap();
    let (env_pp_cfg, _) = apply_pytest_cli_overrides_with_env_addopts_and_pythonpath(
        &repo,
        &PyrnConfig::default(),
        None,
        &[],
        None,
        Some(&abs_src),
    );
    assert!(env_pp_cfg.pytest_addopts_unresolved_roots.is_empty());
    assert!(!env_pp_cfg.is_collection_ignored("src/pkg/test_mod.py"));
    assert!(env_pp_cfg.is_collection_ignored("src/pkg/test_other.py"));
    assert!(env_pp_cfg.is_collection_ignored("docs_src/test_doc.py"));
}
