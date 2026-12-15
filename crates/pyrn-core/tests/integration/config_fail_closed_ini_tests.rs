use pyrn_core::{
    CacheSafety, ConfidenceTier, DEFAULT_NORECURSEDIRS, DependencyGraph, ExecVerdict, GraphConfig,
    InMemoryTree, PlanOptions, PyrnConfig, plan_python_tests,
};

#[test]
fn ini_iniconfig_parity_strips_header_and_full_line_comments_while_preserving_value_tokens() {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pytest.ini",
        concat!(
            "[pytest] # inline comment on section header\n",
            "# full-line hash comment\n",
            "; full-line semicolon comment\n",
            "testpaths =\n",
            "    # indented comment inside multiline value\n",
            "    ; indented semicolon comment inside multiline value\n",
            "    tests # integration\n",
            "    \"dir # hash\"\n",
            "pythonpath = src # extra_src\n",
            "python_files = test_*.py *_spec.py\n",
            "python_classes = Test* Spec*\n",
            "python_functions = test_* check*\n",
            "norecursedirs = custom_skip\n",
            "DJANGO_SETTINGS_MODULE = myproj.settings.test # settings mod\n",
            "addopts = -W ignore::DeprecationWarning;extra --url=http://localhost/#frag --ds=myproj.settings.cli\n",
        )
        .as_bytes()
        .to_vec(),
    );

    let cfg = PyrnConfig::from_tree(&tree);
    assert_eq!(cfg.pytest_config_source.as_deref(), Some("pytest.ini"));
    // Match pytest's `iniconfig` parser: inline `#` and `;` tokens on option values are preserved
    // rather than truncating trailing paths such as `integration` in `testpaths = tests # integration`.
    assert_eq!(
        cfg.testpaths,
        vec![
            "tests".to_owned(),
            "#".to_owned(),
            "integration".to_owned(),
            "dir # hash".to_owned(),
        ]
    );
    assert_eq!(
        cfg.source_roots,
        vec!["src".to_owned(), "#".to_owned(), "extra_src".to_owned(),]
    );
    assert_eq!(
        cfg.python_files,
        vec!["test_*.py".to_owned(), "*_spec.py".to_owned()]
    );
    assert_eq!(
        cfg.python_classes,
        vec!["Test*".to_owned(), "Spec*".to_owned()]
    );
    assert_eq!(
        cfg.python_functions,
        vec!["test_*".to_owned(), "check*".to_owned()]
    );
    assert_eq!(cfg.norecursedirs, vec!["custom_skip".to_owned()]);
    assert_eq!(
        cfg.django_settings_module.as_deref(),
        Some("myproj.settings.cli")
    );

    // Also verify `setup.cfg` `[tool:pytest] ; header comment` with `:` delimiter and `;` inline tokens.
    let mut setup_tree = InMemoryTree::default();
    setup_tree.insert(
        "setup.cfg",
        concat!(
            "[tool:pytest] ; setup section comment\n",
            "  ; indented comment line\n",
            "testpaths: suites ; e2e\n",
            "python_classes: Verify*\n",
        )
        .as_bytes()
        .to_vec(),
    );
    let setup_cfg = PyrnConfig::from_tree(&setup_tree);
    assert_eq!(setup_cfg.pytest_config_source.as_deref(), Some("setup.cfg"));
    assert_eq!(
        setup_cfg.testpaths,
        vec!["suites".to_owned(), ";".to_owned(), "e2e".to_owned()]
    );
    assert_eq!(setup_cfg.python_classes, vec!["Verify*".to_owned()]);
}

#[test]
fn default_norecursedirs_matches_pytest_and_honors_explicit_empty_overrides() {
    let default_cfg = PyrnConfig::default();
    let expected: Vec<String> = DEFAULT_NORECURSEDIRS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!(
        default_cfg.norecursedirs,
        vec![
            "*.egg",
            ".*",
            "_darcs",
            "build",
            "CVS",
            "dist",
            "node_modules",
            "venv",
            "{arch}",
        ]
    );
    assert_eq!(default_cfg.norecursedirs, expected);

    let mut base = InMemoryTree::default();
    base.insert("tests/test_ok.py", b"def test_ok(): assert True\n".to_vec());
    for skipped_dir in [
        "demo.egg",
        ".github",
        ".ci",
        "_darcs",
        "build",
        "CVS",
        "dist",
        "node_modules",
        "venv",
        "{arch}",
    ] {
        base.insert(
            format!("{skipped_dir}/test_skipped.py"),
            b"def test_skipped(): assert False\n".to_vec(),
        );
    }

    let graph = DependencyGraph::build(&base, None, GraphConfig::default());
    let indexed: Vec<&String> = graph.tests_by_file.keys().collect();
    assert_eq!(
        indexed,
        vec!["tests/test_ok.py"],
        "default norecursedirs must skip all standard pytest norecursedirs"
    );

    // Explicit empty overrides must clear `norecursedirs` across INI, pyproject.toml, pytest.toml, and .pyrn.toml.
    for (fname, content) in [
        ("pytest.ini", "[pytest]\nnorecursedirs =\n"),
        (
            "pyproject.toml",
            "[tool.pytest.ini_options]\nnorecursedirs = []\n",
        ),
        ("pytest.toml", "[pytest]\nnorecursedirs = []\n"),
        (".pyrn.toml", "norecursedirs = []\n"),
    ] {
        let mut cleared_tree = base.clone();
        cleared_tree.insert(fname, content.as_bytes().to_vec());
        let cleared_cfg = PyrnConfig::try_from_tree(&cleared_tree).expect("valid empty override");
        assert!(
            cleared_cfg.norecursedirs.is_empty(),
            "explicit empty norecursedirs in {fname} must clear defaults, got {:?}",
            cleared_cfg.norecursedirs
        );
        let g_cleared = DependencyGraph::build(&cleared_tree, None, GraphConfig::default());
        assert!(
            g_cleared.tests_by_file.contains_key(".ci/test_skipped.py"),
            "explicit empty norecursedirs in {fname} must allow discovering .ci/test_skipped.py"
        );
    }

    // Explicitly configured `testpaths = ["build/tests"]` must collect `build/tests/test_b.py`
    // while still applying default `norecursedirs` strictly below `build/tests` (e.g. `build/tests/.hidden/`).
    let mut rooted = InMemoryTree::default();
    rooted.insert(
        "pytest.ini",
        b"[pytest]\ntestpaths = build/tests\n".to_vec(),
    );
    rooted.insert(
        "build/tests/test_b.py",
        b"def test_b(): assert True\n".to_vec(),
    );
    rooted.insert(
        "build/tests/.hidden/test_h.py",
        b"def test_h(): assert False\n".to_vec(),
    );
    let g_rooted = DependencyGraph::build(&rooted, None, GraphConfig::default());
    assert!(
        g_rooted.tests_by_file.contains_key("build/tests/test_b.py"),
        "explicit testpaths = [\"build/tests\"] must not be suppressed by default norecursedirs"
    );
    assert!(
        !g_rooted
            .tests_by_file
            .contains_key("build/tests/.hidden/test_h.py"),
        "default norecursedirs must still apply strictly below configured testpaths root"
    );
}

#[test]
fn xdist_worker_id_is_runner_only_and_partitions_cache_inputs() {
    let mut tree = InMemoryTree::default();
    assert!(!PyrnConfig::from_tree(&tree).xdist_worker_id);
    tree.insert(
        "pyproject.toml",
        b"[tool.pyrn.runner]\nxdist_worker_id = true\n".to_vec(),
    );
    assert!(PyrnConfig::from_tree(&tree).xdist_worker_id);
    tree.insert("pyrn.toml", b"[runner]\nxdist_worker_id = false\n".to_vec());
    assert!(!PyrnConfig::from_tree(&tree).xdist_worker_id);

    let fingerprint = |tree: &InMemoryTree, enabled: bool| {
        let cfg = PyrnConfig::from_tree(tree);
        assert!(cfg.config_errors.is_empty());
        assert_eq!(cfg.xdist_worker_id, enabled);
        DependencyGraph::build(tree, None, GraphConfig::from_project(cfg)).env_fingerprint
    };
    tree.insert(".pyrn.toml", b"[runner]\nxdist_worker_id = true\n".to_vec());
    let enabled = fingerprint(&tree, true);
    tree.insert(
        ".pyrn.toml",
        b"[runner]\nxdist_worker_id = false\n".to_vec(),
    );
    assert_ne!(enabled, fingerprint(&tree, false));

    for invalid in [
        "xdist_worker_id = true",
        "[runner]\nxdist_worker_id = 'yes'",
    ] {
        tree.insert(".pyrn.toml", invalid.as_bytes().to_vec());
        let cfg = PyrnConfig::from_tree(&tree);
        assert!(!cfg.config_errors.is_empty());
        assert!(!cfg.xdist_worker_id);
    }
}

#[test]
fn plan_python_tests_fails_closed_on_malformed_pyrn_toml_and_tool_pyrn() {
    let mut base = InMemoryTree::default();
    base.insert(
        "src/calc.py",
        b"def add(a, b):\n    return a + b\n".to_vec(),
    );
    base.insert(
        "src/other.py",
        b"def sub(a, b):\n    return a - b\n".to_vec(),
    );
    base.insert(
        "tests/test_calc.py",
        b"from src.calc import add\ndef test_add():\n    assert add(1, 2) == 3\n".to_vec(),
    );
    base.insert(
        "tests/test_other.py",
        b"from src.other import sub\ndef test_sub():\n    assert sub(3, 1) == 2\n".to_vec(),
    );

    // 1. Candidate introduces a typo key in `.pyrn.toml` (`tainted_marker` instead of `tainted_markers`)
    //    while only changing `src/calc.py`. `plan_python_tests` must escalate to `FullVerified`,
    //    set `ExecVerdict::ConfigError`, record `config_error:`, and taint all test keys!
    let mut cand_bad_pyrn = base.clone();
    cand_bad_pyrn.insert(
        "src/calc.py",
        b"def add(a, b):\n    return a + b + 0\n".to_vec(),
    );
    cand_bad_pyrn.insert(
        ".pyrn.toml",
        b"[tia]\ntainted_marker = [\"external_api\"]\n".to_vec(),
    );

    let plan = plan_python_tests(
        Some(&base),
        &cand_bad_pyrn,
        None,
        &PlanOptions {
            tier: ConfidenceTier::StrictImpacted,
            ..PlanOptions::default()
        },
    );
    assert_eq!(plan.impact.effective_tier, ConfidenceTier::FullVerified);
    assert_eq!(plan.receipt.verdict, ExecVerdict::ConfigError);
    assert!(
        plan.impact
            .full_fallback_reasons
            .iter()
            .any(|r| r.starts_with("config_error:")),
        "expected config_error fallback reason, got {:?}",
        plan.impact.full_fallback_reasons
    );
    assert_eq!(
        plan.selected_files,
        vec![
            "tests/test_calc.py".to_owned(),
            "tests/test_other.py".to_owned()
        ]
    );
    assert_eq!(plan.impact.tainted_test_nodes, 2);
    for key in &plan.cache_keys {
        assert!(
            matches!(&key.safety, CacheSafety::TaintedAlwaysRun { reasons } if reasons.iter().any(|r| r == "config_error")),
            "expected config_error taint on {}, got {:?}",
            key.nodeid,
            key.safety
        );
    }

    // 2. Malformed TOML syntax inside `pyproject.toml` `[tool.pyrn]` must also populate `config_errors`
    //    and fail `try_from_tree`.
    let mut broken_pyproject = base;
    broken_pyproject.insert(
        "pyproject.toml",
        b"[tool.pyrn]\ninvalid = [unclosed\n".to_vec(),
    );
    assert!(
        PyrnConfig::try_from_tree(&broken_pyproject).is_err(),
        "malformed pyproject.toml [tool.pyrn] syntax must fail try_from_tree"
    );
}
