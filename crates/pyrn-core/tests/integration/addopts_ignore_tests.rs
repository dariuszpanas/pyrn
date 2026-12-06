//! Regression tests for `--ignore` and `--ignore-glob` extracted from pytest config `addopts`
//! (native pytest 9 `[tool.pytest]` / `pytest.toml`, `[tool.pytest.ini_options]`, `pytest.ini`,
//! `tox.ini`, `setup.cfg`) across `PyrnConfig`, `DependencyGraph`, and `plan_python_tests` (#195).

use pyrn_core::config::{
    args_enable_pyargs, expand_pyargs_roots_for_platform, extract_addopts_ignore_rules,
    extract_addopts_ignore_rules_for_platform, extract_ignores_from_args,
    extract_ignores_from_args_for_platform, extract_toml_addopts_args, split_addopts_args,
};
use pyrn_core::{
    ConfidenceTier, DependencyGraph, GraphConfig, InMemoryTree, PlanOptions, PyrnConfig,
    plan_python_tests,
};

#[test]
fn native_tool_pytest_addopts_list_and_string_forms_ignore_collection_only() {
    // 1. Native pytest 9 `[tool.pytest]` list form (matching FastAPI layout).
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        br#"
[tool.pytest]
addopts = ['--strict-config', '--strict-markers', '--ignore=docs_src', '--ignore', 'examples/sandbox', '--ignore-glob=tests/generated/*.py', '--ignore-glob', '*_manual.py']
"#
        .to_vec(),
    );
    base.insert("app/core.py", b"VALUE = 1\n".to_vec());
    base.insert("docs_src/tutorial/helper.py", b"TUT = 1\n".to_vec());
    base.insert(
        "docs_src/app_testing/tutorial001/test_main.py",
        b"from app.core import VALUE\ndef test_doc_example():\n    assert VALUE == 1\n".to_vec(),
    );
    base.insert(
        "examples/sandbox/test_demo.py",
        b"from app.core import VALUE\ndef test_demo():\n    assert VALUE == 1\n".to_vec(),
    );
    base.insert(
        "tests/generated/test_auto.py",
        b"from app.core import VALUE\ndef test_auto():\n    assert VALUE == 1\n".to_vec(),
    );
    base.insert(
        "tests/test_check_manual.py",
        b"from app.core import VALUE\ndef test_manual():\n    assert VALUE == 1\n".to_vec(),
    );
    base.insert(
        "tests/test_app.py",
        b"from app.core import VALUE\ndef test_app():\n    assert VALUE == 1\n".to_vec(),
    );
    base.insert(
        "tests/test_tutorial.py",
        b"from docs_src.tutorial.helper import TUT\ndef test_tut():\n    assert TUT == 1\n"
            .to_vec(),
    );

    let cfg = PyrnConfig::from_tree(&base);
    assert_eq!(cfg.pytest_ignore, vec!["docs_src", "examples/sandbox"]);
    assert_eq!(
        cfg.pytest_ignore_globs,
        vec!["tests/generated/*.py", "*_manual.py"]
    );
    assert!(cfg.ignore.is_empty());
    assert!(cfg.ignore_globs.is_empty());
    assert!(cfg.is_collection_ignored("docs_src/app_testing/tutorial001/test_main.py"));
    assert!(cfg.is_collection_ignored("examples/sandbox/test_demo.py"));
    assert!(cfg.is_collection_ignored("tests/generated/test_auto.py"));
    assert!(cfg.is_collection_ignored("tests/test_check_manual.py"));
    assert!(!cfg.is_collection_ignored("tests/test_app.py"));
    // Collection-only ignores must NOT set TIA-wide `is_ignored`.
    assert!(!cfg.is_ignored("docs_src/tutorial/helper.py"));

    // Full plan must NOT index any ignored test file.
    let full_plan = plan_python_tests(None, &base, None, &PlanOptions::default());
    assert_eq!(
        full_plan.selected_files,
        vec![
            "tests/test_app.py".to_owned(),
            "tests/test_tutorial.py".to_owned(),
        ]
    );
    assert!(
        full_plan
            .cache_keys
            .iter()
            .all(|k| !k.file_path.starts_with("docs_src/"))
    );

    // Direct `DependencyGraph::build` with `GraphConfig::default()` must also honor addopts ignores.
    let default_graph = DependencyGraph::build(&base, None, GraphConfig::default());
    assert_eq!(
        default_graph.tests_by_file.keys().collect::<Vec<_>>(),
        vec!["tests/test_app.py", "tests/test_tutorial.py"]
    );

    // Editing `app/core.py` selects ONLY active `tests/test_app.py`, never ignored `docs_src` tests.
    let mut cand_core = base.clone();
    cand_core.insert("app/core.py", b"VALUE = 2\n".to_vec());
    let plan_core = plan_python_tests(Some(&base), &cand_core, None, &PlanOptions::default());
    assert_eq!(
        plan_core.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        plan_core.selected_files,
        vec!["tests/test_app.py".to_owned()]
    );

    // Editing a helper under `--ignore=docs_src` imported statically by an active test still selects it.
    let mut cand_tut = base.clone();
    cand_tut.insert("docs_src/tutorial/helper.py", b"TUT = 2\n".to_vec());
    let plan_tut = plan_python_tests(Some(&base), &cand_tut, None, &PlanOptions::default());
    assert_eq!(
        plan_tut.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        plan_tut.selected_files,
        vec!["tests/test_tutorial.py".to_owned()]
    );

    // 2. Native `[tool.pytest]` string form (including quoted path with space and multiline).
    let mut str_tree = InMemoryTree::default();
    str_tree.insert(
        "pyproject.toml",
        br#"
[tool.pytest]
addopts = """
  --strict-markers
  --ignore=docs_src
  --ignore 'my docs/examples'
  --ignore-glob="tests/slow_*.py"
  --ignore-glob '*_skip.py'
"""
"#
        .to_vec(),
    );
    str_tree.insert("docs_src/test_doc.py", b"def test_d(): pass\n".to_vec());
    str_tree.insert(
        "my docs/examples/test_space.py",
        b"def test_s(): pass\n".to_vec(),
    );
    str_tree.insert("tests/slow_api.py", b"def test_sl(): pass\n".to_vec());
    str_tree.insert("tests/test_api_skip.py", b"def test_sk(): pass\n".to_vec());
    str_tree.insert("tests/test_keep.py", b"def test_k(): pass\n".to_vec());
    let str_cfg = PyrnConfig::from_tree(&str_tree);
    assert_eq!(str_cfg.pytest_ignore, vec!["docs_src", "my docs/examples"]);
    assert_eq!(
        str_cfg.pytest_ignore_globs,
        vec!["tests/slow_*.py", "*_skip.py"]
    );
    let str_plan = plan_python_tests(None, &str_tree, None, &PlanOptions::default());
    assert_eq!(
        str_plan.selected_files,
        vec!["tests/test_keep.py".to_owned()]
    );

    // 3. Array elements with spaces stay intact (pytest 9 native TOML `type="args"` semantics).
    let mut arr_space = InMemoryTree::default();
    arr_space.insert(
        "pyproject.toml",
        br#"
[tool.pytest]
addopts = ['--ignore', 'my docs/src', '--ignore=other docs/sub', '--ignore-glob', 'space dir/*.py']
"#
        .to_vec(),
    );
    let arr_cfg = PyrnConfig::from_tree(&arr_space);
    assert_eq!(arr_cfg.pytest_ignore, vec!["my docs/src", "other docs/sub"]);
    assert_eq!(arr_cfg.pytest_ignore_globs, vec!["space dir/*.py"]);
}

#[test]
fn addopts_ignore_preserves_tia_soundness_for_dynamic_imports_unmapped_files_and_django() {
    // Pytest `--ignore=docs_src` only excludes collection; dynamically imported modules and
    // unreferenced edits under `docs_src` must still fail closed rather than silently skipping!
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[tool.pytest]\naddopts = ['--ignore=docs_src']\n".to_vec(),
    );
    base.insert(
        "docs_src/dyn_mod.py",
        b"from django.db import models\nX = 1\n".to_vec(),
    );
    base.insert(
        "docs_src/test_ignored.py",
        b"def test_ig(): pass\n".to_vec(),
    );
    base.insert(
        "tests/test_dyn.py",
        b"import importlib\ndef load(name):\n    return importlib.import_module(name)\ndef test_dyn():\n    assert load('docs_src.dyn_mod') is not None\n".to_vec(),
    );

    let mut cand = base.clone();
    cand.insert(
        "docs_src/dyn_mod.py",
        b"from django.db import models\nX = 2\n".to_vec(),
    );
    let plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
    assert_eq!(plan.selected_files, vec!["tests/test_dyn.py".to_owned()]);
    assert!(
        !plan
            .selected_files
            .contains(&"docs_src/test_ignored.py".to_owned())
    );
    assert!(
        plan.impact.effective_tier == ConfidenceTier::FullVerified
            || plan.impact.impacted.iter().any(|f| {
                f.test_file == "tests/test_dyn.py"
                    && f.reasons
                        .iter()
                        .any(|r| r.contains("dynamic_import_suspect"))
            }),
        "editing dynamically-reachable module under addopts --ignore must remain sound: {:?}",
        plan.impact
    );

    // Even under `unknown_path_policy = "mapped_only"`, editing `docs_src/dyn_mod.py` must still
    // trigger `dynamic_import_suspect` for `tests/test_dyn.py`.
    let mut mapped_base = base.clone();
    mapped_base.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    let mut mapped_cand = mapped_base.clone();
    mapped_cand.insert(
        "docs_src/dyn_mod.py",
        b"from django.db import models\nX = 2\n".to_vec(),
    );
    let mapped_plan = plan_python_tests(
        Some(&mapped_base),
        &mapped_cand,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        mapped_plan.selected_files,
        vec!["tests/test_dyn.py".to_owned()]
    );
    assert!(
        mapped_plan.impact.impacted.iter().any(|f| {
            f.test_file == "tests/test_dyn.py"
                && f.reasons
                    .iter()
                    .any(|r| r.contains("dynamic_import_suspect"))
        }),
        "expected dynamic_import_suspect for addopts-ignored module: {:?}",
        mapped_plan.impact
    );

    // Deleting an unreferenced test file under `pytest_ignore` does not silently qualify as
    // deleting a registered test file, while still keeping `docs_src/test_ignored.py` uncollected.
    let mut del_cand = base.clone();
    del_cand.remove("docs_src/test_ignored.py");
    let del_plan = plan_python_tests(Some(&base), &del_cand, None, &PlanOptions::default());
    assert_eq!(
        del_plan.selected_files,
        vec!["tests/test_dyn.py".to_owned()]
    );
}

#[test]
fn addopts_ignore_parity_across_ini_options_pytest_toml_ini_tox_setup_cfg_and_precedence() {
    // 1. `[tool.pytest.ini_options]` string form + array form.
    for toml_body in [
        "[tool.pytest.ini_options]\naddopts = \"-q --ignore=docs_src --ignore-glob=*_gen.py\"\n",
        "[tool.pytest.ini_options]\naddopts = [\"-q\", \"--ignore=docs_src\", \"--ignore-glob=*_gen.py\"]\n",
    ] {
        let mut t = InMemoryTree::default();
        t.insert("pyproject.toml", toml_body.as_bytes().to_vec());
        let cfg = PyrnConfig::from_tree(&t);
        assert_eq!(cfg.pytest_ignore, vec!["docs_src"]);
        assert_eq!(cfg.pytest_ignore_globs, vec!["*_gen.py"]);
    }

    // 2. When BOTH `[tool.pytest.ini_options]` and `[tool.pytest]` exist:
    //    - native `addopts` (even empty `[]`) overrides `ini_options.addopts`
    let mut both_override = InMemoryTree::default();
    both_override.insert(
        "pyproject.toml",
        br#"
[tool.pytest]
addopts = ["--ignore=new_dir"]

[tool.pytest.ini_options]
addopts = "--ignore=old_dir --ds=old.settings"
"#
        .to_vec(),
    );
    let cfg_both = PyrnConfig::from_tree(&both_override);
    assert_eq!(cfg_both.pytest_ignore, vec!["new_dir"]);
    assert_eq!(cfg_both.django_settings_module, None);

    let mut both_clear = InMemoryTree::default();
    both_clear.insert(
        "pyproject.toml",
        br#"
[tool.pytest]
addopts = []

[tool.pytest.ini_options]
addopts = "--ignore=old_dir"
"#
        .to_vec(),
    );
    assert!(PyrnConfig::from_tree(&both_clear).pytest_ignore.is_empty());

    //    - native table without `addopts` preserves `ini_options.addopts`
    let mut both_inherit = InMemoryTree::default();
    both_inherit.insert(
        "pyproject.toml",
        br#"
[tool.pytest]
testpaths = ["."]

[tool.pytest.ini_options]
addopts = "--ignore=from_ini_options"
"#
        .to_vec(),
    );
    assert_eq!(
        PyrnConfig::from_tree(&both_inherit).pytest_ignore,
        vec!["from_ini_options"]
    );

    // 3. `pytest.toml`, `pytest.ini`, `tox.ini`, `setup.cfg`.
    let cases = [
        (
            "pytest.toml",
            "[pytest]\naddopts = ['--ignore=docs_a', '--ignore-glob', 'gen/*.py']\n",
            vec!["docs_a"],
            vec!["gen/*.py"],
        ),
        (
            "pytest.ini",
            "[pytest]\naddopts =\n    --ignore=./docs_b/\n    --ignore extra_b\n    --ignore-glob=sub\\\\*.py\n",
            vec!["docs_b", "extra_b"],
            vec![if cfg!(windows) {
                "sub/*.py"
            } else {
                r"sub\*.py"
            }],
        ),
        (
            "tox.ini",
            "[pytest]\naddopts = --ignore=docs_c\n",
            vec!["docs_c"],
            vec![],
        ),
        (
            "setup.cfg",
            "[tool:pytest]\naddopts = --ignore=docs_d --ignore-glob=*_e2e.py\n",
            vec!["docs_d"],
            vec!["*_e2e.py"],
        ),
    ];
    for (fname, body, exp_ign, exp_glob) in cases {
        let mut t = InMemoryTree::default();
        t.insert(fname, body.as_bytes().to_vec());
        let cfg = PyrnConfig::from_tree(&t);
        assert_eq!(cfg.pytest_ignore, exp_ign, "file={fname}");
        assert_eq!(cfg.pytest_ignore_globs, exp_glob, "file={fname}");
    }

    // 4. Higher-precedence `pytest.ini` shadows `pyproject.toml` `[tool.pytest]`.
    let mut prec = InMemoryTree::default();
    prec.insert("pytest.ini", b"[pytest]\naddopts = -q\n".to_vec());
    prec.insert(
        "pyproject.toml",
        b"[tool.pytest]\naddopts = ['--ignore=docs_src']\n".to_vec(),
    );
    assert!(PyrnConfig::from_tree(&prec).pytest_ignore.is_empty());

    // 5. `.pyrn.toml` `ignore = []` (as generated by `pyrn config init`) does NOT wipe `pytest_ignore`.
    let mut with_pyrn = InMemoryTree::default();
    with_pyrn.insert(
        "pyproject.toml",
        b"[tool.pytest]\naddopts = ['--ignore=docs_src']\n".to_vec(),
    );
    with_pyrn.insert(
        ".pyrn.toml",
        b"ignore = [\"vendor\"]\nignore_globs = []\n".to_vec(),
    );
    let cfg_pyrn = PyrnConfig::from_tree(&with_pyrn);
    assert_eq!(cfg_pyrn.ignore, vec!["vendor"]);
    assert_eq!(cfg_pyrn.pytest_ignore, vec!["docs_src"]);
    assert!(cfg_pyrn.is_collection_ignored("docs_src/test_doc.py"));
    assert!(cfg_pyrn.is_collection_ignored("vendor/test_v.py"));

    // 6. Authoritative `base_tree` prevents untrusted candidate PR from ignoring tests via addopts.
    let mut auth_base = InMemoryTree::default();
    auth_base.insert("pyproject.toml", b"[tool.pytest]\naddopts = []\n".to_vec());
    auth_base.insert(
        "tests/test_sec.py",
        b"def test_sec(): assert True\n".to_vec(),
    );
    let mut auth_cand = auth_base.clone();
    auth_cand.insert(
        "pyproject.toml",
        b"[tool.pytest]\naddopts = ['--ignore=tests']\n".to_vec(),
    );
    let auth_plan = plan_python_tests(Some(&auth_base), &auth_cand, None, &PlanOptions::default());
    assert_eq!(
        auth_plan.selected_files,
        vec!["tests/test_sec.py".to_owned()]
    );
}

#[test]
fn extract_ignores_from_args_handles_edge_cases() {
    // Empty quoted token does not swallow following `--ignore=docs_src`; `--cov` takes optional arg;
    // `-k` / `-m` values are skipped; `--` stops parsing; duplicates and Windows separators
    // normalize only on Windows (on POSIX, `\` after `shlex.split` stays a literal filename char).
    let raw = "--cov --ignore '' --ignore=\"./docs_src/\" --ignore=docs_src\\\\ -k --ignore=fake -m --ignore-glob=*.py --ignore --strict-markers --ignore-glob=./gen/*.py -- --ignore=after_sep";
    let tokens = split_addopts_args(raw);
    let (ign, globs) = extract_ignores_from_args(&tokens);
    let expected_ign = if cfg!(windows) {
        vec!["docs_src"]
    } else {
        vec!["docs_src", r"docs_src\"]
    };
    assert_eq!(ign, expected_ign);
    assert_eq!(globs, vec!["gen/*.py"]);

    // `--ignore` followed directly by `--` stops option scanning cleanly.
    let stop_tokens: Vec<String> = ["--ignore", "--", "--ignore=never"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(extract_ignores_from_args(&stop_tokens), (vec![], vec![]));

    // Empty, dot-only, parent-escaping, and POSIX absolute ignores are skipped (fail-closed);
    // lexical `..` segments inside the repo resolve like `os.path.abspath`.
    let empty_tokens: Vec<String> = [
        "--ignore=",
        "--ignore=.",
        "--ignore=foo/..",
        "--ignore=../outside",
        "--ignore=/abs/dir",
        "--ignore-glob=",
        "--ignore-glob=.",
        "--ignore-glob=../outside/*.py",
        "--ignore",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();
    assert_eq!(extract_ignores_from_args(&empty_tokens), (vec![], vec![]));
    let norm_tokens: Vec<String> = [
        "--ignore=tests/../tests/sub/",
        "--ignore-glob=tests//./sub/../gen/*.py",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();
    assert_eq!(
        extract_ignores_from_args(&norm_tokens),
        (
            vec!["tests/sub".to_owned()],
            vec!["tests/gen/*.py".to_owned()]
        )
    );
    assert!(extract_toml_addopts_args(&toml::Value::Integer(42)).is_empty());

    // `is_pytest_ignored_below` skips `--ignore` entries equal to or ancestors of an explicit dir
    // root while still enforcing stricter descendant `--ignore` entries and `--ignore-glob`.
    let cfg = PyrnConfig {
        pytest_ignore: vec!["docs_src".to_owned(), "docs_src/sub".to_owned()],
        pytest_ignore_globs: vec!["*_man.py".to_owned()],
        ..PyrnConfig::default()
    };
    assert!(cfg.is_pytest_ignored_below("docs_src/test_top.py", None));
    assert!(cfg.is_pytest_ignored_below("docs_src/test_top.py", Some("")));
    assert!(cfg.is_pytest_ignored_below("docs_src/test_top.py", Some(".")));
    assert!(!cfg.is_pytest_ignored_below("docs_src", Some("docs_src")));
    assert!(!cfg.is_pytest_ignored_below("docs_src/test_top.py", Some("docs_src")));
    assert!(cfg.is_pytest_ignored_below("docs_src/sub", Some("docs_src")));
    assert!(cfg.is_pytest_ignored_below("docs_src/sub/test_sub.py", Some("docs_src")));
    assert!(cfg.is_pytest_ignored_below("docs_src/test_man.py", Some("docs_src")));
    assert!(!cfg.is_pytest_ignored_below("docs_src/sub/test_sub.py", Some("docs_src/sub")));
    // Passing an unrelated root does not exempt paths outside that root.
    assert!(cfg.is_pytest_ignored_below("docs_src/test_top.py", Some("other")));
}

#[test]
fn pytest_ignore_glob_uses_root_relative_fnmatch_semantics() {
    // `PRRT_kwDOV9gUg87AY6KR`: `--ignore-glob=test_*.py` matches root-level paths only, NOT
    // nested `tests/test_ok.py` via basename fallback (matching pytest's `absolutepath` + `fnmatch`).
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pytest.ini",
        b"[pytest]\naddopts = --ignore-glob=test_*.py --ignore-glob=**/test_nested_only.py\n"
            .to_vec(),
    );
    tree.insert("test_root.py", b"def test_r(): pass\n".to_vec());
    tree.insert("test_nested_only.py", b"def test_nr(): pass\n".to_vec());
    tree.insert("tests/test_ok.py", b"def test_o(): pass\n".to_vec());
    tree.insert(
        "tests/test_nested_only.py",
        b"def test_no(): pass\n".to_vec(),
    );
    tree.insert("tests/sub/test_sub.py", b"def test_s(): pass\n".to_vec());
    tree.insert(
        "tests/sub/test_nested_only.py",
        b"def test_nso(): pass\n".to_vec(),
    );

    let cfg = PyrnConfig::from_tree(&tree);
    assert!(cfg.is_collection_ignored("test_root.py"));
    assert!(!cfg.is_collection_ignored("tests/test_ok.py"));
    assert!(!cfg.is_collection_ignored("tests/sub/test_sub.py"));
    assert!(cfg.is_collection_ignored("tests/test_nested_only.py"));
    assert!(cfg.is_collection_ignored("tests/sub/test_nested_only.py"));

    // Notice `**/test_nested_only.py` does NOT match root-level `test_nested_only.py` when checked
    // without `test_*.py` (verified against pytest `fnmatch("/repo/test_x.py", "/repo/**/test_x.py")`).
    let deep_only = PyrnConfig {
        pytest_ignore_globs: vec!["**/test_nested_only.py".to_owned()],
        ..PyrnConfig::default()
    };
    assert!(!deep_only.is_collection_ignored("test_nested_only.py"));
    assert!(deep_only.is_collection_ignored("tests/test_nested_only.py"));
    assert!(deep_only.is_collection_ignored("tests/sub/test_nested_only.py"));

    let plan = plan_python_tests(None, &tree, None, &PlanOptions::default());
    assert_eq!(
        plan.selected_files,
        vec![
            "tests/sub/test_sub.py".to_owned(),
            "tests/test_ok.py".to_owned(),
        ]
    );

    // `*` matches `/` (Python `fnmatch`), intermediate directories matching a glob are pruned,
    // and `[seq]` / `[!seq]` follow `fnmatch.fnmatchcase` (`^` literal, leading `]` literal,
    // empty descending range, unclosed `[` literal).
    let glob_cfg = PyrnConfig {
        pytest_ignore_globs: vec![
            "*_man.py".to_owned(),
            "*s".to_owned(),
            "dir/test_[om]*.py".to_owned(),
            "neg/test_[!o]*.py".to_owned(),
            "lit/test_[^o]*.py".to_owned(),
            "brk/test_[]a].py".to_owned(),
            "nbrk/test_[!]].py".to_owned(),
            "rng/test_[c-a].py".to_owned(),
            "dash/test_[--0].py".to_owned(),
            "open/test_[abc.py".to_owned(),
            "sub/*.py".to_owned(),
        ],
        ..PyrnConfig::default()
    };
    assert!(glob_cfg.is_collection_ignored("test_man.py"));
    assert!(glob_cfg.is_collection_ignored("pkg/test_api_man.py"));
    assert!(glob_cfg.is_collection_ignored("tests/test_ok.py")); // ancestor `tests` matches `*s`
    assert!(!glob_cfg.is_collection_ignored("other/test_ok.py"));
    assert!(glob_cfg.is_collection_ignored("dir/test_one.py"));
    assert!(glob_cfg.is_collection_ignored("dir/test_mid.py"));
    assert!(!glob_cfg.is_collection_ignored("dir/test_two.py"));
    assert!(!glob_cfg.is_collection_ignored("neg/test_ok.py"));
    assert!(glob_cfg.is_collection_ignored("neg/test_skip.py"));
    assert!(glob_cfg.is_collection_ignored("lit/test_^x.py"));
    assert!(glob_cfg.is_collection_ignored("lit/test_ok.py"));
    assert!(!glob_cfg.is_collection_ignored("lit/test_two.py"));
    assert!(glob_cfg.is_collection_ignored("brk/test_].py"));
    assert!(glob_cfg.is_collection_ignored("brk/test_a.py"));
    assert!(!glob_cfg.is_collection_ignored("brk/test_b.py"));
    assert!(!glob_cfg.is_collection_ignored("nbrk/test_].py"));
    assert!(glob_cfg.is_collection_ignored("nbrk/test_a.py"));
    assert!(!glob_cfg.is_collection_ignored("rng/test_b.py"));
    assert!(glob_cfg.is_collection_ignored("dash/test_..py"));
    assert!(!glob_cfg.is_collection_ignored("dash/test_a.py"));
    assert!(glob_cfg.is_collection_ignored("open/test_[abc.py"));
    assert!(!glob_cfg.is_collection_ignored("open/test_a.py"));
    assert!(glob_cfg.is_collection_ignored("sub/deep/test_d.py"));

    // Explicit `.pyrn.toml` `ignore_globs` preserves its broader basename-matching semantics.
    let pyrn_cfg = PyrnConfig {
        ignore_globs: vec!["test_*.py".to_owned()],
        ..PyrnConfig::default()
    };
    assert!(pyrn_cfg.is_ignored("tests/test_ok.py"));
    assert!(pyrn_cfg.is_collection_ignored("tests/test_ok.py"));
}

#[test]
fn configured_testpaths_initial_roots_are_exempt_from_pytest_ignores() {
    // `PRRT_kwDOV9gUg87AY6KW`: `testpaths = tests` with `addopts = --ignore=tests` still collects
    // `tests/test_ok.py`, while enforcing stricter descendant `--ignore=tests/sub`.
    let mut base = InMemoryTree::default();
    base.insert(
        "pytest.ini",
        b"[pytest]\ntestpaths = tests\naddopts = --ignore=tests --ignore=tests/sub\n".to_vec(),
    );
    base.insert("test_root.py", b"def test_r(): pass\n".to_vec());
    base.insert("tests/test_ok.py", b"def test_o(): pass\n".to_vec());
    base.insert("tests/test_del.py", b"def test_d(): pass\n".to_vec());
    base.insert("tests/sub/test_sub.py", b"def test_s(): pass\n".to_vec());

    let cfg = PyrnConfig::from_tree(&base);
    assert!(!cfg.is_collection_ignored("tests/test_ok.py"));
    assert!(cfg.is_collection_ignored("tests/sub/test_sub.py"));
    assert!(cfg.is_collection_ignored_below("tests/test_ok.py", &[".".to_owned()]));

    let full_plan = plan_python_tests(None, &base, None, &PlanOptions::default());
    assert_eq!(
        full_plan.selected_files,
        vec![
            "tests/test_del.py".to_owned(),
            "tests/test_ok.py".to_owned(),
        ]
    );
    let default_graph = DependencyGraph::build(&base, None, GraphConfig::default());
    assert_eq!(
        default_graph.tests_by_file.keys().collect::<Vec<_>>(),
        vec!["tests/test_del.py", "tests/test_ok.py"]
    );

    // Deleting an unreferenced test file inside the exempt `testpaths` root is treated as deleting
    // a collected test file (does not trigger `FullVerified`).
    let mut del_cand = base.clone();
    del_cand.remove("tests/test_del.py");
    let del_plan = plan_python_tests(Some(&base), &del_cand, None, &PlanOptions::default());
    assert_eq!(
        del_plan.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(del_plan.selected_files.is_empty());

    // Ancestor `--ignore=tests` with nested `testpaths = tests/sub` collects `tests/sub/test_sub.py`.
    let mut nested = InMemoryTree::default();
    nested.insert(
        "pytest.ini",
        b"[pytest]\ntestpaths = tests/sub\naddopts = --ignore=tests\n".to_vec(),
    );
    nested.insert("tests/sub/test_sub.py", b"def test_s(): pass\n".to_vec());
    assert_eq!(
        plan_python_tests(None, &nested, None, &PlanOptions::default()).selected_files,
        vec!["tests/sub/test_sub.py".to_owned()]
    );

    // Leading `./` and trailing `/` in `testpaths = ./tests/` still exempt `tests`.
    let mut dotted = InMemoryTree::default();
    dotted.insert(
        "pytest.ini",
        b"[pytest]\ntestpaths = ./tests/\naddopts = --ignore=tests\n".to_vec(),
    );
    dotted.insert("tests/test_ok.py", b"def test_o(): pass\n".to_vec());
    assert_eq!(
        plan_python_tests(None, &dotted, None, &PlanOptions::default()).selected_files,
        vec!["tests/test_ok.py".to_owned()]
    );

    // Root-matching `--ignore-glob=tests` and `--ignore-glob=*s` do NOT block children under
    // `testpaths = tests`, whereas `--ignore-glob=tests*` matches `tests/test_ok.py` directly.
    for (glob, expect_collected) in [
        ("tests", true),
        ("*s", true),
        ("tests*", false),
        ("test_*.py", true),
    ] {
        let mut t = InMemoryTree::default();
        t.insert(
            "pytest.ini",
            format!("[pytest]\ntestpaths = tests\naddopts = --ignore-glob={glob}\n").into_bytes(),
        );
        t.insert("tests/test_ok.py", b"def test_o(): pass\n".to_vec());
        let expected = if expect_collected {
            vec!["tests/test_ok.py".to_owned()]
        } else {
            Vec::new()
        };
        assert_eq!(
            plan_python_tests(None, &t, None, &PlanOptions::default()).selected_files,
            expected,
            "glob={glob}"
        );
    }

    // File-level `testpaths` is exempt even from `--ignore-glob=*`.
    let mut file_tp = InMemoryTree::default();
    file_tp.insert(
        "pytest.ini",
        b"[pytest]\ntestpaths = tests/test_ok.py\naddopts = --ignore-glob=*\n".to_vec(),
    );
    file_tp.insert("tests/test_ok.py", b"def test_o(): pass\n".to_vec());
    assert_eq!(
        plan_python_tests(None, &file_tp, None, &PlanOptions::default()).selected_files,
        vec!["tests/test_ok.py".to_owned()]
    );

    // Explicit `testpaths = .` does NOT exempt `tests`, and `.pyrn.toml` `ignore` is never exempt.
    let mut dot_tp = base.clone();
    dot_tp.insert(
        "pytest.ini",
        b"[pytest]\ntestpaths = .\naddopts = --ignore=tests\n".to_vec(),
    );
    assert_eq!(
        plan_python_tests(None, &dot_tp, None, &PlanOptions::default()).selected_files,
        vec!["test_root.py".to_owned()]
    );

    let mut pyrn_ign = base.clone();
    pyrn_ign.insert(".pyrn.toml", b"ignore = [\"tests\"]\n".to_vec());
    assert!(
        plan_python_tests(None, &pyrn_ign, None, &PlanOptions::default())
            .selected_files
            .is_empty()
    );
}

#[test]
fn split_addopts_args_matches_python_posix_shlex_semantics() {
    // `PRRT_kwDOV9gUg87AY6KZ`: unquoted `\` escapes the next char (including spaces), double
    // quotes escape only `"` and `\`, single quotes are completely literal, and `#` is ordinary.
    assert_eq!(
        split_addopts_args(r"--ignore tests\ docs"),
        vec!["--ignore", "tests docs"]
    );
    assert_eq!(
        split_addopts_args(r"--ignore=tests\ docs"),
        vec!["--ignore=tests docs"]
    );
    assert_eq!(
        split_addopts_args(r"--ignore 'tests\ docs'"),
        vec!["--ignore", r"tests\ docs"]
    );
    assert_eq!(
        split_addopts_args(r#"--ignore "tests\ docs""#),
        vec!["--ignore", r"tests\ docs"]
    );
    assert_eq!(
        split_addopts_args(r#"--ignore "a\"b\\c\nd""#),
        vec!["--ignore", r#"a"b\c\nd"#]
    );
    assert_eq!(
        split_addopts_args(r#"--ignore a\'b\"c"#),
        vec!["--ignore", r#"a'b"c"#]
    );
    assert_eq!(
        split_addopts_args(r"--ignore=sub\*.py --ignore='sub\*.py' --ignore=sub\\*.py"),
        vec![
            "--ignore=sub*.py",
            r"--ignore=sub\*.py",
            r"--ignore=sub\*.py"
        ]
    );
    assert_eq!(
        split_addopts_args("--ignore foo\\\nbar # keep"),
        vec!["--ignore", "foo\nbar", "#", "keep"]
    );
    assert_eq!(split_addopts_args("  ''  \"\"  "), vec!["", ""]);
    // Malformed unclosed quotes or dangling trailing escape fail closed (`shlex.split` ValueError).
    assert!(split_addopts_args("--ignore 'unclosed").is_empty());
    assert!(split_addopts_args("--ignore \"unclosed").is_empty());
    assert!(split_addopts_args("--ignore \"unclosed\\").is_empty());
    assert!(split_addopts_args("--ignore tests\\").is_empty());

    // Escaped trailing space stays significant and never collapses to `tests`.
    let trailing_space = split_addopts_args(r"--ignore tests\ ");
    assert_eq!(trailing_space, vec!["--ignore", "tests "]);
    let (ign_sp, _) = extract_ignores_from_args(&trailing_space);
    assert_eq!(ign_sp, vec!["tests "]);

    // End-to-end INI `addopts = --ignore tests\ docs` excludes `tests docs` while keeping `tests`.
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pytest.ini",
        b"[pytest]\naddopts = --ignore tests\\ docs\n".to_vec(),
    );
    tree.insert("tests/test_ok.py", b"def test_o(): pass\n".to_vec());
    tree.insert("tests docs/test_sp.py", b"def test_s(): pass\n".to_vec());
    let cfg = PyrnConfig::from_tree(&tree);
    assert_eq!(cfg.pytest_ignore, vec!["tests docs"]);
    let plan = plan_python_tests(None, &tree, None, &PlanOptions::default());
    assert_eq!(plan.selected_files, vec!["tests/test_ok.py".to_owned()]);

    // Native TOML array elements remain verbatim (no shell unescaping).
    let arr = toml::Value::Array(vec![
        toml::Value::String("--ignore".to_owned()),
        toml::Value::String(r"tests\ docs".to_owned()),
    ]);
    assert_eq!(
        extract_toml_addopts_args(&arr),
        vec!["--ignore", r"tests\ docs"]
    );
}

#[test]
fn pytest_ignore_respects_posix_backslashes_and_windows_normcase() {
    // 1. `PRRT_kwDOV9gUg87AZTKv`: verify BOTH POSIX (`windows_paths = false`) and Windows
    //    (`windows_paths = true`) backslash/drive handling deterministically on every CI OS.
    let toml_args: Vec<String> = [
        r"--ignore=tests\generated",
        r"--ignore=tests\..\other",
        r"--ignore=C:\abs\dir",
        r"--ignore=\rooted",
        r"--ignore=\\server\share\dir",
        r"--ignore-glob=tests\*.py",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();

    // POSIX: backslashes and `C:` are literal filename chars, not path separators or drives.
    let (posix_ign, posix_globs) = extract_ignores_from_args_for_platform(&toml_args, false);
    assert_eq!(
        posix_ign,
        vec![
            r"tests\generated",
            r"tests\..\other",
            r"C:\abs\dir",
            r"\rooted",
            r"\\server\share\dir",
        ]
    );
    assert_eq!(posix_globs, vec![r"tests\*.py"]);

    let posix_cfg = PyrnConfig {
        pytest_ignore: vec![r"tests\generated".to_owned()],
        pytest_ignore_globs: vec![r"tests\*.py".to_owned()],
        ..PyrnConfig::default()
    };
    let dot_root = vec![".".to_owned()];
    assert!(!posix_cfg.is_collection_ignored_below_for_platform(
        "tests/generated/test_ok.py",
        &dot_root,
        false
    ));
    assert!(!posix_cfg.is_collection_ignored_below_for_platform(
        "tests/test_ok.py",
        &dot_root,
        false
    ));
    assert!(posix_cfg.is_collection_ignored_below_for_platform(
        r"tests\generated/test_ok.py",
        &dot_root,
        false
    ));
    assert!(posix_cfg.is_collection_ignored_below_for_platform(
        r"tests\literal.py",
        &dot_root,
        false
    ));

    // Windows: backslashes normalize to `/`, `..` collapses across `\`, and drive/UNC/rooted
    // paths fail closed (`OutsideOrInvalid`).
    let (win_ign, win_globs) = extract_ignores_from_args_for_platform(&toml_args, true);
    assert_eq!(win_ign, vec!["tests/generated", "other"]);
    assert_eq!(win_globs, vec!["tests/*.py"]);
    assert!(posix_cfg.is_collection_ignored_below_for_platform(
        "tests/generated/test_ok.py",
        &dot_root,
        true
    ));
    assert!(posix_cfg.is_collection_ignored_below_for_platform(
        "tests/test_ok.py",
        &dot_root,
        true
    ));
    // Windows case-insensitive dedup preserves original casing of the first entry.
    let dup_args: Vec<String> = ["--ignore=Tests", "--ignore=tests"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(
        extract_ignores_from_args_for_platform(&dup_args, true).0,
        vec!["Tests"]
    );
    assert_eq!(
        extract_ignores_from_args_for_platform(&dup_args, false).0,
        vec!["Tests", "tests"]
    );

    // 2. `PRRT_kwDOV9gUg87AZTKy`: Windows applies `ntpath.normcase` (`/` -> `\` and `.to_lowercase()`)
    //    before matching so `[!A-Z]` folds to `[!a-z]` and `[Z-a]` folds to empty `[z-a]`.
    let neg_upper = PyrnConfig {
        pytest_ignore_globs: vec!["tests/test_[!A-Z]*.py".to_owned()],
        ..PyrnConfig::default()
    };
    // On Windows: lowercase & uppercase ASCII letters are inside `[a-z]`, so `[!a-z]` keeps them
    // and only ignores non-letters like `test_1.py`.
    assert!(!neg_upper.is_collection_ignored_below_for_platform(
        "tests/test_lower.py",
        &dot_root,
        true
    ));
    assert!(!neg_upper.is_collection_ignored_below_for_platform(
        "tests/Test_Upper.py",
        &dot_root,
        true
    ));
    assert!(neg_upper.is_collection_ignored_below_for_platform("tests/test_1.py", &dot_root, true));
    // On POSIX: case-sensitive `[!A-Z]` ignores `test_lower.py` and keeps `test_Upper.py`.
    assert!(neg_upper.is_collection_ignored_below_for_platform(
        "tests/test_lower.py",
        &dot_root,
        false
    ));
    assert!(!neg_upper.is_collection_ignored_below_for_platform(
        "tests/test_Upper.py",
        &dot_root,
        false
    ));

    // `[Z-a]` folds to empty `[z-a]` on Windows (`'z' > 'a'`), keeping `test_a.py` and `test_^.py`.
    let z_to_a = PyrnConfig {
        pytest_ignore_globs: vec!["tests/test_[Z-a]*.py".to_owned()],
        ..PyrnConfig::default()
    };
    assert!(!z_to_a.is_collection_ignored_below_for_platform("tests/test_a.py", &dot_root, true));
    assert!(!z_to_a.is_collection_ignored_below_for_platform("tests/test_^.py", &dot_root, true));
    assert!(z_to_a.is_collection_ignored_below_for_platform("tests/test_^.py", &dot_root, false));

    // Windows separator ordering in ranges uses `\` (ASCII 92), not `/` (ASCII 47).
    let slash_range = PyrnConfig {
        pytest_ignore_globs: vec!["tests[.-0]test_ok.py".to_owned()],
        ..PyrnConfig::default()
    };
    assert!(!slash_range.is_collection_ignored_below_for_platform(
        "tests/test_ok.py",
        &dot_root,
        true
    ));
    assert!(slash_range.is_collection_ignored_below_for_platform(
        "tests/test_ok.py",
        &dot_root,
        false
    ));

    // Windows `--ignore` and initial collection root matching are case-insensitive (`PureWindowsPath`).
    let case_ign = PyrnConfig {
        pytest_ignore: vec!["TESTS".to_owned()],
        ..PyrnConfig::default()
    };
    assert!(case_ign.is_pytest_ignored_below_for_platform("tests/test_ok.py", None, true));
    assert!(!case_ign.is_pytest_ignored_below_for_platform("tests/test_ok.py", None, false));
    assert!(!case_ign.is_pytest_ignored_below_for_platform(
        "tests/test_ok.py",
        Some("tests"),
        true
    ));
    assert!(!case_ign.is_pytest_ignored_below_for_platform(
        "tests/test_ok.py",
        Some("TESTS"),
        true
    ));

    // 3. End-to-end host-OS `plan_python_tests` contract check.
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        br#"[tool.pytest]
addopts = ['--ignore=tests\generated', '--ignore-glob=tests/test_[!A-Z]*.py']
"#
        .to_vec(),
    );
    tree.insert(
        "tests/generated/test_g.py",
        b"def test_g(): pass\n".to_vec(),
    );
    tree.insert("tests/test_lower.py", b"def test_l(): pass\n".to_vec());
    tree.insert("tests/test_Upper.py", b"def test_u(): pass\n".to_vec());
    tree.insert("tests/test_1.py", b"def test_1(): pass\n".to_vec());
    let plan = plan_python_tests(None, &tree, None, &PlanOptions::default());
    if cfg!(windows) {
        assert_eq!(
            plan.selected_files,
            vec![
                "tests/test_Upper.py".to_owned(),
                "tests/test_lower.py".to_owned(),
            ]
        );
    } else {
        assert_eq!(
            plan.selected_files,
            vec![
                "tests/generated/test_g.py".to_owned(),
                "tests/test_Upper.py".to_owned(),
            ]
        );
    }
}

#[test]
fn addopts_positional_collection_targets_exempt_from_pytest_ignores() {
    // `PRRT_kwDOV9gUg87AZjbI`: `addopts = --ignore=tests tests` (and `--ignore=tests/sub`,
    // `::nodeid`, `-- <target>`, `-- -dash`, `--pyargs mod.sub`) treats positional targets as
    // initial collection roots bypassing `--ignore` and root-matching `--ignore-glob`.
    let mut base = InMemoryTree::default();
    base.insert(
        "pytest.ini",
        b"[pytest]\naddopts = --ignore=tests --ignore=tests/sub tests\n".to_vec(),
    );
    base.insert("tests/test_ok.py", b"def test_o(): pass\n".to_vec());
    base.insert("tests/test_del.py", b"def test_d(): pass\n".to_vec());
    base.insert("tests/sub/test_sub.py", b"def test_s(): pass\n".to_vec());

    let cfg = PyrnConfig::from_tree(&base);
    assert_eq!(cfg.pytest_ignore, vec!["tests", "tests/sub"]);
    assert_eq!(cfg.pytest_addopts_roots, vec!["tests"]);
    assert!(!cfg.is_collection_ignored("tests/test_ok.py"));
    assert!(cfg.is_collection_ignored("tests/sub/test_sub.py"));
    assert!(!cfg.is_pytest_dir_ignored_below("tests", None));
    assert!(cfg.is_pytest_dir_ignored_below("tests/sub", None));

    let plan = plan_python_tests(None, &base, None, &PlanOptions::default());
    assert_eq!(
        plan.selected_files,
        vec![
            "tests/test_del.py".to_owned(),
            "tests/test_ok.py".to_owned(),
        ]
    );
    // `GraphConfig::default()` merges `pytest_addopts_roots` alongside `pytest_ignore`.
    let graph = DependencyGraph::build(&base, None, GraphConfig::default());
    assert_eq!(
        graph.tests_by_file.keys().collect::<Vec<_>>(),
        vec!["tests/test_del.py", "tests/test_ok.py"]
    );
    // Deleting a test inside an `addopts` positional root is treated as deleting a collected test.
    let mut del_cand = base.clone();
    del_cand.remove("tests/test_del.py");
    let del_plan = plan_python_tests(Some(&base), &del_cand, None, &PlanOptions::default());
    assert_eq!(
        del_plan.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(del_plan.selected_files.is_empty());

    // Positional target before `--ignore`, `--` separator (including `-dash`), `::nodeid`,
    // nested file under `--ignore-glob=*`, and `--pyargs` dotted module targets.
    for (addopts, exp_ign, exp_glob, exp_roots) in [
        ("tests --ignore=tests", vec!["tests"], vec![], vec!["tests"]),
        ("--ignore tests tests", vec!["tests"], vec![], vec!["tests"]),
        (
            "--ignore=tests -k tests -m tests",
            vec!["tests"],
            vec![],
            vec![],
        ),
        ("--ignore=tests .", vec!["tests"], vec![], vec![]),
        (
            "--ignore=tests tests/test_ok.py::TestCls::test_o",
            vec!["tests"],
            vec![],
            vec!["tests/test_ok.py"],
        ),
        (
            "--ignore=tests -- tests/test_ok.py",
            vec!["tests"],
            vec![],
            vec!["tests/test_ok.py"],
        ),
        (
            "--ignore=-dash -- -dash",
            vec!["-dash"],
            vec![],
            vec!["-dash"],
        ),
        (
            "--pyargs --ignore=tests tests.test_ok::test_o",
            vec!["tests"],
            vec![],
            vec!["tests.test_ok", "tests/test_ok", "tests/test_ok.py"],
        ),
        (
            "--ignore=tests --custom-opt tests",
            vec!["tests"],
            vec![],
            vec!["tests"],
        ),
        (
            "--ignore-glob=* tests/test_ok.py",
            vec![],
            vec!["*"],
            vec!["tests/test_ok.py"],
        ),
    ] {
        let toks = split_addopts_args(addopts);
        let (ign, globs, roots) = extract_addopts_ignore_rules(&toks);
        assert_eq!(ign, exp_ign, "addopts={addopts}");
        assert_eq!(globs, exp_glob, "addopts={addopts}");
        assert_eq!(roots, exp_roots, "addopts={addopts}");
    }

    // `is_pytest_dir_ignored_below` preserves ancestors of nested positional roots (`with_parents`)
    // while keeping sibling files/dirs ignored, including case-insensitively on Windows.
    let nested_cfg = PyrnConfig {
        pytest_ignore: vec!["tests".to_owned(), "tests/sub/deep".to_owned()],
        pytest_addopts_roots: vec!["TESTS/SUB/test_sub.py".to_owned()],
        ..PyrnConfig::default()
    };
    assert!(!nested_cfg.is_pytest_dir_ignored_below_for_platform("tests", None, true));
    assert!(!nested_cfg.is_pytest_dir_ignored_below_for_platform("tests/sub", None, true));
    assert!(nested_cfg.is_pytest_dir_ignored_below_for_platform("tests/other", None, true));
    assert!(nested_cfg.is_pytest_ignored_below_for_platform("tests/test_ok.py", None, true));
    assert!(!nested_cfg.is_pytest_ignored_below_for_platform("tests/sub/test_sub.py", None, true));
    assert!(nested_cfg.is_pytest_dir_ignored_below_for_platform("tests", None, false));

    // `--ignore-glob=tests` / `*s` exempt root `tests`, while `--ignore-glob=tests*` excludes files.
    for (addopts, expect_ok) in [
        ("--ignore-glob=tests tests", true),
        ("--ignore-glob=*s tests", true),
        ("--ignore-glob=tests* tests", false),
        ("--ignore-glob=* tests/test_ok.py", true),
        ("--ignore=tests .", false),
        ("--ignore=tests -k tests", false),
        ("--ignore=tests -n auto", false),
    ] {
        let mut t = InMemoryTree::default();
        t.insert(
            "pytest.ini",
            format!("[pytest]\naddopts = {addopts}\n").into_bytes(),
        );
        t.insert("tests/test_ok.py", b"def test_o(): pass\n".to_vec());
        let selected = plan_python_tests(None, &t, None, &PlanOptions::default()).selected_files;
        assert_eq!(
            selected.contains(&"tests/test_ok.py".to_owned()),
            expect_ok,
            "addopts={addopts}"
        );
    }

    // Single-component `--pyargs` module (`--pyargs --ignore=test_top.py test_top`) adds
    // `test_top.py` so top-level module targets are collected (verified against pytest 9.2.0).
    let mut single_pyargs = InMemoryTree::default();
    single_pyargs.insert(
        "pytest.ini",
        b"[pytest]\naddopts = --pyargs --ignore=test_top.py test_top\n".to_vec(),
    );
    single_pyargs.insert("test_top.py", b"def test_t(): pass\n".to_vec());
    let single_cfg = PyrnConfig::from_tree(&single_pyargs);
    assert_eq!(
        single_cfg.pytest_addopts_roots,
        vec!["test_top", "test_top.py"]
    );
    assert_eq!(
        plan_python_tests(None, &single_pyargs, None, &PlanOptions::default()).selected_files,
        vec!["test_top.py".to_owned()]
    );

    // Dual-platform `--pyargs` extraction never treats backslash-containing names as modules.
    let pyargs_toks = vec!["--pyargs".to_owned(), r"pkg\sub.mod".to_owned()];
    let (_, _, posix_pyargs) = extract_addopts_ignore_rules_for_platform(&pyargs_toks, false);
    assert_eq!(posix_pyargs, vec![r"pkg\sub.mod"]);
    assert!(!posix_pyargs.contains(&r"pkg\sub/mod".to_owned()));
    assert!(!posix_pyargs.contains(&r"pkg\sub/mod.py".to_owned()));
    assert!(!posix_pyargs.contains(&"pkg/sub/mod.py".to_owned()));
    let (_, _, win_pyargs) = extract_addopts_ignore_rules_for_platform(&pyargs_toks, true);
    assert_eq!(win_pyargs, vec!["pkg/sub.mod"]);

    // Partial `GraphConfig` (`project_resolved == false`) with caller-set `pytest_ignore` still
    // inherits `detected_proj.pytest_addopts_roots` when inheriting `detected_proj.pytest_ignore_globs`.
    let mut partial_tree = InMemoryTree::default();
    partial_tree.insert(
        "pytest.ini",
        b"[pytest]\naddopts = --ignore-glob=* tests/test_ok.py\n".to_vec(),
    );
    partial_tree.insert("other/test_other.py", b"def test_o(): pass\n".to_vec());
    partial_tree.insert("tests/test_ok.py", b"def test_ok(): pass\n".to_vec());
    partial_tree.insert("tests/test_skip.py", b"def test_s(): pass\n".to_vec());
    let mut partial_cfg = GraphConfig::default();
    partial_cfg.project.pytest_ignore = vec!["other".to_owned()];
    let partial_graph = DependencyGraph::build(&partial_tree, None, partial_cfg);
    assert_eq!(
        partial_graph.tests_by_file.keys().collect::<Vec<_>>(),
        vec!["tests/test_ok.py"]
    );

    // `args_enable_pyargs` skips option values and stops at `--`; `expand_pyargs_roots_for_platform`
    // supports cross-source `--pyargs` expansion while leaving backslash/slash paths alone.
    assert!(args_enable_pyargs(&split_addopts_args("-q --pyargs tests")));
    assert!(args_enable_pyargs(&split_addopts_args(
        "--ignore foo --pyargs"
    )));
    assert!(!args_enable_pyargs(&split_addopts_args("-k --pyargs")));
    assert!(!args_enable_pyargs(&split_addopts_args(
        "-o addopts=--pyargs"
    )));
    assert!(!args_enable_pyargs(&split_addopts_args("-- --pyargs")));
    let mut posix_roots = vec![
        "test_top".to_owned(),
        "pkg.sub".to_owned(),
        r"pkg\sub.mod".to_owned(),
    ];
    expand_pyargs_roots_for_platform(&mut posix_roots, false);
    assert_eq!(
        posix_roots,
        vec![
            "test_top",
            "pkg.sub",
            r"pkg\sub.mod",
            "test_top.py",
            "pkg/sub",
            "pkg/sub.py",
        ]
    );
    let mut win_roots = vec!["pkg/sub.mod".to_owned(), "test_top".to_owned()];
    expand_pyargs_roots_for_platform(&mut win_roots, true);
    assert_eq!(win_roots, vec!["pkg/sub.mod", "test_top", "test_top.py"]);
}
