//! Regression tests for `--ignore` and `--ignore-glob` extracted from pytest config `addopts`
//! (native pytest 9 `[tool.pytest]` / `pytest.toml`, `[tool.pytest.ini_options]`, `pytest.ini`,
//! `tox.ini`, `setup.cfg`) across `PyrnConfig`, `DependencyGraph`, and `plan_python_tests` (#195).

use pyrn_core::config::{extract_ignores_from_args, extract_toml_addopts_args, split_addopts_args};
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
            "[pytest]\naddopts =\n    --ignore=./docs_b/\n    --ignore extra_b\n    --ignore-glob=sub\\*.py\n",
            vec!["docs_b", "extra_b"],
            vec!["sub/*.py"],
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
    // `-k` / `-m` values are skipped; `--` stops parsing; duplicates and Windows paths normalize.
    let raw = "--cov --ignore '' --ignore=\"./docs_src/\" --ignore=docs_src\\ -k --ignore=fake -m --ignore-glob=*.py --ignore --strict-markers --ignore-glob=./gen/*.py -- --ignore=after_sep";
    let tokens = split_addopts_args(raw);
    let (ign, globs) = extract_ignores_from_args(&tokens);
    assert_eq!(ign, vec!["docs_src"]);
    assert_eq!(globs, vec!["gen/*.py"]);

    // `--ignore` followed directly by `--` stops option scanning cleanly.
    let stop_tokens: Vec<String> = ["--ignore", "--", "--ignore=never"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(extract_ignores_from_args(&stop_tokens), (vec![], vec![]));

    // Empty and dot-only ignores are skipped; `extract_toml_addopts_args` ignores non-string/array.
    let empty_tokens: Vec<String> = ["--ignore=", "--ignore=.", "--ignore-glob=", "--ignore"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(extract_ignores_from_args(&empty_tokens), (vec![], vec![]));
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
    assert!(!cfg.is_pytest_ignored_below("docs_src/test_top.py", Some("docs_src")));
    assert!(cfg.is_pytest_ignored_below("docs_src/sub", Some("docs_src")));
    assert!(cfg.is_pytest_ignored_below("docs_src/sub/test_sub.py", Some("docs_src")));
    assert!(cfg.is_pytest_ignored_below("docs_src/test_man.py", Some("docs_src")));
    assert!(!cfg.is_pytest_ignored_below("docs_src/sub/test_sub.py", Some("docs_src/sub")));
}
