use std::collections::{BTreeMap, BTreeSet};

use pyrn_core::{
    ChangedFileSpec, ConfidenceTier, DependencyGraph, EdgeKind, GraphConfig, InMemoryTree,
    PlanOptions, PyrnConfig, TreeSource, is_django_synthetic_deleted_path,
    is_django_synthetic_path_for_tree, plan_python_tests,
};

fn build_standard_django_repo() -> InMemoryTree {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        b"[project]\nname = \"django-std\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    tree.insert(
        "manage.py",
        b"import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'myproj.settings')\n".to_vec(),
    );
    tree.insert("myproj/__init__.py", b"PROJ_VERSION = '1.0'\n".to_vec());
    tree.insert(
        "myproj/settings.py",
        br#"
SECRET_KEY = "dev-secret"
DEBUG = False
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "myapp",
]
API_TIMEOUT_SECONDS = 15
"#
        .to_vec(),
    );
    tree.insert(
        "myproj/wsgi.py",
        br#"
import os
from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "myproj.settings")
application = get_wsgi_application()
"#
        .to_vec(),
    );
    tree.insert("myapp/__init__.py", b"".to_vec());
    tree.insert(
        "myapp/models.py",
        b"from django.db import models\n\nclass Account(models.Model):\n    pass\n".to_vec(),
    );
    tree.insert(
        "myapp/service.py",
        b"from django.conf import settings\n\ndef configured_timeout():\n    return settings.API_TIMEOUT_SECONDS\n"
            .to_vec(),
    );
    tree.insert(
        "myapp/math_pure.py",
        b"def add_ints(a, b):\n    return a + b\n".to_vec(),
    );

    // Direct importer of `myproj.wsgi` (which references `myproj.settings`, setting `matched_any = true`!)
    tree.insert(
        "tests/test_wsgi.py",
        b"import myproj.wsgi\n\ndef test_wsgi_app():\n    assert myproj.wsgi.application is not None\n"
            .to_vec(),
    );
    // `@pytest.mark.django_db` test with zero direct import of `myproj.settings`
    tree.insert(
        "tests/test_models.py",
        b"import pytest\nfrom myapp.models import Account\n\n@pytest.mark.django_db\ndef test_account_model():\n    assert Account is not None\n"
            .to_vec(),
    );
    // Django `client` fixture URL/view test
    tree.insert(
        "tests/test_views.py",
        b"def test_health(client):\n    assert client is not None\n".to_vec(),
    );
    // `@override_settings` test
    tree.insert(
        "tests/test_override.py",
        b"from django.test import override_settings\n\n@override_settings(DEBUG=True)\ndef test_debug_override():\n    assert True\n"
            .to_vec(),
    );
    // `pytest-django` `settings` fixture test
    tree.insert(
        "tests/test_settings_fixture.py",
        b"def test_timeout_fixture(settings):\n    assert settings.API_TIMEOUT_SECONDS > 0\n"
            .to_vec(),
    );
    // Indirect consumer via `myapp/service.py` (`from django.conf import settings`)
    tree.insert(
        "tests/test_service_conf.py",
        b"from myapp.service import configured_timeout\n\ndef test_configured_timeout():\n    assert configured_timeout() == 15\n"
            .to_vec(),
    );
    // Unrelated pure unit test (must NOT get synthetic Django settings edges)
    tree.insert(
        "tests/test_pure_unit.py",
        b"from myapp.math_pure import add_ints\n\ndef test_add_ints():\n    assert add_ints(2, 3) == 5\n"
            .to_vec(),
    );
    // Test file whose filename ends with `_settings.py` (`tests/test_settings.py`) — must NOT be
    // misclassified as a Django settings module!
    tree.insert(
        "tests/test_settings.py",
        b"from myapp.math_pure import add_ints\n\ndef test_unrelated_named_settings():\n    assert add_ints(1, 1) == 2\n"
            .to_vec(),
    );
    tree
}

fn cache_key_map(plan: &pyrn_core::TestPlan) -> BTreeMap<String, String> {
    plan.cache_keys
        .iter()
        .map(|r| (r.nodeid.clone(), r.cache_key.clone()))
        .collect()
}

#[test]
fn standard_myproj_settings_py_selects_django_tests_and_invalidates_cas_when_wsgi_is_tested() {
    let base = build_standard_django_repo();
    let base_plan = plan_python_tests(Some(&base), &base, None, &PlanOptions::default());
    let base_keys = cache_key_map(&base_plan);

    let mut cand = base.clone();
    cand.insert(
        "myproj/settings.py",
        br#"
SECRET_KEY = "dev-secret"
DEBUG = False
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "myapp",
]
API_TIMEOUT_SECONDS = 60
"#
        .to_vec(),
    );

    let plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
    assert_eq!(
        plan.impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "editing myproj/settings.py should resolve cleanly without FullVerified fallback"
    );

    let expected_selected = vec![
        "tests/test_models.py".to_owned(),
        "tests/test_override.py".to_owned(),
        "tests/test_service_conf.py".to_owned(),
        "tests/test_settings_fixture.py".to_owned(),
        "tests/test_views.py".to_owned(),
        "tests/test_wsgi.py".to_owned(),
    ];
    assert_eq!(
        plan.selected_files, expected_selected,
        "editing myproj/settings.py must select all DB, URL, override_settings, settings-fixture, and django.conf consumers while pruning unrelated pure tests"
    );

    let cand_keys = cache_key_map(&plan);
    for impacted_nodeid in [
        "tests/test_models.py::test_account_model",
        "tests/test_views.py::test_health",
        "tests/test_override.py::test_debug_override",
        "tests/test_settings_fixture.py::test_timeout_fixture",
        "tests/test_service_conf.py::test_configured_timeout",
        "tests/test_wsgi.py::test_wsgi_app",
    ] {
        assert_ne!(
            base_keys.get(impacted_nodeid),
            cand_keys.get(impacted_nodeid),
            "CAS cache key for {impacted_nodeid} must change when myproj/settings.py is edited"
        );
    }
    for unaffected_nodeid in [
        "tests/test_pure_unit.py::test_add_ints",
        "tests/test_settings.py::test_unrelated_named_settings",
    ] {
        assert_eq!(
            base_keys.get(unaffected_nodeid),
            cand_keys.get(unaffected_nodeid),
            "CAS cache key for {unaffected_nodeid} must remain stable across unrelated Django settings edits"
        );
    }

    // Comment-only edit in `myproj/settings.py` must skip tests under StrictImpacted and preserve CAS keys.
    let mut comment_cand = base.clone();
    let mut with_comment = base.get("myproj/settings.py").unwrap().to_vec();
    with_comment.extend_from_slice(b"\n# harmless comment\n");
    comment_cand.insert("myproj/settings.py", with_comment);
    let comment_plan = plan_python_tests(Some(&base), &comment_cand, None, &PlanOptions::default());
    assert!(
        comment_plan.selected_files.is_empty(),
        "comment-only edit to myproj/settings.py must select 0 tests: {:?}",
        comment_plan.selected_files
    );
    assert_eq!(base_keys, cache_key_map(&comment_plan));

    // Editing `tests/test_settings.py` (an actual test file!) must only select itself, never all DB tests.
    let mut edit_test_settings = base.clone();
    edit_test_settings.insert(
        "tests/test_settings.py",
        b"from myapp.math_pure import add_ints\n\ndef test_unrelated_named_settings():\n    assert add_ints(2, 2) == 4\n"
            .to_vec(),
    );
    let test_edit_plan = plan_python_tests(
        Some(&base),
        &edit_test_settings,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        test_edit_plan.selected_files,
        vec!["tests/test_settings.py".to_owned()],
        "test file named tests/test_settings.py must not act as a global Django settings hub"
    );
}

#[test]
fn split_settings_package_base_py_and_symmetric_traversal_work_in_tia_and_cas() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"django-split\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nDJANGO_SETTINGS_MODULE = \"myproj.settings.test\"\n"
            .to_vec(),
    );
    base.insert("myproj/__init__.py", b"".to_vec());
    base.insert("myproj/settings/__init__.py", b"".to_vec());
    base.insert(
        "myproj/settings/base.py",
        br#"
from myproj.env_helpers import load_secret

SECRET_KEY = load_secret()
INSTALLED_APPS = ["myapp"]
PAGE_LIMIT = 25

def unused_lazy_helper():
    import myproj.lazy_diag
    return myproj.lazy_diag.STATUS
"#
        .to_vec(),
    );
    base.insert(
        "myproj/settings/test.py",
        b"from .base import *\nPASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']\n"
            .to_vec(),
    );
    base.insert(
        "myproj/env_helpers.py",
        b"def load_secret():\n    return 's1'\n".to_vec(),
    );
    base.insert("myproj/lazy_diag.py", b"STATUS = 'ok'\n".to_vec());
    base.insert(
        "myproj/wsgi.py",
        b"import myproj.settings.test\napp = 'wsgi'\n".to_vec(),
    );
    base.insert(
        "tests/test_wsgi.py",
        b"import myproj.wsgi\ndef test_w(): assert myproj.wsgi.app == 'wsgi'\n".to_vec(),
    );
    base.insert(
        "tests/test_db.py",
        b"import pytest\n@pytest.mark.django_db\ndef test_db_item(): assert True\n".to_vec(),
    );
    base.insert(
        "tests/test_client.py",
        b"def test_endpoint(client): assert client is not None\n".to_vec(),
    );
    base.insert(
        "tests/test_pure.py",
        b"def test_pure(): assert 1 == 1\n".to_vec(),
    );

    let base_plan = plan_python_tests(Some(&base), &base, None, &PlanOptions::default());
    let base_keys = cache_key_map(&base_plan);

    // 1. Editing `myproj/settings/base.py` selects DB + client + wsgi tests and invalidates their CAS keys.
    let mut edit_base = base.clone();
    edit_base.insert(
        "myproj/settings/base.py",
        br#"
from myproj.env_helpers import load_secret

SECRET_KEY = load_secret()
INSTALLED_APPS = ["myapp"]
PAGE_LIMIT = 50

def unused_lazy_helper():
    import myproj.lazy_diag
    return myproj.lazy_diag.STATUS
"#
        .to_vec(),
    );
    let plan_base = plan_python_tests(Some(&base), &edit_base, None, &PlanOptions::default());
    assert_eq!(
        plan_base.selected_files,
        vec![
            "tests/test_client.py".to_owned(),
            "tests/test_db.py".to_owned(),
            "tests/test_wsgi.py".to_owned(),
        ]
    );
    let cand_keys = cache_key_map(&plan_base);
    assert_ne!(
        base_keys["tests/test_db.py::test_db_item"],
        cand_keys["tests/test_db.py::test_db_item"]
    );
    assert_ne!(
        base_keys["tests/test_client.py::test_endpoint"],
        cand_keys["tests/test_client.py::test_endpoint"]
    );
    assert_eq!(
        base_keys["tests/test_pure.py::test_pure"],
        cand_keys["tests/test_pure.py::test_pure"]
    );

    // 2. Editing `myproj/env_helpers.py` (statically imported by `myproj/settings/base.py`) also
    //    propagates across `DjangoSettings` in both TIA and CAS!
    let mut edit_env_helper = base.clone();
    edit_env_helper.insert(
        "myproj/env_helpers.py",
        b"def load_secret():\n    return 's2'\n".to_vec(),
    );
    let plan_helper =
        plan_python_tests(Some(&base), &edit_env_helper, None, &PlanOptions::default());
    assert_eq!(
        plan_helper.selected_files,
        vec![
            "tests/test_client.py".to_owned(),
            "tests/test_db.py".to_owned(),
            "tests/test_wsgi.py".to_owned(),
        ]
    );
    assert_ne!(
        base_keys["tests/test_db.py::test_db_item"],
        cache_key_map(&plan_helper)["tests/test_db.py::test_db_item"]
    );

    // 3. Symmetric `DjangoSettings` rule: editing `myproj/lazy_diag.py` (imported only lazily inside
    //    `unused_lazy_helper` in `myproj/settings/base.py`) only selects direct/static importer
    //    `tests/test_wsgi.py` and does NOT fan out across synthetic `DjangoSettings` edges!
    let mut edit_lazy = base.clone();
    edit_lazy.insert("myproj/lazy_diag.py", b"STATUS = 'changed'\n".to_vec());
    let plan_lazy = plan_python_tests(Some(&base), &edit_lazy, None, &PlanOptions::default());
    assert_eq!(
        plan_lazy.selected_files,
        vec!["tests/test_wsgi.py".to_owned()]
    );
    assert_eq!(
        base_keys["tests/test_db.py::test_db_item"],
        cache_key_map(&plan_lazy)["tests/test_db.py::test_db_item"]
    );
}

#[test]
fn custom_django_settings_module_resolves_module_and_package_init_ancestors() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"django-custom-dsm\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("custom/__init__.py", b"CUSTOM_ROOT = 1\n".to_vec());
    base.insert("custom/sub/__init__.py", b"CUSTOM_SUB = 1\n".to_vec());
    base.insert(
        "custom/sub/cfg_mod.py",
        b"SECRET_KEY = 'k'\nDATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3'}}\nFEATURE_V2 = False\n"
            .to_vec(),
    );
    base.insert(
        "custom/sub/alt_mod.py",
        b"SECRET_KEY = 'alt'\nDATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3'}}\n"
            .to_vec(),
    );
    // `wsgi.py` imports `custom.sub.cfg_mod` so `matched_any = true`!
    base.insert(
        "wsgi.py",
        b"import custom.sub.cfg_mod\napplication = object()\n".to_vec(),
    );
    base.insert(
        "tests/test_wsgi.py",
        b"import wsgi\ndef test_wsgi(): assert wsgi.application is not None\n".to_vec(),
    );
    base.insert(
        "tests/test_models.py",
        b"import pytest\n@pytest.mark.django_db\ndef test_m(): assert True\n".to_vec(),
    );
    base.insert(
        "tests/test_pure.py",
        b"def test_p(): assert True\n".to_vec(),
    );

    // Verify `GraphConfig.django_settings_module` wires `DjangoSettings` edges to both
    // `custom/sub/cfg_mod.py` AND its `package_init_ancestors` (`custom/sub/__init__.py`, `custom/__init__.py`).
    let g_cfg = GraphConfig {
        django_settings_module: "custom.sub.cfg_mod".to_owned(),
        ..GraphConfig::default()
    };
    let graph = DependencyGraph::build(&base, None, g_cfg);
    assert!(graph.is_django_project);
    let settings_hub = "__pyrn_django_hub__:settings";
    let db_deps = graph.forward_deps.get("tests/test_models.py").unwrap();
    assert!(
        db_deps
            .get(settings_hub)
            .is_some_and(|d| d.kinds.contains(&EdgeKind::DjangoSettings)),
        "expected DjangoSettings edge via settings hub, got {:?}",
        db_deps.keys().collect::<Vec<_>>()
    );
    let hub_deps = graph.forward_deps.get(settings_hub).unwrap();
    let trans_deps = graph.transitive_deps("tests/test_models.py");
    assert!(
        trans_deps
            .iter()
            .all(|p| !pyrn_core::is_virtual_hub_node(p)),
        "virtual hub nodes must never leak into transitive_deps: {trans_deps:?}"
    );
    for expected_target in [
        "custom/sub/cfg_mod.py",
        "custom/sub/__init__.py",
        "custom/__init__.py",
    ] {
        assert!(
            hub_deps
                .get(expected_target)
                .is_some_and(|d| d.kinds.contains(&EdgeKind::DjangoSettings)),
            "expected DjangoSettings hub edge to {expected_target}, got {:?}",
            hub_deps.keys().collect::<Vec<_>>()
        );
        assert!(
            trans_deps.contains(expected_target),
            "expected {expected_target} in transitive_deps: {trans_deps:?}"
        );
    }

    // Verify both `PlanOptions.django_settings_module` AND `PlanOptions.env_values["DJANGO_SETTINGS_MODULE"]`.
    let opts_explicit = PlanOptions {
        django_settings_module: "custom.sub.cfg_mod".to_owned(),
        ..PlanOptions::default()
    };
    let mut env_map = BTreeMap::new();
    env_map.insert(
        "DJANGO_SETTINGS_MODULE".to_owned(),
        "custom.sub.cfg_mod".to_owned(),
    );
    let opts_env = PlanOptions {
        env_values: env_map,
        ..PlanOptions::default()
    };

    let mut edit_cfg = base.clone();
    edit_cfg.insert(
        "custom/sub/cfg_mod.py",
        b"SECRET_KEY = 'k'\nDATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3'}}\nFEATURE_V2 = True\n"
            .to_vec(),
    );
    let mut edit_ancestor_init = base.clone();
    edit_ancestor_init.insert("custom/__init__.py", b"CUSTOM_ROOT = 2\n".to_vec());

    for opts in [&opts_explicit, &opts_env] {
        let base_plan = plan_python_tests(Some(&base), &base, None, opts);
        let base_keys = cache_key_map(&base_plan);

        let plan_cfg = plan_python_tests(Some(&base), &edit_cfg, None, opts);
        assert_eq!(
            plan_cfg.selected_files,
            vec![
                "tests/test_models.py".to_owned(),
                "tests/test_wsgi.py".to_owned(),
            ]
        );
        assert_ne!(
            base_keys["tests/test_models.py::test_m"],
            cache_key_map(&plan_cfg)["tests/test_models.py::test_m"]
        );
        assert_eq!(
            base_keys["tests/test_pure.py::test_p"],
            cache_key_map(&plan_cfg)["tests/test_pure.py::test_p"]
        );

        let plan_init = plan_python_tests(Some(&base), &edit_ancestor_init, None, opts);
        assert_eq!(
            plan_init.selected_files,
            vec![
                "tests/test_models.py".to_owned(),
                "tests/test_wsgi.py".to_owned(),
            ]
        );
        assert_ne!(
            base_keys["tests/test_models.py::test_m"],
            cache_key_map(&plan_init)["tests/test_models.py::test_m"]
        );
    }

    // Switching `DJANGO_SETTINGS_MODULE` changes `env_fingerprint` and invalidates CAS keys.
    let opts_alt = PlanOptions {
        django_settings_module: "custom.sub.alt_mod".to_owned(),
        ..PlanOptions::default()
    };
    let plan_a = plan_python_tests(Some(&base), &base, None, &opts_explicit);
    let plan_b = plan_python_tests(Some(&base), &base, None, &opts_alt);
    assert_ne!(plan_a.env_fingerprint, plan_b.env_fingerprint);
    assert_ne!(
        cache_key_map(&plan_a)["tests/test_models.py::test_m"],
        cache_key_map(&plan_b)["tests/test_models.py::test_m"]
    );
}

#[test]
fn pytest_config_files_parse_django_settings_module_across_ini_and_toml_sources() {
    let config_cases: &[(&str, &[u8])] = &[
        (
            "pytest.ini",
            b"[pytest]\ntestpaths = tests\nDJANGO_SETTINGS_MODULE = custom_cfg.runtime  # inline comment\n",
        ),
        (
            "pyproject.toml",
            b"[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nDJANGO_SETTINGS_MODULE = \"custom_cfg.runtime\"\n",
        ),
        (
            "pytest.toml",
            b"[pytest]\ntestpaths = [\"tests\"]\nDJANGO_SETTINGS_MODULE = \"custom_cfg.runtime\"\n",
        ),
        (
            "tox.ini",
            b"[pytest]\ntestpaths = tests\naddopts = -q --ds=custom_cfg.runtime\n",
        ),
        (
            "setup.cfg",
            b"[tool:pytest]\ntestpaths = tests\nenv =\n    D:DJANGO_SETTINGS_MODULE=custom_cfg.runtime\n",
        ),
    ];

    for &(cfg_name, cfg_bytes) in config_cases {
        let mut base = InMemoryTree::default();
        base.insert(cfg_name, cfg_bytes.to_vec());
        base.insert("custom_cfg/__init__.py", b"".to_vec());
        base.insert("custom_cfg/runtime.py", b"TIMEOUT = 10\n".to_vec());
        base.insert(
            "wsgi.py",
            b"import custom_cfg.runtime\napp = object()\n".to_vec(),
        );
        base.insert(
            "tests/test_wsgi.py",
            b"import wsgi\ndef test_w(): assert wsgi.app is not None\n".to_vec(),
        );
        base.insert(
            "tests/test_db.py",
            b"def test_uses_db(transactional_db): assert transactional_db is not None\n".to_vec(),
        );

        let parsed_cfg = PyrnConfig::from_tree(&base);
        assert_eq!(
            parsed_cfg.django_settings_module.as_deref(),
            Some("custom_cfg.runtime"),
            "failed to parse DJANGO_SETTINGS_MODULE from {cfg_name}"
        );

        // Verify `DependencyGraph::build(..., GraphConfig::default())` also promotes and hashes it.
        let default_graph = DependencyGraph::build(&base, None, GraphConfig::default());
        assert!(
            default_graph.is_django_project,
            "{cfg_name} should mark graph as Django project"
        );
        assert_eq!(
            default_graph.config.django_settings_module,
            "custom_cfg.runtime"
        );

        let mut cand = base.clone();
        cand.insert("custom_cfg/runtime.py", b"TIMEOUT = 99\n".to_vec());

        let base_plan = plan_python_tests(Some(&base), &base, None, &PlanOptions::default());
        let cand_plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
        assert_eq!(
            cand_plan.selected_files,
            vec![
                "tests/test_db.py".to_owned(),
                "tests/test_wsgi.py".to_owned(),
            ],
            "{cfg_name}: editing custom_cfg/runtime.py must select transactional_db test"
        );
        assert_ne!(
            cache_key_map(&base_plan)["tests/test_db.py::test_uses_db"],
            cache_key_map(&cand_plan)["tests/test_db.py::test_uses_db"],
            "{cfg_name}: editing custom_cfg/runtime.py must invalidate CAS key"
        );
    }
}

#[test]
fn django_settings_deletion_and_synthetic_path_helpers_cover_all_layouts_and_custom_dsm() {
    let tree_paths = vec![
        "manage.py".to_owned(),
        "myproj/settings.py".to_owned(),
        "tests/test_models.py".to_owned(),
    ];
    for synthetic in [
        "settings.py",
        "myproj/settings.py",
        "local_settings.py",
        "myproj/test_settings.py",
        "settings/base.py",
        "myproj/settings/base.py",
        "conf/settings.py",
        "myproj/conf/base.py",
    ] {
        assert!(
            is_django_synthetic_deleted_path(synthetic),
            "expected is_django_synthetic_deleted_path({synthetic}) == true"
        );
        assert!(
            is_django_synthetic_path_for_tree(synthetic, &tree_paths),
            "expected is_django_synthetic_path_for_tree({synthetic}) == true"
        );
    }
    for non_synthetic in ["myproj/service.py", "myproj/settings.json", "README.md"] {
        assert!(
            !is_django_synthetic_deleted_path(non_synthetic),
            "expected is_django_synthetic_deleted_path({non_synthetic}) == false"
        );
    }

    // Verify deletion recovery under `unknown_path_policy = "mapped_only"` AND under default
    // `unknown_path_policy = "full"` when `wsgi.py` still imports the deleted settings file
    // (`del_matched_any = true`).
    for mapped_only in [false, true] {
        let mut base = InMemoryTree::default();
        if mapped_only {
            base.insert(
                ".pyrn.toml",
                b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
            );
        }
        base.insert(
            "pytest.ini",
            b"[pytest]\ntestpaths = tests\nDJANGO_SETTINGS_MODULE = custom.cfg_mod\n".to_vec(),
        );
        base.insert("settings.py", b"ROOT_S = 1\n".to_vec());
        base.insert("local_settings.py", b"LOCAL_S = 1\n".to_vec());
        base.insert("myproj/__init__.py", b"".to_vec());
        base.insert("myproj/settings.py", b"PROJ_S = 1\n".to_vec());
        base.insert("myproj/settings/base.py", b"BASE_S = 1\n".to_vec());
        base.insert("custom/__init__.py", b"".to_vec());
        base.insert("custom/cfg_mod.py", b"CUSTOM_S = 1\n".to_vec());
        base.insert(
            "myproj/wsgi.py",
            b"import myproj.settings\nimport custom.cfg_mod\n".to_vec(),
        );
        base.insert(
            "myapp/service.py",
            b"from django.conf import settings\ndef read_s(): return settings.DEBUG\n".to_vec(),
        );
        base.insert(
            "tests/test_wsgi.py",
            b"import myproj.wsgi\ndef test_w(): assert myproj.wsgi is not None\n".to_vec(),
        );
        base.insert(
            "tests/test_models.py",
            b"import pytest\n@pytest.mark.django_db\ndef test_m(): assert True\n".to_vec(),
        );
        base.insert(
            "tests/test_client.py",
            b"def test_c(client): assert client is not None\n".to_vec(),
        );
        base.insert(
            "tests/test_service.py",
            b"from myapp.service import read_s\ndef test_s(): assert read_s() is not None\n"
                .to_vec(),
        );
        base.insert(
            "tests/test_pure.py",
            b"def test_p(): assert True\n".to_vec(),
        );

        for deleted_path in [
            "settings.py",
            "local_settings.py",
            "myproj/settings.py",
            "myproj/settings/base.py",
            "custom/cfg_mod.py",
        ] {
            let mut cand = base.clone();
            cand.remove(deleted_path);
            let plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
            assert_eq!(
                plan.impact.effective_tier,
                ConfidenceTier::StrictImpacted,
                "mapped_only={mapped_only} deleting {deleted_path} should match Django dependents cleanly"
            );
            let selected: BTreeSet<&str> = plan.selected_files.iter().map(String::as_str).collect();
            for must_select in [
                "tests/test_models.py",
                "tests/test_client.py",
                "tests/test_service.py",
            ] {
                assert!(
                    selected.contains(must_select),
                    "mapped_only={mapped_only} deleting {deleted_path} must select {must_select}, got {selected:?}"
                );
            }
            assert!(
                !selected.contains("tests/test_pure.py"),
                "mapped_only={mapped_only} deleting {deleted_path} must not select unrelated pure test"
            );
            let db_reasons = &plan
                .impact
                .impacted
                .iter()
                .find(|i| i.test_file == "tests/test_models.py")
                .unwrap()
                .reasons;
            assert!(
                db_reasons
                    .iter()
                    .any(|r| r == &format!("django_conf_deleted:{deleted_path}")),
                "expected django_conf_deleted:{deleted_path}, got {db_reasons:?}"
            );
        }
    }

    // Explicit `ChangedFileSpec::deleted` without `base_tree` (as used by `pyrn plan --changed`)
    // when `trusted_is_django_project` is derived from `is_django_synthetic_path_for_tree`.
    let mut post_delete = InMemoryTree::default();
    post_delete.insert(
        "tests/test_db_only.py",
        b"def test_db_fixture(db): assert db is not None\n".to_vec(),
    );
    let del_spec = ChangedFileSpec::deleted("myproj/settings.py");
    let trusted = is_django_synthetic_path_for_tree(&del_spec.path, post_delete.paths());
    assert!(trusted);
    let explicit_opts = PlanOptions {
        explicit_changed: Some(vec![del_spec]),
        trusted_is_django_project: trusted,
        ..PlanOptions::default()
    };
    let explicit_plan = plan_python_tests(None, &post_delete, None, &explicit_opts);
    assert_eq!(
        explicit_plan.selected_files,
        vec!["tests/test_db_only.py".to_owned()]
    );
}

#[cfg(feature = "cache")]
#[test]
fn cas_test_cache_never_serves_stale_hit_after_django_settings_edit() {
    use pyrn_core::{CachedTestEntry, CasTestCache, SlotRole};

    let mut cache = CasTestCache::open_in_memory().expect("open in-memory cas");

    let base = build_standard_django_repo();
    let base_plan = plan_python_tests(Some(&base), &base, None, &PlanOptions::default());

    let entries: Vec<CachedTestEntry> = base_plan
        .cache_keys
        .iter()
        .map(|rec| CachedTestEntry {
            cache_key: rec.cache_key.clone(),
            role: SlotRole::Agent,
            project_fp: base_plan.project_fingerprint.clone(),
            env_fingerprint: base_plan.env_fingerprint.clone(),
            nodeid: rec.nodeid.clone(),
            outcome: "passed".to_owned(),
            duration_ms: 5.0,
            commit_sha: "deadbeef".to_owned(),
            witness_128b: String::new(),
            confidence_tier: ConfidenceTier::StrictImpacted.as_str().to_owned(),
            created_at_epoch_s: 1_700_000_000,
            hit_count: 0,
        })
        .collect();
    cache.put_batch(&entries).expect("seed cas");

    let mut cand = base.clone();
    cand.insert(
        "myproj/settings.py",
        br#"
SECRET_KEY = "dev-secret"
DEBUG = True
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "myapp",
]
API_TIMEOUT_SECONDS = 15
"#
        .to_vec(),
    );
    let cand_plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
    let cand_keys: Vec<String> = cand_plan
        .cache_keys
        .iter()
        .map(|r| r.cache_key.clone())
        .collect();
    let hits = cache
        .lookup_passing_hits(
            SlotRole::Agent,
            &cand_plan.project_fingerprint,
            &cand_plan.env_fingerprint,
            &cand_keys,
            false,
        )
        .expect("lookup cas");

    let key_by_nodeid = cache_key_map(&cand_plan);
    for must_miss in [
        "tests/test_models.py::test_account_model",
        "tests/test_views.py::test_health",
        "tests/test_override.py::test_debug_override",
        "tests/test_settings_fixture.py::test_timeout_fixture",
        "tests/test_service_conf.py::test_configured_timeout",
        "tests/test_wsgi.py::test_wsgi_app",
    ] {
        assert!(
            !hits.contains_key(&key_by_nodeid[must_miss]),
            "CasTestCache must NOT return stale passing hit for {must_miss} after myproj/settings.py edit"
        );
    }
    assert!(
        hits.contains_key(&key_by_nodeid["tests/test_pure_unit.py::test_add_ints"]),
        "unrelated pure unit test should still hit CAS cache"
    );
}
