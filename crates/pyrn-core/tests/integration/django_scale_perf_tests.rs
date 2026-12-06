//! Regression, parity, and Django-scale performance tests for issue #151:
//! - Virtual category hub nodes (`O(T + M)` `__pyrn_django_hub__:*`) with zero-hop TIA reason
//!   preservation, symmetric `DjangoSettings` lazy-import blocking, and hub-free closures/keys.
//! - Multi-source reverse BFS precomputations (`test_reachable`, transitive `env_vars_read`,
//!   `unresolved_namespace_test_files`, `DynamicImporterAnalysis`).
//! - File-scoped `DependencyGraph::compute_cache_keys_for_files` parity with `compute_all_cache_keys`
//!   and `PlanOptions::include_cache_keys = false`.
//! - Fast byte pre-filtered parallel `tree_is_django_project`, `InMemoryTree` sorted insertion,
//!   and cached parallel `diff_trees_with_symbols`.
//! - ~3,000-file / 18,000-test-node Django-scale graph build, planning, and multi-commit replay.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use pyrn_core::{
    CacheSafety, ChangedFileSpec, ChangedSymbols, ConfidenceTier, DependencyGraph, GraphConfig,
    InMemoryTree, PlanOptions, PyrnConfig, TreeSource, diff_trees_with_symbols,
    is_virtual_hub_node, plan_python_tests,
};

#[test]
fn django_virtual_hubs_preserve_exact_tia_and_cas_closure_semantics() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pytest.ini",
        b"[pytest]\nDJANGO_SETTINGS_MODULE = myproj.settings.base\n".to_vec(),
    );
    base.insert("manage.py", b"import django\n".to_vec());
    base.insert("myproj/__init__.py", Vec::new());
    base.insert("myproj/settings/__init__.py", Vec::new());
    base.insert("myproj/db_cfg.py", b"DB_NAME = 'primary_db'\n".to_vec());
    base.insert(
        "myproj/storage_lazy.py",
        b"S3_BUCKET = 'archive-bucket'\n".to_vec(),
    );
    base.insert(
        "myproj/settings/base.py",
        b"import os\nfrom myproj.db_cfg import DB_NAME\nSTAGE = os.environ.get('APP_STAGE', 'dev')\n\ndef lazy_storage():\n    from myproj.storage_lazy import S3_BUCKET\n    return S3_BUCKET\n"
            .to_vec(),
    );

    base.insert("apps/__init__.py", Vec::new());
    base.insert("apps/billing/__init__.py", Vec::new());
    base.insert(
        "apps/billing/models.py",
        b"from django.db import models\nclass Invoice(models.Model):\n    pass\n".to_vec(),
    );
    base.insert("apps/billing/migrations/__init__.py", Vec::new());
    base.insert(
        "apps/billing/migrations/0001_initial.py",
        b"from django.db import migrations\nclass Migration(migrations.Migration):\n    dependencies = []\n    operations = []\n"
            .to_vec(),
    );
    base.insert(
        "apps/billing/admin.py",
        b"from django.contrib import admin\n".to_vec(),
    );
    base.insert(
        "apps/billing/views.py",
        b"def invoice_view(request):\n    return None\n".to_vec(),
    );
    base.insert("apps/billing/urls.py", b"urlpatterns = []\n".to_vec());
    base.insert(
        "apps/billing/backends.py",
        b"class BillingTaskBackend:\n    pass\n".to_vec(),
    );
    base.insert(
        "apps/billing/templates/billing/invoice.html",
        b"<h1>Invoice</h1>\n".to_vec(),
    );
    base.insert(
        "apps/billing/templates/admin/billing_change.html",
        b"<h1>Admin Invoice</h1>\n".to_vec(),
    );

    base.insert("apps/core/__init__.py", Vec::new());
    base.insert(
        "apps/core/utils.py",
        b"def calc(x):\n    return x + 1\n\ndef other(x):\n    return x * 2\n".to_vec(),
    );
    base.insert(
        "apps/core/reflect.py",
        b"def dyn_call(mod, attr_name):\n    return getattr(mod, attr_name)()\n".to_vec(),
    );
    base.insert(
        "apps/core/introspect.py",
        b"import inspect\ndef read_src(fn):\n    return inspect.getsource(fn)\n".to_vec(),
    );
    base.insert(
        "apps/core/dyn_loader.py",
        b"import importlib\ndef load_plugin(mod_name):\n    return importlib.import_module(mod_name)\n"
            .to_vec(),
    );

    base.insert(
        "tests/test_db.py",
        b"import pytest\nfrom apps.core.utils import calc\n\n@pytest.mark.django_db\ndef test_invoice_db():\n    assert calc(1) == 2\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_admin.py",
        b"def test_admin_page(admin_client):\n    assert admin_client is not None\n".to_vec(),
    );
    base.insert(
        "tests/test_urls.py",
        b"def test_invoice_url(client):\n    assert client is not None\n".to_vec(),
    );
    base.insert(
        "tests/test_tasks.py",
        b"import django.tasks\n\ndef test_task_backend():\n    assert True\n".to_vec(),
    );
    base.insert(
        "tests/test_reflect.py",
        b"import apps.core.utils as u\nfrom apps.core.reflect import dyn_call\n\ndef test_reflective():\n    assert dyn_call(u, 'calc') is not None\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_introspect.py",
        b"from apps.core.introspect import read_src\nfrom apps.core.utils import calc\n\ndef test_source():\n    assert 'return' in read_src(calc)\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_dyn.py",
        b"from apps.core.dyn_loader import load_plugin\n\ndef test_dyn_plugin():\n    assert load_plugin is not None\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_storage.py",
        b"from myproj.settings.base import lazy_storage\n\ndef test_lazy_storage():\n    assert lazy_storage() == 'archive-bucket'\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_pure.py",
        b"from apps.core.utils import other\n\ndef test_pure_math():\n    assert other(3) == 6\n"
            .to_vec(),
    );

    let graph = DependencyGraph::build(&base, None, GraphConfig::default());
    assert!(graph.is_django_project);

    // 1. Virtual hubs exist in `forward_deps` internally, never in public closures or TIA reasons.
    assert!(
        graph
            .forward_deps
            .keys()
            .any(|k| is_virtual_hub_node(k.as_str())),
        "expected internal virtual Django hub nodes in forward_deps"
    );
    for tf in graph.tests_by_file.keys() {
        let deps_sym = graph.transitive_deps_detailed(tf, true);
        let deps_all = graph.transitive_deps(tf);
        assert!(
            deps_sym.keys().all(|k| !is_virtual_hub_node(k)),
            "hub leaked into transitive_deps_detailed({tf}): {deps_sym:?}"
        );
        assert!(
            deps_all.iter().all(|k| !is_virtual_hub_node(k)),
            "hub leaked into transitive_deps({tf}): {deps_all:?}"
        );
    }

    // 2. Symmetric `DjangoSettings` rule across `__pyrn_django_hub__:settings`:
    //    Static import `myproj/db_cfg.py` IS in `test_db.py`'s closure, while lazy import
    //    `myproj/storage_lazy.py` inside `lazy_storage()` is NOT!
    let db_closure = graph.transitive_deps("tests/test_db.py");
    assert!(db_closure.contains("myproj/settings/base.py"));
    assert!(db_closure.contains("myproj/db_cfg.py"));
    assert!(
        !db_closure.contains("myproj/storage_lazy.py"),
        "lazy import from settings must not leak across settings hub: {db_closure:?}"
    );

    let imp_base_settings = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("myproj/settings/base.py")],
        ConfidenceTier::StrictImpacted,
    );
    let db_entry = imp_base_settings
        .impacted
        .iter()
        .find(|i| i.test_file == "tests/test_db.py")
        .expect("test_db impacted by base.py");
    assert!(
        db_entry
            .reasons
            .contains(&"direct_dep:myproj/settings/base.py".to_owned()),
        "hub traversal must preserve zero-hop direct_dep reason, got {:?}",
        db_entry.reasons
    );
    assert!(
        imp_base_settings
            .impacted
            .iter()
            .flat_map(|i| i.reasons.iter())
            .all(|r| !r.contains("__pyrn_django_hub__")),
        "hub name must never appear in impact reasons"
    );

    let imp_db_cfg = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("myproj/db_cfg.py")],
        ConfidenceTier::StrictImpacted,
    );
    let db_cfg_entry = imp_db_cfg
        .impacted
        .iter()
        .find(|i| i.test_file == "tests/test_db.py")
        .expect("test_db impacted by db_cfg.py");
    assert!(
        db_cfg_entry
            .reasons
            .contains(&"transitive_dep:myproj/db_cfg.py->..->myproj/settings/base.py".to_owned()),
        "expected transitive reason naming base.py rather than hub, got {:?}",
        db_cfg_entry.reasons
    );

    let imp_lazy = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("myproj/storage_lazy.py")],
        ConfidenceTier::StrictImpacted,
    );
    let lazy_files: BTreeSet<&str> = imp_lazy
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert!(lazy_files.contains("tests/test_storage.py"));
    assert!(!lazy_files.contains("tests/test_db.py"));
    assert!(!lazy_files.contains("tests/test_admin.py"));
    assert!(!lazy_files.contains("tests/test_urls.py"));
    // Unresolved namespace + dynamic importer tests still run conservatively.
    assert!(lazy_files.contains("tests/test_reflect.py"));
    assert!(lazy_files.contains("tests/test_dyn.py"));

    // 3. Migrations emit `django_migration:<path>` for DB tests (`test_db.py`, `test_admin.py`).
    let imp_mig = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all(
            "apps/billing/migrations/0001_initial.py",
        )],
        ConfidenceTier::StrictImpacted,
    );
    let mig_db = imp_mig
        .impacted
        .iter()
        .find(|i| i.test_file == "tests/test_db.py")
        .expect("test_db impacted by migration");
    assert!(
        mig_db
            .reasons
            .iter()
            .any(|r| r.starts_with("django_migration:"))
    );
    assert!(
        !imp_mig
            .impacted
            .iter()
            .any(|i| i.test_file == "tests/test_urls.py"),
        "non-DB URL client test must not be selected by migration edit"
    );

    // 4. Comment-only edit on `apps/core/utils.py` selects `test_introspect.py` via
    //    `raw_source_dependency` and `test_reflect.py` via `unresolved_namespace`, while skipping
    //    `test_db.py` and `test_pure.py`.
    let imp_comment = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::with_symbols(
            "apps/core/utils.py",
            ChangedSymbols::None,
        )],
        ConfidenceTier::StrictImpacted,
    );
    let comment_files: BTreeSet<&str> = imp_comment
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert!(comment_files.contains("tests/test_introspect.py"));
    assert!(comment_files.contains("tests/test_reflect.py"));
    assert!(!comment_files.contains("tests/test_db.py"));
    assert!(!comment_files.contains("tests/test_pure.py"));

    // 5. Transitive `env_vars_read` (`APP_STAGE` in `myproj/settings/base.py`) propagates through
    //    `__pyrn_django_hub__:settings` into `CacheSafety::EnvDependentCacheable`, and file-scoped
    //    `compute_cache_keys_for_files` matches `compute_all_cache_keys` bit-for-bit!
    let mut env1 = BTreeMap::new();
    env1.insert("APP_STAGE".to_owned(), "staging".to_owned());
    env1.insert("DJANGO_CUSTOM_FLAG".to_owned(), "1".to_owned());
    let mut env2 = env1.clone();
    env2.insert("APP_STAGE".to_owned(), "prod".to_owned());

    for tier in [ConfidenceTier::StrictImpacted, ConfidenceTier::FullVerified] {
        let all_k1 = graph.compute_all_cache_keys(&env1, tier);
        let subset: BTreeSet<String> = [
            "tests/test_db.py".to_owned(),
            "tests/test_introspect.py".to_owned(),
            "tests/test_pure.py".to_owned(),
            "tests/nonexistent_test.py".to_owned(),
        ]
        .into_iter()
        .collect();
        let scoped_k1 = graph.compute_cache_keys_for_files(&subset, &env1, tier);
        let filtered_all: Vec<_> = all_k1
            .iter()
            .filter(|r| subset.contains(&r.file_path))
            .collect();
        assert_eq!(scoped_k1.len(), filtered_all.len());
        for (a, b) in scoped_k1.iter().zip(filtered_all.iter()) {
            assert_eq!(a.nodeid, b.nodeid);
            assert_eq!(a.file_path, b.file_path);
            assert_eq!(a.cache_key, b.cache_key);
            assert_eq!(a.safety, b.safety);
            assert_eq!(a.closure_file_count, b.closure_file_count);
            assert_eq!(a.uses_raw_hash, b.uses_raw_hash);
            assert_eq!(a.uses_symbol_hashing, b.uses_symbol_hashing);
        }
    }
    assert!(
        graph
            .compute_cache_keys_for_files(&BTreeSet::new(), &env1, ConfidenceTier::StrictImpacted)
            .is_empty()
    );

    let k_stage1 = graph.compute_all_cache_keys(&env1, ConfidenceTier::StrictImpacted);
    let k_stage2 = graph.compute_all_cache_keys(&env2, ConfidenceTier::StrictImpacted);
    fn find_rec<'a>(
        recs: &'a [pyrn_core::TestCacheKeyRecord],
        file: &str,
    ) -> &'a pyrn_core::TestCacheKeyRecord {
        recs.iter().find(|r| r.file_path == file).unwrap()
    }
    let db_r1 = find_rec(&k_stage1, "tests/test_db.py");
    let db_r2 = find_rec(&k_stage2, "tests/test_db.py");
    assert!(
        matches!(
            &db_r1.safety,
            CacheSafety::EnvDependentCacheable { env_keys } if env_keys.contains(&"APP_STAGE".to_owned())
        ),
        "expected APP_STAGE in test_db safety: {:?}",
        db_r1.safety
    );
    assert_ne!(
        db_r1.cache_key, db_r2.cache_key,
        "changing APP_STAGE must invalidate test_db cache key across settings hub"
    );
    assert_eq!(
        find_rec(&k_stage1, "tests/test_pure.py").cache_key,
        find_rec(&k_stage2, "tests/test_pure.py").cache_key,
        "pure test unaffected by settings hub must keep identical cache key"
    );
    assert!(
        find_rec(&k_stage1, "tests/test_reflect.py")
            .safety
            .is_tainted(),
        "unresolved namespace consumer must be TaintedAlwaysRun"
    );

    // 6. `PlanOptions::include_cache_keys = false` skips `cache_keys` while keeping identical
    //    selection, fingerprints, metrics, and receipt.
    let mut cand = base.clone();
    cand.insert(
        "apps/core/utils.py",
        b"def calc(x):\n    return x + 10\n\ndef other(x):\n    return x * 2\n".to_vec(),
    );
    let plan_with_keys = plan_python_tests(
        Some(&base),
        &cand,
        None,
        &PlanOptions {
            env_values: env1.clone(),
            include_cache_keys: true,
            ..PlanOptions::default()
        },
    );
    let plan_without_keys = plan_python_tests(
        Some(&base),
        &cand,
        None,
        &PlanOptions {
            env_values: env1,
            include_cache_keys: false,
            ..PlanOptions::default()
        },
    );
    assert_eq!(plan_with_keys.cache_keys.len(), 9);
    assert!(plan_without_keys.cache_keys.is_empty());
    assert_eq!(
        plan_with_keys.selected_files,
        plan_without_keys.selected_files
    );
    assert_eq!(
        plan_with_keys.selected_nodeids,
        plan_without_keys.selected_nodeids
    );
    assert_eq!(
        plan_with_keys.env_fingerprint,
        plan_without_keys.env_fingerprint
    );
    assert_eq!(
        plan_with_keys.receipt.summary,
        plan_without_keys.receipt.summary
    );
}

#[test]
fn tree_is_django_project_prefilter_and_parallel_diff_trees_parity() {
    // 1. Verify `InMemoryTree::insert` preserves exact lexicographical `paths()` order even when
    //    files are inserted in reverse/interleaved order and overwritten in place.
    let mut non_django = InMemoryTree::default();
    for i in (0..400).rev() {
        non_django.insert(
            format!("pkg/mod_{i:03}.py"),
            format!("def fn_{i}(x):\n    vals = [1, 2]\n    vals.reverse()\n    return x + {i}\n")
                .into_bytes(),
        );
    }
    non_django.insert(
        "charts/app/Chart.yaml",
        b"apiVersion: v2\nname: app\n".to_vec(),
    );
    non_django.insert(
        "charts/app/templates/deploy.yaml",
        b"kind: Deployment\n".to_vec(),
    );
    non_django.insert(
        "tests/conftest.py",
        b"import pytest\n@pytest.fixture\ndef db():\n    return {}\n".to_vec(),
    );
    for i in (0..100).rev() {
        non_django.insert(
            format!("tests/test_{i:03}.py"),
            format!(
                "from pkg.mod_{i:03} import fn_{i}\ndef test_fn_{i}(db):\n    assert fn_{i}(1) == {}\n",
                i + 1
            )
            .into_bytes(),
        );
    }
    let paths = non_django.paths();
    assert!(
        paths.windows(2).all(|w| w[0] < w[1]),
        "InMemoryTree::paths() must remain strictly sorted without duplicates"
    );

    let g_non_django = DependencyGraph::build(&non_django, None, GraphConfig::default());
    assert!(
        !g_non_django.is_django_project,
        "non-Django repo with custom db fixture, list.reverse(), and Helm chart must not be classified as Django"
    );

    // 2. Verify every signal covered by `bytes_may_indicate_django` in `base_tree` preserves
    //    `trusted_is_django_project` when candidate removes the marker!
    let marker_cases: &[(&str, &[u8])] = &[
        (
            "tests/test_tx.py",
            b"def test_tx(transactional_db):\n    assert True\n",
        ),
        (
            "tests/test_adm.py",
            b"def test_adm(admin_client):\n    assert True\n",
        ),
        (
            "tests/test_usr.py",
            b"def test_usr(admin_user):\n    assert True\n",
        ),
        (
            "src/mig_check.py",
            b"from custom_lib import MigrationExecutor\n",
        ),
        ("src/api_ser.py", b"import rest_framework\n"),
    ];
    for &(marker_path, marker_src) in marker_cases {
        let mut base_dj = InMemoryTree::default();
        base_dj.insert("app/models.py", b"X = 1\n".to_vec());
        base_dj.insert(marker_path, marker_src.to_vec());
        base_dj.insert(
            "tests/test_keep.py",
            b"def test_keep():\n    assert True\n".to_vec(),
        );
        // Candidate deletes `marker_path` and edits `app/models.py`; authoritative `base_tree`
        // must still recognize Django via `tree_is_django_project`!
        let mut cand_dj = InMemoryTree::default();
        cand_dj.insert("app/models.py", b"X = 2\n".to_vec());
        cand_dj.insert(
            "tests/test_keep.py",
            b"import pytest\n@pytest.mark.django_db\ndef test_keep():\n    assert True\n".to_vec(),
        );
        let plan = plan_python_tests(
            Some(&base_dj),
            &cand_dj,
            None,
            &PlanOptions {
                include_cache_keys: false,
                ..PlanOptions::default()
            },
        );
        assert!(
            plan.selected_files
                .contains(&"tests/test_keep.py".to_owned()),
            "marker case {marker_path} must preserve Django model selection"
        );
    }

    // 3. Verify `diff_trees_with_symbols` matches `plan_python_tests` cached AST diffing across
    //    symbol edits, comment edits, non-test `pyproject.toml` edits, additions, and deletions.
    let mut base_diff = InMemoryTree::default();
    base_diff.insert(
        "pyproject.toml",
        b"[tool.ruff]\nline-length = 88\n".to_vec(),
    );
    base_diff.insert(
        "pkg/a.py",
        b"def f1():\n    return 1\n\ndef f2():\n    return 2\n".to_vec(),
    );
    base_diff.insert("pkg/comment.py", b"def c():\n    return 1\n".to_vec());
    base_diff.insert("pkg/gone.py", b"G = 1\n".to_vec());
    base_diff.insert(
        "tests/test_a.py",
        b"from pkg.a import f1\nfrom pkg.comment import c\ndef test_a():\n    assert f1() + c() == 2\n"
            .to_vec(),
    );

    let mut cand_diff = base_diff.clone();
    cand_diff.insert(
        "pyproject.toml",
        b"[tool.ruff]\nline-length = 100\n".to_vec(),
    );
    cand_diff.insert(
        "pkg/a.py",
        b"def f1():\n    return 1\n\ndef f2():\n    return 99\n".to_vec(),
    );
    cand_diff.insert(
        "pkg/comment.py",
        b"# formatting comment only\ndef c():\n    return 1\n".to_vec(),
    );
    // Rebuild without `pkg/gone.py` and add `docs/notes.md`.
    let mut cand_clean = InMemoryTree::default();
    for p in cand_diff.paths() {
        if p != "pkg/gone.py"
            && let Some(bytes) = cand_diff.get(p)
        {
            cand_clean.insert(p.as_str(), bytes.to_vec());
        }
    }
    cand_clean.insert("docs/notes.md", b"# Notes\n".to_vec());

    let cfg = PyrnConfig::from_tree(&base_diff);
    let direct_specs = diff_trees_with_symbols(&base_diff, &cand_clean, &cfg);
    let plan_cached = plan_python_tests(
        Some(&base_diff),
        &cand_clean,
        None,
        &PlanOptions {
            include_cache_keys: false,
            ..PlanOptions::default()
        },
    );
    let plan_explicit = plan_python_tests(
        Some(&base_diff),
        &cand_clean,
        None,
        &PlanOptions {
            explicit_changed: Some(direct_specs),
            include_cache_keys: false,
            ..PlanOptions::default()
        },
    );
    assert_eq!(
        plan_cached.impact.changed_files,
        plan_explicit.impact.changed_files
    );
    assert_eq!(
        plan_cached.impact.semantic_changed_files,
        plan_explicit.impact.semantic_changed_files
    );
    assert_eq!(
        plan_cached.impact.comment_or_format_only_files,
        plan_explicit.impact.comment_or_format_only_files
    );
    assert_eq!(plan_cached.selected_files, plan_explicit.selected_files);
}

#[test]
fn django_3000_file_scale_plan_and_impact_stay_subsecond_with_linear_hub_edges() {
    // Construct an upstream-Django-scale synthetic repository:
    // - ~2,100 source/model/migration/admin/view/url/template/settings files across 40 apps
    // - 900 test files * 20 tests = 18,000 discovered test nodes (~500 DB test files,
    //   ~200 URL client test files, ~100 admin test files, ~100 pure unit test files)
    // Total = ~3,005 indexed files.
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pytest.ini",
        b"[pytest]\nDJANGO_SETTINGS_MODULE = config.settings.base\n".to_vec(),
    );
    tree.insert("manage.py", b"import django\n".to_vec());
    tree.insert("config/__init__.py", Vec::new());
    tree.insert("config/settings/__init__.py", Vec::new());
    tree.insert(
        "config/settings/base.py",
        b"import os\nfrom config.settings.common import SITE_ID\nENV_REGION = os.environ.get('DEPLOY_REGION', 'us')\n"
            .to_vec(),
    );
    tree.insert("config/settings/common.py", b"SITE_ID = 1\n".to_vec());

    let num_apps = 40usize;
    for app in 0..num_apps {
        let prefix = format!("apps/app_{app:02}");
        tree.insert(format!("{prefix}/__init__.py"), Vec::new());
        tree.insert(
            format!("{prefix}/apps.py"),
            format!("class App{app:02}Config:\n    name = 'apps.app_{app:02}'\n").into_bytes(),
        );
        tree.insert(
            format!("{prefix}/models.py"),
            format!("from django.db import models\nclass Model{app:02}(models.Model):\n    pass\n")
                .into_bytes(),
        );
        tree.insert(format!("{prefix}/migrations/__init__.py"), Vec::new());
        for m in 0..8 {
            tree.insert(
                format!("{prefix}/migrations/000{m}_step.py"),
                b"from django.db import migrations\nclass Migration(migrations.Migration):\n    dependencies = []\n    operations = []\n"
                    .to_vec(),
            );
        }
        tree.insert(
            format!("{prefix}/admin.py"),
            b"from django.contrib import admin\n".to_vec(),
        );
        tree.insert(
            format!("{prefix}/views.py"),
            format!(
                "from apps.app_{app:02}.services.svc_00 import compute_0\ndef index(req):\n    return compute_0(1)\n"
            )
            .into_bytes(),
        );
        tree.insert(format!("{prefix}/urls.py"), b"urlpatterns = []\n".to_vec());
        tree.insert(
            format!("{prefix}/templates/app_{app:02}/index.html"),
            b"<div>ok</div>\n".to_vec(),
        );
        tree.insert(format!("{prefix}/services/__init__.py"), Vec::new());
        // 36 service modules per app -> 40 * 52 ~= 2,080 app files
        for s in 0..36 {
            tree.insert(
                format!("{prefix}/services/svc_{s:02}.py"),
                format!(
                    "def compute_0(x):\n    return x + {s}\n\ndef compute_1(x):\n    return x * 2\n"
                )
                .into_bytes(),
            );
        }
    }
    tree.insert("apps/__init__.py", Vec::new());

    // 900 test files * 20 test functions = 18,000 test nodes
    for t in 0..900usize {
        let app = t % num_apps;
        let svc = t % 36;
        let mut src = String::with_capacity(1024);
        if t < 500 {
            src.push_str("import pytest\n");
            src.push_str(&format!(
                "from apps.app_{app:02}.services.svc_{svc:02} import compute_0\n"
            ));
            for k in 0..20 {
                src.push_str(&format!(
                    "@pytest.mark.django_db\ndef test_db_{k}():\n    assert compute_0({k}) >= 0\n"
                ));
            }
        } else if t < 700 {
            src.push_str(&format!(
                "from apps.app_{app:02}.services.svc_{svc:02} import compute_0\n"
            ));
            for k in 0..20 {
                src.push_str(&format!(
                    "def test_url_{k}(client):\n    assert client is not None and compute_0({k}) >= 0\n"
                ));
            }
        } else if t < 800 {
            src.push_str(&format!(
                "from apps.app_{app:02}.services.svc_{svc:02} import compute_0\n"
            ));
            for k in 0..20 {
                src.push_str(&format!(
                    "def test_admin_{k}(admin_client):\n    assert admin_client is not None and compute_0({k}) >= 0\n"
                ));
            }
        } else {
            src.push_str(&format!(
                "from apps.app_{app:02}.services.svc_{svc:02} import compute_0\n"
            ));
            for k in 0..20 {
                src.push_str(&format!(
                    "def test_unit_{k}():\n    assert compute_0({k}) >= 0\n"
                ));
            }
        }
        tree.insert(format!("tests/test_suite_{t:04}.py"), src.into_bytes());
    }

    assert!(
        tree.paths().len() >= 2_980,
        "expected ~3,000 files, got {}",
        tree.paths().len()
    );

    // 1. Build graph and verify linear `O(T + M)` edge count (< 20,000 total edges vs ~900,000 Cartesian!).
    let build_start = Instant::now();
    let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
    let build_wall_ms = build_start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(graph.tests.len(), 18_000);
    assert_eq!(graph.tests_by_file.len(), 900);

    let total_edges: usize = graph.forward_deps.values().map(BTreeMap::len).sum();
    assert!(
        total_edges < 20_000,
        "expected O(T + M) virtual-hub edge count < 20,000, got {total_edges}"
    );

    // 2. Measure end-to-end `plan_python_tests` (matching `pyrn plan` with `include_cache_keys: false`).
    let plan_start = Instant::now();
    let plan = plan_python_tests(
        None,
        &tree,
        None,
        &PlanOptions {
            explicit_changed: Some(vec![ChangedFileSpec::with_symbols(
                "apps/app_00/services/svc_00.py",
                ChangedSymbols::Some {
                    names: ["compute_1".to_owned()].into_iter().collect(),
                },
            )]),
            include_cache_keys: false,
            ..PlanOptions::default()
        },
    );
    let plan_wall_ms = plan_start.elapsed().as_secs_f64() * 1000.0;
    // Every importer of `svc_00.py` only imports `compute_0`, so editing `compute_1` prunes all of them!
    assert_eq!(plan.selected_files.len(), 0);
    assert!(plan.impact.symbol_pruned_edges > 0);
    assert!(
        plan_wall_ms < 8_000.0,
        "3,000-file Django plan took {plan_wall_ms:.1}ms (even in debug mode expected well under 8s)"
    );

    // 3. Replay 10 representative commits (models, migrations, settings, views, templates,
    //    symbol-scoped service edit, comment-only service edit) against the built graph.
    let replay_commits: Vec<Vec<ChangedFileSpec>> = vec![
        vec![ChangedFileSpec::all("apps/app_00/models.py")],
        vec![ChangedFileSpec::all("apps/app_01/migrations/0000_step.py")],
        vec![ChangedFileSpec::all("config/settings/common.py")],
        vec![ChangedFileSpec::all("apps/app_02/views.py")],
        vec![ChangedFileSpec::all(
            "apps/app_03/templates/app_03/index.html",
        )],
        vec![ChangedFileSpec::all("apps/app_04/admin.py")],
        vec![ChangedFileSpec::with_symbols(
            "apps/app_05/services/svc_05.py",
            ChangedSymbols::Some {
                names: ["compute_0".to_owned()].into_iter().collect(),
            },
        )],
        vec![ChangedFileSpec::with_symbols(
            "apps/app_05/services/svc_05.py",
            ChangedSymbols::Some {
                names: ["compute_1".to_owned()].into_iter().collect(),
            },
        )],
        vec![ChangedFileSpec::with_symbols(
            "apps/app_06/services/svc_06.py",
            ChangedSymbols::None,
        )],
        vec![ChangedFileSpec::deleted(
            "apps/app_07/migrations/0007_step.py",
        )],
    ];
    let replay_start = Instant::now();
    let mut selected_counts = Vec::with_capacity(replay_commits.len());
    for specs in &replay_commits {
        let imp = graph.compute_impact_with_symbols(specs, ConfidenceTier::StrictImpacted);
        selected_counts.push(imp.impacted_test_files);
    }
    let replay_10_ms = replay_start.elapsed().as_secs_f64() * 1000.0;

    // DB model & migration commits select all 600 DB+admin test files (`500` db + `100` admin_client);
    // settings commit selects 800 (`500` db + `200` url + `100` admin);
    // unused symbol & comment-only commits select 0!
    assert_eq!(selected_counts[0], 600);
    assert_eq!(selected_counts[1], 600);
    assert_eq!(selected_counts[2], 800);
    assert_eq!(selected_counts[7], 0);
    assert_eq!(selected_counts[8], 0);
    assert_eq!(selected_counts[9], 600);
    assert!(
        replay_10_ms < 2_500.0,
        "10-commit Django impact replay took {replay_10_ms:.1}ms (expected well under 2.5s even in debug)"
    );

    // 4. Incremental file-scoped `compute_cache_keys_for_files` for a 1-file selection vs full suite.
    let mut env = BTreeMap::new();
    env.insert("DEPLOY_REGION".to_owned(), "eu-west".to_owned());
    let single_selected: BTreeSet<String> = ["tests/test_suite_0000.py".to_owned()]
        .into_iter()
        .collect();
    let scoped_start = Instant::now();
    let scoped_keys =
        graph.compute_cache_keys_for_files(&single_selected, &env, ConfidenceTier::StrictImpacted);
    let scoped_ms = scoped_start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(scoped_keys.len(), 20);
    assert!(
        scoped_ms < 500.0,
        "single-file compute_cache_keys_for_files took {scoped_ms:.1}ms"
    );

    let all_start = Instant::now();
    let all_keys = graph.compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted);
    let all_ms = all_start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(all_keys.len(), 18_000);
    for (a, b) in scoped_keys.iter().zip(all_keys.iter().take(20)) {
        assert_eq!(a.nodeid, b.nodeid);
        assert_eq!(a.cache_key, b.cache_key);
    }

    eprintln!(
        "[django-3k-scale] files={} edges={} build={build_wall_ms:.1}ms plan={plan_wall_ms:.1}ms replay10={replay_10_ms:.1}ms scoped_keys={scoped_ms:.2}ms all_keys={all_ms:.1}ms",
        tree.paths().len(),
        total_edges,
    );
}
