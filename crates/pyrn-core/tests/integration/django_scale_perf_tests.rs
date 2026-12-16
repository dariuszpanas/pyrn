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
        b"def dyn_call(mod, attr_name):\n    return getattr(mod, attr_name)\n".to_vec(),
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
    // Dynamic importer tests still run globally; unresolved-namespace tests are scoped to their
    // unpruned executable closure (`myproj/storage_lazy.py` is blocked by symmetric DjangoSettings).
    assert!(!lazy_files.contains("tests/test_reflect.py"));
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
            b"def test_usr(django_user_model):\n    assert True\n",
        ),
        (
            "src/mig_check.py",
            b"from custom_lib import MigrationExecutor\nexecutor = MigrationExecutor()\n",
        ),
        ("src/api_ser.py", b"import rest_framework\n"),
    ];
    for &(marker_path, marker_src) in marker_cases {
        let mut base_dj = InMemoryTree::default();
        base_dj.insert(
            ".pyrn.toml",
            b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
        );
        base_dj.insert("app/models.py", b"X = 1\n".to_vec());
        base_dj.insert(marker_path, marker_src.to_vec());
        base_dj.insert(
            "tests/test_keep.py",
            b"def test_keep(admin_user):\n    assert admin_user\n".to_vec(),
        );
        // The unchanged admin_user consumer needs independent evidence from the base tree.
        let mut cand_dj = base_dj.clone();
        cand_dj.remove(marker_path);
        cand_dj.insert("app/models.py", b"X = 2\n".to_vec());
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
    // Every importer uses only compute_0. The edit alone selects nothing,
    // while a cold run still checks the settings consumers of DEPLOY_REGION.
    let edit_only = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::with_symbols(
            "apps/app_00/services/svc_00.py",
            ChangedSymbols::Some {
                names: ["compute_1".to_owned()].into_iter().collect(),
            },
        )],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(edit_only.impacted_test_files, 0);
    assert_eq!(plan.selected_files.len(), 800);
    assert!(
        plan.impact
            .impacted
            .iter()
            .all(|test| test.reasons == ["dynamic:unversioned_input"])
    );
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

#[test]
fn scc_memoized_taint_ns_fb_and_single_pass_dynamic_analysis_preserve_exact_edge_cases() {
    let mut tree = InMemoryTree::default();
    tree.insert(
        ".pyrn.toml",
        b"testpaths = [\"tests\", \"dyn_tests\"]\nexempt_dynamic_imports = [\"pkg/exempt_loader.py\"]\n".to_vec(),
    );
    tree.insert("manage.py", b"import django\n".to_vec());
    tree.insert("pkg/__init__.py", Vec::new());

    // Mutual-import SCC (`cyc_a <-> cyc_b <-> cyc_c`) containing one pure function and one
    // subprocess-calling function so narrow `Named` imports stay untainted while tainted imports
    // and `All` imports propagate exact taints across cycles.
    tree.insert(
        "pkg/cyc_a.py",
        b"from pkg.cyc_b import pure_b, run_b\n\ndef pure_a():\n    return pure_b()\n\ndef run_a():\n    return run_b()\n"
            .to_vec(),
    );
    tree.insert(
        "pkg/cyc_b.py",
        b"from pkg.cyc_c import pure_c, run_c\n\ndef pure_b():\n    return pure_c()\n\ndef run_b():\n    return run_c()\n"
            .to_vec(),
    );
    tree.insert(
        "pkg/cyc_c.py",
        b"import subprocess\nfrom pkg.cyc_a import pure_a\n\ndef pure_c():\n    return 42\n\ndef run_c():\n    return subprocess.check_output(['git', '--version'])\n"
            .to_vec(),
    );

    // Module with PEP 562 `__getattr__` widening to `All` over a lazy import of `cyc_c`.
    tree.insert(
        "pkg/lazy_facade.py",
        b"def version_info():\n    from pkg.cyc_c import run_c\n    return run_c()\n\ndef __getattr__(name):\n    return name\n"
            .to_vec(),
    );

    // Source introspection widening to a sibling `unresolved_namespace` + `parse_fallback` file.
    tree.insert(
        "pkg/introspect_hub.py",
        b"import inspect\n\ndef read_doc(fn):\n    return inspect.getsource(fn)\n\ndef unused_reflect():\n    from pkg.reflect_leaf import dyn_get\n    return dyn_get(object(), 'x')\n\ndef unused_broken():\n    import pkg.broken_leaf\n    return pkg.broken_leaf\n"
            .to_vec(),
    );
    tree.insert(
        "pkg/reflect_leaf.py",
        b"def dyn_get(obj, attr):\n    return getattr(obj, attr)\n".to_vec(),
    );
    tree.insert("pkg/broken_leaf.py", b"def bad(:\n    pass\n".to_vec());

    // Dynamic loader (exempted) vs dynamic loader (unexempted) vs subprocess exec (unexempted).
    tree.insert(
        "pkg/exempt_loader.py",
        b"import importlib\ndef load(name):\n    return importlib.import_module(name)\n".to_vec(),
    );
    tree.insert(
        "pkg/dyn_only.py",
        b"import importlib\ndef load(name):\n    return importlib.import_module(name)\n".to_vec(),
    );
    tree.insert(
        "pkg/exec_mod.py",
        b"import subprocess\ndef ping():\n    return subprocess.run(['true'], check=False)\n"
            .to_vec(),
    );
    tree.insert("data/asset.txt", b"v1\n".to_vec());

    // Django settings module with static import (pure) and lazy import to a separate tainted module.
    tree.insert(
        "pkg/lazy_tainted.py",
        b"import subprocess\ndef run_lazy():\n    return subprocess.check_output(['git', '--version'])\n"
            .to_vec(),
    );
    tree.insert("myproj/__init__.py", Vec::new());
    tree.insert(
        "myproj/settings.py",
        b"from pkg.cyc_c import pure_c\nVAL = pure_c()\n\ndef lazy_boot():\n    from pkg.lazy_tainted import run_lazy\n    return run_lazy()\n"
            .to_vec(),
    );
    tree.insert(
        "pytest.ini",
        b"[pytest]\nDJANGO_SETTINGS_MODULE = myproj.settings\n".to_vec(),
    );

    // Conftest fixture providing a tainted helper only when explicitly requested.
    tree.insert(
        "tests/conftest.py",
        b"import pytest\nfrom pkg.cyc_a import run_a, pure_a\n\n@pytest.fixture\ndef pure_fx():\n    return pure_a()\n\n@pytest.fixture\ndef exec_fx():\n    return run_a()\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_scc_pure.py",
        b"from pkg.cyc_a import pure_a\n\ndef test_pure_direct():\n    assert pure_a() == 42\n\ndef test_pure_fixture(pure_fx):\n    assert pure_fx == 42\n\ndef test_exec_fixture(exec_fx):\n    assert exec_fx is not None\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_scc_tainted.py",
        b"from pkg.cyc_a import run_a\n\ndef test_run():\n    assert run_a() is not None\n"
            .to_vec(),
    );
    // Non-executing `.py` asset read ONLY (not imported by `tests/conftest.py`) -> stays untainted!
    tree.insert(
        "tests/test_asset_read_only.py",
        b"def test_read_source():\n    assert 'subprocess' in open('pkg/lazy_tainted.py').read()\n"
            .to_vec(),
    );
    // Latent non-executing `.py` asset read combined with narrow import -> merges `All`, taints!
    tree.insert(
        "tests/test_asset_and_narrow.py",
        b"from pkg.cyc_c import pure_c\n\ndef test_both():\n    _ = open('pkg/cyc_c.py').read()\n    assert pure_c() == 42\n"
            .to_vec(),
    );
    // Facade with `__getattr__` taints via `All` widening + `unresolved_namespace`.
    tree.insert(
        "tests/test_facade.py",
        b"from pkg.lazy_facade import version_info\n\ndef test_f():\n    assert callable(version_info)\n"
            .to_vec(),
    );
    // Source introspection widens symbol-aware closure to include sibling `reflect_leaf` + `broken_leaf`.
    tree.insert(
        "tests/test_introspect_widens.py",
        b"from pkg.introspect_hub import read_doc\n\ndef test_doc():\n    assert callable(read_doc)\n"
            .to_vec(),
    );
    // Direct test with parse fallback uses bare `"parse_fallback"` (not `"parse_fallback:<self>"`).
    tree.insert(
        "tests/test_broken_self.py",
        b"def test_s(:\n    pass\n".to_vec(),
    );
    // Django settings restricted path must NOT pull in `lazy_boot`'s `subprocess.check_output`.
    tree.insert(
        "tests/test_settings_restricted.py",
        b"import pytest\n\n@pytest.mark.django_db\ndef test_db_only():\n    assert True\n".to_vec(),
    );
    // Dynamic importer vs asset exec vs exempted loader (outside `tests/conftest.py` so
    // `pkg/cyc_c.py`'s `subprocess.check_output` does not mask the distinction).
    tree.insert(
        "dyn_tests/test_exempt.py",
        b"from pkg.exempt_loader import load\ndef test_e():\n    assert callable(load)\n".to_vec(),
    );
    tree.insert(
        "dyn_tests/test_dyn_only.py",
        b"from pkg.dyn_only import load\ndef test_d():\n    assert callable(load)\n".to_vec(),
    );
    tree.insert(
        "dyn_tests/test_exec_mod.py",
        b"from pkg.exec_mod import ping\ndef test_x():\n    assert callable(ping)\n".to_vec(),
    );

    let cfg = GraphConfig::from_project(PyrnConfig::from_tree(&tree));
    let g_strict = DependencyGraph::build(&tree, None, cfg.clone());
    let safety_of = |g: &DependencyGraph, nid: &str| -> CacheSafety {
        let idx = g
            .tests
            .iter()
            .position(|t| t.nodeid == nid)
            .unwrap_or_else(|| panic!("missing test {nid}"));
        g.test_safety[idx].clone()
    };

    assert_eq!(
        safety_of(&g_strict, "tests/test_scc_pure.py::test_pure_direct"),
        CacheSafety::DeterministicCacheable
    );
    assert_eq!(
        safety_of(&g_strict, "tests/test_scc_pure.py::test_pure_fixture"),
        CacheSafety::DeterministicCacheable
    );
    assert!(matches!(
        safety_of(&g_strict, "tests/test_scc_pure.py::test_exec_fixture"),
        CacheSafety::TaintedAlwaysRun { reasons } if reasons == vec!["call:subprocess.check_output"]
    ));
    assert!(matches!(
        safety_of(&g_strict, "tests/test_scc_tainted.py::test_run"),
        CacheSafety::TaintedAlwaysRun { reasons } if reasons == vec!["call:subprocess.check_output"]
    ));
    assert_eq!(
        safety_of(&g_strict, "tests/test_asset_read_only.py::test_read_source"),
        CacheSafety::DeterministicCacheable
    );
    assert!(matches!(
        safety_of(&g_strict, "tests/test_asset_and_narrow.py::test_both"),
        CacheSafety::TaintedAlwaysRun { reasons } if reasons == vec!["call:subprocess.check_output"]
    ));
    assert!(matches!(
        safety_of(&g_strict, "tests/test_facade.py::test_f"),
        CacheSafety::TaintedAlwaysRun { reasons }
            if reasons.contains(&"call:subprocess.check_output".to_owned())
    ));
    assert!(matches!(
        safety_of(&g_strict, "tests/test_introspect_widens.py::test_doc"),
        CacheSafety::TaintedAlwaysRun { reasons }
            if reasons.contains(&"unresolved_namespace:pkg/reflect_leaf.py".to_owned())
                && reasons.contains(&"parse_fallback:pkg/broken_leaf.py".to_owned())
    ));
    assert!(matches!(
        safety_of(&g_strict, "tests/test_broken_self.py::test_s"),
        CacheSafety::TaintedAlwaysRun { reasons }
            if reasons.contains(&"parse_fallback".to_owned())
                && !reasons.iter().any(|r| r == "parse_fallback:tests/test_broken_self.py")
    ));
    assert_eq!(
        safety_of(&g_strict, "tests/test_settings_restricted.py::test_db_only"),
        CacheSafety::DeterministicCacheable
    );
    assert_eq!(
        safety_of(&g_strict, "dyn_tests/test_exempt.py::test_e"),
        CacheSafety::DeterministicCacheable
    );

    // Non-Python asset edit triggers `exec_mod` (`dynamic_asset_exec_analysis`) but NOT `dyn_only`
    // (`importlib.import_module` only) and NOT `exempt_loader`.
    let imp_asset = g_strict.compute_impact_with_symbols(
        &[ChangedFileSpec::all("data/asset.txt")],
        ConfidenceTier::StrictImpacted,
    );
    let selected_asset: BTreeSet<&str> = imp_asset
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert!(selected_asset.contains("dyn_tests/test_exec_mod.py"));
    assert!(!selected_asset.contains("dyn_tests/test_dyn_only.py"));
    assert!(!selected_asset.contains("dyn_tests/test_exempt.py"));

    // Unmapped Python deletion under `MappedOnly` triggers BOTH `dyn_only` and `exec_mod`, NOT `exempt_loader`.
    let mut mapped_proj = PyrnConfig::from_tree(&tree);
    mapped_proj.unknown_path_policy = pyrn_core::UnknownPathPolicy::MappedOnly;
    let g_mapped = DependencyGraph::build(&tree, None, GraphConfig::from_project(mapped_proj));
    let imp_del_py = g_mapped.compute_impact_with_symbols(
        &[ChangedFileSpec::deleted("pkg/removed_plugin.py")],
        ConfidenceTier::StrictImpacted,
    );
    let selected_del: BTreeSet<&str> = imp_del_py
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert!(selected_del.contains("dyn_tests/test_dyn_only.py"));
    assert!(selected_del.contains("dyn_tests/test_exec_mod.py"));
    assert!(!selected_del.contains("dyn_tests/test_exempt.py"));

    // Verify `symbol_level_tia = false` (`TransitiveImpacted`) uses the unpruned SCC bitset cleanly.
    let (trans_cfg, _) = cfg.effective_for_tier(ConfidenceTier::TransitiveImpacted);
    let g_trans = DependencyGraph::build(&tree, None, trans_cfg);
    assert!(matches!(
        safety_of(&g_trans, "tests/test_introspect_widens.py::test_doc"),
        CacheSafety::TaintedAlwaysRun { reasons }
            if reasons.contains(&"unresolved_namespace:pkg/reflect_leaf.py".to_owned())
                && reasons.contains(&"parse_fallback:pkg/broken_leaf.py".to_owned())
    ));
}

#[test]
fn cyclic_reflective_and_tainted_hub_scale_build_avoids_quadratic_blowup() {
    let mut tree = InMemoryTree::default();
    tree.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    tree.insert("corelib/__init__.py", b"from corelib.m00 import f00\ndef __getattr__(name):\n    return getattr(f00, name, None)\n".to_vec());
    // 25-module strongly connected cyclic core with reflection and 1 lazy subprocess leaf.
    for i in 0..25usize {
        let next = (i + 1) % 25;
        let extra = if i == 12 {
            "\ndef version_info():\n    import subprocess\n    return subprocess.check_output(['git', '--version'])\n"
        } else {
            ""
        };
        let src = format!(
            "from corelib.m{next:02} import f{next:02}\ndef f{i:02}(x=None, key='v'):\n    return getattr(x, key, {i})\n{extra}"
        );
        tree.insert(format!("corelib/m{i:02}.py"), src.into_bytes());
    }
    // 120 test files * 20 tests = 2,400 test nodes all importing the cyclic core.
    for t in 0..120usize {
        let mut src = String::from("from corelib import f00\n\nclass TestSuite:\n");
        for m in 0..20usize {
            src.push_str(&format!(
                "    def test_case_{m:02}(self):\n        assert f00() == 0\n"
            ));
        }
        tree.insert(format!("tests/test_hub_{t:03}.py"), src.into_bytes());
    }

    let start = Instant::now();
    let cfg = GraphConfig::from_project(PyrnConfig::from_tree(&tree));
    let graph = DependencyGraph::build(&tree, None, cfg);
    let wall_ms = start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(graph.tests.len(), 2_400);
    assert!(
        graph.test_safety.iter().all(|s| matches!(
            s,
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "call:subprocess.check_output")
                    && reasons.iter().any(|r| r == "unresolved_namespace:corelib/__init__.py")
        )),
        "all 2,400 tests must carry exact SCC taint and unresolved_namespace reasons"
    );
    assert!(
        wall_ms < 5_000.0,
        "cyclic reflective 2,400-test hub build regressed to {wall_ms:.1}ms"
    );
}

#[test]
fn static_taint_memo_preserves_cross_branch_asset_wideners_and_restricted_merges() {
    let safety_of = |g: &DependencyGraph, nodeid: &str| -> CacheSafety {
        let idx = g
            .tests
            .iter()
            .position(|t| t.nodeid == nodeid)
            .unwrap_or_else(|| panic!("missing test node {nodeid}"));
        g.test_safety[idx].clone()
    };

    // 1. Cross-branch non-executing `.py` asset widener:
    //    - Counterexample A: `test_asset_a.py` reads `pkg/target_y.py` as data (`expanded=false`,
    //      `All`) AND imports pure `pkg/bridge_x.py` (`All`), which narrows `from pkg.target_y
    //      import safe_fn`. Sibling `bridge_x` must NOT shortcut past caller's latent `All` slot
    //      on `target_y` (which hides `tainted_fn`'s `call:subprocess.run`).
    //    - Counterexample B: `test_self_asset.py::test_clean` (narrow root filter, zero incoming
    //      narrow edges) imports pure `pkg/self_reader.py` (`All`), which reads
    //      `tests/test_self_asset.py` as data; must widen `test_self_asset.py` to `All` and pick
    //      up sibling `test_dirty`'s `call:subprocess.Popen`.
    //    - Counterexample B2: narrow conftest fixture provider widened by a sibling module reading
    //      the conftest file as data.
    let mut t_asset = InMemoryTree::default();
    t_asset.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    t_asset.insert("pkg/__init__.py", Vec::new());
    t_asset.insert(
        "pkg/target_y.py",
        b"import subprocess\n\ndef safe_fn():\n    return 1\n\ndef tainted_fn():\n    return subprocess.run(['true'])\n"
            .to_vec(),
    );
    t_asset.insert(
        "pkg/bridge_x.py",
        b"from pkg.target_y import safe_fn\n\ndef call_safe():\n    return safe_fn()\n".to_vec(),
    );
    t_asset.insert(
        "tests/test_asset_a.py",
        b"import pkg.bridge_x\n\nDATA = open('pkg/target_y.py').read()\n\ndef test_cross_branch_asset():\n    assert pkg.bridge_x.call_safe() == 1 and bool(DATA)\n"
            .to_vec(),
    );
    // Warm `pkg/bridge_x` in a clean test first so its pure slot would already exist if unbarriered.
    t_asset.insert(
        "tests/test_00_warm_bridge.py",
        b"import pkg.bridge_x\n\ndef test_warm():\n    assert pkg.bridge_x.call_safe() == 1\n"
            .to_vec(),
    );
    t_asset.insert(
        "pkg/self_reader.py",
        b"def read_test():\n    return open('tests/test_self_asset.py').read()\n".to_vec(),
    );
    t_asset.insert(
        "tests/test_self_asset.py",
        b"import subprocess\nimport pkg.self_reader\n\ndef dirty_helper():\n    return subprocess.Popen(['true'])\n\ndef test_clean():\n    assert bool(pkg.self_reader.read_test())\n\ndef test_dirty():\n    return dirty_helper()\n"
            .to_vec(),
    );
    t_asset.insert(
        "pkg/cf_reader.py",
        b"def read_cf():\n    return open('tests/sub/conftest.py').read()\n".to_vec(),
    );
    t_asset.insert(
        "tests/sub/conftest.py",
        b"import pytest, subprocess\n\ndef cf_dirty_helper():\n    return subprocess.check_call(['true'])\n\n@pytest.fixture\ndef safe_fx():\n    return 1\n\n@pytest.fixture\ndef unused_dirty_fx():\n    return cf_dirty_helper()\n"
            .to_vec(),
    );
    t_asset.insert(
        "tests/sub/test_cf_asset.py",
        b"import pkg.cf_reader\n\ndef test_uses_safe(safe_fx):\n    assert safe_fx == 1 and bool(pkg.cf_reader.read_cf())\n"
            .to_vec(),
    );

    let g_asset = DependencyGraph::build(
        &t_asset,
        None,
        GraphConfig::from_project(PyrnConfig::from_tree(&t_asset)),
    );
    assert_eq!(
        safety_of(&g_asset, "tests/test_00_warm_bridge.py::test_warm"),
        CacheSafety::DeterministicCacheable,
        "bridge_x alone calls only safe_fn and must stay cacheable"
    );
    assert!(matches!(
        safety_of(&g_asset, "tests/test_asset_a.py::test_cross_branch_asset"),
        CacheSafety::TaintedAlwaysRun { reasons }
            if reasons.iter().any(|r| r == "call:subprocess.run")
    ));
    assert!(
        matches!(
            safety_of(&g_asset, "tests/test_self_asset.py::test_clean"),
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "call:subprocess.Popen")
        ),
        "self_reader asset read must widen test_self_asset.py root filter to All"
    );
    assert!(matches!(
        safety_of(&g_asset, "tests/sub/test_cf_asset.py::test_uses_safe"),
        CacheSafety::TaintedAlwaysRun { reasons }
            if reasons.iter().any(|r| r == "call:subprocess.check_call")
    ));

    // 2. Cross-branch `DjangoSettings` (`restricted`) + unrestricted filter merge:
    //    `test_cross_restricted.py` reaches `pkg/shared_y.py` restricted via settings (`Named({"a"})`,
    //    where `a()` lazy-imports `pkg/tainted_lazy.py`, leaving `upper_bits[(shared_y, true)]` empty!)
    //    AND unrestricted via pure `pkg/unres_x.py` (`All` -> `Named({"b"})`, clean).
    //    Merging `(true, {"a"}) ⊔ (false, {"b"}) -> (false, {"a", "b"})` must unlock `a()`'s lazy
    //    import, while a test reaching only `settings` (restricted) stays cacheable!
    //    Also exercise `shared_same_bit.py` where a third unimported static symbol `c()` carries
    //    the identical taint bit as `a()`'s lazy edge (so `upper_bits[(y,0)] == upper_bits[(y,1)]`).
    let mut t_dj = InMemoryTree::default();
    t_dj.insert(
        "pytest.ini",
        b"[pytest]\nDJANGO_SETTINGS_MODULE = myproj.settings\ntestpaths = tests\n".to_vec(),
    );
    t_dj.insert("manage.py", b"import django\n".to_vec());
    t_dj.insert("myproj/__init__.py", Vec::new());
    t_dj.insert("pkg/__init__.py", Vec::new());
    t_dj.insert(
        "pkg/tainted_lazy.py",
        b"import subprocess\n\ndef run_lazy():\n    return subprocess.check_output(['true'])\n"
            .to_vec(),
    );
    t_dj.insert(
        "pkg/tainted_same_static.py",
        b"import subprocess\n\ndef run_same_s():\n    return subprocess.run(['true'])\n".to_vec(),
    );
    t_dj.insert(
        "pkg/tainted_same_lazy.py",
        b"import subprocess\n\ndef run_same_l():\n    return subprocess.run(['true'])\n".to_vec(),
    );
    t_dj.insert(
        "pkg/shared_y.py",
        b"def a():\n    from pkg.tainted_lazy import run_lazy\n    return run_lazy()\n\ndef b():\n    return 2\n"
            .to_vec(),
    );
    t_dj.insert(
        "pkg/shared_same_bit.py",
        b"from pkg.tainted_same_static import run_same_s\n\ndef a():\n    from pkg.tainted_same_lazy import run_same_l\n    return run_same_l()\n\ndef b():\n    return 2\n\ndef c():\n    return run_same_s()\n"
            .to_vec(),
    );
    t_dj.insert(
        "myproj/settings.py",
        b"from pkg.shared_y import a\nfrom pkg.shared_same_bit import a as sa\nREF_A = a\nREF_SA = sa\n"
            .to_vec(),
    );
    t_dj.insert(
        "pkg/unres_x.py",
        b"from pkg.shared_y import b\n\ndef use_b():\n    return b()\n".to_vec(),
    );
    t_dj.insert(
        "pkg/unres_same.py",
        b"from pkg.shared_same_bit import b\n\ndef use_sb():\n    return b()\n".to_vec(),
    );
    t_dj.insert(
        "tests/test_00_restricted_only.py",
        b"import pytest\n\n@pytest.mark.django_db\ndef test_settings_only():\n    assert True\n"
            .to_vec(),
    );
    t_dj.insert(
        "tests/test_01_unres_only.py",
        b"import pkg.unres_x\nimport pkg.unres_same\n\ndef test_pure_b():\n    assert pkg.unres_x.use_b() == 2 and pkg.unres_same.use_sb() == 2\n"
            .to_vec(),
    );
    t_dj.insert(
        "tests/test_cross_restricted.py",
        b"import pytest\nimport pkg.unres_x\n\n@pytest.mark.django_db\ndef test_merged():\n    assert pkg.unres_x.use_b() == 2\n"
            .to_vec(),
    );
    t_dj.insert(
        "tests/test_cross_same_bit.py",
        b"import pytest\nimport pkg.unres_same\n\n@pytest.mark.django_db\ndef test_merged_same():\n    assert pkg.unres_same.use_sb() == 2\n"
            .to_vec(),
    );

    let g_dj = DependencyGraph::build(
        &t_dj,
        None,
        GraphConfig::from_project(PyrnConfig::from_tree(&t_dj)),
    );
    assert!(g_dj.is_django_project);
    assert_eq!(
        safety_of(
            &g_dj,
            "tests/test_00_restricted_only.py::test_settings_only"
        ),
        CacheSafety::DeterministicCacheable,
        "restricted-only settings reach must keep lazy import blocked"
    );
    assert_eq!(
        safety_of(&g_dj, "tests/test_01_unres_only.py::test_pure_b"),
        CacheSafety::DeterministicCacheable,
        "unrestricted branch selecting only b() must stay cacheable"
    );
    assert!(
        matches!(
            safety_of(&g_dj, "tests/test_cross_restricted.py::test_merged"),
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "call:subprocess.check_output")
        ),
        "cross-branch (true, {{a}}) + (false, {{b}}) must unlock a()'s lazy taint, got {:?}",
        safety_of(&g_dj, "tests/test_cross_restricted.py::test_merged")
    );
    assert!(
        matches!(
            safety_of(&g_dj, "tests/test_cross_same_bit.py::test_merged_same"),
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "call:subprocess.run")
        ),
        "cross-branch merge with equal upper_bits must still unlock a()'s lazy taint, got {:?}",
        safety_of(&g_dj, "tests/test_cross_same_bit.py::test_merged_same")
    );
}

#[test]
fn ns_fb_closure_preserves_restricted_settings_latent_asset_merge_without_executing_asset_only() {
    let safety_of = |g: &DependencyGraph, nodeid: &str| -> CacheSafety {
        let idx = g
            .tests
            .iter()
            .position(|t| t.nodeid == nodeid)
            .unwrap_or_else(|| panic!("missing test node {nodeid}"));
        g.test_safety[idx].clone()
    };

    // `myproj/settings.py` has lazy imports to an unresolved-namespace helper AND a parse-fallback
    // module (so under `restricted = true` alone, neither is executed and `unpruned_bits` from
    // the exec-only SCC graph would be empty!). When `test_merged_asset.py` ALSO imports
    // `pkg/settings_reader.py` which reads `myproj/settings.py` as a Python asset (unrestricted,
    // `want_expand = false`), merging `(false, false, All)` into `(true, true, All)` unlocks both
    // lazy imports, matching `walk_dependency_closure_indexed`. Meanwhile `test_settings_only.py`
    // and `test_asset_only.py` (no expanded visit to `pkg/unimported_target.py`) stay cacheable!
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pytest.ini",
        b"[pytest]\nDJANGO_SETTINGS_MODULE = myproj.settings\ntestpaths = tests\n".to_vec(),
    );
    tree.insert("manage.py", b"import django\n".to_vec());
    tree.insert("myproj/__init__.py", Vec::new());
    tree.insert("pkg/__init__.py", Vec::new());
    tree.insert(
        "pkg/reflect_lazy.py",
        b"def dyn(obj, k):\n    return getattr(obj, k)\n".to_vec(),
    );
    tree.insert("pkg/broken_lazy.py", b"def bad(:\n    pass\n".to_vec());
    tree.insert(
        "pkg/unimported_target.py",
        b"from pkg.reflect_lazy import dyn\nVAL = dyn\n".to_vec(),
    );
    tree.insert(
        "myproj/settings.py",
        b"SECRET = 'ok'\n\ndef lazy_load():\n    import pkg.reflect_lazy\n    import pkg.broken_lazy\n    return (pkg.reflect_lazy, pkg.broken_lazy)\n"
            .to_vec(),
    );
    tree.insert(
        "pkg/settings_reader.py",
        b"def read_settings():\n    return open('myproj/settings.py').read()\n".to_vec(),
    );
    tree.insert(
        "pkg/target_reader.py",
        b"def read_target():\n    return open('pkg/unimported_target.py').read()\n".to_vec(),
    );
    tree.insert("pkg/other.py", b"X = 1\n".to_vec());
    tree.insert(
        "tests/test_settings_only.py",
        b"import pytest\n\n@pytest.mark.django_db\ndef test_only_settings():\n    assert True\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_asset_only.py",
        b"import pkg.target_reader\n\ndef test_only_asset():\n    assert bool(pkg.target_reader.read_target())\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_merged_asset.py",
        b"import pytest\nimport pkg.settings_reader\n\n@pytest.mark.django_db\ndef test_merged_ns_fb():\n    assert bool(pkg.settings_reader.read_settings())\n"
            .to_vec(),
    );

    let base_cfg = GraphConfig::from_project(PyrnConfig::from_tree(&tree));
    for tier in [
        ConfidenceTier::StrictImpacted,
        ConfidenceTier::TransitiveImpacted,
    ] {
        let (cfg, _) = base_cfg.clone().effective_for_tier(tier);
        let g = DependencyGraph::build(&tree, None, cfg.clone());
        assert!(g.is_django_project);
        assert_eq!(
            safety_of(&g, "tests/test_settings_only.py::test_only_settings"),
            CacheSafety::DeterministicCacheable,
            "tier {tier:?}: restricted-only settings must keep lazy ns/fb blocked"
        );
        assert_eq!(
            safety_of(&g, "tests/test_asset_only.py::test_only_asset"),
            CacheSafety::DeterministicCacheable,
            "tier {tier:?}: asset-only .py read must not execute target module"
        );
        let merged = safety_of(&g, "tests/test_merged_asset.py::test_merged_ns_fb");
        assert!(
            matches!(
                &merged,
                CacheSafety::TaintedAlwaysRun { reasons }
                    if reasons.iter().any(|r| r == "unresolved_namespace:pkg/reflect_lazy.py")
                        && reasons.iter().any(|r| r == "parse_fallback:pkg/broken_lazy.py")
            ),
            "tier {tier:?}: restricted settings + unrestricted asset read must unlock lazy ns/fb, got {merged:?}"
        );
        if tier == ConfidenceTier::StrictImpacted {
            let imp_in_closure = g.compute_impact_with_symbols(
                &[ChangedFileSpec::with_symbols(
                    "pkg/settings_reader.py",
                    ChangedSymbols::None,
                )],
                ConfidenceTier::StrictImpacted,
            );
            assert!(
                imp_in_closure
                    .impacted
                    .iter()
                    .any(|i| i.test_file == "tests/test_merged_asset.py"),
                "unlocked unresolved_namespace must select tests/test_merged_asset.py"
            );
            let imp_unrelated = g.compute_impact_with_symbols(
                &[ChangedFileSpec::with_symbols(
                    "pkg/other.py",
                    ChangedSymbols::None,
                )],
                ConfidenceTier::StrictImpacted,
            );
            let unrelated_hit = imp_unrelated
                .impacted
                .iter()
                .find(|i| i.test_file == "tests/test_merged_asset.py")
                .expect("parse_fallback in executable closure stays fail-closed on raw .py edits");
            assert!(
                unrelated_hit
                    .reasons
                    .iter()
                    .all(|r| !r.starts_with("unresolved_namespace:"))
                    && unrelated_hit
                        .reasons
                        .iter()
                        .any(|r| r.starts_with("dynamic_asset_exec_suspect:")),
                "unrelated comment edit must NOT emit unresolved_namespace (only parse_fallback dynamic_asset_exec_suspect), got {:?}",
                unrelated_hit.reasons
            );
            let mut ns_only_tree = tree.clone();
            ns_only_tree.insert("pkg/broken_lazy.py", b"def ok():\n    pass\n".to_vec());
            let g_ns_only = DependencyGraph::build(&ns_only_tree, None, cfg);
            let imp_ns_only_in = g_ns_only.compute_impact_with_symbols(
                &[ChangedFileSpec::with_symbols(
                    "pkg/settings_reader.py",
                    ChangedSymbols::None,
                )],
                ConfidenceTier::StrictImpacted,
            );
            let ns_only_hit = imp_ns_only_in
                .impacted
                .iter()
                .find(|i| i.test_file == "tests/test_merged_asset.py")
                .expect("unlocked unresolved_namespace without parse_fallback must still select on in-closure comment edit");
            assert!(
                ns_only_hit
                    .reasons
                    .iter()
                    .any(|r| r == "unresolved_namespace:pkg/reflect_lazy.py"),
                "ns-only in-closure comment edit must record unresolved_namespace reason, got {:?}",
                ns_only_hit.reasons
            );
            let imp_ns_only_out = g_ns_only.compute_impact_with_symbols(
                &[ChangedFileSpec::with_symbols(
                    "pkg/other.py",
                    ChangedSymbols::None,
                )],
                ConfidenceTier::StrictImpacted,
            );
            assert!(
                !imp_ns_only_out
                    .impacted
                    .iter()
                    .any(|i| i.test_file == "tests/test_merged_asset.py"),
                "unrelated comment edit outside executable closure must not fan out without parse_fallback or asset I/O"
            );
        }
    }
}

#[test]
fn deep_acyclic_taint_chain_evaluates_iteratively_without_stack_or_scratch_blowup() {
    // 600-deep acyclic module chain + sibling diamond hops ending at a statically tainted leaf,
    // queried from multiple entry points across the chain. A recursive evaluator retaining a
    // full-graph scratch buffer per depth would allocate O(D * V) live state and risk overflowing
    // small worker stacks; the iterative stack evaluator uses a single O(V) scratch per worker.
    const DEPTH: usize = 600;
    let mut tree = InMemoryTree::default();
    tree.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    tree.insert("chain/__init__.py", Vec::new());
    for i in 0..DEPTH {
        let src = if i + 1 == DEPTH {
            "import subprocess\n\ndef run():\n    return subprocess.run(['true'])\n".to_owned()
        } else if i + 2 < DEPTH && i % 25 == 0 {
            format!(
                "import chain.m{:04}\nimport chain.m{:04}\n\ndef run():\n    return chain.m{:04}.run()\n",
                i + 1,
                i + 2,
                i + 1
            )
        } else {
            format!(
                "import chain.m{:04}\n\ndef run():\n    return chain.m{:04}.run()\n",
                i + 1,
                i + 1
            )
        };
        tree.insert(format!("chain/m{i:04}.py"), src.into_bytes());
    }
    for entry in [0usize, 1, 150, 300, 450, 599] {
        tree.insert(
            format!("tests/test_entry_{entry:04}.py"),
            format!(
                "import chain.m{entry:04}\n\ndef test_go():\n    assert chain.m{entry:04}.run() is not None\n"
            )
            .into_bytes(),
        );
    }

    let start = Instant::now();
    let cfg = GraphConfig::from_project(PyrnConfig::from_tree(&tree));
    let g = DependencyGraph::build(&tree, None, cfg);
    let wall_ms = start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(g.tests.len(), 6);
    assert!(
        g.test_safety.iter().all(|s| matches!(
            s,
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "call:subprocess.run")
        )),
        "every chain entry test must observe terminal call:subprocess.run"
    );
    assert!(
        wall_ms < 5_000.0,
        "600-deep acyclic chain build took {wall_ms:.1}ms"
    );
}

#[test]
fn indexed_reflective_returning_and_fixture_wiring_preserve_exact_semantics_and_scale() {
    let safety_of = |g: &DependencyGraph, nodeid: &str| -> CacheSafety {
        let idx = g
            .tests
            .iter()
            .position(|t| t.nodeid == nodeid)
            .unwrap_or_else(|| panic!("missing test node {nodeid}"));
        g.test_safety[idx].clone()
    };

    let mut tree = InMemoryTree::default();
    tree.insert(
        ".pyrn.toml",
        b"testpaths = [\"tests\", \"bare_suite\"]\n".to_vec(),
    );
    tree.insert("pkg/__init__.py", Vec::new());
    tree.insert(
        "pkg/leaf.py",
        b"def get_attr(obj, k):\n    return getattr(obj, k)\n\ndef pure_val():\n    return 7\n"
            .to_vec(),
    );
    // Cyclic wildcard re-export chain (`wc_a <-> wc_b`) carrying `get_attr`.
    tree.insert(
        "pkg/wc_a.py",
        b"from pkg.wc_b import *\n\ndef helper_a():\n    return 1\n".to_vec(),
    );
    tree.insert(
        "pkg/wc_b.py",
        b"from pkg.wc_a import *\nfrom pkg.leaf import get_attr\n".to_vec(),
    );
    // Multi-hop aliased + whole-module forwarding chain.
    tree.insert(
        "pkg/fwd1.py",
        b"from pkg.wc_a import get_attr as ga\n\ndef wrap1(o, k):\n    return ga(o, k)\n".to_vec(),
    );
    tree.insert(
        "pkg/fwd2.py",
        b"import pkg.fwd1 as f1\n\ndef wrap2(o, k):\n    return f1.wrap1(o, k)\n".to_vec(),
    );
    // Local import inside an intermediate helper must NOT be re-exported on hop >= 1.
    tree.insert(
        "pkg/local_only.py",
        b"def make_nothing():\n    from pkg.leaf import get_attr\n    return bool(get_attr)\n"
            .to_vec(),
    );
    // Separate clean wildcard ring (must stay cacheable when called with benign helpers).
    tree.insert("cleanpkg/__init__.py", Vec::new());
    tree.insert(
        "cleanpkg/a.py",
        b"from cleanpkg.b import *\n\ndef ok_a(x):\n    return x + 1\n".to_vec(),
    );
    tree.insert(
        "cleanpkg/b.py",
        b"from cleanpkg.a import *\n\ndef ok_b(x):\n    return x + 2\n".to_vec(),
    );
    // Non-package directory sibling bare-module reflective helper.
    tree.insert(
        "bare_suite/bare_helper.py",
        b"def bare_get(obj, k):\n    return getattr(obj, k)\n".to_vec(),
    );
    tree.insert(
        "bare_suite/test_bare_refl.py",
        b"import bare_helper\n\ndef test_bare_call(k='strip'):\n    return bare_helper.bare_get('x', k)()\n"
            .to_vec(),
    );
    // Multi-hop aliased fixture chain (`fx_base -> fx_mid -> conftest`).
    tree.insert(
        "tests/fx_base.py",
        b"import pytest, subprocess\n\n@pytest.fixture\ndef _dirty_fx():\n    return subprocess.run(['true'])\n"
            .to_vec(),
    );
    tree.insert(
        "tests/fx_mid.py",
        b"from tests.fx_base import _dirty_fx as mid_fx\n".to_vec(),
    );
    tree.insert(
        "tests/conftest.py",
        b"from tests.fx_mid import mid_fx as dirty_fx\n".to_vec(),
    );
    tree.insert(
        "tests/test_refl_and_fx.py",
        b"from pkg.fwd2 import wrap2\nfrom pkg import leaf\n\ndef test_fwd_chain():\n    return wrap2('hi', 'upper')()\n\ndef test_submod_dot():\n    return leaf.get_attr('hi', 'lower')()\n\ndef test_local_hop0():\n    from pkg.leaf import get_attr as local_ga\n    return local_ga('hi', 'title')()\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_fx_and_clean.py",
        b"from cleanpkg.a import ok_a\n\ndef test_aliased_fixture(dirty_fx):\n    assert dirty_fx is not None\n\ndef test_clean_builtins(tmp_path, monkeypatch):\n    assert ok_a(1) == 2 and tmp_path is not None and monkeypatch is not None\n"
            .to_vec(),
    );

    // Wide wildcard + dense callee fanout (40 modules * 40 benign calls) to guard against
    // quadratic `propagate_cross_module_reflective_returning` regressions.
    tree.insert("wide/__init__.py", Vec::new());
    for i in 0..40usize {
        let nxt = (i + 1) % 40;
        let mut src = format!("from wide.m{nxt:02} import *\n");
        for c in 0..40usize {
            src.push_str(&format!(
                "def fn_{i:02}_{c:02}(x):\n    return fn_{nxt:02}_{c:02}(x)\n"
            ));
        }
        tree.insert(format!("wide/m{i:02}.py"), src.into_bytes());
    }

    let start = Instant::now();
    let g = DependencyGraph::build(
        &tree,
        None,
        GraphConfig::from_project(PyrnConfig::from_tree(&tree)),
    );
    let wall_ms = start.elapsed().as_secs_f64() * 1000.0;

    for nid in [
        "tests/test_refl_and_fx.py::test_fwd_chain",
        "tests/test_refl_and_fx.py::test_submod_dot",
        "tests/test_refl_and_fx.py::test_local_hop0",
        "bare_suite/test_bare_refl.py::test_bare_call",
    ] {
        assert!(
            matches!(
                safety_of(&g, nid),
                CacheSafety::TaintedAlwaysRun { reasons }
                    if reasons.iter().any(|r| r == "call:reflect.dynamic_call")
            ),
            "{nid} should carry call:reflect.dynamic_call, got {:?}",
            safety_of(&g, nid)
        );
    }
    assert!(
        matches!(
            safety_of(&g, "tests/test_fx_and_clean.py::test_aliased_fixture"),
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "call:subprocess.run")
        ),
        "aliased fixture chain must propagate call:subprocess.run"
    );
    assert_eq!(
        safety_of(&g, "tests/test_fx_and_clean.py::test_clean_builtins"),
        CacheSafety::DeterministicCacheable,
        "clean wildcard helper + builtin fixtures must stay cacheable"
    );
    let local_only = &g.py_files["pkg/local_only.py"];
    assert!(
        !local_only
            .module_taint_reasons
            .iter()
            .chain(local_only.symbols.values().flat_map(|s| &s.taint_reasons))
            .any(|r| r == "call:reflect.dynamic_call"),
        "unused local import must not trigger call:reflect.dynamic_call"
    );
    assert!(
        wall_ms < 5_000.0,
        "wide cyclic wildcard graph build took {wall_ms:.1}ms"
    );
}
